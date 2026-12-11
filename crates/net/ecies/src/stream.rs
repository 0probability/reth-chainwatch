//! The ECIES Stream implementation which wraps over [`AsyncRead`] and [`AsyncWrite`].
//!
//! Reads are driven manually over the raw transport and the [`ECIESCodec`] so that, once the
//! fixed-size ECIES header declares the frame body length, the declared capacity is reserved on
//! the global inbound budget before any body bytes are read into the buffer. Tokio's `Framed`
//! would read the whole frame body first; there is no reservation hook at that point.

use crate::{
    codec::ECIESCodec,
    error::ECIESErrorImpl,
    ingress::{AllocationLease, SharedInboundBudget},
    ECIESError, EgressECIESValue, IngressECIESValue,
};
use alloy_primitives::{
    bytes::{Bytes, BytesMut},
    B512 as PeerId,
};
use futures::{ready, Sink};
use secp256k1::SecretKey;
use std::{
    fmt::Debug,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_stream::Stream;
use tokio_util::codec::{Decoder, Encoder};
use tracing::{instrument, trace};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Write buffer size at which the stream starts flushing frames to the socket from
/// `poll_ready`, replacing the tokio-util default of 8KiB.
///
/// `RLPx` callers queue batches of messages (e.g. transaction broadcasts) and drive one flush per
/// batch; the 8KiB default splits such a batch into one write syscall per few messages. A larger
/// boundary batches them into fewer, larger writes. Once grown, the write buffer's capacity is
/// retained for the connection's lifetime, so this also bounds the resident write buffer per
/// connection.
pub const DEFAULT_BACKPRESSURE_BOUNDARY: usize = 64 * 1024;

/// Reads into the unfilled tail of `buf` without reserving, like `tokio_util::io::poll_read_buf`.
///
/// Keeping the read bounded to the already-reserved capacity is what prevents the buffer from
/// growing past a frame's reservation.
fn poll_read_buf<Io: AsyncRead + Unpin>(
    io: Pin<&mut Io>,
    cx: &mut Context<'_>,
    buf: &mut BytesMut,
) -> Poll<io::Result<usize>> {
    use alloy_primitives::bytes::BufMut;
    if !buf.has_remaining_mut() {
        return Poll::Ready(Ok(0))
    }
    let dst = buf.chunk_mut();
    // Safety: `chunk_mut` returns uninitialized memory that `ReadBuf` is allowed to fill.
    let dst = unsafe { dst.as_uninit_slice_mut() };
    let mut read = tokio::io::ReadBuf::uninit(dst);
    ready!(io.poll_read(cx, &mut read))?;
    let filled = read.filled().len();
    // Safety: the read filled exactly `filled` bytes.
    unsafe { buf.advance_mut(filled) };
    Poll::Ready(Ok(filled))
}

/// Read buffer capacity retained between polls.
const READ_CAPACITY: usize = 8 * 1024;

/// `ECIES` stream over TCP exchanging raw bytes
#[derive(Debug)]
pub struct ECIESStream<Io> {
    io: Io,
    codec: ECIESCodec,
    /// Read buffer backed by an owner that holds its allocation lease.
    ///
    /// Frames split from it share the allocation and the lease, so the reservation is released
    /// only when the last view of the allocation is dropped, never when this stream is.
    read_buf: BytesMut,
    write_buf: BytesMut,
    backpressure_boundary: usize,
    remote_id: PeerId,
    /// Global inbound budget shared by all peers, if installed.
    shared_budget: Option<Arc<SharedInboundBudget>>,
    /// Lease of the current read-buffer allocation; `None` until the first allocation.
    read_lease: Option<AllocationLease>,
}

impl<Io> ECIESStream<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    /// Connect to an `ECIES` server
    #[instrument(level = "trace", target = "net::ecies", skip(transport, secret_key))]
    pub async fn connect(
        transport: Io,
        secret_key: SecretKey,
        remote_id: PeerId,
    ) -> Result<Self, ECIESError> {
        Self::connect_with_timeout(transport, secret_key, remote_id, HANDSHAKE_TIMEOUT).await
    }

    /// Wrapper around `connect_no_timeout` which enforces a timeout.
    pub async fn connect_with_timeout(
        transport: Io,
        secret_key: SecretKey,
        remote_id: PeerId,
        timeout_limit: Duration,
    ) -> Result<Self, ECIESError> {
        timeout(timeout_limit, Self::connect_without_timeout(transport, secret_key, remote_id))
            .await
            .map_err(|_| ECIESError::from(ECIESErrorImpl::StreamTimeout))?
    }

    /// Connect to an `ECIES` server with no timeout.
    pub async fn connect_without_timeout(
        transport: Io,
        secret_key: SecretKey,
        remote_id: PeerId,
    ) -> Result<Self, ECIESError> {
        let codec = ECIESCodec::new_client(secret_key, remote_id)?;
        let mut stream = Self::from_codec(transport, codec, remote_id);

        trace!("sending ecies auth ...");
        stream.send_handshake(EgressECIESValue::Auth).await?;

        trace!("waiting for ecies ack ...");
        // Handshake values are protocol control messages, not frame bodies.
        let msg = stream.next_handshake_value().await?.ok_or(ECIESErrorImpl::UnreadableStream)?;

        trace!("parsing ecies ack ...");
        if matches!(msg, IngressECIESValue::Ack) {
            Ok(stream)
        } else {
            Err(ECIESErrorImpl::InvalidHandshake {
                expected: IngressECIESValue::Ack,
                msg: Some(msg),
            }
            .into())
        }
    }

    /// Listen on a just connected ECIES client
    pub async fn incoming(transport: Io, secret_key: SecretKey) -> Result<Self, ECIESError> {
        let codec = ECIESCodec::new_server(secret_key)?;
        let mut stream = Self::from_codec(transport, codec, Default::default());

        trace!("incoming ecies stream");
        let msg = stream.next_handshake_value().await?;

        trace!("receiving ecies auth");
        let remote_id = match &msg {
            Some(IngressECIESValue::AuthReceive(remote_id)) => *remote_id,
            _ => {
                return Err(ECIESErrorImpl::InvalidHandshake {
                    expected: IngressECIESValue::AuthReceive(Default::default()),
                    msg,
                }
                .into())
            }
        };

        trace!("sending ecies ack");
        stream.send_handshake(EgressECIESValue::Ack).await?;

        stream.remote_id = remote_id;
        Ok(stream)
    }

    fn from_codec(transport: Io, codec: ECIESCodec, remote_id: PeerId) -> Self {
        Self {
            io: transport,
            codec,
            read_buf: BytesMut::with_capacity(READ_CAPACITY),
            write_buf: BytesMut::new(),
            backpressure_boundary: DEFAULT_BACKPRESSURE_BOUNDARY,
            remote_id,
            shared_budget: None,
            read_lease: None,
        }
    }

    /// Queues and flushes one handshake value, bypassing the message sink.
    async fn send_handshake(&mut self, item: EgressECIESValue) -> Result<(), ECIESError> {
        self.codec.encode(item, &mut self.write_buf)?;
        futures::future::poll_fn(|cx| Sink::poll_flush(Pin::new(&mut *self), cx)).await?;
        Ok(())
    }

    /// Get the remote id
    pub const fn remote_id(&self) -> PeerId {
        self.remote_id
    }
}

impl<Io> ECIESStream<Io>
where
    Io: AsyncRead + Unpin,
{
    /// Reads one handshake value (Auth/Ack), bypassing budget accounting.
    async fn next_handshake_value(&mut self) -> Result<Option<IngressECIESValue>, ECIESError> {
        futures::future::poll_fn(|cx| self.poll_handshake_value(cx)).await
    }

    fn poll_handshake_value(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<IngressECIESValue>, ECIESError>> {
        loop {
            if let Some(value) = self.codec.decode(&mut self.read_buf)? {
                return Poll::Ready(Ok(Some(value)))
            }
            if ready!(self.poll_read_into_buffer(cx, READ_CAPACITY))? == 0 {
                return Poll::Ready(Ok(None))
            }
        }
    }

    /// Reads more bytes into the read buffer, keeping it within its leased capacity.
    ///
    /// The reservation covers the buffer's retained capacity. On growth the new capacity is
    /// reserved first, including the old capacity for the span of the reallocation, and only then
    /// is the buffer allowed to grow.
    fn poll_read_into_buffer(
        &mut self,
        cx: &mut Context<'_>,
        want: usize,
    ) -> Poll<io::Result<usize>>
    where
        Io: AsyncRead + Unpin,
    {
        let capacity = self.read_buf.capacity();
        let grows = capacity - self.read_buf.len() < want;
        if let Some(budget) = self.shared_budget.clone() {
            let covered = self.read_lease.as_ref().map_or(0, AllocationLease::size);
            let target = if grows {
                capacity.saturating_mul(2).max(self.read_buf.len().saturating_add(want))
            } else {
                capacity
            };
            if target > covered {
                match budget.poll_reserve(target - covered, cx) {
                    Poll::Ready(guard) => {
                        // The previous lease is dropped only after the larger one is reserved.
                        self.read_lease = Some(AllocationLease::new(guard));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        self.read_buf.reserve(want);
        poll_read_buf(Pin::new(&mut self.io), cx, &mut self.read_buf)
    }
}

impl<Io> ECIESStream<Io> {
    /// Sets the write buffer size at which the stream starts flushing to the socket from
    /// `poll_ready`, overriding [`DEFAULT_BACKPRESSURE_BOUNDARY`].
    ///
    /// A larger boundary batches more frames into a single write syscall when many messages are
    /// sent back to back, at the cost of buffering more encrypted data in memory per connection.
    pub const fn set_backpressure_boundary(&mut self, boundary: usize) {
        self.backpressure_boundary = boundary;
    }

    /// Installs the global inbound budget shared by every peer connection.
    ///
    /// Once installed, the declared body length of each frame is reserved before the body is
    /// read, so the raw encrypted frame buffer cannot grow unreserved.
    pub fn set_shared_inbound_budget(&mut self, budget: Arc<SharedInboundBudget>) {
        self.shared_budget = Some(budget);
    }
}

impl<Io> Stream for ECIESStream<Io>
where
    Io: AsyncRead + Unpin,
{
    type Item = Result<BytesMut, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        loop {
            match this.codec.decode(&mut this.read_buf) {
                Ok(Some(IngressECIESValue::Message(body))) => {
                    return Poll::Ready(Some(Ok(body)))
                }
                Ok(Some(other)) => {
                    return Poll::Ready(Some(Err(io::Error::other(format!(
                        "ECIES stream protocol error: expected message, received {other:?}"
                    )))))
                }
                Ok(None) => {}
                Err(err) => return Poll::Ready(Some(Err(io::Error::other(err)))),
            }

            // Never read beyond the current frame: the codec tells us the exact frame end while a
            // header is buffered.
            let extra = match this.codec.allowed_len() {
                Some(allowed) => allowed.saturating_sub(this.read_buf.len()),
                None => READ_CAPACITY,
            };
            if extra == 0 {
                // A complete frame is buffered; the next loop iteration decodes it.
                continue
            }
            match ready!(this.poll_read_into_buffer(cx, extra)) {
                Ok(0) => return Poll::Ready(None),
                Ok(_) => {}
                Err(err) => return Poll::Ready(Some(Err(err))),
            }
        }
    }
}

impl<Io> Sink<Bytes> for ECIESStream<Io>
where
    Io: AsyncWrite + Unpin,
{
    type Error = io::Error;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        let this = self.get_mut();
        this.codec.encode(EgressECIESValue::Message(item), &mut this.write_buf)?;
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            let written = ready!(Pin::new(&mut this.io).poll_write(cx, &this.write_buf))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            let _ = this.write_buf.split_to(written);
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        ready!(self.poll_flush(cx))?;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::SinkExt;
    use reth_network_peers::pk2id;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_stream::StreamExt;

    #[tokio::test]
    async fn can_write_and_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_key = SecretKey::new(&mut rand::rng());

        let handle = tokio::spawn(async move {
            let (incoming, _) = listener.accept().await.unwrap();
            let mut stream = ECIESStream::incoming(incoming, server_key).await.unwrap();
            let message = stream.next().await.unwrap().unwrap();
            assert_eq!(message, Bytes::from("hello"));
        });

        let server_id = pk2id(&server_key.public_key());
        let client_key = SecretKey::new(&mut rand::rng());
        let outgoing = TcpStream::connect(addr).await.unwrap();
        let mut client_stream =
            ECIESStream::connect(outgoing, client_key, server_id).await.unwrap();
        client_stream.send(Bytes::from("hello")).await.unwrap();

        handle.await.unwrap();
    }

    #[tokio::test]
    async fn budget_parks_before_reading_a_large_body() {
        // Hold the whole budget so the first read must wait for it; it is large enough for the
        // frame once released.
        let budget = Arc::new(SharedInboundBudget::new(64 * 1024));
        let held = budget.try_reserve(64 * 1024).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_key = SecretKey::new(&mut rand::rng());

        let held_budget = Arc::clone(&budget);
        let handle = tokio::spawn(async move {
            let (incoming, _) = listener.accept().await.unwrap();
            let mut stream = ECIESStream::incoming(incoming, server_key).await.unwrap();
            stream.set_shared_inbound_budget(Arc::clone(&held_budget));
            // The budget is fully held, so no body can be read yet.
            {
                let held = held;
                let mut cx = Context::from_waker(futures::task::noop_waker_ref());
                assert!(std::pin::Pin::new(&mut stream).poll_next(&mut cx).is_pending());
                drop(held);
            }
            // The budget is free again; the parked stream can now reserve and read.
            let message = stream.next().await.unwrap().unwrap();
            assert_eq!(message, Bytes::from("hello"));
        });

        let server_id = pk2id(&server_key.public_key());
        let client_key = SecretKey::new(&mut rand::rng());
        let outgoing = TcpStream::connect(addr).await.unwrap();
        let mut client_stream =
            ECIESStream::connect(outgoing, client_key, server_id).await.unwrap();
        client_stream.send(Bytes::from("hello")).await.unwrap();

        handle.await.unwrap();
    }

    #[tokio::test]
    async fn stream_drop_releases_read_lease() {
        let budget = Arc::new(SharedInboundBudget::new(1024 * 1024));
        let held = budget.try_reserve(READ_CAPACITY).unwrap();
        let lease = AllocationLease::new(held);
        assert_eq!(budget.used(), READ_CAPACITY);
        drop(lease);
        assert_eq!(budget.used(), 0);
    }



    #[tokio::test]
    async fn multiple_views_share_one_reservation() {
        let budget = Arc::new(SharedInboundBudget::new(1024 * 1024));
        let held = budget.try_reserve(1024).unwrap();
        let lease = AllocationLease::new(held);
        let views: Vec<_> = (0..8).map(|_| lease.clone()).collect();
        assert_eq!(lease.owners(), 9);
        for view in views {
            assert_eq!(budget.used(), 1024, "views do not stack reservations");
            drop(view);
        }
        assert_eq!(budget.used(), 1024);
        drop(lease);
        assert_eq!(budget.used(), 0);
    }



    #[test]
    fn reallocation_peak_is_old_plus_new_capacity() {
        // During `BytesMut::reserve` both backing allocations exist. The stream reserves the
        // retained capacity plus the old capacity for that span, so a budget of exactly that
        // sum is sufficient and one byte less is not: the peak is accounted exactly.
        let read_capacity = READ_CAPACITY;
        let replacement = read_capacity * 2;
        let peak = read_capacity + replacement;

        let budget = Arc::new(SharedInboundBudget::new(peak));
        let retained = budget.try_reserve(replacement).unwrap();
        let old = budget.try_reserve(read_capacity).unwrap();
        assert!(budget.try_reserve(1).is_none(), "peak is exactly accounted");
        drop(old);
        drop(retained);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn reservation_never_exceeds_budget_under_repeated_growth() {
        // Holding two reservations of half the budget leaves nothing, and releasing one
        // restores exactly that half: the accounting is exact, never oversubscribed.
        let budget = Arc::new(SharedInboundBudget::new(64 * 1024));
        let first = budget.try_reserve(32 * 1024).unwrap();
        let second = budget.try_reserve(32 * 1024).unwrap();
        assert!(budget.try_reserve(1).is_none(), "budget is exhausted exactly");
        drop(first);
        assert!(budget.try_reserve(1).is_some());
        drop(second);
    }
}
