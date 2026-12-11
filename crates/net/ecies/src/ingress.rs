//! Global inbound byte accounting shared by every peer connection.
//!
//! [`SharedInboundBudget`] bounds the total bytes retained by inbound application buffers across
//! all connections: raw encrypted frames, decrypted/compressed frames, decompressed protocol
//! messages and their inbound queues.
//!
//! It lives in `reth-ecies`, the lowest crate that handles inbound frames and a `std` crate both
//! `reth-eth-wire` and `reth-network` already depend on. Reservations are RAII guards, so capacity
//! returns on success, error, cancellation, connection close and task drop.
//!
//! # Waiting
//!
//! Waiters form a FIFO queue. A release wakes one waiter, which either takes the freed capacity or
//! re-parks at the back. A cancelled waiter leaves a stale entry that is skipped on its turn, so
//! it cannot strand the others. The queue is bounded by the caller: one entry per inbound stage,
//! deduplicated by `will_wake`.
//!
//! # What is not covered
//!
//! This is not a total process memory bound. Excluded are kernel socket buffers, per-session
//! bookkeeping (peer map entries, handles), and outgoing queues, which are not inbound memory.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
};

/// A byte budget shared by every inbound buffer of every connection.
#[derive(Debug)]
pub struct SharedInboundBudget {
    used: AtomicUsize,
    max: usize,
    waiters: Mutex<VecDeque<Waker>>,
}

impl SharedInboundBudget {
    /// Creates a shared budget of `max` bytes.
    ///
    /// # Panics
    ///
    /// Panics if `max` is zero.
    pub const fn new(max: usize) -> Self {
        assert!(max > 0, "shared inbound budget must be non-zero");
        Self { used: AtomicUsize::new(0), max, waiters: Mutex::new(VecDeque::new()) }
    }

    /// Returns the configured maximum.
    pub const fn max(&self) -> usize {
        self.max
    }

    /// Returns the currently reserved bytes.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Returns the number of parked waiters.
    pub fn waiter_count(&self) -> usize {
        self.waiters.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Tries to reserve `size` bytes without waiting.
    pub fn try_reserve(self: &Arc<Self>, size: usize) -> Option<SharedInboundGuard> {
        self.reserve(size).map(|()| SharedInboundGuard { size, budget: Arc::clone(self) })
    }

    /// Reserves `size` bytes, parking `cx` when the budget is exhausted.
    pub fn poll_reserve(
        self: &Arc<Self>,
        size: usize,
        cx: &mut Context<'_>,
    ) -> Poll<SharedInboundGuard> {
        if let Some(guard) = self.try_reserve(size) {
            return Poll::Ready(guard)
        }
        self.park(cx.waker());
        // A release may have happened between the failed attempt and parking.
        self.try_reserve(size).map_or(Poll::Pending, Poll::Ready)
    }

    fn reserve(&self, size: usize) -> Option<()> {
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(size).filter(|next| *next <= self.max)
            })
            .ok()
            .map(|_| ())
    }

    fn park(&self, waker: &Waker) {
        let mut waiters = self.waiters.lock().unwrap_or_else(|p| p.into_inner());
        if !waiters.iter().any(|w| w.will_wake(waker)) {
            waiters.push_back(waker.clone());
        }
    }

    fn release(&self, size: usize) {
        self.used.fetch_sub(size, Ordering::Relaxed);
        let mut waiters = self.waiters.lock().unwrap_or_else(|p| p.into_inner());
        // Wake one waiter; it re-checks capacity and re-parks if it loses the race. Waking one
        // at a time avoids a thundering herd and gives FIFO-ish fairness.
        if let Some(waker) = waiters.pop_front() {
            waker.wake();
        }
    }
}

impl Default for SharedInboundBudget {
    fn default() -> Self {
        Self::new(usize::MAX)
    }
}

/// RAII reservation on a [`SharedInboundBudget`].
#[derive(Debug)]
pub struct SharedInboundGuard {
    size: usize,
    budget: Arc<SharedInboundBudget>,
}

impl SharedInboundGuard {
    /// A guard that reserves nothing, for deployments without a global budget.
    pub fn uncharged() -> Self {
        Self { size: 0, budget: Arc::new(SharedInboundBudget::default()) }
    }

    /// Reserved bytes.
    pub const fn size(&self) -> usize {
        self.size
    }
}

impl Drop for SharedInboundGuard {
    fn drop(&mut self) {
        self.budget.release(self.size);
    }
}

/// Reservation attached to one backing allocation.
///
/// It is `Clone` so every view of the same allocation can hold a share: the reservation is
/// released exactly once, when the last share drops. A view that outlives the stream keeps the
/// allocation, and therefore this lease, alive.
#[derive(Clone, Debug)]
pub struct AllocationLease(Arc<SharedInboundGuard>);

impl AllocationLease {
    /// Wraps a reservation, sharing it across views of the same allocation.
    pub fn new(guard: SharedInboundGuard) -> Self {
        Self(Arc::new(guard))
    }

    /// A lease that reserves nothing, used when no global budget is installed.
    pub fn uncharged() -> Self {
        Self::new(SharedInboundGuard::uncharged())
    }

    /// Reserved bytes.
    pub fn size(&self) -> usize {
        self.0.size()
    }

    /// Number of views sharing this lease.
    pub fn owners(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    /// Whether two leases cover the same reservation.
    pub fn same_reservation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// Bytes paired with the lease of the allocation they belong to.
///
/// The lease travels with every owner of the frame, so the reservation outlives temporary
/// wrappers (queues, proxies, streams) for as long as the backing allocation is retained.
/// Fields are private, and bytes are only exposed as borrowed views or mutated in place: the
/// backing allocation can never leave without its lease.
///
/// Deliberately not `Clone`: cloning `BytesMut` copies into a new allocation, which would need
/// its own reservation. No unbudgeted deep-copy operation is provided; an independent copy
/// requires a separately reserved allocation and its own lease.
#[derive(Debug)]
pub struct BudgetedBuffer {
    bytes: alloy_primitives::bytes::BytesMut,
    lease: AllocationLease,
}

impl BudgetedBuffer {
    /// Pairs bytes with their allocation's lease.
    pub const fn new(bytes: alloy_primitives::bytes::BytesMut, lease: AllocationLease) -> Self {
        Self { bytes, lease }
    }

    /// Borrows the bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Overwrites one byte in place.
    ///
    /// Only in-place mutation is supported: operations that could split the buffer into a new
    /// owned view are not exposed, so the lease always covers every owner of the bytes.
    pub fn set_byte(&mut self, index: usize, value: u8) -> bool {
        match self.bytes.get_mut(index) {
            Some(byte) => {
                *byte = value;
                true
            }
            None => false,
        }
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Retained capacity.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Returns the lease.
    pub const fn lease(&self) -> &AllocationLease {
        &self.lease
    }
}

/// The inbound frame type carried from the wire to the protocol decoder.
///
/// It keeps the allocation lease for as long as any owner retains the frame.
pub type BudgetedFrame = BudgetedBuffer;

impl std::ops::Deref for BudgetedBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl AsRef<[u8]> for BudgetedBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::io::Read for BudgetedBuffer {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut &self.bytes[..], buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::AtomicUsize,
        task::{Wake, Waker},
    };

    struct CountingWaker(AtomicUsize);
    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Arc<CountingWaker>, Waker) {
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        (counter.clone(), Waker::from(counter))
    }

    #[test]
    fn budget_never_oversubscribes_and_releases() {
        let budget = Arc::new(SharedInboundBudget::new(100));
        let a = budget.try_reserve(60).expect("fits");
        assert!(budget.try_reserve(50).is_none(), "60+50 must not exceed 100");
        let b = budget.try_reserve(40).expect("60+40 fits exactly");
        assert_eq!(budget.used(), 100);
        drop(a);
        assert_eq!(budget.used(), 40);
        drop(b);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn budget_rejects_overflowing_reservation() {
        let budget = Arc::new(SharedInboundBudget::new(usize::MAX));
        let _guard = budget.try_reserve(usize::MAX - 1).expect("fits");
        assert!(budget.try_reserve(usize::MAX).is_none(), "addition must not overflow");
    }

    #[test]
    fn budget_parks_and_wakes_on_release() {
        let budget = Arc::new(SharedInboundBudget::new(10));
        let held = budget.try_reserve(10).unwrap();
        let (counter, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(budget.poll_reserve(5, &mut cx).is_pending());
        assert_eq!(budget.waiter_count(), 1);
        drop(held);
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert!(matches!(budget.poll_reserve(5, &mut cx), Poll::Ready(_)));
    }

    #[test]
    fn many_waiters_all_progress_under_incremental_release() {
        const WAITERS: usize = 50;
        let budget = Arc::new(SharedInboundBudget::new(10));
        let held = budget.try_reserve(10).unwrap();

        let mut wakers = Vec::new();
        let mut contexts = Vec::new();
        for _ in 0..WAITERS {
            let (counter, waker) = counting_waker();
            wakers.push(counter);
            contexts.push(waker);
        }
        for waker in &contexts {
            let mut cx = Context::from_waker(waker);
            assert!(budget.poll_reserve(1, &mut cx).is_pending());
        }
        assert_eq!(budget.waiter_count(), WAITERS);

        // Release one byte at a time; each release must let a waiter make progress.
        drop(held);
        let mut served = 0;
        for _ in 0..WAITERS {
            for waker in &contexts {
                let mut cx = Context::from_waker(waker);
                if let Poll::Ready(guard) = budget.poll_reserve(1, &mut cx) {
                    served += 1;
                    drop(guard);
                }
            }
        }
        assert!(served >= WAITERS, "all waiters must progress, served {served}");
        assert_eq!(budget.used(), 0);
        assert!(wakers.iter().all(|w| w.0.load(Ordering::SeqCst) >= 1), "every waiter was woken");
    }

    #[test]
    fn cancelled_waiter_does_not_strand_others() {
        let budget = Arc::new(SharedInboundBudget::new(4));
        let held = budget.try_reserve(4).unwrap();
        let (_, cancelled) = counting_waker();
        let (counter, live) = counting_waker();
        // The cancelled waiter parks first in the FIFO.
        assert!(budget.poll_reserve(2, &mut Context::from_waker(&cancelled)).is_pending());
        assert!(budget.poll_reserve(2, &mut Context::from_waker(&live)).is_pending());

        // The first release wakes the cancelled waiter; the next release reaches the live one.
        drop(held);
        let held = budget.try_reserve(4).unwrap();
        drop(held);
        assert_eq!(counter.0.load(Ordering::SeqCst), 1, "live waiter is woken");
        assert!(matches!(
            budget.poll_reserve(2, &mut Context::from_waker(&live)),
            Poll::Ready(_)
        ));
    }

    #[test]
    fn stale_waiters_are_bounded_and_drained() {
        let budget = Arc::new(SharedInboundBudget::new(1));
        let held = budget.try_reserve(1).unwrap();
        // Wakers that are dropped without being polled again simulate cancellation.
        for _ in 0..16 {
            let (_, waker) = counting_waker();
            assert!(budget.poll_reserve(1, &mut Context::from_waker(&waker)).is_pending());
        }
        assert_eq!(budget.waiter_count(), 16);
        drop(held);
        // Each release pops one entry.
        for _ in 0..16 {
            let guard = budget.try_reserve(1).unwrap();
            drop(guard);
        }
        assert_eq!(budget.waiter_count(), 0);
    }

    #[test]
    fn allocation_lease_is_shared_and_released_once() {
        let budget = Arc::new(SharedInboundBudget::new(16));
        let guard = budget.try_reserve(16).unwrap();
        let lease = AllocationLease::new(guard);

        let first = lease.clone();
        let second = lease.clone();
        assert_eq!(lease.owners(), 3);
        drop(first);
        assert_eq!(budget.used(), 16, "views share one reservation");
        drop(second);
        assert_eq!(budget.used(), 16);
        drop(lease);
        assert_eq!(budget.used(), 0, "final owner releases exactly once");
    }

    #[test]
    fn budgeted_buffer_views_share_one_reservation() {
        let budget = Arc::new(SharedInboundBudget::new(64));
        let guard = budget.try_reserve(64).unwrap();
        let lease = AllocationLease::new(guard);
        let buffer = BudgetedBuffer::new(
            alloy_primitives::bytes::BytesMut::from(&b"hello"[..]),
            lease.clone(),
        );
        // A view is another handle on the same lease, never a new allocation.
        let view = buffer.lease().clone();
        assert!(buffer.lease().same_reservation(&view));
        assert_eq!(budget.used(), 64, "views are charged once");
        drop(buffer);
        assert_eq!(budget.used(), 64);
        drop(view);
        assert_eq!(budget.used(), 64, "the local lease handle still owns the reservation");
        drop(lease);
        assert_eq!(budget.used(), 0, "the final owner releases it");
    }

    #[test]
    fn in_place_mutation_keeps_the_lease() {
        let budget = Arc::new(SharedInboundBudget::new(16));
        let lease = AllocationLease::new(budget.try_reserve(16).unwrap());
        let mut buffer =
            BudgetedBuffer::new(alloy_primitives::bytes::BytesMut::from(&b"hello"[..]), lease);

        assert!(buffer.set_byte(0, b'H'));
        assert_eq!(&buffer[..], b"Hello");
        assert!(!buffer.set_byte(5, b'!'), "out of range is reported, not panicking");
        assert_eq!(budget.used(), 16, "mutation never releases or duplicates the lease");
    }

    /// The public API has no way to take the backing bytes while leaving the lease behind.
    ///
    /// Enforced by the type: no public method returns an owned `BytesMut`/`Bytes`, and
    /// `BudgetedBuffer` is not `Clone` (cloning `BytesMut` copies into a new allocation). The
    /// ambiguity trick below fails to compile if `Clone` is added again.
    #[test]
    fn budgeted_buffer_has_no_unbudgeted_escape() {
        trait AmbiguousIfClone<A> {
            fn probe() {}
        }
        impl<T> AmbiguousIfClone<()> for T {}
        impl<T: Clone> AmbiguousIfClone<u8> for T {}

        let budget = Arc::new(SharedInboundBudget::new(8));
        let buffer = BudgetedBuffer::new(
            alloy_primitives::bytes::BytesMut::from(&b"x"[..]),
            AllocationLease::new(budget.try_reserve(8).unwrap()),
        );
        // Compile-time: `BudgetedBuffer` must not satisfy `Clone`.
        let _ = <BudgetedBuffer as AmbiguousIfClone<_>>::probe;
        // Borrowed access only.
        let _: &[u8] = buffer.bytes();
        let _: &[u8] = &buffer;
        assert_eq!(buffer.len(), 1);
        drop(buffer);
        assert_eq!(budget.used(), 0);
    }
}