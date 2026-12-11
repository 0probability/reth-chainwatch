use super::protocol::proto::{CustomRlpxProtoMessage, CustomRlpxProtoMessageKind};
use futures::{Stream, StreamExt};
use reth_ethereum::network::eth_wire::{frame::BudgetedFrame, multiplex::ProtocolConnection};
use std::{
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::sync::oneshot;
use tokio_stream::wrappers::UnboundedReceiverStream;

pub(crate) mod handler;

/// We define some custom commands that the subprotocol supports.
pub(crate) enum CustomCommand {
    /// Sends a message to the peer
    Message {
        msg: String,
        /// The response will be sent to this channel.
        response: oneshot::Sender<String>,
    },
}

/// The connection handler for the custom RLPx protocol.
pub(crate) struct CustomRlpxConnection {
    conn: ProtocolConnection,
    initial_ping: Option<CustomRlpxProtoMessage>,
    commands: UnboundedReceiverStream<CustomCommand>,
    pending_pong: Option<oneshot::Sender<String>>,
}

impl Stream for CustomRlpxConnection {
    type Item = BudgetedFrame;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(initial_ping) = this.initial_ping.take() {
            return Poll::Ready(Some(unbudgeted(initial_ping.encoded())))
        }

        loop {
            if let Poll::Ready(Some(cmd)) = this.commands.poll_next_unpin(cx) {
                return match cmd {
                    CustomCommand::Message { msg, response } => {
                        this.pending_pong = Some(response);
                        Poll::Ready(Some(unbudgeted(
                            CustomRlpxProtoMessage::ping_message(msg).encoded(),
                        )))
                    }
                }
            }

            let Some(msg) = ready!(this.conn.poll_next_unpin(cx)) else { return Poll::Ready(None) };

            // The budgeted frame stays alive for the whole decode; the decoded message owns its
            // data, so the frame (and its reservation) is released right after.
            let Some(msg) = CustomRlpxProtoMessage::decode_message(&mut &msg[..]) else {
                return Poll::Ready(None)
            };

            match msg.message {
                CustomRlpxProtoMessageKind::Ping => {
                    return Poll::Ready(Some(unbudgeted(CustomRlpxProtoMessage::pong().encoded())))
                }
                CustomRlpxProtoMessageKind::Pong => {}
                CustomRlpxProtoMessageKind::PingMessage(msg) => {
                    return Poll::Ready(Some(unbudgeted(
                        CustomRlpxProtoMessage::pong_message(msg).encoded(),
                    )))
                }
                CustomRlpxProtoMessageKind::PongMessage(msg) => {
                    if let Some(sender) = this.pending_pong.take() {
                        sender.send(msg).ok();
                    }
                    continue
                }
            }

            return Poll::Pending
        }
    }
}

/// Wraps locally encoded bytes with an uncharged lease.
///
/// The example installs no global inbound budget; outbound messages it encodes itself are not
/// charged, while frames received from the wire carry the real reservation.
fn unbudgeted(bytes: alloy_primitives::bytes::BytesMut) -> BudgetedFrame {
    use reth_ethereum::network::eth_wire::frame::{AllocationLease, BudgetedFrame};
    BudgetedFrame::new(bytes, AllocationLease::uncharged())
}
