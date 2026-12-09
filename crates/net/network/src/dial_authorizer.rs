//! One-shot authorization for outbound dials.
//!
//! A single [`DialAuthorizer`] is installed when the [`NetworkManager`](crate::NetworkManager) is
//! constructed. All outbound producers obtain permits from it, and the final TCP dial boundary
//! consumes a permit synchronously. Revocation by generation invalidates permits that are still
//! queued or in a handshake task.
//!
//! Reth mints an opaque [`DialTicket`] for every issued authorization and hands it to the
//! authorizer, which records it in its own state. A [`DialPermit`] carries the ticket rather than
//! copied context claims, so the final gate always asks the authorizer about its authoritative
//! record. The permit also keeps the authorizer it was issued by, so it can only ever be consumed
//! against that same installed instance.

use std::{
    fmt,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use reth_network_api::{DialContext, DialTicket, PeerId};

/// Default lifetime of an issued dial permit.
pub const DEFAULT_DIAL_PERMIT_TTL: Duration = Duration::from_secs(5);

/// Upper bound on tickets a well-behaved authorizer keeps outstanding at once.
///
/// This matches the hard concurrent-dial cap: a permit normally exists only for a queued or
/// pending dial, so a much larger number of live tickets means permits are not being released.
/// Authorizers must bound their own registry (for example by rejecting issuance beyond this).
pub const MAX_OUTSTANDING_DIAL_TICKETS: usize = 16;

/// Supplies outbound dial authorization and revalidates its context.
///
/// Reth installs exactly one implementation during [`NetworkManager`](crate::NetworkManager)
/// construction. It does not expose a runtime replacement API.
///
/// Implementations MUST keep their own bounded record of issued tickets and answer
/// [`consume`](DialAuthorizer::consume) from that record and current trusted state, never from
/// values supplied by the caller. Reth enforces ticket uniqueness, one-shot use, expiry and
/// peer/endpoint binding, but it cannot verify that an implementation consults its own record.
pub trait DialAuthorizer: fmt::Debug + Send + Sync + 'static {
    /// Records the authorization for `ticket` and returns its context claims, or `None` to deny.
    ///
    /// Reth only calls this with a ticket it just minted. Implementations should reject a
    /// duplicate ticket and must stay bounded: at most [`MAX_OUTSTANDING_DIAL_TICKETS`]
    /// outstanding tickets are ever live.
    fn issue(
        &self,
        ticket: DialTicket,
        peer_id: PeerId,
        remote_addr: SocketAddr,
    ) -> Option<DialContext>;

    /// Validates `ticket` against the authorizer's own record and current trusted state.
    ///
    /// Returning `true` authorizes the dial. Reth has already checked that the ticket is live,
    /// unexpired, unconsumed and bound to the requested peer/endpoint. A successful consume
    /// removes the ticket.
    fn consume(&self, ticket: DialTicket) -> bool;

    /// Whether `ticket` is still recorded as issued and not yet consumed.
    fn is_live(&self, ticket: DialTicket) -> bool;

    /// Revalidates an established outbound session after its `RLPx` handshake.
    ///
    /// The session is disconnected unless this returns `true`. Implementations must compare
    /// `context` with current trusted state (including revocation), not merely trust it.
    fn revalidate_established(&self, context: &DialContext) -> bool;

    /// Revokes every authorization whose generation is at or below `generation`.
    ///
    /// Revocation is a high-water mark, not a set of exact values: generations are monotonically
    /// increasing, so a revocation can never be undone by an older one.
    fn revoke_generation(&self, generation: u64);

    /// Called after a permit is successfully consumed, for audit/testing.
    fn on_consumed(&self, _context: &DialContext) {}

    /// Releases a ticket that will never be consumed (cancellation, failed dial, expiry).
    ///
    /// Implementations must treat an unknown or already-released ticket as a no-op.
    fn release(&self, _ticket: DialTicket) {}

    /// Lifetime assigned to newly issued permits.
    fn permit_ttl(&self) -> Duration {
        DEFAULT_DIAL_PERMIT_TTL
    }

    /// Whether this authorizer allows every dial without restriction.
    ///
    /// Only the compatibility [`PermissiveDialAuthorizer`] returns `true`. Secure Chainwatch mode
    /// refuses to run with it, so this must not be overridden to hide a permissive policy.
    fn is_permissive(&self) -> bool {
        false
    }
}

/// Error returned when a permit cannot be authorized or consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DialAuthorizationError {
    /// The permit has passed its monotonic deadline.
    #[error("dial permit expired")]
    Expired,
    /// The permit was already consumed.
    #[error("dial permit already consumed")]
    Consumed,
    /// The peer does not match the permit.
    #[error("dial permit peer mismatch")]
    PeerMismatch,
    /// The endpoint does not match the permit.
    #[error("dial permit endpoint mismatch")]
    EndpointMismatch,
    /// The authorizer rejected the current context or generation.
    #[error("dial authorization context rejected")]
    ContextRejected,
    /// The authorizer does not recognize the ticket as live.
    #[error("dial ticket not live")]
    TicketUnknown,
    /// The manager command queue is full.
    #[error("network command queue full")]
    QueueFull,
    /// No restrictive authorizer was installed.
    #[error("no dial authorizer installed")]
    NotInstalled,
}

/// Opaque, one-shot outbound dial permit.
///
/// Fields are private and the type is not cloneable. The ticket is minted by Reth and recorded by
/// the installed [`DialAuthorizer`]; callers never construct permits.
pub struct DialPermit {
    peer_id: PeerId,
    remote_addr: SocketAddr,
    ticket: DialTicket,
    context: DialContext,
    issued_at: Instant,
    expires_at: Instant,
    consumed: bool,
    authorizer: Arc<dyn DialAuthorizer>,
}

impl DialPermit {
    /// Mints a permit for an authorization Reth just issued and the authorizer recorded.
    ///
    /// Crate-private by design.
    pub(crate) fn new(
        peer_id: PeerId,
        remote_addr: SocketAddr,
        ticket: DialTicket,
        context: DialContext,
        ttl: Duration,
        authorizer: Arc<dyn DialAuthorizer>,
    ) -> Self {
        let issued_at = Instant::now();
        Self {
            peer_id,
            remote_addr,
            ticket,
            context,
            issued_at,
            expires_at: issued_at + ttl,
            consumed: false,
            authorizer,
        }
    }

    /// Returns the peer bound to this permit.
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Returns the exact TCP endpoint bound to this permit.
    pub const fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    /// Returns the opaque ticket bound to this permit.
    pub const fn ticket(&self) -> DialTicket {
        self.ticket
    }

    /// Returns the authorization claims the authorizer supplied at issuance.
    ///
    /// These are informational: the final gate validates the ticket, not this copy.
    pub const fn context(&self) -> &DialContext {
        &self.context
    }

    /// Returns the authorization generation bound to this permit.
    pub const fn generation(&self) -> u64 {
        self.context.generation
    }

    /// Returns the monotonic issue time.
    pub const fn issued_at(&self) -> Instant {
        self.issued_at
    }

    /// Returns the monotonic expiry deadline.
    pub const fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Whether the permit has passed its deadline.
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    /// Whether the permit has been consumed.
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }

    /// Performs the final synchronous binding check, authorizer validation, and one-shot
    /// consumption.
    ///
    /// Successful return is the documented dial linearization point. The caller must invoke
    /// `TcpStream::connect` immediately afterwards without any intervening await or channel send.
    ///
    /// On failure the ticket is released, because the permit is consumed by value and cannot be
    /// retried.
    pub fn authorize_and_consume(
        mut self,
        expected_peer: PeerId,
        expected_addr: SocketAddr,
    ) -> Result<DialContext, DialAuthorizationError> {
        let now = Instant::now();
        if now >= self.expires_at {
            return Err(DialAuthorizationError::Expired)
        }
        if self.consumed {
            return Err(DialAuthorizationError::Consumed)
        }
        if self.peer_id != expected_peer {
            return Err(DialAuthorizationError::PeerMismatch)
        }
        if self.remote_addr != expected_addr {
            return Err(DialAuthorizationError::EndpointMismatch)
        }
        if !self.authorizer.is_live(self.ticket) {
            return Err(DialAuthorizationError::TicketUnknown)
        }
        if !self.authorizer.consume(self.ticket) {
            return Err(DialAuthorizationError::ContextRejected)
        }
        self.consumed = true;
        self.authorizer.on_consumed(&self.context);
        Ok(self.context.clone())
    }
}

impl Drop for DialPermit {
    fn drop(&mut self) {
        if !self.consumed {
            self.authorizer.release(self.ticket);
        }
    }
}

impl fmt::Debug for DialPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialPermit")
            .field("peer_id", &self.peer_id)
            .field("remote_addr", &self.remote_addr)
            .field("ticket", &self.ticket)
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for DialPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DialPermit(peer={}, addr={}, {}, gen={})",
            self.peer_id,
            self.remote_addr,
            self.ticket,
            self.generation()
        )
    }
}

/// Mints globally unique dial tickets.
///
/// One counter is shared by every network in the process, so a ticket can never collide with one
/// issued for another network or another authorizer instance.
#[derive(Debug)]
pub(crate) struct DialTicketSource {
    next: AtomicU64,
}

impl DialTicketSource {
    /// Creates a ticket source whose first minted ticket is `1`.
    pub(crate) const fn new() -> Self {
        Self { next: AtomicU64::new(1) }
    }

    /// Mints one opaque ticket.
    pub(crate) fn mint(&self) -> DialTicket {
        DialTicket(self.next.fetch_add(1, Ordering::Relaxed))
    }
}

static DIAL_TICKETS: DialTicketSource = DialTicketSource::new();

/// Mints a process-wide unique ticket.
pub(crate) fn mint_dial_ticket() -> DialTicket {
    DIAL_TICKETS.mint()
}

/// Compatibility authorizer used when a caller does not install a security authorizer.
///
/// It preserves ordinary Reth outbound behavior. Chainwatch and other restricted deployments must
/// install their own authorizer through [`NetworkConfigBuilder::dial_authorizer`](crate::NetworkConfigBuilder::dial_authorizer).
#[derive(Debug, Default)]
pub(crate) struct PermissiveDialAuthorizer;

impl DialAuthorizer for PermissiveDialAuthorizer {
    fn issue(
        &self,
        _ticket: DialTicket,
        _peer_id: PeerId,
        _remote_addr: SocketAddr,
    ) -> Option<DialContext> {
        Some(DialContext { genesis_hash: B256::ZERO, ..Default::default() })
    }

    fn consume(&self, _ticket: DialTicket) -> bool {
        true
    }

    fn is_live(&self, _ticket: DialTicket) -> bool {
        true
    }

    fn revalidate_established(&self, _context: &DialContext) -> bool {
        true
    }

    fn revoke_generation(&self, _generation: u64) {}

    fn is_permissive(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestDialAuthorizer;

    fn context(generation: u64) -> DialContext {
        DialContext {
            profile: 7,
            network_id: 1,
            chain_id: 1,
            genesis_hash: B256::repeat_byte(0x11),
            context_revision: 9,
            writer_epoch: 3,
            publication_sequence: 42,
            generation,
        }
    }

    fn peer(byte: u8) -> PeerId {
        PeerId::repeat_byte(byte)
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn mint(authorizer: &Arc<TestDialAuthorizer>, peer: PeerId, remote_addr: SocketAddr) -> DialPermit {
        authorizer.mint_permit(peer, remote_addr)
    }

    #[test]
    fn binds_peer_endpoint_and_context() {
        let authorizer = Arc::new(TestDialAuthorizer::new(context(1)));
        let permit = mint(&authorizer, peer(1), addr(9000));

        assert_eq!(
            permit.authorize_and_consume(peer(2), addr(9000)).unwrap_err(),
            DialAuthorizationError::PeerMismatch
        );
        let permit = mint(&authorizer, peer(1), addr(9000));
        assert_eq!(
            permit.authorize_and_consume(peer(1), addr(9001)).unwrap_err(),
            DialAuthorizationError::EndpointMismatch
        );

        let permit = mint(&authorizer, peer(1), addr(9000));
        assert_eq!(permit.authorize_and_consume(peer(1), addr(9000)).unwrap(), context(1));
        assert_eq!(authorizer.consumed(), 1);
    }

    #[test]
    fn rejects_expired_permit() {
        let authorizer =
            Arc::new(TestDialAuthorizer::new(context(1)).with_permit_ttl(Duration::ZERO));
        let permit = mint(&authorizer, peer(1), addr(9000));
        let ticket = permit.ticket();
        assert_eq!(
            permit.authorize_and_consume(peer(1), addr(9000)).unwrap_err(),
            DialAuthorizationError::Expired
        );
        assert!(!authorizer.is_live(ticket));
    }

    #[test]
    fn rejects_context_change_and_revocation() {
        let authorizer = Arc::new(TestDialAuthorizer::new(context(1)));
        let permit = mint(&authorizer, peer(1), addr(9000));
        authorizer.set_context(context(2));
        assert_eq!(
            permit.authorize_and_consume(peer(1), addr(9000)).unwrap_err(),
            DialAuthorizationError::ContextRejected
        );

        let authorizer = Arc::new(TestDialAuthorizer::new(context(3)));
        let permit = mint(&authorizer, peer(1), addr(9000));
        authorizer.revoke_generation(3);
        assert_eq!(
            permit.authorize_and_consume(peer(1), addr(9000)).unwrap_err(),
            DialAuthorizationError::TicketUnknown
        );
        assert!(authorizer.issue(mint_dial_ticket(), peer(1), addr(9000)).is_none());
    }

    #[test]
    fn forged_ticket_is_rejected() {
        let authorizer = Arc::new(TestDialAuthorizer::new(context(1)));

        // A ticket the authorizer never recorded cannot be consumed, even with matching binding.
        let ticket = mint_dial_ticket();
        let forged = DialPermit::new(
            peer(1),
            addr(9000),
            ticket,
            context(1),
            DEFAULT_DIAL_PERMIT_TTL,
            Arc::new(TestDialAuthorizer::new(context(1))),
        );
        assert_eq!(
            forged.authorize_and_consume(peer(1), addr(9000)).unwrap_err(),
            DialAuthorizationError::TicketUnknown
        );

        // A ticket issued by one authorizer cannot be consumed against another.
        let ticket = mint_dial_ticket();
        assert!(authorizer.issue(ticket, peer(1), addr(9000)).is_some());
        let other = Arc::new(TestDialAuthorizer::new(context(1)));
        let borrowed = DialPermit::new(
            peer(1),
            addr(9000),
            ticket,
            context(1),
            DEFAULT_DIAL_PERMIT_TTL,
            other,
        );
        assert_eq!(
            borrowed.authorize_and_consume(peer(1), addr(9000)).unwrap_err(),
            DialAuthorizationError::TicketUnknown
        );
    }

    #[test]
    fn dropping_an_unused_permit_releases_its_ticket() {
        let authorizer = Arc::new(TestDialAuthorizer::new(context(1)));
        let permit = mint(&authorizer, peer(1), addr(9000));
        let ticket = permit.ticket();
        assert!(authorizer.is_live(ticket));
        drop(permit);
        assert!(!authorizer.is_live(ticket));
    }

    #[test]
    fn retry_requires_a_new_permit() {
        let authorizer = Arc::new(TestDialAuthorizer::new(context(1)));
        let first = mint(&authorizer, peer(1), addr(9000));
        first.authorize_and_consume(peer(1), addr(9000)).unwrap();
        assert_eq!(authorizer.issued(), 1);

        let second = mint(&authorizer, peer(1), addr(9000));
        assert_eq!(authorizer.issued(), 2);
        second.authorize_and_consume(peer(1), addr(9000)).unwrap();
        assert_eq!(authorizer.consumed(), 2);
    }

    #[test]
    fn consumed_permit_cannot_be_reused() {
        let authorizer = Arc::new(TestDialAuthorizer::new(context(1)));
        let permit = mint(&authorizer, peer(1), addr(9000));
        permit.authorize_and_consume(peer(1), addr(9000)).unwrap();
        // The permit is consumed by value, so no API can hand it back; a fresh permit is required.
        assert_eq!(authorizer.issued(), 1);
    }

    #[test]
    fn tickets_are_unique_and_nonzero() {
        let tickets = (0..MAX_OUTSTANDING_DIAL_TICKETS * 4)
            .map(|_| mint_dial_ticket())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(tickets.len(), MAX_OUTSTANDING_DIAL_TICKETS * 4);
        assert!(!tickets.contains(&DialTicket(0)));
    }
}
