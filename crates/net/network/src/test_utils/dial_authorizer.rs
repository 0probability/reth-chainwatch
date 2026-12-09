//! Test-only dial authorizer.

use crate::dial_authorizer::{
    mint_dial_ticket, DialAuthorizer, DialPermit, DEFAULT_DIAL_PERMIT_TTL,
    MAX_OUTSTANDING_DIAL_TICKETS,
};
use parking_lot::Mutex;
use reth_network_api::{DialContext, DialTicket, PeerId};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

#[derive(Debug)]
struct Ticket {
    context: DialContext,
}

#[derive(Debug)]
struct State {
    context: DialContext,
    revoked_through: Option<u64>,
    permit_ttl: Duration,
    deny: bool,
    issued: usize,
    consumed: usize,
    released: usize,
    last_consumed: Option<DialContext>,
    tickets: HashMap<DialTicket, Ticket>,
}

impl State {
    fn is_revoked(&self, generation: u64) -> bool {
        self.revoked_through.is_some_and(|through| generation <= through)
    }
}

/// Deterministic authorizer used to exercise the Reth enforcement boundary.
///
/// Its ticket registry is bounded by [`MAX_OUTSTANDING_DIAL_TICKETS`], mirroring what a production
/// authorizer must do, and generation revocation is a high-water mark.
#[derive(Debug)]
pub struct TestDialAuthorizer {
    state: Mutex<State>,
}

impl TestDialAuthorizer {
    /// Creates an authorizer with the given context.
    pub fn new(context: DialContext) -> Self {
        Self {
            state: Mutex::new(State {
                context,
                revoked_through: None,
                permit_ttl: DEFAULT_DIAL_PERMIT_TTL,
                deny: false,
                issued: 0,
                consumed: 0,
                released: 0,
                last_consumed: None,
                tickets: HashMap::new(),
            }),
        }
    }

    /// Overrides the permit lifetime.
    pub fn with_permit_ttl(self, permit_ttl: Duration) -> Self {
        self.state.lock().permit_ttl = permit_ttl;
        self
    }

    /// Replaces the current trusted context.
    pub fn set_context(&self, context: DialContext) {
        self.state.lock().context = context;
    }

    /// Denies or allows new issuance.
    pub fn set_deny(&self, deny: bool) {
        self.state.lock().deny = deny;
    }

    /// Returns the current context.
    pub fn context(&self) -> DialContext {
        self.state.lock().context.clone()
    }

    /// Returns the number of issued permits.
    pub fn issued(&self) -> usize {
        self.state.lock().issued
    }

    /// Returns the number of successfully consumed permits.
    pub fn consumed(&self) -> usize {
        self.state.lock().consumed
    }

    /// Returns the number of released (unconsumed) tickets.
    pub fn released(&self) -> usize {
        self.state.lock().released
    }

    /// Returns the number of currently outstanding tickets.
    pub fn live_tickets(&self) -> usize {
        self.state.lock().tickets.len()
    }

    /// Returns the last successfully consumed context.
    pub fn last_consumed(&self) -> Option<DialContext> {
        self.state.lock().last_consumed.clone()
    }

    /// Returns whether a generation is at or below the revocation mark.
    pub fn is_revoked(&self, generation: u64) -> bool {
        self.state.lock().is_revoked(generation)
    }

    /// Returns the current revocation high-water mark.
    pub fn revoked_through(&self) -> Option<u64> {
        self.state.lock().revoked_through
    }

    /// Issues and mints a permit for `peer_id` at `remote_addr`.
    pub fn mint_permit(self: &Arc<Self>, peer_id: PeerId, remote_addr: SocketAddr) -> DialPermit {
        self.mint_permit_with_ttl(peer_id, remote_addr, self.permit_ttl())
    }

    /// Issues and mints a permit with an explicit lifetime.
    pub fn mint_permit_with_ttl(
        self: &Arc<Self>,
        peer_id: PeerId,
        remote_addr: SocketAddr,
        ttl: Duration,
    ) -> DialPermit {
        let ticket = mint_dial_ticket();
        let context = self.issue(ticket, peer_id, remote_addr).expect("authorized");
        DialPermit::new(
            peer_id,
            remote_addr,
            ticket,
            context,
            ttl,
            Arc::clone(self) as Arc<dyn DialAuthorizer>,
        )
    }
}

impl DialAuthorizer for TestDialAuthorizer {
    fn issue(
        &self,
        ticket: DialTicket,
        peer_id: PeerId,
        remote_addr: SocketAddr,
    ) -> Option<DialContext> {
        let mut state = self.state.lock();
        if state.deny ||
            state.is_revoked(state.context.generation) ||
            state.tickets.len() >= MAX_OUTSTANDING_DIAL_TICKETS ||
            state.tickets.contains_key(&ticket)
        {
            return None
        }
        state.issued += 1;
        let context = state.context.clone();
        // The peer/endpoint binding is enforced by Reth's permit; this authorizer only records
        // the ticket and the context it authorized.
        let _ = (peer_id, remote_addr);
        state.tickets.insert(ticket, Ticket { context: context.clone() });
        Some(context)
    }

    fn consume(&self, ticket: DialTicket) -> bool {
        let mut state = self.state.lock();
        let Some(entry) = state.tickets.get(&ticket) else { return false };
        if state.is_revoked(entry.context.generation) || entry.context != state.context {
            return false
        }
        let context = state.tickets.remove(&ticket).expect("checked above").context;
        state.consumed += 1;
        state.last_consumed = Some(context);
        true
    }

    fn is_live(&self, ticket: DialTicket) -> bool {
        let state = self.state.lock();
        state.tickets.get(&ticket).is_some_and(|t| !state.is_revoked(t.context.generation))
    }

    fn revalidate_established(&self, context: &DialContext) -> bool {
        let state = self.state.lock();
        !state.is_revoked(context.generation) && state.context == *context
    }

    fn revoke_generation(&self, generation: u64) {
        let mut state = self.state.lock();
        state.revoked_through = Some(match state.revoked_through {
            Some(through) => through.max(generation),
            None => generation,
        });
    }

    fn on_consumed(&self, _context: &DialContext) {}

    fn permit_ttl(&self) -> Duration {
        self.state.lock().permit_ttl
    }

    fn release(&self, ticket: DialTicket) {
        let mut state = self.state.lock();
        if state.tickets.remove(&ticket).is_some() {
            state.released += 1;
        }
    }
}
