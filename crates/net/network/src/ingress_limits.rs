//! Resource limits for inbound peer traffic.
//!
//! The Chainwatch secure profile pins these values; ordinary Reth builds keep the defaults.

use reth_eth_wire::ingress::DecodeLimiter;
use reth_ecies::ingress::SharedInboundBudget;
use std::sync::Arc;

/// Chainwatch ETH maximum message payload: 4 MiB.
pub const CHAINWATCH_ETH_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// Chainwatch global inbound budget across all peer connections: 128 MiB.
pub const CHAINWATCH_INGRESS_BUDGET_BYTES: usize = 128 * 1024 * 1024;

/// Chainwatch maximum concurrent ETH decoders across all sessions.
pub const CHAINWATCH_ETH_DECODE_LIMIT: usize = 4;

/// Default global inbound budget for non-secure Reth builds: 256 MiB.
pub const DEFAULT_INGRESS_BUDGET_BYTES: usize = 256 * 1024 * 1024;

/// Default ETH decode limit for non-secure Reth builds.
pub const DEFAULT_ETH_DECODE_LIMIT: usize = 16;

/// Resource limits enforced for inbound peer traffic.
#[derive(Debug, Clone)]
pub struct IngressLimits {
    /// Global inbound byte budget shared by every connection.
    pub budget: Arc<SharedInboundBudget>,
    /// Global ETH decoder concurrency limit.
    pub decode: Arc<DecodeLimiter>,
}

impl IngressLimits {
    /// The Chainwatch secure limits.
    pub fn chainwatch() -> Self {
        Self {
            budget: Arc::new(SharedInboundBudget::new(CHAINWATCH_INGRESS_BUDGET_BYTES)),
            decode: Arc::new(DecodeLimiter::new(CHAINWATCH_ETH_DECODE_LIMIT)),
        }
    }

    /// Returns true if both limits use the approved Chainwatch values.
    pub fn is_chainwatch(&self) -> bool {
        self.budget.max() == CHAINWATCH_INGRESS_BUDGET_BYTES
            && self.decode.max() == CHAINWATCH_ETH_DECODE_LIMIT
    }
}

impl Default for IngressLimits {
    fn default() -> Self {
        Self {
            budget: Arc::new(SharedInboundBudget::new(DEFAULT_INGRESS_BUDGET_BYTES)),
            decode: Arc::new(DecodeLimiter::new(DEFAULT_ETH_DECODE_LIMIT)),
        }
    }
}
