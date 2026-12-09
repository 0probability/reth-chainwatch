//! Level-triggered generation revocation shared by the manager and its handle.
//!
//! Revocation is a monotonically increasing high-water mark, so it is idempotent and coalescing:
//! many rapid revocations collapse into one observed value, and an older revocation can never
//! undo a newer one. Updating the mark is a synchronous atomic store that never blocks and never
//! fails, so it cannot be lost to a saturated command queue.
//!
//! Delivery is level-triggered: the manager checks the mark on every poll and registers its waker
//! through [`DialGenerationRevocation::register`]. A revocation after the check stores the value
//! and wakes the manager; a revocation before it is seen by the next check. No wakeup can be lost.

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use futures::task::AtomicWaker;

/// A shared, monotonic revoked-generation mark.
#[derive(Debug)]
pub struct DialGenerationRevocation {
    through: AtomicU64,
    waker: AtomicWaker,
}

impl DialGenerationRevocation {
    /// Creates a mark with no revoked generation.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Revokes every generation up to and including `generation`.
    ///
    /// Generation `0` is never treated as revoked: it is the "no revocation" default.
    pub fn revoke(&self, generation: u64) {
        if generation == 0 {
            return
        }
        let mut current = self.through.load(Ordering::Acquire);
        while current < generation {
            match self.through.compare_exchange_weak(
                current,
                generation,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.waker.wake();
                    return
                }
                Err(observed) => current = observed,
            }
        }
        // Already at or beyond this generation: coalesced, nothing to do.
    }

    /// Registers the waker to wake when the mark advances.
    pub fn register(&self, waker: &std::task::Waker) {
        self.waker.register(waker);
    }

    /// Returns the highest revoked generation, or `None`.
    pub fn revoked_through(&self) -> Option<u64> {
        match self.through.load(Ordering::Acquire) {
            0 => None,
            value => Some(value),
        }
    }

    /// Whether `generation` is revoked.
    pub fn is_revoked(&self, generation: u64) -> bool {
        generation != 0 && generation <= self.through.load(Ordering::Acquire)
    }
}

impl Default for DialGenerationRevocation {
    fn default() -> Self {
        Self { through: AtomicU64::new(0), waker: AtomicWaker::new() }
    }
}

/// Whether a dial bound to `generation` is revoked by a high-water mark of `through`.
///
/// Generation `0` means "unset" and is never revoked.
pub const fn generation_revoked(generation: u64, through: u64) -> bool {
    generation != 0 && generation <= through
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_is_monotonic_and_coalesced() {
        let revocation = DialGenerationRevocation::new();
        assert_eq!(revocation.revoked_through(), None);
        for generation in 2..=1000 {
            revocation.revoke(generation);
        }
        assert_eq!(revocation.revoked_through(), Some(1000));
        assert!(revocation.is_revoked(1));
        assert!(revocation.is_revoked(1000));
        assert!(!revocation.is_revoked(1001));

        // An older revocation cannot override a newer mark.
        revocation.revoke(5);
        assert_eq!(revocation.revoked_through(), Some(1000));
    }

    #[test]
    fn zero_is_never_revoked() {
        let revocation = DialGenerationRevocation::new();
        revocation.revoke(3);
        assert!(!revocation.is_revoked(0));
        assert!(revocation.is_revoked(3));
        assert!(!generation_revoked(0, 3));
        assert!(generation_revoked(3, 3));
    }

    #[test]
    fn registered_waker_is_woken_by_revocation() {
        use std::sync::atomic::AtomicUsize;
        use std::task::Wake;

        struct CountingWaker(AtomicUsize);
        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let revocation = DialGenerationRevocation::new();
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(counter.clone());
        revocation.register(&waker);
        revocation.revoke(4);
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    }
}
