//! A non-lossy, level-triggered shutdown signal.
//!
//! A shutdown request is an atomic flag, not a queued message, so it cannot be dropped when a
//! command channel is saturated. The manager observes it on every poll and completes it once;
//! callers wait on a `watch` channel that retains the completed state, so a caller that starts
//! waiting late still returns immediately.

use futures::task::AtomicWaker;
use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::sync::watch;

/// Shared shutdown request/completion state.
pub struct ShutdownSignal {
    requested: AtomicBool,
    completed: AtomicBool,
    waker: AtomicWaker,
    // Kept as `Arc` so a value built without `Arc<Self>` can still outlive its receivers: a
    // dropped `watch::Sender` would otherwise turn every late `wait` into a `RecvError`.
    done_tx: Arc<watch::Sender<bool>>,
}

impl fmt::Debug for ShutdownSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShutdownSignal")
            .field("requested", &self.requested.load(Ordering::Acquire))
            .field("completed", &self.completed.load(Ordering::Acquire))
            .finish()
    }
}

impl ShutdownSignal {
    /// Creates a signal with no request.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Requests shutdown. Idempotent and never blocks.
    pub fn request(&self) {
        self.requested.store(true, Ordering::Release);
        self.waker.wake();
    }

    /// Whether shutdown was requested.
    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    /// Whether shutdown was already performed.
    pub fn is_completed(&self) -> bool {
        self.completed.load(Ordering::Acquire)
    }

    /// Registers the manager's waker.
    pub fn register(&self, waker: &std::task::Waker) {
        self.waker.register(waker);
    }

    /// Marks shutdown as performed and wakes every waiter.
    pub fn complete(&self) {
        if !self.completed.swap(true, Ordering::AcqRel) {
            // `send_replace` updates the value even when no receiver exists yet, so a waiter
            // that subscribes later still observes completion.
            self.done_tx.send_replace(true);
        }
    }

    /// Waits until shutdown is completed.
    ///
    /// Returns immediately when it is already complete.
    pub async fn wait(&self) -> Result<(), watch::error::RecvError> {
        let mut rx = self.done_tx.subscribe();
        if *rx.borrow() {
            return Ok(())
        }
        while !*rx.borrow_and_update() {
            rx.changed().await?;
        }
        Ok(())
    }
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        let (done_tx, _) = watch::channel(false);
        let done_tx = Arc::new(done_tx);
        Self {
            requested: AtomicBool::new(false),
            completed: AtomicBool::new(false),
            waker: AtomicWaker::new(),
            done_tx,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn late_waiter_returns_immediately() {
        let signal = ShutdownSignal::new();
        signal.request();
        signal.complete();
        assert!(signal.is_requested());
        assert!(signal.is_completed());
        tokio::time::timeout(std::time::Duration::from_secs(1), signal.wait())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn request_is_idempotent() {
        let signal = ShutdownSignal::new();
        signal.request();
        signal.request();
        assert!(signal.is_requested());
        assert!(!signal.is_completed());
    }
}
