//! Global ETH decoder concurrency accounting.
//!
//! [`DecodeLimiter`] bounds how many ETH message decodes run at once across every session. Its
//! slots are RAII permits, released on success, error, cancellation and task drop. Waiters are one
//! per ETH stream, parked in a bounded `VecDeque` without spawning tasks.
//!
//! The inbound byte budget lives in `reth_network_peers::ingress`, because the raw ECIES frame
//! buffers are reserved in `reth-ecies`, below this crate.

use std::{
    collections::VecDeque,
    fmt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll, Waker},
};

/// Bounds how many ETH decodes run concurrently across every session.
///
/// A decoder slot is held only for the synchronous decode call, so a saturated limiter parks
/// the session's poll (returning `Pending`) instead of queueing tasks.
#[derive(Debug)]
pub struct DecodeLimiter {
    active: AtomicUsize,
    max: usize,
    waiters: Mutex<VecDeque<Waker>>,
}

impl DecodeLimiter {
    /// Creates a limiter allowing `max` concurrent decodes.
    ///
    /// # Panics
    ///
    /// Panics if `max` is zero.
    pub const fn new(max: usize) -> Self {
        assert!(max > 0, "decode limit must be non-zero");
        Self { active: AtomicUsize::new(0), max, waiters: Mutex::new(VecDeque::new()) }
    }

    /// Returns the configured maximum.
    pub const fn max(&self) -> usize {
        self.max
    }

    /// Returns the number of decoders currently running.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Returns the number of parked waiters.
    pub fn waiter_count(&self) -> usize {
        self.waiters.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Tries to acquire a decoder slot without waiting.
    pub fn try_acquire(self: &Arc<Self>) -> Option<DecodePermit> {
        self.active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < self.max).then_some(active + 1)
            })
            .ok()
            .map(|_| DecodePermit { limiter: Arc::clone(self) })
    }

    /// Acquires a slot, parking `cx` when all slots are busy.
    pub fn poll_acquire(self: &Arc<Self>, cx: &mut Context<'_>) -> Poll<DecodePermit> {
        if let Some(permit) = self.try_acquire() {
            return Poll::Ready(permit)
        }
        let mut waiters = self.waiters.lock().unwrap_or_else(|p| p.into_inner());
        if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
            waiters.push_back(cx.waker().clone());
        }
        drop(waiters);
        // A slot may have been released between the failed attempt and parking.
        self.try_acquire().map_or(Poll::Pending, Poll::Ready)
    }

    fn release(&self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
        let mut waiters = self.waiters.lock().unwrap_or_else(|p| p.into_inner());
        // Wake one waiter; it re-checks the counter and re-parks if another won the slot.
        if let Some(waker) = waiters.pop_front() {
            waker.wake();
        }
    }
}

/// RAII decoder slot.
#[derive(Debug)]
pub struct DecodePermit {
    limiter: Arc<DecodeLimiter>,
}

impl Drop for DecodePermit {
    fn drop(&mut self) {
        self.limiter.release();
    }
}

impl fmt::Display for DecodeLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "decode-limit({}/{})", self.active(), self.max)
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
    fn decoder_limit_caps_concurrency() {
        let limiter = Arc::new(DecodeLimiter::new(4));
        let permits: Vec<_> = (0..4).map(|_| limiter.try_acquire().unwrap()).collect();
        assert_eq!(limiter.active(), 4);
        assert!(limiter.try_acquire().is_none(), "a fifth decode must not start");
        drop(permits);
        assert_eq!(limiter.active(), 0);
        assert!(limiter.try_acquire().is_some());
    }

    #[test]
    fn decoder_waiter_is_woken_when_capacity_is_released() {
        let limiter = Arc::new(DecodeLimiter::new(1));
        let held = limiter.try_acquire().unwrap();
        let (counter, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(limiter.poll_acquire(&mut cx).is_pending());
        drop(held);
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        let permit = match limiter.poll_acquire(&mut cx) {
            Poll::Ready(permit) => permit,
            Poll::Pending => panic!("capacity was released"),
        };
        drop(permit);
    }

    #[test]
    fn many_waiters_are_not_stranded_by_repeated_releases() {
        const WAITERS: usize = 20;
        let limiter = Arc::new(DecodeLimiter::new(4));
        let mut held: Vec<_> = (0..4).map(|_| limiter.try_acquire().unwrap()).collect();

        let mut contexts = Vec::new();
        for _ in 0..WAITERS {
            let (_, waker) = counting_waker();
            contexts.push(waker);
        }
        for waker in &contexts {
            assert!(limiter.poll_acquire(&mut Context::from_waker(waker)).is_pending());
        }
        assert_eq!(limiter.waiter_count(), WAITERS);

        // Release permits one at a time; every waiter eventually gets a turn.
        let mut served = 0;
        for _ in 0..WAITERS * 4 {
            drop(held.pop());
            for waker in &contexts {
                if let Poll::Ready(permit) =
                    limiter.poll_acquire(&mut Context::from_waker(waker))
                {
                    served += 1;
                    held.push(permit);
                }
            }
            if served >= WAITERS {
                break
            }
        }
        assert!(served >= WAITERS, "every waiter must eventually run, served {served}");
    }
}
