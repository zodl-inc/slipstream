// Copyright © 2026 Znewco, Inc. (d/b/a Zcash Open Development Lab)
// SPDX-License-Identifier: AGPL-3.0-only
//
// This file is part of ZODL Slipstream.
//
// ZODL Slipstream is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License,
// version 3 only, as published by the Free Software Foundation.
//
// ZODL Slipstream is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
// Affero General Public License for more details.
//
// Commercial licensing: see COMMERCIAL-LICENSE.md.

//! The broadcast guard: keeps the deferred enhancement from fetching the wallet's own
//! transactions while the host broadcasts one.
//!
//! With Tor on, the session fetches the details of the wallet's own transactions by txid
//! (`GetTransaction`) AFTER it has reported a pass complete
//! (`EngineConfig::defer_display_enhancement`). A host that refuses a broadcast only while the
//! state is `Syncing` can then send a new transaction while those fetches run. Both go to the
//! same server, over separate circuits, but their timing lets the server link the new
//! transaction to the history of the wallet that fetched them. The host takes a
//! [`BroadcastGuard`] ([`crate::Progress::broadcast_guard`], or a [`BroadcastGuardWaiter`] for
//! hosts that cannot await) before it broadcasts, checks the sync state once the guard is
//! ready, and keeps the guard until the broadcast has returned:
//!
//! - Taking one waits until a deferred enhancement run in progress has ended. A run stops at
//!   its next safe point, after the slice in flight or the tip probe after it, and leaves the
//!   rest queued.
//! - While any guard is held, no new deferred enhancement run starts. A pass that would start
//!   one leaves the work queued, and the sync passes themselves are never held.
//! - When the last guard is dropped, the queued work resumes, no sooner than
//!   [`DEFERRED_RESUME_DELAY`] after the release, so that it does not start right next to the
//!   broadcast.
//!
//! With Tor off nothing is deferred, so taking a guard returns at once and changes nothing.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// How long after the last [`BroadcastGuard`] is dropped the deferred enhancement may start
/// again: long enough that its first fetches do not follow the broadcast directly.
pub const DEFERRED_RESUME_DELAY: Duration = Duration::from_secs(5);

/// What the gate knows, under one lock so that taking a guard and starting a run never race.
#[derive(Debug, Default)]
struct GateState {
    /// Guards alive, counting the ones still waiting for a run to end.
    guards: usize,
    /// A deferred enhancement run is in progress ([`DeferredRunTicket`]).
    running: bool,
    /// When the last guard was dropped.
    released_at: Option<Instant>,
}

/// The shared state behind [`BroadcastGuard`]: one per [`crate::Progress`], so the host's
/// handle and the session that handle runs share it.
#[derive(Debug, Default)]
pub(crate) struct BroadcastGate {
    state: Mutex<GateState>,
    /// Woken when a run ends or a guard is dropped; every waiter checks its own condition.
    changed: Notify,
}

#[cfg_attr(not(feature = "zcash_client_sqlite"), allow(dead_code))]
impl BroadcastGate {
    fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Waits until `done` holds, rechecking it whenever the gate changes.
    async fn wait_until(&self, done: impl Fn(&GateState) -> bool) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the check, so a change between the check and the await is
            // not missed.
            changed.as_mut().enable();
            if done(&self.lock()) {
                return;
            }
            changed.await;
        }
    }

    /// Counts a guard at once (the call, not the first poll, holds back new runs), then waits
    /// for a run in progress to end. A future dropped before it is ready releases its guard.
    pub(crate) fn acquire(
        self: &Arc<Self>,
    ) -> impl Future<Output = BroadcastGuard> + Send + 'static {
        self.lock().guards += 1;
        let guard = BroadcastGuard {
            gate: Arc::clone(self),
        };
        async move {
            guard.gate.wait_until(|state| !state.running).await;
            guard
        }
    }

    /// Whether a guard is held: a run in progress stops at its next safe point.
    pub(crate) fn held(&self) -> bool {
        self.lock().guards > 0
    }

    /// Returns once no guard is held.
    pub(crate) async fn released(&self) {
        self.wait_until(|state| state.guards == 0).await;
    }

    /// Starts a deferred enhancement run: `None` while a guard is held (the work stays
    /// queued), else the ticket that marks the run in progress until it is dropped. Within
    /// [`DEFERRED_RESUME_DELAY`] of the last release it first waits out the rest of the delay.
    pub(crate) async fn begin_deferred_run(self: &Arc<Self>) -> Option<DeferredRunTicket> {
        loop {
            let until = {
                let mut state = self.lock();
                if state.guards > 0 {
                    return None;
                }
                match state
                    .released_at
                    .map(|at| at + DEFERRED_RESUME_DELAY)
                    .filter(|until| *until > Instant::now())
                {
                    Some(until) => until,
                    None => {
                        state.running = true;
                        return Some(DeferredRunTicket {
                            gate: Arc::clone(self),
                        });
                    }
                }
            };
            tokio::time::sleep_until(until).await;
        }
    }
}

/// Held by the host while it broadcasts a transaction: see the [module docs](self). Taken with
/// [`crate::Progress::broadcast_guard`] or `ffi_handle::SlipstreamHandle::broadcast_guard`;
/// dropping it releases it. Guards are counted, so several may be held at once; the deferred
/// work resumes after the last one is dropped. A guard never holds back a sync pass, a stop or
/// a shutdown: it only keeps the deferred enhancement from starting.
#[must_use = "the guard protects the broadcast only while it is held"]
#[derive(Debug)]
pub struct BroadcastGuard {
    gate: Arc<BroadcastGate>,
}

impl Drop for BroadcastGuard {
    fn drop(&mut self) {
        {
            let mut state = self.gate.lock();
            state.guards = state.guards.saturating_sub(1);
            if state.guards == 0 {
                state.released_at = Some(Instant::now());
            }
        }
        self.gate.changed.notify_waiters();
    }
}

/// A [`BroadcastGuard`] that is already counted but may not be ready yet, for hosts that cannot
/// await: `ffi_handle::SlipstreamHandle::broadcast_guard_waiter` returns one at once, and
/// [`Self::wait`] blocks the calling thread until the guard is ready. Only the first call needs
/// the handle, so a host that serializes its handle calls can still stop the session or read a
/// snapshot while another thread waits; a stop ends the wait, as it ends the run. Dropping the
/// waiter before it is ready releases the guard.
#[must_use = "the guard counts from the waiter; drop it to release"]
pub struct BroadcastGuardWaiter {
    acquire: std::pin::Pin<Box<dyn Future<Output = BroadcastGuard> + Send>>,
    runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for BroadcastGuardWaiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BroadcastGuardWaiter")
            .finish_non_exhaustive()
    }
}

impl BroadcastGuardWaiter {
    /// Wraps the future of [`crate::Progress::broadcast_guard`], to be waited for on `runtime`.
    pub fn new(
        acquire: impl Future<Output = BroadcastGuard> + Send + 'static,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            acquire: Box::pin(acquire),
            runtime,
        }
    }

    /// Blocks the calling thread until the guard is ready: at most until the deferred
    /// enhancement slice in flight, or the tip probe after it, has ended, or the session is
    /// stopped. Call it from a host thread, never from a task on a runtime.
    pub fn wait(self) -> BroadcastGuard {
        self.runtime.block_on(self.acquire)
    }
}

/// Marks a deferred enhancement run in progress; dropped when the run ends, including when the
/// session is aborted in the middle of it, so a waiting guard is never left waiting.
#[cfg_attr(not(feature = "zcash_client_sqlite"), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct DeferredRunTicket {
    gate: Arc<BroadcastGate>,
}

impl Drop for DeferredRunTicket {
    fn drop(&mut self) {
        self.gate.lock().running = false;
        self.gate.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Poll;

    /// Polls `fut` once.
    fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        let waker = std::task::Waker::noop();
        std::pin::Pin::new(fut).poll(&mut std::task::Context::from_waker(waker))
    }

    #[tokio::test]
    async fn a_guard_without_a_run_is_ready_at_once() {
        let gate = Arc::new(BroadcastGate::default());
        let mut acquire = Box::pin(gate.acquire());
        assert!(matches!(poll_once(&mut acquire), Poll::Ready(_)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_guard_waits_for_the_run_in_progress() {
        let gate = Arc::new(BroadcastGate::default());
        let run = gate
            .begin_deferred_run()
            .await
            .expect("no guard: the run starts");
        let mut acquire = Box::pin(gate.acquire());
        assert!(
            poll_once(&mut acquire).is_pending(),
            "the run is in progress"
        );
        assert!(
            gate.held(),
            "the waiting guard already stops the run at its next safe point"
        );
        drop(run);
        let _guard = acquire.await;
        assert!(gate.held());
    }

    #[tokio::test(start_paused = true)]
    async fn no_run_starts_while_held_and_the_work_resumes_after_the_delay() {
        let gate = Arc::new(BroadcastGate::default());
        let guard = gate.acquire().await;
        assert!(
            gate.begin_deferred_run().await.is_none(),
            "held: the work stays queued"
        );
        drop(guard);
        let released = Instant::now();
        let run = gate
            .begin_deferred_run()
            .await
            .expect("released: the run starts");
        assert!(
            released.elapsed() >= DEFERRED_RESUME_DELAY,
            "not next to the broadcast"
        );
        drop(run);
        // Once the delay has passed, a run starts at once.
        let later = Instant::now();
        drop(gate.begin_deferred_run().await.expect("starts"));
        assert_eq!(later.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn guards_are_counted() {
        let gate = Arc::new(BroadcastGate::default());
        let first = gate.acquire().await;
        let second = gate.acquire().await;
        drop(first);
        assert!(gate.held(), "one guard is still held");
        assert!(gate.begin_deferred_run().await.is_none());
        let mut released = Box::pin(gate.released());
        assert!(poll_once(&mut released).is_pending());
        drop(second);
        released.await;
        assert!(!gate.held());
        assert!(gate.begin_deferred_run().await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_guard_taken_during_the_resume_delay_keeps_the_work_queued() {
        let gate = Arc::new(BroadcastGate::default());
        drop(gate.acquire().await);
        let gate2 = Arc::clone(&gate);
        let run = tokio::spawn(async move { gate2.begin_deferred_run().await.is_some() });
        tokio::time::sleep(DEFERRED_RESUME_DELAY / 2).await;
        let _guard = gate.acquire().await;
        assert!(
            !run.await.expect("joined"),
            "the new guard wins over the delayed run"
        );
    }

    /// The waiter counts the guard at once; its blocking wait ends when the run does, on a
    /// thread of its own, and dropping a waiter releases its guard.
    #[test]
    fn a_waiter_counts_at_once_and_waits_on_its_own_thread() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("runtime");
        let gate = Arc::new(BroadcastGate::default());
        let run = runtime.block_on(gate.begin_deferred_run()).expect("starts");
        let waiter = BroadcastGuardWaiter::new(gate.acquire(), runtime.handle().clone());
        assert!(gate.held(), "counted before the wait");
        let waiting = std::thread::spawn(move || waiter.wait());
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiting.is_finished(), "the run is in progress");
        drop(run);
        let guard = waiting.join().expect("joined");
        assert!(gate.held());
        drop(guard);
        drop(BroadcastGuardWaiter::new(
            gate.acquire(),
            runtime.handle().clone(),
        ));
        assert!(!gate.held(), "a dropped waiter holds nothing back");
    }

    #[tokio::test]
    async fn a_dropped_acquire_releases_its_guard() {
        let gate = Arc::new(BroadcastGate::default());
        let run = gate.begin_deferred_run().await.expect("starts");
        let acquire = gate.acquire();
        assert!(gate.held());
        drop(acquire);
        assert!(!gate.held(), "a cancelled acquire holds nothing back");
        drop(run);
    }
}
