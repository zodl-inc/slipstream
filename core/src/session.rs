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

//! Engine-owned sync **session orchestration** — the full sync lifecycle around the
//! per-pass engine (`engine::sync_once`).
//!
//! This is the single entry point a host calls to run a complete, privacy-correct sync:
//! resilient Tor bootstrap → resilient initial pass (T8.7) → tip-following loop with mempool
//! monitoring. It encodes the privacy + resilience POLICY (jitter-vs-fingerprint, never fall
//! back to direct on Tor failure, isolated circuits for metadata, never surface a transient
//! error to a foreground wallet, mempool-non-fatal) so that EVERY host (iOS/Android FFI, CLI,
//! zingo, zallet) gets it right by calling one function instead of re-deriving the loop.
//!
//! Lifted verbatim from the FFI `sync_body` (rust/src/lib.rs) — behaviour is unchanged; only
//! the location moved (into the crate that already owns the state/event/handle types).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::consensus::BlockHeight;

use crate::config::EngineConfig;
use crate::connector::TorConn;
use crate::engine::{SyncOutcome, probe_tip, should_resync, sync_once, wall_clock_utc};
use crate::error::SlipstreamError;
use crate::events::Progress;
#[cfg(test)]
use crate::ffi_handle::EVENT_RING_CAP;
use crate::ffi_handle::{FfiSlipstreamEvent, SyncState};

/// Per-session configuration: the per-pass engine config + accounts to bootstrap + optional Tor.
#[derive(Clone)]
pub struct SessionConfig {
    /// Per-pass engine config (network, db, endpoint, budgets, sparse, write-behind, gpu).
    pub engine: EngineConfig,
    /// Accounts to bootstrap on the initial pass — each `(ufvk, birthday)` is imported if the
    /// wallet does not already track it. Empty = nothing to import (a wallet a host already
    /// provisioned). Follow passes are always keyless regardless.
    pub accounts: Vec<(UnifiedFullViewingKey, BlockHeight)>,
    /// `Some` routes metadata over isolated Tor circuits (bulk stays direct); `None` = all direct.
    pub tor: Option<TorSessionConfig>,
}

// `UnifiedFullViewingKey` is deliberately not `Debug` (key material must not land in logs),
// so `SessionConfig` cannot derive it. Redact the keys, surfacing only the account count and
// birthdays — the operationally useful part without leaking a viewing key.
impl std::fmt::Debug for SessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let birthdays: Vec<u32> = self.accounts.iter().map(|(_, h)| u32::from(*h)).collect();
        f.debug_struct("SessionConfig")
            .field("engine", &self.engine)
            .field(
                "accounts",
                &format_args!(
                    "<{} ufvk(s) redacted; birthdays {birthdays:?}>",
                    self.accounts.len()
                ),
            )
            .field("tor", &self.tor)
            .finish()
    }
}

/// Tor session policy. The HOST decides `dangerously_trust_everyone` (true on sandboxed app dirs:
/// iOS, Android) — this keeps the engine host-agnostic (no `cfg!(target_os = ...)` in core).
#[derive(Clone, Debug)]
pub struct TorSessionConfig {
    pub dir: std::path::PathBuf,
    pub dangerously_trust_everyone: bool,
}

// ── T8.1 follow-mode cadence (jittered probe interval) ───────────────────────
//
// A FIXED poll cadence is a correlatable timing fingerprint across users/sessions — passive
// network observers can detect a wallet's sync rhythm. Jitter in [FOLLOW_POLL_MIN_SECS,
// FOLLOW_POLL_MAX_SECS] breaks this (uniform random per cycle, independent across handles),
// matching the old-SDK's `random(in: 10...30)` (CompactBlockProcessor.swift:74-76).

/// Minimum follow-probe sleep (inclusive). Matches the old-SDK jitter floor.
pub(crate) const FOLLOW_POLL_MIN_SECS: u64 = 10;

/// Maximum follow-probe sleep (inclusive). Matches the old-SDK jitter ceiling.
pub(crate) const FOLLOW_POLL_MAX_SECS: u64 = 30;

/// Consecutive follow-iteration failures after which the follow loop logs an ESCALATED warning
/// (likely a connectivity problem). T8.7: a follow-phase failure NEVER surfaces
/// `SyncState::Error` — the wallet keeps its data at `last_tip` and keeps retrying; only the
/// INITIAL sync's non-transient errors (and panics, via the supervisor) surface Error.
pub(crate) const FOLLOW_FAILURE_CAP: u32 = 8;

/// Consecutive failed follow iterations (tip probe or catch-up pass) after which the follow loop
/// reports Idle (Disconnected) instead of Done (synced). Without it a wallet that lost its server
/// after the initial pass showed "synced" forever with a frozen tip. Every probe already retries
/// its connect internally (~31s direct, up to 45s over Tor), so one failure is a real miss, not a
/// packet blip — but a single miss can still be one bad server response, so the first failure
/// keeps Done and the second declares the outage. Until then each failing iteration runs a mempool
/// connect ladder, a 10–30s jitter sleep and a probe connect ladder, so a real outage shows
/// Disconnected after about 2.5–3 min when connects fail fast (no route), about 3.5–4 min over
/// Tor (3 × 15s circuit attempts per connect), and up to about 7 min when a direct connect is
/// blackholed (6 × 10s connect timeouts plus backoff) — plus up to `MEMPOOL_SESSION_IDLE` if the
/// outage starts inside a live mempool session. While declared, the mempool session is skipped,
/// so recovery shows Done within one jitter sleep and probe.
pub(crate) const FOLLOW_OFFLINE_AFTER: u32 = 2;

/// How often an attempt running after a transient failure checks whether it reached the server
/// again (see `report_attempt`). Polling a counter keeps `Progress` free of wakeup plumbing; one
/// second is below the host's 2s snapshot poll, so the flip back to Syncing is never visibly late.
const RECONNECT_POLL: Duration = Duration::from_secs(1);

/// Consecutive mempool-session failures tolerated before mempool monitoring is disabled for THIS
/// handle (T8.2). Mempool is a non-fatal convenience layer on top of following: a persistently
/// failing stream must NOT kill the follow loop — the handle drops back to plain tip-polling and
/// the user still syncs (Deviation D6). Lower than `FOLLOW_FAILURE_CAP` because, unlike tip
/// probes, losing mempool degrades nothing essential.
pub(crate) const MEMPOOL_FAILURE_CAP: u32 = 5;

/// Maximum number of ADDITIONAL `sync_once` calls after the first failure (T6.8-H2 Fix B).
/// Total attempts = `PASS_RETRY_MAX + 1` = 3.
pub(crate) const PASS_RETRY_MAX: u32 = 2;

/// Capped exponential backoff for the resilient initial-sync retry loop (T8.7). A foreground
/// wallet must NOT surface a hard sync error for a transient network blip — the runner retries
/// with this backoff (showing Disconnected) instead of Error-ing. attempt 1→3s, 2→6s, 3→12s,
/// 4→24s, ≥5→30s (capped). Pure + unit-tested.
pub(crate) fn sync_retry_backoff(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(4);
    Duration::from_secs((3u64 << shift).min(30))
}

/// Maps a uniform random sample in [0, 1) to a probe sleep duration in
/// [`FOLLOW_POLL_MIN_SECS`, `FOLLOW_POLL_MAX_SECS`] (inclusive on both ends).
///
/// Pure and unit-testable: callers supply the sample (drawn from `rand::random::<f64>()` in the
/// hot path) so tests can pin boundary values without real randomness.
pub(crate) fn follow_poll_jitter(rng_sample: f64) -> Duration {
    // span = MAX - MIN + 1 = 21 (number of distinct integer seconds available)
    let span = (FOLLOW_POLL_MAX_SECS - FOLLOW_POLL_MIN_SECS + 1) as f64;
    // Map [0,1) → [0, span) → floor → [0, span-1] as u64, then add MIN.
    let offset = (rng_sample * span) as u64;
    // Clamp defensively (rng_sample == 1.0 is theoretically impossible for a well-formed f64
    // uniform [0,1) generator but guard against edge cases).
    let secs = FOLLOW_POLL_MIN_SECS + offset.min(FOLLOW_POLL_MAX_SECS - FOLLOW_POLL_MIN_SECS);
    Duration::from_secs(secs)
}

/// Sleep durations between pass-level retries.
/// Attempt 1 (first retry): 5 s — short enough to recover quickly from a brief stall.
/// Attempt 2+ (second retry): 15 s — longer back-off for a genuinely wedged server.
pub(crate) fn pass_retry_sleep(attempt: u32) -> Duration {
    match attempt {
        1 => Duration::from_secs(5),
        _ => Duration::from_secs(15),
    }
}

/// [B4-16] Backoff before REVIVING a session whose initial pass failed NON-transiently.
/// A dead session used to be the outcome — `run_session` returned and nothing engine- or
/// host-side ever restarted it, so one wallet-class error (e.g. an account deleted while a
/// range was in flight) bricked sync until the app was relaunched. The session now stays
/// alive: it surfaces `Error` + the tag-4 event truthfully (hosts still see every failure),
/// waits this long, and runs a fresh pass — which re-derives EVERYTHING from the committed
/// DB (façade seed, suggest round, keys), so one-shot causes self-heal on the first
/// revival. Slower than the transient ladder because a non-transient failure usually needs
/// state to change; hammering cannot help, staying dead is worse. 15s → 30s → 60s → 120s
/// → 300s (capped).
pub(crate) fn wedge_revival_backoff(attempt: u32) -> Duration {
    match attempt {
        1 => Duration::from_secs(15),
        2 => Duration::from_secs(30),
        3 => Duration::from_secs(60),
        4 => Duration::from_secs(120),
        _ => Duration::from_secs(300),
    }
}

/// Returns the sleep duration to wait before retry `attempt` (1-based), or `None` if the error is
/// non-transient or all retries are exhausted. Extracted as a pure function so unit tests can
/// exercise the decision logic without running a full sync (T6.8-H2 test requirement).
pub(crate) fn should_retry(err: &SlipstreamError, attempt: u32) -> Option<Duration> {
    if err.is_transient() && attempt <= PASS_RETRY_MAX {
        Some(pass_retry_sleep(attempt))
    } else {
        None
    }
}

/// Run `sync_once` with the T6.8-H2 bounded retry ladder and return the first successful
/// `SyncOutcome` or the last error.
///
/// With `reporter = None` (follow catch-up passes) `SyncState` is NOT modified — the caller
/// sets Syncing before calling and transitions on the result. With `Some` (the initial pass)
/// each attempt runs under [`report_attempt`] and a transient failure of an attempt that never
/// reached the server reports Idle before the retry sleep, so a host shows Disconnected while the
/// server is unreachable instead of Syncing.
/// A non-transient failure leaves the state alone for the caller (Error path unchanged).
/// SyncStarted is NOT emitted here — it is the caller's responsibility (emitted once per session).
pub(crate) async fn run_pass_with_retry(
    cfg: &EngineConfig,
    accounts: &[(UnifiedFullViewingKey, BlockHeight)],
    progress: &Arc<Progress>,
    tor: Option<&TorConn>,
    reporter: Option<&SessionReporter>,
) -> Result<SyncOutcome, SlipstreamError> {
    let outcome = retry_pass(progress, reporter, || {
        sync_once(cfg, accounts, Some(progress.clone()), tor)
    })
    .await?;
    // The engine returns a bare result; the orchestration layer owns presentation — emit the
    // per-pass tracing summary here (covers the production/FFI initial pass and every
    // follow-loop catch-up pass).
    crate::report::log_pass_summary(&outcome, cfg);
    Ok(outcome)
}

/// The retry ladder of [`run_pass_with_retry`], generic over the pass attempt so the state
/// reporting is unit-testable without a server.
async fn retry_pass<T, F, Fut>(
    progress: &Progress,
    reporter: Option<&SessionReporter>,
    mut pass: F,
) -> Result<T, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, SlipstreamError>>,
{
    let mut attempt: u32 = 0;
    loop {
        let tip_refreshes = progress.tip_refreshes();
        let result = match reporter {
            Some(r) => report_attempt(r, pass()).await,
            None => pass().await,
        };
        match result {
            Ok(outcome) => return Ok(outcome),
            Err(err) => {
                // An attempt that refreshed the tip reached the server: a later blip keeps
                // Syncing through the retry sleep instead of flickering Disconnected.
                let reached_server = progress.tip_refreshes() != tip_refreshes;
                // A failed attempt that did not give up its download ends every
                // download-failure run (see `Progress::note_attempt_failed`).
                progress.note_attempt_failed();
                attempt += 1;
                match should_retry(&err, attempt) {
                    Some(sleep_dur) => {
                        tracing::warn!(
                            %err,
                            attempt,
                            sleep_secs = sleep_dur.as_secs(),
                            "slipstream sync failed (transient) — retrying pass"
                        );
                        if let Some(r) = reporter.filter(|_| !reached_server) {
                            r.set_state(SyncState::Idle);
                        }
                        tokio::time::sleep(sleep_dur).await;
                    }
                    None => return Err(err),
                }
            }
        }
    }
}

/// Runs one initial-pass attempt under the reported state. While the server is reachable (state
/// not Idle) the attempt reports Syncing. After a transient failure left the state Idle, the
/// attempt keeps reporting Idle until it refreshes the chain tip — the engine's first proof that
/// it reached the server (`Progress::note_tip_refreshed`) — and only then reports Syncing. A
/// blackholed connect retries for minutes, so flipping to Syncing at the attempt start would hide
/// the outage behind Syncing for almost all of it.
async fn report_attempt<T>(
    reporter: &SessionReporter,
    attempt: impl std::future::Future<Output = T>,
) -> T {
    if reporter.state() != SyncState::Idle {
        reporter.set_state(SyncState::Syncing);
        return attempt.await;
    }
    let tip_refreshes = reporter.progress.tip_refreshes();
    tokio::pin!(attempt);
    loop {
        tokio::select! {
            out = &mut attempt => return out,
            () = tokio::time::sleep(RECONNECT_POLL) => {
                if reporter.progress.tip_refreshes() != tip_refreshes {
                    reporter.set_state(SyncState::Syncing);
                    return attempt.await;
                }
            }
        }
    }
}

/// Retries Tor bootstrap until it succeeds, reporting Idle (Disconnected) while it retries.
/// Never falls back to direct. Each attempt is bounded by `connector::TOR_BOOTSTRAP_TIMEOUT`, so
/// even the first attempt reports Syncing for at most that long; no separate grace period, as the
/// deadline already bounds it and an earlier flip would need a concurrent state watcher.
/// Generic over the bootstrap so the loop is unit-testable without Tor.
async fn bootstrap_tor<T, F, Fut>(reporter: &SessionReporter, mut bootstrap: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, SlipstreamError>>,
{
    let mut boot_failures: u32 = 0;
    loop {
        match bootstrap().await {
            Ok(tc) => {
                tracing::info!("slipstream Tor bootstrapped (engine-owned isolated circuits)");
                return tc;
            }
            Err(err) => {
                boot_failures += 1;
                let backoff = sync_retry_backoff(boot_failures);
                tracing::warn!(
                    %err,
                    boot_failures,
                    backoff_secs = backoff.as_secs(),
                    "Tor bootstrap failed (transient) — retrying; NOT falling back to direct"
                );
                reporter.set_state(SyncState::Idle);
                tokio::time::sleep(backoff).await;
            }
        }
    }
}

/// Follow-phase connectivity verdict: counts failed follow iterations in a row and maps the count
/// to the state reported between passes (Done, or Idle from [`FOLLOW_OFFLINE_AFTER`] failures on).
#[derive(Default)]
struct FollowHealth {
    failures: u32,
}

impl FollowHealth {
    /// A tip probe or catch-up pass failed; returns the state to report.
    fn failed(&mut self) -> SyncState {
        self.failures += 1;
        if self.offline() {
            SyncState::Idle
        } else {
            SyncState::Done
        }
    }

    /// Whether the outage is declared (the follow loop then skips the mempool session).
    fn offline(&self) -> bool {
        self.failures >= FOLLOW_OFFLINE_AFTER
    }

    /// The wallet reached the server tip (unchanged tip or completed catch-up); resets the count.
    fn recovered(&mut self) -> SyncState {
        self.failures = 0;
        SyncState::Done
    }
}

/// The reporting sink: the host's shared progress/state/event handles — the EXACT types the FFI
/// handle (`ffi_handle::SlipstreamHandle`) already owns. Hosts read them via the existing
/// poll-based `snapshot()`/drain model, the easiest shape for both iOS and Android JNI (no FFI
/// callbacks across a language boundary). `run_session` writes through this.
#[derive(Clone)]
pub struct SessionReporter {
    pub progress: Arc<Progress>,
    pub state: Arc<Mutex<SyncState>>,
    pub events: Arc<Mutex<Vec<FfiSlipstreamEvent>>>,
}

impl SessionReporter {
    /// Write the sync state (poison-tolerant — a panicked holder must not wedge the session).
    pub fn set_state(&self, s: SyncState) {
        *self.state.lock().unwrap_or_else(|p| p.into_inner()) = s;
    }

    /// Read the sync state (poison-tolerant, like [`Self::set_state`]).
    pub fn state(&self) -> SyncState {
        *self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Push one event onto the bounded ring. v2 ([audit ENG-4]): overflow evicts the oldest
    /// DROPPABLE event (started/progress) first — done/error/found-transactions survive — and
    /// every eviction is logged. Policy lives in `ffi_handle::push_event_bounded` (shared with
    /// the panic supervisor's push).
    pub fn push_event(&self, e: FfiSlipstreamEvent) {
        let mut ring = self.events.lock().unwrap_or_else(|p| p.into_inner());
        crate::ffi_handle::push_event_bounded(&mut ring, e);
    }
}

/// Run a full sync session: resilient Tor bootstrap (never falls back to direct) → resilient
/// initial pass (T8.7, with [B4-16] non-transient revival) → tip-following loop with mempool
/// monitoring, until the future is dropped or aborted by the host (via the `AbortHandle`
/// returned by `ffi_handle::spawn_supervised`).
///
/// NEVER returns. A non-transient initial-pass error surfaces `Error` + the tag-4 event to the
/// reporter (exactly the pre-revival behaviour — hosts still see every failure), then the
/// session REVIVES with a capped backoff (`wedge_revival_backoff`) instead of dying: before
/// [B4-16] `run_session` returned here and nothing engine- or host-side ever restarted the
/// task, so one wallet-class error bricked sync until app relaunch. Panics are still converted
/// to `Error` by the supervisor and are NOT revived (a deterministic panic loop is worse than a
/// dead pass — panics are bugs to fix, not weather to ride out).
pub async fn run_session(
    config: SessionConfig,
    reporter: SessionReporter,
    pass_lock: Arc<tokio::sync::Mutex<()>>,
) {
    // ── Serialize overlapping passes on this handle (Keystone restore race, 2026-06-30) ───────
    // Hold the pass lock for the WHOLE session — this is the OUTERMOST local. On a
    // start()-while-running restart the host aborts the previous task (lib.rs
    // `zcashlc_slipstream_start`), but tokio's `abort()` is ASYNCHRONOUS: the old pass keeps
    // running until its next await. Acquiring here makes this new pass wait until the aborted old
    // pass has unwound and dropped its guard; because guards drop in reverse acquisition order, the
    // old pass's `WalletSession` (and its `data.db` connection) is already closed by then — so the
    // two passes never touch `data.db` concurrently. Without this, `importAccount`'s restart raced
    // two passes on one DB → panic → `SyncState::Error(2)` (the `rustSlipstreamSyncFailed` dialog a
    // Keystone restore hit). The host always abort()s the old task before spawning the new one, so
    // the old holder is guaranteed to release — no deadlock. A tokio `Mutex` is not poisoned by a
    // panic/cancel, so even a panicking old pass frees the lock cleanly.
    let _pass_guard = pass_lock.lock().await;

    // A new session gets a fresh block-download failure count: a host start or restart is a
    // new attempt (see `Progress::begin_session`).
    reporter.progress.begin_session();

    // A host stop() leaves the state Idle; a (re)started session is syncing until it learns
    // otherwise, so a healthy Tor bootstrap never shows Disconnected.
    reporter.set_state(SyncState::Syncing);

    // Notify SyncStarted (tag=1) — emitted exactly ONCE, before any retry or follow pass.
    reporter.push_event(FfiSlipstreamEvent { tag: 1, value: 0 });

    // ── Engine-owned Tor bootstrap ───────────────────────────────────────────
    // When Tor is enabled, bootstrap an arti client on THIS tokio runtime (Client::create binds
    // to PreferredRuntime::current(), so no block_on / no cross-runtime). Bootstrapping is
    // RESILIENT: a transient failure or a timed-out attempt shows Disconnected and retries
    // forever — we NEVER fall back to direct, because Tor was explicitly requested and a direct
    // fallback would silently de-anonymise the sync. Once up, the client is held for the whole
    // session (initial pass + follow loop); metadata calls get isolated circuits, bulk fetch
    // stays direct (per-call policy in connector.rs).
    let tor_conn: Option<TorConn> = match config.tor {
        None => None,
        Some(ref t) => Some(
            bootstrap_tor(&reporter, || {
                TorConn::bootstrap(&t.dir, t.dangerously_trust_everyone)
            })
            .await,
        ),
    };

    // ── Initial pass: RESILIENT retry loop (T8.7) ────────────────────────────
    // A foreground wallet must NEVER surface a hard sync error for a recoverable
    // (transient/transport) failure. On a transient error we retry with a capped backoff,
    // surfacing Disconnected (Swift maps state 0 → .disconnected) from the first transient
    // failure until an attempt reaches the server again (`report_attempt`); a NON-transient
    // error (config/logic) surfaces Error and then REVIVES with the [B4-16] capped backoff.
    // Panics → the supervisor → Error(2), NOT revived.
    let mut initial_failures: u32 = 0;
    let mut revivals: u32 = 0;
    reporter.set_state(SyncState::Syncing);
    let outcome = loop {
        match run_pass_with_retry(
            &config.engine,
            &config.accounts,
            &reporter.progress,
            tor_conn.as_ref(),
            Some(&reporter),
        )
        .await
        {
            Ok(outcome) => break outcome,
            Err(err) if err.is_transient() => {
                initial_failures += 1;
                let backoff = sync_retry_backoff(initial_failures);
                tracing::warn!(
                    %err,
                    initial_failures,
                    backoff_secs = backoff.as_secs(),
                    "initial sync attempt failed (transient) — retrying, NOT surfacing Error"
                );
                reporter.set_state(SyncState::Idle);
                tokio::time::sleep(backoff).await;
            }
            Err(err) => {
                // [B4-16] Non-transient failure: surface truthfully (state + tag-4 — exactly
                // the pre-revival behaviour, hosts still see every failure), then REVIVE.
                // The revived pass re-derives everything from the committed DB (façade seed,
                // suggest round, keys), so one-shot causes — the field case: an account
                // deleted while a range was in flight — self-heal on the first attempt.
                // State stays Error for the whole wait; the next attempt flips it back to
                // Syncing. A host abort cancels the sleep like any other await.
                tracing::error!(
                    %err,
                    failed_at_utc = %wall_clock_utc(),
                    "slipstream sync failed"
                );
                reporter.set_state(SyncState::Error(1));
                reporter.push_event(FfiSlipstreamEvent { tag: 4, value: 1 });
                revivals += 1;
                let backoff = wedge_revival_backoff(revivals);
                tracing::warn!(
                    revivals,
                    backoff_secs = backoff.as_secs(),
                    "session stays alive — reviving after non-transient failure"
                );
                tokio::time::sleep(backoff).await;
            }
        }
    };

    // Initial pass succeeded: Done + SyncDone event.
    reporter.set_state(SyncState::Done);
    reporter.push_event(FfiSlipstreamEvent {
        tag: 3,
        value: outcome.enhance.txs_stored,
    });

    follow_loop(&config, &reporter, tor_conn.as_ref(), outcome.chain_tip).await;
}

/// ── T8.1 follow loop: track the chain while the host keeps the task alive ────
/// Extracted verbatim from `run_session`'s success arm ([B4-16] revival refactor) —
/// behaviour unchanged. Never returns; the host aborts the task on stop()/free()/restart
/// (tokio sleeps/awaits are abort-safe).
///
/// State contract (Deviation D3): Done between passes, Syncing during real catch-up
/// passes, Idle (Disconnected) from [`FOLLOW_OFFLINE_AFTER`] consecutive failed iterations
/// until the wallet reaches the server tip again. Jitter (uniform [MIN, MAX] per cycle)
/// defeats the timing fingerprint a fixed cadence would leak.
async fn follow_loop(
    config: &SessionConfig,
    reporter: &SessionReporter,
    tor_conn: Option<&TorConn>,
    initial_tip: u64,
) {
    let mut last_tip = initial_tip;
    let mut health = FollowHealth::default();
    // T8.2 mempool monitoring state (per-session). Non-fatal: a persistently failing
    // stream disables mempool for this session and the loop keeps tip-polling.
    // `seen_txids` persists across reconnects because lightwalletd replays the whole
    // mempool on every reconnect (Deviation D6).
    let mut mempool_enabled = true;
    let mut mempool_failures: u32 = 0;
    let mut seen_txids: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    loop {
        // Between passes: hold a mempool session (surfaces 0-conf incoming) or jitter-sleep
        // if mempool is disabled. A live session blocks until the server closes the stream
        // on a new block (then we probe immediately) or MEMPOOL_SESSION_IDLE elapses;
        // either way it bounds the iteration cadence. Mempool failure is NON-FATAL (D6).
        // While an outage is declared the session is skipped, so the next probe comes after
        // one jitter sleep and recovery is not held back by a mempool session.
        if mempool_enabled && !health.offline() {
            match crate::mempool::run_session(
                &config.engine,
                Some(reporter.progress.clone()),
                &mut seen_txids,
                crate::mempool::MEMPOOL_SESSION_IDLE,
                tor_conn,
            )
            .await
            {
                Ok((end, stats)) => {
                    mempool_failures = 0;
                    tracing::debug!(
                        ?end,
                        received = stats.received,
                        hits = stats.stored_hits,
                        last_tip,
                        "follow: mempool session ended"
                    );
                }
                Err(err) => {
                    mempool_failures += 1;
                    tracing::warn!(
                        %err,
                        mempool_failures,
                        "follow: mempool session failed (non-fatal)"
                    );
                    if mempool_failures >= MEMPOOL_FAILURE_CAP {
                        tracing::warn!(
                            "follow: mempool monitoring disabled for this handle (cap reached) — tip polling continues"
                        );
                        mempool_enabled = false;
                    }
                    // Back off with the same jittered cadence as the plain poll so a
                    // flapping stream cannot hot-loop.
                    tokio::time::sleep(follow_poll_jitter(rand::random::<f64>())).await;
                }
            }
        } else {
            let sleep_dur = follow_poll_jitter(rand::random::<f64>());
            tracing::debug!(
                sleep_secs = sleep_dur.as_secs(),
                last_tip,
                "follow: sleeping before tip probe"
            );
            tokio::time::sleep(sleep_dur).await;
        }

        // Fast-path probe: GetLatestBlock only (no subtree roots, no UTXO refresh).
        // A probe success alone does not reset `health`: only reaching the tip does (unchanged
        // tip, or a completed catch-up), so a server that answers the probe but fails every
        // catch-up still ends up Disconnected.
        let observed = match probe_tip(&config.engine, tor_conn).await {
            Ok(t) => t,
            Err(err) if err.is_transient() => {
                reporter.set_state(health.failed());
                let consecutive_failures = health.failures;
                // The tip check could not reach the server, so no download is failing
                // (see `Progress::note_attempt_failed`).
                reporter.progress.note_attempt_failed();
                // T8.7: a transient probe failure NEVER surfaces Error — the wallet keeps
                // its data; it reports Disconnected once the outage is declared.
                if consecutive_failures > FOLLOW_FAILURE_CAP {
                    tracing::warn!(
                        %err,
                        consecutive_failures,
                        "follow tip probe failing repeatedly — reporting Disconnected, still retrying (check connectivity)"
                    );
                } else {
                    tracing::warn!(
                        %err,
                        consecutive_failures,
                        "follow tip probe failed (transient) — will retry"
                    );
                }
                continue;
            }
            Err(err) => {
                reporter.set_state(health.failed());
                // The tip check could not reach the server, so no download is failing
                // (see `Progress::note_attempt_failed`).
                reporter.progress.note_attempt_failed();
                // T8.7: even a non-transient probe error stays OUT of Error — the wallet is
                // synced; surfacing a hard error for a follow-phase blip is exactly what
                // internal testers must not see. Retry next tick.
                tracing::warn!(
                    %err,
                    consecutive_failures = health.failures,
                    "follow tip probe failed (non-transient) — will retry"
                );
                continue;
            }
        };

        if !should_resync(last_tip, observed) {
            tracing::debug!(last_tip, observed, "follow: tip unchanged, no pass needed");
            reporter.set_state(health.recovered());
            continue;
        }

        tracing::info!(
            last_tip,
            observed,
            "follow: tip advanced, running catch-up pass"
        );

        // New block(s): Syncing for the pass duration, then Done. Follow passes are ALWAYS
        // keyless (empty accounts) — the accounts are already imported; passing any would
        // waste a GetTreeState RPC on every catch-up pass.
        reporter.set_state(SyncState::Syncing);
        match run_pass_with_retry(&config.engine, &[], &reporter.progress, tor_conn, None).await {
            Ok(o) => {
                last_tip = o.chain_tip;
                reporter.set_state(health.recovered());
                reporter.push_event(FfiSlipstreamEvent {
                    tag: 3,
                    value: o.enhance.txs_stored,
                });
            }
            Err(err) => {
                // T8.7: a failed catch-up pass is RECOVERABLE — the wallet is still synced
                // to last_tip. Revert to Done (NOT Error), or Idle once the outage is
                // declared, and retry on the next tick.
                reporter.set_state(health.failed());
                tracing::warn!(
                    %err,
                    consecutive_failures = health.failures,
                    last_tip,
                    failed_at_utc = %wall_clock_utc(),
                    "follow catch-up pass failed — will retry"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SlipstreamError;

    // ── should_retry pure logic (T6.8-H2) ───────────────────────────────────

    #[test]
    fn should_retry_transient_attempt_1_returns_5s() {
        let err = SlipstreamError::Transport("timed out after 30s".into());
        assert_eq!(should_retry(&err, 1), Some(Duration::from_secs(5)));
    }

    #[test]
    fn should_retry_transient_attempt_2_returns_15s() {
        let err = SlipstreamError::Transport("stream idle timeout".into());
        assert_eq!(should_retry(&err, 2), Some(Duration::from_secs(15)));
    }

    #[test]
    fn should_retry_transient_exhausted_returns_none() {
        let err = SlipstreamError::Transport("connect refused".into());
        assert!(should_retry(&err, PASS_RETRY_MAX + 1).is_none());
    }

    #[test]
    fn should_retry_non_transient_returns_none_always() {
        let wallet = SlipstreamError::Wallet("scan_cached_blocks: continuity error".into());
        assert!(should_retry(&wallet, 1).is_none());
        let config = SlipstreamError::Config("bad birthday".into());
        assert!(should_retry(&config, 1).is_none());
        let cont = SlipstreamError::ScanContinuity { at: 663_195 };
        assert!(should_retry(&cont, 1).is_none());
        let misbehaving = SlipstreamError::MisbehavingServer;
        assert!(should_retry(&misbehaving, 1).is_none());
    }

    #[test]
    fn pass_retry_max_is_two() {
        assert_eq!(
            PASS_RETRY_MAX, 2,
            "PASS_RETRY_MAX must be 2 (3 total attempts)"
        );
        assert_eq!(pass_retry_sleep(1), Duration::from_secs(5));
        assert_eq!(pass_retry_sleep(2), Duration::from_secs(15));
        assert_eq!(pass_retry_sleep(3), Duration::from_secs(15)); // default arm
    }

    // ── T8.1 follow-poll jitter ──────────────────────────────────────────────

    #[test]
    fn follow_poll_jitter_min_sample_yields_min_secs() {
        assert_eq!(
            follow_poll_jitter(0.0),
            Duration::from_secs(FOLLOW_POLL_MIN_SECS)
        );
    }

    #[test]
    fn follow_poll_jitter_near_max_sample_yields_at_most_max_secs() {
        let d = follow_poll_jitter(f64::from(u32::MAX) / f64::from(u32::MAX) - f64::EPSILON * 64.0);
        assert!(d <= Duration::from_secs(FOLLOW_POLL_MAX_SECS));
        assert!(d >= Duration::from_secs(FOLLOW_POLL_MIN_SECS));
    }

    #[test]
    fn follow_poll_jitter_midpoint_is_between_bounds() {
        let d = follow_poll_jitter(0.5);
        assert!(d >= Duration::from_secs(FOLLOW_POLL_MIN_SECS));
        assert!(d <= Duration::from_secs(FOLLOW_POLL_MAX_SECS));
    }

    // ── [B4-16] non-transient revival backoff ────────────────────────────────

    /// The revival ladder: quick first revival (the field case — an account deleted
    /// mid-pass — self-heals on attempt 1, within the "error is ok if sync continues in
    /// 15–30 s" bar), then backs off to a 5-minute cap so a persistent wallet-class error
    /// costs one cheap re-attempt per 5 minutes instead of a dead session.
    #[test]
    fn wedge_revival_backoff_grows_then_caps() {
        assert_eq!(wedge_revival_backoff(1), Duration::from_secs(15));
        assert_eq!(wedge_revival_backoff(2), Duration::from_secs(30));
        assert_eq!(wedge_revival_backoff(3), Duration::from_secs(60));
        assert_eq!(wedge_revival_backoff(4), Duration::from_secs(120));
        assert_eq!(wedge_revival_backoff(5), Duration::from_secs(300));
        assert_eq!(wedge_revival_backoff(100), Duration::from_secs(300));
    }

    /// The first revival must land inside the transient ladder's neighborhood (fast) while
    /// later ones must be strictly slower than any transient backoff — non-transient causes
    /// need time, not hammering.
    #[test]
    fn wedge_revival_is_slower_than_transient_after_first() {
        assert!(wedge_revival_backoff(2) >= sync_retry_backoff(100));
        assert!(wedge_revival_backoff(1) >= pass_retry_sleep(2));
    }

    // ── T8.7 resilient backoff ───────────────────────────────────────────────

    #[test]
    fn sync_retry_backoff_grows_then_caps() {
        assert_eq!(sync_retry_backoff(1), Duration::from_secs(3));
        assert_eq!(sync_retry_backoff(2), Duration::from_secs(6));
        assert_eq!(sync_retry_backoff(3), Duration::from_secs(12));
        assert_eq!(sync_retry_backoff(4), Duration::from_secs(24));
        assert_eq!(sync_retry_backoff(5), Duration::from_secs(30));
        assert_eq!(sync_retry_backoff(100), Duration::from_secs(30));
    }

    // ── cap sanity ───────────────────────────────────────────────────────────

    #[test]
    fn follow_poll_is_in_old_sdk_band() {
        const {
            assert!(
                FOLLOW_POLL_MIN_SECS >= 10,
                "min must be >= 10 (old-SDK floor)"
            );
            assert!(
                FOLLOW_POLL_MAX_SECS <= 30,
                "max must be <= 30 (old-SDK ceiling)"
            );
            assert!(
                FOLLOW_POLL_MIN_SECS <= FOLLOW_POLL_MAX_SECS,
                "min must be <= max"
            );
        }
    }

    #[test]
    fn follow_failure_cap_is_sane() {
        const {
            assert!(
                FOLLOW_FAILURE_CAP >= 3,
                "must tolerate transient server weather"
            )
        };
    }

    /// One failed follow iteration never flips the banner; a real outage is declared before the
    /// escalated log and within about two minutes of poll jitter.
    #[test]
    fn follow_offline_after_is_sane() {
        const {
            assert!(
                FOLLOW_OFFLINE_AFTER >= 2,
                "a single failed probe must not flicker Disconnected"
            );
            assert!(
                FOLLOW_OFFLINE_AFTER <= FOLLOW_FAILURE_CAP,
                "the outage is declared no later than the escalated warning"
            );
            assert!(
                FOLLOW_OFFLINE_AFTER as u64 * FOLLOW_POLL_MAX_SECS <= 120,
                "jitter alone must not delay Disconnected past two minutes"
            );
        }
    }

    #[test]
    fn reconnect_poll_is_below_host_poll() {
        assert!(RECONNECT_POLL <= Duration::from_secs(2));
        assert!(RECONNECT_POLL > Duration::ZERO);
    }

    #[test]
    fn mempool_failure_cap_is_sane() {
        const {
            assert!(
                MEMPOOL_FAILURE_CAP >= 1,
                "one failure must not disable mempool"
            );
            assert!(
                MEMPOOL_FAILURE_CAP < FOLLOW_FAILURE_CAP,
                "mempool (non-essential) must give up before the essential tip poll"
            );
        }
    }

    // ── SessionReporter ──────────────────────────────────────────────────────

    fn reporter() -> SessionReporter {
        SessionReporter {
            progress: Arc::new(Progress::default()),
            state: Arc::new(Mutex::new(SyncState::Idle)),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[test]
    fn reporter_push_event_caps_at_ring_cap() {
        let r = reporter();
        // Push CAP + 6 events; only the last CAP survive, oldest 6 dropped.
        for i in 0u64..(EVENT_RING_CAP as u64 + 6) {
            r.push_event(FfiSlipstreamEvent { tag: 1, value: i });
        }
        let ring = r.events.lock().unwrap();
        assert_eq!(ring.len(), EVENT_RING_CAP);
        assert_eq!(ring[0].value, 6, "oldest 6 must be dropped");
        assert_eq!(ring[EVENT_RING_CAP - 1].value, EVENT_RING_CAP as u64 + 5);
    }

    #[test]
    fn reporter_set_state_writes() {
        let r = reporter();
        r.set_state(SyncState::Syncing);
        assert_eq!(*r.state.lock().unwrap(), SyncState::Syncing);
        r.set_state(SyncState::Error(2));
        assert_eq!(*r.state.lock().unwrap(), SyncState::Error(2));
    }

    /// The pass-lock contract `run_session` relies on (Keystone restore race fix, 2026-06-30):
    /// an ABORTED task that holds `pass_lock` MUST release it so the next pass can acquire —
    /// otherwise `importAccount`'s `start()`-while-running restart would deadlock instead of
    /// racing. Proves a cancelled holder drops its guard (a tokio `Mutex` is not poisoned by
    /// cancellation) and the next acquirer then proceeds promptly. This is the property that lets
    /// `run_session` hold `pass_lock` for the whole follow loop yet still be safely restarted.
    #[tokio::test]
    async fn pass_lock_released_when_holder_is_aborted() {
        let lock = Arc::new(tokio::sync::Mutex::new(()));

        // Task A acquires the lock and holds it until aborted (mirrors the OLD pass running the
        // follow loop forever). It signals once it actually holds the guard.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let a_lock = Arc::clone(&lock);
        let a = tokio::spawn(async move {
            let _g = a_lock.lock().await;
            let _ = tx.send(());
            std::future::pending::<()>().await; // hold until aborted
        });
        rx.await.expect("task A signals it holds the pass lock");

        // The lock is genuinely held: a bounded acquire times out.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), lock.lock())
                .await
                .is_err(),
            "pass lock must be held by the in-flight pass"
        );

        // Abort A — exactly what `zcashlc_slipstream_start` does to the previous pass on restart.
        a.abort();

        // The aborted holder must release the lock so the NEW pass can acquire — no deadlock.
        let _reacquired = tokio::time::timeout(Duration::from_millis(500), lock.lock())
            .await
            .expect("an aborted pass must release pass_lock so the restart can proceed");
    }

    /// A pass that fails without its download giving up — here a configuration the engine
    /// rejects before any network I/O — ends every download-failure run: nothing shows the
    /// download is still failing.
    #[tokio::test]
    async fn a_pass_that_fails_without_a_give_up_ends_every_download_failure_run() {
        let progress = Arc::new(Progress::default());
        progress.note_download_gave_up(500);
        progress.note_download_gave_up(500);
        progress.note_attempt_failed(); // the attempt that gave up has ended
        assert_eq!(progress.download_failures().len(), 1);

        let mut cfg = EngineConfig::new(
            crate::Network::TestNetwork,
            std::path::PathBuf::from("/tmp/slipstream-attempt-failed-test.db"),
            crate::config::Endpoint {
                host: "localhost".into(),
                port: 9067,
                tls: false,
            },
        );
        cfg.fetch_streams = 0; // `validate()` rejects this before any I/O
        let err = run_pass_with_retry(&cfg, &[], &progress, None, None)
            .await
            .expect_err("an invalid configuration fails the pass");
        assert!(matches!(err, SlipstreamError::Config(_)), "got: {err}");
        assert!(
            progress.download_failures().is_empty(),
            "a pass that failed without a give-up ends every run"
        );
    }

    // ── Tor bootstrap state (MOB-2182) ───────────────────────────────────────

    /// A bootstrap that never completes is cut at the deadline, the session reports Idle while
    /// it retries, and the next attempt's success ends the loop.
    #[tokio::test(start_paused = true)]
    async fn stuck_tor_bootstrap_times_out_reports_idle_and_retries() {
        use crate::connector::{TOR_BOOTSTRAP_TIMEOUT, with_deadline};
        let r = reporter();
        r.set_state(SyncState::Syncing);
        let attempts = std::cell::Cell::new(0u32);
        let started = tokio::time::Instant::now();
        let boot = bootstrap_tor(&r, || {
            attempts.set(attempts.get() + 1);
            let first = attempts.get() == 1;
            let state = r.state();
            with_deadline(TOR_BOOTSTRAP_TIMEOUT, "tor bootstrap", async move {
                if first {
                    std::future::pending::<()>().await;
                }
                assert_eq!(state, SyncState::Idle, "the retry runs while Idle");
                Ok(7u8)
            })
        });
        let out = tokio::time::timeout(Duration::from_secs(600), boot)
            .await
            .expect("a stuck bootstrap must be cut by the deadline, not hang");
        assert_eq!(out, 7);
        assert_eq!(attempts.get(), 2, "the loop retried after the timeout");
        assert_eq!(
            started.elapsed(),
            TOR_BOOTSTRAP_TIMEOUT + sync_retry_backoff(1),
            "deadline, then the first bootstrap backoff"
        );
    }

    // ── initial-pass state (MOB-2182) ────────────────────────────────────────

    fn transient() -> SlipstreamError {
        SlipstreamError::Transport("connect refused".into())
    }

    /// Attempt 1 fails transiently: Idle before the retry sleep. Attempt 2 fails again without
    /// reaching the server: Idle throughout, no Syncing flicker. Attempt 3 refreshes the tip:
    /// back to Syncing from that moment.
    #[tokio::test(start_paused = true)]
    async fn transient_failure_reports_idle_until_an_attempt_reaches_the_server() {
        let r = reporter();
        r.set_state(SyncState::Syncing);
        let attempts = std::cell::Cell::new(0u32);
        let started = tokio::time::Instant::now();
        let out = retry_pass(&r.progress, Some(&r), || {
            attempts.set(attempts.get() + 1);
            let n = attempts.get();
            let r = r.clone();
            async move {
                match n {
                    1 => {
                        assert_eq!(r.state(), SyncState::Syncing);
                        Err(transient())
                    }
                    2 => {
                        assert_eq!(started.elapsed(), pass_retry_sleep(1));
                        assert_eq!(r.state(), SyncState::Idle, "Idle through the retry sleep");
                        tokio::time::sleep(RECONNECT_POLL * 30).await;
                        assert_eq!(r.state(), SyncState::Idle, "a failing connect stays Idle");
                        Err(transient())
                    }
                    _ => {
                        assert_eq!(r.state(), SyncState::Idle);
                        tokio::time::sleep(RECONNECT_POLL * 5).await;
                        assert_eq!(r.state(), SyncState::Idle, "no tip refresh yet");
                        r.progress.note_tip_refreshed();
                        tokio::time::sleep(RECONNECT_POLL * 2).await;
                        assert_eq!(r.state(), SyncState::Syncing, "reached the server");
                        Ok(n)
                    }
                }
            }
        })
        .await;
        assert_eq!(out.expect("third attempt succeeds"), 3);
        assert_eq!(r.state(), SyncState::Syncing);
    }

    /// An attempt that reached the server (refreshed the tip) and then failed transiently keeps
    /// Syncing through the retry sleep — a momentary blip does not flicker Disconnected.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_that_reached_the_server_keeps_syncing_through_the_retry() {
        let r = reporter();
        r.set_state(SyncState::Syncing);
        let attempts = std::cell::Cell::new(0u32);
        let out = retry_pass(&r.progress, Some(&r), || {
            attempts.set(attempts.get() + 1);
            let n = attempts.get();
            let r = r.clone();
            async move {
                if n == 1 {
                    r.progress.note_tip_refreshed();
                    return Err(transient());
                }
                assert_eq!(r.state(), SyncState::Syncing, "no Idle during the sleep");
                Ok(n)
            }
        })
        .await;
        assert_eq!(out.expect("second attempt succeeds"), 2);
    }

    /// The reconnect check compares against the count at the attempt start, so a tip refreshed
    /// by an earlier pass does not end Disconnected.
    #[tokio::test(start_paused = true)]
    async fn report_attempt_ignores_tip_refreshes_from_earlier_passes() {
        let r = reporter();
        for _ in 0..5 {
            r.progress.note_tip_refreshed();
        }
        r.set_state(SyncState::Idle);
        let state = report_attempt(&r, async {
            tokio::time::sleep(RECONNECT_POLL * 10).await;
            r.state()
        })
        .await;
        assert_eq!(state, SyncState::Idle);
    }

    /// An attempt that completes without a tip refresh still returns its result promptly.
    #[tokio::test(start_paused = true)]
    async fn an_idle_attempt_returns_its_result_without_a_tip_refresh() {
        let r = reporter();
        r.set_state(SyncState::Idle);
        let out = report_attempt(&r, async { 5u8 }).await;
        assert_eq!(out, 5);
        assert_eq!(
            r.state(),
            SyncState::Idle,
            "the caller decides what follows"
        );
    }

    /// A non-transient failure is not a connectivity problem: no Idle, no retry — the caller
    /// surfaces Error exactly as before.
    #[tokio::test(start_paused = true)]
    async fn non_transient_failure_never_reports_idle() {
        let r = reporter();
        r.set_state(SyncState::Syncing);
        let attempts = std::cell::Cell::new(0u32);
        let err = retry_pass(&r.progress, Some(&r), || {
            attempts.set(attempts.get() + 1);
            async { Err::<(), _>(SlipstreamError::Wallet("continuity".into())) }
        })
        .await
        .expect_err("non-transient surfaces");
        assert!(matches!(err, SlipstreamError::Wallet(_)));
        assert_eq!(attempts.get(), 1);
        assert_eq!(r.state(), SyncState::Syncing);
    }

    /// Revival after a non-transient Error: the next attempt reports Syncing at once (the
    /// pre-existing behaviour), it does not wait for a tip refresh.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_after_error_reports_syncing_immediately() {
        let r = reporter();
        r.set_state(SyncState::Error(1));
        let state = report_attempt(&r, async { r.state() }).await;
        assert_eq!(state, SyncState::Syncing);
    }

    /// Follow catch-up passes (`reporter = None`) leave the state to the follow loop, so a
    /// retried blip inside a catch-up never flips the banner.
    #[tokio::test(start_paused = true)]
    async fn retry_without_a_reporter_leaves_state_alone() {
        let r = reporter();
        r.set_state(SyncState::Syncing);
        let attempts = std::cell::Cell::new(0u32);
        let out = retry_pass(&r.progress, None, || {
            attempts.set(attempts.get() + 1);
            let n = attempts.get();
            async move { if n == 1 { Err(transient()) } else { Ok(n) } }
        })
        .await;
        assert_eq!(out.expect("retried"), 2);
        assert_eq!(r.state(), SyncState::Syncing);
    }

    // ── follow-phase state (MOB-2182) ────────────────────────────────────────

    /// FOLLOW_OFFLINE_AFTER - 1 failures keep Done, the next declares Idle, reaching the tip
    /// returns Done and resets the count.
    #[test]
    fn follow_health_declares_an_outage_after_the_threshold_and_recovers() {
        let mut h = FollowHealth::default();
        for _ in 1..FOLLOW_OFFLINE_AFTER {
            assert_eq!(h.failed(), SyncState::Done, "a blip keeps synced");
        }
        assert!(
            !h.offline(),
            "mempool still runs before the outage is declared"
        );
        assert_eq!(h.failed(), SyncState::Idle);
        assert!(
            h.offline(),
            "mempool is skipped while the outage is declared"
        );
        assert_eq!(h.failed(), SyncState::Idle, "stays Idle while failing");
        assert_eq!(h.recovered(), SyncState::Done);
        assert_eq!(h.failures, 0);
        assert!(!h.offline(), "mempool resumes after recovery");
        assert_eq!(h.failed(), SyncState::Done, "the count restarted from zero");
    }

    /// Once the outage is declared, a probe that answers but a catch-up that fails is one more
    /// failure: it stays Idle instead of reverting to Done.
    #[test]
    fn follow_health_failed_catch_up_after_threshold_stays_idle() {
        let mut h = FollowHealth::default();
        for _ in 0..FOLLOW_OFFLINE_AFTER {
            h.failed();
        }
        assert_eq!(
            h.failed(),
            SyncState::Idle,
            "catch-up failure after the threshold"
        );
        assert_eq!(h.failures, FOLLOW_OFFLINE_AFTER + 1);
    }
}
