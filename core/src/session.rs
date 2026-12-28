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

use tokio::time::Instant;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_protocol::consensus::BlockHeight;

use crate::config::EngineConfig;
use crate::connector::TorConn;
use crate::engine::{
    SyncOutcome, enhance_deferred, probe_tip, should_resync, sync_once, wall_clock_utc,
};
use crate::enhance::EnhanceStats;
use crate::error::SlipstreamError;
use crate::events::Progress;
#[cfg(test)]
use crate::ffi_handle::EVENT_RING_CAP;
use crate::ffi_handle::{FfiSlipstreamEvent, SyncState};
use crate::tor_startup::TorStartupControl;

/// Per-session configuration: the per-pass engine config + accounts to bootstrap + optional Tor.
#[derive(Clone)]
pub struct SessionConfig {
    /// Per-pass engine config (network, db, endpoint, budgets, sparse, write-behind, gpu).
    pub engine: EngineConfig,
    /// Accounts to bootstrap on the initial pass — each `(ufvk, birthday)` is imported if the
    /// wallet does not already track it. Empty = nothing to import (a wallet a host already
    /// provisioned). Follow passes are always keyless regardless.
    pub accounts: Vec<(UnifiedFullViewingKey, BlockHeight)>,
    /// `Some` routes all lightwalletd traffic through Tor: bulk uses a circuit per connection,
    /// and metadata uses its purpose's isolated, default or shared circuit. `None` = no Tor.
    /// OHTTP gateways remain OHTTP-encapsulated with either setting.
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

/// Outstanding combined probe and catch-up transport failures after which the engine surfaces
/// `SyncState::Error(3)` (endpoint unreachable). Hosts can react to persistent outages
/// (e.g., switch servers).
/// Each counter resets only when its own operation succeeds; a successful probe does not clear
/// failing catch-ups. Only transport failures count. Lower than the old escalation-only cap because
/// surfacing an error enables the host's automatic recovery, which is more valuable than silently
/// retrying forever.
pub(crate) const ENDPOINT_UNREACHABLE_THRESHOLD: u32 = 5;

/// Consecutive follow-iteration failures after which the follow loop logs an ESCALATED warning
/// (likely a connectivity problem). Kept higher than `ENDPOINT_UNREACHABLE_THRESHOLD` for backwards
/// compatibility with logs, but the Error(3) transition happens first.
pub(crate) const FOLLOW_FAILURE_CAP: u32 = 8;

/// Outstanding follow failures (the same transport-failure count as
/// [`ENDPOINT_UNREACHABLE_THRESHOLD`]) after which the follow loop reports Idle (Disconnected)
/// instead of Done, until the wallet reaches the server tip again or the count climbs to
/// `Error(3)`. Two, because one failure can be a single bad server response; the second declares
/// the outage. While declared, the mempool session is skipped so recovery is seen on the next
/// probe.
pub(crate) const FOLLOW_OFFLINE_AFTER: u32 = 2;

/// How often an attempt running after a transient failure checks whether it reached the server
/// again (see `report_attempt`). Polling a counter keeps `Progress` free of wakeup plumbing; one
/// second is below the host's 2s snapshot poll, so the flip back to Syncing is never visibly late.
const RECONNECT_POLL: Duration = Duration::from_secs(1);

/// Consecutive mempool-session failures that turn mempool monitoring off (T8.2). Mempool is a
/// non-fatal convenience layer on top of following: a persistently failing stream must NOT kill
/// the follow loop — the handle drops back to plain tip-polling and the user still syncs
/// (Deviation D6) — and [`MempoolGate`] tries it again after a back-off instead of giving up for
/// the rest of the session. Lower than `FOLLOW_FAILURE_CAP` because, unlike tip probes, losing
/// mempool degrades nothing essential.
pub(crate) const MEMPOOL_FAILURE_CAP: u32 = 5;

/// How long mempool monitoring stays off after [`MEMPOOL_FAILURE_CAP`] consecutive failures
/// before it is tried again.
pub(crate) const MEMPOOL_RETRY_FIRST: Duration = Duration::from_secs(60);

/// The longest wait between mempool retries: each failed retry doubles the wait, up to this.
pub(crate) const MEMPOOL_RETRY_MAX: Duration = Duration::from_secs(600);

/// What a failed mempool session did to the [`MempoolGate`], for the follow loop's log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MempoolGateEvent {
    /// Below the cap: monitoring stays on.
    StillOn { failures: u32 },
    /// The cap was reached: monitoring is off until `retry_in` has passed.
    TurnedOff { retry_in: Duration },
    /// A retry after the back-off failed: off again, for twice as long (up to the maximum).
    RetryFailed { retry_in: Duration },
}

/// The follow loop's mempool on/off state, with the back-off that schedules each retry.
///
/// Monitoring turns off after [`MEMPOOL_FAILURE_CAP`] consecutive failed sessions and is
/// tried again [`MEMPOOL_RETRY_FIRST`] later. Each failed retry doubles the wait, up to
/// [`MEMPOOL_RETRY_MAX`]; any session that ends without error turns monitoring back on and
/// resets the count. Before, a handle whose mempool stream failed five times in a row never
/// watched the mempool again. The time is passed in, so the schedule is testable without
/// sleeping.
#[derive(Debug, Default)]
pub(crate) struct MempoolGate {
    /// Consecutive failed sessions since the last success.
    failures: u32,
    /// While monitoring is off: when to try again, and the wait that set it.
    retry: Option<(Instant, Duration)>,
}

impl MempoolGate {
    /// Whether to hold a mempool session at `now`.
    pub(crate) fn should_try(&self, now: Instant) -> bool {
        self.retry.is_none_or(|(at, _)| now >= at)
    }

    /// A session ended without error. Returns whether that turned monitoring back on.
    pub(crate) fn on_ok(&mut self) -> bool {
        self.failures = 0;
        self.retry.take().is_some()
    }

    /// A session failed at `now`.
    pub(crate) fn on_err(&mut self, now: Instant) -> MempoolGateEvent {
        self.failures = self.failures.saturating_add(1);
        match self.retry {
            Some((_, wait)) => {
                let retry_in = wait.saturating_mul(2).min(MEMPOOL_RETRY_MAX);
                self.retry = Some((now + retry_in, retry_in));
                MempoolGateEvent::RetryFailed { retry_in }
            }
            None if self.failures >= MEMPOOL_FAILURE_CAP => {
                self.retry = Some((now + MEMPOOL_RETRY_FIRST, MEMPOOL_RETRY_FIRST));
                MempoolGateEvent::TurnedOff {
                    retry_in: MEMPOOL_RETRY_FIRST,
                }
            }
            None => MempoolGateEvent::StillOn {
                failures: self.failures,
            },
        }
    }
}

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

/// Returns the sleep duration to wait before retry `attempt` (1-based), or `None` if the pass is
/// not one to run again (a transient transport failure — the variants
/// [`SlipstreamError::is_transient`] accepts — or a busy wallet database) or all retries are
/// exhausted. Extracted as a pure function so unit tests can exercise the decision logic without
/// running a full sync (T6.8-H2 test requirement).
///
/// A busy wallet ([`SlipstreamError::WalletBusy`]: another connection wrote to the wallet
/// database while the pass did) gets the same bounded ladder as a transport failure: the same
/// pass usually succeeds at once when run again. Every pass goes through this ladder: the
/// initial pass, each revival of it, and every follow catch-up pass.
pub(crate) fn should_retry(err: &SlipstreamError, attempt: u32) -> Option<Duration> {
    match err {
        // `Transport | RateLimited` is `is_transient()`'s set; the test
        // `should_retry_is_transient_or_wallet_busy` keeps the two in step.
        SlipstreamError::Transport(_)
        | SlipstreamError::RateLimited(_)
        | SlipstreamError::WalletBusy(_)
            if attempt <= PASS_RETRY_MAX =>
        {
            Some(pass_retry_sleep(attempt))
        }
        _ => None,
    }
}

// ── What the session does with a failed pass ─────────────────────────────────
//
// Pure decisions, so each one is table-tested without a server, and the loops below `match` on
// them. The tables test the classification only: what each arm then does (for the quiet end,
// `Idle`, one info line and the return) is checked by review, not by a test. The host's
// wallet-change stop is decided FIRST in each: it is not transient, so decided later it would
// count as a failed attempt, surface `Error` and revive the session, or keep the follow loop
// polling.

/// What [`run_pass_with_retry`] does with a pass that failed ([`failed_pass_action`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailedPassAction {
    /// The host stopped the pass for a wallet change: return the stop at once, never retried
    /// and not counted as a failed attempt.
    ReturnStop,
    /// A transient failure with retries left: count the failed attempt, sleep this long, and
    /// run the pass again.
    RetryAfter(Duration),
    /// Count the failed attempt and return the error: it is not transient, or the retries are
    /// spent.
    GiveUp,
}

impl FailedPassAction {
    /// Whether the failure counts as a failed attempt ([`Progress::note_attempt_failed`] and the
    /// attempt count): every failure does but the host's wallet-change stop.
    pub(crate) fn counts_as_failed_attempt(self) -> bool {
        !matches!(self, Self::ReturnStop)
    }
}

/// The decision [`run_pass_with_retry`] makes for a pass that failed with `err`, `attempt` being
/// the 1-based number of that attempt: the wallet-change stop first, whatever the attempt, then
/// [`should_retry`]'s ladder.
pub(crate) fn failed_pass_action(err: &SlipstreamError, attempt: u32) -> FailedPassAction {
    if err.is_stop_for_wallet_change() {
        return FailedPassAction::ReturnStop;
    }
    match should_retry(err, attempt) {
        Some(sleep) => FailedPassAction::RetryAfter(sleep),
        None => FailedPassAction::GiveUp,
    }
}

/// What [`run_session`]'s initial-pass loop does with a pass that failed, once
/// [`run_pass_with_retry`] has run its own retries ([`initial_pass_failure`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitialPassFailure {
    /// The host stopped the session for a wallet change: `Idle`, one info line, and the session
    /// ends. No backoff, no `Error(1)`, no tag-4 event, no revival.
    EndQuietly,
    /// A transient failure (T8.7): `Idle` (shown as disconnected), back off, and run the
    /// initial pass again. Never surfaces `Error`.
    RetryTransient,
    /// A non-transient failure ([B4-16]): surface `Error(1)` and the tag-4 event, back off, and
    /// revive the session with a fresh pass.
    Revive,
}

/// Classifies a failed initial pass for [`run_session`]: the wallet-change stop first, then
/// transient against non-transient.
///
/// A busy wallet ([`SlipstreamError::WalletBusy`]) reaches this only once
/// [`run_pass_with_retry`] has spent its retries on it, and is handled as before it was told
/// apart: not transient, so the session surfaces `Error(1)` and revives. Retrying it here too,
/// without end and without `Error`, would hide a wallet some other writer keeps locked.
pub(crate) fn initial_pass_failure(err: &SlipstreamError) -> InitialPassFailure {
    if err.is_stop_for_wallet_change() {
        InitialPassFailure::EndQuietly
    } else if err.is_transient() {
        InitialPassFailure::RetryTransient
    } else {
        InitialPassFailure::Revive
    }
}

/// What [`follow_loop`] does with a catch-up pass that failed, once [`run_pass_with_retry`] has
/// run its own retries ([`catch_up_failure`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatchUpFailure {
    /// The host stopped the catch-up pass for a wallet change: `Idle`, one info line, and the
    /// session ends.
    EndQuietly,
    /// Any other failure (T8.7): the wallet is still synced to the last tip, so it goes back to
    /// `Done` and tries again on the next tick. Never surfaces `Error`.
    StaySynced,
}

/// Classifies a failed catch-up pass for [`follow_loop`]: only the wallet-change stop ends the
/// session; every other failure keeps following.
pub(crate) fn catch_up_failure(err: &SlipstreamError) -> CatchUpFailure {
    if err.is_stop_for_wallet_change() {
        CatchUpFailure::EndQuietly
    } else {
        CatchUpFailure::StaySynced
    }
}

/// Run `sync_once` with the T6.8-H2 bounded retry ladder and return the first successful
/// `SyncOutcome` or the last error.
///
/// A pass the host stopped for a wallet change ([`SlipstreamError::StoppedForWalletChange`]) is
/// returned at once: never retried, and not counted as a failed attempt (no
/// [`Progress::note_attempt_failed`]). Nothing failed — the host asked for it — and a retry would
/// open a new pass that writes to the wallet (subtree roots, chain tip, UTXOs) while the host is
/// changing it.
///
/// With `reporter = None` (follow catch-up passes) `SyncState` is NOT modified — the caller
/// sets Syncing before calling and transitions on the result. With `Some` (the initial pass)
/// each attempt runs under [`report_attempt`] and a transient failure of an attempt that never
/// reached the server reports Idle before the retry sleep, so a host shows Disconnected while the
/// server is unreachable instead of Syncing.
/// A non-transient failure or a wallet-change stop leaves the state alone for the caller (Error
/// and quiet-end paths unchanged).
/// SyncStarted is NOT emitted here — it is the caller's responsibility (emitted once per session).
pub(crate) async fn run_pass_with_retry(
    cfg: &EngineConfig,
    accounts: &[(UnifiedFullViewingKey, BlockHeight)],
    progress: &Arc<Progress>,
    tor: Option<&TorConn>,
    reporter: Option<&SessionReporter>,
) -> Result<SyncOutcome, SlipstreamError> {
    // Boxed: the pass future is large, and moving it through `retry_pass` and
    // `report_attempt` by value overflowed a 2 MiB thread stack in debug builds.
    let outcome = retry_pass(progress, reporter, || {
        Box::pin(sync_once(cfg, accounts, Some(progress.clone()), tor))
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
        let err = match result {
            Ok(outcome) => return Ok(outcome),
            Err(err) => err,
        };
        // An attempt that refreshed the tip reached the server: a later blip keeps Syncing
        // through the retry sleep instead of flickering Disconnected.
        let reached_server = progress.tip_refreshes() != tip_refreshes;
        // `attempt + 1` is the number of the attempt that just failed.
        let action = failed_pass_action(&err, attempt + 1);
        if action.counts_as_failed_attempt() {
            // A failed attempt that did not give up its download ends every
            // download-failure run (see `Progress::note_attempt_failed`).
            progress.note_attempt_failed();
            attempt += 1;
        }
        match action {
            // The host stopped the pass for a wallet change: hand it straight back, with none
            // of the failed-attempt bookkeeping above and no retry (see the doc above).
            FailedPassAction::ReturnStop => return Err(err),
            FailedPassAction::RetryAfter(sleep_dur) => {
                tracing::warn!(
                    %err,
                    attempt,
                    sleep_secs = sleep_dur.as_secs(),
                    "slipstream sync failed (transient) — retrying pass"
                );
                // Idle (Disconnected) is for a transport failure only. A busy wallet is retried on
                // the same ladder but the server is reachable: it fails before the tip refresh
                // (subtree roots, `update_chain_tip`), so `reached_server` alone would report it
                // as Disconnected. It keeps Syncing through the sleep.
                if let Some(r) = reporter.filter(|_| !reached_server && err.is_transient()) {
                    r.set_state(SyncState::Idle);
                }
                tokio::time::sleep(sleep_dur).await;
            }
            FailedPassAction::GiveUp => return Err(err),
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

/// The state the follow loop reports between passes after `failures` outstanding follow
/// failures: Done, or Idle from [`FOLLOW_OFFLINE_AFTER`] on. From
/// [`ENDPOINT_UNREACHABLE_THRESHOLD`] on the follow loop reports `Error(3)` instead.
fn follow_state(failures: u32) -> SyncState {
    if failures >= FOLLOW_OFFLINE_AFTER {
        SyncState::Idle
    } else {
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

/// One [`TOR_CONNS`] entry: the owning handle's pass lock (weak), the Tor directory and its
/// `dangerously_trust_everyone` setting, the client.
type TorConnEntry = (
    std::sync::Weak<tokio::sync::Mutex<()>>,
    (std::path::PathBuf, bool),
    TorConn,
);

/// Engine Tor clients kept across sessions of one handle. A host stop + start (the app going to
/// the background and back, a rewind, a resync) used to bootstrap a new arti client every time,
/// 12-28 s on a device even with a warm directory cache. A client is bound to the runtime it was
/// bootstrapped on, so it is reused only by a later session of the same handle: the entry keeps a
/// weak reference to that handle's pass lock, which dies with the handle (and its runtime).
static TOR_CONNS: std::sync::OnceLock<Mutex<Vec<TorConnEntry>>> = std::sync::OnceLock::new();

fn tor_conns() -> std::sync::MutexGuard<'static, Vec<TorConnEntry>> {
    TOR_CONNS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The Tor client an earlier session of the handle owning `pass_lock` bootstrapped from `dir`.
fn reusable_tor_conn(
    pass_lock: &Arc<tokio::sync::Mutex<()>>,
    dir: &std::path::Path,
    trust_everyone: bool,
) -> Option<TorConn> {
    let mut conns = tor_conns();
    conns.retain(|(owner, _, _)| owner.strong_count() > 0);
    conns
        .iter()
        .find(|(owner, (d, trust), _)| {
            d == dir
                && *trust == trust_everyone
                && owner.upgrade().is_some_and(|o| Arc::ptr_eq(&o, pass_lock))
        })
        .map(|(_, _, tc)| tc.clone())
        .filter(|tc| tc.client().bootstrap_status().ready_for_traffic())
}

/// Drop the Tor client kept for the handle owning `pass_lock` (and any entry whose handle is
/// gone). Called when the handle is dropped, so its arti client and connections are released
/// with it rather than at the next Tor session of some other handle.
pub fn forget_tor_conns(pass_lock: &Arc<tokio::sync::Mutex<()>>) {
    // Mark the handle closed first, so that a session of it still finishing a bootstrap on
    // the runtime that is about to shut down cannot insert its client after this cleanup.
    // Lock order everywhere: CLOSED_HANDLES, then TOR_CONNS. Both are held together here and
    // in `remember_tor_conn`, so the closed check and the insert there are atomic with this.
    let mut closed = closed_handles();
    closed.retain(|w| w.strong_count() > 0);
    closed.push(Arc::downgrade(pass_lock));
    tor_conns().retain(|(owner, _, _)| {
        owner.strong_count() > 0 && owner.as_ptr() != Arc::as_ptr(pass_lock)
    });
    drop(closed);
}

/// Pass locks of dropped handles whose sessions may still be running (see
/// [`forget_tor_conns`]). An entry holds only a weak reference, which also keeps the
/// allocation (and so the address compared against) from being reused while it is listed; it
/// is pruned once no session holds the lock any more, at which point no insert can come.
static CLOSED_HANDLES: std::sync::OnceLock<Mutex<Vec<WeakPassLock>>> = std::sync::OnceLock::new();

/// A weak reference to a handle's pass lock.
type WeakPassLock = std::sync::Weak<tokio::sync::Mutex<()>>;

fn closed_handles() -> std::sync::MutexGuard<'static, Vec<WeakPassLock>> {
    CLOSED_HANDLES
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Keep `tc` for later sessions of the handle owning `pass_lock` (see [`TOR_CONNS`]).
fn remember_tor_conn(
    pass_lock: &Arc<tokio::sync::Mutex<()>>,
    dir: &std::path::Path,
    trust_everyone: bool,
    tc: &TorConn,
) {
    // Held until the insert below (lock order: CLOSED_HANDLES, then TOR_CONNS).
    let mut closed = closed_handles();
    closed.retain(|w| w.strong_count() > 0);
    if closed.iter().any(|w| w.as_ptr() == Arc::as_ptr(pass_lock)) {
        return;
    }
    let mut conns = tor_conns();
    // One client per handle: a new one replaces whatever the handle had.
    conns.retain(|(owner, _, _)| {
        owner.strong_count() > 0 && owner.as_ptr() != Arc::as_ptr(pass_lock)
    });
    conns.push((
        Arc::downgrade(pass_lock),
        (dir.to_path_buf(), trust_everyone),
        tc.clone(),
    ));
}

/// The bootstrap policy shared by the real session and hermetic transport fixtures.
/// Only the network/cache operations are injected; retries retain their real backoff.
/// Reports Idle (Disconnected) while it retries and Syncing once a client is up, so the initial
/// pass does not start under the bootstrap's Idle. Each bootstrap attempt is bounded by
/// `connector::TOR_BOOTSTRAP_TIMEOUT` (in [`TorConn::bootstrap`]); an overrun is transient and
/// retried here like any other transient failure.
async fn bootstrap_tor_with_retry<T, C, B, F>(
    reporter: &SessionReporter,
    bounded_startup: bool,
    mut cached: C,
    mut bootstrap: B,
) -> Result<T, SlipstreamError>
where
    C: FnMut() -> Option<T>,
    B: FnMut() -> F,
    F: std::future::Future<Output = Result<T, SlipstreamError>>,
{
    let mut boot_failures: u32 = 0;
    loop {
        if let Some(tc) = cached() {
            tracing::info!("slipstream Tor client reused from the previous session");
            reporter.set_state(SyncState::Syncing);
            return Ok(tc);
        }
        match bootstrap().await {
            Ok(tc) => {
                tracing::info!("slipstream Tor bootstrapped (engine-owned isolated circuits)");
                reporter.set_state(SyncState::Syncing);
                return Ok(tc);
            }
            Err(err) => {
                if bounded_startup && !err.is_transient() {
                    reporter.set_state(SyncState::Idle);
                    return Err(err);
                }
                boot_failures = boot_failures.saturating_add(1);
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

/// Prepare a Tor connection, injecting only external transport/status operations.
async fn prepare_tor_connection<T, B, R, S>(
    bootstrap: B,
    bounded_startup: bool,
    readiness: R,
) -> Result<T, SlipstreamError>
where
    B: std::future::Future<Output = Result<T, SlipstreamError>>,
    R: FnOnce(&T) -> (bool, S),
    S: futures_util::Stream<Item = bool>,
{
    let tc = bootstrap.await?;
    if bounded_startup {
        let (ready, events) = readiness(&tc);
        wait_for_tor_traffic_readiness(ready, events).await?;
    }
    Ok(tc)
}

/// Publish prepared connections only after their startup generation accepts them.
/// In particular, a synchronous cancellation during the final readiness poll
/// must not cache a connection that `run` will reject as retired.
async fn admit_tor_preparation<T, F, M>(
    startup: Option<&TorStartupControl>,
    prepare: F,
    remember: M,
) -> Result<T, crate::tor_startup::TorStartupPhase>
where
    F: std::future::Future<Output = Result<T, SlipstreamError>>,
    M: FnOnce(&T),
{
    let prepared = match startup {
        Some(control) => control.run(prepare).await?,
        None => prepare
            .await
            .expect("legacy Tor bootstrap retries all errors"),
    };
    remember(&prepared);
    Ok(prepared)
}

/// Wait without producing request/health traffic or resetting the startup budget.
/// The caller subscribes before taking its initial readiness snapshot.
async fn wait_for_tor_traffic_readiness(
    initially_ready: bool,
    events: impl futures_util::Stream<Item = bool>,
) -> Result<(), SlipstreamError> {
    use futures_util::StreamExt;

    if initially_ready {
        return Ok(());
    }
    futures_util::pin_mut!(events);
    while let Some(ready) = events.next().await {
        if ready {
            return Ok(());
        }
    }
    Err(SlipstreamError::Transport(
        "Tor traffic readiness stream closed during startup".into(),
    ))
}

/// Run a full sync session: resilient Tor bootstrap (never falls back to direct) → resilient
/// initial pass (T8.7, with [B4-16] non-transient revival) → tip-following loop with mempool
/// monitoring, until the future is dropped or aborted by the host (via the `AbortHandle`
/// returned by `ffi_handle::spawn_supervised`), or until the host stops it for a wallet change.
///
/// Returns ONLY when the host stops the session for a wallet change: it calls
/// [`Progress::request_stop_for_wallet_change`] right before adding or removing an account, a
/// rewind or a wipe, and the scan answers at its next block with
/// [`SlipstreamError::StoppedForWalletChange`]. That is a request honoured, not a failure, so
/// the session ends QUIETLY wherever it lands, in the initial pass or in a follow catch-up pass:
/// `SyncState::Idle`, one info line, and a return — no `Error` state, no tag-4 event, no
/// revival, no retry, no backoff. The scan call it interrupted wrote nothing (upstream writes
/// only in its final `put_blocks`; earlier sub-batches of a chunk stay committed), so the next
/// session scans those blocks again. The stop is armed per session ([`Progress::begin_session`],
/// called right after the pass lock is taken), so a request aimed at an earlier session never
/// ends this one. The trial decryption the stopped scan left queued on rayon's global pool is
/// owed process-wide instead: the next scan in the process, on any handle, waits for it right
/// before its first scan call (`scan::DecryptionFence`).
///
/// Otherwise it never returns. A non-transient initial-pass error surfaces `Error` + the tag-4
/// event to the reporter (exactly the pre-revival behaviour — hosts still see every failure),
/// then the session REVIVES with a capped backoff (`wedge_revival_backoff`) instead of dying:
/// before [B4-16] `run_session` returned here and nothing engine- or host-side ever restarted
/// the task, so one wallet-class error bricked sync until app relaunch. Panics are still
/// converted to `Error` by the supervisor and are NOT revived (a deterministic panic loop is
/// worse than a dead pass — panics are bugs to fix, not weather to ride out).
pub async fn run_session(
    config: SessionConfig,
    reporter: SessionReporter,
    pass_lock: Arc<tokio::sync::Mutex<()>>,
) {
    run_session_with_tor_startup(config, reporter, pass_lock, None).await;
}

/// Run a session with retained status for an opt-in Tor startup generation.
/// Dropping the returned future, even before polling it, cancels unfinished startup.
/// The supplied absolute deadline includes pass admission and all bootstrap retries.
/// `Some(startup)` requires `config.tor`; failure returns without entering the request loop.
/// Existing abort/pass-lock semantics continue to own the full session lifetime after Ready.
pub fn run_session_with_tor_startup(
    config: SessionConfig,
    reporter: SessionReporter,
    pass_lock: Arc<tokio::sync::Mutex<()>>,
    startup: Option<TorStartupControl>,
) -> impl std::future::Future<Output = ()> + Send {
    // Every session starts here: install the process-wide default rustls provider before any
    // Tor runtime exists (crate::tls::install_default_crypto_provider).
    crate::tls::install_default_crypto_provider();
    let guard = startup.as_ref().map(TorStartupControl::cancel_on_drop);
    async move {
        let _startup_guard = guard;
        run_session_body(config, reporter, pass_lock, startup).await;
    }
}

async fn run_session_body(
    config: SessionConfig,
    reporter: SessionReporter,
    pass_lock: Arc<tokio::sync::Mutex<()>>,
    startup: Option<TorStartupControl>,
) {
    let bounded_startup = startup.is_some();
    let prepare = async {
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
        let pass_guard = pass_lock.lock().await;
        if bounded_startup && config.tor.is_none() {
            return Err(SlipstreamError::Config(
                "Tor startup requires Tor session configuration".into(),
            ));
        }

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
        // RESILIENT: a transient failure or a timed-out attempt (`TOR_BOOTSTRAP_TIMEOUT`) shows
        // Disconnected and retries (bounded by the opt-in startup deadline, otherwise forever)
        // — we NEVER fall back
        // to direct, because Tor was explicitly requested and a direct fallback would silently
        // de-anonymise the sync. Once up, the client is held for the whole session (initial pass +
        // follow loop); every purpose uses the Tor circuit policy in connector.rs.
        let tor_conn: Option<TorConn> = match config.tor {
            None => None,
            Some(ref t) => {
                let tc = prepare_tor_connection(
                    bootstrap_tor_with_retry(
                        &reporter,
                        bounded_startup,
                        || reusable_tor_conn(&pass_lock, &t.dir, t.dangerously_trust_everyone),
                        || TorConn::bootstrap(&t.dir, t.dangerously_trust_everyone, None),
                    ),
                    bounded_startup,
                    |tc| {
                        use futures_util::StreamExt;
                        // Subscribe before reading status so a transition cannot be lost.
                        let events = tc.client().bootstrap_events();
                        let ready = tc.client().bootstrap_status().ready_for_traffic();
                        (ready, events.map(|status| status.ready_for_traffic()))
                    },
                )
                .await?;
                Some(tc)
            }
        };

        Ok((pass_guard, tor_conn))
    };
    let (_pass_guard, tor_conn) =
        match admit_tor_preparation(startup.as_ref(), prepare, |(_, tor_conn)| {
            if let (Some(t), Some(tc)) = (&config.tor, tor_conn) {
                remember_tor_conn(&pass_lock, &t.dir, t.dangerously_trust_everyone, tc);
            }
        })
        .await
        {
            Ok(prepared) => prepared,
            // Retained startup status belongs to this generation, never OHTTP
            // health or endpoint failure. No direct request loop is entered.
            Err(_) => return,
        };

    // With Tor on, open the connections the first fetches will need while the pass starts.
    let _prewarm = tor_conn.as_ref().and_then(|tc| {
        let stats = tc.start_stats();
        tracing::info!(
            state = ?stats.state(),
            bootstrap_ms = stats.bootstrap().as_millis(),
            "tor client ready"
        );
        config.engine.tor_prewarm.then(|| {
            let (tc, networks, endpoint) = (
                tc.clone(),
                Arc::clone(&config.engine.ohttp),
                config.engine.endpoint.clone(),
            );
            let pool_size = crate::enhance::pooled_size(
                &networks,
                &endpoint,
                config.engine.tor_tx_fetch_pool_size(),
            );
            AbortOnDrop(tokio::spawn(async move {
                let warmed = tc.prewarm(&networks, &endpoint, pool_size).await;
                let stats = tc.start_stats();
                tracing::info!(
                    pool = warmed.pool,
                    block_download = warmed.bulk,
                    prewarm_ms = stats.prewarm().map(|took| took.as_millis()),
                    "tor connections opened ahead"
                );
            }))
        })
    });

    // ── Initial pass: RESILIENT retry loop (T8.7) ────────────────────────────
    // A foreground wallet must NEVER surface a hard sync error for a recoverable
    // (transient/transport) failure. On a transient error we retry with a capped backoff,
    // surfacing Disconnected (Swift maps state 0 → .disconnected) from the first transient
    // failure until an attempt reaches the server again (`report_attempt`); a NON-transient
    // error (config/logic) surfaces Error and then REVIVES with the [B4-16] capped backoff.
    // Panics → the supervisor → Error(2), NOT revived. A stop the host asked for before a
    // wallet change is neither: the session ends quietly (see the doc above).
    let mut initial_failures: u32 = 0;
    let mut revivals: u32 = 0;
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
            Err(err) => match initial_pass_failure(&err) {
                // The host stopped the session for a wallet change. Classified BEFORE the
                // transient and non-transient cases (`initial_pass_failure`), so none of their
                // handling runs: no backoff, no `Error(1)`, no tag-4 event, no revival. Idle is
                // the state a host's own stop leaves too.
                InitialPassFailure::EndQuietly => {
                    reporter.set_state(SyncState::Idle);
                    tracing::info!(
                        stopped_at_utc = %wall_clock_utc(),
                        "initial sync pass stopped for a wallet change — session ends"
                    );
                    return;
                }
                InitialPassFailure::RetryTransient => {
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
                InitialPassFailure::Revive => {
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
            },
        }
    };

    // Initial pass succeeded: Done + SyncDone event.
    reporter.set_state(SyncState::Done);
    reporter.push_event(FfiSlipstreamEvent {
        tag: 3,
        value: outcome.enhance.txs_stored,
    });

    if let Some(tc) = tor_conn.as_ref() {
        let stats = tc.start_stats();
        tracing::info!(
            state = ?stats.state(),
            bootstrap_ms = stats.bootstrap().as_millis(),
            first_connection_ms = stats.first_connection().map(|took| took.as_millis()),
            prewarmed = stats.prewarmed(),
            prewarm_ms = stats.prewarm().map(|took| took.as_millis()),
            pass_s = outcome.elapsed.as_secs_f64(),
            "tor start summary"
        );
    }

    // The sync is reported complete; what the pass deferred is fetched now.
    let deferred = run_deferred_enhancement(
        &config.engine,
        &reporter.progress,
        tor_conn.as_ref(),
        outcome.chain_tip,
        outcome.enhance.enhancements_pending,
        Some(outcome.elapsed),
    )
    .await;

    // Returns only when a catch-up pass is stopped for a wallet change; the session ends with it.
    follow_loop(
        &config,
        &reporter,
        tor_conn.as_ref(),
        outcome.chain_tip,
        deferred,
    )
    .await;
}

/// Aborts the task when dropped: the background work of a session ends with the session.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Transactions whose details one slice of the deferred enhancement fetches at most, over all
/// the rounds of its run: at the default concurrency of 8 a slice is some tens of seconds over
/// Tor, after which the session looks for a new block.
const DEFERRED_SLICE_TXIDS: usize = 256;

/// How the deferred enhancement after a pass ended.
#[derive(Debug)]
pub(crate) enum DeferredEnd {
    /// Nothing is left queued.
    Complete,
    /// A new block arrived, or the host is stopping the session: the catch-up pass goes first,
    /// and the rest follows it. The follow loop probes the tip at once ([`next_probe`]).
    NewBlock,
    /// A slice stored no transaction and left the queue as long as it was: the rest waits for
    /// the next pass.
    NoProgress,
    /// A slice failed with this error: the rest waits for the next pass.
    Failed(SlipstreamError),
    /// The host holds a broadcast guard ([`crate::BroadcastGuard`]): the run did not start, or
    /// stopped after the slice in flight, and the rest stays queued until the last guard is
    /// dropped. The follow loop watches for that release ([`NextProbe::AfterRelease`]).
    Held,
}

/// When the follow loop probes the tip after a run of the deferred enhancement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NextProbe {
    /// After the wait between probes: a mempool session, or a sleep.
    AfterWait,
    /// At once, without that wait.
    AtOnce,
    /// After the wait's sleep, or as soon as the host drops its last broadcast guard, whichever
    /// comes first: the deferred work the guard held back then resumes, after
    /// [`crate::broadcast::DEFERRED_RESUME_DELAY`]. No mempool session is held meanwhile.
    AfterRelease,
}

/// A run that a new block ended is followed by the tip probe at once, so that the catch-up
/// pass for that block is not held behind a mempool session, which the server would close
/// only at the block after it. A run a broadcast guard held back waits for the release. Any
/// other end waits as usual.
pub(crate) fn next_probe(end: &DeferredEnd) -> NextProbe {
    match end {
        DeferredEnd::NewBlock => NextProbe::AtOnce,
        DeferredEnd::Held => NextProbe::AfterRelease,
        DeferredEnd::Complete | DeferredEnd::NoProgress | DeferredEnd::Failed(_) => {
            NextProbe::AfterWait
        }
    }
}

/// What the deferred enhancement after a pass did.
#[derive(Debug)]
pub(crate) struct DeferredRun {
    pub(crate) end: DeferredEnd,
    pub(crate) slices: u32,
    /// The slices' stats, summed.
    pub(crate) stats: EnhanceStats,
    /// `Enhancement` requests still queued.
    pub(crate) pending: u64,
}

impl DeferredRun {
    /// A run that had nothing to do.
    fn nothing(pending: u64) -> Self {
        Self {
            end: DeferredEnd::Complete,
            slices: 0,
            stats: EnhanceStats::default(),
            pending,
        }
    }

    /// A run a broadcast guard kept from starting.
    fn held(pending: u64) -> Self {
        Self {
            end: DeferredEnd::Held,
            ..Self::nothing(pending)
        }
    }
}

/// What the deferred enhancement does after a slice that left work queued ([`after_slice`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AfterSlice {
    /// Runs the next slice.
    Continue,
    /// Stops for a broadcast guard ([`DeferredEnd::Held`]).
    Held,
    /// Stops for a new block or a host stopping the session ([`DeferredEnd::NewBlock`]).
    NewBlock,
}

/// Decides [`AfterSlice`] between two slices, when no fetch of the run is in flight: the safe
/// point to stop at for a broadcast guard. `stopping` is a host stopping the session, and
/// `new_block` the tip probe, awaited only when neither a guard nor a stop ends the run first.
/// The guard is checked again after the probe, which can take seconds over Tor, and wins over
/// its answer: without a new block the next slice would start after the host asked for the
/// guard, and with one the guard would be ready right next to the catch-up pass.
pub(crate) async fn after_slice(
    gate: &crate::broadcast::BroadcastGate,
    stopping: bool,
    new_block: impl std::future::Future<Output = bool>,
) -> AfterSlice {
    if gate.held() {
        return AfterSlice::Held;
    }
    if stopping {
        return AfterSlice::NewBlock;
    }
    let moved = new_block.await;
    if gate.held() {
        AfterSlice::Held
    } else if moved {
        AfterSlice::NewBlock
    } else {
        AfterSlice::Continue
    }
}

/// Runs slices of the deferred enhancement until none of the `pending` requests is left, a
/// slice fails or makes no progress, or `next` ends the run after a slice ([`AfterSlice`]).
/// `pending_now` is told the queue length after every slice.
///
/// Progress is a stored transaction or a shorter queue (a transaction the server does not know
/// leaves the queue without being stored). A status answer is not: the wallet asks for the
/// status of an unmined transaction again in every round, so it would keep a slice that
/// fetches nothing running back to back.
pub(crate) async fn drain_deferred<S, SFut, N, NFut>(
    pending: u64,
    mut slice: S,
    mut next: N,
    mut pending_now: impl FnMut(u64),
) -> DeferredRun
where
    S: FnMut() -> SFut,
    SFut: std::future::Future<Output = Result<EnhanceStats, SlipstreamError>>,
    N: FnMut() -> NFut,
    NFut: std::future::Future<Output = AfterSlice>,
{
    let mut run = DeferredRun::nothing(pending);
    while run.pending > 0 {
        let stats = match slice().await {
            Ok(stats) => stats,
            Err(err) => {
                tracing::warn!(%err, "deferred enhancement failed — the rest waits for the next pass");
                run.end = DeferredEnd::Failed(err);
                break;
            }
        };
        run.slices += 1;
        run.stats.merge(&stats);
        let progressed = stats.txs_stored > 0 || stats.enhancements_pending < run.pending;
        run.pending = stats.enhancements_pending;
        pending_now(run.pending);
        if run.pending == 0 {
            break;
        }
        if !progressed {
            run.end = DeferredEnd::NoProgress;
            break;
        }
        match next().await {
            AfterSlice::Continue => {}
            AfterSlice::Held => {
                run.end = DeferredEnd::Held;
                break;
            }
            AfterSlice::NewBlock => {
                run.end = DeferredEnd::NewBlock;
                break;
            }
        }
    }
    run
}

/// Fetches the enhancement the last pass deferred (`EngineConfig::defer_display_enhancement`),
/// after the pass was reported complete: `pending` requests, in slices
/// ([`drain_deferred`]), until the queue is empty or the chain moves past `tip`. The state stays
/// as the pass left it; `Progress::deferred_enhancements` counts down, and
/// `Progress::deferred_enhancing` is set meanwhile. While the host holds a broadcast guard
/// ([`Progress::broadcast_guard`]) no run starts, and a run in progress stops after the slice in
/// flight ([`DeferredEnd::Held`]): these fetches ask the server for the wallet's own
/// transactions by txid, and a broadcast sent next to them would let the server link it to
/// them. Within [`crate::broadcast::DEFERRED_RESUME_DELAY`] of the last guard's release, the
/// run waits out the rest of that delay first. A failure is logged and returned with the
/// run: the requests stay queued and are fetched after a later probe or pass, and the follow
/// loop counts a server that cannot be reached ([`after_deferred`]).
///
/// `scan_complete` is how long the pass took, when this follows it directly, for the log.
async fn run_deferred_enhancement(
    cfg: &EngineConfig,
    progress: &Arc<Progress>,
    tor: Option<&TorConn>,
    tip: u64,
    pending: u64,
    scan_complete: Option<Duration>,
) -> DeferredRun {
    progress.set_deferred_enhancements(pending);
    if pending == 0 || !cfg.defer_display_enhancement_enabled(tor.is_some()) {
        return DeferredRun::nothing(pending);
    }
    // Cleared when this returns, and when the host aborts the session in the middle of it.
    struct Enhancing<'a>(&'a Progress);
    impl Drop for Enhancing<'_> {
        fn drop(&mut self) {
            self.0.set_deferred_enhancing(false);
        }
    }
    // Marks the run in progress for a broadcast guard; dropped with the run, an abort included.
    let gate = progress.broadcast_gate();
    let Some(_ticket) = gate.begin_deferred_run().await else {
        tracing::debug!(
            deferred = pending,
            "deferred enhancement held back by a broadcast guard"
        );
        return DeferredRun::held(pending);
    };
    let started = Instant::now();
    progress.set_deferred_enhancing(true);
    let enhancing = Enhancing(progress);
    let run = drain_deferred(
        pending,
        || enhance_deferred(cfg, Some(progress.clone()), tor, DEFERRED_SLICE_TXIDS),
        || {
            // A host that is stopping the session is not kept waiting for the rest either. An
            // unreachable server ends the run through the slice that fails on it: a slice ends
            // once a few transaction fetches in a row have failed.
            after_slice(gate, progress.stop_requested(), async {
                matches!(probe_tip(cfg, tor).await, Ok(observed) if should_resync(tip, observed))
            })
        },
        |pending| progress.set_deferred_enhancements(pending),
    )
    .await;
    drop(enhancing);
    let background = started.elapsed();
    tracing::info!(
        end = ?run.end,
        slices = run.slices,
        deferred = pending,
        pending = run.pending,
        stored = run.stats.txs_stored,
        txid_requests = run.stats.txid_requests,
        txid_retries = run.stats.txid_retries,
        txid_failures = run.stats.txid_failures,
        txid_ms = %run.stats.txid_latency,
        txid_pool_hits = run.stats.txid_pool_hits,
        txid_pool_connects = run.stats.txid_pool_connects,
        background_s = background.as_secs_f64(),
        scan_complete_s = scan_complete.map(|pass| pass.as_secs_f64()),
        fully_enhanced_s = scan_complete
            .filter(|_| matches!(run.end, DeferredEnd::Complete))
            .map(|pass| (pass + background).as_secs_f64()),
        "deferred enhancement"
    );
    run
}

/// What the follow loop does with a run of the deferred enhancement: a run that failed because
/// the server could not be reached counts like a failed catch-up pass, so that an outage
/// during it is reported (`Idle`, then `Error(3)`) instead of read as `Done`. Returns when to
/// probe the tip next ([`next_probe`]).
fn after_deferred(
    run: &DeferredRun,
    failures: &mut FollowFailures,
    reporter: &SessionReporter,
    last_tip: u64,
) -> NextProbe {
    match &run.end {
        DeferredEnd::Failed(err) if err.counts_as_unreachable() => {
            report_catch_up_failure(err, failures, reporter, last_tip);
        }
        DeferredEnd::Failed(_) => {}
        // Slices that ran and did not fail reached the server.
        _ if run.slices > 0 => failures.catchup_ok(),
        _ => {}
    }
    next_probe(&run.end)
}

/// The follow loop's wait while a broadcast guard holds deferred work back: `sleep`, or until the
/// host drops its last guard, whichever comes first. The tip is probed next, so a catch-up pass
/// is never held back by a guard, and the held-back work resumes soon after the release.
async fn wait_for_release(gate: &crate::broadcast::BroadcastGate, sleep: Duration) {
    tokio::select! {
        () = tokio::time::sleep(sleep) => {}
        () = gate.released() => {}
    }
}

/// Follow-loop failure counts, kept apart so a good tip probe cannot clear failing catch-ups.
#[derive(Debug, Default)]
struct FollowFailures {
    probe: u32,
    catchup: u32,
}

impl FollowFailures {
    fn probe_failed(&mut self) {
        self.probe += 1;
    }
    fn probe_ok(&mut self) {
        self.probe = 0;
    }
    fn catchup_failed(&mut self) {
        self.catchup += 1;
    }
    fn catchup_ok(&mut self) {
        self.catchup = 0;
    }
    fn total(&self) -> u32 {
        self.probe + self.catchup
    }
}

/// Report a recoverable follow catch-up failure through the host's state and event sinks.
fn report_catch_up_failure(
    err: &SlipstreamError,
    failures: &mut FollowFailures,
    reporter: &SessionReporter,
    last_tip: u64,
) {
    if err.counts_as_unreachable() {
        failures.catchup_failed();
    }
    // After N consecutive failures, surface Error(3) so hosts can react.
    let total_failures = failures.total();
    if total_failures >= ENDPOINT_UNREACHABLE_THRESHOLD {
        tracing::error!(
            %err,
            probe_failures = failures.probe,
            catchup_failures = failures.catchup,
            total_failures,
            last_tip,
            failed_at_utc = %wall_clock_utc(),
            "follow catch-up pass persistently failing — surfacing endpoint unreachable"
        );
        reporter.set_state(SyncState::Error(3));
        reporter.push_event(FfiSlipstreamEvent { tag: 4, value: 3 });
    } else {
        tracing::warn!(
            %err,
            probe_failures = failures.probe,
            catchup_failures = failures.catchup,
            total_failures,
            last_tip,
            failed_at_utc = %wall_clock_utc(),
            "follow catch-up pass failed — will retry"
        );
        // T8.7: the wallet keeps its data at `last_tip`; Done, or Idle (Disconnected) once
        // the outage is declared.
        reporter.set_state(follow_state(total_failures));
    }
}

/// ── T8.1 follow loop: track the chain while the host keeps the task alive ────
/// Extracted verbatim from `run_session`'s success arm ([B4-16] revival refactor) —
/// behaviour unchanged. Returns only when the host stops a catch-up pass for a wallet change
/// (state set to `Idle` first, the same quiet end as the initial pass — see [`run_session`]),
/// and `run_session` then returns too. Otherwise it never returns; the host aborts the task on
/// stop()/free()/restart (tokio sleeps/awaits are abort-safe).
///
/// State contract (Deviation D3): Done between passes, Syncing during real catch-up
/// passes, Idle (Disconnected) from [`FOLLOW_OFFLINE_AFTER`] outstanding transport failures
/// until the wallet reaches the server tip again, `Error(3)` from
/// [`ENDPOINT_UNREACHABLE_THRESHOLD`]. Jitter (uniform [MIN, MAX] per cycle) defeats the timing
/// fingerprint a fixed cadence would leak.
async fn follow_loop(
    config: &SessionConfig,
    reporter: &SessionReporter,
    tor_conn: Option<&TorConn>,
    initial_tip: u64,
    initial_deferred: DeferredRun,
) {
    let mut last_tip = initial_tip;
    let mut failures = FollowFailures::default();
    // When to probe the tip: after the wait, or at once when a new block ended the deferred
    // enhancement that ran last.
    let mut probe = after_deferred(&initial_deferred, &mut failures, reporter, last_tip);
    drop(initial_deferred);
    // T8.2 mempool monitoring state (per-session). Non-fatal: a persistently failing
    // stream turns mempool off and the loop keeps tip-polling; the gate tries it again
    // after a back-off (`MempoolGate`). `seen_txids` persists across reconnects — and
    // across the gate turning mempool off and back on — because lightwalletd replays the
    // whole mempool on every reconnect (Deviation D6).
    let mut mempool = MempoolGate::default();
    let mut seen_txids: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    loop {
        // Between passes: hold a mempool session (surfaces 0-conf incoming) or jitter-sleep
        // while mempool is off. A live session blocks until the server closes the stream
        // on a new block (then we probe immediately) or its idle bound elapses
        // (`mempool::mempool_session_idle`: 60 s before NU7, 40 s from NU7); either way it
        // bounds the iteration cadence. Mempool failure is NON-FATAL (D6).
        // While an outage is declared the session is skipped, so the next probe comes after
        // one jitter sleep and recovery is not held back by a mempool session.
        let next = std::mem::replace(&mut probe, NextProbe::AfterWait);
        if next == NextProbe::AtOnce {
            tracing::debug!(last_tip, "follow: probing the tip at once");
        } else if next == NextProbe::AfterRelease {
            wait_for_release(
                reporter.progress.broadcast_gate(),
                follow_poll_jitter(rand::random::<f64>()),
            )
            .await;
        } else if failures.total() < FOLLOW_OFFLINE_AFTER && mempool.should_try(Instant::now()) {
            let idle = crate::mempool::mempool_session_idle(&config.engine.network, last_tip);
            match crate::mempool::run_session(
                &config.engine,
                Some(reporter.progress.clone()),
                &mut seen_txids,
                idle,
                tor_conn,
            )
            .await
            {
                Ok((end, stats)) => {
                    if mempool.on_ok() {
                        tracing::info!("follow: mempool monitoring back on");
                    }
                    tracing::debug!(
                        ?end,
                        received = stats.received,
                        hits = stats.stored_hits,
                        last_tip,
                        idle_secs = idle.as_secs(),
                        "follow: mempool session ended"
                    );
                }
                Err(err) => {
                    match mempool.on_err(Instant::now()) {
                        MempoolGateEvent::StillOn { failures } => tracing::warn!(
                            %err,
                            mempool_failures = failures,
                            "follow: mempool session failed (non-fatal)"
                        ),
                        MempoolGateEvent::TurnedOff { retry_in } => tracing::warn!(
                            %err,
                            cap = MEMPOOL_FAILURE_CAP,
                            retry_in_secs = retry_in.as_secs(),
                            "follow: mempool monitoring off after consecutive failures — tip polling continues"
                        ),
                        MempoolGateEvent::RetryFailed { retry_in } => tracing::warn!(
                            %err,
                            retry_in_secs = retry_in.as_secs(),
                            "follow: mempool retry failed — tip polling continues"
                        ),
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
        // A probe success resets only the probe count: catch-up failures survive it
        // (`FollowFailures`), so a server that answers the probe but fails every catch-up
        // still ends up Disconnected. Reaching the tip (unchanged tip, or a completed
        // catch-up) reports Done.
        let observed = match probe_tip(&config.engine, tor_conn).await {
            Ok(t) => t,
            Err(err) if err.is_transient() => {
                if err.counts_as_unreachable() {
                    failures.probe_failed();
                }
                // The tip check could not reach the server, so no download is failing
                // (see `Progress::note_attempt_failed`).
                reporter.progress.note_attempt_failed();
                // After N consecutive failures, surface Error(3) so hosts can react (e.g., switch
                // servers). Before the threshold, report Disconnected once the outage is
                // declared (`follow_state`), log and retry.
                let total_failures = failures.total();
                if total_failures >= ENDPOINT_UNREACHABLE_THRESHOLD {
                    tracing::error!(
                        %err,
                        probe_failures = failures.probe,
                        catchup_failures = failures.catchup,
                        total_failures,
                        "follow tip probe persistently failing — surfacing endpoint unreachable (host can switch servers)"
                    );
                    reporter.set_state(SyncState::Error(3));
                    reporter.push_event(FfiSlipstreamEvent { tag: 4, value: 3 });
                    continue;
                }
                reporter.set_state(follow_state(total_failures));
                if total_failures > FOLLOW_FAILURE_CAP {
                    tracing::warn!(
                        %err,
                        probe_failures = failures.probe,
                        catchup_failures = failures.catchup,
                        total_failures,
                        "follow tip probe failing repeatedly — still retrying (check connectivity)"
                    );
                } else {
                    tracing::warn!(
                        %err,
                        probe_failures = failures.probe,
                        catchup_failures = failures.catchup,
                        "follow tip probe failed (transient) — will retry"
                    );
                }
                continue;
            }
            Err(err) => {
                if err.counts_as_unreachable() {
                    failures.probe_failed();
                }
                // The tip check could not reach the server, so no download is failing
                // (see `Progress::note_attempt_failed`).
                reporter.progress.note_attempt_failed();
                // After N consecutive failures, surface Error(3) so hosts can react.
                let total_failures = failures.total();
                if total_failures >= ENDPOINT_UNREACHABLE_THRESHOLD {
                    tracing::error!(
                        %err,
                        probe_failures = failures.probe,
                        catchup_failures = failures.catchup,
                        total_failures,
                        "follow tip probe persistently failing (non-transient) — surfacing endpoint unreachable"
                    );
                    reporter.set_state(SyncState::Error(3));
                    reporter.push_event(FfiSlipstreamEvent { tag: 4, value: 3 });
                    continue;
                }
                reporter.set_state(follow_state(total_failures));
                tracing::warn!(
                    %err,
                    probe_failures = failures.probe,
                    catchup_failures = failures.catchup,
                    "follow tip probe failed (non-transient) — will retry"
                );
                continue;
            }
        };

        // Probe succeeded: reset probe failures and clear Error(3). Mempool failures
        // retain their own retry schedule in MempoolGate.
        failures.probe_ok();
        {
            let state = reporter.state.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(*state, SyncState::Error(3)) {
                drop(state);
                reporter.set_state(SyncState::Done);
            }
        }

        if !should_resync(last_tip, observed) {
            tracing::debug!(last_tip, observed, "follow: tip unchanged, no pass needed");
            // The wallet is at the server tip: synced, whatever an earlier outage reported.
            reporter.set_state(SyncState::Done);
            // What a new block interrupted, or an earlier failure left, goes on here.
            let deferred = run_deferred_enhancement(
                &config.engine,
                &reporter.progress,
                tor_conn,
                last_tip,
                reporter.progress.deferred_enhancements(),
                None,
            )
            .await;
            probe = after_deferred(&deferred, &mut failures, reporter, last_tip);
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
                failures.catchup_ok();
                reporter.set_state(SyncState::Done);
                reporter.push_event(FfiSlipstreamEvent {
                    tag: 3,
                    value: o.enhance.txs_stored,
                });
                let deferred = run_deferred_enhancement(
                    &config.engine,
                    &reporter.progress,
                    tor_conn,
                    last_tip,
                    o.enhance.enhancements_pending,
                    Some(o.elapsed),
                )
                .await;
                probe = after_deferred(&deferred, &mut failures, reporter, last_tip);
            }
            Err(err) => match catch_up_failure(&err) {
                // The host stopped the catch-up pass for a wallet change: end the session,
                // ahead of the failure handling below (which would revert to Done and poll
                // again). Idle, not Done: the host is about to change the wallet, so it is no
                // longer known to be synced to `last_tip`.
                CatchUpFailure::EndQuietly => {
                    reporter.set_state(SyncState::Idle);
                    tracing::info!(
                        last_tip,
                        stopped_at_utc = %wall_clock_utc(),
                        "follow catch-up pass stopped for a wallet change — session ends"
                    );
                    return;
                }
                // T8.7: a failed catch-up pass is RECOVERABLE — the wallet keeps its data at
                // last_tip. Track failures: Done, Idle once the outage is declared, and
                // Error(3) after the threshold.
                CatchUpFailure::StaySynced => {
                    report_catch_up_failure(&err, &mut failures, reporter, last_tip);
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SlipstreamError;
    use crate::error::{SqliteLock, WalletBusy};

    /// The stats of a slice that stored `stored` transactions and left `pending` queued.
    fn slice_stats(stored: u64, pending: u64) -> EnhanceStats {
        EnhanceStats {
            runs: 1,
            txs_stored: stored,
            enhancements_pending: pending,
            ..Default::default()
        }
    }

    /// Drains `pending` requests with the slices answering `slices` in turn and a new block
    /// after the slices numbered in `blocks`; returns the run and the queue lengths reported.
    async fn drained(
        pending: u64,
        slices: Vec<Result<EnhanceStats, SlipstreamError>>,
        blocks: &[u32],
    ) -> (DeferredRun, Vec<u64>) {
        let slices = std::cell::RefCell::new(std::collections::VecDeque::from(slices));
        let probes = std::cell::Cell::new(0u32);
        let reported = std::cell::RefCell::new(Vec::new());
        let run = drain_deferred(
            pending,
            || std::future::ready(slices.borrow_mut().pop_front().expect("a slice")),
            || {
                probes.set(probes.get() + 1);
                std::future::ready(if blocks.contains(&probes.get()) {
                    AfterSlice::NewBlock
                } else {
                    AfterSlice::Continue
                })
            },
            |pending| reported.borrow_mut().push(pending),
        )
        .await;
        assert!(slices.borrow().is_empty(), "every slice was run");
        (run, reported.into_inner())
    }

    /// The deferred enhancement runs slice after slice until the queue is empty, reports the
    /// queue after each, and sums the slices.
    #[tokio::test]
    async fn deferred_enhancement_drains_in_slices() {
        let (run, reported) = drained(
            600,
            vec![
                Ok(slice_stats(256, 344)),
                Ok(slice_stats(256, 88)),
                Ok(slice_stats(88, 0)),
            ],
            &[],
        )
        .await;
        assert!(matches!(run.end, DeferredEnd::Complete), "{:?}", run.end);
        assert_eq!(run.slices, 3);
        assert_eq!(run.pending, 0);
        assert_eq!(run.stats.txs_stored, 600);
        assert_eq!(reported, [344, 88, 0]);

        let (run, reported) = drained(0, vec![], &[]).await;
        assert!(matches!(run.end, DeferredEnd::Complete));
        assert_eq!(run.slices, 0);
        assert!(reported.is_empty(), "nothing deferred, nothing run");
    }

    /// A new block interrupts the deferred enhancement after the slice in flight: the pass
    /// goes first. A slice that fails, or that stores nothing and shortens nothing, ends it
    /// too, with the rest left queued.
    #[tokio::test]
    async fn deferred_enhancement_yields_to_a_new_block_and_stops_when_stuck() {
        let (run, reported) = drained(
            600,
            vec![Ok(slice_stats(256, 344)), Ok(slice_stats(256, 88))],
            &[2],
        )
        .await;
        assert!(matches!(run.end, DeferredEnd::NewBlock), "{:?}", run.end);
        assert_eq!((run.slices, run.pending), (2, 88));
        assert_eq!(reported, [344, 88]);

        let (run, _) = drained(
            600,
            vec![
                Ok(slice_stats(256, 344)),
                Err(SlipstreamError::Transport("no server in this test".into())),
            ],
            &[],
        )
        .await;
        assert!(matches!(run.end, DeferredEnd::Failed(_)), "{:?}", run.end);
        assert_eq!((run.slices, run.pending), (1, 344));

        let (run, _) = drained(600, vec![Ok(slice_stats(0, 600))], &[]).await;
        assert!(matches!(run.end, DeferredEnd::NoProgress), "{:?}", run.end);
        assert_eq!((run.slices, run.pending), (1, 600));
    }

    /// A failed slice ends the run with its error, for the follow loop to count.
    #[tokio::test]
    async fn a_failed_slice_ends_the_run_with_its_error() {
        let (run, _) = drained(
            600,
            vec![Err(SlipstreamError::Transport(
                "no server in this test".into(),
            ))],
            &[],
        )
        .await;
        assert!(
            matches!(run.end, DeferredEnd::Failed(SlipstreamError::Transport(_))),
            "{:?}",
            run.end
        );
    }

    /// A status answer is not progress. The wallet asks for the status of an unmined
    /// transaction again in every round, so a slice that sets a status, stores nothing and
    /// leaves the queue as it was ends the run: the next slice does not start at once.
    #[tokio::test]
    async fn a_status_answer_does_not_keep_the_slices_running() {
        let status_only = EnhanceStats {
            statuses_set: 1,
            ..slice_stats(0, 600)
        };
        let (run, _) = drained(600, vec![Ok(status_only)], &[]).await;
        assert!(matches!(run.end, DeferredEnd::NoProgress), "{:?}", run.end);
        assert_eq!((run.slices, run.pending), (1, 600));

        // A transaction the server does not know leaves the queue without being stored: that
        // is progress, and the next slice runs.
        let (run, _) = drained(
            600,
            vec![Ok(slice_stats(0, 599)), Ok(slice_stats(0, 599))],
            &[],
        )
        .await;
        assert!(matches!(run.end, DeferredEnd::NoProgress), "{:?}", run.end);
        assert_eq!(run.slices, 2);
    }

    /// A broadcast guard taken during a run stops it after the slice in flight, before the
    /// tip is probed, and leaves the rest queued.
    #[tokio::test]
    async fn a_broadcast_guard_stops_the_deferred_enhancement_after_the_slice_in_flight() {
        use std::future::Future as _;
        let progress = Arc::new(Progress::default());
        let gate = progress.broadcast_gate();
        let ticket = gate.begin_deferred_run().await.expect("no guard yet");
        let guard = std::cell::RefCell::new(None);
        let slices = std::cell::Cell::new(0u32);
        let probes = std::cell::Cell::new(0u32);
        let run = drain_deferred(
            600,
            || {
                slices.set(slices.get() + 1);
                // The host takes a guard while the first slice is in flight.
                if guard.borrow().is_none() {
                    *guard.borrow_mut() = Some(progress.broadcast_guard());
                }
                std::future::ready(Ok(slice_stats(256, 600 - 256 * u64::from(slices.get()))))
            },
            || {
                after_slice(gate, false, async {
                    probes.set(probes.get() + 1);
                    false
                })
            },
            |_| {},
        )
        .await;
        assert!(matches!(run.end, DeferredEnd::Held), "{:?}", run.end);
        assert_eq!((run.slices, run.pending), (1, 344));
        assert_eq!(probes.get(), 0, "stopped before the tip probe");
        let mut acquire = Box::pin(guard.into_inner().expect("taken"));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(
            acquire.as_mut().poll(&mut cx).is_pending(),
            "the guard waits until the run has ended"
        );
        drop(ticket);
        let _guard = acquire.await;
    }

    /// A guard taken while the tip is probed between two slices stops the run before the next
    /// slice, whatever the probe found: with no new block the next slice does not start, and
    /// with one the run ends `Held`, not `NewBlock`. Without a guard the probe decides.
    #[tokio::test]
    async fn a_broadcast_guard_taken_during_the_tip_probe_wins_over_its_answer() {
        for moved in [false, true] {
            let progress = Arc::new(Progress::default());
            let gate = progress.broadcast_gate();
            let ticket = gate.begin_deferred_run().await.expect("no guard yet");
            let guard = std::cell::RefCell::new(None);
            let slices = std::cell::Cell::new(0u32);
            let run = drain_deferred(
                600,
                || {
                    slices.set(slices.get() + 1);
                    std::future::ready(Ok(slice_stats(256, 600 - 256 * u64::from(slices.get()))))
                },
                || {
                    after_slice(gate, false, async {
                        // The host takes a guard while the probe is in flight.
                        *guard.borrow_mut() = Some(progress.broadcast_guard());
                        moved
                    })
                },
                |_| {},
            )
            .await;
            assert!(
                matches!(run.end, DeferredEnd::Held),
                "{moved}: {:?}",
                run.end
            );
            assert_eq!((run.slices, run.pending), (1, 344), "{moved}");
            drop(ticket);
            drop(guard);
        }
        let gate = crate::broadcast::BroadcastGate::default();
        assert_eq!(
            after_slice(&gate, false, async { true }).await,
            AfterSlice::NewBlock
        );
        assert_eq!(
            after_slice(&gate, false, async { false }).await,
            AfterSlice::Continue
        );
        assert_eq!(
            after_slice(&gate, true, async {
                unreachable!("no probe when stopping")
            })
            .await,
            AfterSlice::NewBlock
        );
    }

    /// A deferred enhancement started while a broadcast guard is held (after a catch-up pass,
    /// say) does not run: the work stays queued, nothing is fetched, and the follow loop waits
    /// for the release. After the release it starts, no sooner than the resume delay.
    #[tokio::test(start_paused = true)]
    async fn a_deferred_run_does_not_start_while_a_broadcast_guard_is_held() {
        let progress = Arc::new(Progress::default());
        let mut cfg = EngineConfig::new(
            crate::Network::TestNetwork,
            std::path::PathBuf::from("/nonexistent/slipstream-broadcast-guard-test.db"),
            crate::config::Endpoint {
                host: "localhost".into(),
                port: 9067,
                tls: false,
            },
            crate::ohttp::OhttpNetworks::default(),
        );
        // Deferred without Tor, so that the run is gated without a Tor client.
        cfg.defer_display_enhancement = crate::DeferDisplayEnhancement::Always;
        let guard = progress.broadcast_guard().await;
        // Boxed: the enhancement future is too large for a test thread's stack in debug builds.
        let run = Box::pin(run_deferred_enhancement(
            &cfg, &progress, None, 100, 40, None,
        ))
        .await;
        assert!(matches!(run.end, DeferredEnd::Held), "{:?}", run.end);
        assert_eq!((run.slices, run.pending), (0, 40));
        assert_eq!(progress.deferred_enhancements(), 40, "still queued");
        assert!(!progress.deferred_enhancing());
        assert_eq!(next_probe(&run.end), NextProbe::AfterRelease);

        // The follow loop's wait ends at the release, not at the end of its sleep.
        let wait_started = Instant::now();
        let waiting = wait_for_release(progress.broadcast_gate(), Duration::from_secs(30));
        tokio::pin!(waiting);
        tokio::select! {
            () = &mut waiting => panic!("a held guard ended the wait"),
            () = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
        drop(guard);
        waiting.await;
        assert_eq!(wait_started.elapsed(), Duration::from_secs(3));

        // Released: the next run gets in, after the delay. (The run itself is not driven here:
        // it would open the wallet and reach the server.)
        let released = Instant::now();
        let ticket = progress.broadcast_gate().begin_deferred_run().await;
        assert!(
            ticket.is_some(),
            "the held-back run starts after the release"
        );
        assert!(released.elapsed() >= crate::broadcast::DEFERRED_RESUME_DELAY);
    }

    /// With Tor off nothing is deferred: a held broadcast guard changes nothing, and taking
    /// one is ready at once.
    #[tokio::test]
    async fn a_broadcast_guard_changes_nothing_with_tor_off() {
        use std::future::Future as _;
        let progress = Arc::new(Progress::default());
        let cfg = EngineConfig::new(
            crate::Network::TestNetwork,
            std::path::PathBuf::from("/nonexistent/slipstream-broadcast-guard-test.db"),
            crate::config::Endpoint {
                host: "localhost".into(),
                port: 9067,
                tls: false,
            },
            crate::ohttp::OhttpNetworks::default(),
        );
        assert!(!cfg.defer_display_enhancement_enabled(false));
        let mut acquire = std::pin::pin!(progress.broadcast_guard());
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let std::task::Poll::Ready(_guard) = acquire.as_mut().poll(&mut cx) else {
            panic!("a guard with Tor off is ready at once");
        };
        let run = Box::pin(run_deferred_enhancement(
            &cfg, &progress, None, 100, 40, None,
        ))
        .await;
        assert!(matches!(run.end, DeferredEnd::Complete), "{:?}", run.end);
        assert_eq!((run.slices, run.pending), (0, 40));
        assert_eq!(next_probe(&run.end), NextProbe::AfterWait);
    }

    /// Only a new block makes the follow loop probe the tip at once: the catch-up pass for it
    /// is not held behind a mempool session.
    #[test]
    fn a_new_block_is_probed_at_once() {
        assert_eq!(next_probe(&DeferredEnd::NewBlock), NextProbe::AtOnce);
        for end in [
            DeferredEnd::Complete,
            DeferredEnd::NoProgress,
            DeferredEnd::Failed(SlipstreamError::Transport("offline".into())),
        ] {
            assert_eq!(next_probe(&end), NextProbe::AfterWait, "{end:?}");
        }
    }

    /// A run of the deferred enhancement that ended with `end` after `slices` slices.
    fn deferred_run(end: DeferredEnd, slices: u32) -> DeferredRun {
        DeferredRun {
            end,
            slices,
            ..DeferredRun::nothing(600)
        }
    }

    /// A deferred enhancement that fails because the server cannot be reached counts like a
    /// failed catch-up pass: the state leaves `Done` and reaches `Error(3)`, so that the host
    /// can switch servers. A failure of another kind, and a run that did nothing, change
    /// nothing; a run that reached the server clears the count.
    #[test]
    fn an_unreachable_server_during_the_deferred_enhancement_is_reported() {
        let reporter = reporter();
        reporter.set_state(SyncState::Done);
        let mut failures = FollowFailures::default();
        let unreachable = || {
            deferred_run(
                DeferredEnd::Failed(SlipstreamError::Transport("offline".into())),
                0,
            )
        };
        for failed in 1..ENDPOINT_UNREACHABLE_THRESHOLD {
            let probe = after_deferred(&unreachable(), &mut failures, &reporter, 1);
            assert_eq!(probe, NextProbe::AfterWait);
            assert_eq!(*reporter.state.lock().unwrap(), follow_state(failed));
        }
        after_deferred(&unreachable(), &mut failures, &reporter, 1);
        assert_eq!(*reporter.state.lock().unwrap(), SyncState::Error(3));

        // Not the server: nothing is counted.
        let mut failures = FollowFailures::default();
        let local = deferred_run(
            DeferredEnd::Failed(SlipstreamError::Wallet("database is locked".into())),
            0,
        );
        after_deferred(&local, &mut failures, &reporter, 1);
        assert_eq!(failures.total(), 0);

        // A run that reached the server clears what an earlier one counted; one that had
        // nothing to do does not.
        after_deferred(&unreachable(), &mut failures, &reporter, 1);
        assert_eq!(failures.total(), 1);
        after_deferred(
            &deferred_run(DeferredEnd::Complete, 0),
            &mut failures,
            &reporter,
            1,
        );
        assert_eq!(failures.total(), 1);
        let probe = after_deferred(
            &deferred_run(DeferredEnd::NewBlock, 1),
            &mut failures,
            &reporter,
            1,
        );
        assert_eq!(failures.total(), 0);
        assert_eq!(probe, NextProbe::AtOnce);
    }

    /// A busy wallet error, as `SlipstreamError::wallet` builds it from `SQLITE_BUSY_SNAPSHOT`.
    fn wallet_busy(message: &str) -> SlipstreamError {
        SlipstreamError::WalletBusy(WalletBusy::new(SqliteLock::Busy, message.into()))
    }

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
        // `run_pass_with_retry` returns a wallet-change stop before it ever asks; even if it
        // did ask, the answer is no.
        let stop = SlipstreamError::StoppedForWalletChange;
        assert!(should_retry(&stop, 1).is_none());
    }

    /// A busy wallet is retried on the same ladder as a transport failure, and only as long.
    #[test]
    fn should_retry_wallet_busy_on_the_transient_ladder() {
        let busy = wallet_busy("put_orchard_subtree_roots: database is locked");
        assert_eq!(should_retry(&busy, 1), Some(Duration::from_secs(5)));
        assert_eq!(should_retry(&busy, 2), Some(Duration::from_secs(15)));
        assert!(should_retry(&busy, PASS_RETRY_MAX + 1).is_none());
    }

    /// `should_retry` names `is_transient()`'s variants itself: every variant is retried exactly
    /// when it is transient or a busy wallet.
    #[test]
    fn should_retry_is_transient_or_wallet_busy() {
        let cases = [
            SlipstreamError::Config("invalid".into()),
            SlipstreamError::Transport("timeout".into()),
            SlipstreamError::Discontinuity {
                at: 1,
                detail: "prev-hash mismatch".into(),
            },
            SlipstreamError::Wallet("local".into()),
            wallet_busy("database is locked"),
            SlipstreamError::MisbehavingServer,
            SlipstreamError::UtxoRefresh(crate::error::UtxoRefreshFault::WatchWindowKeptGrowing),
            SlipstreamError::PolicyDenied("inner 403".into()),
            SlipstreamError::RateLimited("outer 429".into()),
            SlipstreamError::RequestTooLarge("outer 413".into()),
            SlipstreamError::Stopped,
            SlipstreamError::StoppedForWalletChange,
            SlipstreamError::ScanContinuity { at: 1 },
            SlipstreamError::WireCollapse {
                measured_mbps: 0.0,
                floor_mbps: 1.0,
            },
            SlipstreamError::EndpointUnreachable {
                attempts: 5,
                last: "offline".into(),
            },
        ];
        for err in cases {
            let expected = err.is_transient() || matches!(err, SlipstreamError::WalletBusy(_));
            assert_eq!(should_retry(&err, 1).is_some(), expected, "{err:?}");
        }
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

    // ── What the session does with a failed pass ─────────────────────────────
    //
    // One table per decision the loops `match` on. Each covers the host's wallet-change stop,
    // the engine's closed-channel `Stopped` (no request from the host: it must NOT end a session
    // quietly), a transient transport failure and a non-transient wallet failure, so deciding
    // the stop after any other case fails a row.

    #[test]
    fn a_failed_pass_returns_the_stop_retries_or_gives_up() {
        use FailedPassAction::{GiveUp, RetryAfter, ReturnStop};
        // (error, number of the attempt that failed, what `run_pass_with_retry` does, whether
        // the failure counts as a failed attempt)
        let table = [
            (
                SlipstreamError::StoppedForWalletChange,
                1,
                ReturnStop,
                false,
            ),
            (
                SlipstreamError::StoppedForWalletChange,
                PASS_RETRY_MAX + 1,
                ReturnStop,
                false,
            ),
            (SlipstreamError::Stopped, 1, GiveUp, true),
            (
                SlipstreamError::Transport("timed out after 30s".into()),
                1,
                RetryAfter(Duration::from_secs(5)),
                true,
            ),
            (
                SlipstreamError::Transport("stream idle timeout".into()),
                2,
                RetryAfter(Duration::from_secs(15)),
                true,
            ),
            (
                SlipstreamError::Transport("connect refused".into()),
                PASS_RETRY_MAX + 1,
                GiveUp,
                true,
            ),
            (
                SlipstreamError::Wallet("database is locked".into()),
                1,
                GiveUp,
                true,
            ),
            (
                wallet_busy("put_sapling_subtree_roots: database is locked"),
                1,
                RetryAfter(Duration::from_secs(5)),
                true,
            ),
            (
                wallet_busy("put_sapling_subtree_roots: database is locked"),
                2,
                RetryAfter(Duration::from_secs(15)),
                true,
            ),
            (
                wallet_busy("put_sapling_subtree_roots: database is locked"),
                PASS_RETRY_MAX + 1,
                GiveUp,
                true,
            ),
        ];
        for (err, attempt, action, counted) in &table {
            let decided = failed_pass_action(err, *attempt);
            assert_eq!(decided, *action, "{err} (attempt {attempt})");
            assert_eq!(
                decided.counts_as_failed_attempt(),
                *counted,
                "{err} (attempt {attempt}): failed-attempt bookkeeping"
            );
        }
    }

    #[test]
    fn a_failed_initial_pass_ends_quietly_retries_or_revives() {
        use InitialPassFailure::{EndQuietly, RetryTransient, Revive};
        let table = [
            (SlipstreamError::StoppedForWalletChange, EndQuietly),
            (SlipstreamError::Stopped, Revive),
            (
                SlipstreamError::Transport("connect refused".into()),
                RetryTransient,
            ),
            (SlipstreamError::Wallet("database is locked".into()), Revive),
            // Reaches the session only once the pass ladder spent its retries on it.
            (wallet_busy("database is locked"), Revive),
            (SlipstreamError::Config("bad birthday".into()), Revive),
            (SlipstreamError::MisbehavingServer, Revive),
            (SlipstreamError::ScanContinuity { at: 663_195 }, Revive),
        ];
        for (err, expected) in &table {
            assert_eq!(initial_pass_failure(err), *expected, "{err}");
        }
    }

    #[test]
    fn a_failed_catch_up_pass_ends_quietly_or_stays_synced() {
        use CatchUpFailure::{EndQuietly, StaySynced};
        let table = [
            (SlipstreamError::StoppedForWalletChange, EndQuietly),
            (SlipstreamError::Stopped, StaySynced),
            (
                SlipstreamError::Transport("stream idle timeout".into()),
                StaySynced,
            ),
            (
                SlipstreamError::Wallet("database is locked".into()),
                StaySynced,
            ),
            (wallet_busy("database is locked"), StaySynced),
            (SlipstreamError::Config("bad birthday".into()), StaySynced),
            (SlipstreamError::MisbehavingServer, StaySynced),
            (SlipstreamError::ScanContinuity { at: 663_195 }, StaySynced),
        ];
        for (err, expected) in &table {
            assert_eq!(catch_up_failure(err), *expected, "{err}");
        }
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
                FOLLOW_OFFLINE_AFTER < ENDPOINT_UNREACHABLE_THRESHOLD,
                "Disconnected comes before the endpoint-unreachable Error(3)"
            );
            assert!(
                FOLLOW_OFFLINE_AFTER as u64 * FOLLOW_POLL_MAX_SECS <= 120,
                "jitter alone must not delay Disconnected past two minutes"
            );
            assert!(
                RECONNECT_POLL.as_millis() <= 2000 && RECONNECT_POLL.as_millis() > 0,
                "the reconnect check must be below the host's 2s poll"
            );
        }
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
            assert!(
                MEMPOOL_RETRY_FIRST.as_secs() > 0
                    && MEMPOOL_RETRY_FIRST.as_secs() <= MEMPOOL_RETRY_MAX.as_secs(),
                "the back-off starts above zero and never shrinks"
            );
        }
    }

    // ── Mempool gate ─────────────────────────────────────────────────────────

    /// Failures below the cap keep mempool on.
    #[test]
    fn mempool_gate_stays_on_below_the_cap() {
        let now = Instant::now();
        let mut gate = MempoolGate::default();
        for failures in 1..MEMPOOL_FAILURE_CAP {
            assert_eq!(gate.on_err(now), MempoolGateEvent::StillOn { failures });
            assert!(gate.should_try(now), "below the cap, mempool stays on");
        }
    }

    /// At the cap mempool turns off. It is retried after 60 s, then 120 s, 240 s, 480 s,
    /// and then every 600 s.
    #[test]
    fn mempool_gate_retries_with_a_doubling_back_off_capped_at_ten_minutes() {
        let mut now = Instant::now();
        let mut gate = MempoolGate::default();
        for _ in 1..MEMPOOL_FAILURE_CAP {
            gate.on_err(now);
        }
        assert_eq!(
            gate.on_err(now),
            MempoolGateEvent::TurnedOff {
                retry_in: Duration::from_secs(60)
            }
        );
        assert!(!gate.should_try(now), "off at the cap");
        let waits = [60, 120, 240, 480, 600, 600];
        for (i, secs) in waits.iter().copied().enumerate() {
            let wait = Duration::from_secs(secs);
            assert!(
                !gate.should_try(now + wait - Duration::from_secs(1)),
                "still off just before {secs} s"
            );
            now += wait;
            assert!(gate.should_try(now), "retried after {secs} s");
            if let Some(next) = waits.get(i + 1) {
                assert_eq!(
                    gate.on_err(now),
                    MempoolGateEvent::RetryFailed {
                        retry_in: Duration::from_secs(*next)
                    }
                );
            }
        }
    }

    /// The follow loop reads the gate once per pass, so a retry fires some time after its
    /// deadline. If it fails, the next wait counts from that attempt, not from the deadline
    /// it missed.
    #[test]
    fn mempool_gate_counts_the_next_wait_from_a_late_retry() {
        let now = Instant::now();
        let mut gate = MempoolGate::default();
        for _ in 0..MEMPOOL_FAILURE_CAP {
            gate.on_err(now);
        }
        let deadline = now + MEMPOOL_RETRY_FIRST;
        let late = deadline + Duration::from_secs(25);
        assert!(gate.should_try(late), "a pass after the deadline retries");
        assert_eq!(
            gate.on_err(late),
            MempoolGateEvent::RetryFailed {
                retry_in: Duration::from_secs(120)
            }
        );
        assert!(
            !gate.should_try(late + Duration::from_secs(119)),
            "the 120 s wait counts from the late attempt"
        );
        assert!(
            gate.should_try(late + Duration::from_secs(120)),
            "retried 120 s after the late attempt"
        );
    }

    /// A session that ends without error resets everything: the gate is on at once, and the
    /// count and the back-off start over.
    #[test]
    fn mempool_gate_ok_resets_everything() {
        let now = Instant::now();
        let mut gate = MempoolGate::default();
        for _ in 0..MEMPOOL_FAILURE_CAP {
            gate.on_err(now);
        }
        let retry_at = now + MEMPOOL_RETRY_FIRST;
        assert!(gate.should_try(retry_at));
        gate.on_err(retry_at); // the first retry fails: off again, for 120 s
        assert!(!gate.should_try(retry_at));
        assert!(
            gate.on_ok(),
            "a session that succeeds turns monitoring back on"
        );
        assert!(gate.should_try(retry_at), "on again at once");
        for failures in 1..MEMPOOL_FAILURE_CAP {
            assert_eq!(gate.on_err(now), MempoolGateEvent::StillOn { failures });
        }
        assert_eq!(
            gate.on_err(now),
            MempoolGateEvent::TurnedOff {
                retry_in: MEMPOOL_RETRY_FIRST
            }
        );

        // An Ok below the cap resets the count too, and reports no transition.
        let mut gate = MempoolGate::default();
        gate.on_err(now);
        gate.on_err(now);
        assert!(!gate.on_ok(), "mempool was never off");
        assert_eq!(gate.on_err(now), MempoolGateEvent::StillOn { failures: 1 });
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

    // ── Endpoint unreachable threshold ───────────────────────────────────────

    #[test]
    fn endpoint_unreachable_threshold_is_sane() {
        const {
            assert!(
                ENDPOINT_UNREACHABLE_THRESHOLD >= 3,
                "threshold must be high enough to tolerate brief transient failures"
            );
            assert!(
                ENDPOINT_UNREACHABLE_THRESHOLD <= FOLLOW_FAILURE_CAP,
                "threshold must be <= escalation cap for coherent log progression"
            );
        }
    }

    #[test]
    fn endpoint_unreachable_threshold_is_five() {
        assert_eq!(
            ENDPOINT_UNREACHABLE_THRESHOLD, 5,
            "threshold must be 5 (roughly 1-2 minutes at 10-30s jitter)"
        );
    }

    #[test]
    fn local_catchup_errors_do_not_surface_endpoint_unreachable() {
        for err in [
            SlipstreamError::Config("invalid".into()),
            SlipstreamError::Wallet("database is locked".into()),
            wallet_busy("database is locked"),
            SlipstreamError::Discontinuity {
                at: 1,
                detail: "prev-hash mismatch".into(),
            },
            SlipstreamError::ScanContinuity { at: 1 },
            SlipstreamError::Stopped,
        ] {
            let reporter = reporter();
            let mut failures = FollowFailures::default();
            for _ in 0..=ENDPOINT_UNREACHABLE_THRESHOLD {
                failures.probe_ok();
                report_catch_up_failure(&err, &mut failures, &reporter, 1);
                assert_eq!(
                    *reporter.state.lock().unwrap(),
                    SyncState::Done,
                    "local failure must keep the wallet synced: {err:?}"
                );
                assert!(reporter.events.lock().unwrap().is_empty());
            }
            assert_eq!(failures.total(), 0, "{err:?}");
        }
    }

    #[test]
    fn transport_catchup_errors_surface_endpoint_unreachable_at_threshold() {
        let reporter = reporter();
        let mut failures = FollowFailures::default();
        let err = SlipstreamError::Transport("offline".into());
        for pass in 1..ENDPOINT_UNREACHABLE_THRESHOLD {
            failures.probe_ok();
            report_catch_up_failure(&err, &mut failures, &reporter, 1);
            assert_eq!(
                *reporter.state.lock().unwrap(),
                follow_state(pass),
                "Done, then Disconnected from FOLLOW_OFFLINE_AFTER on"
            );
            assert!(reporter.events.lock().unwrap().is_empty());
        }
        failures.probe_ok();
        report_catch_up_failure(&err, &mut failures, &reporter, 1);
        assert_eq!(*reporter.state.lock().unwrap(), SyncState::Error(3));
        let events = reporter.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].tag, 4);
        assert_eq!(events[0].value, 3);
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
            crate::ohttp::OhttpNetworks::default(),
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
        let boot = bootstrap_tor_with_retry(
            &r,
            false,
            || None,
            || {
                attempts.set(attempts.get() + 1);
                let first = attempts.get() == 1;
                let state = r.state();
                with_deadline(async move {
                    if first {
                        std::future::pending::<()>().await;
                    }
                    assert_eq!(state, SyncState::Idle, "the retry runs while Idle");
                    7u8
                })
            },
        );
        let out = tokio::time::timeout(Duration::from_secs(600), boot)
            .await
            .expect("a stuck bootstrap must be cut by the deadline, not hang");
        assert_eq!(out.expect("the retry succeeds"), 7);
        assert_eq!(
            r.state(),
            SyncState::Syncing,
            "Syncing again once Tor is up"
        );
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

    /// A wallet-class failure is not a connectivity problem: no Idle, no retry — the state is
    /// left to the caller's Error path, exactly as before.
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

    /// A busy wallet is retried on the transport ladder, but it is not a connectivity problem:
    /// it fails before the tip refresh (subtree roots, `update_chain_tip`) while the server is
    /// reachable, so it keeps Syncing through the retry sleep and the next attempt — never Idle.
    #[tokio::test(start_paused = true)]
    async fn wallet_busy_keeps_syncing_through_the_retry() {
        let r = reporter();
        r.set_state(SyncState::Syncing);
        let attempts = std::cell::Cell::new(0u32);
        let started = tokio::time::Instant::now();
        let out = retry_pass(&r.progress, Some(&r), || {
            attempts.set(attempts.get() + 1);
            let n = attempts.get();
            let r = r.clone();
            async move {
                assert_eq!(r.state(), SyncState::Syncing, "attempt {n} starts Syncing");
                if n == 1 {
                    // No tip refresh: the lock was lost before `update_chain_tip` succeeded.
                    return Err(wallet_busy(
                        "wallet db: update_chain_tip: database is locked",
                    ));
                }
                assert_eq!(started.elapsed(), pass_retry_sleep(1));
                tokio::time::sleep(RECONNECT_POLL * 5).await;
                assert_eq!(r.state(), SyncState::Syncing, "no Idle while it runs");
                Ok(n)
            }
        })
        .await;
        assert_eq!(out.expect("second attempt succeeds"), 2);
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

    /// Below FOLLOW_OFFLINE_AFTER failures the follow loop stays Done; from the threshold on it
    /// reports Idle, however many failures follow; a reset count (tip reached) is Done again.
    #[test]
    fn follow_state_declares_an_outage_at_the_threshold() {
        for failures in 0..FOLLOW_OFFLINE_AFTER {
            assert_eq!(
                follow_state(failures),
                SyncState::Done,
                "a blip keeps synced"
            );
        }
        assert_eq!(follow_state(FOLLOW_OFFLINE_AFTER), SyncState::Idle);
        assert_eq!(
            follow_state(FOLLOW_OFFLINE_AFTER + 1),
            SyncState::Idle,
            "a failed catch-up after the threshold stays Idle"
        );
    }

    /// An endpoint that answers tip probes but fails every catch-up pass must reach the
    /// endpoint-unreachable escalation (Error(3)) after `ENDPOINT_UNREACHABLE_THRESHOLD` passes;
    /// the probe successes in between must not reset the catch-up count.
    #[test]
    fn catchup_failures_survive_successful_tip_probes() {
        let mut failures = FollowFailures::default();
        let mut escalated_at = None;
        for pass in 1..=6 {
            failures.probe_ok();
            failures.catchup_failed();
            if escalated_at.is_none() && failures.total() >= ENDPOINT_UNREACHABLE_THRESHOLD {
                escalated_at = Some(pass);
            }
        }
        assert_eq!(escalated_at, Some(ENDPOINT_UNREACHABLE_THRESHOLD));

        failures.catchup_ok();
        assert_eq!(failures.total(), 0, "a successful pass clears the count");
        failures.probe_failed();
        failures.probe_ok();
        assert_eq!(failures.total(), 0);
    }

    fn startup_test_config() -> SessionConfig {
        let mut engine = EngineConfig::new(
            crate::Network::TestNetwork,
            std::path::PathBuf::from("/unused-startup-test.db"),
            crate::config::Endpoint {
                host: "localhost".into(),
                port: 9067,
                tls: false,
            },
            crate::ohttp::OhttpNetworks::default(),
        );
        engine.fetch_streams = 0;
        SessionConfig {
            engine,
            accounts: Vec::new(),
            tor: Some(TorSessionConfig {
                dir: std::path::PathBuf::from("/nonexistent-slipstream-startup-test-directory"),
                dangerously_trust_everyone: false,
            }),
        }
    }

    fn startup_test_reporter() -> SessionReporter {
        SessionReporter {
            progress: Arc::new(Progress::default()),
            state: Arc::new(Mutex::new(SyncState::Idle)),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    // Mutating prepare to publish as soon as bootstrap returns must fail this
    // test even when the status source has not become ready for traffic.
    #[tokio::test(start_paused = true)]
    async fn tor_startup_fresh_bootstrap_waits_for_traffic_readiness() {
        use crate::tor_startup::TorStartupPhase;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let control = TorStartupControl::new(40, Instant::now() + Duration::from_secs(60));
        let remembered = AtomicUsize::new(0);
        let requests = AtomicUsize::new(0);
        let (_ready, updates) = tokio::sync::mpsc::unbounded_channel::<bool>();
        let prepare = prepare_tor_connection(std::future::ready(Ok(())), true, |_| {
            (
                false,
                futures_util::stream::unfold(updates, |mut rx| async {
                    rx.recv().await.map(|ready| (ready, rx))
                }),
            )
        });
        let startup = admit_tor_preparation(Some(&control), prepare, |_| {
            remembered.fetch_add(1, Ordering::SeqCst);
        });
        tokio::pin!(startup);
        let request_loop = async {
            if startup.as_mut().await.is_ok() {
                requests.fetch_add(1, Ordering::SeqCst);
            }
        };
        tokio::pin!(request_loop);
        assert!(
            futures_util::poll!(&mut request_loop).is_pending(),
            "bootstrap completion must not admit requests before traffic readiness"
        );
        assert_eq!(control.snapshot().phase, TorStartupPhase::Starting);
        assert_eq!(remembered.load(Ordering::SeqCst), 0);
        assert_eq!(requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_readiness_cancelled_during_ready_poll_never_publishes() {
        use crate::tor_startup::TorStartupPhase;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let control = TorStartupControl::new(42, Instant::now() + Duration::from_secs(60));
        let remembered = AtomicUsize::new(0);
        let requests = AtomicUsize::new(0);
        let prepare = prepare_tor_connection(std::future::ready(Ok(())), true, |_| {
            // Readiness may arrive in the same poll that retires this generation.
            control.cancel();
            (true, futures_util::stream::empty())
        });
        let result = admit_tor_preparation(Some(&control), prepare, |_| {
            remembered.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        if result.is_ok() {
            requests.fetch_add(1, Ordering::SeqCst);
        }
        assert_eq!(result, Err(TorStartupPhase::Cancelled));
        assert_eq!(control.snapshot().phase, TorStartupPhase::Cancelled);
        assert_eq!(
            remembered.load(Ordering::SeqCst),
            0,
            "cancelled startup must not publish a connection even within its readiness poll"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 0);
    }

    struct ReadinessPreparation {
        control: TorStartupControl,
        future: Option<
            futures_util::future::BoxFuture<
                'static,
                Result<(), crate::tor_startup::TorStartupPhase>,
            >,
        >,
        admission: Option<tokio::sync::OwnedMutexGuard<()>>,
        updates: Option<tokio::sync::mpsc::UnboundedSender<bool>>,
        remembered: Arc<std::sync::atomic::AtomicUsize>,
        requests: Arc<std::sync::atomic::AtomicUsize>,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ReadinessPreparation {
        async fn new(bounded: bool, initially_ready: bool, failures: usize) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            let control = TorStartupControl::new(41, Instant::now() + Duration::from_secs(60));
            let worker_control = control.clone();
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            let admission = Some(Arc::clone(&lock).lock_owned().await);
            let (updates, receiver) = tokio::sync::mpsc::unbounded_channel();
            let remembered = Arc::new(AtomicUsize::new(0));
            let worker_remembered = Arc::clone(&remembered);
            let requests = Arc::new(AtomicUsize::new(0));
            let worker_requests = Arc::clone(&requests);
            let attempts = Arc::new(AtomicUsize::new(0));
            let worker_attempts = Arc::clone(&attempts);
            let future = Box::pin(async move {
                let prepare = async {
                    let _guard = lock.lock().await;
                    prepare_tor_connection(
                        bootstrap_tor_with_retry(
                            &startup_test_reporter(),
                            bounded,
                            || None,
                            || {
                                let attempt = worker_attempts.fetch_add(1, Ordering::SeqCst);
                                std::future::ready(if attempt < failures {
                                    Err(SlipstreamError::Transport("injected retry".into()))
                                } else {
                                    Ok(())
                                })
                            },
                        ),
                        bounded,
                        |_| {
                            (
                                initially_ready,
                                futures_util::stream::unfold(receiver, |mut rx| async {
                                    rx.recv().await.map(|ready| (ready, rx))
                                }),
                            )
                        },
                    )
                    .await
                };
                let startup = bounded.then_some(&worker_control);
                let result = admit_tor_preparation(startup, prepare, |_| {
                    worker_remembered.fetch_add(1, Ordering::SeqCst);
                })
                .await;
                if result.is_ok() {
                    worker_requests.fetch_add(1, Ordering::SeqCst);
                }
                result
            });
            Self {
                control,
                future: Some(future),
                admission,
                updates: Some(updates),
                remembered,
                requests,
                attempts,
            }
        }

        async fn poll(
            &mut self,
        ) -> std::task::Poll<Result<(), crate::tor_startup::TorStartupPhase>> {
            futures_util::poll!(self.future.as_mut().unwrap().as_mut())
        }

        fn assert_counts(&self, remembered: usize, requests: usize) {
            use std::sync::atomic::Ordering;
            assert_eq!(self.remembered.load(Ordering::SeqCst), remembered);
            assert_eq!(self.requests.load(Ordering::SeqCst), requests);
        }

        fn assert_retired(&self) {
            self.assert_counts(0, 0);
            if let Some(updates) = &self.updates {
                assert!(
                    updates.send(true).is_err(),
                    "retired startup must drop its readiness source"
                );
            }
            self.assert_counts(0, 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_readiness_arrives_within_original_budget() {
        use std::sync::atomic::Ordering;
        let start = Instant::now();
        let mut test = ReadinessPreparation::new(true, false, 1).await;
        assert!(test.poll().await.is_pending());
        tokio::time::advance(Duration::from_secs(40)).await;
        drop(test.admission.take());
        assert!(test.poll().await.is_pending());
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(test.poll().await.is_pending());
        assert_eq!(test.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            test.control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Starting
        );
        test.assert_counts(0, 0);
        tokio::time::advance(Duration::from_secs(16)).await;
        test.updates.as_ref().unwrap().send(false).unwrap();
        assert!(test.poll().await.is_pending());
        test.assert_counts(0, 0);
        test.updates.as_ref().unwrap().send(true).unwrap();
        assert_eq!(test.poll().await, std::task::Poll::Ready(Ok(())));
        assert_eq!(Instant::now() - start, Duration::from_secs(59));
        assert_eq!(
            test.control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Ready
        );
        test.assert_counts(1, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_readiness_wait_uses_remaining_deadline() {
        let start = Instant::now();
        let mut test = ReadinessPreparation::new(true, false, 1).await;
        assert!(test.poll().await.is_pending());
        tokio::time::advance(Duration::from_secs(40)).await;
        drop(test.admission.take());
        assert!(test.poll().await.is_pending());
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(test.poll().await.is_pending());
        tokio::time::advance(Duration::from_secs(17)).await;
        assert_eq!(
            test.poll().await,
            std::task::Poll::Ready(Err(crate::tor_startup::TorStartupPhase::TimedOut))
        );
        assert_eq!(Instant::now() - start, Duration::from_secs(60));
        assert_eq!(
            test.control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::TimedOut
        );
        test.assert_retired();
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_readiness_ready_before_subscription() {
        let start = Instant::now();
        let mut test = ReadinessPreparation::new(true, true, 0).await;
        drop(test.updates.take());
        drop(test.admission.take());
        assert_eq!(test.poll().await, std::task::Poll::Ready(Ok(())));
        assert_eq!(Instant::now(), start);
        assert_eq!(
            test.control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Ready
        );
        test.assert_counts(1, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_readiness_stream_closed_fails() {
        let mut test = ReadinessPreparation::new(true, false, 0).await;
        drop(test.admission.take());
        assert!(test.poll().await.is_pending());
        drop(test.updates.take());
        assert_eq!(
            test.poll().await,
            std::task::Poll::Ready(Err(crate::tor_startup::TorStartupPhase::Failed))
        );
        assert_eq!(
            test.control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Failed
        );
        test.assert_retired();
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_readiness_cancelled_ignores_late_ready() {
        let mut test = ReadinessPreparation::new(true, false, 0).await;
        drop(test.admission.take());
        assert!(test.poll().await.is_pending());
        test.control.cancel();
        // A ready update already queued at cancellation cannot publish a connection.
        test.updates.as_ref().unwrap().send(true).unwrap();
        assert_eq!(
            test.poll().await,
            std::task::Poll::Ready(Err(crate::tor_startup::TorStartupPhase::Cancelled))
        );
        assert_eq!(
            test.control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Cancelled
        );
        test.assert_retired();
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_readiness_dropped_ignores_late_ready() {
        let mut test = ReadinessPreparation::new(true, false, 0).await;
        drop(test.admission.take());
        assert!(test.poll().await.is_pending());
        drop(test.future.take());
        assert_eq!(
            test.control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Cancelled
        );
        test.assert_retired();
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_legacy_bootstrap_does_not_wait() {
        let mut test = ReadinessPreparation::new(false, false, 0).await;
        drop(test.admission.take());
        assert_eq!(test.poll().await, std::task::Poll::Ready(Ok(())));
        test.assert_counts(1, 1);
    }

    #[tokio::test]
    async fn tor_startup_unpolled_session_drop_is_cancelled() {
        let control = crate::tor_startup::TorStartupControl::new(
            20,
            Instant::now() + Duration::from_secs(60),
        );
        let future = run_session_with_tor_startup(
            startup_test_config(),
            startup_test_reporter(),
            Arc::new(tokio::sync::Mutex::new(())),
            Some(control.clone()),
        );
        drop(future);
        assert_eq!(
            control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Cancelled
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_cancelled_while_queued_never_enters_request_loop() {
        let control = TorStartupControl::new(21, Instant::now() + Duration::from_secs(60));
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let held = lock.lock().await;
        let reporter = startup_test_reporter();
        let worker = tokio::spawn(run_session_with_tor_startup(
            startup_test_config(),
            reporter.clone(),
            Arc::clone(&lock),
            Some(control.clone()),
        ));
        tokio::task::yield_now().await;
        control.cancel();
        let stopped = tokio::time::timeout(Duration::from_secs(1), worker).await;
        assert!(
            stopped.is_ok(),
            "cancel must interrupt pass admission without waiting for the old pass"
        );
        drop(held);
        assert!(
            reporter.events.lock().unwrap().is_empty(),
            "cancelled queued startup must not begin a session"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_queue_wait_uses_absolute_deadline() {
        let control = TorStartupControl::new(22, Instant::now() + Duration::from_secs(60));
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let _held = lock.lock().await;
        let reporter = startup_test_reporter();
        let worker = tokio::spawn(run_session_with_tor_startup(
            startup_test_config(),
            reporter.clone(),
            Arc::clone(&lock),
            Some(control.clone()),
        ));
        let stopped = tokio::time::timeout(Duration::from_secs(61), worker).await;
        assert!(
            stopped.is_ok(),
            "deadline must include pass ownership admission"
        );
        assert_eq!(
            control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::TimedOut
        );
        assert!(reporter.events.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_failed_configuration_never_enters_request_loop() {
        let control = TorStartupControl::new(23, Instant::now() + Duration::from_secs(60));
        let reporter = startup_test_reporter();
        let stopped = tokio::time::timeout(
            Duration::from_secs(1),
            run_session_with_tor_startup(
                startup_test_config(),
                reporter.clone(),
                Arc::new(tokio::sync::Mutex::new(())),
                Some(control.clone()),
            ),
        )
        .await;
        assert!(
            stopped.is_ok(),
            "non-transient bootstrap configuration error must terminate startup"
        );
        assert_eq!(
            control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Failed
        );
        assert!(
            !reporter
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|event| event.tag == 4),
            "startup failure must not reach the invalid engine configuration or report endpoint failure"
        );
        assert_eq!(*reporter.state.lock().unwrap(), SyncState::Idle);
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_missing_tor_configuration_cannot_start_direct() {
        let control = TorStartupControl::new(24, Instant::now() + Duration::from_secs(60));
        let reporter = startup_test_reporter();
        let mut config = startup_test_config();
        config.tor = None;
        let stopped = tokio::time::timeout(
            Duration::from_secs(1),
            run_session_with_tor_startup(
                config,
                reporter.clone(),
                Arc::new(tokio::sync::Mutex::new(())),
                Some(control.clone()),
            ),
        )
        .await;
        assert!(
            stopped.is_ok(),
            "Tor-required startup must reject missing Tor configuration before the direct engine loop"
        );
        assert_eq!(
            control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Failed
        );
        assert!(reporter.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn tor_startup_unready_cached_connection_is_not_reused() {
        let directory = tempfile::tempdir().unwrap();
        let mut builder = arti_client::config::TorClientConfigBuilder::from_directories(
            directory.path().join("state"),
            directory.path().join("cache"),
        );
        builder.storage().permissions().dangerously_trust_everyone();
        crate::tls::install_default_crypto_provider();
        let client = arti_client::TorClient::with_runtime(
            tor_rtcompat::PreferredRuntime::current().unwrap(),
        )
        .config(builder.build().unwrap())
        .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
        .create_unbootstrapped()
        .unwrap();
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        remember_tor_conn(
            &lock,
            directory.path(),
            true,
            &TorConn::from_client(client, None),
        );
        let cached = reusable_tor_conn(&lock, directory.path(), true);
        forget_tor_conns(&lock);
        assert!(
            cached.is_none(),
            "cached existence alone cannot mark Tor ready without a usable bootstrap status"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_budget_includes_queue_and_retries() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let start = Instant::now();
        let control = TorStartupControl::new(25, start + Duration::from_secs(60));
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let held = Arc::clone(&lock).lock_owned().await;
        let attempts = Arc::new(AtomicUsize::new(0));
        let worker_attempts = Arc::clone(&attempts);
        let worker_control = control.clone();
        let worker = tokio::spawn(async move {
            worker_control
                .run(async {
                    let _guard = lock.lock().await;
                    bootstrap_tor_with_retry(
                        &startup_test_reporter(),
                        true,
                        || None,
                        || {
                            worker_attempts.fetch_add(1, Ordering::SeqCst);
                            std::future::ready(Err::<(), _>(SlipstreamError::Transport(
                                "injected bootstrap failure".into(),
                            )))
                        },
                    )
                    .await
                })
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(40)).await;
        drop(held);
        assert_eq!(
            worker.await.unwrap(),
            Err(crate::tor_startup::TorStartupPhase::TimedOut)
        );
        assert_eq!(Instant::now() - start, Duration::from_secs(60));
        // Attempts at t=40,43,49; the t=61 retry must never start.
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn tor_startup_cached_connection_ready() {
        let control = TorStartupControl::new(26, Instant::now() + Duration::from_secs(60));
        let result = control
            .run(bootstrap_tor_with_retry(
                &startup_test_reporter(),
                true,
                || Some(42u8),
                || async { panic!("a valid cached connection must not bootstrap again") },
            ))
            .await;
        assert_eq!(result, Ok(42));
        assert_eq!(
            control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Ready
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tor_startup_cancel_interrupts_pending_bootstrap() {
        let control = TorStartupControl::new(27, Instant::now() + Duration::from_secs(60));
        let worker_control = control.clone();
        let (started, bootstrapping) = tokio::sync::oneshot::channel();
        let mut started = Some(started);
        let worker = tokio::spawn(async move {
            worker_control
                .run(bootstrap_tor_with_retry(
                    &startup_test_reporter(),
                    true,
                    || None,
                    || {
                        let _ = started.take().unwrap().send(());
                        std::future::pending::<Result<(), SlipstreamError>>()
                    },
                ))
                .await
        });
        bootstrapping.await.unwrap();
        control.cancel();
        assert_eq!(
            worker.await.unwrap(),
            Err(crate::tor_startup::TorStartupPhase::Cancelled)
        );
        assert_eq!(
            control.snapshot().phase,
            crate::tor_startup::TorStartupPhase::Cancelled
        );
    }
}
