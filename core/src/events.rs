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

//! Engine → shell surface: a polled `Snapshot` plus a drained `Event` ring
//! (decision D8). Fields grow in P3; keep
//! both types additive (`#[non_exhaustive]`).

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

/// Current wall-clock time in whole Unix seconds (0 if the clock reads before the epoch).
pub(crate) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A block download that has given up this many times at the same block, each give-up within
/// [`DOWNLOAD_FAILURE_RUN_GAP_SECS`] of the one before, counts toward `stalled_seconds` from its
/// first give-up (see [`Progress::download_failure_secs`]). Two: the engine's own retry gets one
/// chance first.
pub const DOWNLOAD_FAILURE_STALL_STREAK: u32 = 2;

/// Give-ups at the same block more than this many seconds apart are separate runs. The time in
/// between was not spent failing that download: for example, a synced wallet sitting idle between
/// catch-up passes, or the engine busy downloading other ranges. It sits well above the few
/// minutes between consecutive give-ups when a server keeps failing a range. A run also stops
/// counting toward `stalled_seconds` once its latest give-up is older than this: see
/// [`Progress::download_failure_secs`].
pub const DOWNLOAD_FAILURE_RUN_GAP_SECS: u64 = 600;

/// A safety bound on how many runs [`Progress`] keeps. Runs normally hold only the one or two
/// blocks the download is stuck on, because a later release removes each run.
const MAX_DOWNLOAD_FAILURE_RUNS: usize = 8;

/// A run of block-download give-ups at one block (see [`Progress::note_download_gave_up`]).
///
/// There is one run per block. A run ends in one of four ways: a later release of its block to
/// the scanner ([`Progress::note_blocks_released`]), a completed pass
/// ([`Progress::note_pass_completed`]), a sync attempt that failed without its download giving up
/// ([`Progress::note_attempt_failed`]), or a new session ([`Progress::begin_session`]). A give-up
/// at its block more than [`DOWNLOAD_FAILURE_RUN_GAP_SECS`] after the previous one starts it
/// over, and until then it counts only while live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadFailure {
    /// Give-ups at `at_height` in this run.
    pub streak: u32,
    /// The block the download could not deliver: the lowest block not yet handed to the scanner
    /// when it gave up. Give-ups at any other block belong to that block's own run.
    pub at_height: u64,
    /// Unix seconds of the run's first give-up.
    pub since_unix: u64,
    /// Unix seconds of the run's latest give-up.
    pub last_unix: u64,
}

/// Shared engine progress for poll-based consumers (decision D8).
///
/// All counters are monotonic during one sync pass; `Relaxed` ordering is
/// sufficient because no cross-counter invariants are promised to readers
/// (each field is independent; the consumer only needs an eventually-consistent
/// view for UI display, not a fully-consistent snapshot).
///
/// Wrap in `Arc<Progress>` and pass `Some(arc)` to `engine::sync_once` to
/// receive live updates. `None` disables all progress tracking with zero overhead.
#[derive(Debug)]
pub struct Progress {
    /// Scheduler-only scope evidence; snapshot readers never lock this state.
    #[cfg(feature = "zcash_client_sqlite")]
    work_scope: std::sync::Mutex<crate::progress_scope::WorkScope>,
    /// Current chain tip height as reported by the server.
    pub chain_tip: AtomicU64,
    /// Number of compact blocks fetched so far.
    pub fetched_blocks: AtomicU64,
    /// Number of compact blocks scanned so far.
    pub scanned_blocks: AtomicU64,
    /// Work units fetched so far (when WorkEstimator is available).
    pub fetched_work: AtomicU64,
    /// Work units scanned so far (when WorkEstimator is available).
    pub scanned_work: AtomicU64,
    /// Number of transactions enhanced (decrypt_and_store) so far.
    pub enhanced_txs: AtomicU64,
    /// End height of the range currently being processed (inclusive).
    pub current_range_end: AtomicU64,
    /// Number of reorg recoveries (truncate + re-suggest) performed.
    pub reorgs_recovered: AtomicU64,
    /// `Enhancement` requests the last enhancement run left for after the pass
    /// (`EngineConfig::defer_display_enhancement`): the transactions whose details (memos,
    /// outputs sent, fees) are still to be fetched. 0 when nothing is deferred. Set by the
    /// session after each pass and after each slice of the deferred enhancement.
    pub deferred_enhancements: AtomicU64,
    /// 1 while the session is fetching deferred enhancement after a pass; 0 otherwise.
    pub deferred_enhancing: AtomicU64,
    /// Total blocks in the current pass. Set (not accumulated) by the scheduler each
    /// time it calls `suggest_scan_ranges`: the new value is `scanned_so_far_in_pass +
    /// sum(block-lengths of ALL returned ranges)`. Because all ranges for a pass are
    /// returned together by `suggest_scan_ranges`, the denominator is complete from the
    /// very first suggestion — no snap-back when Historic ranges are revealed.
    /// Updated via `set_pass_total(n)`.
    pub pass_total_blocks: AtomicU64,
    /// Total work units in the current pass (when WorkEstimator is available).
    /// Parallel to pass_total_blocks but in work units. B2: set to
    /// `work_so_far_in_pass + remaining_work` each suggest round.
    pub pass_total_work: AtomicU64,
    /// Spendable hint latch: 0 = funds not yet spendable; 1 = a ChainTip-priority range
    /// completed scanning (≈ SBS "funds-spendable" semantics). Latches to 1 and never
    /// resets to 0 within a pass. Read with `spendable()`.
    pub spendable_hint: AtomicU64,
    /// Number of suggested ranges whose scan+enhancement has completed in the current
    /// pass. Monotonically incremented by the scheduler after each range finishes
    /// (scan + per-range enhancement). Used by Swift to trigger a balance-summary
    /// fetch at each range boundary while Syncing.
    pub ranges_completed: AtomicU64,
    // ── API v2 fields (ENGINE_API_V2.md §4.4) ──
    /// 1 while the current pass still has suggested ranges below the wallet's
    /// recover-until height (the restore backfill window); 0 otherwise. Written by the
    /// scheduler on every suggest round. The SNAPSHOT mapping forces 0 on terminal
    /// states (Done / Error) — the fail-safe latch that previously lived in the Swift
    /// SDK ("a dead pass can never wedge Restoring") now holds for every host.
    pub recovering: AtomicU64,
    /// Unix seconds of the last forward progress: any counter bump, a pass start,
    /// data arriving from the server during a pass (every streamed block and
    /// every metadata message, direct or over Tor), or a unit of
    /// local work completing (a persisted chunk, the range-end tree build). The
    /// snapshot's `stalled_seconds` (while Syncing) is the longer of `now − this` and the
    /// time the block download has kept failing at the same block — see [`Self::stall_secs`].
    pub last_progress_unix: AtomicU64,
    /// Session-monotonic progress floor in permille (0..=1000). The snapshot fetch-maxes
    /// the pass's BLENDED progress into this and, while no catch-up run is active, reports
    /// the floor, so that session value NEVER regresses while the handle lives (subsumes the
    /// SDK's monotonicRecoveryProgress floor and its warm-start seeding: a follow-up pass of
    /// 100 blocks or fewer holds the prior high-water mark instead of flashing back to 0%).
    /// The blend stretches the pass-local ratio of fetched+scanned blocks between the pass's
    /// starting GLOBAL position (see [`Progress::pass_start_permille`]) and 1000, instead of
    /// the raw `scanned / pass_total` ratio this field used to be fed directly.
    /// A catch-up run (a catch-up of more than 100 blocks on a wallet that is not recovering)
    /// reports its own reading in the snapshot while it is active; this floor keeps being
    /// folded underneath.
    pub progress_permille_floor: AtomicU64,
    /// Catch-up run state: see `catch_up::CatchUpState`. Only the scheduler and the snapshot
    /// use it, so it exists only with the scheduler.
    #[cfg(feature = "zcash_client_sqlite")]
    catch_up: catch_up::CatchUpState,
    /// The pass's starting GLOBAL position in permille — the `global_floor_permille` seed
    /// recorded by the FIRST suggest round of the current pass (see
    /// [`Self::set_pass_start_permille_if_unset`]), or overwritten mid-pass when the scan
    /// scope expands under it (see [`Self::set_pass_start_permille`] and
    /// [`Self::rebaseline_floor_if_scope_expanded`]). `u64::MAX` means unset — no suggest
    /// round has recorded one yet this pass (see [`Self::begin_pass`], which resets it).
    /// The FFI snapshot stretches the pass-local fetched+scanned ratio between this value
    /// and 1000 (`raw = start + (1000 − start) × pass_permille / 1000`), so a resync's
    /// reading climbs from where the wallet's GLOBAL position already stood instead of
    /// restarting at 0 and staying invisible until the pass-local ratio alone crosses that
    /// same global position. Read with [`Self::pass_start_permille`].
    pass_start_permille: AtomicU64,
    /// [h16-1] `fetched_blocks`/`scanned_blocks` value (respectively) that the pass-local
    /// blend's numerators are measured FROM, snapshotted by the scheduler every suggest
    /// round (see [`Self::set_pass_baseline`]) just before it sets `pass_total_blocks`. The
    /// FFI snapshot's `pass_permille` term uses `fetched() − pass_base_fetched()` (clamped
    /// to `pass_total`) in place of the raw counter, so blocks this pass already credited to
    /// `scanned_so_far_in_pass` before the snapshot — e.g. the ones folded into a scope
    /// expansion's re-baselined `pass_start_permille` — are not counted a SECOND time
    /// against the new total. `fetched_blocks`/`scanned_blocks` themselves are never zeroed
    /// mid-pass (other readers need the raw counters: the FFI snapshot's own
    /// `fetched_blocks`/`scanned_blocks` fields, and the CLI ticker), so this baseline is
    /// the offset, not a reset. Reset to 0 by [`Self::begin_pass`]. Read with
    /// [`Self::pass_base_fetched`] / [`Self::pass_base_scanned`].
    pass_base_fetched: AtomicU64,
    /// [h16-1] See [`Self::pass_base_fetched`] — the `scanned_blocks` counterpart.
    pass_base_scanned: AtomicU64,
    /// Work-unit baseline: parallel to `pass_base_fetched`, used when WorkEstimator is available.
    pass_base_fetched_work: AtomicU64,
    /// Work-unit baseline: parallel to `pass_base_scanned`, used when WorkEstimator is available.
    pass_base_scanned_work: AtomicU64,
    /// The unit this pass's progress is measured in: [`PASS_UNIT_UNSET`], [`PASS_UNIT_BLOCKS`]
    /// or [`PASS_UNIT_WORK`]. Fixed by the pass's FIRST suggest round
    /// ([`Self::fix_pass_unit`]) and never changed until [`Self::begin_pass`] resets it, so a
    /// pass never switches unit mid-way (the floor and the pass start would otherwise mix
    /// block and work permille).
    pass_unit: AtomicU64,
    /// The retained provenance of `progress_permille_floor`. Can be UNSET before the first
    /// rising reading. Rising readings promote BLOCKS to WORK, preserving WORK provenance
    /// through later BLOCKS fallback advances. Scope expansion rejects a BLOCKS seed against
    /// a WORK floor, but an initial BLOCKS-only floor still permits rebasing from a WORK seed.
    /// UNSET acts as a wildcard (accepts any seed).
    floor_unit: AtomicU64,
    /// [API v2.1 E-2/E-3] Count of successful `update_chain_tip` persists across the handle's
    /// life. Bumped by the ENGINE only (never by the E-3 open-time seed, which stores a
    /// persisted tip VALUE without proving freshness) — the FFI's `tip_fresh` fact latches
    /// when this counter has advanced since `start()`, i.e. "THIS run refreshed the tip",
    /// independent of whether the fetched tip happens to equal the persisted one.
    /// Monotonic per handle; deliberately NOT reset by [`Self::begin_pass`].
    pub tip_refreshes: AtomicU64,
    /// [API v2.1 E-4] Monotonic version of the wallet's STORED transaction set. Bumped exactly
    /// when the set changes: a transaction stored/updated by enhancement or the mempool
    /// monitor, a reconcile-linkage or mined/un-mined transition detected at a range boundary
    /// (the scheduler's `(tx_count, unreconciled_count, mined_count, mined_height_sum)`
    /// signature moved), or a host submit-poke
    /// (`zcashlc_slipstream_notify_tx_change`). The HOST rule is one line: version moved →
    /// re-fetch + publish `foundTransactions` (replaces the SDK's counter-watch + SyncDone
    /// fallback + count-dedup strategy). The host's own reconcile-FILTER edge (`is_recovering`
    /// flips — visibility policy per API v2 §0) is deliberately NOT folded in here: the filter
    /// is host policy, so its edge is host-observed from the same snapshot.
    /// Monotonic per handle; deliberately NOT reset by [`Self::begin_pass`].
    pub tx_set_version: AtomicU64,
    /// [API v2.1 E-4] The last scheduler tx-set signature already folded into
    /// `tx_set_version` (see [`Self::note_tx_set_signature`]); `None` until the first read.
    /// It lives on the handle, not in one sync attempt, because the scan commits as it goes:
    /// an attempt that ends after committing the block that mines a stored tx, but before
    /// its range boundary, must leave the next attempt comparing against what was last
    /// published, not against a fresh read that already counts the tx as mined.
    /// Deliberately NOT reset by [`Self::begin_pass`] or [`Self::begin_session`].
    tx_set_signature: std::sync::Mutex<Option<(u64, u64, u64, u64)>>,
    /// [B4-16 drain] Number of in-flight WALLET-FILE writers owned by the engine — the
    /// write-behind persist lane's deferred commit, a `spawn_blocking` closure that
    /// `task.abort()` CANNOT cancel. Each commit holds a [`WalletWriterGate`] for its
    /// WHOLE life (tree compute + DB transaction); `zcashlc_slipstream_stop`/`_start`
    /// drain on this (bounded) after aborting, so a returned stop means the wallet file
    /// is quiescent. Field-caught 2026-07-04: an orphan commit landed AFTER an
    /// importAccount's force-rescan re-queue (silently shrinking the new account's scan
    /// scope) and collided with the next pass's first writes ("database is locked").
    /// Deliberately NOT reset by [`Self::begin_pass`] — an orphan outlives its pass by
    /// definition.
    pub wallet_writers: AtomicUsize,
    /// The runs of block-download give-ups, one per block, keyed by `at_height` (see
    /// [`Self::note_download_gave_up`]). Deliberately NOT reset by [`Self::begin_pass`]: a run
    /// spans the retried passes it is about. A run ends when a later release covers its block
    /// ([`Self::note_blocks_released`]); every run ends when a pass completes
    /// ([`Self::note_pass_completed`]), a sync attempt fails without its download giving up
    /// ([`Self::note_attempt_failed`]), or a new session begins ([`Self::begin_session`]).
    download_failures: std::sync::Mutex<std::collections::BTreeMap<u64, DownloadFailure>>,
    /// Whether the block download gave up since the last sync attempt ended: set by every
    /// give-up, spent by [`Self::note_attempt_failed`], and cleared by
    /// [`Self::note_pass_completed`] and [`Self::begin_session`].
    download_gave_up_this_attempt: AtomicBool,
    /// How many times the host has asked the running session to stop because it is about to
    /// change the wallet (see [`Self::request_stop_for_wallet_change`]), over the handle's whole
    /// life. A session is told to stop when this differs from the value it started with, which
    /// `session_stop_requests` holds; read the verdict with [`Self::stop_requested`].
    /// Monotonic per handle: deliberately NOT reset by [`Self::begin_pass`] (a request outlives
    /// the pass it interrupts) and NOT by [`Self::begin_session`] either, which re-arms the
    /// next session by COPYING this count into `session_stop_requests`, never by clearing it.
    stop_requests: AtomicU64,
    /// The `stop_requests` value the running session started with: stored by
    /// [`Self::begin_session`], which `run_session` calls right after it takes the handle's
    /// pass lock. Every request made for an EARLIER session has been counted by then, so it can
    /// never stop this one; only a request made after the session began makes the two counts
    /// differ. Deliberately NOT reset by [`Self::begin_pass`]: it belongs to the session, not to
    /// one of its passes.
    session_stop_requests: AtomicU64,
    /// The broadcast guards and the deferred enhancement run they hold back
    /// ([`Self::broadcast_guard`]).
    broadcast: Arc<crate::broadcast::BroadcastGate>,
}

impl Default for Progress {
    /// Every counter starts at 0 — the natural "nothing has happened yet" value — except
    /// `pass_start_permille`: 0 there is a legitimate pass-start position (a fresh-birthday
    /// restore has a GLOBAL position of 0‰), so it cannot double as the "unset" sentinel and
    /// starts at `u64::MAX` instead (see the field's own doc and
    /// [`Progress::pass_start_permille`]).
    fn default() -> Self {
        Self {
            #[cfg(feature = "zcash_client_sqlite")]
            work_scope: std::sync::Mutex::new(crate::progress_scope::WorkScope::default()),
            chain_tip: AtomicU64::new(0),
            fetched_blocks: AtomicU64::new(0),
            scanned_blocks: AtomicU64::new(0),
            fetched_work: AtomicU64::new(0),
            scanned_work: AtomicU64::new(0),
            enhanced_txs: AtomicU64::new(0),
            current_range_end: AtomicU64::new(0),
            reorgs_recovered: AtomicU64::new(0),
            deferred_enhancements: AtomicU64::new(0),
            deferred_enhancing: AtomicU64::new(0),
            broadcast: Arc::default(),
            pass_total_blocks: AtomicU64::new(0),
            pass_total_work: AtomicU64::new(0),
            spendable_hint: AtomicU64::new(0),
            ranges_completed: AtomicU64::new(0),
            recovering: AtomicU64::new(0),
            last_progress_unix: AtomicU64::new(0),
            progress_permille_floor: AtomicU64::new(0),
            #[cfg(feature = "zcash_client_sqlite")]
            catch_up: catch_up::CatchUpState::default(),
            pass_start_permille: AtomicU64::new(u64::MAX),
            pass_base_fetched: AtomicU64::new(0),
            pass_base_scanned: AtomicU64::new(0),
            pass_base_fetched_work: AtomicU64::new(0),
            pass_base_scanned_work: AtomicU64::new(0),
            pass_unit: AtomicU64::new(PASS_UNIT_UNSET),
            floor_unit: AtomicU64::new(PASS_UNIT_UNSET),
            tip_refreshes: AtomicU64::new(0),
            tx_set_version: AtomicU64::new(0),
            tx_set_signature: std::sync::Mutex::new(None),
            wallet_writers: AtomicUsize::new(0),
            download_failures: std::sync::Mutex::new(std::collections::BTreeMap::new()),
            download_gave_up_this_attempt: AtomicBool::new(false),
            stop_requests: AtomicU64::new(0),
            session_stop_requests: AtomicU64::new(0),
        }
    }
}

/// [API v2.1 E-5] Scope-expansion detection margin for the session progress floor: a
/// suggest-round seed must be more than this many permille BELOW the current floor to
/// qualify for a reset. Work passes also require independent scope evidence. See
/// [`Progress::rebaseline_floor_if_scope_expanded`].
pub const FLOOR_REBASELINE_EPSILON_PERMILLE: u64 = 50;

/// [`Progress`] pass unit: no suggest round of this pass has run yet.
pub const PASS_UNIT_UNSET: u64 = 0;
/// [`Progress`] pass unit: progress counts blocks.
pub const PASS_UNIT_BLOCKS: u64 = 1;
/// [`Progress`] pass unit: progress counts work units (blocks + shielded outputs/actions).
pub const PASS_UNIT_WORK: u64 = 2;

impl Progress {
    /// Bump `fetched_blocks` by `n` (Relaxed — poll-only, no ordering guarantee).
    #[inline]
    pub fn add_fetched(&self, n: u64) {
        self.fetched_blocks.fetch_add(n, Ordering::Relaxed);
        self.touch();
    }

    /// Bump `scanned_blocks` by `n`.
    #[inline]
    pub fn add_scanned(&self, n: u64) {
        self.scanned_blocks.fetch_add(n, Ordering::Relaxed);
        self.touch();
    }

    /// Bump `enhanced_txs` by `n`.
    #[inline]
    pub fn add_enhanced(&self, n: u64) {
        self.enhanced_txs.fetch_add(n, Ordering::Relaxed);
        self.touch();
    }

    /// Set `chain_tip` (Relaxed store). Stores a VALUE only — callers that just persisted a
    /// freshly-fetched server tip must also call [`Self::note_tip_refreshed`]; the E-3
    /// open-time seed calls this alone (a persisted tip is not proof of freshness).
    #[inline]
    pub fn set_chain_tip(&self, tip: u64) {
        self.chain_tip.store(tip, Ordering::Relaxed);
    }

    /// [API v2.1 E-2] Record that a sync pass successfully persisted a freshly-fetched
    /// server tip (`session.update_chain_tip` returned Ok). Drives the FFI `tip_fresh` fact.
    #[inline]
    pub fn note_tip_refreshed(&self) {
        self.tip_refreshes.fetch_add(1, Ordering::Relaxed);
    }

    /// Read the tip-refresh counter (see [`Self::note_tip_refreshed`]).
    #[inline]
    pub fn tip_refreshes(&self) -> u64 {
        self.tip_refreshes.load(Ordering::Relaxed)
    }

    /// [B4-16 drain] Live count of in-flight engine wallet-file writers (see the
    /// `wallet_writers` field doc). SeqCst pairs with the gate's increments: the drain
    /// loop must never read a stale 0 while a commit is still running.
    #[inline]
    pub fn wallet_writers(&self) -> usize {
        self.wallet_writers.load(Ordering::SeqCst)
    }

    /// [API v2.1 E-4] Record that the wallet's stored transaction set changed (see the
    /// `tx_set_version` field doc for the exact bump sites).
    #[inline]
    pub fn bump_tx_set_version(&self) {
        self.tx_set_version.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    /// [API v2.1 E-4] Fold a freshly read tx-set signature
    /// ([`crate::wallet_session::WalletSession::tx_set_signature`]) into `tx_set_version`:
    /// bumps the version when the signature differs from the last one noted on this handle,
    /// and records it. The first signature noted becomes the baseline without a bump.
    /// Returns whether the version was bumped.
    pub fn note_tx_set_signature(&self, sig: (u64, u64, u64, u64)) -> bool {
        let bumped = {
            let mut last = self
                .tx_set_signature
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if *last == Some(sig) {
                return false;
            }
            last.replace(sig).is_some()
        };
        if bumped {
            self.bump_tx_set_version();
        }
        bumped
    }

    /// Read the tx-set version (see [`Self::bump_tx_set_version`]).
    #[inline]
    pub fn tx_set_version(&self) -> u64 {
        self.tx_set_version.load(Ordering::Relaxed)
    }

    /// Set `current_range_end` (Relaxed store).
    #[inline]
    pub fn set_range_end(&self, end: u64) {
        self.current_range_end.store(end, Ordering::Relaxed);
    }

    /// Bump `reorgs_recovered` by 1.
    #[inline]
    pub fn add_reorg(&self) {
        self.reorgs_recovered.fetch_add(1, Ordering::Relaxed);
    }

    /// Set `pass_total_blocks` to `n` (STORE, not add). Called by the scheduler each
    /// time `suggest_scan_ranges` returns: the new value is `scanned_so_far_in_pass +
    /// sum(block-lengths of all returned ranges)`. Because the scheduler computes the
    /// whole-pass denominator in one shot after every re-suggest, the denominator is
    /// complete from the first suggestion and never causes a % snap-back when Historic
    /// ranges appear. Supersedes the old `add_pass_total` (accumulated per-range),
    /// which caused the 0→100→60% oscillation observed on the user's iPad A10 run.
    #[inline]
    pub fn set_pass_total(&self, n: u64) {
        self.pass_total_blocks.store(n, Ordering::Relaxed);
    }

    /// Set `pass_total_work` to `n` (STORE, not add). Work-unit variant of `set_pass_total`.
    #[inline]
    pub fn set_pass_total_work(&self, n: u64) {
        self.pass_total_work.store(n, Ordering::Relaxed);
    }

    /// Deprecated: use `set_pass_total` instead.  Retained for any call sites that
    /// have not yet been updated; calls store (not add) to avoid accumulated-per-range
    /// semantics that caused the % snap-back bug.
    #[inline]
    #[deprecated(
        note = "use set_pass_total (store semantics); add_pass_total (accumulate) caused % snap-back"
    )]
    pub fn add_pass_total(&self, n: u64) {
        // Preserve behaviour for callers that haven't migrated: treat as set.
        self.pass_total_blocks.store(n, Ordering::Relaxed);
    }

    /// Latch `spendable_hint` to 1. Called by the scheduler after a `ChainTip`-priority
    /// range completes scanning (≈ SBS funds-spendable semantics). Never resets within a pass.
    #[inline]
    pub fn set_spendable(&self) {
        self.spendable_hint.store(1, Ordering::Relaxed);
    }

    /// Bump `ranges_completed` by 1. Called by the scheduler after each suggested range's
    /// scan + per-range enhancement completes. Swift observes this counter and triggers a
    /// single balance-summary fetch at each range boundary (F2 — boundary balance refresh).
    ///
    /// Monotonic per HANDLE (deliberately NOT reset by [`Self::begin_pass`]): Swift
    /// detects boundaries via a strict-greater comparison against its last-seen value,
    /// which only works if the counter never moves backwards while the handle lives.
    #[inline]
    pub fn add_ranges_completed(&self) {
        self.ranges_completed.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    // ── API v2 (ENGINE_API_V2.md §4.4) ──

    /// Stamp `last_progress_unix` with the current wall-clock second. Called by every
    /// counter bump, at pass start, whenever server data arrives during a pass, and when a
    /// unit of local work completes (a persisted chunk, the range-end tree build); the
    /// snapshot derives stalledness from it.
    #[inline]
    pub fn touch(&self) {
        let now = unix_now_secs();
        self.last_progress_unix.store(now, Ordering::Relaxed);
    }

    /// Record that the block download gave up: a fetch worker failed (or panicked) and failed
    /// the fetch while `at_height` was the lowest block not yet released to the scanner.
    ///
    /// A failed pass is retried, and its retries show signs of life — a pass start, metadata
    /// answers, scans of new blocks near the tip — so a server that can never deliver a block
    /// range would otherwise keep the stall clock fresh forever, and the host's stall recovery
    /// would never see it.
    ///
    /// There is one run per block. A give-up at `at_height` no more than
    /// [`DOWNLOAD_FAILURE_RUN_GAP_SECS`] after that block's previous one continues its run; a
    /// later one starts the run over. A give-up at any other block starts or continues that
    /// block's own run and never touches this one: scan ranges are not downloaded in height
    /// order (ChainTip, FoundNote and Verify ranges come before Historic ones, and truncation
    /// rewinds), so a give-up at one block says nothing about another. Each run ends when a
    /// later release covers its block ([`Self::note_blocks_released`]), a pass completes
    /// ([`Self::note_pass_completed`]), a sync attempt fails without its download giving up
    /// ([`Self::note_attempt_failed`]), or a new session begins ([`Self::begin_session`]).
    /// Should more than a handful of blocks have runs at once, the one that failed least
    /// recently is dropped.
    pub fn note_download_gave_up(&self, at_height: u64) {
        self.note_download_gave_up_at(at_height, unix_now_secs());
    }

    /// [`Self::note_download_gave_up`] with an explicit clock (tests).
    pub(crate) fn note_download_gave_up_at(&self, at_height: u64, now_unix: u64) {
        let (run, evicted) = {
            let mut runs = self
                .download_failures
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let run = match runs.get(&at_height) {
                Some(run)
                    if now_unix.saturating_sub(run.last_unix) <= DOWNLOAD_FAILURE_RUN_GAP_SECS =>
                {
                    DownloadFailure {
                        streak: run.streak.saturating_add(1),
                        last_unix: now_unix,
                        ..*run
                    }
                }
                _ => DownloadFailure {
                    streak: 1,
                    at_height,
                    since_unix: now_unix,
                    last_unix: now_unix,
                },
            };
            runs.insert(at_height, run);
            let evicted = if runs.len() > MAX_DOWNLOAD_FAILURE_RUNS {
                // The run that failed least recently — never the one just recorded.
                let least_recent = runs
                    .values()
                    .filter(|other| other.at_height != at_height)
                    .min_by_key(|other| other.last_unix)
                    .map(|other| other.at_height);
                least_recent.and_then(|height| runs.remove(&height))
            } else {
                None
            };
            (run, evicted)
        };
        self.download_gave_up_this_attempt
            .store(true, Ordering::SeqCst);
        if run.streak == DOWNLOAD_FAILURE_STALL_STREAK {
            tracing::warn!(
                at_height = run.at_height,
                since_unix = run.since_unix,
                "block download keeps giving up at the same height — stall time counts from its first give-up"
            );
        }
        if let Some(evicted) = evicted {
            tracing::info!(
                streak = evicted.streak,
                at_height = evicted.at_height,
                reason = "least recently failed of too many runs",
                "block download failure run cleared"
            );
        }
    }

    /// A pass completed: the download got past whatever it failed on before, so every run ends.
    pub fn note_pass_completed(&self) {
        self.download_gave_up_this_attempt
            .store(false, Ordering::SeqCst);
        self.clear_download_failures("pass completed");
    }

    /// A new sync session starts (a host start or restart). It gets a fresh count: every run
    /// ends, so the session's first give-up at any block starts a new run instead of extending
    /// one from before the restart.
    ///
    /// It also re-arms the wallet-change stop: the session starts with every request made so far
    /// already counted as answered, so a request aimed at the PREVIOUS session never stops this
    /// one (see [`Self::request_stop_for_wallet_change`]). `run_session` calls this right after it
    /// takes the handle's pass lock, the point where the previous session has unwound and this one
    /// has not scanned a block yet. Only a request made after this call, while this session is the
    /// one running, makes [`Self::stop_requested`] true again.
    pub fn begin_session(&self) {
        self.download_gave_up_this_attempt
            .store(false, Ordering::SeqCst);
        self.clear_download_failures("new session");
        // Re-arm the wallet-change stop. Copy the request count into the session, never clear it:
        // the two counts are only ever compared for inequality, so a `stop_requests` that moved
        // backwards would read as a fresh request.
        self.session_stop_requests.store(
            self.stop_requests.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
    }

    /// A sync attempt failed: a pass, or the tip check between passes. If the block download
    /// gave up during that attempt, the failure is the download's and every run stays.
    /// Otherwise the attempt failed for another reason — typically it could not reach the
    /// server at all, as when the device is offline — so nothing shows the download is still
    /// failing, and every run ends. Without this, a run from before the device went offline
    /// would keep reporting its growing span through every pass that fails before its download
    /// starts.
    pub fn note_attempt_failed(&self) {
        if !self
            .download_gave_up_this_attempt
            .swap(false, Ordering::SeqCst)
        {
            self.clear_download_failures("sync attempt failed without its download giving up");
        }
    }

    /// A fetch handed `first_height..=last_height` to the scanner: every run whose block falls
    /// in that span ends, because the download got past the block it had stopped at. Runs at
    /// other blocks are untouched.
    ///
    /// Without this, a run started in one scan range (say ChainTip) would last through the
    /// hours-long Historic download that follows it in the same pass, and keep counting as a
    /// stall long after its block was delivered. Does nothing when no run's block is in the
    /// span.
    pub fn note_blocks_released(&self, first_height: u64, last_height: u64) {
        if first_height > last_height {
            return;
        }
        let ended: Vec<DownloadFailure> = {
            let mut runs = self
                .download_failures
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let covered: Vec<u64> = runs
                .range(first_height..=last_height)
                .map(|(&height, _)| height)
                .collect();
            covered
                .into_iter()
                .filter_map(|height| runs.remove(&height))
                .collect()
        };
        for run in ended {
            tracing::info!(
                streak = run.streak,
                at_height = run.at_height,
                reason = "download got past it",
                "block download failure run cleared"
            );
        }
    }

    /// Ends every run (see [`Self::note_pass_completed`], [`Self::begin_session`] and
    /// [`Self::note_attempt_failed`]).
    fn clear_download_failures(&self, reason: &str) {
        let cleared = {
            let mut runs = self
                .download_failures
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let cleared = runs.len();
            runs.clear();
            cleared
        };
        if cleared > 0 {
            tracing::info!(
                runs = cleared,
                reason,
                "block download failure runs cleared"
            );
        }
    }

    /// The current runs of block-download give-ups, one per block, in ascending block order.
    pub fn download_failures(&self) -> Vec<DownloadFailure> {
        self.download_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .copied()
            .collect()
    }

    /// Seconds the block download has kept failing at the same block, as of `now_unix`: the
    /// longest time since a run's first give-up, over the live runs — latest give-up at most
    /// [`DOWNLOAD_FAILURE_RUN_GAP_SECS`] old — with at least
    /// [`DOWNLOAD_FAILURE_STALL_STREAK`] give-ups; 0 when no run qualifies. A run that has gone
    /// quiet for longer than the gap no longer counts: the download is not shown to be failing
    /// any more, and its next give-up starts the run over.
    pub fn download_failure_secs(&self, now_unix: u64) -> u64 {
        self.download_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|run| run.streak >= DOWNLOAD_FAILURE_STALL_STREAK)
            .filter(|run| now_unix.saturating_sub(run.last_unix) <= DOWNLOAD_FAILURE_RUN_GAP_SECS)
            .map(|run| now_unix.saturating_sub(run.since_unix))
            .max()
            .unwrap_or(0)
    }

    /// The stall fact as of `now_unix`: the longer of the time since the last progress stamp
    /// (0 before the first stamp) and [`Self::download_failure_secs`]. The FFI snapshot
    /// reports it as `stalled_seconds` while Syncing, and 0 otherwise.
    pub fn stall_secs(&self, now_unix: u64) -> u64 {
        let last = self.last_progress_unix_secs();
        let since_progress = if last == 0 {
            0
        } else {
            now_unix.saturating_sub(last)
        };
        since_progress.max(self.download_failure_secs(now_unix))
    }

    /// Scheduler: set whether the pass is still inside the recovery (restore backfill)
    /// window — i.e. suggested ranges remain below the wallet's recover-until height.
    #[inline]
    pub fn set_recovering(&self, recovering: bool) {
        self.recovering
            .store(u64::from(recovering), Ordering::Relaxed);
    }

    /// Read the live recovering flag (terminal-state forcing happens in the snapshot).
    #[inline]
    pub fn recovering(&self) -> bool {
        self.recovering.load(Ordering::Relaxed) != 0
    }

    /// Read `last_progress_unix`.
    #[inline]
    pub fn last_progress_unix_secs(&self) -> u64 {
        self.last_progress_unix.load(Ordering::Relaxed)
    }

    /// Get the floor's retained unit: PASS_UNIT_UNSET, PASS_UNIT_BLOCKS, or PASS_UNIT_WORK.
    /// Once a rising reading establishes WORK provenance, BLOCKS fallback cannot replace it.
    pub fn floor_unit(&self) -> u64 {
        self.floor_unit.load(Ordering::Relaxed)
    }

    /// Fold `raw` (0..=1000) into the session-monotonic floor and return the floor.
    /// fetch_max keeps this session value from ever regressing while the handle lives (a
    /// catch-up run reports its own reading instead).
    /// Promotes floor_unit only when the floor advances, retaining WORK provenance across
    /// BLOCKS fallback readings.
    #[inline]
    pub fn permille_floor(&self, raw: u64, unit: u64) -> u64 {
        let clamped = raw.min(1000);
        let old = self
            .progress_permille_floor
            .fetch_max(clamped, Ordering::Relaxed);
        if clamped > old {
            // Floor advanced: promote its unit without losing established WORK provenance.
            // Relaxed ordering is sufficient: no cross-field invariants are promised to
            // concurrent readers. Each field is independent, and the consumer needs only
            // an eventually-consistent view for UI display.
            self.floor_unit.fetch_max(unit, Ordering::Relaxed);
        }
        self.progress_permille_floor.load(Ordering::Relaxed)
    }

    /// Bound a WORK correction using handle-lifetime height evidence.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) fn work_scope_lower_bound(
        &self,
        birthday: u64,
        pending: &[std::ops::Range<u64>],
        estimator: &crate::work::WorkEstimator,
    ) -> u64 {
        self.work_scope
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .observe(
                birthday..self.chain_tip().saturating_add(1),
                pending,
                estimator,
                self.progress_permille_floor.load(Ordering::Relaxed),
            )
    }

    /// Consume a proposal after it is applied or independently supported by the seed.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) fn acknowledge_work_scope(&self, floor: u64) {
        self.work_scope
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .acknowledge(floor);
    }

    /// Record successful scan completion independently of pass-local credit counters.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) fn note_work_completed(&self, range: std::ops::Range<u64>) {
        self.work_scope
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .completed(range);
    }

    /// Record the successful continuity repair's extent, not just its generation count.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) fn note_work_rewind(&self, range: std::ops::Range<u64>) {
        self.work_scope
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .rewound(range);
    }

    /// Pure read of numeric reset eligibility: true when `seed` lands materially
    /// BELOW the current session floor. Stores nothing; lets a caller decide which branch
    /// to take and publish fields in a safe order before the floor moves.
    ///
    /// Unit guard is one-directional: rejects a BLOCKS seed against a WORK floor (transient
    /// estimator failure), but allows a WORK seed to re-baseline an initial BLOCKS-only floor.
    /// Retained WORK provenance prevents fallback advances from reopening that initial correction.
    /// UNSET floor acts as a wildcard (any seed unit accepted).
    ///
    /// Accepted cost of the asymmetry: an initial BLOCKS-only floor left by a pass that
    /// stopped mid-way can be re-baselined by the next pass's WORK seed when the two units
    /// disagree by more than the epsilon, without a change of scope. The drop is display-only
    /// and the next readings climb from the truthful position.
    #[inline]
    pub fn scope_expanded(&self, seed: u64, seed_unit: u64) -> bool {
        let current = self.progress_permille_floor.load(Ordering::Relaxed);
        let floor_unit = self.floor_unit.load(Ordering::Relaxed);

        // One-directional unit guard: only block BLOCKS seed vs WORK floor.
        let unit_compatible = floor_unit == PASS_UNIT_UNSET
            || seed_unit == floor_unit
            || (seed_unit == PASS_UNIT_WORK && floor_unit == PASS_UNIT_BLOCKS);

        unit_compatible && seed.saturating_add(FLOOR_REBASELINE_EPSILON_PERMILLE) < current
    }

    /// When a suggest round's GLOBAL seed lands materially BELOW the current session floor,
    /// reset the floor to that seed if its unit is compatible. A numeric gap alone is not
    /// evidence of scope growth: exact work can outpace its subtree estimate. The scheduler
    /// additionally requires observed scope growth for initialized WORK-to-WORK resets.
    /// Returns whether a re-baseline happened.
    pub fn rebaseline_floor_if_scope_expanded(&self, seed: u64, seed_unit: u64) -> bool {
        if self.scope_expanded(seed, seed_unit) {
            self.progress_permille_floor
                .store(seed.min(1000), Ordering::Relaxed);
            self.floor_unit.store(seed_unit, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// The pass's starting GLOBAL position in permille, as recorded by
    /// [`Self::set_pass_start_permille_if_unset`] or [`Self::set_pass_start_permille`].
    /// `None` before any suggest round of the current pass has recorded one — `begin_pass`
    /// leaves it this way. See the `pass_start_permille` field doc for how the FFI snapshot
    /// uses it.
    #[inline]
    pub fn pass_start_permille(&self) -> Option<u64> {
        let v = self.pass_start_permille.load(Ordering::Relaxed);
        if v == u64::MAX { None } else { Some(v) }
    }

    /// Record `seed` as the pass start IF no suggest round of the current pass has recorded
    /// one yet (compare-exchange against the unset sentinel). Called on every suggest round;
    /// only the FIRST round of a pass has any effect — later rounds of the SAME pass keep the
    /// value the first round saw, so the pass's reported progress is always measured from
    /// where the wallet's global position stood when the pass began, not wherever a later
    /// round's seed has since drifted to. Clamps to 1000, matching [`Self::permille_floor`]'s
    /// own clamp (`u64::MAX` is reserved for "unset" and can never be recorded as a value).
    #[inline]
    pub fn set_pass_start_permille_if_unset(&self, seed: u64) {
        let seed = seed.min(1000);
        let _ = self.pass_start_permille.compare_exchange(
            u64::MAX,
            seed,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    /// Overwrite the pass start with `seed` unconditionally. Called instead of
    /// [`Self::set_pass_start_permille_if_unset`] when
    /// [`Self::rebaseline_floor_if_scope_expanded`] reports that the scan scope grew under
    /// the running pass (an imported account with an older birthday, or a rewind): the
    /// pass's own progress must stretch from the RE-BASELINED position, or the blend would
    /// still stretch from the stale pre-expansion start and under-report the re-scan's climb.
    /// Clamps to 1000, matching [`Self::permille_floor`]'s own clamp.
    #[inline]
    pub fn set_pass_start_permille(&self, seed: u64) {
        self.pass_start_permille
            .store(seed.min(1000), Ordering::Relaxed);
    }

    /// [h16-1] Snapshot the pass-local blend baseline: `fetched`/`scanned` reads that the
    /// FFI snapshot's `pass_permille` term measures FROM (see the `pass_base_fetched` field
    /// doc). Called by the scheduler on every suggest round, and again — to different
    /// values — when a scope expansion re-baselines the session floor.
    #[inline]
    pub fn set_pass_baseline(&self, fetched: u64, scanned: u64) {
        self.pass_base_fetched.store(fetched, Ordering::Relaxed);
        self.pass_base_scanned.store(scanned, Ordering::Relaxed);
    }

    /// Read the pass-local fetched baseline (see [`Self::set_pass_baseline`]).
    #[inline]
    pub fn pass_base_fetched(&self) -> u64 {
        self.pass_base_fetched.load(Ordering::Relaxed)
    }

    /// Read the pass-local scanned baseline (see [`Self::set_pass_baseline`]).
    #[inline]
    pub fn pass_base_scanned(&self) -> u64 {
        self.pass_base_scanned.load(Ordering::Relaxed)
    }

    /// B2: Snapshot the pass-local work-unit baseline: work-unit variant of `set_pass_baseline`.
    #[inline]
    pub fn set_pass_baseline_work(&self, fetched: u64, scanned: u64) {
        self.pass_base_fetched_work
            .store(fetched, Ordering::Relaxed);
        self.pass_base_scanned_work
            .store(scanned, Ordering::Relaxed);
    }

    /// Read `pass_total_work` (Relaxed load).
    #[inline]
    pub fn pass_total_work(&self) -> u64 {
        self.pass_total_work.load(Ordering::Relaxed)
    }

    /// Fix this pass's unit if no suggest round has fixed it yet (`want_work` decides), and
    /// return the unit in force: `true` = work. Later rounds of the same pass get the unit the
    /// first round chose, whatever they ask for.
    /// Read the current pass unit: [`PASS_UNIT_UNSET`], [`PASS_UNIT_BLOCKS`], or [`PASS_UNIT_WORK`].
    #[inline]
    pub fn pass_unit(&self) -> u64 {
        self.pass_unit.load(Ordering::Relaxed)
    }

    pub fn fix_pass_unit(&self, want_work: bool) -> bool {
        let want = if want_work {
            PASS_UNIT_WORK
        } else {
            PASS_UNIT_BLOCKS
        };
        match self.pass_unit.compare_exchange(
            PASS_UNIT_UNSET,
            want,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => want_work,
            Err(current) => current == PASS_UNIT_WORK,
        }
    }

    /// Whether this pass measures progress in work units (see [`Self::fix_pass_unit`]).
    #[inline]
    pub fn pass_unit_is_work(&self) -> bool {
        self.pass_unit.load(Ordering::Relaxed) == PASS_UNIT_WORK
    }

    /// Read the pass-local fetched work baseline.
    #[inline]
    pub fn pass_base_fetched_work(&self) -> u64 {
        self.pass_base_fetched_work.load(Ordering::Relaxed)
    }

    /// Read the pass-local scanned work baseline.
    #[inline]
    pub fn pass_base_scanned_work(&self) -> u64 {
        self.pass_base_scanned_work.load(Ordering::Relaxed)
    }

    /// Reset the per-pass RATIO counters at the start of a sync pass.
    ///
    /// The FFI handle outlives individual sync passes (Swift `prepare()` opens it once;
    /// `stop()`/`start()` reuse it across app background/foreground cycles), so without
    /// this reset a resumed pass would compute its progress blend with a stale numerator
    /// from the previous pass — e.g. 100k stale scanned / 169k remaining = 59% at pass
    /// start, climbing past 100% (clamped) long before the pass is done.
    ///
    /// Resets: `scanned_blocks`, `fetched_blocks`, `pass_total_blocks`,
    /// `current_range_end`, the `spendable_hint` latch (the new pass's ChainTip
    /// range re-latches it within seconds, mirroring old-SDK per-sync semantics),
    /// `pass_start_permille` (back to unset — the new pass has not had a suggest round
    /// yet; see [`Self::pass_start_permille`]), and the `pass_base_fetched`/
    /// `pass_base_scanned` blend baseline (back to 0 — see [`Self::set_pass_baseline`]).
    ///
    /// Deliberately NOT reset (monotonic per handle — Swift consumes these as deltas
    /// via strict-greater/last-seen comparisons): `enhanced_txs`, `ranges_completed`,
    /// `reorgs_recovered`. `chain_tip` is overwritten early in every pass anyway.
    ///
    /// Also deliberately left alone: the wallet-change stop request (see
    /// [`Self::request_stop_for_wallet_change`]). It outlives the pass it interrupts, and only
    /// [`Self::begin_session`] re-arms it.
    pub fn begin_pass(&self) {
        self.scanned_blocks.store(0, Ordering::Relaxed);
        self.fetched_blocks.store(0, Ordering::Relaxed);
        self.scanned_work.store(0, Ordering::Relaxed);
        self.fetched_work.store(0, Ordering::Relaxed);
        self.pass_total_blocks.store(0, Ordering::Relaxed);
        self.pass_total_work.store(0, Ordering::Relaxed);
        self.current_range_end.store(0, Ordering::Relaxed);
        self.spendable_hint.store(0, Ordering::Relaxed);
        self.pass_start_permille.store(u64::MAX, Ordering::Relaxed);
        self.pass_base_fetched.store(0, Ordering::Relaxed);
        self.pass_base_scanned.store(0, Ordering::Relaxed);
        self.pass_base_fetched_work.store(0, Ordering::Relaxed);
        self.pass_base_scanned_work.store(0, Ordering::Relaxed);
        self.pass_unit.store(PASS_UNIT_UNSET, Ordering::Relaxed);
        // v2: a new pass starts the stall clock fresh. `recovering` and the permille
        // floor are deliberately NOT reset — recovering is recomputed on the first
        // suggest round, and the floor is session-monotonic by contract (§4.4).
        self.touch();
    }

    /// Read `chain_tip` (Relaxed load).
    #[inline]
    pub fn chain_tip(&self) -> u64 {
        self.chain_tip.load(Ordering::Relaxed)
    }

    /// Read `fetched_blocks` (Relaxed load).
    #[inline]
    pub fn fetched(&self) -> u64 {
        self.fetched_blocks.load(Ordering::Relaxed)
    }

    /// Read `scanned_blocks` (Relaxed load).
    #[inline]
    pub fn scanned(&self) -> u64 {
        self.scanned_blocks.load(Ordering::Relaxed)
    }

    /// Read `fetched_work` (Relaxed load).
    #[inline]
    pub fn fetched_work(&self) -> u64 {
        self.fetched_work.load(Ordering::Relaxed)
    }

    /// Read `scanned_work` (Relaxed load).
    #[inline]
    pub fn scanned_work(&self) -> u64 {
        self.scanned_work.load(Ordering::Relaxed)
    }

    /// Bump `fetched_work` by `n` (Relaxed — poll-only, no ordering guarantee).
    #[inline]
    pub fn add_fetched_work(&self, n: u64) {
        self.fetched_work.fetch_add(n, Ordering::Relaxed);
        self.touch();
    }

    /// Bump `scanned_work` by `n`.
    #[inline]
    pub fn add_scanned_work(&self, n: u64) {
        self.scanned_work.fetch_add(n, Ordering::Relaxed);
        self.touch();
    }

    /// Set `deferred_enhancements` (Relaxed store).
    pub fn set_deferred_enhancements(&self, pending: u64) {
        self.deferred_enhancements.store(pending, Ordering::Relaxed);
    }

    /// Read `deferred_enhancements` (Relaxed load).
    #[inline]
    pub fn deferred_enhancements(&self) -> u64 {
        self.deferred_enhancements.load(Ordering::Relaxed)
    }

    /// Set `deferred_enhancing` (Relaxed store).
    pub fn set_deferred_enhancing(&self, running: bool) {
        self.deferred_enhancing
            .store(u64::from(running), Ordering::Relaxed);
    }

    /// Whether the session is fetching deferred enhancement (Relaxed load).
    #[inline]
    pub fn deferred_enhancing(&self) -> bool {
        self.deferred_enhancing.load(Ordering::Relaxed) != 0
    }

    /// Read `enhanced_txs` (Relaxed load).
    #[inline]
    pub fn enhanced(&self) -> u64 {
        self.enhanced_txs.load(Ordering::Relaxed)
    }

    /// Read `current_range_end` (Relaxed load).
    #[inline]
    pub fn range_end(&self) -> u64 {
        self.current_range_end.load(Ordering::Relaxed)
    }

    /// Read `reorgs_recovered` (Relaxed load).
    #[inline]
    pub fn reorgs(&self) -> u64 {
        self.reorgs_recovered.load(Ordering::Relaxed)
    }

    /// Read `pass_total_blocks` (Relaxed load).
    #[inline]
    pub fn pass_total(&self) -> u64 {
        self.pass_total_blocks.load(Ordering::Relaxed)
    }

    /// Read `spendable_hint` (Relaxed load). Returns 1 when spendable, 0 otherwise.
    #[inline]
    pub fn spendable(&self) -> u64 {
        self.spendable_hint.load(Ordering::Relaxed)
    }

    /// Read `ranges_completed` (Relaxed load).
    #[inline]
    pub fn ranges_completed(&self) -> u64 {
        self.ranges_completed.load(Ordering::Relaxed)
    }

    // ── stop for a wallet change ──

    /// Ask the running sync session to stop at its next block because the host is about to
    /// change the wallet: adding or removing an account, a rewind, a wipe. The host calls this
    /// right before the change, so that its stop can prove the wallet file idle in time. The
    /// handle's plain stop (`SlipstreamHandle::stop`: backgrounding, shutdown) calls it too, so
    /// that stop does not wait for a whole chunk's scan either.
    ///
    /// Call it BEFORE aborting the session's task. An abort lands only at the task's next
    /// `.await`, and the scan runs synchronously inside `block_in_place`, so one scan call can
    /// run for a whole chunk with the abort unable to reach it. The scan checks
    /// [`Self::stop_requested`] between blocks instead, so it returns at the next block rather
    /// than at the end of the chunk. A scan that returns this way writes nothing.
    ///
    /// The request is aimed at the session that is running now. [`Self::begin_session`] re-arms
    /// the stop, so a session that starts later is not stopped by it. Every call counts
    /// (`stop_requests` goes up by one), so two requests in a row are both answered by the one
    /// session they interrupt.
    ///
    /// Every call also owes a wait, process-wide (`scan::DecryptionFence`): the stopped scan
    /// leaves trial decryption queued on rayon's global pool, which every handle in the process
    /// shares, so the next scan in the process, on any handle (one reopened on the same wallet
    /// too), first waits until rayon has taken it. That holds whoever calls this: a wrapper's
    /// stop or a Rust host calling it directly.
    pub fn request_stop_for_wallet_change(&self) {
        self.stop_requests.fetch_add(1, Ordering::Relaxed);
        // Without the sqlite backend the crate has no scan, so no backlog to owe a wait for.
        #[cfg(feature = "zcash_client_sqlite")]
        crate::scan::owe_decryption_fence();
    }

    /// Whether the host has asked the running session to stop for a wallet change since the
    /// session began: `stop_requests` differs from `session_stop_requests` (see
    /// [`Self::request_stop_for_wallet_change`] and [`Self::begin_session`]).
    ///
    /// The scan calls this between blocks, so it is two Relaxed loads and nothing else: no lock,
    /// no clock read, no allocation. Relaxed is enough because the scan only has to see the
    /// request soon, not in step with any other counter — the same eventually-consistent
    /// contract as every other field here.
    #[inline]
    pub fn stop_requested(&self) -> bool {
        self.stop_requests.load(Ordering::Relaxed)
            != self.session_stop_requests.load(Ordering::Relaxed)
    }

    /// Takes a [`crate::BroadcastGuard`]: call it before broadcasting a transaction (a
    /// migration transfer, or any other) and keep the guard until the broadcast has returned.
    ///
    /// With Tor on, the session fetches the wallet's own transactions by txid after it has
    /// reported a pass complete (the deferred enhancement, [`Self::deferred_enhancing`]). A
    /// broadcast sent while those fetches run reaches the same server close in time to them,
    /// which lets the server link the new transaction to the wallet's history. The returned
    /// future is ready once no deferred enhancement run is in progress: a run stops at its next
    /// safe point, after the slice in flight or the tip probe after it. While the guard is held
    /// no new run starts (the work stays queued and sync passes go on); after the last guard is
    /// dropped it resumes, [`crate::broadcast::DEFERRED_RESUME_DELAY`] later at the earliest.
    /// Check the sync state once the guard is ready: the guard does not hold passes back. With
    /// Tor off nothing is deferred and the future is ready at once. The guard counts from this
    /// call, and a future dropped before it is ready releases it. See [`crate::broadcast`].
    pub fn broadcast_guard(
        &self,
    ) -> impl std::future::Future<Output = crate::BroadcastGuard> + Send + 'static {
        self.broadcast.acquire()
    }

    /// The gate behind [`Self::broadcast_guard`], for the session's deferred enhancement.
    pub(crate) fn broadcast_gate(&self) -> &Arc<crate::broadcast::BroadcastGate> {
        &self.broadcast
    }
}

/// Convenience alias used throughout the engine.
pub type ProgressArc = Arc<Progress>;

/// [B4-16 drain] RAII writer-gate token: holds `Progress::wallet_writers` +1 for the
/// WHOLE life of an engine wallet-file write (tree compute + DB transaction), so
/// stop()/start() can drain to a quiescent file before the host's next wallet write.
/// Held by the persist lane's deferred-commit closure; releases on completion AND on
/// panic (unwinding runs `Drop` — a stuck counter would make every later stop() spin
/// its full drain bound).
pub struct WalletWriterGate(ProgressArc);

impl WalletWriterGate {
    /// Increment the writer count and hold it until this token drops.
    pub fn hold(progress: ProgressArc) -> Self {
        progress.wallet_writers.fetch_add(1, Ordering::SeqCst);
        Self(progress)
    }
}

impl Drop for WalletWriterGate {
    fn drop(&mut self) {
        self.0.wallet_writers.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Which resource currently bounds throughput (honest-ETA reporting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Download,
    Cpu,
    Commit,
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMode {
    /// Foreground restore: all cores, large buffers.
    Sprint,
    /// Foreground catch-up.
    Cruise,
    /// Background slice: minimal footprint, checkpoint-eager.
    Drip,
}

/// Point-in-time engine state; cheap to clone out for UI polling.
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct Snapshot {
    pub chain_tip: u32,
    pub fully_scanned_height: u32,
    /// 0.0..=1.0 across the whole wallet recovery window.
    pub coverage: f32,
    pub download_bytes_per_sec: u64,
    pub scan_outputs_per_sec: u64,
    pub bound: Option<Bound>,
}

/// Engine lifecycle/progress events, drained by the platform shell.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    Started { mode: SyncMode },
    Progress(Snapshot),
    Finished { fully_scanned_height: u32 },
    Failed { message: String },
}

#[cfg(feature = "zcash_client_sqlite")]
pub(crate) mod catch_up {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{PASS_UNIT_BLOCKS, PASS_UNIT_UNSET, PASS_UNIT_WORK, Progress};

    /// A catch-up of more than this many blocks reports its own progress: the snapshot's
    /// `progress_permille` starts at 0 and climbs to 1000 over the catch-up (a "catch-up run").
    /// A shorter catch-up keeps reporting the session floor, so the pass the engine runs for every
    /// new block never reads 0.
    pub(crate) const CATCH_UP_MIN_BLOCKS: BlockCount = BlockCount::new(100);

    /// The catch-up run's state, kept as long as the `Progress` handle lives.
    #[derive(Debug)]
    pub(super) struct CatchUpState {
        /// Catch-up run: total work of the run, counted in `unit`. 0 means no run is
        /// active. A run is a catch-up of more than [`CATCH_UP_MIN_BLOCKS`] blocks on a wallet
        /// that is not recovering. While it is active the snapshot reports the run's own reading
        /// instead of the session floor ([`Progress::progress_permille_floor`]), which keeps being folded underneath. The run state
        /// lives as long as the handle, so a run continues across passes.
        total: AtomicU64,
        /// Catch-up run: the unit `total` is counted in ([`PASS_UNIT_BLOCKS`] or
        /// [`PASS_UNIT_WORK`]).
        unit: AtomicU64,
        /// Catch-up run: the run's position, in permille, at the latest first scheduling round.
        /// The snapshot stretches the pass-local share from this value up to 1000.
        start_permille: AtomicU64,
        /// Catch-up run: the run's floor, packed as `generation << 16 | permille`. The generation
        /// changes when a run begins, so a reading computed for an earlier run can never be folded
        /// into a later one.
        floor: AtomicU64,
        /// Catch-up run: the chain tip at the run's latest scheduling round. Only the scheduler
        /// writes and reads it.
        tip: AtomicU64,
    }

    impl Default for CatchUpState {
        /// No run is active: every counter is 0, and the unit is [`PASS_UNIT_UNSET`].
        fn default() -> Self {
            Self {
                total: AtomicU64::new(0),
                unit: AtomicU64::new(PASS_UNIT_UNSET),
                start_permille: AtomicU64::new(0),
                floor: AtomicU64::new(0),
                tip: AtomicU64::new(0),
            }
        }
    }

    /// A reading in permille, 0 to 1000. A value outside that range cannot be built, so a reading
    /// always fits the snapshot's `u16`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) struct Permille(u16);

    impl Permille {
        /// The reading of a finished catch-up: a thousand permille.
        const SCALE: u16 = 1000;
        /// No progress yet.
        pub(crate) const ZERO: Permille = Permille(0);
        /// Everything done, [`Self::SCALE`].
        pub(crate) const FULL: Permille = Permille(Self::SCALE);

        /// The reading `value`, or [`Self::FULL`] when `value` is above it.
        pub(crate) fn saturating_from(value: u64) -> Permille {
            match u16::try_from(value) {
                Ok(value) if value < Self::SCALE => Permille(value),
                _ => Self::FULL,
            }
        }

        /// `done` of `total`, rounded down and clamped at [`Self::FULL`]. [`Self::ZERO`] when
        /// `total` is 0. The product `done × SCALE` saturates, so a `done` above
        /// `u64::MAX / 1000` under-reads.
        pub(crate) fn of(done: u64, total: u64) -> Permille {
            done.saturating_mul(u64::from(Self::SCALE))
                .checked_div(total)
                .map_or(Self::ZERO, Permille::saturating_from)
        }

        /// The reading `share` of the way from `self` up to [`Self::FULL`]:
        /// `self + (SCALE − self) × share / SCALE`, rounded down.
        pub(crate) fn climb(self, share: Permille) -> Permille {
            // `self.0 ≤ SCALE` and `share.0 ≤ SCALE` by construction, so the subtraction cannot
            // underflow, the product is at most 10⁶ and the sum at most `SCALE`: nothing overflows.
            let start = u64::from(self.0);
            let scale = u64::from(Self::SCALE);
            Permille::saturating_from(start + (scale - start) * u64::from(share.0) / scale)
        }
    }

    impl From<Permille> for u16 {
        fn from(permille: Permille) -> u16 {
            permille.0
        }
    }

    impl From<Permille> for u64 {
        fn from(permille: Permille) -> u64 {
            u64::from(permille.0)
        }
    }

    /// A number of blocks.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) struct BlockCount(u64);

    impl BlockCount {
        /// A count of `blocks` blocks.
        pub(crate) const fn new(blocks: u64) -> BlockCount {
            BlockCount(blocks)
        }
    }

    impl From<BlockCount> for u64 {
        fn from(blocks: BlockCount) -> u64 {
            blocks.0
        }
    }

    /// An amount of scan work in work units: blocks plus shielded outputs/actions, the pass's
    /// work unit ([`PASS_UNIT_WORK`]).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) struct WorkUnits(u64);

    impl WorkUnits {
        /// An amount of `units` work units.
        pub(crate) const fn new(units: u64) -> WorkUnits {
            WorkUnits(units)
        }
    }

    impl From<WorkUnits> for u64 {
        fn from(units: WorkUnits) -> u64 {
            units.0
        }
    }

    /// An amount of catch-up work and the unit it is counted in.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CatchUpWork {
        /// Counted in blocks ([`PASS_UNIT_BLOCKS`]).
        Blocks(BlockCount),
        /// Counted in work units ([`PASS_UNIT_WORK`]).
        Work(WorkUnits),
    }

    impl CatchUpWork {
        /// The work of a round: `work` when it is `Some` and more than 0, otherwise `blocks`.
        pub(crate) fn queued(blocks: BlockCount, work: Option<WorkUnits>) -> CatchUpWork {
            match work {
                Some(work) if u64::from(work) > 0 => CatchUpWork::Work(work),
                _ => CatchUpWork::Blocks(blocks),
            }
        }

        /// The stored unit code: [`PASS_UNIT_BLOCKS`] or [`PASS_UNIT_WORK`].
        fn unit_code(self) -> u64 {
            match self {
                CatchUpWork::Blocks(_) => PASS_UNIT_BLOCKS,
                CatchUpWork::Work(_) => PASS_UNIT_WORK,
            }
        }

        /// The stored count, in the unit of [`Self::unit_code`].
        fn count(self) -> u64 {
            match self {
                CatchUpWork::Blocks(blocks) => u64::from(blocks),
                CatchUpWork::Work(units) => u64::from(units),
            }
        }
    }

    /// Which scheduling round of a pass a catch-up update belongs to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum SchedulingRound {
        /// The first round after the scheduler is entered, or the open-time seed.
        First,
        /// Any later round of the same scheduler entry.
        Later,
    }

    /// Whether a catch-up run is active.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum CatchUpRun {
        /// A run is active.
        Active,
        /// No run is active.
        Inactive,
    }

    /// Catch-up run bookkeeping (a catch-up of more than 100 blocks). The scheduler is the only
    /// writer of the run's total, unit, start and generation. The snapshot reader only folds into
    /// the floor.
    impl Progress {
        /// Bits of the catch-up floor that hold the permille. The generation sits above them.
        const CATCH_UP_PERMILLE_BITS: u32 = 16;
        const CATCH_UP_PERMILLE_MASK: u64 = (1 << Self::CATCH_UP_PERMILLE_BITS) - 1;

        /// Whether a catch-up run is active.
        #[inline]
        pub(crate) fn catch_up_run(&self) -> CatchUpRun {
            if self.catch_up.total.load(Ordering::Relaxed) != 0 {
                CatchUpRun::Active
            } else {
                CatchUpRun::Inactive
            }
        }

        /// Begin a catch-up run of `total` work, replacing the active run, if any. The run's start
        /// and unit are stored first, then the floor with a new generation (restarting at 0) with
        /// `Release`, and the total LAST: the total is what makes the run active. A reader that
        /// loads the new generation with `Acquire` therefore also sees this run's start and unit,
        /// so it can never fold an earlier run's reading under this run's generation. It also
        /// remembers the chain tip as the run's latest round.
        pub(crate) fn begin_catch_up_run(&self, total: CatchUpWork) {
            let generation = (self.catch_up.floor.load(Ordering::Relaxed)
                >> Self::CATCH_UP_PERMILLE_BITS)
                .wrapping_add(1);
            self.catch_up.start_permille.store(0, Ordering::Relaxed);
            self.catch_up
                .unit
                .store(total.unit_code(), Ordering::Relaxed);
            self.catch_up.tip.store(self.chain_tip(), Ordering::Relaxed);
            self.catch_up.floor.store(
                generation << Self::CATCH_UP_PERMILLE_BITS,
                Ordering::Release,
            );
            self.catch_up
                .total
                .store(total.count().max(1), Ordering::Relaxed);
        }

        /// End the catch-up run, if any. The snapshot reports the session floor again.
        pub(crate) fn end_catch_up_run(&self) {
            self.catch_up.total.store(0, Ordering::Relaxed);
        }

        /// How far the chain tip has moved past the tip the run's latest scheduling round saw; 0
        /// when the tip went down. The engine fetches the tip once per pass, so on a first round
        /// this counts the blocks since the previous pass began. More than [`CATCH_UP_MIN_BLOCKS`]
        /// begins a new run (see `scheduler::update_catch_up_progress`).
        pub(crate) fn catch_up_blocks_since_latest_round(&self) -> BlockCount {
            BlockCount::new(
                self.chain_tip()
                    .saturating_sub(self.catch_up.tip.load(Ordering::Relaxed)),
            )
        }

        /// One scheduling round of an active run: `remaining` work is left. Returns the run's
        /// position.
        ///
        /// The total grows to `remaining` when more work appears than the run started with. A
        /// `remaining` counted in another unit than the run's restarts the total at `remaining`, so
        /// the position restarts at 0 while the floor keeps the reading. On a
        /// [`SchedulingRound::First`] the position becomes the start the snapshot stretches from.
        /// The position is folded into the floor. The round also remembers the chain tip.
        pub(crate) fn advance_catch_up_run(
            &self,
            remaining: CatchUpWork,
            round: SchedulingRound,
        ) -> Permille {
            let unit = remaining.unit_code();
            let remaining = remaining.count();
            let remaining_or_one = remaining.max(1);
            if self.catch_up.unit.load(Ordering::Relaxed) != unit {
                self.catch_up.unit.store(unit, Ordering::Relaxed);
                self.catch_up
                    .total
                    .store(remaining_or_one, Ordering::Relaxed);
            }
            let total = self
                .catch_up
                .total
                .fetch_max(remaining_or_one, Ordering::Relaxed)
                .max(remaining_or_one);
            let position = Permille::of(total.saturating_sub(remaining), total);
            self.catch_up.tip.store(self.chain_tip(), Ordering::Relaxed);
            if round == SchedulingRound::First {
                self.catch_up
                    .start_permille
                    .store(u64::from(position), Ordering::Relaxed);
            }
            let generation =
                self.catch_up.floor.load(Ordering::Relaxed) >> Self::CATCH_UP_PERMILLE_BITS;
            self.fold_catch_up_floor(generation, position);
            position
        }

        /// The run's reading for a snapshot, or `None` when no run is active. `pass_share` is
        /// the pass-local share of fetched and scanned work; the reading stretches it
        /// from the run's start up to 1000 and folds it into the run's floor.
        ///
        /// The generation is loaded FIRST, with `Acquire`, before the total and the start. It
        /// pairs with the `Release` store in `begin_catch_up_run` (every later write to the floor
        /// within this run is a
        /// compare-exchange, which carries that release on), so a reader that sees a run's
        /// generation also sees that run's start. If a new run begins after that load, the fold
        /// below sees another generation and stores nothing. Either way a reading computed from an
        /// earlier run's start never reaches a later run's floor.
        ///
        /// `pass_share` is computed by the caller from the pass counters, which carry no run
        /// generation: a poll that races a first round can stretch a share computed before that
        /// round from the new start. The floor then holds that reading until the work passes it.
        pub(crate) fn catch_up_reading(&self, pass_share: Permille) -> Option<Permille> {
            let generation =
                self.catch_up.floor.load(Ordering::Acquire) >> Self::CATCH_UP_PERMILLE_BITS;
            if self.catch_up.total.load(Ordering::Relaxed) == 0 {
                return None;
            }
            let start =
                Permille::saturating_from(self.catch_up.start_permille.load(Ordering::Relaxed));
            let raw = start.climb(pass_share);
            Some(self.fold_catch_up_floor(generation, raw))
        }

        /// Raise the floor of the run with `generation` to `permille`, then return the current
        /// floor. A floor that belongs to another generation is left as it is.
        fn fold_catch_up_floor(&self, generation: u64, permille: Permille) -> Permille {
            let permille = u64::from(permille);
            // An explicit compare-exchange loop: `fetch_update` is deprecated on current toolchains
            // and its replacement is newer than the crate's minimum Rust version.
            let mut packed = self.catch_up.floor.load(Ordering::Relaxed);
            loop {
                let same_run = packed >> Self::CATCH_UP_PERMILLE_BITS == generation;
                let floor = packed & Self::CATCH_UP_PERMILLE_MASK;
                if !same_run || permille <= floor {
                    break;
                }
                match self.catch_up.floor.compare_exchange_weak(
                    packed,
                    (generation << Self::CATCH_UP_PERMILLE_BITS) | permille,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => packed = actual,
                }
            }
            Permille::saturating_from(
                self.catch_up.floor.load(Ordering::Relaxed) & Self::CATCH_UP_PERMILLE_MASK,
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn no_run_reports_no_reading() {
            let p = Progress::default();
            assert_eq!(p.catch_up_run(), CatchUpRun::Inactive);
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(500))
                    .map(u16::from),
                None
            );
        }

        #[test]
        fn a_run_reads_from_zero_to_a_thousand_and_never_lower() {
            let p = Progress::default();
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(8_064)));
            assert_eq!(p.catch_up_run(), CatchUpRun::Active);
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(0))
                    .map(u16::from),
                Some(0)
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(250))
                    .map(u16::from),
                Some(250)
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(100))
                    .map(u16::from),
                Some(250),
                "the reading never goes down within a run"
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(1000))
                    .map(u16::from),
                Some(1000)
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(5000))
                    .map(u16::from),
                Some(1000),
                "clamped to 1000"
            );
        }

        #[test]
        fn a_first_round_takes_the_run_position_as_the_new_start() {
            let p = Progress::default();
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(8_064)));
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(400))
                    .map(u16::from),
                Some(400)
            );
            // A later pass of the same run: 6,048 of 8,064 blocks are left.
            assert_eq!(
                u16::from(p.advance_catch_up_run(
                    CatchUpWork::Blocks(BlockCount::new(6_048)),
                    SchedulingRound::First
                )),
                250
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(0))
                    .map(u16::from),
                Some(400),
                "held at the earlier high"
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(200))
                    .map(u16::from),
                Some(400),
                "250 + 750 × 0.2 = 400"
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(600))
                    .map(u16::from),
                Some(700),
                "250 + 750 × 0.6 = 700"
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(1000))
                    .map(u16::from),
                Some(1000)
            );
        }

        #[test]
        fn a_later_round_folds_its_position_but_keeps_the_start() {
            let p = Progress::default();
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(1_000)));
            assert_eq!(
                u16::from(p.advance_catch_up_run(
                    CatchUpWork::Blocks(BlockCount::new(400)),
                    SchedulingRound::Later
                )),
                600
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(0))
                    .map(u16::from),
                Some(600),
                "the round's position is folded into the floor"
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(700))
                    .map(u16::from),
                Some(700),
                "the start is still 0: 0 + 1000 × 0.7"
            );
        }

        #[test]
        fn the_total_grows_when_more_work_appears() {
            let p = Progress::default();
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(1_000)));
            assert_eq!(
                u16::from(p.advance_catch_up_run(
                    CatchUpWork::Blocks(BlockCount::new(2_000)),
                    SchedulingRound::First
                )),
                0
            );
            assert_eq!(
                u16::from(p.advance_catch_up_run(
                    CatchUpWork::Blocks(BlockCount::new(1_500)),
                    SchedulingRound::Later
                )),
                250
            );
        }

        #[test]
        fn a_unit_change_restarts_the_position_and_keeps_the_reading() {
            let p = Progress::default();
            p.begin_catch_up_run(CatchUpWork::Work(WorkUnits::new(10_000)));
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(300))
                    .map(u16::from),
                Some(300)
            );
            assert_eq!(
                u16::from(p.advance_catch_up_run(
                    CatchUpWork::Blocks(BlockCount::new(500)),
                    SchedulingRound::First
                )),
                0
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(100))
                    .map(u16::from),
                Some(300),
                "held until passed"
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(900))
                    .map(u16::from),
                Some(900)
            );
        }

        #[test]
        fn ending_a_run_stops_the_reading_and_a_new_run_starts_at_zero() {
            let p = Progress::default();
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(1_000)));
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(900))
                    .map(u16::from),
                Some(900)
            );
            p.end_catch_up_run();
            assert_eq!(p.catch_up_run(), CatchUpRun::Inactive);
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(900))
                    .map(u16::from),
                None
            );
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(2_000)));
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(0))
                    .map(u16::from),
                Some(0),
                "a new run does not inherit the old floor"
            );
        }

        #[test]
        fn a_fold_for_an_earlier_run_does_not_reach_a_later_one() {
            let p = Progress::default();
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(1_000)));
            let earlier =
                p.catch_up.floor.load(Ordering::Relaxed) >> Progress::CATCH_UP_PERMILLE_BITS;
            p.end_catch_up_run();
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(1_000)));
            assert_eq!(
                u16::from(p.fold_catch_up_floor(earlier, Permille::saturating_from(990))),
                0,
                "a stale generation folds nothing"
            );
            assert_eq!(
                p.catch_up_reading(Permille::saturating_from(0))
                    .map(u16::from),
                Some(0)
            );
        }

        #[test]
        fn blocks_since_the_latest_round_count_from_the_tip_the_run_last_saw() {
            let p = Progress::default();
            p.set_chain_tip(5_000);
            p.begin_catch_up_run(CatchUpWork::Blocks(BlockCount::new(1_000)));
            assert_eq!(u64::from(p.catch_up_blocks_since_latest_round()), 0);
            p.set_chain_tip(5_150);
            assert_eq!(u64::from(p.catch_up_blocks_since_latest_round()), 150);
            p.advance_catch_up_run(
                CatchUpWork::Blocks(BlockCount::new(1_000)),
                SchedulingRound::First,
            );
            assert_eq!(
                u64::from(p.catch_up_blocks_since_latest_round()),
                0,
                "every round remembers the tip"
            );
            p.set_chain_tip(5_100);
            assert_eq!(
                u64::from(p.catch_up_blocks_since_latest_round()),
                0,
                "a lower tip counts as none"
            );
        }

        #[test]
        fn permille_clamps_at_a_thousand() {
            assert_eq!(u16::from(Permille::saturating_from(999)), 999);
            assert_eq!(Permille::saturating_from(1000), Permille::FULL);
            assert_eq!(Permille::saturating_from(1001), Permille::FULL);
            assert_eq!(Permille::saturating_from(u64::MAX), Permille::FULL);
            assert_eq!(u64::from(Permille::FULL), 1000);
        }

        #[test]
        fn permille_of_rounds_down_clamps_and_reads_zero_without_a_total() {
            assert_eq!(u16::from(Permille::of(2_016, 8_064)), 250);
            assert_eq!(u16::from(Permille::of(1, 3)), 333);
            assert_eq!(Permille::of(10, 10), Permille::FULL);
            assert_eq!(Permille::of(20, 10), Permille::FULL);
            assert_eq!(Permille::of(5, 0), Permille::ZERO);
        }

        #[test]
        fn permille_climb_stretches_a_share_from_the_start_to_a_thousand() {
            let pm = Permille::saturating_from;
            assert_eq!(pm(250).climb(pm(200)), pm(400));
            assert_eq!(pm(250).climb(pm(600)), pm(700));
            assert_eq!(pm(250).climb(Permille::FULL), Permille::FULL);
            assert_eq!(Permille::ZERO.climb(pm(700)), pm(700));
            assert_eq!(Permille::FULL.climb(Permille::ZERO), Permille::FULL);
            assert_eq!(
                pm(35).climb(pm(741)),
                pm(750),
                "35 + 965 × 0.741, rounded down"
            );
        }

        #[test]
        fn catch_up_work_counts_work_units_only_when_there_are_some() {
            let blocks = BlockCount::new(500);
            assert_eq!(
                CatchUpWork::queued(blocks, Some(WorkUnits::new(40_000))),
                CatchUpWork::Work(WorkUnits::new(40_000))
            );
            assert_eq!(
                CatchUpWork::queued(blocks, Some(WorkUnits::new(0))),
                CatchUpWork::Blocks(blocks)
            );
            assert_eq!(
                CatchUpWork::queued(blocks, None),
                CatchUpWork::Blocks(blocks)
            );
        }

        #[test]
        fn the_catch_up_threshold_is_more_than_a_hundred_blocks() {
            assert_eq!(u64::from(CATCH_UP_MIN_BLOCKS), 100);
            assert!(BlockCount::new(101) > CATCH_UP_MIN_BLOCKS);
            assert!(
                BlockCount::new(100) <= CATCH_UP_MIN_BLOCKS,
                "100 blocks are not more than the threshold"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [B4-16 drain] The gate must count while held and release on BOTH normal drop and
    /// panic-unwind — a stuck counter would make every later stop() spin its full drain
    /// bound instead of returning promptly.
    #[test]
    fn writer_gate_counts_and_releases_on_drop_and_panic() {
        let p: ProgressArc = Arc::new(Progress::default());
        assert_eq!(p.wallet_writers(), 0);
        let gate = WalletWriterGate::hold(p.clone());
        assert_eq!(p.wallet_writers(), 1);
        let nested = WalletWriterGate::hold(p.clone());
        assert_eq!(p.wallet_writers(), 2);
        drop(nested);
        drop(gate);
        assert_eq!(p.wallet_writers(), 0);

        let p2 = p.clone();
        let _ = std::panic::catch_unwind(move || {
            let _gate = WalletWriterGate::hold(p2);
            panic!("commit panicked");
        });
        assert_eq!(p.wallet_writers(), 0, "unwind must release the gate");
    }

    #[test]
    fn snapshot_default_is_idle_zeroes() {
        let s = Snapshot::default();
        assert_eq!(s.coverage, 0.0);
        assert_eq!(s.bound, None);
    }

    #[test]
    fn progress_counters_bump_and_read() {
        let p = Progress::default();

        // Initial state: all zeros.
        assert_eq!(p.chain_tip(), 0);
        assert_eq!(p.fetched(), 0);
        assert_eq!(p.scanned(), 0);
        assert_eq!(p.enhanced(), 0);
        assert_eq!(p.range_end(), 0);
        assert_eq!(p.reorgs(), 0);
        assert_eq!(p.pass_total(), 0);
        assert_eq!(p.spendable(), 0);
        assert_eq!(p.ranges_completed(), 0);

        // Set helpers.
        p.set_chain_tip(3_373_435);
        assert_eq!(p.chain_tip(), 3_373_435);

        p.set_range_end(3_323_500);
        assert_eq!(p.range_end(), 3_323_500);

        // Additive helpers.
        p.add_fetched(1_000);
        p.add_fetched(500);
        assert_eq!(p.fetched(), 1_500);

        p.add_scanned(800);
        assert_eq!(p.scanned(), 800);

        p.add_enhanced(3);
        assert_eq!(p.enhanced(), 3);

        p.add_reorg();
        p.add_reorg();
        assert_eq!(p.reorgs(), 2);
    }

    #[test]
    fn progress_pass_total_and_spendable_hint() {
        let p = Progress::default();

        // Initial state: both zero.
        assert_eq!(p.pass_total(), 0);
        assert_eq!(p.spendable(), 0);

        // set_pass_total stores (not accumulates) — F1 whole-pass denominator fix.
        // First suggest: scanned_so_far=0, sum_of_ranges=15_000 → store 15_000.
        p.set_pass_total(15_000);
        assert_eq!(p.pass_total(), 15_000);
        // Re-suggest after first range (scanned_so_far=10_000 + remaining 5_000) → still 15_000.
        p.set_pass_total(15_000);
        assert_eq!(
            p.pass_total(),
            15_000,
            "re-suggest with same total stays stable"
        );
        // Re-suggest exposes more ranges: new total = 20_000 → store overwrites.
        p.set_pass_total(20_000);
        assert_eq!(
            p.pass_total(),
            20_000,
            "set_pass_total must overwrite, not add"
        );

        // spendable latches to 1 and stays there.
        assert_eq!(p.spendable(), 0, "not yet spendable before set_spendable()");
        p.set_spendable();
        assert_eq!(
            p.spendable(),
            1,
            "spendable must be 1 after set_spendable()"
        );
        p.set_spendable(); // idempotent
        assert_eq!(p.spendable(), 1, "set_spendable is idempotent");
    }

    #[test]
    fn pass_total_is_whole_pass() {
        // Simulates the F1 scheduler logic:
        //   - suggest returns [ChainTip(100), Historic(200)] → total = 0+100+200 = 300
        //   - after scanning ChainTip (100 blocks), re-suggest returns [Historic(200)]
        //     → scanned_so_far = 100, remaining = 200 → total = 100+200 = 300 (unchanged)
        //   - after scanning Historic (200 blocks), queue empty → done.
        // The denominator must be 300 throughout — no snap-back.
        let p = Progress::default();

        // First suggest: 0 scanned + 100 (ChainTip) + 200 (Historic) = 300.
        p.set_pass_total(300);
        assert_eq!(
            p.pass_total(),
            300,
            "whole-pass denominator set on first suggest"
        );

        // Scan ChainTip range.
        p.add_scanned(100);

        // Re-suggest: 100 scanned + 200 remaining = 300 → same value; store is idempotent.
        p.set_pass_total(300);
        assert_eq!(
            p.pass_total(),
            300,
            "denominator stays 300 after re-suggest"
        );

        // At this point, progress = 100/300 ≈ 33.3% — no 100→60% snap-back.
        let ratio = p.scanned() as f64 / p.pass_total() as f64;
        assert!(
            (ratio - 1.0 / 3.0).abs() < 1e-9,
            "progress must be ~33.3% mid-pass"
        );

        // Scan Historic range.
        p.add_scanned(200);
        let final_ratio = p.scanned() as f64 / p.pass_total() as f64;
        assert!(
            (final_ratio - 1.0).abs() < 1e-9,
            "progress must be 100% when all ranges done"
        );
    }

    #[test]
    fn counter_progress_ratio() {
        // scanned / max(pass_total, 1) is used in Swift tickPoll.
        // Mirror the formula here to verify the Rust side provides the right inputs.
        let p = Progress::default();
        p.set_pass_total(10_000);
        p.add_scanned(5_000);

        let ratio = p.scanned() as f64 / p.pass_total().max(1) as f64;
        assert!((ratio - 0.5).abs() < 1e-9, "5000/10000 must be 0.5");

        // pass_total == 0 edge: denominator is max(0, 1) = 1 → ratio = 0.
        let p2 = Progress::default();
        let ratio2 = p2.scanned() as f64 / p2.pass_total().max(1) as f64;
        assert_eq!(ratio2, 0.0, "0 scanned / 1 (clamped) must be 0.0");
    }

    #[test]
    fn ranges_completed_increments() {
        let p = Progress::default();
        assert_eq!(p.ranges_completed(), 0, "initial value must be 0");

        p.add_ranges_completed();
        assert_eq!(p.ranges_completed(), 1, "must be 1 after first range");

        p.add_ranges_completed();
        assert_eq!(p.ranges_completed(), 2, "must be 2 after second range");

        // Monotonic: never resets to 0 within a pass.
        for _ in 0..10 {
            p.add_ranges_completed();
        }
        assert_eq!(
            p.ranges_completed(),
            12,
            "must accumulate across all ranges"
        );
    }

    #[test]
    fn progress_arc_shared_across_threads() {
        use std::sync::Arc;
        use std::thread;

        let p = Arc::new(Progress::default());
        let p2 = Arc::clone(&p);

        let handle = thread::spawn(move || {
            p2.add_fetched(42);
        });
        handle.join().expect("thread panicked");

        // Our thread adds 10; the spawned thread adds 42: total = 52.
        p.add_fetched(10);
        assert_eq!(p.fetched_blocks.load(Ordering::Relaxed), 52);
    }

    /// [API v2.1 E-4] The last published tx-set signature belongs to the handle: a new pass
    /// or session does not re-baseline it, so a change committed by an attempt that ended
    /// before its range boundary still bumps the version on the next read.
    #[test]
    fn tx_set_signature_survives_new_passes_and_sessions() {
        let p = Progress::default();
        assert!(
            !p.note_tx_set_signature((1, 0, 0, 0)),
            "the first signature is the baseline"
        );
        assert!(
            !p.note_tx_set_signature((1, 0, 0, 0)),
            "an unchanged signature does not bump"
        );
        assert_eq!(p.tx_set_version(), 0);

        p.begin_pass();
        p.begin_session();
        assert!(
            p.note_tx_set_signature((1, 0, 1, 410)),
            "a tx mined before the new pass still bumps"
        );
        assert_eq!(p.tx_set_version(), 1);
        assert!(!p.note_tx_set_signature((1, 0, 1, 410)));
        assert_eq!(p.tx_set_version(), 1);
    }

    /// begin_pass resets the per-pass RATIO counters but preserves the monotonic
    /// delta counters Swift consumes via last-seen comparisons. Simulates an
    /// interrupted pass followed by a resume on the SAME handle (Swift prepare()
    /// opens once; stop()/start() reuse the handle).
    #[test]
    fn begin_pass_resets_ratio_counters_only() {
        let p = Progress::default();

        // Pass 1: interrupted mid-restore.
        p.set_chain_tip(3_374_188);
        p.add_fetched(120_000);
        p.add_scanned(100_000);
        p.set_pass_total(269_188);
        p.set_range_end(3_321_165);
        p.set_spendable();
        p.add_enhanced(20);
        p.add_ranges_completed();
        p.add_reorg();
        p.note_tip_refreshed();
        p.bump_tx_set_version();
        p.bump_tx_set_version();

        // Pass 2 begins (app foregrounded, start() on the same handle).
        p.begin_pass();

        // Ratio counters reset: scanned/pass_total must start at 0/0, not 100k/0.
        assert_eq!(p.scanned(), 0, "scanned must reset per pass");
        assert_eq!(p.fetched(), 0, "fetched must reset per pass");
        assert_eq!(p.pass_total(), 0, "pass_total must reset per pass");
        assert_eq!(p.range_end(), 0, "range_end must reset per pass");
        assert_eq!(p.spendable(), 0, "spendable latch re-arms each pass");

        // Monotonic delta counters preserved (Swift compares strict-greater).
        assert_eq!(p.enhanced(), 20, "enhanced_txs is monotonic per handle");
        assert_eq!(
            p.ranges_completed(),
            1,
            "ranges_completed is monotonic per handle"
        );
        assert_eq!(p.reorgs(), 1, "reorgs_recovered is cumulative diagnostics");
        assert_eq!(
            p.chain_tip(),
            3_374_188,
            "chain_tip is overwritten by the new pass anyway"
        );
        // [E-2/E-4] The freshness and tx-set counters are per-handle facts, not pass ratios.
        assert_eq!(
            p.tip_refreshes(),
            1,
            "tip_refreshes is monotonic per handle"
        );
        assert_eq!(
            p.tx_set_version(),
            2,
            "tx_set_version is monotonic per handle"
        );
    }

    #[test]
    fn permille_floor_retains_work_provenance_through_block_fallback() {
        let p = Progress::default();
        assert_eq!(p.permille_floor(551, PASS_UNIT_WORK), 551);
        assert_eq!(p.permille_floor(636, PASS_UNIT_BLOCKS), 636);
        assert_eq!(p.floor_unit(), PASS_UNIT_WORK);
        assert_eq!(p.permille_floor(636, PASS_UNIT_BLOCKS), 636);
        assert_eq!(p.permille_floor(90, PASS_UNIT_BLOCKS), 636);
        assert_eq!(p.floor_unit(), PASS_UNIT_WORK);
    }

    #[cfg(feature = "zcash_client_sqlite")]
    #[test]
    fn work_scope_observation_tracks_bounded_growth() {
        let p = Progress::default();
        let est = crate::work::WorkEstimator::new(vec![]);
        p.set_chain_tip(1_000);
        p.permille_floor(900, PASS_UNIT_WORK);
        assert_eq!(
            p.work_scope_lower_bound(1, std::slice::from_ref(&(1..1_001)), &est),
            900
        );
        p.note_work_completed(1..901);
        assert_eq!(
            p.work_scope_lower_bound(1, std::slice::from_ref(&(901..1_001)), &est),
            900
        );
        assert_eq!(
            p.work_scope_lower_bound(1, std::slice::from_ref(&(801..1_001)), &est),
            800
        );
        // Reading an unapplied proposal must not consume it.
        assert_eq!(
            p.work_scope_lower_bound(1, std::slice::from_ref(&(801..1_001)), &est),
            800
        );
        assert!(p.rebaseline_floor_if_scope_expanded(800, PASS_UNIT_WORK));
        p.acknowledge_work_scope(800);
        p.permille_floor(850, PASS_UNIT_WORK);
        // Acknowledgment starts the next proposal from the applied floor, so
        // progress earned before the next observation remains present.
        assert_eq!(
            p.work_scope_lower_bound(1, std::slice::from_ref(&(701..1_001)), &est),
            750
        );
    }

    #[cfg(feature = "zcash_client_sqlite")]
    #[test]
    fn begin_pass_preserves_work_scope_observation() {
        let p = Progress::default();
        let est = crate::work::WorkEstimator::new(vec![]);
        p.set_chain_tip(1_000);
        p.permille_floor(900, PASS_UNIT_WORK);
        p.work_scope_lower_bound(1, std::slice::from_ref(&(1..1_001)), &est);
        p.note_work_completed(1..901);
        p.add_scanned_work(100);
        p.begin_pass();
        assert_eq!(p.scanned_work(), 0);
        assert_eq!(
            p.work_scope_lower_bound(1, std::slice::from_ref(&(801..1_001)), &est),
            800
        );
    }

    /// [h16-1] The pass-local blend baseline defaults to 0, round-trips through its setter,
    /// and — like the other per-pass ratio state — resets to 0 on `begin_pass()`.
    #[test]
    fn begin_pass_resets_work_fields() {
        let p = Progress::default();
        assert!(!p.pass_unit_is_work(), "a fresh handle has no unit yet");
        p.add_fetched_work(11);
        p.add_scanned_work(22);
        p.set_pass_total_work(33);
        p.set_pass_baseline_work(4, 5);
        assert!(p.fix_pass_unit(true));
        p.begin_pass();
        assert_eq!(p.fetched_work(), 0);
        assert_eq!(p.scanned_work(), 0);
        assert_eq!(p.pass_total_work(), 0);
        assert_eq!(p.pass_base_fetched_work(), 0);
        assert_eq!(p.pass_base_scanned_work(), 0);
        assert!(!p.pass_unit_is_work(), "the unit is unset again");
        assert!(!p.fix_pass_unit(false), "the next pass picks its own unit");
    }

    #[test]
    fn fix_pass_unit_keeps_the_first_choice() {
        let p = Progress::default();
        assert!(p.fix_pass_unit(true));
        assert!(
            p.fix_pass_unit(false),
            "a later round cannot switch to blocks"
        );
        p.begin_pass();
        assert!(!p.fix_pass_unit(false));
        assert!(
            !p.fix_pass_unit(true),
            "a later round cannot switch to work"
        );
    }

    #[test]
    fn pass_baseline_defaults_to_zero_and_resets_on_begin_pass() {
        let p = Progress::default();
        assert_eq!(p.pass_base_fetched(), 0, "unset on a fresh handle");
        assert_eq!(p.pass_base_scanned(), 0, "unset on a fresh handle");

        p.set_pass_baseline(12_345, 6_789);
        assert_eq!(p.pass_base_fetched(), 12_345);
        assert_eq!(p.pass_base_scanned(), 6_789);

        // A later suggest round re-snapshots to different values (store, not add).
        p.set_pass_baseline(1, 2);
        assert_eq!(
            p.pass_base_fetched(),
            1,
            "set_pass_baseline overwrites, not adds"
        );
        assert_eq!(
            p.pass_base_scanned(),
            2,
            "set_pass_baseline overwrites, not adds"
        );

        p.begin_pass();
        assert_eq!(p.pass_base_fetched(), 0, "begin_pass resets the baseline");
        assert_eq!(p.pass_base_scanned(), 0, "begin_pass resets the baseline");
    }

    /// [API v2.1 E-5] The floor re-baselines when the scope EXPANDS (seed materially below
    /// the floor — import/rewind) and stays monotone against within-scope noise.
    #[test]
    fn floor_rebaseline_on_scope_expansion_only() {
        let p = Progress::default();
        assert_eq!(p.permille_floor(990, PASS_UNIT_BLOCKS), 990);
        // Within-scope drift up to the epsilon never re-baselines (tip drift is <1‰).
        assert!(
            !p.rebaseline_floor_if_scope_expanded(989, PASS_UNIT_BLOCKS),
            "1‰ dip is noise"
        );
        assert!(
            !p.rebaseline_floor_if_scope_expanded(
                990 - FLOOR_REBASELINE_EPSILON_PERMILLE,
                PASS_UNIT_BLOCKS
            ),
            "exactly-epsilon dip is still within scope"
        );
        assert_eq!(
            p.permille_floor(0, PASS_UNIT_BLOCKS),
            990,
            "floor held through noise"
        );
        // Import with an older birthday: the seed plummets → re-baseline to the truth.
        assert!(
            p.rebaseline_floor_if_scope_expanded(120, PASS_UNIT_BLOCKS),
            "material drop = scope expansion"
        );
        assert_eq!(
            p.permille_floor(0, PASS_UNIT_BLOCKS),
            120,
            "floor re-baselined to the expanded-scope seed"
        );
        // …and climbs monotonically again within the new scope.
        assert_eq!(p.permille_floor(300, PASS_UNIT_BLOCKS), 300);
    }

    /// [h17-1] `scope_expanded` answers exactly like its mutating sibling
    /// `rebaseline_floor_if_scope_expanded` on the same inputs, but never writes: the floor
    /// must hold across both a within-scope "false" reading and a genuine-expansion "true"
    /// one, and only the mutating call may then move it.
    #[test]
    fn scope_expanded_reads_true_and_false_without_mutating_the_floor() {
        let p = Progress::default();
        assert_eq!(p.permille_floor(900, PASS_UNIT_BLOCKS), 900);

        // Within-scope noise reads false, and a pure read must not move the floor.
        assert!(
            !p.scope_expanded(900 - FLOOR_REBASELINE_EPSILON_PERMILLE, PASS_UNIT_BLOCKS),
            "exactly-epsilon dip is still within scope"
        );
        assert_eq!(
            p.permille_floor(0, PASS_UNIT_BLOCKS),
            900,
            "a pure read must not lower the floor"
        );

        // A material drop reads true — and is STILL just a read: the floor holds until a
        // caller separately chooses to act on it.
        assert!(
            p.scope_expanded(450, PASS_UNIT_BLOCKS),
            "450 is >50‰ below the 900 floor ⇒ scope expansion"
        );
        assert_eq!(
            p.permille_floor(0, PASS_UNIT_BLOCKS),
            900,
            "scope_expanded alone must never lower (or raise) the floor"
        );

        // Agrees with the mutating sibling on both the false and the true case.
        assert!(!p.rebaseline_floor_if_scope_expanded(
            900 - FLOOR_REBASELINE_EPSILON_PERMILLE,
            PASS_UNIT_BLOCKS
        ));
        assert_eq!(
            p.permille_floor(0, PASS_UNIT_BLOCKS),
            900,
            "still not expanded ⇒ still untouched"
        );
        assert!(p.rebaseline_floor_if_scope_expanded(450, PASS_UNIT_BLOCKS));
        assert_eq!(
            p.permille_floor(0, PASS_UNIT_BLOCKS),
            450,
            "the mutating sibling now re-baselines"
        );
    }

    /// [h10] The pass start records the FIRST suggest round's seed and holds through later
    /// rounds of the same pass; `begin_pass()` unsets it for the next pass; a scope-expansion
    /// re-baseline (import/rewind) overwrites it instead of holding the stale pre-expansion
    /// value. Mirrors exactly the branch the scheduler's suggest-round loop takes.
    #[test]
    fn pass_start_permille_records_once_then_rebaselines_on_scope_expansion() {
        let p = Progress::default();
        assert_eq!(
            p.pass_start_permille(),
            None,
            "unset on a fresh handle (default sentinel)"
        );

        // First suggest round of the pass: ordinary progress, no scope expansion.
        assert!(!p.rebaseline_floor_if_scope_expanded(300, PASS_UNIT_BLOCKS));
        p.set_pass_start_permille_if_unset(300);
        let _ = p.permille_floor(300, PASS_UNIT_BLOCKS);
        assert_eq!(p.pass_start_permille(), Some(300));

        // A later round of the SAME pass, still no expansion — the start must hold.
        assert!(!p.rebaseline_floor_if_scope_expanded(340, PASS_UNIT_BLOCKS));
        p.set_pass_start_permille_if_unset(340);
        let _ = p.permille_floor(340, PASS_UNIT_BLOCKS);
        assert_eq!(
            p.pass_start_permille(),
            Some(300),
            "later rounds of the same pass keep the first value"
        );

        // A round where the scope EXPANDS under the pass (an import with an older
        // birthday, or a rewind): the pass start must follow the re-baseline.
        assert!(p.rebaseline_floor_if_scope_expanded(50, PASS_UNIT_BLOCKS));
        p.set_pass_start_permille(50);
        assert_eq!(
            p.pass_start_permille(),
            Some(50),
            "scope expansion overwrites the pass start"
        );

        // begin_pass() (the next pass) unsets it again.
        p.begin_pass();
        assert_eq!(p.pass_start_permille(), None, "begin_pass unsets the start");

        // The new pass's first round records fresh.
        p.set_pass_start_permille_if_unset(10);
        assert_eq!(p.pass_start_permille(), Some(10));
    }

    /// [h10] Both setters clamp to 1000, matching `permille_floor`'s own clamp — a seed can
    /// never express more than "fully caught up".
    #[test]
    fn pass_start_permille_setters_clamp_to_1000() {
        let p = Progress::default();
        p.set_pass_start_permille(5_000);
        assert_eq!(p.pass_start_permille(), Some(1000));

        let p2 = Progress::default();
        p2.set_pass_start_permille_if_unset(5_000);
        assert_eq!(p2.pass_start_permille(), Some(1000));
    }

    // ── download-failure runs (the repeated-give-up stall span) ──────────────────

    /// A run as [`Progress::download_failures`] reports it.
    fn run(streak: u32, at_height: u64, since_unix: u64, last_unix: u64) -> DownloadFailure {
        DownloadFailure {
            streak,
            at_height,
            since_unix,
            last_unix,
        }
    }

    #[test]
    fn a_give_up_at_the_same_block_within_the_gap_continues_its_run() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_010);
        p.note_download_gave_up_at(100, 1_020);
        assert_eq!(
            p.download_failures(),
            vec![run(3, 100, 1_000, 1_020)],
            "the streak goes up; the run keeps its block and its first give-up"
        );
    }

    #[test]
    fn a_give_up_at_a_different_block_starts_its_own_run() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_010);
        p.note_download_gave_up_at(150, 1_500);
        p.note_download_gave_up_at(90, 1_600);
        assert_eq!(
            p.download_failures(),
            vec![
                run(1, 90, 1_600, 1_600),
                run(2, 100, 1_000, 1_010),
                run(1, 150, 1_500, 1_500),
            ],
            "a block above and a block below each start their own run; block 100's is untouched"
        );
    }

    /// Scan ranges are not downloaded in height order, so the retried passes can also give up
    /// at other blocks in between: a block stuck at H keeps its run through them, and the span
    /// counts from H's first give-up.
    #[test]
    fn a_stuck_block_keeps_its_run_while_give_ups_elsewhere_interleave() {
        let p = Progress::default();
        p.note_download_gave_up_at(500, 1_000); // H
        p.note_download_gave_up_at(900, 1_100); // T
        p.note_download_gave_up_at(500, 1_200); // H
        p.note_download_gave_up_at(900, 1_300); // T
        assert_eq!(
            p.download_failures(),
            vec![run(2, 500, 1_000, 1_200), run(2, 900, 1_100, 1_300)]
        );
        assert_eq!(
            p.download_failure_secs(1_400),
            400,
            "counted from H's first give-up"
        );
    }

    /// Same-block give-ups far apart are separate runs: in between, the download was not failing
    /// there (for example, a synced wallet sitting idle between catch-up passes, or the engine
    /// busy downloading other ranges).
    #[test]
    fn a_same_block_give_up_after_the_gap_starts_the_run_over() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_010);
        p.note_download_gave_up_at(100, 1_010 + DOWNLOAD_FAILURE_RUN_GAP_SECS + 1);
        assert_eq!(p.download_failures(), vec![run(1, 100, 1_611, 1_611)]);
        assert_eq!(
            p.download_failure_secs(2_000),
            0,
            "a run that starts over needs its second give-up again"
        );
    }

    #[test]
    fn a_same_block_give_up_exactly_the_gap_later_continues_the_run() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_000 + DOWNLOAD_FAILURE_RUN_GAP_SECS);
        assert_eq!(p.download_failures(), vec![run(2, 100, 1_000, 1_600)]);
    }

    #[test]
    fn download_failure_counts_only_from_the_second_give_up() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        assert_eq!(
            p.download_failure_secs(1_300),
            0,
            "one give-up: the engine's own retry gets its chance"
        );
        p.note_download_gave_up_at(100, 1_050);
        assert_eq!(
            p.download_failure_secs(1_300),
            300,
            "counted from the FIRST give-up of the run"
        );
    }

    #[test]
    fn download_failure_secs_is_the_longest_of_the_qualifying_runs() {
        let p = Progress::default();
        p.note_download_gave_up_at(300, 900); // the oldest run, but a single give-up
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(200, 1_200);
        p.note_download_gave_up_at(100, 1_500); // still live at 2_000: within the gap
        p.note_download_gave_up_at(200, 1_600); // still live at 2_000: within the gap
        assert_eq!(
            p.download_failure_secs(2_000),
            1_000,
            "block 100's run is the longest of those with two give-ups"
        );
    }

    #[test]
    fn a_completed_pass_or_a_new_session_clears_every_run() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_010);
        p.note_download_gave_up_at(200, 1_020);
        p.note_pass_completed();
        assert_eq!(p.download_failures(), vec![]);
        assert_eq!(p.download_failure_secs(2_000), 0);

        p.note_download_gave_up_at(100, 3_000);
        p.note_download_gave_up_at(100, 3_010);
        p.note_download_gave_up_at(200, 3_020);
        p.begin_session();
        assert_eq!(p.download_failures(), vec![]);
        assert_eq!(p.download_failure_secs(4_000), 0);
    }

    #[test]
    fn pass_starts_touches_and_counters_leave_the_runs_alone() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_010);
        p.begin_pass();
        p.touch();
        p.add_scanned(5);
        p.add_ranges_completed();
        assert_eq!(
            p.download_failures(),
            vec![run(2, 100, 1_000, 1_010)],
            "a pass start, a stamp or a counter never ends a run"
        );
    }

    #[test]
    fn stall_secs_is_the_longer_of_the_two_spans() {
        let p = Progress::default();
        assert_eq!(
            p.stall_secs(5_000),
            0,
            "no stamp and no run: nothing to report"
        );
        p.last_progress_unix.store(1_000, Ordering::Relaxed);
        assert_eq!(
            p.stall_secs(1_100),
            100,
            "no run: the time since the last stamp"
        );
        p.note_download_gave_up_at(100, 900);
        p.note_download_gave_up_at(100, 950);
        p.last_progress_unix.store(1_090, Ordering::Relaxed);
        assert_eq!(
            p.stall_secs(1_100),
            200,
            "a fresh stamp must not hide a download that keeps failing"
        );
    }

    /// Runs normally hold only the block or two the download is stuck on, but they are bounded:
    /// a ninth block evicts the run that failed least recently, whatever its height.
    #[test]
    fn a_ninth_block_evicts_the_least_recently_failed_run() {
        let p = Progress::default();
        for (i, height) in (100..=800).step_by(100).enumerate() {
            p.note_download_gave_up_at(height, 1_000 + 10 * i as u64);
        }
        // Block 100 fails again, so block 200 (last failed at 1_010) is now the least recent.
        p.note_download_gave_up_at(100, 1_080);
        p.note_download_gave_up_at(900, 1_090);
        let runs = p.download_failures();
        assert_eq!(
            runs.iter().map(|run| run.at_height).collect::<Vec<_>>(),
            vec![100, 300, 400, 500, 600, 700, 800, 900],
            "block 200's run is the one evicted"
        );
        assert_eq!(
            runs[0],
            run(2, 100, 1_000, 1_080),
            "the survivors keep their runs"
        );
    }

    // ── note_blocks_released: a run also ends when a release covers its block ──

    #[test]
    fn a_release_ends_only_the_run_whose_block_it_covers() {
        let p = Progress::default();
        p.note_download_gave_up_at(300, 1_000);
        p.note_download_gave_up_at(300, 1_010);
        p.note_download_gave_up_at(105, 1_020);
        p.note_download_gave_up_at(105, 1_030);
        p.note_blocks_released(100, 110);
        assert_eq!(
            p.download_failures(),
            vec![run(2, 300, 1_000, 1_010)],
            "the release got past block 105, not block 300"
        );
    }

    #[test]
    fn a_release_covering_several_runs_ends_them_all() {
        let p = Progress::default();
        for height in [99, 100, 107, 110, 111] {
            p.note_download_gave_up_at(height, 1_000);
        }
        p.note_blocks_released(100, 110);
        assert_eq!(
            p.download_failures()
                .iter()
                .map(|run| run.at_height)
                .collect::<Vec<_>>(),
            vec![99, 111],
            "every run from block 100 through block 110 ends; blocks 99 and 111 were not released"
        );
    }

    #[test]
    fn a_release_that_does_not_cover_a_runs_block_keeps_it() {
        let p = Progress::default();
        p.note_download_gave_up_at(105, 1_000);
        p.note_download_gave_up_at(105, 1_010);
        p.note_blocks_released(50, 99);
        p.note_blocks_released(110, 100); // a reversed span covers nothing
        assert_eq!(
            p.download_failures(),
            vec![run(2, 105, 1_000, 1_010)],
            "a release that never reaches the run's block must not end it"
        );
    }

    /// A give-up in the ChainTip range starts a run, and the retried pass re-fetches that range
    /// successfully, so the run ends right there instead of lingering through the Historic
    /// download that follows. A later give-up at a lower block (Historic ranges lie behind
    /// ChainTip) is a different problem and starts a fresh run of its own.
    #[test]
    fn a_give_up_after_the_run_ended_starts_a_fresh_run() {
        let p = Progress::default();
        p.note_download_gave_up_at(1_003, 1_000);
        p.note_blocks_released(1_000, 1_010);
        p.note_download_gave_up_at(900, 5_000);
        assert_eq!(
            p.download_failures(),
            vec![run(1, 900, 5_000, 5_000)],
            "the ended run must not linger beside the new one"
        );
    }

    // ── live runs and failed sync attempts ───────────────────────────────────

    #[test]
    fn a_run_stops_counting_once_its_latest_give_up_is_older_than_the_gap() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_010);
        assert_eq!(
            p.download_failure_secs(1_010 + DOWNLOAD_FAILURE_RUN_GAP_SECS),
            10 + DOWNLOAD_FAILURE_RUN_GAP_SECS,
            "still live at exactly the gap"
        );
        assert_eq!(
            p.download_failure_secs(1_010 + DOWNLOAD_FAILURE_RUN_GAP_SECS + 1),
            0,
            "no give-up for longer than the gap: the run no longer counts"
        );
    }

    /// Two give-ups, then nothing more for longer than the gap while the engine keeps showing
    /// signs of life: the stall fact is only the time since the latest progress stamp, however
    /// old the run's first give-up is.
    #[test]
    fn an_inactive_run_does_not_hide_a_fresh_progress_stamp() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(100, 1_010);
        let now = 1_010 + DOWNLOAD_FAILURE_RUN_GAP_SECS + 1;
        p.last_progress_unix.store(now - 5, Ordering::Relaxed);
        assert_eq!(p.stall_secs(now), 5);
    }

    #[test]
    fn an_attempt_that_failed_without_a_give_up_ends_every_run() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_download_gave_up_at(200, 1_005);
        p.note_attempt_failed(); // the attempt that gave up
        assert_eq!(
            p.download_failures().len(),
            2,
            "an attempt that failed because the download gave up keeps every run"
        );
        p.note_attempt_failed(); // an attempt that failed without giving up
        assert!(
            p.download_failures().is_empty(),
            "an attempt that failed without its download giving up ends every run"
        );
    }

    #[test]
    fn each_attempt_that_gave_up_keeps_the_run_going() {
        let p = Progress::default();
        p.note_download_gave_up_at(100, 1_000);
        p.note_attempt_failed();
        p.note_download_gave_up_at(100, 1_020);
        p.note_attempt_failed();
        assert_eq!(
            p.download_failures().first().map(|run| run.streak),
            Some(2),
            "every failed attempt gave up at the block: the run continues"
        );
        p.note_attempt_failed();
        assert!(
            p.download_failures().is_empty(),
            "the give-up was spent by the attempt before; this one failed without one"
        );
    }

    // ── stop for a wallet change ─────────────────────────────────────────────

    #[test]
    fn a_fresh_progress_has_no_stop_requested() {
        let p = Progress::default();
        assert!(!p.stop_requested(), "nobody has asked for a stop yet");
    }

    /// A pass start is not a session start: the request is the running session's to answer, so
    /// `begin_pass` must leave it standing (a pass that began after the request was made would
    /// otherwise swallow it).
    #[test]
    fn a_stop_request_is_seen_and_survives_a_new_pass() {
        let p = Progress::default();
        p.request_stop_for_wallet_change();
        assert!(
            p.stop_requested(),
            "the running session must see the request"
        );

        p.begin_pass();
        assert!(
            p.stop_requested(),
            "a pass start must not clear a stop request"
        );
    }

    #[test]
    fn a_new_session_re_arms_the_stop() {
        let p = Progress::default();
        p.request_stop_for_wallet_change();
        assert!(p.stop_requested());

        p.begin_session();
        assert!(
            !p.stop_requested(),
            "a request aimed at the previous session must not stop the next one"
        );
    }

    #[test]
    fn a_request_after_the_session_began_stops_it() {
        let p = Progress::default();
        p.request_stop_for_wallet_change(); // aimed at a session that is already gone
        p.begin_session();
        assert!(!p.stop_requested());

        p.request_stop_for_wallet_change();
        assert!(
            p.stop_requested(),
            "a request made while this session runs must stop it"
        );
    }

    /// Re-arming copies the request count into the session; it never clears the count itself, so
    /// any number of earlier requests is answered by the one `begin_session`.
    #[test]
    fn several_requests_are_all_answered_by_one_new_session() {
        let p = Progress::default();
        p.request_stop_for_wallet_change();
        p.request_stop_for_wallet_change();
        assert!(p.stop_requested());

        p.begin_session();
        assert!(
            !p.stop_requested(),
            "one session start answers every earlier request"
        );
        assert_eq!(
            p.stop_requests.load(Ordering::Relaxed),
            2,
            "the count is per handle: begin_session copies it into the session, never resets it"
        );

        p.request_stop_for_wallet_change();
        assert!(
            p.stop_requested(),
            "the count still moves forward after a re-arm"
        );
    }
}
