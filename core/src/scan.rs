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

//! Scan driver: consumes ordered chunks, runs upstream scan_cached_blocks once
//! per chunk (bounded memory: one commit per chunk), and hides the per-chunk
//! treestate RPC by prefetching the NEXT boundary state while the current
//! chunk scans (spike T2.3 outcome: ChainState must come from the server;
//! prefetch makes its latency invisible).
//!
//! v0.5 REVISION of the T2.3 premise (2026-07-06 pacer plan): the P1 split
//! measured the prefetch overhang at 62 % of the Mac scan wall — the RTT was
//! NOT invisible, and the ChainState does NOT have to come from the server:
//! `local_treestate` seeds one ChainState per range and absorbs the scanned
//! blocks' own commitments into running frontiers (`treestate.rs`), serving
//! every later boundary locally; the sampled server fetch survives as an
//! OFF-path audit.
//!
//! T5.2 — Adaptive sub-batching (opt-in as of T5.5): pass
//! `batch_target_ms = Some(ms)` to split each chunk into time-targeted
//! sub-batches (~ms each).  Default `None` = one scan call per chunk
//! (pre-T5.2 behaviour; fastest on all hardware).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use zcash_client_backend::data_api::chain::{
    ChainState, ScanSummary, error::Error as ChainError, scan_cached_blocks,
};
use zcash_client_backend::proto::service::TreeState;
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::BlockHeight;

use crate::{
    block_source::{MemBlockSource, StoppedForWalletChange},
    chunk::ChunkQueueReceiver,
    config::{Endpoint, EngineConfig},
    connector::TorConn,
    enhance::{PqSupportAnswer, enhancement_connection, run_enhancement_lazily_isolated},
    error::SlipstreamError,
    events::Progress,
    grpc,
    wallet_session::WalletSession,
};

// ── v0.5 local treestate audit ─────────────────────────────────────────────────

/// One in-flight boundary audit: the spawned server fetch plus the locally
/// derived state it must match.
struct AuditEntry {
    height: u64,
    fetch: tokio::task::JoinHandle<Result<TreeState, SlipstreamError>>,
    expected: ChainState,
}

/// Settle boundary audits. With `force_all` every outstanding fetch is
/// awaited (range end — the tail costs at most ~one RTT); otherwise only
/// already-finished handles are consumed, so the audit NEVER blocks the
/// lane. A content mismatch is fatal and trips the process fuse (the
/// revived pass runs the server path); audit-fetch transport failures only
/// warn — the audit is defense in depth, not a correctness dependency (see
/// treestate.rs for the other two nets).
async fn drain_audits(
    audits: &mut Vec<AuditEntry>,
    force_all: bool,
) -> Result<(), SlipstreamError> {
    let mut remaining = Vec::with_capacity(audits.len());
    for entry in audits.drain(..) {
        if !force_all && !entry.fetch.is_finished() {
            remaining.push(entry);
            continue;
        }
        let AuditEntry {
            height,
            fetch,
            expected,
        } = entry;
        match fetch.await {
            Err(join_err) => warn!(height, %join_err, "treestate audit task failed — skipped"),
            Ok(Err(fetch_err)) => {
                warn!(height, %fetch_err, "treestate audit fetch failed — skipped")
            }
            Ok(Ok(server)) => match server.to_chain_state() {
                Err(e) => warn!(height, %e, "treestate audit parse failed — skipped"),
                Ok(server_state) => {
                    if server_state != expected {
                        crate::treestate::trip_fuse();
                        return Err(SlipstreamError::Wallet(format!(
                            "local treestate MISMATCH vs server at height {height} — pass aborted, fuse tripped (server path on revival)"
                        )));
                    }
                }
            },
        }
    }
    *audits = remaining;
    Ok(())
}

// ── Adaptive controller constants ──────────────────────────────────────────────

/// Minimum number of blocks in a single scan_cached_blocks call.  Prevents the
/// controller from issuing tiny batches under extreme slowness.
const MIN_BATCH: u32 = 1_000;

// ── Adaptive controller ────────────────────────────────────────────────────────

/// Pure time-feedback controller: given the previous batch length and its
/// elapsed time, return the recommended length for the NEXT batch.
///
/// Proportional rule: `prev_len * target_ms / prev_elapsed_ms`, then clamped to
/// `[min, max]`.  The `max` parameter should be set to the remaining blocks in
/// the current chunk so the controller never exceeds one chunk.
///
/// Zero-elapsed guard: if `prev_elapsed_ms == 0` (sub-millisecond scan),
/// `max` is returned directly — we have no signal to shrink, so stay large.
pub fn next_batch_len(
    prev_len: u32,
    prev_elapsed_ms: u64,
    target_ms: u64,
    min: u32,
    max: u32,
) -> u32 {
    if prev_elapsed_ms == 0 {
        return max;
    }
    let raw = (prev_len as u64).saturating_mul(target_ms) / prev_elapsed_ms;
    raw.clamp(min as u64, max as u64) as u32
}

// ── Interleave cadence helper ──────────────────────────────────────────────────

/// True when an interleaved enhancement run should fire after `chunks_done`
/// completed chunks with cadence `every` (T6.1). Never fires before the first
/// chunk completes.
pub fn should_interleave_enhancement(chunks_done: u64, every: u32) -> bool {
    every > 0 && chunks_done > 0 && chunks_done.is_multiple_of(u64::from(every))
}

/// Whether the scan needs the server's tree state at `boundary`, the last block of a
/// sub-batch of a range ending at `range_end`.
///
/// In server mode that state is the next sub-batch's `from_state`, so every boundary below
/// the range end needs it and the range end does not: nothing in the range is scanned after
/// it, and the next range seeds its own state. In local mode boundaries are derived from the
/// scanned blocks, and a server state is fetched only for an `audit`.
pub(crate) fn needs_server_boundary_state(
    local_mode: bool,
    audit: bool,
    boundary: u64,
    range_end: u64,
) -> bool {
    if local_mode {
        audit
    } else {
        boundary < range_end
    }
}

/// Whether a range runs in local-treestate mode: `EngineConfig::local_treestate` is on and
/// no boundary audit has tripped the process fuse. The scan and the scheduler's boundary
/// fetcher both decide by this one check.
pub(crate) fn local_treestate_active(config: &EngineConfig) -> bool {
    config.local_treestate && !crate::treestate::fuse_tripped()
}

// ── Trial-decryption backlog fence ─────────────────────────────────────────────

/// The process-wide account of the fence ([`rayon_fifo_fence`]) that
/// wallet-change stops leave owed: how many stops were requested, and how
/// many of them a completed fence has paid for.
///
/// Process-wide because the backlog is: a stopped scan leaves its trial
/// decryption queued on rayon's GLOBAL pool, which every handle in the
/// process shares and which outlives each of them. A host that stops one
/// handle for a wallet change, frees it and opens another on the same wallet
/// (HOSTING.md counts reopening as a wallet change) would otherwise start the
/// new handle's first scan behind the old handle's backlog.
///
/// Every [`Progress::request_stop_for_wallet_change`] owes one fence
/// ([`owe_decryption_fence`]), whichever host calls it: the C and JNI
/// wrappers' stops and a Rust host calling the request directly alike. A
/// fence is owed while `requests` differs from `paid`. Each [`scan_chunks`]
/// call checks that once, right before its first scan call, and waits for a
/// fence when one is owed ([`Self::wait_if_owed`]): late enough that the
/// backlog drains alongside the Tor bootstrap and the fetch of the first
/// chunk, and before any of its own decryption queues behind the backlog.
/// Only a fence that COMPLETES pays: it records the `requests` value it read
/// just before it started, so a request made while it waits stays owed, and a
/// fence cut short by the host's abort pays nothing.
///
/// [`DECRYPTION_FENCE`] is the process's instance. Tests build their own, so
/// they neither depend on nor disturb the one every test in the binary shares.
struct DecryptionFence {
    /// Wallet-change stops requested in this process, on every handle.
    requests: AtomicU64,
    /// The highest `requests` value a completed fence read before it started.
    paid: AtomicU64,
}

impl DecryptionFence {
    /// Nothing requested, nothing paid.
    const fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            paid: AtomicU64::new(0),
        }
    }

    /// One more wallet-change stop requested: a fence is owed until one that
    /// starts after this completes.
    fn owe(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// The `requests` value a fence starting now would pay, when a fence is
    /// owed. Two relaxed loads: a request that happened before this call is
    /// always seen (a host's stop happens before the session it lets start),
    /// and a stale `paid` costs at most a fence nobody needed.
    fn owed(&self) -> Option<u64> {
        let requests = self.requests.load(Ordering::Relaxed);
        (requests != self.paid.load(Ordering::Relaxed)).then_some(requests)
    }

    /// When a fence is owed, waits for one ([`rayon_fifo_fence`] on `pool`)
    /// and, once it completes, records the requests it read as paid. Returns
    /// how long it waited, or `None` at once, with nothing queued, when no
    /// fence is owed.
    async fn wait_if_owed(&self, pool: Option<&rayon::ThreadPool>) -> Option<Duration> {
        let requests = self.owed()?;
        let started = Instant::now();
        rayon_fifo_fence(pool).await;
        // Reached only once the fence completed: an abort drops this future at
        // the `.await` above, so a fence cut short pays nothing. `fetch_max`, so
        // a fence that read fewer requests and completes later (another
        // session's) never moves the payment back.
        self.paid.fetch_max(requests, Ordering::Relaxed);
        Some(started.elapsed())
    }
}

/// The process's [`DecryptionFence`]: every handle's wallet-change stops owe
/// it, and every [`scan_chunks`] call pays it when owed.
static DECRYPTION_FENCE: DecryptionFence = DecryptionFence::new();

/// Owes the process's decryption fence for one wallet-change stop request
/// (see [`DecryptionFence`]). Called by
/// [`Progress::request_stop_for_wallet_change`].
pub(crate) fn owe_decryption_fence() {
    DECRYPTION_FENCE.owe();
}

/// Waits until rayon has taken every FIFO job queued before this call: it
/// queues one more FIFO job, which only signals, and awaits that signal.
///
/// Why a scan needs it after a wallet-change stop: upstream
/// `scan_cached_blocks` queues a scan call's trial decryption on rayon's
/// GLOBAL pool in its first walk, batch by batch (`rayon::spawn_fifo` in
/// `zcash_client_backend`'s `scan.rs`), and its second walk waits for each
/// block's batch in turn (`collect_results`), a wait the block source's
/// per-block stop check cannot interrupt. A stop ends the second walk at the
/// next block, but the call's remaining batches stay queued and still run:
/// `Batch::run` decrypts before it finds its receiver gone. With one scan
/// call per chunk (the default, `scan_batch_target_ms: None`) that is up to a
/// chunk of decryption. The next scan's first batches, on any handle in the
/// process, would queue behind it, and while its second walk waited for them
/// a second stop would go unseen until the backlog drained. So [`scan_chunks`]
/// awaits this right before its first scan call whenever a wallet-change stop
/// left one owed ([`DecryptionFence`]).
///
/// What it guarantees: FIFO is start order. A job queued from outside a pool
/// goes to the pool's one injector queue, which its workers take from strictly
/// in order, so when the fence's job starts, every job queued before it has
/// been dequeued: the backlog is gone, and at most one batch per worker may
/// still be finishing (a worker runs one job at a time). The fence waits for
/// neither those nor anything queued after it.
///
/// The wait is an `.await` on a oneshot channel, so it is abortable: a host's
/// abort lands here at once, not after the backlog. The fence itself costs one
/// empty job.
///
/// `pool`: `None` is the pool `rayon::spawn_fifo` picks for the calling
/// thread, which outside every rayon pool (a tokio worker, as in
/// [`scan_chunks`]) is the global pool, the one upstream queued on: the scan
/// calls upstream from a tokio worker too. `Some` is the given pool, so tests
/// never depend on the global one. Call it from outside the pool: on one of
/// the pool's own workers, `spawn_fifo` uses that worker's local queue, which
/// is not ordered against the injector.
pub(crate) async fn rayon_fifo_fence(pool: Option<&rayon::ThreadPool>) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let signal = move || {
        // The receiver is gone only if the waiting session was aborted: no one to tell.
        let _ = tx.send(());
    };
    match pool {
        Some(pool) => pool.spawn_fifo(signal),
        None => rayon::spawn_fifo(signal),
    }
    // `Err` only if the job was dropped without running; nothing is left to wait for either way.
    let _ = rx.await;
}

// ── Scan-error mapper ──────────────────────────────────────────────────────────

/// Convert a `scan_cached_blocks` error into a [`SlipstreamError`].
///
/// If the block source refused a block because the host asked for a stop
/// before changing the wallet ([`MemBlockSource::with_stop`]), returns
/// [`SlipstreamError::StoppedForWalletChange`], which the session ends
/// quietly on. If the error is a continuity break (reorg), returns the
/// structured [`SlipstreamError::ScanContinuity`] variant so the scheduler can
/// recover via truncate + re-suggest. All other errors are stringified
/// into [`SlipstreamError::Wallet`].
///
/// The block-source error type is [`MemBlockSource`]'s, the one source the
/// engine scans with, rather than a generic: that is what proves
/// `ChainError::BlockSource` can only ever be the wallet-change stop. A new
/// source error would no longer compile here, instead of being mistaken for
/// the stop (or stringified into `Wallet`, which surfaces `Error` and
/// revives the session).
///
/// Mirrors the discriminant from upstream sync.rs:404:
///   `Err(ChainError::Scan(err)) if err.is_continuity_error()`
///   (zcash_client_backend-0.22.0/src/sync.rs:404-413)
fn map_scan_error<WE: std::error::Error + 'static>(
    e: ChainError<WE, StoppedForWalletChange>,
) -> SlipstreamError {
    if let ChainError::BlockSource(StoppedForWalletChange) = e {
        return SlipstreamError::StoppedForWalletChange;
    }
    if let ChainError::Scan(ref scan_err) = e
        && scan_err.is_continuity_error()
    {
        // at_height() returns BlockHeight; u32::from(BlockHeight) is From<BlockHeight> for u32
        // confirmed at zcash_protocol-0.9.0/src/consensus.rs.
        let at = u32::from(scan_err.at_height());
        return SlipstreamError::ScanContinuity { at };
    }
    let message = format!("scan_cached_blocks: {e}");
    match &e {
        // The wallet's own error, typed: a lock held by another connection is
        // `WalletBusy` (`SlipstreamError::wallet`).
        ChainError::Wallet(wallet) => SlipstreamError::wallet_message(message, wallet),
        _ => SlipstreamError::Wallet(message),
    }
}

/// The scan call's persistence target. Deferred scans only fill their facade;
/// the persist lane publishes completion from its successful transaction.
pub(crate) enum ScanTarget<'a> {
    Inline,
    Sparse(&'a mut crate::persist::SparseTreeState),
    Deferred(&'a mut crate::persist::WriteBehindFacade),
}

/// One synchronous scan/persistence boundary, shared by the production drivers.
pub(crate) fn scan_batch(
    session: &mut WalletSession,
    source: &MemBlockSource<'_>,
    from_height: BlockHeight,
    from_state: &ChainState,
    limit: usize,
    target: ScanTarget<'_>,
    progress: Option<&crate::events::ProgressArc>,
) -> Result<ScanSummary, SlipstreamError> {
    let network = session.network;
    match target {
        ScanTarget::Deferred(facade) => {
            scan_cached_blocks(&network, source, facade, from_height, from_state, limit)
                .map_err(map_scan_error)
        }
        ScanTarget::Sparse(sparse) => {
            sparse.attach_progress(progress.cloned());
            let mut facade = crate::persist::SparseFacade {
                inner: session.db_mut(),
                sparse,
            };
            scan_cached_blocks(
                &network,
                source,
                &mut facade,
                from_height,
                from_state,
                limit,
            )
            .map_err(map_scan_error)
        }
        ScanTarget::Inline => {
            // Upstream put_blocks is the final fallible operation of this call.
            // No await separates its successful commit and this notification.
            let summary = scan_cached_blocks(
                &network,
                source,
                session.db_mut(),
                from_height,
                from_state,
                limit,
            )
            .map_err(map_scan_error)?;
            if let Some(progress) = progress {
                let range = summary.scanned_range();
                progress.note_work_completed(u64::from(range.start)..u64::from(range.end));
            }
            Ok(summary)
        }
    }
}

// ── Stats ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Clone)]
pub struct ScanStats {
    pub blocks: u64,
    pub chunks: u64,
    /// Work units scanned (BLOCK_WEIGHT per block + pool outputs/actions).
    /// Credited per sub-batch from the height range's blocks (B8). When a
    /// WorkEstimator is available, progress is measured in work instead of blocks.
    pub work: u64,
    pub sapling_received: u64,
    pub orchard_received: u64,
    /// Stats from interleaved (per-K-chunk) enhancement runs (T6.1).
    pub interleaved_enhance: crate::enhance::EnhanceStats,
    /// Wall-clock spent in interleaved enhancement (excluded from scan-stage time).
    pub interleaved_enhance_elapsed: std::time::Duration,
    /// T6.9 write-behind: total time the scan loop was BLOCKED awaiting a
    /// previous deferred commit (Σ persist_wait; 0 ≈ perfect overlap).
    pub persist_wait: std::time::Duration,
    /// T6.9 write-behind: total wall time of the deferred commits themselves
    /// (Σ persist_busy, measured inside the persist closures). The overlap won
    /// is `persist_busy - persist_wait` (clamped at 0).
    pub persist_busy: std::time::Duration,
    /// v0.5 pacer split (2026-07-06 plan §3): the scan lane's wall decomposed.
    /// `scan_wall ≈ recv_wait + scan_call + prefetch_wait + interleave_drain +
    /// final_drain + persist_wait + residue` — the residue (computed at read
    /// time) is bookkeeping between the timed spans.
    /// Σ awaiting rx.recv() — fetch/split starvation.
    pub recv_wait: std::time::Duration,
    /// Σ inside scan_cached_blocks (upstream scan; decrypt rides rayon within).
    pub scan_call: std::time::Duration,
    /// Σ awaiting the treestate prefetch BEYOND the scan it raced (RTT overhang).
    pub prefetch_wait: std::time::Duration,
    /// Σ full persist-lane drains before interleaved enhancement (counted as
    /// scan time by the stage split — the pre-registered suspect #1).
    pub interleave_drain: std::time::Duration,
    /// The end-of-range persist drain barrier (also inside the scan stage).
    pub final_drain: std::time::Duration,
    /// v0.5 local treestate: Σ absorbing scanned commitments into the running
    /// frontiers (the lever's own cost — replaces prefetch_wait when on).
    pub treestate_absorb: std::time::Duration,
    /// v0.6 P1 residue split — the previously-untimed serial segments, named.
    /// Σ constructing `from_state` per sub-batch (treestate proto → ChainState:
    /// BOTH pool frontiers are parsed every sub-batch on the server path).
    pub state_prep: std::time::Duration,
    /// Σ the prefetch decision + tokio::spawn + clones per sub-batch.
    pub prefetch_spawn: std::time::Duration,
    /// Σ blocked awaiting the previous deferred commit INSIDE the sub-batch
    /// loop (the in-loop slice of the lane's total_wait).
    pub submit_wait: std::time::Duration,
    /// Σ the submit() region beyond that wait — stash move + spawn overhead.
    pub submit_extra: std::time::Duration,
    /// Σ re-seeding the facade's nullifier views after interleaved enhancement.
    pub reseed: std::time::Duration,
    /// v0.6 P6: upstream `scan_cached_blocks`' TWO source walks, timed at our
    /// `MemBlockSource`. Pass 1 = feed the batch runners (+ rayon task spawn);
    /// pass 2 = per-tx extract (recv) + wallet-side processing (nullifier
    /// checks, ScannedBlock assembly). `pass1 + pass2 ≈ scan_call`. The A18
    /// P5 readout says the wall lives in pass 2 — this measures it on-device.
    pub scan_pass1: std::time::Duration,
    pub scan_pass2: std::time::Duration,
    /// v0.4 census (spec §3.2): per-pool shard-touch vs owned-note-shard counts
    /// for this range (copied out of whichever SparseTreeState ran the builds —
    /// the persist lane's on the write-behind path, the scan task's inline).
    pub census_sapling: crate::census::ShardCensus,
    pub census_orchard: crate::census::ShardCensus,
}

// ── T6.9 write-behind loop state ───────────────────────────────────────────────

/// Scan-side write-behind state: the pending-aware facade (virtualized reads +
/// stash) and the persist lane (second Db connection + per-range tree state +
/// the single in-flight deferred commit). See persist.rs T6.9 section.
struct WriteBehind {
    facade: crate::persist::WriteBehindFacade,
    lane: crate::persist::PersistLane,
    /// `chunk stages` lines waiting for their chunk's commit (see [`StageLine`]).
    stage_lines: std::collections::VecDeque<StageLine>,
}

/// A chunk's `chunk stages` line. On the write-behind path the chunk's commit
/// runs after its scan, so the line is held until the persist unit holding the
/// chunk is committed and logged then, with the commit's tree/rows/commit
/// numbers (on the chunk that closed the unit; a chunk whose blocks were carried
/// into a later chunk's unit logs zeros and `persist_carried=true`).
struct StageLine {
    chunk_start: u64,
    timings: Arc<crate::scan_stages::ChunkStageTimings>,
    rayon_cpu_ms: u64,
    rayon_cpu_min: u64,
    rayon_cpu_median: u64,
    rayon_cpu_max: u64,
    wall_ms: u64,
    util_pct: u64,
}

impl StageLine {
    fn log(&self) {
        let snap = self.timings.snapshot();
        // Log measured values only (no estimates).
        // On non-Linux: rayon fields will be 0 (sample_rayon_workers returns empty vec).
        info!(
            chunk_start = self.chunk_start,
            persist_tree_ms = snap.tree_ms,
            persist_rows_ms = snap.rows_ms,
            persist_commit_ms = snap.commit_ms,
            persist_carried = snap.carried,
            rayon_cpu_ms = self.rayon_cpu_ms,
            rayon_cpu_min = self.rayon_cpu_min,
            rayon_cpu_median = self.rayon_cpu_median,
            rayon_cpu_max = self.rayon_cpu_max,
            wall_ms = self.wall_ms,
            util_pct = self.util_pct,
            "chunk stages"
        );
    }
}

/// Logs the held `chunk stages` lines in order, up to the first chunk whose
/// commit is still pending (`all`: every line, after the final drain).
fn flush_stage_lines(lines: &mut std::collections::VecDeque<StageLine>, all: bool) {
    while let Some(line) = lines.front() {
        if !all && !line.timings.is_settled() {
            break;
        }
        line.log();
        lines.pop_front();
    }
}

// ── Production scan driver ─────────────────────────────────────────────────────

/// Scans every chunk arriving on `rx` (they are ordered and continuity-verified
/// by the fetcher). `range_start` is the first height and `range_end` the last:
/// a chunk that runs past `range_end` is an error, and in server mode the tree
/// state at `range_end` is not fetched — nothing in the range is scanned after
/// it. Interleaved enhancement opens its own connection, on first use.
/// Preconditions: range_start >= 1 (treestate is fetched at range_start - 1) and
/// range_start equals the first chunk's start height.
///
/// `progress` — if `Some`, bumps `scanned_blocks` per chunk after a successful scan.
/// It also carries the host's stop for a wallet change
/// ([`Progress::request_stop_for_wallet_change`]): the scan then ends at its
/// next block with [`SlipstreamError::StoppedForWalletChange`]. The
/// interrupted scan call wrote nothing; what earlier calls committed stays.
/// A stop that comes after the range's last block still lets the write-behind
/// range-end tree build run: it is one bounded transaction the host's settle
/// waits for, and skipping it would leave the range's tail shard in the graft
/// buffer, which no later range resumes (only one starting inside that shard
/// could, and Historic ranges are scanned newest-first) until the next pass's
/// start sweep (`persist::sweep_stranded_graft_rows`) builds it, or queues its
/// blocks for a rescan.
///
/// Right before its first scan call, it waits until rayon has taken the trial
/// decryption a wallet-change stop left queued on its global pool, when that
/// wait is owed: process-wide, whichever handle was stopped
/// (`DecryptionFence`). Checking costs two relaxed loads per call.
///
/// ## Adaptive sub-batching (T5.2)
///
/// `batch_len` is maintained across the entire call and is initialized to the
/// first chunk's full length (fast-path: on fast hardware every batch finishes
/// under TARGET_BATCH_MS, so batch_len grows to / stays at the chunk size and the
/// loop executes exactly once per chunk — identical to pre-T5.2 behaviour).
///
/// On slow hardware the controller shrinks `batch_len`, splitting each chunk into
/// multiple scan_cached_blocks calls so the DB commits (and progress bumps) every
/// ~3 s regardless of chunk size.
///
/// ### Treestate threading at intra-chunk boundaries
///
/// scan_cached_blocks requires `from_state.height + 1 == from_height` (upstream
/// assertion).  For intra-chunk sub-batch N+1, `from_state` must be the *server*
/// treestate at the boundary height `H` (last block of sub-batch N).  We generalise
/// the existing chunk-boundary prefetch: for every sub-batch we spawn a prefetch
/// for its *end* height *before* running the blocking scan; we await the prefetch
/// result after the scan completes and use it as `from_state` for the next
/// sub-batch.  The chunk-boundary case is the degenerate case where one sub-batch
/// equals the whole chunk.
///
/// RPC cost: ~1 GetTreeState per ~TARGET_BATCH_MS on slow devices, fully hidden
/// behind the blocking scan; zero extra RPCs on fast devices (fast-path = 1 call
/// per chunk, same as before T5.2). In server mode the range's last boundary is
/// skipped: its state would only seed a sub-batch that does not exist.
#[allow(clippy::too_many_arguments)] // +tor (T-Tor.2); bundling would obscure the borrow structure
pub async fn scan_chunks(
    session: &mut WalletSession,
    range_start: u64,
    range_end: u64,
    rx: ChunkQueueReceiver,
    progress: Option<Arc<Progress>>,
    config: &EngineConfig,
    skipped_keys: &mut HashSet<String>,
    pq_support: &mut PqSupportAnswer,
    tor: Option<&TorConn>,
    historic_range: bool,
) -> Result<ScanStats, SlipstreamError> {
    if range_start == 0 {
        return Err(SlipstreamError::Wallet("range_start must be >= 1".into()));
    }
    if range_end < range_start {
        return Err(SlipstreamError::Wallet(format!(
            "range_end {range_end} is below range_start {range_start}"
        )));
    }
    // v0.4 Plan A: buffering only on Historic ranges (accumulator safety rule 2).
    let graft_buffering = config.graft_subtree && historic_range;

    // ── T6.9 write-behind setup ───────────────────────────────────────────────
    // Seed the pending-aware facade from the committed DB (no-pending barrier:
    // nothing is stashed or in flight yet) and open the persist lane's own
    // connection to the wallet file. `None` = today's serialized path.
    let mut wb: Option<WriteBehind> = if config.write_behind {
        let mut facade = crate::persist::WriteBehindFacade::seed(&*session.db_mut(), range_start)
            .map_err(|e| SlipstreamError::wallet("write-behind seed", &e))?;
        // Commit size decoupled from the scan call (the OHTTP window, sub-chunks).
        facade.set_commit_limits(config.persist_commit_limits);
        let anchor_retention =
            crate::persist::anchor_retention(&*session.db_mut(), config.anchor_retention.as_ref())?;
        let mut lane = crate::persist::PersistLane::open(
            &config.wallet_db_path,
            config.network,
            config.persist_depth,
            graft_buffering,
            config.graft_verify_sample,
            config.batch_combine,
            anchor_retention,
        )?;
        // [B4-16 drain] Every deferred commit holds the writer gate so the FFI
        // stop()/start() drain can wait out an orphan commit abort() can't cancel.
        if let Some(p) = &progress {
            lane.attach_writer_gate(p.clone());
        }
        Some(WriteBehind {
            facade,
            lane,
            stage_lines: std::collections::VecDeque::new(),
        })
    } else {
        None
    };

    let result = scan_chunks_inner(
        session,
        range_start,
        range_end,
        rx,
        progress.clone(),
        config,
        skipped_keys,
        pq_support,
        &mut wb,
        tor,
        graft_buffering,
    )
    .await;

    // ── T6.9 full barrier (range end AND every error exit) ───────────────────
    // Drain the in-flight deferred commit before anything else may touch the
    // DB (reorg truncate, per-range enhancement, suggest, summary). Dropping
    // the JoinHandle would NOT stop the blocking commit — it must be awaited.
    // Precedence on double failure: the persist error wins (a failed commit is
    // a DB-integrity signal; a ScanContinuity reorg is retried next pass).
    if let Some(mut wb) = wb {
        if let Some(pending) = wb.facade.take_stash() {
            // A stashed-but-never-submitted unit only exists on error exits
            // (between scan and submit, or a unit still below its commit limits);
            // dropping it is safe (its range is still marked unscanned —
            // re-suggested next pass). Not committed here: after a persist error
            // the lane's database is behind the stash, and a stop must not wait
            // for another commit.
            warn!(
                first_height = pending.first_height,
                last_height = pending.last_height,
                "write-behind: dropping an unsubmitted pending unit on error exit"
            );
        }
        // v0.5 pacer: the end-of-range barrier is inside the scan stage too.
        let final_drain_started = Instant::now();
        let drain_result = wb.lane.drain().await;
        let final_drain_elapsed = final_drain_started.elapsed();
        return match (result, drain_result) {
            (Ok(mut stats), Ok(())) => {
                // v0.4 Plan A: build the range-end/tip shard the accumulators still
                // hold (success path only — on errors the buffer resumes the shard).
                tokio::task::block_in_place(|| wb.lane.finish_graft_blocking())?;
                if let Some(p) = &progress {
                    p.touch(); // liveness: the range-end tree build finished
                }
                stats.final_drain = final_drain_elapsed;
                stats.persist_wait = wb.lane.total_wait();
                stats.persist_busy = wb.lane.total_busy();
                // Every unit is committed: the last chunks' stage lines are final.
                flush_stage_lines(&mut wb.stage_lines, true);
                // v0.4 census: the lane's sparse state ran the builds on this path.
                (stats.census_sapling, stats.census_orchard) = wb.lane.census();
                info!(
                    blocks = stats.blocks,
                    chunks = stats.chunks,
                    sapling = stats.sapling_received,
                    orchard = stats.orchard_received,
                    persist_wait_ms = stats.persist_wait.as_millis() as u64,
                    persist_busy_ms = stats.persist_busy.as_millis() as u64,
                    "scan done (write-behind drained)"
                );
                Ok(stats)
            }
            (Err(scan_err), Ok(())) => Err(scan_err),
            (scan_outcome, Err(persist_err)) => {
                if let Err(scan_err) = scan_outcome {
                    warn!(%scan_err, "scan error superseded by persist failure (persist precedence)");
                }
                Err(persist_err)
            }
        };
    }
    result
}

/// Smallest chunk (in note commitments) that [`merge_dense_chunks`] merges into:
/// below it a scan call's fixed cost is not worth amortizing.
const MERGE_MIN_OUTPUTS: u64 = 16_000;

/// Appends to `chunk` the chunks already waiting in the queue, while each of them
/// and `chunk` are output-dense (at least [`MERGE_MIN_OUTPUTS`]) and the merged
/// chunk stays within `max_outputs` (0 = off). Never waits for a chunk: only what
/// the fetch has already released is merged, so the queue's byte budget is
/// unchanged (the merged chunk holds every merged chunk's permit). The merged
/// chunk's boundary prefetch is its last part's; the earlier ones are aborted.
/// A chunk taken but not merged is left in `held` for the next scan call.
fn merge_dense_chunks(
    chunk: &mut crate::chunk::Chunk,
    permit: &mut crate::chunk::ChunkPermit,
    boundary: &mut Option<crate::chunk::BoundaryHandle>,
    held: &mut Option<crate::chunk::QueuedChunk>,
    rx: &mut ChunkQueueReceiver,
    max_outputs: u64,
) {
    if max_outputs == 0 || chunk.outputs < MERGE_MIN_OUTPUTS || held.is_some() {
        return;
    }
    while chunk.outputs < max_outputs {
        let Some((next, next_permit, next_boundary)) = rx.try_recv() else {
            return;
        };
        if next.outputs < MERGE_MIN_OUTPUTS || chunk.outputs + next.outputs > max_outputs {
            *held = Some((next, next_permit, next_boundary));
            return;
        }
        match chunk.append(next) {
            Ok(()) => {
                permit.absorb(next_permit);
                if let Some(h) = std::mem::replace(boundary, next_boundary) {
                    h.abort();
                }
            }
            Err(next) => {
                *held = Some((next, next_permit, next_boundary));
                return;
            }
        }
    }
}

/// The scan loop body. Extracted so `?`-style early returns land at the
/// write-behind barrier in [`scan_chunks`] instead of skipping it.
#[allow(clippy::too_many_arguments)] // internal seam of scan_chunks; bundling would obscure the borrow structure
async fn scan_chunks_inner(
    session: &mut WalletSession,
    range_start: u64,
    range_end: u64,
    mut rx: ChunkQueueReceiver,
    progress: Option<Arc<Progress>>,
    config: &EngineConfig,
    skipped_keys: &mut HashSet<String>,
    pq_support: &mut PqSupportAnswer,
    wb: &mut Option<WriteBehind>,
    tor: Option<&TorConn>,
    graft_buffering: bool,
) -> Result<ScanStats, SlipstreamError> {
    let mut sparse_state = crate::persist::SparseTreeState::default();
    sparse_state.gpu_subtree = config.gpu_subtree; // B0: route Orchard build to GPU when set
    sparse_state.graft_buffering = graft_buffering; // v0.4: only used on the inline path (wb's lane carries its own)
    sparse_state.batch_combine = config.batch_combine; // v0.4 Plan B (inline path)
    sparse_state.anchor_retention =
        crate::persist::anchor_retention(&*session.db_mut(), config.anchor_retention.as_ref())?; // [B6]
    // Read config fields once.
    let batch_target_ms = config.scan_batch_target_ms;
    let network = config.network;
    // Clone endpoint once for use in retry-capable prefetch spawns (T6.8-H2).
    let endpoint: Endpoint = config.endpoint.clone();
    // The interleaved enhancement's connection, opened when an interleave first needs the
    // server and reused by later ones. Most ranges — a follow pass's single block among
    // them — run no interleave, and used to connect anyway (with Tor on, an isolated
    // circuit).
    let mut enhance_client = enhancement_connection(&config.ohttp, &config.endpoint, tor);

    let mut stats = ScanStats::default();
    // State for the FIRST chunk: seed treestate at (range_start - 1).
    // T6.8-H2: uses retry_get_tree_state (up to 3 attempts, reconnect on retry)
    // instead of bare get_tree_state — a single 30s server stall was FATAL here.
    let mut next_state = grpc::retry_get_tree_state(
        &config.ohttp,
        &endpoint,
        range_start - 1,
        "initial seed",
        tor,
        // The range start can be the wallet birthday: keep it on its own circuit.
        crate::connector::ConnPurpose::MetadataUnique,
        progress.clone(),
    )
    .await?;

    // ── v0.5 local treestate (2026-07-06 pacer plan) ─────────────────────────
    // When enabled, every boundary AFTER the seeded first sub-batch is served
    // from running frontiers absorbed out of the scanned blocks themselves;
    // the sampled server fetch becomes an off-path audit (drain_audits).
    let local_mode = local_treestate_active(config);
    if config.local_treestate && !local_mode {
        warn!("local treestate requested but the process fuse is tripped — server path");
    }
    let mut local_ts: Option<crate::treestate::LocalTreestate> = None;
    // (height, hash) of the last absorbed block = the next boundary identity.
    let mut local_boundary: Option<(u64, BlockHash)> = None;
    let mut boundary_index: u64 = 0;
    let mut audits: Vec<AuditEntry> = Vec::new();
    let mut boundaries_local: u64 = 0;
    let mut boundaries_audited: u64 = 0;
    // v0.5 pacer: notes found since the last interleaved enhancement — the
    // interleave (and its full persist drain) only fires when > 0.
    let mut notes_since_enhance: u64 = 0;

    // batch_len: for the adaptive path (batch_target_ms = Some), this is carried
    // across chunks and updated by the controller.  For the None path it is set to
    // chunk_len before every chunk and never updated — the loop executes exactly once
    // per chunk (degenerate single-iteration).
    let mut batch_len: u32 = 0;

    // Whether the next scan call is this call's first: the one the decryption fence (see
    // `DecryptionFence`) is checked before, once per call and never per block.
    let mut first_scan_call = true;

    // A chunk taken from the queue to merge that did not follow on (never expected:
    // the fetch releases in height order), scanned on its own next.
    let mut held: Option<crate::chunk::QueuedChunk> = None;

    loop {
        // v0.5 pacer: time the chunk wait — fetch/split starvation shows here.
        let recv_started = Instant::now();
        let next = match held.take() {
            Some(item) => Some(item),
            None => rx.recv().await,
        };
        let Some((mut chunk, mut permit, mut chunk_boundary)) = next else {
            break;
        };
        stats.recv_wait += recv_started.elapsed();
        // Dense ranges: fold the chunks already waiting in the queue into this scan
        // call (see `merge_dense_chunks`), so a call's fixed cost and its decryption
        // tail are paid once per merged chunk.
        merge_dense_chunks(
            &mut chunk,
            &mut permit,
            &mut chunk_boundary,
            &mut held,
            &mut rx,
            config.scan_merge_outputs,
        );
        // Binding note 1: no expect() in non-test code — use structured error extraction.
        let (chunk_start, chunk_end) = match (chunk.start_height(), chunk.end_height()) {
            (Some(s), Some(e)) => (s, e),
            _ => return Err(SlipstreamError::Wallet("empty chunk".into())),
        };
        // The range's last boundary is not fetched in server mode, so a chunk past
        // `range_end` would scan from a state nobody fetched — refuse it instead.
        if chunk_end > range_end {
            return Err(SlipstreamError::Wallet(format!(
                "chunk {chunk_start}..={chunk_end} runs past the range end {range_end}"
            )));
        }

        let chunk_len = chunk.blocks.len(); // total blocks in this chunk

        // Sandblasting diagnostics: per-chunk stage timings (thread-local, persists
        // through put_blocks calls).
        let chunk_timings = std::sync::Arc::new(crate::scan_stages::ChunkStageTimings::new());
        crate::scan_stages::set_current_chunk_timings(chunk_timings.clone());
        // The write-behind persist runs on another thread than the thread-local above:
        // hand it the same timings through the facade so persist_tree/rows are recorded.
        if let Some(wb) = wb.as_mut() {
            wb.facade.set_timings(Some(chunk_timings.clone()));
        }

        // Sample rayon worker CPU time at chunk start (Linux/Android only).
        let chunk_wall_start = Instant::now();
        let rayon_start_samples = crate::scan_stages::sample_rayon_workers(None);

        // Initialise or reset batch_len.
        // None path: always reset to chunk_len (ensures the loop executes exactly once
        // per chunk — after one iteration sub_start == chunk_end + 1, remaining == 0,
        // loop exits without the controller running).
        // Some path: sentinel (== 0) → init from first chunk's full length; thereafter
        // carry the controller's last value across chunks.
        if batch_target_ms.is_none() || batch_len == 0 {
            batch_len = chunk_len.min(u32::MAX as usize) as u32;
        }

        // ── Sub-batch loop ────────────────────────────────────────────────────
        // Iterate over the chunk's blocks in controller-sized windows.
        // `sub_start` advances by `current_batch_len` each iteration.
        let mut sub_start = chunk_start; // first height of current sub-batch
        let mut chunk_scanned_blocks: u64 = 0;
        let mut chunk_sapling: u64 = 0;
        let mut chunk_orchard: u64 = 0;
        let mut chunk_elapsed_ms: u64 = 0;
        // T6.9: time this chunk's submits spent blocked on previous commits.
        let mut chunk_persist_wait_ms: u64 = 0;
        // B8: work units credited per sub-batch from the blocks in sub_start..=sub_end.
        let mut chunk_work: u64 = 0;

        loop {
            // How many blocks remain in this chunk from sub_start?
            let remaining = (chunk_end + 1).saturating_sub(sub_start) as usize;
            if remaining == 0 {
                break;
            }

            // Cap current_batch_len to remaining so we never overshoot the chunk.
            let current_batch_len = (batch_len as usize).min(remaining);
            let sub_end = sub_start + current_batch_len as u64 - 1; // inclusive

            // ── Prefetch treestate for sub_end ────────────────────────────────
            // Spawn concurrently so it races the blocking scan below.
            // This is the same client.clone() pattern as the pre-T5.2 chunk-boundary
            // prefetch; the chunk-boundary case (current_batch_len == remaining) is
            // the degenerate single-batch path.
            //
            // T6.8-H2: the prefetch now uses retry_get_tree_state INSIDE the spawned
            // task so the fetch/scan overlap is preserved. The retry reconnects on each
            // attempt — a wedged channel is abandoned rather than reused. Up to 3 total
            // attempts: backoff 1s then 3s between attempts.
            //
            // On scan failure, prefetch.abort() is called before returning. The to_chain_state() and height-overflow error paths return without aborting — the spawned task completes detached, which is harmless.
            // v0.5: in local mode the fetch is needed only on audited
            // boundaries (and consumed off the critical path); in server mode
            // it is the actual next state — so the range's last boundary, with
            // no next sub-batch, needs none (`needs_server_boundary_state`). The
            // queue may have carried a FETCH-SIDE pre-spawned handle for the
            // chunk's end boundary (started at emit — its RTT has been hiding
            // under queue wait + scan since); use it when this sub-batch IS that
            // boundary, spawn late otherwise (mid-chunk sub-batches, tests,
            // darkside).
            let spawn_started = Instant::now();
            let audit_this = local_mode
                && config.treestate_verify_sample > 0
                && boundary_index.is_multiple_of(u64::from(config.treestate_verify_sample));
            boundary_index += 1;
            let carried = if sub_end == chunk_end {
                chunk_boundary.take()
            } else {
                None
            };
            let prefetch =
                if needs_server_boundary_state(local_mode, audit_this, sub_end, range_end) {
                    carried.or_else(|| {
                        Some(tokio::spawn({
                            let networks = Arc::clone(&config.ohttp);
                            let ep = endpoint.clone();
                            let tor_owned = tor.cloned();
                            let progress = progress.clone();
                            async move {
                                grpc::retry_get_tree_state(
                                    &networks,
                                    &ep,
                                    sub_end,
                                    "chunk-boundary prefetch",
                                    tor_owned.as_ref(),
                                    crate::connector::ConnPurpose::SyncShared,
                                    progress,
                                )
                                .await
                            }
                        }))
                    })
                } else {
                    if let Some(h) = carried {
                        // Unneeded: an unaudited local-mode boundary, or (server mode) the
                        // range's last boundary.
                        h.abort();
                    }
                    None
                };
            stats.prefetch_spawn += spawn_started.elapsed();

            let state_started = Instant::now();
            let from_state = match (&local_ts, &local_boundary) {
                // v0.5: boundary served locally — zero round-trips.
                (Some(ts), Some((bh, bhash))) => {
                    let h = u32::try_from(*bh)
                        .map_err(|_| SlipstreamError::Wallet(format!("height {bh} exceeds u32")))?;
                    ts.chain_state(BlockHeight::from(h), *bhash)
                }
                _ => next_state
                    .to_chain_state()
                    .map_err(|e| SlipstreamError::Wallet(format!("chain state: {e}")))?,
            };
            if local_mode && local_ts.is_none() {
                // Seed the running frontiers from the range's first (server)
                // state — the ONE fetch this range still needs.
                local_ts = Some(crate::treestate::LocalTreestate::seed(&from_state));
            }
            stats.state_prep += state_started.elapsed();

            let from_height = u32::try_from(sub_start)
                .map_err(|_| SlipstreamError::Wallet(format!("height {sub_start} exceeds u32")))?;

            // Before this call's first scan: if a wallet-change stop (on any handle) left
            // trial decryption queued on rayon's global pool, wait until rayon has taken it
            // (see `DecryptionFence`), so that this scan's own batches do not queue behind it.
            // Checked only now, so the backlog drains alongside the Tor bootstrap, the seed
            // treestate fetch and this chunk's fetch instead of before them. Not counted as
            // scan-call time, so the adaptive controller never sees the wait; a host's abort
            // lands in it at once.
            if first_scan_call {
                first_scan_call = false;
                if let Some(waited) = DECRYPTION_FENCE.wait_if_owed(None).await {
                    debug!(
                        waited_ms = waited.as_millis() as u64,
                        "waited out the trial decryption a wallet-change stop left queued"
                    );
                }
            }

            // Binding note 3: block_in_place for the synchronous scan call.
            // NOTE: the `from_state` passed to scan_cached_blocks must satisfy
            //   from_state.height() + 1 == from_height
            // This holds because:
            //   - For the first sub-batch of the first chunk, next_state was fetched
            //     at (range_start - 1), and sub_start == chunk_start == range_start.
            //   - For every subsequent sub-batch, next_state was fetched at sub_end
            //     of the previous sub-batch, and the new sub_start == prev sub_end + 1.
            //   - For the first sub-batch of subsequent chunks (chunk-boundary case),
            //     next_state was fetched at the previous chunk's end height, and
            //     sub_start == chunk_start == prev_chunk_end + 1.
            let batch_start_time = Instant::now();
            // v0.6 P6: source lives OUTSIDE the closure so its two-walk split
            // (pass 1 = feed runners, pass 2 = wallet-side processing) can be
            // read back after the call.
            // The session's progress rides along so that a host's stop for a
            // wallet change ends this call at the next block instead of after
            // the whole sub-batch (one relaxed check per block; with no
            // request it changes nothing). The refusal comes back as
            // ChainError::BlockSource, which map_scan_error below turns into
            // StoppedForWalletChange; the call has written nothing by then.
            let source = MemBlockSource::new(&chunk).with_stop(progress.as_deref());
            let scan_result = tokio::task::block_in_place(|| {
                let target = if let Some(wb) = wb.as_mut() {
                    ScanTarget::Deferred(&mut wb.facade)
                } else if config.sparse_persistence {
                    ScanTarget::Sparse(&mut sparse_state)
                } else {
                    ScanTarget::Inline
                };
                scan_batch(
                    session,
                    &source,
                    BlockHeight::from(from_height),
                    &from_state,
                    current_batch_len,
                    target,
                    progress.as_ref(),
                )
            });
            let elapsed_ms = batch_start_time.elapsed().as_millis() as u64;
            let (walk1, walk2) = source.walk_walls();
            stats.scan_pass1 += walk1;
            stats.scan_pass2 += walk2;
            drop(source);

            let summary = match scan_result {
                Ok(s) => s,
                Err(e) => {
                    if let Some(p) = &prefetch {
                        p.abort();
                    }
                    return Err(e);
                }
            };

            // ── T6.9 submit the deferred commit (depth-1) ─────────────────────
            // Awaits the PREVIOUS unit first (error propagates here — the range
            // aborts before another unit is ever submitted), then spawns this
            // unit's commit so it overlaps the prefetch await + next recv +
            // next decrypt. The wait delta is this chunk's overlap-quality cost.
            // With commit limits the unit grows over consecutive scan calls and is
            // submitted once it reaches them (or at the next barrier).
            if let Some(wb) = wb.as_mut()
                && let Some(pending) = wb.facade.take_full_stash()
            {
                let submit_started = Instant::now();
                let wait_before = wb.lane.total_wait();
                if let Err(e) = wb.lane.submit(pending).await {
                    if let Some(p) = &prefetch {
                        p.abort();
                    }
                    return Err(e);
                }
                let waited = wb.lane.total_wait() - wait_before;
                chunk_persist_wait_ms += waited.as_millis() as u64;
                stats.submit_wait += waited;
                stats.submit_extra += submit_started.elapsed().saturating_sub(waited);
            }

            let scanned = u64::from(u32::from(summary.scanned_range().end))
                - u64::from(u32::from(summary.scanned_range().start));
            chunk_scanned_blocks += scanned;
            chunk_sapling += summary.received_sapling_note_count() as u64;
            chunk_orchard += summary.received_orchard_note_count() as u64;
            // B8: credit the work of the blocks in this sub-batch's height range.
            chunk_work += crate::work::work_in_heights(&chunk.blocks, sub_start, sub_end);

            debug!(
                batch_start = sub_start,
                batch_end = sub_end,
                batch_len = current_batch_len,
                elapsed_ms,
                "sub-batch scanned"
            );

            chunk_elapsed_ms += elapsed_ms;
            // (elapsed_ms was captured immediately after scan_cached_blocks —
            // BEFORE the submit above — so this is pure scan-call time.)
            stats.scan_call += std::time::Duration::from_millis(elapsed_ms);

            // ── v0.5 local treestate: absorb this sub-batch so the NEXT
            // boundary is served locally. Anomalies are HARD errors (a wrong
            // from_state would corrupt note positions — never scan past one).
            if let Some(ts) = local_ts.as_mut() {
                let absorb_started = Instant::now();
                for h in sub_start..=sub_end {
                    let idx = (h - chunk_start) as usize;
                    let block = chunk.blocks.get(idx).ok_or_else(|| {
                        SlipstreamError::Wallet(format!("local treestate: chunk missing block {h}"))
                    })?;
                    if block.height != h || block.hash.len() != 32 {
                        return Err(SlipstreamError::Wallet(format!(
                            "local treestate: block at index {idx} is malformed (height {} hash_len {})",
                            block.height,
                            block.hash.len()
                        )));
                    }
                    ts.absorb_block(block).map_err(|e| {
                        SlipstreamError::Wallet(format!("local treestate absorb: {e}"))
                    })?;
                }
                let last = &chunk.blocks[(sub_end - chunk_start) as usize];
                local_boundary = Some((sub_end, last.hash()));
                boundaries_local += 1;
                stats.treestate_absorb += absorb_started.elapsed();
            }

            // Consume the fetch: in server mode it IS the next state (awaited
            // on the lane, timed as prefetch overhang); in local mode it is an
            // audit — parked for off-path settlement, never blocking the lane.
            if let Some(handle) = prefetch {
                if local_mode {
                    if let (Some(ts), Some((bh, bhash))) = (&local_ts, &local_boundary) {
                        let h = u32::try_from(*bh).map_err(|_| {
                            SlipstreamError::Wallet(format!("height {bh} exceeds u32"))
                        })?;
                        audits.push(AuditEntry {
                            height: *bh,
                            fetch: handle,
                            expected: ts.chain_state(BlockHeight::from(h), *bhash),
                        });
                        boundaries_audited += 1;
                    } else {
                        handle.abort();
                    }
                } else {
                    let prefetch_started = Instant::now();
                    let fetched = handle
                        .await
                        .map_err(|e| SlipstreamError::Transport(format!("prefetch task: {e}")))??;
                    stats.prefetch_wait += prefetch_started.elapsed();
                    next_state = fetched;
                }
            }
            // Opportunistically settle audits that already finished (non-blocking).
            drain_audits(&mut audits, false).await?;

            // Controller: only consulted when sub-batching is enabled (batch_target_ms = Some).
            // None path: batch_len stays at chunk_len; the loop exits after this iteration
            // (remaining will be 0 after sub_start advances to chunk_end + 1).
            if let Some(target_ms) = batch_target_ms {
                batch_len = next_batch_len(
                    current_batch_len as u32,
                    elapsed_ms,
                    target_ms,
                    MIN_BATCH,
                    chunk_len.min(u32::MAX as usize) as u32,
                );
            }

            // Advance for the next sub-batch. (In server mode next_state was updated
            // inside the prefetch consumption above, except at the range's last
            // boundary, which has no prefetch and no next sub-batch to read it; local
            // mode serves the next boundary from the running frontiers instead.)
            sub_start = sub_end + 1;
        }
        // ── End sub-batch loop ────────────────────────────────────────────────

        // Accumulate chunk totals into global stats.
        stats.blocks += chunk_scanned_blocks;
        stats.chunks += 1;
        stats.work += chunk_work;
        stats.sapling_received += chunk_sapling;
        stats.orchard_received += chunk_orchard;
        notes_since_enhance += chunk_sapling + chunk_orchard;

        // Bump the shared progress counter (poll-based; Relaxed ordering).
        if let Some(ref p) = progress {
            p.add_scanned(chunk_scanned_blocks);
            p.add_scanned_work(chunk_work);
        }

        // T5.1 per-chunk info log (kept at chunk granularity — would spam on fast devices
        // if emitted per sub-batch at info level; sub-batch detail is at debug level above).
        // T6.9: persist_wait_ms = time this chunk's submits blocked on previous deferred
        // commits (write-behind only; 0 = perfect overlap, also 0 with the flag off).
        let len = chunk.blocks.len();
        info!(
            chunk_start,
            chunk_end,
            len,
            outputs = chunk.outputs,
            chunk_elapsed_ms,
            persist_wait_ms = chunk_persist_wait_ms,
            "chunk scanned"
        );

        // Sandblasting diagnostics: measure real rayon worker CPU time and persist timing.
        // Sample rayon worker CPU time at chunk end (Linux/Android only).
        let rayon_end_samples = crate::scan_stages::sample_rayon_workers(None);
        let chunk_wall_ms = chunk_wall_start.elapsed().as_millis() as u64;

        // Compute rayon CPU statistics from start/end samples.
        let rayon_stats = crate::scan_stages::RayonCpuStats::from_samples(
            &rayon_start_samples,
            &rayon_end_samples,
        );

        // Calculate utilization from measured rayon CPU time.
        let util_pct = rayon_stats.utilization_pct(chunk_wall_ms);

        // Log rayon pool size once per pass (not per chunk).
        if stats.chunks == 1 {
            info!(pool_size = rayon_stats.num_threads, "rayon global pool");
        }

        // Persist-side timings (tree + rows from put_blocks): known now on the inline
        // path; on the write-behind path once the chunk's unit is committed, so the
        // line is held until then (previous chunks' lines are logged as their commits
        // complete).
        let line = StageLine {
            chunk_start,
            timings: chunk_timings.clone(),
            rayon_cpu_ms: rayon_stats.total_cpu_ms,
            rayon_cpu_min: rayon_stats.min_cpu_ms,
            rayon_cpu_median: rayon_stats.median_cpu_ms,
            rayon_cpu_max: rayon_stats.max_cpu_ms,
            wall_ms: chunk_wall_ms,
            util_pct,
        };
        match wb.as_mut() {
            Some(wb) => {
                if !chunk_timings.is_stashed() {
                    chunk_timings.settle(); // nothing of this chunk to commit
                }
                wb.stage_lines.push_back(line);
                flush_stage_lines(&mut wb.stage_lines, false);
            }
            None => line.log(),
        }

        crate::scan_stages::clear_current_chunk_timings();

        // T6.9 note: with write-behind the last sub-batch is SUBMITTED (not yet
        // committed) here; the permit guards the raw chunk bytes, which are
        // dropped with this loop iteration either way — the pending unit holds
        // only the decrypted ScannedBlocks (commitments + wallet data), bounded
        // at depth 1 and by the commit limits.
        drop(permit); // release byte budget after the chunk's last sub-batch was handed off

        // T6.1 — interleaved enhancement every K chunks. Non-fatal by design:
        // it is an optimization (progressive tx visibility); the per-range and
        // final post-loop runs are the correctness backstops. from_state
        // threading is untouched (next_state is not read or written here).
        // v0.5 pacer: ALSO gated on notes found since the last run — the P1
        // split showed the full persist drain below firing every K chunks
        // even when there was nothing to reveal (~4.5 s/pass on the Mac).
        // Statuses/address windows still ride the per-range + final backstops.
        if should_interleave_enhancement(stats.chunks, config.enhance_every_chunks)
            && notes_since_enhance > 0
        {
            notes_since_enhance = 0;
            // T6.9 full barrier: enhancement reads AND writes the wallet DB —
            // it must never see a half-committed range tail, and it must not
            // run concurrently with a deferred commit (single-writer rule).
            // v0.5 pacer: this drain is INSIDE the scan stage (suspect #1).
            if let Some(wb) = wb.as_mut() {
                let drain_started = Instant::now();
                if let Some(pending) = wb.facade.take_stash() {
                    wb.lane.submit(pending).await?;
                }
                wb.lane.drain().await?;
                stats.interleave_drain += drain_started.elapsed();
                flush_stage_lines(&mut wb.stage_lines, true);
            }
            let started = Instant::now();
            match grpc::with_ohttp_endpoint(
                &config.ohttp,
                &endpoint,
                tor.is_some(),
                run_enhancement_lazily_isolated(
                    session,
                    &mut enhance_client,
                    network,
                    progress.clone(),
                    skipped_keys,
                    pq_support.for_server(&config.endpoint),
                    tor.map(|t| (&config.ohttp, t, &endpoint)),
                ),
            )
            .await
            {
                Ok(es) => {
                    stats.interleaved_enhance.requests += es.requests;
                    stats.interleaved_enhance.txs_stored += es.txs_stored;
                    stats.interleaved_enhance.statuses_set += es.statuses_set;
                    stats.interleaved_enhance.skipped += es.skipped;
                    stats.interleaved_enhance.fetch_wait += es.fetch_wait;
                    stats.interleaved_enhance.store += es.store;
                    stats.interleaved_enhance.address += es.address;
                }
                Err(err) => {
                    warn!(%err, chunk_end, "interleaved enhancement failed — continuing scan");
                }
            }
            stats.interleaved_enhance_elapsed += started.elapsed();
            // T6.9: enhancement may have stored fully-decrypted transactions
            // (new received notes / spends outside put_blocks) — re-seed the
            // facade's running nullifier views from the now-complete DB.
            // Unconditional (the non-fatal error arm may have partially written).
            if let Some(wb) = wb.as_mut() {
                let reseed_started = Instant::now();
                wb.facade
                    .reseed_nullifiers(&*session.db_mut())
                    .map_err(|e| SlipstreamError::Wallet(format!("write-behind reseed: {e}")))?;
                stats.reseed += reseed_started.elapsed();
            }
        }
    }
    // The unit still below its commit limits is submitted at range end (the
    // drain in `scan_chunks` then commits it).
    if let Some(wb) = wb.as_mut()
        && let Some(pending) = wb.facade.take_stash()
    {
        let submit_started = Instant::now();
        let wait_before = wb.lane.total_wait();
        wb.lane.submit(pending).await?;
        let waited = wb.lane.total_wait() - wait_before;
        stats.submit_wait += waited;
        stats.submit_extra += submit_started.elapsed().saturating_sub(waited);
    }
    // v0.5 local treestate: settle every outstanding boundary audit (the tail
    // costs at most ~one RTT — the fetches ran concurrently with scanning).
    drain_audits(&mut audits, true).await?;
    if local_mode {
        info!(
            boundaries_local,
            boundaries_audited,
            absorb_ms = stats.treestate_absorb.as_millis() as u64,
            "local treestate summary"
        );
    }

    // v0.4 census: inline-sparse path — the local state ran the builds. (On the
    // write-behind path this is zeros; scan_chunks overwrites from the lane.)
    stats.census_sapling = std::mem::take(&mut sparse_state.census_sapling);
    stats.census_orchard = std::mem::take(&mut sparse_state.census_orchard);
    if wb.is_none() {
        // Write-behind logs its "scan done" in scan_chunks AFTER the drain
        // barrier (so the line means "fully committed", not "fully decrypted").
        info!(
            blocks = stats.blocks,
            chunks = stats.chunks,
            sapling = stats.sapling_received,
            orchard = stats.orchard_received,
            "scan done"
        );
    }
    Ok(stats)
}

// ── Darkside / test scan driver ────────────────────────────────────────────────

/// Like [`scan_chunks`] but uses a provided initial `TreeState` instead of fetching
/// one from the server. For subsequent chunk boundaries (prefetches), an empty tree state
/// at the chunk-end height is synthesized — this is correct for fabricated/empty blocks
/// (no shielded outputs → tree doesn't change between chunks).
///
/// **USE ONLY IN TESTS** against darkside servers that do not support GetTreeState
/// (e.g. lightwalletd v0.4.9). Production code uses [`scan_chunks`].
///
/// The correctness assertion this enables:
///   `scan_cached_blocks` will still decrypt and record shielded notes for blocks that
///   contain them — the provided initial state is used as the frontier before the range;
///   the scanner updates the frontier as it processes each block.
///
/// ## No sub-batching here (T5.2)
///
/// Synthesized tree states cannot be split mid-chunk: the synthesized state at
/// chunk_end holds a frozen copy of the tree that was valid *before* this chunk was
/// scanned.  Splitting into sub-batches would require a real server treestate at
/// each intra-chunk boundary, which is unavailable in darkside/test contexts.
/// Sub-batching is therefore applied only in the production [`scan_chunks`] path.
///
/// `sparse` — when `true`, use the `SparseFacade` / in-memory shardtree path
/// (exactly as `scan_chunks` does); one `SparseTreeState` is created for the
/// whole call, matching the one-per-range contract. Added at T6.4 so the
/// darkside oracle test can exercise the same sparse code-path as production.
///
/// `write_behind` — when `true` (requires `sparse`), use the T6.9 depth-1
/// write-behind pipeline exactly as production `scan_chunks` does: pending-aware
/// `WriteBehindFacade` + `PersistLane` (second connection to the session's DB
/// file), submit-after-scan, full drain barrier at exit. Added at T6.9 so the
/// darkside variants can exercise the write-behind path against real fixtures.
///
/// `gpu_subtree` — when `true` (requires `sparse`), route the Orchard subtree
/// build to the GPU (feature `gpu`) exactly as production does, mirroring
/// `EngineConfig::gpu_subtree`. Added at B0.4 so the darkside oracle can prove
/// the GPU subtree build yields a byte-identical data.db against real fixtures.
/// `graft` — v0.4 Plan A: run this range with the graft accumulator enabled
/// (the byte-equal and semantic oracles A/B this flag against real fixtures).
#[cfg(any(test, feature = "darkside"))]
#[allow(clippy::too_many_arguments)] // test driver mirrors production toggles 1:1
pub async fn scan_chunks_from_treestate(
    session: &mut WalletSession,
    range_start: u64,
    initial_state: TreeState,
    rx: ChunkQueueReceiver,
    sparse: bool,
    write_behind: bool,
    gpu_subtree: bool,
    graft: bool,
) -> Result<ScanStats, SlipstreamError> {
    if range_start == 0 {
        return Err(SlipstreamError::Wallet("range_start must be >= 1".into()));
    }
    if write_behind && !sparse {
        return Err(SlipstreamError::Wallet(
            "write_behind requires sparse (mirrors EngineConfig::validate)".into(),
        ));
    }
    if gpu_subtree && !sparse {
        return Err(SlipstreamError::Wallet(
            "gpu_subtree requires sparse (mirrors EngineConfig::validate)".into(),
        ));
    }
    if graft && !sparse {
        return Err(SlipstreamError::Wallet(
            "graft requires sparse (mirrors EngineConfig::validate)".into(),
        ));
    }
    let mut wb: Option<WriteBehind> = if write_behind {
        let facade = crate::persist::WriteBehindFacade::seed(&*session.db_mut(), range_start)
            .map_err(|e| SlipstreamError::wallet("write-behind seed", &e))?;
        let lane = crate::persist::PersistLane::open(
            session.db_path(),
            session.network,
            1,
            graft,
            1,
            false,
            None,
        )?;
        Some(WriteBehind {
            facade,
            lane,
            stage_lines: std::collections::VecDeque::new(),
        })
    } else {
        None
    };

    let result = scan_chunks_from_treestate_inner(
        session,
        initial_state,
        rx,
        sparse,
        gpu_subtree,
        graft,
        &mut wb,
    )
    .await;

    // T6.9 full barrier — mirror of scan_chunks (persist error precedence).
    if let Some(mut wb) = wb {
        if wb.facade.take_stash().is_some() {
            warn!(
                "write-behind (treestate driver): dropping an unsubmitted pending unit on error exit"
            );
        }
        let drain_result = wb.lane.drain().await;
        return match (result, drain_result) {
            (Ok(mut stats), Ok(())) => {
                // v0.4 Plan A: build the range-end/tip shard the accumulators still
                // hold (success path only — on errors the buffer resumes the shard).
                tokio::task::block_in_place(|| wb.lane.finish_graft_blocking())?;
                stats.persist_wait = wb.lane.total_wait();
                stats.persist_busy = wb.lane.total_busy();
                // v0.4 census: the lane's sparse state ran the builds on this path.
                (stats.census_sapling, stats.census_orchard) = wb.lane.census();
                Ok(stats)
            }
            (Err(scan_err), Ok(())) => Err(scan_err),
            (scan_outcome, Err(persist_err)) => {
                if let Err(scan_err) = scan_outcome {
                    warn!(%scan_err, "scan error superseded by persist failure (persist precedence)");
                }
                Err(persist_err)
            }
        };
    }
    result
}

/// Loop body of [`scan_chunks_from_treestate`] — extracted so early returns
/// land at the write-behind barrier instead of skipping it.
#[cfg(any(test, feature = "darkside"))]
async fn scan_chunks_from_treestate_inner(
    session: &mut WalletSession,
    initial_state: TreeState,
    mut rx: ChunkQueueReceiver,
    sparse: bool,
    gpu_subtree: bool,
    graft: bool,
    wb: &mut Option<WriteBehind>,
) -> Result<ScanStats, SlipstreamError> {
    let mut sparse_state = crate::persist::SparseTreeState::default();
    sparse_state.gpu_subtree = gpu_subtree;
    sparse_state.graft_buffering = graft; // v0.4: inline path (wb's lane carries its own)
    let mut stats = ScanStats::default();
    let mut next_state = initial_state;

    while let Some((chunk, permit, _boundary)) = rx.recv().await {
        let (chunk_start, chunk_end) = match (chunk.start_height(), chunk.end_height()) {
            (Some(s), Some(e)) => (s, e),
            _ => return Err(SlipstreamError::Wallet("empty chunk".into())),
        };

        // Synthesize a tree state at `chunk_end` for the next iteration.
        // For darkside fabricated blocks, the tree doesn't change (no real shielded outputs
        // in empty blocks). The scan updates the frontier in-DB; we just need a valid height
        // to satisfy the from_state assertion.
        let synthesized_next = TreeState {
            network: next_state.network.clone(),
            height: chunk_end,
            hash: "0".repeat(64), // darkside block hash is irrelevant for tree state
            time: 0,
            sapling_tree: next_state.sapling_tree.clone(),
            orchard_tree: next_state.orchard_tree.clone(),
            // [IW-2b] ironwood-era proto: carry the ironwood tree like the others.
            ironwood_tree: next_state.ironwood_tree.clone(),
        };

        let from_state = next_state
            .to_chain_state()
            .map_err(|e| SlipstreamError::Wallet(format!("chain state: {e}")))?;
        let len = chunk.blocks.len();

        let scan_start_t = Instant::now();
        let summary = {
            let source = MemBlockSource::new(&chunk);
            let from_height = u32::try_from(chunk_start).map_err(|_| {
                SlipstreamError::Wallet(format!("height {chunk_start} exceeds u32"))
            })?;
            tokio::task::block_in_place(|| {
                let target = if let Some(wb) = wb.as_mut() {
                    ScanTarget::Deferred(&mut wb.facade)
                } else if sparse {
                    ScanTarget::Sparse(&mut sparse_state)
                } else {
                    ScanTarget::Inline
                };
                scan_batch(
                    session,
                    &source,
                    BlockHeight::from(from_height),
                    &from_state,
                    len,
                    target,
                    None,
                )
            })?
        };
        let elapsed_ms = scan_start_t.elapsed().as_millis() as u64;

        // T6.9 submit the deferred commit (depth-1; awaits the previous unit
        // first — mirror of the production scan_chunks pipeline).
        if let Some(wb) = wb.as_mut()
            && let Some(pending) = wb.facade.take_stash()
        {
            wb.lane.submit(pending).await?;
        }

        let scanned = u64::from(u32::from(summary.scanned_range().end))
            - u64::from(u32::from(summary.scanned_range().start));
        stats.blocks += scanned;
        stats.chunks += 1;
        // The whole chunk is one scan call on this path, so its work is the credit.
        stats.work += chunk.work;
        stats.sapling_received += summary.received_sapling_note_count() as u64;
        stats.orchard_received += summary.received_orchard_note_count() as u64;
        info!(
            chunk_start,
            chunk_end,
            len,
            outputs = chunk.outputs,
            chunk_elapsed_ms = elapsed_ms,
            "chunk scanned"
        );

        drop(permit);
        next_state = synthesized_next;
    }
    // v0.4 census: mirror of scan_chunks_inner (zeros under write-behind; the
    // wrapper overwrites from the lane after its drain barrier).
    stats.census_sapling = std::mem::take(&mut sparse_state.census_sapling);
    stats.census_orchard = std::mem::take(&mut sparse_state.census_orchard);
    info!(
        blocks = stats.blocks,
        chunks = stats.chunks,
        sapling = stats.sapling_received,
        orchard = stats.orchard_received,
        "scan_from_treestate done"
    );
    Ok(stats)
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::sync::atomic::AtomicBool;
    use zcash_client_sqlite::error::SqliteClientError;

    /// Chunk `index` of blocks `from..=to`, each with `outputs` Sapling outputs.
    fn dense_chunk(index: u64, from: u64, to: u64, outputs: usize) -> crate::chunk::Chunk {
        use zcash_client_backend::proto::compact_formats::{
            CompactBlock, CompactSaplingOutput, CompactTx,
        };
        let blocks = (from..=to)
            .map(|height| CompactBlock {
                height,
                vtx: vec![CompactTx {
                    outputs: vec![CompactSaplingOutput::default(); outputs],
                    ..Default::default()
                }],
                ..Default::default()
            })
            .collect();
        crate::chunk::Chunk::from_blocks(index, blocks)
    }

    #[tokio::test]
    async fn dense_chunks_already_queued_merge_up_to_the_cap() {
        let (tx, mut rx) = crate::chunk::chunk_queue(1 << 30);
        // 4 chunks of 2 blocks x 10,000 outputs = 20,000 each.
        for i in 0..4u64 {
            tx.send(dense_chunk(i, 100 + 2 * i, 101 + 2 * i, 10_000))
                .await
                .expect("send");
        }
        let (mut chunk, mut permit, mut boundary) = rx.recv().await.expect("first");
        let mut held = None;
        merge_dense_chunks(
            &mut chunk,
            &mut permit,
            &mut boundary,
            &mut held,
            &mut rx,
            70_000,
        );
        assert_eq!(chunk.outputs, 60_000);
        assert_eq!(
            chunk.blocks.iter().map(|b| b.height).collect::<Vec<_>>(),
            (100..=105).collect::<Vec<_>>()
        );
        let (next, _, _) = held
            .take()
            .expect("the chunk over the cap is held, not lost");
        assert_eq!(next.start_height(), Some(106));
        assert!(rx.try_recv().is_none());
    }

    #[tokio::test]
    async fn sparse_chunks_and_a_zero_cap_never_merge() {
        let (tx, mut rx) = crate::chunk::chunk_queue(1 << 30);
        tx.send(dense_chunk(0, 10, 19, 10)).await.expect("send");
        tx.send(dense_chunk(1, 20, 29, 10)).await.expect("send");
        let (mut chunk, mut permit, mut boundary) = rx.recv().await.expect("first");
        let mut held = None;
        merge_dense_chunks(
            &mut chunk,
            &mut permit,
            &mut boundary,
            &mut held,
            &mut rx,
            1 << 40,
        );
        assert_eq!(
            chunk.end_height(),
            Some(19),
            "a normal-era chunk is scanned alone"
        );
        assert!(held.is_none());

        tx.send(dense_chunk(2, 30, 31, 20_000)).await.expect("send");
        tx.send(dense_chunk(3, 32, 33, 20_000)).await.expect("send");
        let _ = rx.recv().await.expect("chunk 1");
        let (mut chunk, mut permit, mut boundary) = rx.recv().await.expect("chunk 2");
        merge_dense_chunks(
            &mut chunk,
            &mut permit,
            &mut boundary,
            &mut held,
            &mut rx,
            0,
        );
        assert_eq!(chunk.end_height(), Some(31), "0 = off");
    }

    #[test]
    fn scan_stats_default_is_zero() {
        let s = ScanStats::default();
        assert_eq!(s.blocks, 0);
        assert_eq!(s.chunks, 0);
        assert_eq!(s.sapling_received, 0);
        assert_eq!(s.orchard_received, 0);
    }

    // ── map_scan_error: the stop for a wallet change ─────────────────────────

    /// The block source's stop becomes the variant the session ends quietly on, and nothing
    /// else does: a wallet error still maps to `Wallet`, exactly as before.
    #[test]
    fn only_the_block_source_stop_maps_to_the_wallet_change_stop() {
        let stop = map_scan_error(
            ChainError::<SqliteClientError, StoppedForWalletChange>::BlockSource(
                StoppedForWalletChange,
            ),
        );
        assert!(stop.is_stop_for_wallet_change(), "got: {stop}");

        let wallet = map_scan_error(
            ChainError::<SqliteClientError, StoppedForWalletChange>::Wallet(
                SqliteClientError::CorruptedData("database is locked".into()),
            ),
        );
        assert!(
            matches!(wallet, SlipstreamError::Wallet(_)),
            "a message that only reads like a lock is not one: {wallet}"
        );
    }

    /// The scanner's wallet error is classified from its type: SQLite's busy result code becomes
    /// `WalletBusy`, with the message `Wallet` would have carried.
    #[test]
    fn a_busy_wallet_during_the_scan_maps_to_wallet_busy() {
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY_SNAPSHOT),
            Some("database is locked".into()),
        );
        let error = map_scan_error(
            ChainError::<SqliteClientError, StoppedForWalletChange>::Wallet(
                SqliteClientError::DbError(busy),
            ),
        );
        assert!(
            matches!(
                &error,
                SlipstreamError::WalletBusy(busy) if busy.lock() == crate::error::SqliteLock::Busy
            ),
            "got: {error:?}"
        );
        assert!(
            error
                .to_string()
                .starts_with("wallet db: scan_cached_blocks: "),
            "got: {error}"
        );
    }

    // ── rayon_fifo_fence: the backlog a wallet-change stop leaves queued ─────

    /// A one-thread local pool, so these tests never depend on rayon's global pool, which
    /// every other scanning test shares.
    fn one_thread_pool() -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("a one-thread rayon pool")
    }

    /// Lets a parked job go, explicitly or when dropped: a failing assertion unwinds through
    /// this guard, so it can never leave the pool's only worker parked forever.
    struct ParkedJobRelease(Arc<AtomicBool>);

    impl Drop for ParkedJobRelease {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Parks the pool's only worker in a job, standing in for the batches a stopped scan left
    /// behind, and returns once that job runs: until the guard lets it go, every job queued on
    /// the pool waits in the pool's queue.
    async fn park_the_only_worker(pool: &rayon::ThreadPool) -> ParkedJobRelease {
        let released = Arc::new(AtomicBool::new(false));
        let release = ParkedJobRelease(released.clone());
        let (running_tx, running_rx) = tokio::sync::oneshot::channel::<()>();
        pool.spawn_fifo(move || {
            let _ = running_tx.send(());
            while !released.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        tokio::time::timeout(Duration::from_secs(5), running_rx)
            .await
            .expect("the idle worker takes the parked job")
            .expect("the parked job signals that it runs");
        release
    }

    /// FIFO order, the property the fence stands on. With the only worker parked in job A, job
    /// B and then the fence's own job wait in the pool's queue, in that order; once A is let go,
    /// the fence must not resolve before B has run to its end. B takes a while, so that a fence
    /// whose job were taken first would resolve while B still runs.
    #[tokio::test]
    async fn the_fence_resolves_only_after_a_job_queued_before_it_has_run() {
        let pool = one_thread_pool();
        let release_a = park_the_only_worker(&pool).await;
        let b_finished = Arc::new(AtomicBool::new(false));
        {
            let b_finished = b_finished.clone();
            pool.spawn_fifo(move || {
                std::thread::sleep(Duration::from_millis(20));
                b_finished.store(true, Ordering::SeqCst);
            });
        }
        let mut fence = std::pin::pin!(rayon_fifo_fence(Some(&pool)));
        assert!(
            fence.as_mut().now_or_never().is_none(),
            "polled once, the fence queued its job behind A and B, and A holds the only worker"
        );

        drop(release_a);
        tokio::time::timeout(Duration::from_secs(5), fence)
            .await
            .expect("the fence resolves once the worker has taken its job");
        assert!(
            b_finished.load(Ordering::SeqCst),
            "FIFO: B, queued before the fence, had run to its end when the fence resolved"
        );
    }

    /// With nothing queued ahead of it, the fence costs one empty job and resolves at once.
    #[tokio::test]
    async fn the_fence_resolves_promptly_on_an_idle_pool() {
        let pool = one_thread_pool();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            rayon_fifo_fence(Some(&pool)),
        )
        .await
        .expect("nothing queued ahead of the fence: it resolves at once");
    }

    // ── DecryptionFence: the wait a wallet-change stop leaves owed ───────────
    //
    // Each test builds its own `DecryptionFence` and one-thread pool: the process's instance is
    // shared by every test in this binary, and rayon's global pool by every scanning test.

    /// Nothing is owed before a request, and then the wait returns at once without queuing a
    /// job, even on a busy pool. A request owes a fence, and a fence that completes pays it.
    #[tokio::test]
    async fn a_request_owes_a_fence_and_a_completed_fence_pays_it() {
        let pool = one_thread_pool();
        let fence = DecryptionFence::new();
        assert_eq!(fence.owed(), None, "nothing requested, nothing owed");
        {
            let _parked = park_the_only_worker(&pool).await;
            assert_eq!(
                fence.wait_if_owed(Some(&pool)).now_or_never(),
                Some(None),
                "nothing owed: the wait returns at once, with no job queued on the busy pool"
            );
        }

        fence.owe();
        assert_eq!(fence.owed(), Some(1), "a request owes a fence");
        let waited = tokio::time::timeout(Duration::from_secs(5), fence.wait_if_owed(Some(&pool)))
            .await
            .expect("an idle pool takes the fence's job at once");
        assert!(waited.is_some(), "an owed fence is waited for");
        assert_eq!(fence.owed(), None, "the completed fence paid the request");
    }

    /// A fence cut short pays nothing. The host's abort drops the waiting future at its
    /// `.await`; this test drops it by hand while the fence's job still waits behind a parked
    /// one. The request stays owed, so the next scan waits again, and that wait pays it.
    #[tokio::test]
    async fn a_fence_aborted_mid_wait_pays_nothing() {
        let pool = one_thread_pool();
        let fence = DecryptionFence::new();
        fence.owe();
        let parked = park_the_only_worker(&pool).await;
        {
            let mut wait = std::pin::pin!(fence.wait_if_owed(Some(&pool)));
            assert!(
                wait.as_mut().now_or_never().is_none(),
                "the fence's job waits behind the parked one"
            );
        } // dropped mid-wait, where an abort drops it
        drop(parked);
        assert_eq!(
            fence.owed(),
            Some(1),
            "an aborted fence leaves the request owed"
        );

        tokio::time::timeout(Duration::from_secs(5), fence.wait_if_owed(Some(&pool)))
            .await
            .expect("the next fence completes");
        assert_eq!(fence.owed(), None, "the next completed fence pays it");
    }

    /// A request made while a fence waits is not covered by it: the fence pays only the
    /// requests it read before it started, so the later one stays owed.
    #[tokio::test]
    async fn a_request_made_during_a_fence_stays_owed() {
        let pool = one_thread_pool();
        let fence = DecryptionFence::new();
        fence.owe();
        let parked = park_the_only_worker(&pool).await;
        let mut wait = std::pin::pin!(fence.wait_if_owed(Some(&pool)));
        assert!(
            wait.as_mut().now_or_never().is_none(),
            "the fence's job waits behind the parked one"
        );
        fence.owe(); // a second stop, requested while the fence waits

        drop(parked);
        let waited = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("the fence completes");
        assert!(waited.is_some(), "the fence was owed and waited for");
        assert_eq!(
            fence.owed(),
            Some(2),
            "the fence paid the first request only; the one made while it waited stays owed"
        );
    }

    /// Two sessions' fences can overlap. The one that read fewer requests and completes last
    /// must not move the payment back (`fetch_max`): every request is paid, yet a fence would
    /// read as owed again.
    #[tokio::test]
    async fn a_fence_that_completes_last_never_moves_the_payment_back() {
        let pool = one_thread_pool();
        let fence = DecryptionFence::new();
        fence.owe();
        let parked = park_the_only_worker(&pool).await;
        let mut earlier = std::pin::pin!(fence.wait_if_owed(Some(&pool)));
        assert!(
            earlier.as_mut().now_or_never().is_none(),
            "the earlier fence read one request and waits"
        );
        fence.owe();
        let mut later = std::pin::pin!(fence.wait_if_owed(Some(&pool)));
        assert!(
            later.as_mut().now_or_never().is_none(),
            "the later fence read both requests and waits"
        );

        drop(parked);
        tokio::time::timeout(Duration::from_secs(5), later)
            .await
            .expect("the later fence completes");
        assert_eq!(fence.owed(), None, "the later fence paid both requests");
        tokio::time::timeout(Duration::from_secs(5), earlier)
            .await
            .expect("the earlier fence completes");
        assert_eq!(
            fence.owed(),
            None,
            "the earlier fence, completing last, must not move the payment back"
        );
    }

    // ── Controller unit tests (T5.2) ──────────────────────────────────────────

    /// Fast device: 1000ms for 5000 blocks → wants 5000 * 3000/1000 = 15000; clamped to max=10000.
    #[test]
    fn controller_clamps_to_max() {
        let result = next_batch_len(5_000, 1_000, 3_000, 1_000, 10_000);
        assert_eq!(result, 10_000);
    }

    /// Fast device (growth within max): 1000ms for 2000 blocks → wants 2000*3000/1000 = 6000; max=10000, so 6000.
    #[test]
    fn controller_grows_on_fast_device() {
        let result = next_batch_len(2_000, 1_000, 3_000, 1_000, 10_000);
        assert_eq!(result, 6_000);
    }

    /// Slow device: 9000ms for 10000 blocks → wants 10000*3000/9000 = 3333; min=1000, max=10000 → 3333.
    #[test]
    fn controller_shrinks_on_slow_device() {
        let result = next_batch_len(10_000, 9_000, 3_000, 1_000, 10_000);
        assert_eq!(result, 3_333);
    }

    /// Very slow device: 60000ms for 1000 blocks → wants 1000*3000/60000 = 50; clamped to min=1000.
    #[test]
    fn controller_clamps_to_min() {
        let result = next_batch_len(1_000, 60_000, 3_000, 1_000, 10_000);
        assert_eq!(result, 1_000);
    }

    /// Zero-elapsed guard: elapsed == 0 → return max (no shrink signal).
    #[test]
    fn controller_zero_elapsed_returns_max() {
        let result = next_batch_len(5_000, 0, 3_000, 1_000, 8_000);
        assert_eq!(result, 8_000);
    }

    /// On-target: 3000ms for 5000 blocks → wants 5000 (unchanged).
    #[test]
    fn controller_stable_when_on_target() {
        let result = next_batch_len(5_000, 3_000, 3_000, 1_000, 10_000);
        assert_eq!(result, 5_000);
    }

    fn stage_line(chunk_start: u64) -> StageLine {
        StageLine {
            chunk_start,
            timings: Arc::new(crate::scan_stages::ChunkStageTimings::new()),
            rayon_cpu_ms: 0,
            rayon_cpu_min: 0,
            rayon_cpu_median: 0,
            rayon_cpu_max: 0,
            wall_ms: 0,
            util_pct: 0,
        }
    }

    /// A chunk's `chunk stages` line waits for its commit and keeps chunk order: a
    /// later chunk settled first is held behind the earlier one.
    #[test]
    fn stage_lines_wait_for_their_commit_in_chunk_order() {
        let mut lines: std::collections::VecDeque<StageLine> =
            (0..3).map(|i| stage_line(i * 100)).collect();
        let timings: Vec<_> = lines.iter().map(|l| l.timings.clone()).collect();

        // Chunk 0 carried into chunk 1's unit, which is still being committed.
        timings[0].mark_stashed();
        timings[0].settle_carried();
        timings[2].settle();
        flush_stage_lines(&mut lines, false);
        assert_eq!(
            lines.len(),
            2,
            "chunk 0 logged, chunk 1 waits, chunk 2 behind it"
        );

        // The commit records its numbers before it settles the chunk.
        timings[1].add_tree_ms(7);
        timings[1].add_rows_ms(3);
        timings[1].settle_committed(12);
        let snap = timings[1].snapshot();
        assert_eq!(
            (snap.tree_ms, snap.rows_ms, snap.commit_ms, snap.carried),
            (7, 3, 12, false)
        );
        assert!(timings[0].snapshot().carried);
        flush_stage_lines(&mut lines, false);
        assert!(lines.is_empty());

        // After the final drain everything goes, settled or not.
        let mut lines: std::collections::VecDeque<StageLine> = [stage_line(0)].into();
        flush_stage_lines(&mut lines, false);
        assert_eq!(lines.len(), 1);
        flush_stage_lines(&mut lines, true);
        assert!(lines.is_empty());
    }

    // T6.1 — interleave cadence helper.
    #[test]
    fn interleave_fires_every_k_chunks() {
        assert!(!should_interleave_enhancement(0, 3));
        assert!(!should_interleave_enhancement(1, 3));
        assert!(!should_interleave_enhancement(2, 3));
        assert!(should_interleave_enhancement(3, 3));
        assert!(!should_interleave_enhancement(4, 3));
        assert!(should_interleave_enhancement(6, 3));
        assert!(should_interleave_enhancement(1, 1));
        assert!(should_interleave_enhancement(2, 1));
    }

    /// Server mode fetches every boundary below the range end — the next sub-batch starts
    /// from it — and not the range end itself; local mode fetches only to audit.
    #[test]
    fn server_mode_skips_only_the_final_boundary() {
        assert!(needs_server_boundary_state(false, false, 99, 100));
        assert!(
            !needs_server_boundary_state(false, false, 100, 100),
            "nothing in the range is scanned after its last block"
        );
        // The scheduler's fetch-side call does not know which boundaries the scan audits, so
        // it asks with `audit` set: server mode must still skip the range end.
        assert!(!needs_server_boundary_state(false, true, 100, 100));
        // A one-block range: its only boundary is its end — no boundary fetch at all.
        assert!(!needs_server_boundary_state(false, false, 5, 5));
        // Local mode: fetched only to audit, the final boundary included.
        assert!(needs_server_boundary_state(true, true, 100, 100));
        assert!(!needs_server_boundary_state(true, false, 50, 100));
    }

    // T5.5 — None-path decision logic: with batch_target_ms=None, batch_len is
    // always reset to chunk_len before each iteration, so the loop exits after
    // exactly one sub-batch (remaining == 0 after advancing sub_start by chunk_len).
    //
    // This test exercises the two-line decision in scan_chunks:
    //   if batch_target_ms.is_none() || batch_len == 0 { batch_len = chunk_len }
    // by checking its arithmetic directly — no network, no WalletSession needed.
    #[test]
    fn none_target_means_single_batch_per_chunk() {
        let chunk_len: u32 = 10_000;
        let batch_target_ms: Option<u64> = None;

        // Simulate the reset guard: with None, batch_len is always set to chunk_len.
        let mut batch_len: u32 = 0; // sentinel (as in scan_chunks before first chunk)
        if batch_target_ms.is_none() || batch_len == 0 {
            batch_len = chunk_len;
        }
        assert_eq!(batch_len, chunk_len, "None: batch_len must equal chunk_len");

        // Simulate loop advancement: sub_start advances by batch_len.
        // After one iteration, remaining must be 0 → loop exits.
        let chunk_start: u64 = 1_000_000;
        let chunk_end: u64 = chunk_start + chunk_len as u64 - 1;
        let sub_start = chunk_start;
        let current_batch_len =
            (batch_len as usize).min((chunk_end + 1).saturating_sub(sub_start) as usize);
        let sub_end = sub_start + current_batch_len as u64 - 1;
        let next_sub_start = sub_end + 1;
        let remaining_after = (chunk_end + 1).saturating_sub(next_sub_start) as usize;
        assert_eq!(
            remaining_after, 0,
            "None: loop must exit after one iteration"
        );

        // Also verify: with Some target, batch_len is NOT reset to chunk_len on
        // subsequent chunks (carried value persists if > 0).
        let batch_target_ms_some: Option<u64> = Some(3_000);
        let mut batch_len_carried: u32 = 5_000; // controller left 5000 from previous chunk
        if batch_target_ms_some.is_none() || batch_len_carried == 0 {
            batch_len_carried = chunk_len;
        }
        assert_eq!(
            batch_len_carried, 5_000,
            "Some: carried batch_len must not be overwritten"
        );
    }
}
