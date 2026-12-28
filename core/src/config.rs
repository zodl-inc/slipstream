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

//! Engine configuration. Defaults are the Sprint-mode values; modes adjust
//! them later (P8).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tracing::info;
use zcash_client_backend::data_api::anchor_retention::AnchorRetention;

use crate::error::SlipstreamError;
use crate::network::SlipstreamNetwork;
use crate::ohttp::OhttpNetworks;

/// An OHTTP gateway serves one network: a wallet on another network must not use it (its
/// calls would reach the wrong chain, under a key configuration signed for that chain). Hosts
/// that are not gateways of a network `networks` configures are not checked here.
fn check_gateway_network(
    networks: &OhttpNetworks,
    host: &str,
    network: SlipstreamNetwork,
) -> Result<(), SlipstreamError> {
    if crate::ohttp::relay_for(networks, host).is_none() {
        return Ok(());
    }
    crate::ohttp::check_gateway_network(
        networks,
        host,
        zcash_protocol::consensus::Parameters::network_type(&network),
    )
    .map_err(SlipstreamError::Config)
}

/// lightwalletd endpoint.
// Deliberately exhaustive: an endpoint is exactly (host, port, tls).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Endpoint {
    /// `http(s)://host:port` — scheme chosen by the `tls` flag.
    pub fn uri(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{}://{}:{}", scheme, self.host, self.port)
    }

    /// Inverse of [`Endpoint::uri`]: parses `http(s)://host:port` (a trailing
    /// `/` is tolerated). The scheme selects `tls`; the LAST `:` splits host
    /// from port. [v0.7 P1b] This is the FFI wire format for alternate-server
    /// lists (hosts ship newline-separated URIs). DNS hostnames and IPv4 only —
    /// bracketed IPv6 literals are not lightwalletd endpoints in practice and
    /// are rejected by the port parse.
    pub fn parse_uri(s: &str) -> Result<Self, String> {
        let (tls, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!(
                "endpoint URI must start with http:// or https://: {s:?}"
            ));
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or_else(|| format!("endpoint URI missing :port: {s:?}"))?;
        if host.is_empty() {
            return Err(format!("endpoint URI has empty host: {s:?}"));
        }
        let port: u16 = port
            .parse()
            .map_err(|e| format!("endpoint URI port ({e}): {s:?}"))?;
        Ok(Endpoint {
            host: host.to_string(),
            port,
            tls,
        })
    }
}

/// The circuits the transaction fetches of enhancement go over with Tor on
/// ([`EngineConfig::tor_tx_fetch_circuits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxFetchCircuits {
    /// A pool of this many isolated connections, 1 to 16, shared by the fetches to an OHTTP
    /// gateway. Each has a circuit of its own and keeps its OHTTP client and its channel; a
    /// fetch goes over one of them picked at random, and a connection is replaced after a
    /// failure or after 10 minutes.
    Pool(usize),
    /// An isolated circuit for every fetch, as before the pool.
    PerFetch,
}

/// Whether the scan leaves display-only enhancement for after the pass
/// ([`EngineConfig::defer_display_enhancement`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeferDisplayEnhancement {
    /// Deferred with Tor on, not with Tor off.
    #[default]
    FollowTor,
    /// Deferred, whatever Tor is.
    Always,
    /// Never deferred.
    Never,
}

/// How the search for the spend of a transparent output asks for an address's history
/// ([`EngineConfig::spend_search_range`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpendSearchRange {
    /// Through the chain tip with Tor on, window by window with Tor off.
    #[default]
    FollowTor,
    /// Through the chain tip in one request, whatever Tor is.
    ThroughTip,
    /// One request per window the wallet issues, whatever Tor is.
    Windows,
}

/// Engine configuration. Construct via [`EngineConfig::new`]; fields are public tunables.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct EngineConfig {
    pub network: SlipstreamNetwork,
    /// Path to the (existing, zcash_client_sqlite-managed) wallet database.
    pub wallet_db_path: PathBuf,
    pub endpoint: Endpoint,
    /// [v0.7 P1] Alternate lightwalletd endpoints. When non-empty, a pass
    /// begins with a ~1 s parallel probe of `endpoint` + these (tip
    /// freshness + a timed ~100-block sample) and COMMITS to the winner for
    /// the whole pass — the probe never blocks a pass (budget overrun ⇒
    /// `endpoint` as configured). Empty = exactly the pre-v0.7 single-server
    /// behavior. Additive: `EngineConfig::new` leaves it empty.
    pub alternate_endpoints: Vec<Endpoint>,
    /// The OHTTP configuration of each network, as the application passes it to
    /// [`EngineConfig::new`]. A server whose host is the gateway of a configured network is
    /// reached through OHTTP ([`crate::ohttp`]); with no configuration for a network, its
    /// gateway host is a plain server like any other. Shared by every connection the engine
    /// opens.
    pub ohttp: Arc<OhttpNetworks>,
    /// [v0.7 P2] Mid-pass wire-collapse failover (armed only when
    /// `alternate_endpoints` is non-empty): the fetch layer detects a
    /// sustained throughput collapse or full stall on the CURRENT server
    /// (recv-attributed — scan backpressure can never trip it), the engine
    /// cools that endpoint, re-probes the rest, and resumes from the wallet
    /// DB. Default ON; this is the kill switch.
    pub wire_failover: bool,
    /// Most concurrent GetBlockRange streams a range's fetch opens: one per plan chunk, up
    /// to this many (P1; see `FetchPlan::worker_count`).
    pub fetch_streams: usize,
    /// Target blocks per in-memory chunk / per scan call (P1/P2).
    pub chunk_blocks: u32,
    /// Upper bound for in-flight downloaded block data.
    pub memory_budget_bytes: usize,
    /// Byte budget per emitted fetch sub-chunk (T6.8-S): each fetch worker splits
    /// its streamed plan chunk into sub-chunks of at most ~this many (estimated
    /// wire) bytes. Normal-era 10k-block chunks (~1–6 MB) stay single sub-chunks;
    /// spam-era ("sandblasting", mainnet ~1.70M–2.00M: 0.3–2.5M outputs per 10k
    /// blocks ≈ hundreds of MB) chunks split into ~250–500-block sub-chunks
    /// automatically — density-adaptive, no hardcoded heights. Smaller values
    /// bound memory and make fetch retry/resume granular at the cost of more
    /// scan commits. Must be >= 1 MiB.
    pub chunk_split_bytes: usize,
    /// When `Some(ms)`, the scan splits fetch-chunks into time-targeted sub-batches
    /// (~ms each) for finer commits and progress updates on slow devices — at the cost
    /// of one full `put_blocks` commit + shardtree checkpoint per sub-batch (measured
    /// ≈1.5–2s fixed on A10-class hardware).
    ///
    /// `None` = one `scan_cached_blocks` call per fetch chunk (default; fastest).
    pub scan_batch_target_ms: Option<u64>,
    /// Run an interleaved (non-fatal) enhancement pass every N completed chunks
    /// during a range scan, so found transactions surface continuously instead of
    /// only at range boundaries (T6.1). Must be >= 1; the per-range and final
    /// post-loop enhancement runs are unaffected backstops.
    pub enhance_every_chunks: u32,
    /// How the search for the spend of a transparent output asks for an address's history:
    /// from the wallet's request start through the chain tip in one request, or one request
    /// per window of the default expiry delta (41 blocks), window after window. The default,
    /// [`SpendSearchRange::FollowTor`], asks through the tip with Tor on, where every request
    /// costs a round trip over a circuit, and window by window with Tor off.
    ///
    /// Either way the server is asked about the same address over the same blocks: the wide
    /// request asks once, the windows ask over many requests.
    pub spend_search_range: SpendSearchRange,
    /// Persist scan results via the sparse in-memory commitment-tree path
    /// (P6): upstream scan kernel unchanged; put_blocks tree work runs against
    /// an in-memory ShardTree flushed once per chunk. Default **true** as of
    /// T6.6 — oracle-clean per T6.4/T6.5 (hermetic + darkside + mainnet
    /// oracles IDENTICAL; reorg + truncate compatibility verified). Kill switch
    /// retained: set `sparse_persistence = false` to revert to the upstream
    /// path if a regression is found.
    pub sparse_persistence: bool,
    /// T6.9 L4b: depth-1 write-behind persistence pipelining. When `true`,
    /// chunk N's database commit (rows + tree + flush, one atomic transaction —
    /// the exact `sparse_put_blocks` logic, strictly serial) runs on a persist
    /// lane OVERLAPPED with chunk N+1's decryption; the scan's DB reads are
    /// served from a pending-aware facade (see `persist::WriteBehindFacade`).
    /// Requires `sparse_persistence` (validated). Default **true** since
    /// 2026-06-12 (oracle-clean at all levels: hermetic + darkside real-notes +
    /// mainnet; darkside 14/14 incl. write-behind reorg/spendability variants;
    /// Mac A/B ~9% with flag-off path identical). CLI `--write-behind false`
    /// is the kill switch.
    pub write_behind: bool,

    /// B0 (Phase B): compute the Orchard subtree combines on the GPU. Requires
    /// `sparse_persistence` and the `gpu` cargo feature. Default off; the CPU path
    /// is byte-for-byte identical when off (kill switch: `--gpu-subtree false`).
    pub gpu_subtree: bool,

    /// v0.4 Plan A (spec §4): graft server-provided subtree roots for note-free
    /// shards instead of computing them locally. Requires `sparse_persistence`.
    /// **Default ON since 2026-07-05** — P3 device gates passed 100% (4-device
    /// fleet −13..−46%, T10b spend-proof green, mainnet audit 19/19). Kill
    /// switch: `ZCASH_GRAFT_SUBTREE=0` — off = byte-for-byte the v0.3 path.
    pub graft_subtree: bool,

    /// v0.4 sampling verify (spec §4 trust): every Nth graftable shard is BUILT
    /// anyway and its computed root compared to the server root — a mismatch is
    /// logged loudly and the BUILT shard wins (fallback beats trust). 0 = off,
    /// 1 = verify every graft (the full-audit mode used for validation runs).
    /// Deterministic by shard index (reproducible; no RNG in the hot path).
    pub graft_verify_sample: u32,
    /// \[B6\] Anchor-retention policy (upstream put_blocks' `anchor_retention`):
    /// when `Some`, the checkpoints it retains — those at or above its floor that
    /// fall on its grid — are durable anchors, exempt from checkpoint
    /// downgrade/dooming and excess-checkpoint pruning. The migration crate
    /// (MOB-1455) pre-signs transfers against them.
    ///
    /// The grid MUST match the one the wallet's own retention uses, or a transfer
    /// anchored to a boundary this engine did not retain becomes unprovable. Build
    /// it from the wallet's `AnchorRetentionInterval` rather than choosing a value
    /// here: on mainnet that is `AnchorRetentionInterval::ZIP_318`, and a host
    /// running a shortened test-network grid must pass the same one it configured
    /// on the wallet.
    ///
    /// The interval counts ZIP 318 reference blocks, which are blocks at the 75 s
    /// target spacing, and the policy's block spacing places its boundaries. From NU7
    /// activation each reference block spans three blocks, so the same interval spans
    /// three times as many blocks. Build the policy with
    /// `BlockSpacing::for_network(&network)` (`zcash_protocol::zip318`), as upstream's
    /// `put_blocks` does, so that its grid is the wallet's on every network.
    ///
    /// `None` (default) = the wallet's own policy, read from the wallet at each range
    /// (`WalletDb::anchor_retention`: the NU6.3 activation floor, the network's block
    /// spacing, the wallet's interval together with every in-flight migration's committed
    /// interval) — exactly what upstream's `put_blocks` applies to the same wallet, so a host
    /// need not set this at all; `Some` overrides it.
    pub anchor_retention: Option<AnchorRetention>,

    /// v0.4 Plan B (spec §5): batch-affine Orchard combine — all of a fragment's
    /// combines computed level-synchronously with shared Montgomery inversions
    /// (~12× the scalar combine in the probe), byte-identical output (KAT +
    /// lookup_build gate). Applies to every Orchard build incl. the segments
    /// that survive grafting. **Default ON since 2026-07-05** (P3 gates passed;
    /// +15.7% on note-bearing wallets). Kill switch: `ZCASH_BATCH_COMBINE=0`.
    pub batch_combine: bool,

    /// v0.5 scan-pacer lever (2026-07-06 plan): derive chunk-boundary
    /// treestates LOCALLY (seed once per range, absorb scanned commitments
    /// into running frontiers) instead of one `GetTreeState` round-trip per
    /// chunk boundary — the P1 split measured those RPCs at 62 % of the Mac
    /// scan wall (71 × ~455 ms). Default OFF until the A/B + audit gates.
    /// Kill/dev switch: `ZCASH_LOCAL_TREESTATE`.
    pub local_treestate: bool,

    /// Boundary-audit cadence for local treestates: every Nth locally served
    /// boundary ALSO fetches the server treestate (spawned, OFF the critical
    /// path) and compares the full `ChainState`; a mismatch hard-aborts the
    /// pass and trips the process fuse (server path thereafter). 0 = off,
    /// 1 = audit EVERY boundary (validation mode + the initial production
    /// cadence — the fetches no longer block the lane).
    pub treestate_verify_sample: u32,

    /// Persist-pipelining: max unpersisted units (in-flight + queued) before the scan
    /// side blocks. `1` = legacy strict depth-1 backpressure (byte-for-byte identical).
    /// Higher lets scan run further ahead so more persist hides behind scan (~22%
    /// headroom on modern devices); cost is up to `persist_depth` buffered units in RAM.
    /// Only affects the write-behind path; the committed `data.db` is identical at any
    /// depth (persist stays serial + in-order). Auto-scaled per device RAM in R4.
    pub persist_depth: usize,

    /// Size of one write-behind persist commit, independent of the scan call
    /// (= fetch chunk or byte-split sub-chunk; over OHTTP at most
    /// `connector::OHTTP_MAX_CHUNK_BLOCKS` = 2,000 blocks): consecutive scan calls
    /// are committed as one unit until it holds `max_blocks` blocks or
    /// `max_outputs` note commitments (see [`crate::persist::CommitLimits`]).
    /// `None` = one commit per scan call (the pre-round-6 behavior). Only affects
    /// the write-behind path. Scanned blocks of a unit not yet submitted are lost
    /// on an error exit or stop and scanned again by the next pass, so the
    /// limits also bound that rework.
    #[cfg(feature = "zcash_client_sqlite")]
    pub persist_commit_limits: Option<crate::persist::CommitLimits>,

    /// Adaptive prefetch (`fetch::FetchBoost`): plan chunks sized by bytes (a
    /// share of the ahead budget, so normal-era chunks keep `chunk_blocks`)
    /// instead of a fixed block count; and while the scan measurably waits for
    /// blocks, slow head streams restarted on a fresh connection and, through an
    /// OHTTP gateway on a device whose memory budget is not derated, two more
    /// block streams. Default on; `false` is the kill switch (fixed plan chunks).
    pub fetch_boost: bool,

    /// Dense ranges: the most note commitments one scan call takes when the scan
    /// merges chunks already waiting in the queue into it (only chunks of at least
    /// 16,000 commitments merge). Each scan call ends in a barrier: the decryption
    /// threads finish the call's last batches and wait while the call's results
    /// are assembled and handed to persistence and the next call starts. Fewer,
    /// larger calls pay it less often (dense range on an 8-core Graviton: +14 % at
    /// [`Self::DEFAULT_SCAN_MERGE_OUTPUTS`], three byte-split sub-chunks); the
    /// queue's byte budget is unchanged, as merged chunks are already in it.
    /// Derated to [`Self::SMALL_DEVICE_SCAN_MERGE_OUTPUTS`] on small devices. 0 = one
    /// scan call per queued chunk.
    pub scan_merge_outputs: u64,

    /// With Tor on: the circuits the transaction fetches of enhancement (`GetTransaction`, for
    /// a transaction's details or its status) go over. Default
    /// [`TxFetchCircuits::Pool`]`(`[`Self::DEFAULT_TOR_TX_FETCH_POOL_SIZE`]`)`.
    ///
    /// The pool is used only for an OHTTP gateway, where the relay sees the circuit but not
    /// the request and the gateway sees the request but not the circuit. A server reached
    /// directly over Tor sees both, so its fetches keep a circuit each whatever this is.
    /// Address history requests never use the pool's connections.
    pub tor_tx_fetch_circuits: TxFetchCircuits,
    /// Concurrent transaction fetches of enhancement, with or without Tor. 1 to 16; default
    /// [`Self::DEFAULT_ENHANCE_FETCH_CONCURRENCY`].
    pub enhance_fetch_concurrency: usize,
    /// Whether the scan leaves the enhancement that only completes what is displayed (memos,
    /// outputs sent, fees) for after the pass, so that the pass ends when the scan does. The
    /// default, [`DeferDisplayEnhancement::FollowTor`], defers with Tor on, where every fetch
    /// costs a round trip over a circuit, and not with Tor off.
    ///
    /// Only `Enhancement` requests are deferred, and only while the wallet holds no transparent
    /// output that is not spent by a mined transaction: with one, a transaction's details can
    /// record its spend, so they are fetched during the scan as before. Transaction status
    /// requests and address history requests are never deferred. The session runs the deferred
    /// requests after each pass (`engine::enhance_deferred`).
    pub defer_display_enhancement: DeferDisplayEnhancement,
    /// With Tor on: as soon as the Tor client is up, the session opens in the background the
    /// connections of the transaction fetch pool and one for a block download worker, so that
    /// the first requests do not wait for a circuit and a TLS session. Default `true`; `false`
    /// opens each connection when its first request needs it, as before.
    ///
    /// Each connection opened ahead is used as the one its user would have opened: nothing is
    /// shared that was not shared before. A session that then fetches no transaction has built
    /// the pool's circuits for nothing.
    pub tor_prewarm: bool,
    /// With Tor on: block download workers, each on a circuit of its own, in place of
    /// [`Self::fetch_streams`]. Default [`Self::DEFAULT_TOR_FETCH_STREAMS`]; at least 1. On a
    /// device whose memory budget is derated ([`Self::scaled_for_device_memory`]), `fetch_streams`
    /// is used whatever this is: every worker holds a sub-chunk of its own.
    pub tor_fetch_streams: usize,
    /// With Tor on: the most blocks of one `GetBlockRange` request, when lower than the span
    /// bulk downloads use otherwise (`connector::bulk_chunk_blocks`: 2,000 through an OHTTP
    /// gateway). `None` (default) keeps that span; at least 100.
    ///
    /// The default keeps the span because a smaller one buys little here and costs a round
    /// trip per request: a cut stream resumes at its next block on a fresh circuit, so a
    /// stalled circuit loses nothing whatever the span, and chunks in dense ranges are
    /// sized by bytes already. The value is there to be measured.
    pub tor_chunk_blocks: Option<u32>,
    /// With Tor on: watch every block stream and cut the ones that stall or stay slow, so
    /// that their worker asks for the rest on a fresh circuit (`fetch::StreamHealth`), and
    /// replace a transaction fetch connection that stays slow. Default `true`.
    pub tor_fetch_health: bool,
    /// With `tor_fetch_health`: also cut a block stream that stays slow beside the others
    /// (under 30 % of the median for two windows), not only one that delivers nothing.
    /// Default `false`: the streams of a fetch share one bound, so a slow stream is
    /// competing for it, and cutting it loses work without gaining rate.
    pub tor_fetch_cut_slow: bool,
}

impl EngineConfig {
    pub const DEFAULT_FETCH_STREAMS: usize = 4;
    pub const DEFAULT_CHUNK_BLOCKS: u32 = 10_000;
    pub const DEFAULT_MEMORY_BUDGET: usize = 256 * 1024 * 1024;
    /// 8 MiB: comfortably above a normal-era 10k-block chunk (~1–6 MB wire), so
    /// the default path emits exactly one sub-chunk per plan chunk; a
    /// sandblasting-era chunk (~hundreds of MB) splits into many (T6.8-S).
    pub const DEFAULT_CHUNK_SPLIT_BYTES: usize = 8 * 1024 * 1024;
    /// `scan_merge_outputs`: three sandblasting-era sub-chunks of the default split (~67,000
    /// note commitments each).
    pub const DEFAULT_SCAN_MERGE_OUTPUTS: u64 = 210_000;
    /// `scan_merge_outputs` on devices under [`Self::SMALL_DEVICE_THRESHOLD_BYTES`] (half,
    /// like their split).
    pub const SMALL_DEVICE_SCAN_MERGE_OUTPUTS: u64 = 105_000;
    /// Run an interleaved enhancement pass every 3 completed chunks by default (T6.1).
    pub const DEFAULT_ENHANCE_EVERY_CHUNKS: u32 = 3;
    /// The size of the default [`TxFetchCircuits::Pool`]: 4 circuits. A wallet's fetches fall
    /// into 4 groups that the relay could tell apart by circuit, and one stuck circuit holds
    /// back a quarter of them.
    pub const DEFAULT_TOR_TX_FETCH_POOL_SIZE: usize = 4;
    /// The most a [`TxFetchCircuits::Pool`] and `enhance_fetch_concurrency` may be.
    pub const MAX_ENHANCE_FETCH_CONCURRENCY: usize = 16;
    /// `tor_fetch_streams`: 4, as without Tor. Measured on two phones, six streams delivered
    /// the same total as four (within a tenth), each stream about a third less: the streams of
    /// a fetch share one bound, the guard or the device's link, so more circuits only divide
    /// it, and each costs a circuit and a sub-chunk of memory.
    pub const DEFAULT_TOR_FETCH_STREAMS: usize = 4;
    /// `enhance_fetch_concurrency`: 8, the value the gateway's per-host limit was tested at.
    pub const DEFAULT_ENHANCE_FETCH_CONCURRENCY: usize = 8;
    /// Per-attempt timeout of the Tor connect of an isolated enhancement request to an OHTTP
    /// gateway: a transaction fetch (`GetTransaction`) or an address history request
    /// (`GetTaddressTxids`). The other OHTTP-over-Tor connects keep 30 s per attempt.
    ///
    /// By the time enhancement runs, the gateway's key configuration is cached, so this connect
    /// builds one circuit and completes one TLS handshake to the relay. A whole isolated request
    /// (circuit, handshake and call) has been measured at about 5 s on a device, so 10 s leaves
    /// a healthy circuit twice that, and a stuck one is cut after 10 s instead of 30 s and
    /// replaced by a fresh one. With 3 attempts a connect takes 30 s at most.
    pub const TOR_ISOLATED_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

    /// A configuration with the default tunables. `ohttp` is the application's OHTTP
    /// configuration ([`Self::ohttp`]); `OhttpNetworks::default()` has OHTTP off.
    pub fn new(
        network: impl Into<SlipstreamNetwork>,
        wallet_db_path: PathBuf,
        endpoint: Endpoint,
        ohttp: OhttpNetworks,
    ) -> Self {
        let network = network.into();
        Self {
            network,
            wallet_db_path,
            endpoint,
            alternate_endpoints: Vec::new(),
            ohttp: Arc::new(ohttp),
            wire_failover: true,
            fetch_streams: Self::DEFAULT_FETCH_STREAMS,
            chunk_blocks: Self::DEFAULT_CHUNK_BLOCKS,
            memory_budget_bytes: Self::DEFAULT_MEMORY_BUDGET,
            chunk_split_bytes: Self::DEFAULT_CHUNK_SPLIT_BYTES,
            scan_batch_target_ms: None,
            enhance_every_chunks: Self::DEFAULT_ENHANCE_EVERY_CHUNKS,
            spend_search_range: SpendSearchRange::default(),
            sparse_persistence: true,
            write_behind: true,
            gpu_subtree: false,
            graft_subtree: true,
            graft_verify_sample: 16,
            anchor_retention: None,
            batch_combine: true,
            local_treestate: false,
            treestate_verify_sample: 1,
            persist_depth: 1,
            #[cfg(feature = "zcash_client_sqlite")]
            persist_commit_limits: Some(crate::persist::CommitLimits {
                max_blocks: crate::persist::CommitLimits::DEFAULT_MAX_BLOCKS,
                max_outputs: crate::persist::CommitLimits::DEFAULT_MAX_OUTPUTS,
            }),
            fetch_boost: true,
            scan_merge_outputs: Self::DEFAULT_SCAN_MERGE_OUTPUTS,
            tor_tx_fetch_circuits: TxFetchCircuits::Pool(Self::DEFAULT_TOR_TX_FETCH_POOL_SIZE),
            enhance_fetch_concurrency: Self::DEFAULT_ENHANCE_FETCH_CONCURRENCY,
            defer_display_enhancement: DeferDisplayEnhancement::default(),
            tor_prewarm: true,
            tor_fetch_streams: Self::DEFAULT_TOR_FETCH_STREAMS,
            tor_chunk_blocks: None,
            tor_fetch_health: true,
            tor_fetch_cut_slow: false,
        }
    }

    /// Whether the scan defers display-only enhancement
    /// ([`Self::defer_display_enhancement`]), for a sync with Tor on (`tor_on`) or off.
    pub fn defer_display_enhancement_enabled(&self, tor_on: bool) -> bool {
        match self.defer_display_enhancement {
            DeferDisplayEnhancement::FollowTor => tor_on,
            DeferDisplayEnhancement::Always => true,
            DeferDisplayEnhancement::Never => false,
        }
    }

    /// The size of the transaction fetch pool ([`Self::tor_tx_fetch_circuits`]), or `None`
    /// when every fetch has a circuit of its own.
    pub fn tor_tx_fetch_pool_size(&self) -> Option<usize> {
        match self.tor_tx_fetch_circuits {
            TxFetchCircuits::Pool(size) => Some(size),
            TxFetchCircuits::PerFetch => None,
        }
    }

    /// Whether the spend search asks through the chain tip in one request
    /// ([`Self::spend_search_range`]), for a sync with Tor on (`tor_on`) or off.
    pub fn wide_spend_search_enabled(&self, tor_on: bool) -> bool {
        match self.spend_search_range {
            SpendSearchRange::FollowTor => tor_on,
            SpendSearchRange::ThroughTip => true,
            SpendSearchRange::Windows => false,
        }
    }

    pub fn validate(&self) -> Result<(), SlipstreamError> {
        if self.endpoint.host.is_empty() {
            return Err(SlipstreamError::Config("endpoint host is empty".into()));
        }
        let primary_is_gateway =
            crate::ohttp::relay_for(&self.ohttp, &self.endpoint.host).is_some();
        for alt in &self.alternate_endpoints {
            let alt_is_gateway = crate::ohttp::relay_for(&self.ohttp, &alt.host).is_some();
            if primary_is_gateway != alt_is_gateway {
                return Err(SlipstreamError::Config(
                    "alternate_endpoints must not mix Gateway hosts (tier 0) and clearnet servers (tier 1)".into(),
                ));
            }
        }
        for ep in std::iter::once(&self.endpoint).chain(&self.alternate_endpoints) {
            check_gateway_network(&self.ohttp, &ep.host, self.network)?;
        }
        if self.fetch_streams == 0 {
            return Err(SlipstreamError::Config("fetch_streams must be >= 1".into()));
        }
        if self.chunk_blocks < 100 {
            return Err(SlipstreamError::Config(
                "chunk_blocks must be >= 100".into(),
            ));
        }
        if self.memory_budget_bytes < 16 * 1024 * 1024 {
            return Err(SlipstreamError::Config(
                "memory_budget_bytes must be >= 16 MiB".into(),
            ));
        }
        if self.chunk_split_bytes < 1024 * 1024 {
            return Err(SlipstreamError::Config(
                "chunk_split_bytes must be >= 1 MiB".into(),
            ));
        }
        if let Some(ms) = self.scan_batch_target_ms
            && ms < 500
        {
            return Err(SlipstreamError::Config(
                "scan_batch_target_ms must be >= 500 ms".into(),
            ));
        }
        if self.enhance_every_chunks == 0 {
            return Err(SlipstreamError::Config(
                "enhance_every_chunks must be >= 1".into(),
            ));
        }
        if self.tor_fetch_streams == 0 {
            return Err(SlipstreamError::Config(
                "tor_fetch_streams must be >= 1".into(),
            ));
        }
        if self.tor_chunk_blocks.is_some_and(|blocks| blocks < 100) {
            return Err(SlipstreamError::Config(
                "tor_chunk_blocks must be >= 100".into(),
            ));
        }
        let fetch_range = 1..=Self::MAX_ENHANCE_FETCH_CONCURRENCY;
        if let TxFetchCircuits::Pool(size) = self.tor_tx_fetch_circuits
            && !fetch_range.contains(&size)
        {
            return Err(SlipstreamError::Config(
                "the size of the transaction fetch pool must be in 1..=16".into(),
            ));
        }
        if !fetch_range.contains(&self.enhance_fetch_concurrency) {
            return Err(SlipstreamError::Config(
                "enhance_fetch_concurrency must be in 1..=16".into(),
            ));
        }
        if self.write_behind && !self.sparse_persistence {
            return Err(SlipstreamError::Config(
                "write_behind requires sparse_persistence (the deferred commit runs the sparse put_blocks path)".into(),
            ));
        }
        if self.graft_subtree && !self.sparse_persistence {
            return Err(SlipstreamError::Config(
                "graft_subtree requires sparse_persistence (the graft verdict lives in the sparse build path)".into(),
            ));
        }
        if self.graft_subtree && !self.write_behind {
            return Err(SlipstreamError::Config(
                "graft_subtree requires write_behind (the graft plan runs in the persist lane; the inline path never grafts — v0.4 plan Task 7b rev 2)".into(),
            ));
        }
        if self.gpu_subtree && !self.sparse_persistence {
            return Err(SlipstreamError::Config(
                "gpu_subtree requires sparse_persistence (the GPU build replaces the sparse subtree build)".into(),
            ));
        }
        if self.persist_depth == 0 || self.persist_depth > 64 {
            return Err(SlipstreamError::Config(
                "persist_depth must be in 1..=64".into(),
            ));
        }
        Ok(())
    }

    /// Derated budgets for <3 GiB devices (A10-class, 2 GiB shared with the GPU).
    /// Sizing from the T6.8-S field record (STATE Blockers): a 64 MiB wire budget
    /// ≈ 128–192 MiB decoded (2–3× amplification) + the per-range sparse tree +
    /// allocator HWM stays well under the ~1.4 GiB practical jetsam line on a 2 GiB
    /// device. The 4 MiB split keeps the AheadGate (8×split = 32 MiB) and the
    /// per-sub-chunk RAM proportionally small.
    pub const SMALL_DEVICE_MEMORY_BUDGET: usize = 64 * 1024 * 1024;
    pub const SMALL_DEVICE_CHUNK_SPLIT_BYTES: usize = 4 * 1024 * 1024;
    /// Devices reporting less physical memory than this are derated.
    pub const SMALL_DEVICE_THRESHOLD_BYTES: u64 = 3 << 30;

    /// Applies device-memory-aware budget scaling (T8.4). `total_memory_bytes` is the
    /// host's physical memory (Swift passes `ProcessInfo.physicalMemory` via the FFI
    /// open hint; the CLI uses an explicit `--memory-budget-bytes` flag instead); 0 =
    /// unknown → defaults unchanged. Only ever DERATES — explicit field overrides set
    /// after this call still win.
    #[must_use]
    pub fn scaled_for_device_memory(mut self, total_memory_bytes: u64) -> Self {
        if total_memory_bytes > 0 && total_memory_bytes < Self::SMALL_DEVICE_THRESHOLD_BYTES {
            self.memory_budget_bytes = Self::SMALL_DEVICE_MEMORY_BUDGET;
            self.chunk_split_bytes = Self::SMALL_DEVICE_CHUNK_SPLIT_BYTES;
            self.scan_merge_outputs = self
                .scan_merge_outputs
                .min(Self::SMALL_DEVICE_SCAN_MERGE_OUTPUTS);
        }
        self
    }

    /// [v0.7 P1] Probe-then-commit: race the preferred + alternate endpoints
    /// ([`crate::probe::probe_endpoints`], ~1 s shared budget: tip + timed
    /// ~100-block sample) and return this config with the winner committed as
    /// its `endpoint`, plus the wall-clock cost of the probe. Every consumer
    /// of the returned config (metadata client, scheduler fetch, treestate
    /// prefetch, enhance) transparently follows the winner.
    ///
    /// With no alternates there is nothing to choose, and with `via_tor` set
    /// the probe is SKIPPED entirely — it dials direct, which would bypass
    /// the Tor circuit (a privacy leak, not a ranking). Both cases return
    /// the config unchanged at zero cost, the pre-v0.7 single-server
    /// behavior.
    pub async fn with_selected_endpoint(self, via_tor: bool) -> (Self, Duration) {
        if self.alternate_endpoints.is_empty() || via_tor {
            return (self, Duration::ZERO);
        }
        let primary_is_gateway =
            crate::ohttp::relay_for(&self.ohttp, &self.endpoint.host).is_some();
        let same_tier: Vec<_> = self
            .alternate_endpoints
            .iter()
            .filter(|ep| {
                let is_gateway = crate::ohttp::relay_for(&self.ohttp, &ep.host).is_some();
                is_gateway == primary_is_gateway
            })
            .cloned()
            .collect();
        let mut endpoints = Vec::with_capacity(1 + same_tier.len());
        endpoints.push(self.endpoint.clone());
        endpoints.extend(same_tier);
        let outcome = crate::probe::probe_endpoints(
            Arc::clone(&self.ohttp),
            &endpoints,
            crate::probe::DEFAULT_PROBE_BUDGET,
        )
        .await;
        info!(
            chosen = outcome.chosen,
            host = crate::ohttp::log_host(&self.ohttp, &endpoints[outcome.chosen].host),
            port = endpoints[outcome.chosen].port,
            probe_ms = outcome.elapsed.as_millis() as u64,
            "wire probe committed"
        );
        let committed = Self {
            endpoint: endpoints.swap_remove(outcome.chosen),
            ..self
        };
        (committed, outcome.elapsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint() -> Endpoint {
        Endpoint {
            host: "zec.rocks".into(),
            port: 443,
            tls: true,
        }
    }

    fn config() -> EngineConfig {
        EngineConfig::new(
            crate::Network::MainNetwork,
            PathBuf::from("/tmp/data.db"),
            endpoint(),
            OhttpNetworks::default(),
        )
    }

    fn alt(host: &str) -> Endpoint {
        Endpoint {
            host: host.into(),
            port: 443,
            tls: true,
        }
    }

    // ── EngineConfig::with_selected_endpoint (probe-then-commit) ──
    // Only the skip paths are unit-testable — the probing path dials real
    // endpoints and is exercised by live syncs. Both skips return without any
    // I/O, so these tests are hermetic.

    #[test]
    fn endpoint_selection_skipped_without_alternates_and_under_tor() {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime for test");
        // No alternates: nothing to choose, no probe.
        let (committed, elapsed) = rt.block_on(config().with_selected_endpoint(false));
        assert_eq!(committed.endpoint, endpoint());
        assert_eq!(elapsed, Duration::ZERO);
        // Tor: the probe dials direct and must be skipped even with alternates.
        let mut cfg = config();
        cfg.alternate_endpoints = vec![alt("alt-1")];
        let (committed, elapsed) = rt.block_on(cfg.with_selected_endpoint(true));
        assert_eq!(committed.endpoint, endpoint());
        assert_eq!(elapsed, Duration::ZERO);
    }

    // ── v0.7 P1b: Endpoint::parse_uri (the FFI alternate-server wire format) ──

    #[test]
    fn parse_uri_round_trips_uri() {
        for ep in [
            Endpoint {
                host: "zec.rocks".into(),
                port: 443,
                tls: true,
            },
            Endpoint {
                host: "127.0.0.1".into(),
                port: 9067,
                tls: false,
            },
        ] {
            assert_eq!(Endpoint::parse_uri(&ep.uri()).unwrap(), ep);
        }
    }

    #[test]
    fn parse_uri_scheme_selects_tls() {
        let https = Endpoint::parse_uri("https://lwd.zcashexplorer.app:9067").unwrap();
        assert!(https.tls);
        assert_eq!(https.host, "lwd.zcashexplorer.app");
        assert_eq!(https.port, 9067);
        let http = Endpoint::parse_uri("http://localhost:9067").unwrap();
        assert!(!http.tls);
    }

    #[test]
    fn parse_uri_tolerates_trailing_slash() {
        let ep = Endpoint::parse_uri("https://zec.rocks:443/").unwrap();
        assert_eq!(
            ep,
            Endpoint {
                host: "zec.rocks".into(),
                port: 443,
                tls: true
            }
        );
    }

    #[test]
    fn parse_uri_rejects_malformed() {
        for bad in [
            "zec.rocks:443",           // no scheme
            "wss://zec.rocks:443",     // wrong scheme
            "https://zec.rocks",       // no port
            "https://:443",            // empty host
            "https://zec.rocks:port",  // non-numeric port
            "https://zec.rocks:70000", // port overflow
            "",
        ] {
            assert!(Endpoint::parse_uri(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn a_gateway_must_serve_the_wallet_network() {
        let gateway = |host: &str| Endpoint {
            host: host.into(),
            port: 443,
            tls: true,
        };
        let main = |ep: Endpoint| {
            EngineConfig::new(
                crate::Network::MainNetwork,
                PathBuf::from("/tmp/data.db"),
                ep,
                crate::ohttp::tests::example_networks(),
            )
        };
        let test = |ep: Endpoint| {
            EngineConfig::new(
                crate::Network::TestNetwork,
                PathBuf::from("/tmp/data.db"),
                ep,
                crate::ohttp::tests::example_networks(),
            )
        };
        assert!(
            main(gateway(crate::ohttp::tests::mainnet_gateway()))
                .validate()
                .is_ok()
        );
        assert!(
            test(gateway(crate::ohttp::tests::testnet_gateway()))
                .validate()
                .is_ok()
        );
        assert!(matches!(
            test(gateway(crate::ohttp::tests::mainnet_gateway())).validate(),
            Err(SlipstreamError::Config(m)) if m.contains("mainnet")
        ));
        assert!(matches!(
            main(gateway(crate::ohttp::tests::testnet_gateway())).validate(),
            Err(SlipstreamError::Config(_))
        ));
        // An alternate gateway on the other network is refused as well.
        let mut c = main(gateway(crate::ohttp::tests::mainnet_gateway()));
        c.alternate_endpoints = vec![gateway(crate::ohttp::tests::testnet_gateway())];
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
        // Clearnet servers are not checked.
        assert!(
            test(gateway("lightwalletd.testnet.example"))
                .validate()
                .is_ok()
        );
    }

    /// The wallet's network is checked against the configuration the engine is given, not
    /// against anything compiled in: the same gateway host is accepted or refused as that
    /// configuration says.
    #[test]
    fn validate_refuses_gateway_of_other_network_from_passed_configuration() {
        use crate::ohttp::tests::{example_networks, mainnet_gateway, testnet_gateway};
        use zodl_ohttp_client::Network;
        let config = |network: crate::Network, host: &str, ohttp: OhttpNetworks| {
            EngineConfig::new(network, PathBuf::from("/tmp/data.db"), alt(host), ohttp)
        };
        let main = crate::Network::MainNetwork;
        let test = crate::Network::TestNetwork;
        assert!(
            config(main, mainnet_gateway(), example_networks())
                .validate()
                .is_ok()
        );
        assert!(
            config(test, testnet_gateway(), example_networks())
                .validate()
                .is_ok()
        );
        assert!(matches!(
            config(main, testnet_gateway(), example_networks()).validate(),
            Err(SlipstreamError::Config(m)) if m.contains("testnet")
        ));
        assert!(matches!(
            config(test, "OHTTP-GATEWAY.example", example_networks()).validate(),
            Err(SlipstreamError::Config(m)) if m.contains("mainnet")
        ));
        // The mainnet example configuration given as testnet's: its gateway now serves testnet.
        let as_testnet =
            OhttpNetworks::new(None, example_networks().get(Network::Mainnet).cloned())
                .expect("one network");
        assert!(
            config(test, mainnet_gateway(), as_testnet.clone())
                .validate()
                .is_ok()
        );
        assert!(matches!(
            config(main, mainnet_gateway(), as_testnet).validate(),
            Err(SlipstreamError::Config(m)) if m.contains("testnet")
        ));
    }

    /// Without a configuration of its network, a gateway host is a plain server like any
    /// other: it is not checked against the wallet's network, nor kept apart from plain
    /// alternates.
    #[test]
    fn gateway_host_without_configuration_is_a_plain_server() {
        use crate::ohttp::tests::{example_networks, mainnet_gateway, testnet_gateway};
        let mut plain = EngineConfig::new(
            crate::Network::MainNetwork,
            PathBuf::from("/tmp/data.db"),
            alt(testnet_gateway()),
            OhttpNetworks::default(),
        );
        plain.alternate_endpoints = vec![alt("zec.rocks"), alt(mainnet_gateway())];
        assert!(plain.validate().is_ok());
        for host in [testnet_gateway(), mainnet_gateway()] {
            assert!(crate::ohttp::relay_for(&plain.ohttp, host).is_none());
        }
        // The same endpoints with the configuration: a testnet gateway on mainnet, and
        // gateways mixed with a plain server.
        let configured = EngineConfig {
            ohttp: std::sync::Arc::new(example_networks()),
            ..plain
        };
        assert!(matches!(
            configured.validate(),
            Err(SlipstreamError::Config(_))
        ));
    }

    /// The transaction fetch pool and the fetch concurrency have their defaults and bounds, and
    /// deferring display-only enhancement follows Tor unless the host sets it.
    #[test]
    fn transaction_fetch_and_deferral_defaults() {
        let mut c = config();
        assert_eq!(c.tor_tx_fetch_circuits, TxFetchCircuits::Pool(4));
        assert_eq!(c.tor_tx_fetch_pool_size(), Some(4));
        assert_eq!(c.enhance_fetch_concurrency, 8);
        assert_eq!(
            c.defer_display_enhancement,
            DeferDisplayEnhancement::FollowTor
        );
        assert!(c.tor_prewarm);
        assert_eq!(c.tor_fetch_streams, 4);
        assert!(!c.tor_fetch_cut_slow);
        assert_eq!(c.tor_chunk_blocks, None);
        assert!(c.tor_fetch_health);
        for (streams, blocks) in [(0, None), (6, Some(99))] {
            let mut bad = c.clone();
            bad.tor_fetch_streams = streams;
            bad.tor_chunk_blocks = blocks;
            assert!(matches!(bad.validate(), Err(SlipstreamError::Config(_))));
        }
        assert!(c.defer_display_enhancement_enabled(true));
        assert!(!c.defer_display_enhancement_enabled(false));
        c.defer_display_enhancement = DeferDisplayEnhancement::Never;
        assert!(!c.defer_display_enhancement_enabled(true));
        assert!(!c.defer_display_enhancement_enabled(false));
        c.defer_display_enhancement = DeferDisplayEnhancement::Always;
        assert!(c.defer_display_enhancement_enabled(true));
        assert!(c.defer_display_enhancement_enabled(false));

        c.enhance_fetch_concurrency = 16;
        c.tor_tx_fetch_circuits = TxFetchCircuits::Pool(16);
        assert!(c.validate().is_ok());
        let mut per_fetch = c.clone();
        per_fetch.tor_tx_fetch_circuits = TxFetchCircuits::PerFetch;
        assert_eq!(per_fetch.tor_tx_fetch_pool_size(), None);
        assert!(per_fetch.validate().is_ok());
        for bad in [0, 17] {
            let mut pool = c.clone();
            pool.tor_tx_fetch_circuits = TxFetchCircuits::Pool(bad);
            assert!(matches!(pool.validate(), Err(SlipstreamError::Config(_))));
            let mut fetches = c.clone();
            fetches.enhance_fetch_concurrency = bad;
            assert!(matches!(
                fetches.validate(),
                Err(SlipstreamError::Config(_))
            ));
        }
    }

    /// The wide spend search follows Tor unless the host sets it.
    #[test]
    fn wide_spend_search_follows_tor_by_default() {
        let mut c = config();
        assert_eq!(c.spend_search_range, SpendSearchRange::FollowTor);
        assert!(c.wide_spend_search_enabled(true));
        assert!(!c.wide_spend_search_enabled(false));
        c.spend_search_range = SpendSearchRange::Windows;
        assert!(!c.wide_spend_search_enabled(true));
        assert!(!c.wide_spend_search_enabled(false));
        c.spend_search_range = SpendSearchRange::ThroughTip;
        assert!(c.wide_spend_search_enabled(true));
        assert!(c.wide_spend_search_enabled(false));
    }

    #[test]
    fn defaults_are_valid() {
        let c = config();
        assert!(c.validate().is_ok());
        assert_eq!(c.enhance_every_chunks, 3);
        // T6.6: sparse persistence defaults ON (oracle-clean, kill switch retained).
        assert!(c.sparse_persistence);
        // T6.8-S: byte-budgeted sub-chunk splitting defaults to 8 MiB.
        assert_eq!(c.chunk_split_bytes, 8 * 1024 * 1024);
        // T6.9 flip (2026-06-12): write-behind defaults ON (oracle-clean at all
        // levels; darkside 14/14 incl. WB variants; kill switch retained).
        assert!(c.write_behind);
    }

    #[test]
    fn write_behind_without_sparse_rejected() {
        let mut c = config();
        c.write_behind = true;
        c.sparse_persistence = false;
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn write_behind_with_sparse_accepted() {
        let mut c = config();
        c.write_behind = true;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn tiny_chunk_split_bytes_rejected() {
        let mut c = config();
        c.chunk_split_bytes = 1024 * 1024 - 1;
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn chunk_split_bytes_one_mib_accepted() {
        let mut c = config();
        c.chunk_split_bytes = 1024 * 1024;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn zero_streams_rejected() {
        let mut c = config();
        c.fetch_streams = 0;
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn tiny_chunks_rejected() {
        let mut c = config();
        c.chunk_blocks = 99;
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn empty_host_rejected() {
        let mut c = config();
        c.endpoint.host = String::new();
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn tiny_memory_budget_rejected() {
        let mut c = config();
        c.memory_budget_bytes = 1024;
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn uri_scheme_follows_tls_flag() {
        let mut e = endpoint();
        assert_eq!(e.uri(), "https://zec.rocks:443");
        e.tls = false;
        assert_eq!(e.uri(), "http://zec.rocks:443");
    }

    #[test]
    fn scan_batch_target_ms_below_500_rejected() {
        let mut c = config();
        c.scan_batch_target_ms = Some(499);
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn scan_batch_target_ms_at_500_accepted() {
        let mut c = config();
        c.scan_batch_target_ms = Some(500);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn scan_batch_target_ms_none_accepted() {
        let c = config();
        assert!(c.validate().is_ok()); // None is the default, already tested via defaults_are_valid
    }

    #[test]
    fn enhance_every_chunks_zero_rejected() {
        let mut c = config();
        c.enhance_every_chunks = 0;
        assert!(matches!(c.validate(), Err(SlipstreamError::Config(_))));
    }

    #[test]
    fn enhance_every_chunks_one_accepted() {
        let mut c = config();
        c.enhance_every_chunks = 1;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn device_memory_scaling_derates_small_devices() {
        let c = config();
        // Unknown (0) and big devices keep defaults.
        assert_eq!(
            c.clone().scaled_for_device_memory(0).memory_budget_bytes,
            EngineConfig::DEFAULT_MEMORY_BUDGET
        );
        assert_eq!(
            c.clone()
                .scaled_for_device_memory(8 << 30)
                .chunk_split_bytes,
            EngineConfig::DEFAULT_CHUNK_SPLIT_BYTES
        );
        assert_eq!(
            c.clone()
                .scaled_for_device_memory(3 << 30)
                .memory_budget_bytes,
            EngineConfig::DEFAULT_MEMORY_BUDGET
        );
        // Sub-3 GiB devices (A10 iPad = 2 GiB) derate to the Blockers sizing.
        let small = c.clone().scaled_for_device_memory((3 << 30) - 1);
        assert_eq!(
            small.memory_budget_bytes,
            EngineConfig::SMALL_DEVICE_MEMORY_BUDGET
        );
        assert_eq!(
            small.chunk_split_bytes,
            EngineConfig::SMALL_DEVICE_CHUNK_SPLIT_BYTES
        );
        assert_eq!(
            small.scan_merge_outputs,
            EngineConfig::SMALL_DEVICE_SCAN_MERGE_OUTPUTS
        );
        small.validate().expect("derated config must validate");
    }
}
