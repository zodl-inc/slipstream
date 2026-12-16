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

//! Enhancement: turn detected transactions into complete wallet records by
//! fetching full tx data from lightwalletd.
//!
//! ## Concurrency model
//! Fetches run concurrently via `futures_util::stream::FuturesUnordered` with an
//! explicit cap ([`ENHANCE_FETCH_CONCURRENCY`]) on the concurrent GetTransaction
//! calls, so the gateway's per-host heavy-call limit is respected. DB applies are
//! serial (driven by `&mut WalletSession`). Unordered application is correct
//! because each txid write is independent — there are no cross-txid ordering
//! constraints in the `WalletWrite` API.
//!
//! ## Variant semantics
//! Mirrors `Sources/ZcashLightClientKit/Block/Enhance/BlockEnhancer.swift:94-171`
//! and the `TransactionDataRequest` contract in `zcash_client_backend`:
//! - `GetStatus(txid)` — fetch + `set_transaction_status` (Mined/NotInMainChain/TxidNotRecognized)
//! - `Enhancement(txid)` — fetch + `decrypt_and_store_transaction`; on not-found → TxidNotRecognized
//! - `TransactionsInvolvingAddress` — see `apply_address_request`; several skip-guards per Swift oracle.
//!   A post-quantum P2SH receiver's request is served by `pq_history_action`: history before
//!   NU8 is completed locally, later history is fetched from a server that advertises
//!   post-quantum transparent support and skipped otherwise. On a custom network, whose NU8
//!   height Slipstream does not know, it is skipped.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::SystemTime;

use futures_util::StreamExt;
use tracing::{debug, info, warn};
use zcash_client_backend::data_api::{
    OutputStatusFilter, TransactionDataRequest, TransactionStatus, TransactionStatusFilter,
    TransactionsInvolvingAddress, WalletRead, WalletWrite, wallet::decrypt_and_store_transaction,
};
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, RawTransaction, TransparentAddressBlockFilter,
};
use zcash_client_backend::util::{Clock, SystemClock};
use zcash_keys::address::TransparentReceiver;
use zcash_keys::encoding::AddressCodec;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{
    BlockHeight, NU7_DEFAULT_TX_EXPIRY_DELTA, NetworkUpgrade, Parameters,
};
use zcash_protocol::constants::MAX_BLOCK_BYTES;

use crate::{
    config::Endpoint,
    connector::{ConnPurpose, LazyConnection, TorConn, connect_via_tracked as connect_via},
    error::SlipstreamError,
    events::Progress,
    grpc::{self, LwdClient, PqTransparentSupport, TrackedConnection},
    ohttp::OhttpNetworks,
    wallet_session::WalletSession,
};

/// What each wallet-identifying call needs to open an isolated Tor connection of its own: the
/// OHTTP configuration, the Tor client, the endpoint, and the permits that bound how many are
/// open at once.
type Isolation = (
    Arc<OhttpNetworks>,
    TorConn,
    Endpoint,
    Arc<tokio::sync::Semaphore>,
);

/// The answer to one txid fetch: the txid, whether it was an enhancement, the result.
type FetchResult = (
    zcash_primitives::transaction::TxId,
    bool,
    Result<Option<zcash_client_backend::proto::service::RawTransaction>, SlipstreamError>,
);
type FetchFuture = std::pin::Pin<Box<dyn std::future::Future<Output = FetchResult> + Send>>;

/// One `GetTransaction`: over a clone of `client` (Tor off), or over a fresh isolated Tor
/// client, at most [`ISOLATED_FETCH_CONCURRENCY`] at a time.
fn fetch_transaction(
    client: Option<TrackedConnection>,
    isolate: Option<&Isolation>,
    txid: zcash_primitives::transaction::TxId,
    want_enhance: bool,
) -> FetchFuture {
    match isolate {
        None => {
            let c = client.expect("a non-isolated fetch has an open client");
            let route = grpc::current_ohttp_health_route();
            Box::pin(async move {
                let raw = grpc::with_ohttp_health_route(
                    route,
                    c.call(async |client| grpc::get_transaction(client, *txid.as_ref()).await),
                )
                .await;
                (txid, want_enhance, raw)
            })
        }
        Some((networks, tor, endpoint, permits)) => {
            let (networks, tor, endpoint, permits) = (
                Arc::clone(networks),
                tor.clone(),
                endpoint.clone(),
                Arc::clone(permits),
            );
            Box::pin(async move {
                let raw = async {
                    let _permit = permits.acquire_owned().await.map_err(|e| {
                        SlipstreamError::Transport(format!("isolated fetch permits: {e}"))
                    })?;
                    let c = tor.connect_isolated_tracked(&networks, &endpoint).await?;
                    grpc::with_ohttp_endpoint(
                        &networks,
                        &endpoint,
                        true,
                        c.call(async |client| grpc::get_transaction(client, *txid.as_ref()).await),
                    )
                    .await
                }
                .await;
                (txid, want_enhance, raw)
            })
        }
    }
}

/// Maximum per-txid retry attempts after the first failure (4 total attempts).
const MAX_TXID_RETRIES: u32 = 3;

/// Per-txid retry backoff schedule: attempt index → sleep Duration.
/// Jittered exponential: 250 ms, 500 ms, 1 s, 2 s (±20% jitter).
fn txid_retry_backoff(attempt: u32) -> std::time::Duration {
    let base_ms = match attempt {
        1 => 250,
        2 => 500,
        3 => 1000,
        _ => 2000,
    };
    let jitter = 0.8 + (rand::random::<f64>() * 0.4);
    std::time::Duration::from_millis((base_ms as f64 * jitter) as u64)
}

/// One GetTransaction fetch with per-txid retry on transient transport errors.
/// A transient error (gRPC UNAVAILABLE / RESOURCE_EXHAUSTED / DEADLINE_EXCEEDED,
/// as classified by [`SlipstreamError::is_transient`]) retries up to
/// [`MAX_TXID_RETRIES`] times with jittered exponential backoff. Non-transient
/// errors (wallet DB, decode, policy denial, rate limit with the whole-round
/// backoff already applied) propagate immediately.
async fn fetch_with_retry(
    client: Option<TrackedConnection>,
    isolate: Option<&Isolation>,
    txid: zcash_primitives::transaction::TxId,
    want_enhance: bool,
) -> FetchResult {
    let mut attempt = 0;
    loop {
        let (_, _, result) = fetch_transaction(client.clone(), isolate, txid, want_enhance).await;
        match result {
            Ok(raw) => return (txid, want_enhance, Ok(raw)),
            Err(e) if e.is_transient() && attempt < MAX_TXID_RETRIES => {
                attempt += 1;
                let backoff = txid_retry_backoff(attempt);
                debug!(
                    %txid,
                    %e,
                    attempt,
                    backoff_ms = backoff.as_millis(),
                    "txid fetch failed (transient) — retrying"
                );
                tokio::time::sleep(backoff).await;
            }
            Err(e) => {
                return (txid, want_enhance, Err(e));
            }
        }
    }
}

/// Counters from one `run_enhancement` call.
#[derive(Debug, Default, Clone)]
pub struct EnhanceStats {
    /// Total number of `TransactionDataRequest` items processed (across all rounds).
    pub requests: u64,
    /// Transactions stored via `decrypt_and_store_transaction`.
    pub txs_stored: u64,
    /// Status records set via `set_transaction_status`.
    pub statuses_set: u64,
    /// Count of **unique** `TransactionsInvolvingAddress` requests skipped due to unsupported
    /// filters (open-ended range, `requestAt`, unspent-only), or for a post-quantum P2SH
    /// receiver whose history the server does not support, or on a custom network, whose NU8
    /// height Slipstream does not know.
    /// Within a single `run_enhancement` call, duplicate skip keys (address + range) are
    /// counted only once; subsequent rounds that re-issue the same already-skipped request
    /// are silently dropped and do not increment this counter.
    pub skipped: u64,
    /// v0.5 pacer (plan §3): where enhancement wall goes — Σ awaiting the
    /// concurrent txid fetches (network-bound share)…
    pub fetch_wait: std::time::Duration,
    /// …Σ inside the serial DB applies (decrypt_and_store / set_status)…
    pub store: std::time::Duration,
    /// …Σ inside the serial address-window phase (its fetch+apply together).
    pub address: std::time::Duration,
}

/// Drain all `TransactionDataRequest` items from the wallet.
///
/// Loops up to 3 rounds because applying one batch of responses can cause
/// the wallet to enqueue follow-up requests (e.g. an `Enhancement` may reveal
/// a new transparent input whose spending tx needs a `GetStatus`). Rounds that serve
/// post-quantum history go on further, for that history only (see
/// `PQ_HISTORY_MAX_ROUNDS_PER_PASS`).
///
/// Address-window requests are processed serially after the txid-fetch batch in
/// each round (they are streaming, not single-shot, and cannot easily be pipelined
/// without holding `session` across awaits — serial is correct here).
///
/// `progress` — if `Some`, bumps `enhanced_txs` each time a transaction is stored
/// via `decrypt_and_store_transaction` (Relaxed; poll-based).
///
/// `skipped_keys` — caller-owned dedupe set for `TransactionsInvolvingAddress` skip
/// keys (T6.1). Dedupe scope is now **one sync pass**: each unique skip is `warn!`-logged
/// once per pass and counted once in `stats.skipped`; duplicates across all
/// interleaved/per-range/final runs are `debug!` only and do not increment the counter.
///
/// `client` is a bare client, so the connection built from it keeps no transport of its own.
/// Unless the call runs in an OHTTP connection's scope, the server's post-quantum transparent
/// support cannot be read over it and counts as unsupported. The engine's own sync runs
/// enhancement over its tracked connection instead.
pub async fn run_enhancement(
    session: &mut WalletSession,
    client: &mut LwdClient,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
) -> Result<EnhanceStats, SlipstreamError> {
    let open = TrackedConnection::in_context(client.clone());
    let mut client = LazyConnection::new(move || std::future::ready(Ok(open.clone())));
    run_enhancement_lazily(
        session,
        &mut client,
        network,
        progress,
        skipped_keys,
        &mut None,
    )
    .await
}

/// Concurrent isolated Tor connections opened for wallet-identifying fetches.
/// Matches [`ENHANCE_FETCH_CONCURRENCY`]: each fetch still gets its own circuit, and a device
/// resync over Tor spent ~2.5 min on 111 txids at 4.
const ISOLATED_FETCH_CONCURRENCY: usize = ENHANCE_FETCH_CONCURRENCY;

/// Concurrent GetTransaction fetches (enhancement or status checks). Bounds the
/// concurrent heavy calls to respect the gateway's per-host cap (field evidence:
/// 4-32, tested at 8). Each fetch that hits the cap gets `grpc-status 14` and is
/// retried per-txid with backoff, so this bound prevents the all-at-once storm.
pub const ENHANCE_FETCH_CONCURRENCY: usize = 8;

/// [`run_enhancement`], with every wallet-identifying call (each `GetTransaction`, each
/// `GetTaddressTxids`) on its own isolated Tor circuit when `isolate` names the OHTTP
/// configuration, the Tor client and the endpoint, so that the relay cannot link them to each
/// other or to the sync traffic. `client` is used when `isolate` is `None` (Tor off).
///
/// As with [`run_enhancement`], `client` is a bare client: unless the call runs in an OHTTP
/// connection's scope, the server's post-quantum transparent support cannot be read over it and
/// counts as unsupported.
pub async fn run_enhancement_isolated(
    session: &mut WalletSession,
    client: &mut LwdClient,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
    isolate: Option<(&Arc<OhttpNetworks>, &TorConn, &Endpoint)>,
) -> Result<EnhanceStats, SlipstreamError> {
    let open = TrackedConnection::in_context(client.clone());
    let mut client = LazyConnection::new(move || std::future::ready(Ok(open.clone())));
    run_enhancement_lazily_isolated(
        session,
        &mut client,
        network,
        progress,
        skipped_keys,
        &mut None,
        isolate,
    )
    .await
}

/// A connect in progress, boxed so that [`enhancement_connection`] can name its type.
type ConnectFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<TrackedConnection, SlipstreamError>> + Send + 'a>,
>;

/// The connection the scan's interleaved enhancement and the scheduler's per-range
/// enhancement each run over, opened on first use (see [`run_enhancement_lazily`]). What it
/// carries — transactions by txid, address histories — identifies the wallet, so with Tor
/// on it is an isolated circuit ([`ConnPurpose::MetadataUnique`]).
pub(crate) fn enhancement_connection<'a>(
    networks: &'a OhttpNetworks,
    endpoint: &'a Endpoint,
    tor: Option<&'a TorConn>,
) -> LazyConnection<TrackedConnection, impl FnMut() -> ConnectFuture<'a> + Send> {
    LazyConnection::new(move || -> ConnectFuture<'a> {
        Box::pin(connect_via(
            networks,
            endpoint,
            tor,
            ConnPurpose::MetadataUnique,
        ))
    })
}

/// [`run_enhancement`] over a connection opened at the first request that needs the
/// server: a transaction fetch, an address check that gets past the skip guards of
/// [`apply_address_request`], or a post-quantum history request that needs the server's
/// post-quantum transparent support. A run with nothing to fetch — no requests, or only checks
/// it skips or completes locally, such as the ephemeral-address checks every account with a
/// transparent receiver is due — opens no connection (with Tor on, no isolated circuit). A
/// failed connect fails the run.
///
/// `pq_support` holds the server's post-quantum transparent support once a run of the sync pass
/// has asked it, so that the pass's later runs do not ask again; a run that asks records the
/// answer there. A run of its own passes an empty one.
pub(crate) async fn run_enhancement_lazily<F, Fut>(
    session: &mut WalletSession,
    client: &mut LazyConnection<TrackedConnection, F>,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
    pq_support: &mut Option<PqTransparentSupport>,
) -> Result<EnhanceStats, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
{
    run_enhancement_lazily_isolated(
        session,
        client,
        network,
        progress,
        skipped_keys,
        pq_support,
        None,
    )
    .await
}

/// Lazy enhancement retaining a fresh Tor circuit for each identifying request.
pub(crate) async fn run_enhancement_lazily_isolated<F, Fut>(
    session: &mut WalletSession,
    client: &mut LazyConnection<TrackedConnection, F>,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
    pq_support: &mut Option<PqTransparentSupport>,
    isolate: Option<(&Arc<OhttpNetworks>, &TorConn, &Endpoint)>,
) -> Result<EnhanceStats, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
{
    run_enhancement_pass(
        session,
        client,
        &mut ServerAdvertisement,
        &SystemClock,
        network,
        progress,
        skipped_keys,
        pq_support,
        isolate,
    )
    .await
}

/// A server's post-quantum transparent support, once one enhancement run of a sync pass has asked
/// it, for the pass's later runs (one per scanned range, the scan's interleaved runs and the final
/// run): the pass asks its server once, so its runs send no more `GetLightdInfo` and, with Tor on,
/// open no more circuits to ask. The engine keeps one per sync pass, next to its skip keys.
///
/// An answer holds for the server it came from only: after a failover to another server, the next
/// run asks that one.
#[derive(Debug, Default)]
pub struct PqSupportAnswer {
    /// The server the pass's runs last talked to, and its answer once asked.
    server: Option<(Endpoint, Option<PqTransparentSupport>)>,
}

impl PqSupportAnswer {
    /// The answer of `server`, for a run over a connection to it to read, and to record once it
    /// asks: empty until a run asks `server`, and emptied when the pass moves to another server.
    pub(crate) fn for_server(&mut self, server: &Endpoint) -> &mut Option<PqTransparentSupport> {
        if !matches!(&self.server, Some((asked, _)) if asked == server) {
            self.server = None;
        }
        let (_, support) = self.server.get_or_insert_with(|| (server.clone(), None));
        support
    }
}

/// Where an enhancement pass learns whether the server serves post-quantum transparent
/// history. `C` is the pass's connection, which the source may use to ask.
trait PqSupportSource<C> {
    /// The server's post-quantum transparent support.
    async fn pq_transparent_support(
        &mut self,
        connection: &mut C,
    ) -> Result<PqTransparentSupport, SlipstreamError>;
}

/// The server's own answer: its `GetLightdInfo` reply
/// ([`TrackedConnection::pq_transparent_support`]), read over the pass's lazy connection, which
/// this opens if nothing has opened it yet.
struct ServerAdvertisement;

impl<F, Fut> PqSupportSource<LazyConnection<TrackedConnection, F>> for ServerAdvertisement
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
{
    async fn pq_transparent_support(
        &mut self,
        connection: &mut LazyConnection<TrackedConnection, F>,
    ) -> Result<PqTransparentSupport, SlipstreamError> {
        connection.get().await?.pq_transparent_support().await
    }
}

/// One enhancement pass: [`run_enhancement_lazily_isolated`], with the server's post-quantum
/// transparent support read from `support_source` and request times judged against `clock`.
///
/// The support is asked only for a post-quantum history request whose action depends on it
/// ([`pq_history_action_without_server`]) and whose request time has come, and only if
/// `pq_support` holds no answer yet: the answer is recorded there and holds for the rest of the
/// run and for the sync pass's later runs. `clock` is read once, at the start of the pass.
#[allow(clippy::too_many_arguments)] // the pass's inputs, plus its two capabilities
async fn run_enhancement_pass<F, Fut, S>(
    session: &mut WalletSession,
    client: &mut LazyConnection<TrackedConnection, F>,
    support_source: &mut S,
    clock: &impl Clock,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
    pq_support: &mut Option<PqTransparentSupport>,
    isolate: Option<(&Arc<OhttpNetworks>, &TorConn, &Endpoint)>,
) -> Result<EnhanceStats, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
    S: PqSupportSource<LazyConnection<TrackedConnection, F>>,
{
    let isolate: Option<Isolation> = isolate.map(|(networks, tor, endpoint)| {
        (
            Arc::clone(networks),
            tor.clone(),
            endpoint.clone(),
            Arc::new(tokio::sync::Semaphore::new(ISOLATED_FETCH_CONCURRENCY)),
        )
    });
    let mut stats = EnhanceStats::default();
    let now = clock.now();
    let nu8 = Nu8Activation::of(&network);
    let mut pq_rounds: usize = 0;
    let mut round: u32 = 0;

    loop {
        let scope = round_scope(round);
        let requests: Vec<TransactionDataRequest> = session
            .db_mut()
            .transaction_data_requests()
            .map_err(|e| SlipstreamError::wallet("transaction_data_requests", &e))?
            .into_iter()
            .filter(|request| match scope {
                RoundScope::AllRequests => true,
                RoundScope::PqHistoryOnly => matches!(
                    request,
                    TransactionDataRequest::TransactionsInvolvingAddress(tia)
                        if tia.address().pq_p2sh().is_some()
                ),
            })
            .collect();

        if requests.is_empty() {
            break;
        }
        debug!(round, count = requests.len(), ?scope, "enhancement round");
        stats.requests += requests.len() as u64;

        // ── Phase 1: concurrent txid fetches ──────────────────────────────────
        //
        // Build a set of futures, each cloning a lightweight `LwdClient` handle
        // (backed by a shared `Channel` — no new TCP connections per clone).
        // Bounded by ENHANCE_FETCH_CONCURRENCY to respect the gateway's per-host
        // cap on concurrent heavy calls (GetTransaction counts as heavy). Each
        // fetch that fails with a transient transport error (gRPC UNAVAILABLE,
        // RESOURCE_EXHAUSTED, DEADLINE_EXCEEDED) is retried for that txid only,
        // with jittered exponential backoff (250 ms, 500 ms, 1 s, 2 s). A txid
        // that still fails after its retries is left un-enhanced (remains queued
        // in the wallet DB so the next pass retries it) and does not fail the
        // pass — the engine reaches DONE, and follow-mode passes and the final
        // post-loop enhancement will retry it. DB applies are serial below —
        // `session` is never held across an await point.
        let mut address_reqs: Vec<TransactionsInvolvingAddress> = Vec::new();
        let mut txid_reqs: Vec<(zcash_primitives::transaction::TxId, bool)> = Vec::new();

        // What this round did that can change the wallet's next requests.
        let mut served = RoundServed::Nothing;
        for req in requests {
            match req {
                TransactionDataRequest::GetStatus(txid) => {
                    txid_reqs.push((txid, false));
                }
                TransactionDataRequest::Enhancement(txid) => {
                    txid_reqs.push((txid, true));
                }
                TransactionDataRequest::TransactionsInvolvingAddress(tia) => {
                    address_reqs.push(tia);
                }
            }
        }

        if !txid_reqs.is_empty() {
            served = served.max(RoundServed::OtherRequests);
        }

        // Fetch with retry: each txid is retried up to MAX_TXID_RETRIES times on
        // transient errors. buffer_unordered bounds the concurrency.
        let mut failed_txids = Vec::new();
        let open = if !txid_reqs.is_empty() && isolate.is_none() {
            Some(client.get().await?.clone())
        } else {
            None
        };
        let isolate_for_fetches = isolate.clone();
        let txid_fetches =
            futures_util::stream::iter(txid_reqs.into_iter().map(move |(txid, want_enhance)| {
                let c = open.clone();
                let iso = isolate_for_fetches.clone();
                async move { fetch_with_retry(c, iso.as_ref(), txid, want_enhance).await }
            }))
            .buffer_unordered(ENHANCE_FETCH_CONCURRENCY);
        futures_util::pin_mut!(txid_fetches);

        // Collect results as they arrive and apply to DB immediately (serial apply).
        while let Some((txid, want_enhance, fetched)) = txid_fetches.next().await {
            let fetch_started = std::time::Instant::now();
            if fetched.is_ok() {
                // Liveness: each GetTransaction answer is forward progress — over Tor
                // these take seconds each and most never store a transaction.
                if let Some(p) = &progress {
                    p.touch();
                }
            }
            stats.fetch_wait += fetch_started.elapsed();
            let store_started = std::time::Instant::now();
            match apply_txid_fetch(
                session,
                txid,
                want_enhance,
                fetched,
                &network,
                &mut stats,
                progress.as_deref(),
            ) {
                Ok(()) => {}
                Err(e) if e.is_transient() => {
                    // Transient error after all retries: leave un-enhanced, log it.
                    // The wallet DB keeps the request queued, so the next pass retries.
                    failed_txids.push((txid, want_enhance, e));
                }
                Err(e) => {
                    // Non-transient error (wallet DB corruption, scan logic bug, etc.) — propagate.
                    return Err(e);
                }
            }
            stats.store += store_started.elapsed();
        }

        if !failed_txids.is_empty() {
            warn!(
                count = failed_txids.len(),
                "enhancement round: some txids failed after retries (left un-enhanced, will retry next pass)"
            );
            for (txid, want_enhance, err) in &failed_txids {
                let kind = if *want_enhance {
                    "Enhancement"
                } else {
                    "GetStatus"
                };
                warn!(%txid, %kind, %err, "txid fetch failed");
            }
        }

        // ── Phase 2: serial address-window requests ────────────────────────────
        let address_started = std::time::Instant::now();
        for tia in address_reqs {
            // Skip guards first: a skipped request needs no connection, and over Tor each
            // isolated connection costs a fresh circuit (seconds) for nothing.
            let (address, block_range_end, serves) = match tia.address() {
                TransparentReceiver::Legacy(legacy) => {
                    let address = legacy.encode(&network);
                    let Some(block_range_end) = address_request_range_end(
                        session,
                        &address,
                        &tia,
                        &mut stats,
                        skipped_keys,
                    )?
                    else {
                        continue;
                    };
                    (address, block_range_end, RoundServed::OtherRequests)
                }
                TransparentReceiver::PqP2sh(_) => {
                    let Some(tip) = session
                        .db_mut()
                        .chain_height()
                        .map_err(|e| SlipstreamError::wallet("chain_height for PQ history", &e))?
                    else {
                        // The wallet issues no requests before it has a chain tip.
                        debug!("post-quantum history request with no chain tip — deferred");
                        continue;
                    };
                    let start = tia.block_range_start();
                    let action = match pq_history_action_without_server(start, nu8, tip) {
                        Some(action) => action,
                        None => {
                            if fetch_timing(tia.request_at(), now) == FetchTiming::Deferred {
                                debug!(
                                    start = u32::from(start),
                                    "post-quantum history request not due yet — deferred"
                                );
                                continue;
                            }
                            let support = match *pq_support {
                                Some(support) => support,
                                // An earlier run of this sync pass learned that the server
                                // cannot serve it, and counted the skip: asking again would
                                // only open a connection (with Tor on, a circuit).
                                None if skipped_keys.contains(&pq_skip_key(&tia)) => {
                                    debug!(
                                        "post-quantum history skip (duplicate, already counted)"
                                    );
                                    continue;
                                }
                                None => {
                                    let support =
                                        support_source.pq_transparent_support(client).await?;
                                    debug!(?support, "server's post-quantum transparent support");
                                    *pq_support = Some(support);
                                    support
                                }
                            };
                            pq_history_action(start, nu8, tip, support)
                        }
                    };
                    match action {
                        PqHistoryAction::CompleteLocallyThrough(through) => {
                            complete_pq_history_locally(session, &tia, through)?;
                            served = served.max(RoundServed::PqHistory);
                            continue;
                        }
                        PqHistoryAction::Skip(reason) => {
                            skip_pq_history(&tia, reason, &mut stats, skipped_keys);
                            continue;
                        }
                        PqHistoryAction::Fetch => (
                            tia.lookup_address(&network).encode(),
                            effective_range_end(tia.block_range_end(), tip),
                            RoundServed::PqHistory,
                        ),
                    }
                }
            };
            let mut isolated;
            let address_client = match &isolate {
                Some((networks, tor, endpoint, _)) => {
                    isolated = tor.connect_isolated_tracked(networks, endpoint).await?;
                    &mut isolated
                }
                None => client.get().await?,
            };
            let route = match &isolate {
                Some((networks, _, endpoint, _)) => {
                    crate::ohttp::relay_for(networks, &endpoint.host).map(|relay| {
                        crate::transport_health::HealthRoute {
                            gateway_host: endpoint.host.clone(),
                            relay_url: relay.into(),
                            via_tor: true,
                        }
                    })
                }
                None => grpc::current_ohttp_health_route(),
            };
            grpc::with_ohttp_health_route(
                route,
                address_client.call(async |client| {
                    apply_address_request(
                        session,
                        client,
                        &network,
                        tia,
                        address,
                        block_range_end,
                        PQ_HISTORY_REPLY_LIMITS,
                        &mut stats,
                        progress.as_deref(),
                    )
                    .await
                }),
            )
            .await?;
            served = served.max(serves);
        }
        stats.address += address_started.elapsed();

        // A round that fetched no txid and served no address request changed nothing in the
        // wallet DB, so the next round would get the same (all skipped) requests again
        // (`next_round` stops on `RoundServed::Nothing`).
        if served == RoundServed::PqHistory {
            pq_rounds += 1;
        }
        round += 1;
        if next_round(round, pq_rounds, served) == NextRound::Stop {
            break;
        }
    }

    info!(
        requests = stats.requests,
        stored = stats.txs_stored,
        statuses = stats.statuses_set,
        skipped = stats.skipped,
        "enhancement done"
    );
    Ok(stats)
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// Apply the result of a `GetTransaction` fetch for one `GetStatus` or `Enhancement` request.
/// Returns `Err` when the fetch failed or when the DB write failed: the caller distinguishes
/// transient errors (leave un-enhanced, retry next pass) from non-transient (propagate).
fn apply_txid_fetch(
    session: &mut WalletSession,
    txid: zcash_primitives::transaction::TxId,
    want_enhance: bool,
    fetched: Result<Option<zcash_client_backend::proto::service::RawTransaction>, SlipstreamError>,
    network: &crate::network::SlipstreamNetwork,
    stats: &mut EnhanceStats,
    progress: Option<&Progress>,
) -> Result<(), SlipstreamError> {
    match fetched {
        Err(err) => {
            // Transport-class error (connection refused, timeout, rate limit after backoff,
            // etc.) — return it so the caller can decide whether to leave un-enhanced (transient)
            // or propagate (non-transient).
            return Err(err);
        }
        Ok(None) => {
            // Server did not recognise the txid — record per the data-request contract.
            // (lightwalletd returns NotFound / Unknown-not-found for unrecognised txids.)
            warn!(%txid, "txid not recognised by server; marking TxidNotRecognized");
            session
                .db_mut()
                .set_transaction_status(txid, TransactionStatus::TxidNotRecognized)
                .map_err(|e| {
                    SlipstreamError::wallet("set_transaction_status TxidNotRecognized", &e)
                })?;
            stats.statuses_set += 1;
        }
        Ok(Some(raw)) => {
            // Mined-height semantics (rust/src/lib.rs:2059-2068):
            // height > 0  → Some(BlockHeight)
            // height == 0 → None (mempool or unknown)
            let mined_height: Option<BlockHeight> =
                if raw.height > 0 && raw.height <= u64::from(u32::MAX) {
                    Some(BlockHeight::from_u32(raw.height as u32))
                } else {
                    None
                };

            if want_enhance {
                // `BranchId::Sapling` is a placeholder, and harmless: v5 and v6
                // transactions carry their consensus branch id in the header and
                // `Transaction::read` uses that instead. For v4 and earlier it is only
                // recorded on the parsed value: v4 serialization does not write it, and
                // only the v4 signature hash reads it. Nothing signs a transaction parsed
                // here, so the placeholder branch id never reaches a v4 signature hash.
                // The txid and trial decryption do not depend on it.
                let tx =
                    Transaction::read(&raw.data[..], zcash_protocol::consensus::BranchId::Sapling)
                        .map_err(|e| SlipstreamError::Wallet(format!("tx parse: {e}")))?;
                decrypt_and_store_transaction(network, session.db_mut(), &tx, mined_height)
                    .map_err(|e| SlipstreamError::wallet("decrypt_and_store", &e))?;
                stats.txs_stored += 1;
                if let Some(p) = progress {
                    p.add_enhanced(1);
                    p.bump_tx_set_version(); // [E-4] a wallet tx was stored/updated
                }
            } else {
                // GetStatus: record the chain view without full tx decryption.
                let status = match mined_height {
                    Some(h) => TransactionStatus::Mined(h),
                    None => TransactionStatus::NotInMainChain,
                };
                session
                    .db_mut()
                    .set_transaction_status(txid, status)
                    .map_err(|e| SlipstreamError::wallet("set_transaction_status", &e))?;
                stats.statuses_set += 1;
                if let Some(p) = progress {
                    // [E-4] a status write is a tx-set UPDATE (pending → mined/expired) —
                    // hosts re-fetch so the state transition surfaces without a scan event.
                    p.bump_tx_set_version();
                }
            }
        }
    }
    Ok(())
}

/// Effective end-EXCLUSIVE bound for a `TransactionsInvolvingAddress` range (T8.5).
/// `None` means "unbounded above" (data_api.rs:1131-1135); the completest answer a
/// lightwalletd can give RIGHT NOW is through the chain tip, so an open range clamps to
/// `chain_height + 1` (end-exclusive ⇒ includes the tip block). The post-success
/// `notify_address_checked(end - 1)` then records exactly the height we checked through,
/// and the wallet re-issues a fresh request covering later heights next pass — no gap.
fn effective_range_end(
    block_range_end: Option<BlockHeight>,
    chain_height: BlockHeight,
) -> BlockHeight {
    block_range_end.unwrap_or(chain_height + 1)
}

/// Post-quantum history rounds that one enhancement pass serves at most.
///
/// Each round serves one 121-block slice of each account's post-quantum address (the ZIP 333
/// window is 1), so 500 rounds cover about 60,500 blocks, about 52 days of chain, per pass, as
/// Android's per-address cap does. Requests left over are served on the next pass.
///
/// A round counts here when it fetched at least one post-quantum history request or completed
/// one locally. Such a round lets the request loop run on past
/// [`MAX_ROUNDS_WITHOUT_PQ_HISTORY`], but those extra rounds serve post-quantum history
/// requests only: transaction fetches and legacy address checks keep their bound of
/// [`MAX_ROUNDS_WITHOUT_PQ_HISTORY`] rounds per pass.
const PQ_HISTORY_MAX_ROUNDS_PER_PASS: usize = 500;

/// Transactions per block of one receiver's history that [`PQ_HISTORY_MAX_TXS_PER_REQUEST`]
/// allows for: far more than any wallet's receiver takes part in, block after block.
const PQ_HISTORY_MAX_TXS_PER_BLOCK: usize = 100;

/// Most transactions accepted in the reply to a post-quantum history request for a window of
/// more than one block. A reply that goes past it is not stored and not recorded: the window
/// is asked again in halves (see [`apply_address_request`]) until a reply fits. A window of one
/// block has no transaction limit, only the byte limits of [`PqReplyLimits`], because it cannot
/// be split further and a payer can put any number of transactions into one block.
///
/// One request covers one window of at most `NU7_DEFAULT_TX_EXPIRY_DELTA + 1` = 121 blocks
/// (every post-quantum fetch is at or after NU8), so the limit is
/// [`PQ_HISTORY_MAX_TXS_PER_BLOCK`] transactions in every one of them: 12,100, far above what a
/// receiver takes part in over a window of ordinary use. It bounds the work a server that is not
/// honest can cause per request; [`in_storage_order`] is linear in it.
// `u32` to `usize` is lossless on every target Slipstream builds for (32 and 64 bits).
const PQ_HISTORY_MAX_TXS_PER_REQUEST: usize =
    PQ_HISTORY_MAX_TXS_PER_BLOCK * (NU7_DEFAULT_TX_EXPIRY_DELTA as usize + 1);

/// Bytes charged to a reply's byte budget for every post-quantum history transaction at least,
/// whatever its length and whether or not a filter later drops it. No transaction format mined
/// since Sapling is shorter: a v4 transaction with no inputs or outputs is 29 bytes, a v5 one
/// 25 bytes (ZIP 225). So no honest reply is affected, and a reply to a one-block window, which
/// has no count limit, holds at most `MAX_BLOCK_BYTES / 20` = 100,000 transactions.
const PQ_HISTORY_MIN_TRANSACTION_BYTES: usize = 20;

/// The most one post-quantum history reply may deliver, for a window of `n` blocks:
///
/// - `transactions` transactions when `n > 1`, and no count limit when `n == 1`. A reply that
///   goes past the count limit is not read further, nothing of it is stored and the window is
///   asked again in halves ([`PqReplyOverflow::Transactions`]).
/// - `transaction_bytes` bytes in any one transaction.
/// - `bytes_per_block × n` bytes of transactions in all, each transaction counting for at least
///   [`PQ_HISTORY_MIN_TRANSACTION_BYTES`].
///
/// A reply that goes past a byte limit fails the request with
/// [`SlipstreamError::MisbehavingServer`] as the transaction arrives: no more of the reply is
/// read, nothing is stored and nothing is notified, so the wallet asks again later.
///
/// Every transaction of an honest reply was mined in one of the window's blocks, so none is
/// larger than `MAX_BLOCK_BYTES` (2,000,000 bytes, the consensus `MAX_BLOCK_SIZE`) and all of
/// them together fit in `n` full blocks: at most 242,000,000 bytes for 121 blocks. Without the
/// total, the count limit and the size of one transaction together would still let a server
/// send 12,100 transactions of up to 2,000,000 bytes each, about 24 GB, all held in memory
/// before anything is stored.
#[derive(Clone, Copy, Debug)]
struct PqReplyLimits {
    /// Transactions in the reply to a window of more than one block.
    transactions: usize,
    /// Bytes of any one transaction.
    transaction_bytes: usize,
    /// Bytes of all the reply's transactions together, for each block of the window.
    bytes_per_block: usize,
}

/// How many transactions the reply to one window may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PqWindowTransactions {
    /// At most this many.
    AtMost(usize),
    /// Any number that the byte limits allow: the window is a single block.
    BoundedByBytes,
}

/// The limits of the reply to one window of blocks, from [`PqReplyLimits::for_window`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PqWindowBudget {
    /// Transactions in the reply.
    transactions: PqWindowTransactions,
    /// Bytes of any one transaction.
    transaction_bytes: usize,
    /// Bytes of all the reply's transactions together.
    total_bytes: usize,
}

impl PqReplyLimits {
    /// The limits of the reply to a request over `blocks` blocks.
    fn for_window(self, blocks: u32) -> PqWindowBudget {
        let transactions = if blocks > 1 {
            PqWindowTransactions::AtMost(self.transactions)
        } else {
            PqWindowTransactions::BoundedByBytes
        };
        // The conversion cannot fail on the 32 and 64 bit targets Slipstream builds for, and
        // saturating keeps a failure on a smaller target from panicking. A saturated product
        // only loosens the total, which no honest window comes near.
        let blocks = usize::try_from(blocks).unwrap_or(usize::MAX);
        PqWindowBudget {
            transactions,
            transaction_bytes: self.transaction_bytes,
            total_bytes: self.bytes_per_block.saturating_mul(blocks),
        }
    }
}

/// The limits of every post-quantum history reply. No transaction can be larger than
/// `MAX_BLOCK_BYTES`, which zcash_protocol documents as the largest block and so the largest
/// transaction within one (the consensus `MAX_BLOCK_SIZE`), and a window of `n` blocks holds at
/// most `n` blocks of transactions.
const PQ_HISTORY_REPLY_LIMITS: PqReplyLimits = PqReplyLimits {
    transactions: PQ_HISTORY_MAX_TXS_PER_REQUEST,
    transaction_bytes: MAX_BLOCK_BYTES,
    bytes_per_block: MAX_BLOCK_BYTES,
};

/// The limit a refused post-quantum history transaction went past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PqReplyOverflow {
    /// The count limit of a window of more than one block: the window is split.
    Transactions,
    /// A byte limit: the server is misbehaving.
    Bytes,
}

/// What a post-quantum history reply has delivered so far.
#[derive(Debug, Default)]
struct PqReplyReceived {
    /// Transactions received.
    transactions: usize,
    /// Bytes of the transactions received, together.
    bytes: usize,
    /// The limit that [`Self::take`] refused a transaction for, if it did.
    overflow: Option<PqReplyOverflow>,
}

impl PqReplyReceived {
    /// Takes the reply's next transaction, `raw`, or refuses it with
    /// [`SlipstreamError::MisbehavingServer`] when it goes past one limit of `budget`, and
    /// records which in `overflow`. The count limit is checked first: a window that goes past it
    /// is asked again in halves, and the byte limits apply to the reply to each half.
    fn take(
        &mut self,
        raw: RawTransaction,
        budget: PqWindowBudget,
    ) -> Result<RawTransaction, SlipstreamError> {
        let size = raw.data.len();
        self.transactions = self.transactions.saturating_add(1);
        // Charged for its length, but for no less than the shortest transaction there can be: a
        // reply of empty transactions, which a one-block window would otherwise accept without
        // end, must still run into the byte limit.
        self.bytes = self
            .bytes
            .saturating_add(size.max(PQ_HISTORY_MIN_TRANSACTION_BYTES));
        let over_count = match budget.transactions {
            PqWindowTransactions::AtMost(most) => self.transactions > most,
            PqWindowTransactions::BoundedByBytes => false,
        };
        if over_count {
            self.overflow = Some(PqReplyOverflow::Transactions);
            Err(SlipstreamError::MisbehavingServer)
        } else if size > budget.transaction_bytes || self.bytes > budget.total_bytes {
            self.overflow = Some(PqReplyOverflow::Bytes);
            Err(SlipstreamError::MisbehavingServer)
        } else {
            Ok(raw)
        }
    }
}

/// Rounds per pass that serve transaction fetches and legacy address checks: applying one
/// round's answers can make the wallet ask follow-up requests (an `Enhancement` may reveal a
/// transparent input whose spending transaction needs a `GetStatus`).
const MAX_ROUNDS_WITHOUT_PQ_HISTORY: u32 = 3;

/// What one round of the request loop did that can change the wallet's next requests, in
/// increasing order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RoundServed {
    /// Nothing: every request was skipped or deferred.
    Nothing,
    /// Transaction fetches or legacy address checks only.
    OtherRequests,
    /// At least one post-quantum history request, fetched or completed locally.
    PqHistory,
}

/// The requests one round serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoundScope {
    /// Every request the wallet issues.
    AllRequests,
    /// Post-quantum history requests only.
    PqHistoryOnly,
}

/// Whether the request loop runs another round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NextRound {
    Run,
    Stop,
}

/// The requests round `round` (counted from 0) serves.
fn round_scope(round: u32) -> RoundScope {
    if round < MAX_ROUNDS_WITHOUT_PQ_HISTORY {
        RoundScope::AllRequests
    } else {
        RoundScope::PqHistoryOnly
    }
}

/// Whether the request loop runs another round after `rounds_done` rounds, `pq_rounds` of which
/// served post-quantum history, the last one having served `last`.
fn next_round(rounds_done: u32, pq_rounds: usize, last: RoundServed) -> NextRound {
    match last {
        RoundServed::Nothing => NextRound::Stop,
        RoundServed::PqHistory if pq_rounds < PQ_HISTORY_MAX_ROUNDS_PER_PASS => NextRound::Run,
        RoundServed::OtherRequests | RoundServed::PqHistory
            if rounds_done < MAX_ROUNDS_WITHOUT_PQ_HISTORY =>
        {
            NextRound::Run
        }
        RoundServed::OtherRequests | RoundServed::PqHistory => NextRound::Stop,
    }
}

/// What enhancement does with one post-quantum history request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PqHistoryAction {
    /// Record the receiver's history as checked through this height, with no server call.
    CompleteLocallyThrough(BlockHeight),
    /// Fetch the history from the server.
    Fetch,
    /// Leave the request unserved, for this reason: nothing is recorded, so the wallet issues it
    /// again.
    Skip(PqSkipReason),
}

/// Why a post-quantum history request is left unserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PqSkipReason {
    /// The server does not support post-quantum transparent history.
    ServerUnsupported,
    /// The network's NU8 height is unknown ([`Nu8Activation::Unknown`]).
    Nu8HeightUnknown,
}

/// When NU8 activates on the network, as far as Slipstream knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nu8Activation {
    /// NU8 activates at this height.
    At(BlockHeight),
    /// The network's parameters have no NU8 height: NU8 never activates.
    Never,
    /// A custom network ([`crate::network::SlipstreamNetwork::Custom`]) with no NU8 height. Its
    /// activation heights have no NU8 field yet, so it reports none as a placeholder, not because
    /// the chain lacks NU8.
    Unknown,
}

impl Nu8Activation {
    /// NU8's activation on `network`.
    fn of(network: &crate::network::SlipstreamNetwork) -> Self {
        match (network, network.activation_height(NetworkUpgrade::Nu8)) {
            (_, Some(nu8)) => Self::At(nu8),
            (crate::network::SlipstreamNetwork::Standard(_), None) => Self::Never,
            (crate::network::SlipstreamNetwork::Custom { .. }, None) => Self::Unknown,
        }
    }
}

/// The height through which a post-quantum history request starting at `range_start` can be
/// completed with no server call, if any. No post-quantum transparent output can exist before
/// NU8, so history before `nu8` is empty, and on a network that never activates NU8 all of it
/// is, through `tip`.
///
/// A custom network's NU8 height is unknown ([`Nu8Activation::Unknown`]):
/// `SlipstreamNetwork::Custom` reports none as a placeholder, so none of its history is completed
/// locally. Completing it would record it as checked for good, even once Slipstream learns the
/// chain's NU8 height.
fn completes_locally(
    range_start: BlockHeight,
    nu8: Nu8Activation,
    tip: BlockHeight,
) -> Option<BlockHeight> {
    match nu8 {
        Nu8Activation::Never => Some(tip),
        // `range_start < nu8`, so `nu8` is at least 1 and `nu8 - 1` does not saturate.
        Nu8Activation::At(nu8) if range_start < nu8 => Some(nu8 - 1),
        Nu8Activation::At(_) | Nu8Activation::Unknown => None,
    }
}

/// What enhancement does with a post-quantum history request starting at `range_start`, on a
/// network whose NU8 activation is `nu8`, at chain tip `tip`, when that does not depend on the
/// server's support; `None` when it does ([`pq_history_action`]).
fn pq_history_action_without_server(
    range_start: BlockHeight,
    nu8: Nu8Activation,
    tip: BlockHeight,
) -> Option<PqHistoryAction> {
    match (completes_locally(range_start, nu8, tip), nu8) {
        (Some(through), _) => Some(PqHistoryAction::CompleteLocallyThrough(through)),
        (None, Nu8Activation::Unknown) => {
            Some(PqHistoryAction::Skip(PqSkipReason::Nu8HeightUnknown))
        }
        (None, Nu8Activation::At(_) | Nu8Activation::Never) => None,
    }
}

/// What enhancement does with a post-quantum history request starting at `range_start`, on a
/// network whose NU8 activation is `nu8`, at chain tip `tip`, against a server with `support`.
fn pq_history_action(
    range_start: BlockHeight,
    nu8: Nu8Activation,
    tip: BlockHeight,
    support: PqTransparentSupport,
) -> PqHistoryAction {
    match (
        pq_history_action_without_server(range_start, nu8, tip),
        support,
    ) {
        (Some(action), _) => action,
        (None, PqTransparentSupport::Supported) => PqHistoryAction::Fetch,
        (None, PqTransparentSupport::Unsupported) => {
            PqHistoryAction::Skip(PqSkipReason::ServerUnsupported)
        }
    }
}

/// Whether a fetch is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FetchTiming {
    Due,
    /// The request asks to be served later; a later pass serves it.
    Deferred,
}

/// Whether a fetch whose request asks to be served at `request_at` is due at `now`: a request
/// without a time is due at once.
fn fetch_timing(request_at: Option<SystemTime>, now: SystemTime) -> FetchTiming {
    match request_at {
        Some(request_at) if request_at > now => FetchTiming::Deferred,
        Some(_) | None => FetchTiming::Due,
    }
}

/// The key under which a skipped post-quantum history request is counted once per sync pass.
fn pq_skip_key(tia: &TransactionsInvolvingAddress) -> String {
    format!("{:?}:pq", tia.address())
}

/// The counted, deduplicated skip of a post-quantum history request that cannot be served, for
/// `reason`. Nothing is recorded in the wallet, so it issues the request again.
fn skip_pq_history(
    tia: &TransactionsInvolvingAddress,
    reason: PqSkipReason,
    stats: &mut EnhanceStats,
    skipped_keys: &mut HashSet<String>,
) {
    if skipped_keys.insert(pq_skip_key(tia)) {
        match reason {
            PqSkipReason::ServerUnsupported => warn!(
                "TransactionsInvolvingAddress for a post-quantum P2SH receiver — skipping (the \
                 server does not support post-quantum transparent history)"
            ),
            PqSkipReason::Nu8HeightUnknown => warn!(
                "TransactionsInvolvingAddress for a post-quantum P2SH receiver — skipping (NU8's \
                 height on this custom network is unknown)"
            ),
        }
        stats.skipped += 1;
    } else {
        debug!("TransactionsInvolvingAddress post-quantum skip (duplicate, already counted)");
    }
}

/// Records the history of `request`'s post-quantum receiver as checked through `through`, with
/// no server call ([`PqHistoryAction::CompleteLocallyThrough`]).
///
/// The wallet accepts a notification only for the last height of the request it names, so it
/// is given the request rebuilt to end right after `through`: same receiver, start, request
/// time and filters.
fn complete_pq_history_locally(
    session: &mut WalletSession,
    request: &TransactionsInvolvingAddress,
    through: BlockHeight,
) -> Result<(), SlipstreamError> {
    // UPSTREAM(lrz): the wallet issues post-quantum history requests from the birthday even before NU8 activation; it should start them at NU8, and this local completion then goes away.
    let end = u32::from(through)
        .checked_add(1)
        .map(BlockHeight::from_u32)
        .ok_or_else(|| {
            SlipstreamError::Wallet(format!(
                "post-quantum history completed through {through}: no height follows it"
            ))
        })?;
    let TransactionDataRequest::TransactionsInvolvingAddress(completed) =
        TransactionDataRequest::transactions_involving_address(
            request.address(),
            request.block_range_start(),
            Some(end),
            request.request_at(),
            request.tx_status_filter().clone(),
            request.output_status_filter().clone(),
        )
    else {
        // `transactions_involving_address` builds no other variant.
        return Err(SlipstreamError::Wallet(
            "post-quantum history completion built no address request".into(),
        ));
    };
    session
        .db_mut()
        .notify_address_checked(completed, through)
        .map_err(|e| SlipstreamError::wallet("notify_address_checked (post-quantum, local)", &e))?;
    debug!(
        start = u32::from(request.block_range_start()),
        through = u32::from(through),
        "post-quantum history completed locally"
    );
    Ok(())
}

/// Where a fetched transaction sits in the chain: mined transactions in increasing height,
/// then unmined ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Placement {
    Mined(BlockHeight),
    Unmined,
}

impl Placement {
    fn of(mined_height: Option<BlockHeight>) -> Self {
        mined_height.map_or(Self::Unmined, Self::Mined)
    }

    fn mined_height(self) -> Option<BlockHeight> {
        match self {
            Self::Mined(height) => Some(height),
            Self::Unmined => None,
        }
    }
}

/// A fetched transaction `tx`, with what [`in_storage_order`] needs to know of it.
struct FetchedTx<T> {
    placement: Placement,
    txid: TxId,
    /// The transactions whose outputs it spends.
    spends: Vec<TxId>,
    tx: T,
}

impl FetchedTx<Transaction> {
    fn new(mined_height: Option<BlockHeight>, tx: Transaction) -> Self {
        let spends = tx
            .transparent_bundle()
            .map(|bundle| {
                bundle
                    .prevouts()
                    .map(|prevout| TxId::from_bytes(*prevout.hash()))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            placement: Placement::of(mined_height),
            txid: tx.txid(),
            spends,
            tx,
        }
    }
}

/// `fetched` in the order librustzcash requires for storing post-quantum history: increasing
/// mined height, unmined transactions last, and within one block each transaction after the
/// transactions of `fetched` whose outputs it spends. Otherwise the order is kept.
///
/// A server chooses its reply, so this runs in O((n + s) log(n + s)) time for `n` transactions
/// spending `s` outputs in all, whatever their order (see [`block_in_storage_order`]).
fn in_storage_order<T>(mut fetched: Vec<FetchedTx<T>>) -> Vec<FetchedTx<T>> {
    // Stable: within one placement the order received is kept.
    fetched.sort_by_key(|fetched| fetched.placement);
    let mut ordered = Vec::with_capacity(fetched.len());
    let mut rest = fetched.into_iter().peekable();
    while let Some(first) = rest.next() {
        let placement = first.placement;
        let mut block = vec![first];
        while let Some(next) = rest.next_if(|fetched| fetched.placement == placement) {
            block.push(next);
        }
        ordered.extend(block_in_storage_order(block));
    }
    ordered
}

/// The transactions of one block (one placement) with each after the transactions of `block`
/// whose outputs it spends, by Kahn's algorithm. Of the transactions whose funding is already
/// placed, the one received first goes next, so a block that needs no reordering keeps its
/// order. Transactions in a spend cycle, which chain data cannot hold, follow in the order
/// received.
fn block_in_storage_order<T>(block: Vec<FetchedTx<T>>) -> Vec<FetchedTx<T>> {
    // The first position of each txid in `block`.
    let mut position: HashMap<TxId, usize> = HashMap::with_capacity(block.len());
    for (index, fetched) in block.iter().enumerate() {
        position.entry(fetched.txid).or_insert(index);
    }
    // For each transaction, the positions of the transactions of `block` it funds, and the
    // number of transactions of `block` funding it that are not placed yet (each counted once).
    let mut funded: Vec<Vec<usize>> = vec![Vec::new(); block.len()];
    let mut unplaced_funding: Vec<usize> = Vec::with_capacity(block.len());
    for (index, fetched) in block.iter().enumerate() {
        let mut funding: Vec<usize> = fetched
            .spends
            .iter()
            .filter_map(|spent| position.get(spent).copied())
            .filter(|funder| *funder != index)
            .collect();
        funding.sort_unstable();
        funding.dedup();
        for funder in &funding {
            if let Some(spenders) = funded.get_mut(*funder) {
                spenders.push(index);
            }
        }
        unplaced_funding.push(funding.len());
    }

    let mut ready: BTreeSet<usize> = unplaced_funding
        .iter()
        .enumerate()
        .filter(|(_, unplaced)| **unplaced == 0)
        .map(|(index, _)| index)
        .collect();
    let mut slots: Vec<Option<FetchedTx<T>>> = block.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(slots.len());
    while let Some(index) = ready.pop_first() {
        if let Some(fetched) = slots.get_mut(index).and_then(Option::take) {
            ordered.push(fetched);
        }
        for spender in funded.get(index).map(Vec::as_slice).unwrap_or_default() {
            if let Some(unplaced) = unplaced_funding.get_mut(*spender) {
                *unplaced = unplaced.saturating_sub(1);
                if *unplaced == 0 {
                    ready.insert(*spender);
                }
            }
        }
    }
    // What is left is in a spend cycle: it follows in the order received.
    ordered.extend(slots.into_iter().flatten());
    ordered
}

/// Skip guards 1-3 of [`apply_address_request`] for one `TransactionsInvolvingAddress` request
/// for a P2PKH or P2SH receiver, encoded as `address`: `Ok(None)` when the request is skipped
/// (recorded in `skipped_keys` / `stats`), otherwise the effective end-exclusive range end to
/// serve it with. A post-quantum P2SH receiver's request is served by [`pq_history_action`]
/// instead.
///
/// `skipped_keys` — the per-run dedupe set shared across all rounds.  When a skip guard
/// fires, the skip key (`address:range_start-range_end` or `address:open-no-tip`) is inserted.
/// If the key is already present (same request re-issued in a later round), the duplicate
/// is silently counted without re-emitting a `warn!` or incrementing `stats.skipped`.
fn address_request_range_end(
    session: &mut WalletSession,
    address: &str,
    tia: &TransactionsInvolvingAddress,
    stats: &mut EnhanceStats,
    skipped_keys: &mut HashSet<String>,
) -> Result<Option<BlockHeight>, SlipstreamError> {
    // Guard 1 (T8.5): clamp an open-ended range to the wallet's current chain tip instead
    // of skipping it. An open range (None) means "unbounded above" (data_api.rs:1131-1135);
    // the completest answer lightwalletd can give now is through the tip — so we clamp via
    // effective_range_end and service the request as a closed range. Only skip if there is
    // genuinely no scanned tip yet (cannot happen after preflight; handled defensively so
    // an unbounded request never reaches upstream). Privacy: the clamped request sends the
    // SAME address string to GetTaddressTxids as any closed-range request already does — no
    // new transparent-address leakage surface (book ch.15).
    let block_range_end = match tia.block_range_end() {
        Some(h) => h,
        None => match session
            .db_mut()
            .chain_height()
            .map_err(|e| SlipstreamError::wallet("chain_height for open-range clamp", &e))?
        {
            Some(tip) => effective_range_end(None, tip),
            None => {
                let key = format!("{address}:open-no-tip");
                if skipped_keys.insert(key) {
                    warn!(
                        address = %address,
                        "TransactionsInvolvingAddress open range with no scanned chain tip — skipping"
                    );
                    stats.skipped += 1;
                } else {
                    debug!(
                        address = %address,
                        "TransactionsInvolvingAddress open-no-tip skip (duplicate, already counted)"
                    );
                }
                return Ok(None);
            }
        },
    };

    // Guard 2: requestAt set (privacy-decorrelated scheduling not implemented).
    if tia.request_at().is_some() {
        let key = format!(
            "{}:{}-{}:request_at",
            address,
            u64::from(tia.block_range_start()),
            u64::from(block_range_end)
        );
        if skipped_keys.insert(key) {
            warn!(
                address = %address,
                "TransactionsInvolvingAddress has requestAt set — skipping (unsupported)"
            );
            stats.skipped += 1;
        } else {
            debug!(
                address = %address,
                "TransactionsInvolvingAddress requestAt skip (duplicate, already counted)"
            );
        }
        return Ok(None);
    }

    // Guard 3: unspent-only output filter (not implemented).
    if tia.output_status_filter() == &OutputStatusFilter::Unspent {
        let key = format!(
            "{}:{}-{}:unspent",
            address,
            u64::from(tia.block_range_start()),
            u64::from(block_range_end)
        );
        if skipped_keys.insert(key) {
            stats.skipped += 1;
        } else {
            debug!(
                address = %address,
                "TransactionsInvolvingAddress unspent-filter skip (duplicate, already counted)"
            );
        }
        return Ok(None);
    }

    Ok(Some(block_range_end))
}

/// The `GetTaddressTxids` filter for `address` over `[start, end)`.
///
/// Mirrors `BlockEnhancer.swift:124-171`: the range is `[start, end - 1]` inclusive, because
/// lightwalletd's `GetTaddressTxids` takes a closed range while `end` is exclusive per the
/// `TransactionsInvolvingAddress` contract.
fn address_filter(
    address: String,
    start: BlockHeight,
    end: BlockHeight,
) -> TransparentAddressBlockFilter {
    TransparentAddressBlockFilter {
        address,
        range: Some(BlockRange {
            start: Some(BlockId {
                height: u64::from(start),
                hash: vec![],
            }),
            end: Some(BlockId {
                height: u64::from(end).saturating_sub(1),
                hash: vec![],
            }),
            pool_types: vec![],
        }),
    }
}

/// Handle one `TransactionsInvolvingAddress` request.
///
/// Mirrors `BlockEnhancer.swift:124-171` skip-guards and streaming logic:
/// 1. Open-ended `block_range_end` (None) → clamp to `chain_height + 1` (T8.5); only
///    skipped if there is no scanned chain tip yet (cannot happen after preflight).
/// 2. `request_at` set → skip + warn (timed/decorrelated fetches not supported yet).
/// 3. `output_status_filter == Unspent` → skip silently (not supported yet).
/// 4. Otherwise: stream `GetTaddressTxids` over `[block_range_start, block_range_end - 1]`
///    and apply `decrypt_and_store_transaction` for each returned tx, honoring
///    `tx_status_filter` (Mined-only / Mempool-only skip per Swift lines 160-163). A
///    post-quantum receiver's reply must stay within `pq_limits` ([`PqReplyLimits`]), and its
///    transactions are stored in [`in_storage_order`]. A post-quantum reply over the count
///    limit for a window of more than one block is dropped unread and the first half of the
///    window is asked for instead, again and again until a reply fits; a reply over a byte
///    limit fails with [`SlipstreamError::MisbehavingServer`].
/// 5. On success: call `notify_address_checked` with `end - 1`, where `end` is the end of the
///    window the reply that fit covers (`block_range_end`, or less when the window was split,
///    in which case the request is narrowed to match), so the wallet advances its check
///    watermark through that window and asks for the rest next. A failed stream or store
///    returns before it.
///
/// The skip guards (1-3) run in [`address_request_range_end`], before the caller opens a
/// connection; this function serves a request that passed them (4-5) with the address
/// they encoded. A post-quantum receiver's request comes here only when
/// [`pq_history_action`] says to fetch it, with its lookup address (`GetTaddressTxids` is
/// librustzcash's documented alias of `GetTaddressTransactions`).
#[allow(clippy::too_many_arguments)] // the request, its encoded address, range end and limits
async fn apply_address_request(
    session: &mut WalletSession,
    client: &mut LwdClient,
    network: &crate::network::SlipstreamNetwork,
    tia: TransactionsInvolvingAddress,
    address: String,
    block_range_end: BlockHeight,
    pq_limits: PqReplyLimits,
    stats: &mut EnhanceStats,
    progress: Option<&Progress>,
) -> Result<(), SlipstreamError> {
    let start = tia.block_range_start();
    let raw_txs;
    let mut tia = tia;
    let mut block_range_end = block_range_end;
    match tia.address() {
        TransparentReceiver::PqP2sh(_) => {
            // A reply over the count limit splits the window: nothing of it is kept, and the
            // first half is asked for. Each pass of the loop halves a window of more than one
            // block, so it ends after at most 7 requests for a window of 121 blocks.
            let mut window_end = block_range_end;
            let fetched = loop {
                let blocks = u32::from(window_end).saturating_sub(u32::from(start));
                let budget = pq_limits.for_window(blocks);
                let mut received = PqReplyReceived::default();
                let result = grpc::get_taddress_txids_checked(
                    client,
                    address_filter(address.clone(), start, window_end),
                    progress,
                    |raw| received.take(raw, budget),
                )
                .await;
                if result.is_err()
                    && received.overflow == Some(PqReplyOverflow::Transactions)
                    && blocks > 1
                {
                    let piece = std::cmp::max(1, blocks / 2);
                    // `piece < blocks`, so the sum is below `window_end` and cannot overflow.
                    window_end = start + piece;
                    debug!(
                        blocks,
                        piece, "post-quantum history window over the transaction limit, splitting"
                    );
                    continue;
                }
                break result;
            };
            raw_txs = fetched;
            if window_end != block_range_end {
                // The wallet records the request that was asked, so it is rebuilt with the
                // narrower end, with the other fields as the wallet issued them.
                let narrowed = TransactionDataRequest::transactions_involving_address(
                    tia.address(),
                    start,
                    Some(window_end),
                    tia.request_at(),
                    tia.tx_status_filter().clone(),
                    tia.output_status_filter().clone(),
                );
                let TransactionDataRequest::TransactionsInvolvingAddress(narrowed) = narrowed
                else {
                    return Err(SlipstreamError::Wallet(
                        "narrowed address request is not an address request".into(),
                    ));
                };
                tia = narrowed;
                block_range_end = window_end;
            }
        }
        TransparentReceiver::Legacy(_) => {
            raw_txs = grpc::get_taddress_txids(
                client,
                address_filter(address, start, block_range_end),
                progress,
            )
            .await;
        }
    }
    let raw_txs = raw_txs.map_err(|e| {
        if e.counts_as_unreachable() {
            SlipstreamError::Wallet(format!("get_taddress_txids: {e}"))
        } else {
            e
        }
    })?;
    if let Some(p) = progress {
        p.touch(); // liveness: the address-history answer is forward progress
    }

    let tx_status_filter = tia.tx_status_filter().clone();

    let mut fetched = Vec::with_capacity(raw_txs.len());
    // By value: each raw transaction is dropped once parsed, so the raw and the parsed reply are
    // not both held in full.
    for raw in raw_txs {
        // Mined-height rule (same as txid fetches above).
        let mined_height: Option<BlockHeight> =
            if raw.height > 0 && raw.height <= u64::from(u32::MAX) {
                Some(BlockHeight::from_u32(raw.height as u32))
            } else {
                None
            };

        // tx_status_filter skip logic (BlockEnhancer.swift:160-163):
        // - Mined filter but tx is in mempool (mined_height == None) → skip
        // - Mempool filter but tx is mined (mined_height == Some) → skip
        match &tx_status_filter {
            TransactionStatusFilter::Mined if mined_height.is_none() => continue,
            TransactionStatusFilter::Mempool if mined_height.is_some() => continue,
            _ => {}
        }

        // Placeholder branch id — harmless, see `apply_txid_fetch`.
        let tx = Transaction::read(&raw.data[..], zcash_protocol::consensus::BranchId::Sapling)
            .map_err(|e| SlipstreamError::Wallet(format!("tx parse (taddr): {e}")))?;
        fetched.push(FetchedTx::new(mined_height, tx));
    }
    // librustzcash's `TransactionsInvolvingAddress` contract: post-quantum history is stored in
    // increasing height, funding transactions before their spends in the same block.
    let fetched = match tia.address() {
        TransparentReceiver::PqP2sh(_) => in_storage_order(fetched),
        TransparentReceiver::Legacy(_) => fetched,
    };

    for FetchedTx { placement, tx, .. } in fetched {
        decrypt_and_store_transaction(network, session.db_mut(), &tx, placement.mined_height())
            .map_err(|e| SlipstreamError::wallet("decrypt_and_store (taddr)", &e))?;
        stats.txs_stored += 1;
        if let Some(p) = progress {
            p.add_enhanced(1);
            p.bump_tx_set_version(); // [E-4] a wallet tx was stored/updated
        }
    }

    // Notify the wallet backend that the address check has completed.
    // as_of_height = block_range_end - 1 per the TransactionDataRequest contract.
    let as_of = BlockHeight::from_u32(
        u32::try_from(u64::from(block_range_end).saturating_sub(1)).unwrap_or(u32::MAX),
    );
    session
        .db_mut()
        .notify_address_checked(tia, as_of)
        .map_err(|e| SlipstreamError::wallet("notify_address_checked", &e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use prost::Message as _;
    use zcash_address::unified::{PqP2shReceiver, PqScheme};
    use zcash_keys::keys::transparent::pq::PqKeyIndex;

    use super::*;

    #[test]
    fn enhance_stats_default_is_zero() {
        let s = EnhanceStats::default();
        assert_eq!(s.requests, 0);
        assert_eq!(s.txs_stored, 0);
        assert_eq!(s.statuses_set, 0);
        assert_eq!(s.skipped, 0);
    }

    /// The dedupe-key logic used inside `apply_address_request` must count the SAME
    /// (address, range) skip key only once across multiple rounds.  This test validates
    /// the `HashSet::insert` contract: the first insert returns `true` (new key →
    /// increment skipped), subsequent inserts return `false` (duplicate → silent).
    #[test]
    fn skip_dedupe_counts_unique_keys_only() {
        let mut skipped_keys: HashSet<String> = HashSet::new();
        let mut skipped_count: u64 = 0;

        // Simulate the same open-range address being re-skipped across 3 rounds.
        let addr = "t1abc123";
        let key = format!("{addr}:open");

        for _ in 0..3 {
            if skipped_keys.insert(key.clone()) {
                skipped_count += 1;
            }
        }
        // Must be counted exactly once regardless of how many rounds re-emit it.
        assert_eq!(
            skipped_count, 1,
            "duplicate open-range skip must count as 1 unique skip"
        );
        assert_eq!(skipped_keys.len(), 1);

        // A different address produces a distinct key → additional unique skip.
        let key2 = "t1xyz456:open".to_string();
        if skipped_keys.insert(key2) {
            skipped_count += 1;
        }
        assert_eq!(
            skipped_count, 2,
            "distinct address must count as a separate skip"
        );

        // Range-keyed skip (requestAt guard): same address+range across 2 rounds.
        let key3 = format!("{addr}:663150-663200:request_at");
        for _ in 0..2 {
            if skipped_keys.insert(key3.clone()) {
                skipped_count += 1;
            }
        }
        assert_eq!(
            skipped_count, 3,
            "requestAt skip must be counted once per unique address+range"
        );
    }

    /// T8.5 — open-ended TransactionsInvolvingAddress ranges clamp to the wallet's current
    /// chain height (end-EXCLUSIVE per data_api.rs:1131-1135: "mined at heights LESS than
    /// this height"); closed ranges pass through untouched.
    #[test]
    fn effective_range_end_clamps_open_ranges_to_tip() {
        use zcash_protocol::consensus::BlockHeight;
        let tip = BlockHeight::from_u32(3_375_000);
        // Closed range passes through untouched.
        assert_eq!(
            effective_range_end(Some(BlockHeight::from_u32(100)), tip),
            BlockHeight::from_u32(100)
        );
        // Open range → tip + 1 (end-exclusive ⇒ includes the tip block).
        assert_eq!(
            effective_range_end(None, tip),
            BlockHeight::from_u32(3_375_001)
        );
    }

    // ── Connecting only when a request needs the server ──────────────────────

    /// A connection for tests without a lightwalletd: it counts its connect attempts in
    /// `connects` and fails every one.
    fn no_server(
        connects: &std::cell::Cell<u32>,
    ) -> LazyConnection<
        TrackedConnection,
        impl FnMut() -> std::future::Ready<Result<TrackedConnection, SlipstreamError>> + '_,
    > {
        LazyConnection::new(move || {
            connects.set(connects.get() + 1);
            std::future::ready(Err(SlipstreamError::Transport(
                "no server in this test".into(),
            )))
        })
    }

    /// A mainnet wallet in `dir` with no accounts and no chain tip.
    fn fresh_wallet(dir: &tempfile::TempDir) -> WalletSession {
        WalletSession::open(
            zcash_protocol::consensus::Network::MainNetwork,
            &dir.path().join("data.db"),
        )
        .expect("open")
    }

    /// With no transaction data requests, the run returns at once and never opens its
    /// connection.
    #[tokio::test]
    async fn no_requests_open_no_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = fresh_wallet(&dir);
        let connects = std::cell::Cell::new(0u32);
        let stats = run_enhancement_lazily(
            &mut session,
            &mut no_server(&connects),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
        )
        .await
        .expect("nothing to enhance is not an error");
        assert_eq!(stats.requests, 0);
        assert_eq!(connects.get(), 0, "no requests, no connection");
    }

    /// Every account with a transparent receiver is due checks of its ephemeral
    /// addresses, which the run skips without asking the server (see
    /// `apply_address_request`). A wallet whose only requests are those — a quiet wallet
    /// on a follow pass — opens no connection.
    #[tokio::test]
    async fn skipped_address_checks_open_no_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = fresh_wallet(&dir);
        let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(
            &session.network,
            crate::wallet_session::TEST_UFVK,
        )
        .expect("decode TEST_UFVK");
        let birthday = zcash_client_backend::proto::service::TreeState {
            network: "main".into(),
            height: 663_149,
            hash: "0".repeat(64),
            time: 1,
            ..Default::default()
        };
        session.import_account(&ufvk, birthday).expect("import");
        session.update_chain_tip(663_200).expect("chain tip");
        let requests = session
            .db_mut()
            .transaction_data_requests()
            .expect("requests");
        assert!(
            !requests.is_empty(),
            "the account's ephemeral addresses are due a check"
        );
        assert!(
            requests.iter().all(|request| matches!(
                request,
                TransactionDataRequest::TransactionsInvolvingAddress(_)
            )),
            "only address checks: {requests:?}"
        );

        let connects = std::cell::Cell::new(0u32);
        let stats = run_enhancement_lazily(
            &mut session,
            &mut no_server(&connects),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
        )
        .await
        .expect("skipping is not an error");
        assert_eq!(
            stats.skipped,
            requests.len() as u64,
            "every request was skipped"
        );
        assert_eq!(connects.get(), 0, "skipped requests open no connection");
    }

    /// A request only the server can answer opens the connection, and a failed connect
    /// fails the run, as the up-front connect it replaces did.
    #[tokio::test]
    async fn a_request_for_the_server_opens_the_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = fresh_wallet(&dir);
        session.update_chain_tip(663_200).expect("chain tip");
        // Queue an enhancement of one transaction (query type 1), as a scan does for each
        // transaction it finds.
        rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .execute(
                "INSERT INTO tx_retrieval_queue (txid, query_type) VALUES (?1, 1)",
                rusqlite::params![&[7u8; 32][..]],
            )
            .expect("queue an enhancement");
        let requests = session
            .db_mut()
            .transaction_data_requests()
            .expect("requests");
        assert!(
            matches!(
                requests.as_slice(),
                [TransactionDataRequest::Enhancement(_)]
            ),
            "one enhancement: {requests:?}"
        );

        let connects = std::cell::Cell::new(0u32);
        let err = run_enhancement_lazily(
            &mut session,
            &mut no_server(&connects),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
        )
        .await
        .expect_err("the connect fails");
        assert!(
            matches!(err, SlipstreamError::Transport(_)),
            "the connect error surfaces: {err}"
        );
        assert_eq!(connects.get(), 1, "the enhancement needed the server");
    }

    // ── Post-quantum transparent history ─────────────────────────────────────

    /// A support source for tests: answers `support` without a connection and counts the
    /// times it was asked.
    struct Advertises {
        support: PqTransparentSupport,
        asked: u32,
    }

    impl Advertises {
        fn new(support: PqTransparentSupport) -> Self {
            Self { support, asked: 0 }
        }
    }

    impl<C> PqSupportSource<C> for Advertises {
        async fn pq_transparent_support(
            &mut self,
            _connection: &mut C,
        ) -> Result<PqTransparentSupport, SlipstreamError> {
            self.asked += 1;
            Ok(self.support)
        }
    }

    /// A clock that always reads the time it was made with.
    struct StoppedClock(SystemTime);

    impl Clock for StoppedClock {
        fn now(&self) -> SystemTime {
            self.0
        }
    }

    /// NU8's activation height on mainnet, the network of the test wallets.
    fn mainnet_nu8() -> BlockHeight {
        crate::network::SlipstreamNetwork::MAIN
            .activation_height(NetworkUpgrade::Nu8)
            .expect("mainnet has an NU8 height")
    }

    /// A mainnet wallet in `dir` with one account born at `birthday`, a post-quantum P2SH
    /// receiver provisioned at key index 0, and its chain tip at `tip`.
    fn pq_wallet(
        dir: &tempfile::TempDir,
        birthday: BlockHeight,
        tip: BlockHeight,
    ) -> WalletSession {
        pq_wallet_on(dir, crate::network::SlipstreamNetwork::MAIN, birthday, tip)
    }

    /// [`pq_wallet`], on `network`, which uses mainnet's encodings.
    fn pq_wallet_on(
        dir: &tempfile::TempDir,
        network: crate::network::SlipstreamNetwork,
        birthday: BlockHeight,
        tip: BlockHeight,
    ) -> WalletSession {
        let mut session = WalletSession::open(network, &dir.path().join("data.db")).expect("open");
        let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(
            &session.network,
            crate::wallet_session::TEST_UFVK,
        )
        .expect("decode TEST_UFVK");
        let birthday_state = zcash_client_backend::proto::service::TreeState {
            network: "main".into(),
            // The birthday is the block after the tree state's.
            height: u64::from(birthday) - 1,
            hash: "0".repeat(64),
            time: 1,
            ..Default::default()
        };
        session
            .import_account(&ufvk, birthday_state)
            .expect("import");
        session.update_chain_tip(u64::from(tip)).expect("chain tip");
        let account = *session
            .db_mut()
            .get_account_ids()
            .expect("accounts")
            .first()
            .expect("the imported account");
        session
            .db_mut()
            .store_pq_p2sh_receivers(
                account,
                PqKeyIndex::from_u32(0).expect("in range"),
                &[PqP2shReceiver::from_parts(PqScheme::BONSAI, [3u8; 32])],
            )
            .expect("provision a receiver");
        session
    }

    /// The post-quantum history request the wallet issues, if any.
    fn pq_request(session: &mut WalletSession) -> Option<TransactionsInvolvingAddress> {
        session
            .db_mut()
            .transaction_data_requests()
            .expect("requests")
            .into_iter()
            .find_map(|request| match request {
                TransactionDataRequest::TransactionsInvolvingAddress(tia)
                    if tia.address().pq_p2sh().is_some() =>
                {
                    Some(tia)
                }
                _ => None,
            })
    }

    /// One enhancement pass over a server that cannot be reached, with the server's support
    /// answered by `support` and the clock reading `now`.
    async fn pass_without_server(
        session: &mut WalletSession,
        connects: &std::cell::Cell<u32>,
        support: &mut Advertises,
        now: SystemTime,
    ) -> EnhanceStats {
        run_enhancement_pass(
            session,
            &mut no_server(connects),
            support,
            &StoppedClock(now),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
        )
        .await
        .expect("the pass needs no server")
    }

    #[test]
    fn pq_history_action_follows_the_upgrade_and_the_server() {
        let nu8 = BlockHeight::from_u32(1_000);
        let at_nu8 = Nu8Activation::At(nu8);
        let tip = BlockHeight::from_u32(1_100);
        let before = BlockHeight::from_u32(900);
        let last_before = BlockHeight::from_u32(999);

        assert_eq!(
            completes_locally(before, Nu8Activation::Never, tip),
            Some(tip)
        );
        assert_eq!(completes_locally(before, at_nu8, tip), Some(last_before));
        assert_eq!(completes_locally(nu8, at_nu8, tip), None);
        assert_eq!(completes_locally(before, Nu8Activation::Unknown, tip), None);

        for support in [
            PqTransparentSupport::Supported,
            PqTransparentSupport::Unsupported,
        ] {
            assert_eq!(
                pq_history_action(nu8, Nu8Activation::Never, tip, support),
                PqHistoryAction::CompleteLocallyThrough(tip),
                "no NU8 on the network: {support:?}"
            );
            assert_eq!(
                pq_history_action(before, at_nu8, tip, support),
                PqHistoryAction::CompleteLocallyThrough(last_before),
                "start before NU8: {support:?}"
            );
            assert_eq!(
                pq_history_action(before, Nu8Activation::Unknown, tip, support),
                PqHistoryAction::Skip(PqSkipReason::Nu8HeightUnknown),
                "NU8 height unknown: {support:?}"
            );
        }
        assert_eq!(
            pq_history_action(nu8, at_nu8, tip, PqTransparentSupport::Supported),
            PqHistoryAction::Fetch
        );
        assert_eq!(
            pq_history_action(nu8, at_nu8, tip, PqTransparentSupport::Unsupported),
            PqHistoryAction::Skip(PqSkipReason::ServerUnsupported)
        );

        // Only a request whose action depends on the server's support gets it asked.
        assert_eq!(pq_history_action_without_server(nu8, at_nu8, tip), None);
        assert_eq!(
            pq_history_action_without_server(before, Nu8Activation::Unknown, tip),
            Some(PqHistoryAction::Skip(PqSkipReason::Nu8HeightUnknown))
        );
        assert_eq!(
            Nu8Activation::of(&crate::network::SlipstreamNetwork::MAIN),
            Nu8Activation::At(mainnet_nu8())
        );
        assert_eq!(
            Nu8Activation::of(&crate::network::SlipstreamNetwork::Custom {
                constants: zcash_protocol::consensus::NetworkType::Main,
                heights: crate::network::CustomActivations::all_from_genesis(),
            }),
            Nu8Activation::Unknown
        );
    }

    /// A fetch waits for its request time; a request without one is due at once.
    #[test]
    fn a_fetch_is_due_at_its_request_time() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let second = Duration::from_secs(1);
        assert_eq!(fetch_timing(None, now), FetchTiming::Due);
        assert_eq!(fetch_timing(Some(now - second), now), FetchTiming::Due);
        assert_eq!(fetch_timing(Some(now), now), FetchTiming::Due);
        assert_eq!(fetch_timing(Some(now + second), now), FetchTiming::Deferred);
    }

    /// Transaction fetches and legacy address checks keep their three rounds; a round that
    /// served post-quantum history lets the loop go on, up to the post-quantum round limit.
    #[test]
    fn rounds_with_post_quantum_history_extend_the_pass() {
        assert_eq!(round_scope(0), RoundScope::AllRequests);
        assert_eq!(round_scope(2), RoundScope::AllRequests);
        assert_eq!(round_scope(3), RoundScope::PqHistoryOnly);

        assert_eq!(next_round(1, 0, RoundServed::Nothing), NextRound::Stop);
        assert_eq!(next_round(2, 0, RoundServed::OtherRequests), NextRound::Run);
        assert_eq!(
            next_round(3, 0, RoundServed::OtherRequests),
            NextRound::Stop
        );
        assert_eq!(next_round(3, 1, RoundServed::PqHistory), NextRound::Run);
        assert_eq!(
            next_round(
                70,
                PQ_HISTORY_MAX_ROUNDS_PER_PASS - 1,
                RoundServed::PqHistory
            ),
            NextRound::Run
        );
        assert_eq!(
            next_round(70, PQ_HISTORY_MAX_ROUNDS_PER_PASS, RoundServed::PqHistory),
            NextRound::Stop
        );
    }

    /// One pass serves up to 500 rounds of post-quantum history (as Android does), not 64.
    #[test]
    fn a_pass_serves_up_to_500_post_quantum_history_rounds() {
        assert_eq!(next_round(70, 64, RoundServed::PqHistory), NextRound::Run);
        assert_eq!(next_round(600, 499, RoundServed::PqHistory), NextRound::Run);
        assert_eq!(
            next_round(600, 500, RoundServed::PqHistory),
            NextRound::Stop
        );
        assert_eq!(
            next_round(600, 499, RoundServed::OtherRequests),
            NextRound::Stop
        );
    }

    /// Within one block, a transaction is stored after the transactions of the batch it
    /// spends from; blocks are stored in increasing height, unmined transactions last.
    #[test]
    fn storage_order_puts_funding_before_spends() {
        let txid = |byte: u8| zcash_primitives::transaction::TxId::from_bytes([byte; 32]);
        let mined = |height: u32| Placement::Mined(BlockHeight::from_u32(height));
        let fetched = |placement: Placement, id: u8, spends: &[u8]| FetchedTx {
            placement,
            txid: txid(id),
            spends: spends.iter().copied().map(txid).collect(),
            tx: id,
        };
        let batch = vec![
            fetched(Placement::Unmined, 5, &[4]),
            fetched(mined(20), 4, &[3]),
            fetched(mined(10), 3, &[2]),
            fetched(mined(10), 2, &[1]),
            // Funded from outside the batch.
            fetched(mined(10), 1, &[9]),
        ];
        let order: Vec<u8> = in_storage_order(batch)
            .into_iter()
            .map(|fetched| fetched.tx)
            .collect();
        assert_eq!(order, [1, 2, 3, 4, 5]);
    }

    /// A server picks the order of its reply. A long spend chain at one height, listed
    /// spender first, is ordered funding first in time linear in its length (a quadratic or
    /// cubic search would take hours here).
    #[test]
    fn storage_order_handles_a_long_spender_first_chain() {
        const CHAIN: u32 = 20_000;
        let txid = |link: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&link.to_le_bytes());
            zcash_primitives::transaction::TxId::from_bytes(bytes)
        };
        let height = Placement::Mined(BlockHeight::from_u32(10));
        // Link `n` spends link `n - 1`; link 0 is funded from outside the batch.
        let batch: Vec<FetchedTx<u32>> = (0..CHAIN)
            .rev()
            .map(|link| FetchedTx {
                placement: height,
                txid: txid(link),
                spends: vec![txid(link.wrapping_sub(1))],
                tx: link,
            })
            .collect();
        let order: Vec<u32> = in_storage_order(batch)
            .into_iter()
            .map(|fetched| fetched.tx)
            .collect();
        assert_eq!(order, (0..CHAIN).collect::<Vec<_>>());
    }

    /// Transactions in a spend cycle, which chain data cannot hold, follow the rest of their
    /// block in the order received; nothing is dropped.
    #[test]
    fn storage_order_keeps_a_spend_cycle_in_order() {
        let txid = |byte: u8| zcash_primitives::transaction::TxId::from_bytes([byte; 32]);
        let height = Placement::Mined(BlockHeight::from_u32(10));
        let fetched = |id: u8, spends: &[u8]| FetchedTx {
            placement: height,
            txid: txid(id),
            spends: spends.iter().copied().map(txid).collect(),
            tx: id,
        };
        let batch = vec![fetched(1, &[2]), fetched(2, &[1]), fetched(3, &[])];
        let order: Vec<u8> = in_storage_order(batch)
            .into_iter()
            .map(|fetched| fetched.tx)
            .collect();
        assert_eq!(order, [3, 1, 2]);
    }

    /// A server-streaming gRPC reply carrying `messages`, then status OK.
    fn stream_reply(messages: &[Vec<u8>]) -> http::Response<tonic::body::Body> {
        let mut data = Vec::new();
        for message in messages {
            let length = u32::try_from(message.len()).expect("a small message");
            data.push(0u8);
            data.extend_from_slice(&length.to_be_bytes());
            data.extend_from_slice(message);
        }
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let frames = futures_util::stream::iter([
            Ok::<_, std::convert::Infallible>(http_body::Frame::data(bytes::Bytes::from(data))),
            Ok(http_body::Frame::trailers(trailers)),
        ]);
        let mut response = http::Response::new(tonic::body::Body::new(
            http_body_util::StreamBody::new(frames),
        ));
        response.headers_mut().insert(
            "content-type",
            http::HeaderValue::from_static("application/grpc"),
        );
        response
    }

    /// The reply of a server that answers with one transaction of zero bytes for each of
    /// `sizes`, of that many bytes, for `request`.
    fn reply_of(
        request: &TransactionsInvolvingAddress,
        sizes: &[usize],
    ) -> http::Response<tonic::body::Body> {
        let messages: Vec<Vec<u8>> = sizes
            .iter()
            .map(|&size| {
                RawTransaction {
                    data: vec![0u8; size],
                    height: u64::from(request.block_range_start()),
                }
                .encode_to_vec()
            })
            .collect();
        stream_reply(&messages)
    }

    /// Fetches `request`, under `limits`, from a server that answers with `replies` in turn,
    /// and returns the outcome with the paths of the requests the server saw.
    async fn fetch_replies(
        session: &mut WalletSession,
        request: &TransactionsInvolvingAddress,
        replies: Vec<http::Response<tonic::body::Body>>,
        limits: PqReplyLimits,
    ) -> (
        Result<(), SlipstreamError>,
        grpc::SeenPaths,
        Vec<(u64, u64)>,
    ) {
        let network = crate::network::SlipstreamNetwork::MAIN;
        let (transport, seen, bodies) = grpc::fixture_transport_requests(replies, false).await;
        let outcome = apply_address_request(
            session,
            &mut LwdClient::new(transport),
            &network,
            request.clone(),
            request.lookup_address(&network).encode(),
            request
                .block_range_end()
                .expect("a post-quantum request is closed"),
            limits,
            &mut EnhanceStats::default(),
            None,
        )
        .await;
        // The inclusive start and end heights each request asked for.
        let asked = bodies
            .lock()
            .expect("the fixture's record")
            .iter()
            .map(|body| {
                let range = TransparentAddressBlockFilter::decode(&body[..])
                    .expect("a filter")
                    .range
                    .expect("a range");
                (
                    range.start.expect("a start").height,
                    range.end.expect("an end").height,
                )
            })
            .collect();
        (outcome, seen, asked)
    }

    /// Fetches `request`, under `limits`, from a server that answers with one transaction of
    /// zero bytes for each of `sizes`, of that many bytes.
    async fn fetch_from_a_server_of(
        session: &mut WalletSession,
        request: &TransactionsInvolvingAddress,
        sizes: &[usize],
        limits: PqReplyLimits,
    ) -> SlipstreamError {
        fetch_replies(session, request, vec![reply_of(request, sizes)], limits)
            .await
            .0
            .expect_err("empty transactions do not parse")
    }

    /// A post-quantum history reply over the count limit for a window of several blocks is
    /// dropped as soon as the transaction past the limit arrives, and the first half of the
    /// window is asked for instead. The half that fits is stored and recorded: the wallet's next
    /// request starts where the half ended.
    #[tokio::test]
    async fn a_busy_window_is_asked_again_in_halves_and_the_piece_that_fits_is_recorded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let request = pq_request(&mut session).expect("the receiver's history is due");

        let (outcome, seen, asked) = fetch_replies(
            &mut session,
            &request,
            vec![
                reply_of(&request, &vec![0; PQ_HISTORY_MAX_TXS_PER_REQUEST + 1]),
                stream_reply(&[]),
            ],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        outcome.expect("the half that fits is stored");
        assert_eq!(
            *seen.lock().expect("the fixture's record"),
            [GET_TADDRESS_TXIDS, GET_TADDRESS_TXIDS]
        );
        // The window is 91 blocks, so the first half is 45.
        let first = u64::from(nu8 + 10);
        assert_eq!(
            asked,
            [(first, first + 90), (first, first + 44)],
            "the window, then its first 45 blocks"
        );
        assert_eq!(
            pq_request(&mut session).map(|next| next.block_range_start()),
            Some(request.block_range_start() + 45),
            "the half was recorded"
        );
    }

    /// A window that keeps overflowing is halved down to one block, whose reply is read in full
    /// (here it fails later, on its first empty transaction): the request fails, nothing is
    /// recorded.
    #[tokio::test]
    async fn a_busy_window_halves_down_to_one_block() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 13);
        let request = pq_request(&mut session).expect("the receiver's history is due");
        let busy = || reply_of(&request, &vec![0; PQ_HISTORY_MAX_TXS_PER_REQUEST + 1]);

        // 4 blocks, then 2, then 1.
        let (outcome, seen, asked) = fetch_replies(
            &mut session,
            &request,
            vec![busy(), busy(), busy()],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        let error = outcome.expect_err("empty transactions do not parse");
        assert!(
            matches!(error, SlipstreamError::Wallet(_)),
            "the one block was read in full: {error}"
        );
        assert_eq!(seen.lock().expect("the fixture's record").len(), 3);
        let first = u64::from(nu8 + 10);
        assert_eq!(
            asked,
            [(first, first + 3), (first, first + 1), (first, first)],
            "the windows shrink from 4 blocks to 2 to 1"
        );
        assert_eq!(
            pq_request(&mut session).as_ref(),
            Some(&request),
            "nothing was notified"
        );
    }

    /// A one-block window has no transaction limit: a payer can put any number of transactions
    /// in one block, so the reply is read in full.
    #[tokio::test]
    async fn a_packed_single_block_is_read_in_full() {
        let dir = tempfile::tempdir().expect("tempdir");
        let block = mainnet_nu8() + 10;
        let mut session = pq_wallet(&dir, block, block);
        let request = pq_request(&mut session).expect("the receiver's history is due");

        let error = fetch_from_a_server_of(
            &mut session,
            &request,
            &vec![0; PQ_HISTORY_MAX_TXS_PER_REQUEST + 1],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        assert!(
            matches!(error, SlipstreamError::Wallet(_)),
            "the reply is read and parsed: {error}"
        );
    }

    /// A one-block window holds one block of transactions: a reply of more bytes fails the
    /// request, and nothing is notified.
    #[tokio::test]
    async fn a_one_block_reply_over_its_byte_budget_fails_without_notify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let block = mainnet_nu8() + 10;
        let mut session = pq_wallet(&dir, block, block);
        let request = pq_request(&mut session).expect("the receiver's history is due");

        let error = fetch_from_a_server_of(
            &mut session,
            &request,
            &[1_000_001, 1_000_000],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        assert!(
            matches!(error, SlipstreamError::MisbehavingServer),
            "over one block of bytes: {error}"
        );
        assert_eq!(
            pq_request(&mut session).as_ref(),
            Some(&request),
            "nothing was notified"
        );
    }

    /// The request path of `GetTaddressTxids`, which serves an address's history.
    const GET_TADDRESS_TXIDS: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTaddressTxids";

    /// A server that supports post-quantum transparent history is sent the request in
    /// `GetTaddressTxids`. Once its reply (here empty) is stored, the wallet records the window
    /// as checked through its last height: its next request starts where this one ended.
    #[tokio::test]
    async fn a_supported_server_serves_post_quantum_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let request = pq_request(&mut session).expect("the receiver's history is due");
        let end = request
            .block_range_end()
            .expect("a post-quantum request is closed");

        let (transport, seen) = grpc::fixture_transport(stream_reply(&[]), false).await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        let mut support = Advertises::new(PqTransparentSupport::Supported);
        run_enhancement_pass(
            &mut session,
            &mut connection,
            &mut support,
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
        )
        .await
        .expect("the server serves the history");

        assert_eq!(support.asked, 1, "the server's support was asked");
        assert_eq!(
            seen.lock().expect("the fixture's record").as_deref(),
            Some(GET_TADDRESS_TXIDS),
            "the history was fetched"
        );
        let next = pq_request(&mut session);
        assert!(
            next.as_ref()
                .is_none_or(|following| following.block_range_start() == end),
            "the window was recorded as checked: {next:?}"
        );
        session
            .update_chain_tip(u64::from(nu8) + 200)
            .expect("chain tip");
        let next = pq_request(&mut session).expect("the history after the window is due");
        assert_eq!(next.block_range_start(), end);
    }

    /// The runs of one sync pass share its server's answer: a server that answered `Supported`
    /// is not asked again by the pass's later runs, which still fetch.
    #[tokio::test]
    async fn a_supported_answer_holds_for_the_sync_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let server = Endpoint {
            host: "lightwalletd.invalid".into(),
            port: 9067,
            tls: true,
        };
        let mut answers = PqSupportAnswer::default();
        let mut skipped_keys = HashSet::new();
        let mut support = Advertises::new(PqTransparentSupport::Supported);
        let mut fetched = Vec::new();
        // Each run serves the one window of history the chain tip has made due.
        for tip in [nu8 + 100, nu8 + 200] {
            session.update_chain_tip(u64::from(tip)).expect("chain tip");
            let (transport, seen) = grpc::fixture_transport(stream_reply(&[]), false).await;
            let mut connection = LazyConnection::new(move || {
                std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
            });
            run_enhancement_pass(
                &mut session,
                &mut connection,
                &mut support,
                &StoppedClock(SystemTime::now()),
                crate::network::SlipstreamNetwork::MAIN,
                None,
                &mut skipped_keys,
                answers.for_server(&server),
                None,
            )
            .await
            .expect("the server serves the history");
            fetched.push(seen.lock().expect("the fixture's record").clone());
        }
        assert_eq!(support.asked, 1, "only the first run asks");
        assert_eq!(
            fetched,
            [
                Some(GET_TADDRESS_TXIDS.to_owned()),
                Some(GET_TADDRESS_TXIDS.to_owned())
            ],
            "both runs fetch"
        );
    }

    /// An answer holds for the server it came from: a pass that moves to another server asks
    /// that one.
    #[test]
    fn a_support_answer_holds_for_its_server_only() {
        let server = |host: &str| Endpoint {
            host: host.into(),
            port: 9067,
            tls: true,
        };
        let mut answers = PqSupportAnswer::default();
        assert_eq!(*answers.for_server(&server("a")), None, "not asked yet");
        *answers.for_server(&server("a")) = Some(PqTransparentSupport::Supported);
        assert_eq!(
            *answers.for_server(&server("a")),
            Some(PqTransparentSupport::Supported)
        );
        assert_eq!(
            *answers.for_server(&server("b")),
            None,
            "another server is asked again"
        );
        assert_eq!(
            *answers.for_server(&server("a")),
            None,
            "so is the first, once the pass has moved away from it"
        );
    }

    /// On a custom network Slipstream does not know NU8's height (its activation heights have no
    /// NU8 field yet), so it cannot tell which history may hold post-quantum outputs. The request
    /// is skipped and counted: the server is not asked and the wallet records nothing.
    #[tokio::test]
    async fn a_custom_network_skips_without_notify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let network = crate::network::SlipstreamNetwork::Custom {
            constants: zcash_protocol::consensus::NetworkType::Main,
            heights: crate::network::CustomActivations::all_from_genesis(),
        };
        let mut session = pq_wallet_on(
            &dir,
            network,
            BlockHeight::from_u32(1_000),
            BlockHeight::from_u32(1_100),
        );
        let request = pq_request(&mut session).expect("the receiver's history is due");

        let connects = std::cell::Cell::new(0u32);
        let mut support = Advertises::new(PqTransparentSupport::Supported);
        let mut skipped_keys = HashSet::new();
        run_enhancement_pass(
            &mut session,
            &mut no_server(&connects),
            &mut support,
            &StoppedClock(SystemTime::now()),
            network,
            None,
            &mut skipped_keys,
            &mut None,
            None,
        )
        .await
        .expect("the pass needs no server");

        assert!(
            skipped_keys.contains(&pq_skip_key(&request)),
            "the skip is counted"
        );
        assert_eq!(support.asked, 0, "the server's support was not asked");
        assert_eq!(connects.get(), 0, "no connection was opened");
        assert_eq!(
            pq_request(&mut session).as_ref(),
            Some(&request),
            "nothing was recorded"
        );
    }

    /// A post-quantum history reply with a transaction larger than any block can hold fails the
    /// request as soon as that transaction arrives, and nothing is notified. A transaction of the
    /// largest size allowed is read (and here fails later, as it does not parse).
    #[tokio::test]
    async fn an_oversized_post_quantum_transaction_fails_without_notify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let request = pq_request(&mut session).expect("the receiver's history is due");
        assert_eq!(PQ_HISTORY_REPLY_LIMITS.transaction_bytes, 2_000_000);

        let over = fetch_from_a_server_of(
            &mut session,
            &request,
            &[MAX_BLOCK_BYTES + 1],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        assert!(
            matches!(over, SlipstreamError::MisbehavingServer),
            "over the size of a block: {over}"
        );
        assert_eq!(
            pq_request(&mut session).as_ref(),
            Some(&request),
            "nothing was notified"
        );

        let at = fetch_from_a_server_of(
            &mut session,
            &request,
            &[MAX_BLOCK_BYTES],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        assert!(
            matches!(at, SlipstreamError::Wallet(_)),
            "at the size of a block the transaction is read and parsed: {at}"
        );
    }

    /// The limits of a window: a window of one block has no count limit, and the byte total is
    /// one block of bytes for each block of the window.
    #[test]
    fn a_window_budget_scales_with_its_blocks() {
        assert_eq!(PQ_HISTORY_REPLY_LIMITS.bytes_per_block, 2_000_000);
        let window = PQ_HISTORY_REPLY_LIMITS.for_window(121);
        assert_eq!(window.total_bytes, 242_000_000);
        assert_eq!(window.transactions, PqWindowTransactions::AtMost(12_100));
        let block = PQ_HISTORY_REPLY_LIMITS.for_window(1);
        assert_eq!(block.total_bytes, 2_000_000);
        assert_eq!(block.transactions, PqWindowTransactions::BoundedByBytes);
        // No window, however large, panics.
        let _ = PQ_HISTORY_REPLY_LIMITS.for_window(u32::MAX);
        let _ = PQ_HISTORY_REPLY_LIMITS.for_window(0);
    }

    /// Every transaction is charged at least `PQ_HISTORY_MIN_TRANSACTION_BYTES`, empty or not;
    /// a longer one is charged its length.
    #[test]
    fn an_empty_transaction_is_charged_the_minimum() {
        let raw = |size: usize| RawTransaction {
            data: vec![0; size],
            height: 1,
        };
        let budget = PqReplyLimits {
            bytes_per_block: 40,
            ..PQ_HISTORY_REPLY_LIMITS
        }
        .for_window(1);
        let mut received = PqReplyReceived::default();
        assert!(received.take(raw(0), budget).is_ok());
        assert_eq!(received.bytes, 20);
        assert!(received.take(raw(0), budget).is_ok());
        assert_eq!(received.bytes, 40);
        assert!(received.take(raw(0), budget).is_err());
        assert_eq!(received.overflow, Some(PqReplyOverflow::Bytes));

        let mut received = PqReplyReceived::default();
        assert!(received.take(raw(30), budget).is_ok());
        assert_eq!(
            received.bytes, 30,
            "a longer transaction is charged its length"
        );
    }

    /// A one-block window has no count limit, but each transaction is charged at least 20
    /// bytes, so a reply of empty transactions is cut off at one block of bytes divided by 20:
    /// 100,000. At that count the reply is read in full (and here fails later, on parsing); one
    /// more fails the request, and nothing is notified.
    #[tokio::test]
    async fn a_one_block_reply_of_empty_transactions_is_capped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let block = mainnet_nu8() + 10;
        let mut session = pq_wallet(&dir, block, block);
        let request = pq_request(&mut session).expect("the receiver's history is due");
        let most = MAX_BLOCK_BYTES / PQ_HISTORY_MIN_TRANSACTION_BYTES;
        assert_eq!(most, 100_000);

        let over = fetch_from_a_server_of(
            &mut session,
            &request,
            &vec![0; most + 1],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        assert!(
            matches!(over, SlipstreamError::MisbehavingServer),
            "over the cap: {over}"
        );
        assert_eq!(
            pq_request(&mut session).as_ref(),
            Some(&request),
            "nothing was notified"
        );

        let at = fetch_from_a_server_of(
            &mut session,
            &request,
            &vec![0; most],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        assert!(
            matches!(at, SlipstreamError::Wallet(_)),
            "at the cap the reply is read and parsed: {at}"
        );
    }

    /// A post-quantum history reply whose transactions together go past the byte budget fails
    /// the request as soon as the transaction past it arrives, and nothing is notified. A reply
    /// at the budget is read in full (and here fails later, on its first transaction). The test
    /// uses a small budget per block: the window is 91 blocks, `nu8 + 10` through `nu8 + 100`.
    #[tokio::test]
    async fn an_over_budget_post_quantum_reply_fails_without_notify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let request = pq_request(&mut session).expect("the receiver's history is due");
        let limits = PqReplyLimits {
            bytes_per_block: 30,
            ..PQ_HISTORY_REPLY_LIMITS
        };

        // 91 blocks of 30 bytes hold 2,730 bytes.
        let over = fetch_from_a_server_of(&mut session, &request, &[1_000; 3], limits).await;
        assert!(
            matches!(over, SlipstreamError::MisbehavingServer),
            "over the budget: {over}"
        );
        assert_eq!(
            pq_request(&mut session).as_ref(),
            Some(&request),
            "nothing was notified"
        );

        let at = fetch_from_a_server_of(&mut session, &request, &[910; 3], limits).await;
        assert!(
            matches!(at, SlipstreamError::Wallet(_)),
            "at the budget the reply is read and parsed: {at}"
        );
    }

    /// History before NU8 cannot hold a post-quantum output, so the whole of it is recorded
    /// as checked in one step, with no server: the wallet's next request starts at NU8.
    /// librustzcash accepts the completion request built from the issued one.
    #[tokio::test]
    async fn pre_upgrade_history_is_completed_in_one_step() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let birthday = nu8 - 20_000;
        let mut session = pq_wallet(&dir, birthday, nu8 - 1);
        let first = pq_request(&mut session).expect("the receiver's history is due");
        assert_eq!(first.block_range_start(), birthday);
        assert!(
            first.block_range_end().is_some_and(|end| end < nu8),
            "one request covers one window: {first:?}"
        );

        let connects = std::cell::Cell::new(0u32);
        let mut support = Advertises::new(PqTransparentSupport::Supported);
        pass_without_server(&mut session, &connects, &mut support, SystemTime::now()).await;
        assert_eq!(connects.get(), 0, "no connection was opened");
        assert_eq!(support.asked, 0, "the server's support was not asked");

        // The wallet requests history up to its chain tip only; past NU8 it asks for the rest.
        session
            .update_chain_tip(u64::from(nu8) + 100)
            .expect("chain tip");
        let next = pq_request(&mut session).expect("the history from NU8 is due");
        assert_eq!(next.block_range_start(), nu8);
    }

    /// A server without post-quantum transparent support gets no request and the wallet
    /// records nothing: the request is issued again, unchanged, on the next pass. Each pass
    /// asks the support once.
    #[tokio::test]
    async fn unsupported_server_skips_without_notify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let request = pq_request(&mut session).expect("the receiver's history is due");
        assert_eq!(request.block_range_start(), nu8 + 10);

        let connects = std::cell::Cell::new(0u32);
        for pass in 1..=2 {
            let mut support = Advertises::new(PqTransparentSupport::Unsupported);
            let stats =
                pass_without_server(&mut session, &connects, &mut support, SystemTime::now()).await;
            assert_eq!(support.asked, 1, "pass {pass} asks once");
            assert!(stats.skipped >= 1, "pass {pass} counts the skip");
            assert_eq!(
                pq_request(&mut session).as_ref(),
                Some(&request),
                "pass {pass} leaves the request unchanged"
            );
        }
        assert_eq!(connects.get(), 0, "the support double opens no connection");
    }

    /// Later enhancement runs of the same sync pass (they share its skip keys) do not ask a
    /// server that already answered `Unsupported`: asking would only open a connection, and
    /// the skip is already counted.
    #[tokio::test]
    async fn an_unsupported_answer_holds_for_the_sync_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let connects = std::cell::Cell::new(0u32);
        let mut skipped_keys = HashSet::new();
        let mut asked = Vec::new();
        let mut skipped = Vec::new();
        for _ in 0..2 {
            let mut support = Advertises::new(PqTransparentSupport::Unsupported);
            let stats = run_enhancement_pass(
                &mut session,
                &mut no_server(&connects),
                &mut support,
                &StoppedClock(SystemTime::now()),
                crate::network::SlipstreamNetwork::MAIN,
                None,
                &mut skipped_keys,
                &mut None,
                None,
            )
            .await
            .expect("the runs need no server");
            asked.push(support.asked);
            skipped.push(stats.skipped);
        }
        assert_eq!(asked, [1, 0], "only the first run asks");
        assert!(skipped[0] >= 1, "the first run counts the skip");
        assert_eq!(skipped[1], 0, "the second run counts nothing again");
        assert_eq!(connects.get(), 0);
    }

    /// A post-quantum fetch whose request time lies ahead is deferred: the server is not
    /// asked and nothing is counted. Once the time comes, it is served.
    #[tokio::test]
    async fn a_post_quantum_fetch_waits_for_its_request_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        let receiver = pq_request(&mut session)
            .expect("the receiver's history is due")
            .address();
        let at = session
            .db_mut()
            .schedule_next_check(&receiver, 3_600)
            .expect("schedules")
            .expect("the wallet tracks the receiver");
        assert_eq!(
            pq_request(&mut session).and_then(|request| request.request_at()),
            Some(at)
        );

        let connects = std::cell::Cell::new(0u32);
        let mut support = Advertises::new(PqTransparentSupport::Unsupported);
        let early = pass_without_server(
            &mut session,
            &connects,
            &mut support,
            at - Duration::from_secs(1),
        )
        .await;
        assert_eq!(support.asked, 0, "a deferred fetch asks nothing");

        let due = pass_without_server(&mut session, &connects, &mut support, at).await;
        assert_eq!(support.asked, 1, "a due fetch asks the support");
        assert_eq!(
            due.skipped,
            early.skipped + 1,
            "the deferral was not counted; the unsupported skip is"
        );
    }
}
