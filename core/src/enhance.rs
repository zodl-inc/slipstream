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
//! explicit cap ([`ENHANCE_FETCH_CONCURRENCY`] by default) on the concurrent GetTransaction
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
//! - `TransactionsInvolvingAddress` — see `fetch_address_history`; several skip-guards per Swift oracle.
//!   The requests of one round are grouped first (`plan_address_groups`), so that one address
//!   and range is asked once, and the requests of one address go over one connection.
//!   A post-quantum P2SH receiver's request is served by `pq_history_action`: it is fetched
//!   from a server that advertises post-quantum transparent support and skipped otherwise.
//!   librustzcash starts such a request no earlier than NU8 and issues none on a network
//!   without an NU8 height, so no history before NU8 reaches enhancement.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use futures_util::StreamExt;
use tracing::{debug, info, warn};
use transparent::{address::TransparentAddress, bundle::OutPoint};
use zcash_client_backend::data_api::{
    OutputLockStore, OutputStatusFilter, TransactionDataRequest, TransactionStatus,
    TransactionStatusFilter, TransactionsInvolvingAddress, WalletRead, WalletWrite,
    error::LockError, wallet::decrypt_and_store_transaction,
};
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, RawTransaction, TransparentAddressBlockFilter,
};
use zcash_client_backend::util::{Clock, SystemClock};
use zcash_client_backend::wallet::LockOwner;
use zcash_keys::address::TransparentReceiver;
use zcash_keys::encoding::AddressCodec;
use zcash_primitives::transaction::{Transaction, TxId};
use zcash_protocol::consensus::{BlockHeight, NU7_DEFAULT_TX_EXPIRY_DELTA};
use zcash_protocol::constants::MAX_BLOCK_BYTES;

use crate::{
    config::Endpoint,
    connector::{
        ConnPurpose, ConnectionUse, LazyConnection, PoolLease, TorConn,
        connect_via_tracked as connect_via,
    },
    error::SlipstreamError,
    events::Progress,
    grpc::{self, LwdClient, PqTransparentSupport, TrackedConnection},
    ohttp::OhttpNetworks,
    wallet_session::{LockedOutput, WalletSession},
};

/// Where the transaction fetches of a run get their connections with Tor on.
#[derive(Clone)]
enum TxConnections {
    /// An isolated connection, on a circuit of its own, for every fetch.
    PerFetch {
        networks: Arc<OhttpNetworks>,
        tor: TorConn,
        endpoint: Endpoint,
    },
    /// One of the `size` isolated connections of the Tor client's pool
    /// ([`TorConn::connect_from_tx_pool`]), picked at random for every fetch.
    Pool {
        networks: Arc<OhttpNetworks>,
        tor: TorConn,
        endpoint: Endpoint,
        size: usize,
        /// Replace a connection whose fetches stay slow (`EngineConfig::tor_fetch_health`).
        health: bool,
    },
    /// A pool over fixture servers.
    #[cfg(test)]
    Fixture(tests::FixtureTxPool),
}

/// The connection of one transaction fetch.
enum TxLease {
    /// Opened for this fetch alone.
    Own(TrackedConnection),
    /// From the pool.
    Pooled(PoolLease),
}

impl TxLease {
    fn connection(&self) -> &TrackedConnection {
        match self {
            Self::Own(connection) => connection,
            Self::Pooled(lease) => &lease.connection,
        }
    }

    /// What the fetch cost the pool, if it used it.
    fn pool_use(&self) -> PoolUse {
        match self {
            Self::Own(_) => PoolUse::default(),
            Self::Pooled(lease) if lease.reused => PoolUse {
                hits: 1,
                ..PoolUse::default()
            },
            Self::Pooled(_) => PoolUse {
                connects: 1,
                ..PoolUse::default()
            },
        }
    }
}

/// How the fetches of one transaction used the pool: `hits` went over a connection an earlier
/// fetch had opened, `connects` opened one.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct PoolUse {
    hits: u64,
    connects: u64,
    /// Connections the pool replaced because their fetches stayed slow.
    rotations: u64,
}

impl TxConnections {
    /// The connections for the transaction fetches of a run to `endpoint` over `tor`: the pool
    /// of `pool_size` connections when one is asked for and the endpoint is an OHTTP gateway,
    /// else a connection per fetch.
    ///
    /// Behind a gateway the relay sees which circuit a request came over but not the request,
    /// and the gateway sees the request but not the circuit. A server reached directly over Tor
    /// sees both, and would learn which transactions share a circuit: its fetches keep a circuit
    /// each.
    fn over_tor(
        networks: &Arc<OhttpNetworks>,
        tor: &TorConn,
        endpoint: &Endpoint,
        pool_size: Option<usize>,
        health: bool,
    ) -> Self {
        let (networks, tor, endpoint) = (Arc::clone(networks), tor.clone(), endpoint.clone());
        match pooled_size(&networks, &endpoint, pool_size) {
            Some(size) => Self::Pool {
                networks,
                tor,
                endpoint,
                size,
                health,
            },
            None => Self::PerFetch {
                networks,
                tor,
                endpoint,
            },
        }
    }

    /// The connection for one fetch. A stuck circuit is cut after 10 s per attempt
    /// (`EngineConfig::TOR_ISOLATED_CONNECT_TIMEOUT`), like an address request's.
    async fn lease(&self) -> Result<TxLease, SlipstreamError> {
        match self {
            Self::PerFetch {
                networks,
                tor,
                endpoint,
            } => tor
                .connect_isolated_for_request(networks, endpoint)
                .await
                .map(TxLease::Own),
            Self::Pool {
                networks,
                tor,
                endpoint,
                size,
                ..
            } => tor
                .connect_from_tx_pool(networks, endpoint, *size)
                .await
                .map(TxLease::Pooled),
            #[cfg(test)]
            Self::Fixture(pool) => pool.lease().await.map(TxLease::Pooled),
        }
    }

    /// Drops the pool connection of `lease` after the fetch on it failed, so that the pool
    /// replaces it. A connection of the fetch's own is dropped with it.
    async fn forget(&self, lease: &TxLease) {
        let TxLease::Pooled(lease) = lease else {
            return;
        };
        match self {
            Self::PerFetch { .. } => {}
            Self::Pool { tor, endpoint, .. } => {
                tor.forget_tx_pool_connection(endpoint, lease).await;
            }
            #[cfg(test)]
            Self::Fixture(pool) => pool.forget(lease).await,
        }
    }

    /// Tells the pool that a fetch on the connection of `lease` was answered after
    /// `elapsed`; whether the pool replaced the connection as slow.
    async fn report(&self, lease: &TxLease, elapsed: Duration) -> bool {
        let TxLease::Pooled(lease) = lease else {
            return false;
        };
        match self {
            Self::Pool {
                tor,
                endpoint,
                health: true,
                ..
            } => tor.report_tx_pool_fetch(endpoint, lease, elapsed).await,
            Self::PerFetch { .. } | Self::Pool { .. } => false,
            #[cfg(test)]
            Self::Fixture(pool) => pool.report(lease, elapsed).await,
        }
    }

    /// Runs `call` in the OHTTP scope of the endpoint, as a call over Tor.
    async fn scoped<T>(&self, call: impl std::future::Future<Output = T>) -> T {
        match self {
            Self::PerFetch {
                networks, endpoint, ..
            }
            | Self::Pool {
                networks, endpoint, ..
            } => grpc::with_ohttp_endpoint(networks, endpoint, true, call).await,
            #[cfg(test)]
            Self::Fixture(_) => call.await,
        }
    }
}

/// The size of the pool the transaction fetches to `endpoint` share over Tor, or `None` when
/// each gets a circuit of its own: when no pool is asked for (`pool_size`), or when the
/// endpoint is not an OHTTP gateway of `networks`.
pub(crate) fn pooled_size(
    networks: &OhttpNetworks,
    endpoint: &Endpoint,
    pool_size: Option<usize>,
) -> Option<usize> {
    pool_size.filter(|_| crate::ohttp::relay_for(networks, &endpoint.host).is_some())
}

/// What the transaction fetches of a run need with Tor on: their connections, and the permits
/// that bound how many fetches are in flight at once.
type Isolation = (TxConnections, Arc<tokio::sync::Semaphore>);

/// The answer to one txid fetch: the txid, whether it was an enhancement, the result.
type FetchResult = (
    zcash_primitives::transaction::TxId,
    bool,
    Result<Option<zcash_client_backend::proto::service::RawTransaction>, SlipstreamError>,
);
type FetchFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = (FetchResult, PoolUse)> + Send>>;

/// One `GetTransaction`: over a clone of `client` (Tor off), or over a connection of
/// `isolate` (Tor on: one of the pool, or one of its own), as many at a time as `isolate` has
/// permits. A pool connection the fetch failed on is dropped from the pool.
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
                ((txid, want_enhance, raw), PoolUse::default())
            })
        }
        Some((connections, permits)) => {
            let (connections, permits) = (connections.clone(), Arc::clone(permits));
            Box::pin(async move {
                let mut pool_use = PoolUse::default();
                let raw = async {
                    let _permit = permits.acquire_owned().await.map_err(|e| {
                        SlipstreamError::Transport(format!("isolated fetch permits: {e}"))
                    })?;
                    let lease = connections.lease().await?;
                    pool_use = lease.pool_use();
                    let asked = Instant::now();
                    let raw = connections
                        .scoped(lease.connection().call(async |client| {
                            grpc::get_transaction(client, *txid.as_ref()).await
                        }))
                        .await;
                    if raw.is_err() {
                        connections.forget(&lease).await;
                    } else if connections.report(&lease, asked.elapsed()).await {
                        pool_use.rotations = 1;
                    }
                    raw
                }
                .await;
                ((txid, want_enhance, raw), pool_use)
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
) -> TxidFetch {
    let started = Instant::now();
    let mut attempt = 0;
    let mut pool = PoolUse::default();
    loop {
        let ((_, _, result), pool_use) =
            fetch_transaction(client.clone(), isolate, txid, want_enhance).await;
        pool.hits += pool_use.hits;
        pool.connects += pool_use.connects;
        pool.rotations += pool_use.rotations;
        match result {
            Ok(raw) => {
                return TxidFetch {
                    result: (txid, want_enhance, Ok(raw)),
                    elapsed: started.elapsed(),
                    retries: attempt,
                    pool,
                };
            }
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
                return TxidFetch {
                    result: (txid, want_enhance, Err(e)),
                    elapsed: started.elapsed(),
                    retries: attempt,
                    pool,
                };
            }
        }
    }
}

/// One txid fetch as [`fetch_with_retry`] ran it.
struct TxidFetch {
    result: FetchResult,
    /// From the first attempt to the answer, connects, retries and their backoff included.
    elapsed: Duration,
    /// Attempts after the first.
    retries: u32,
    /// How its attempts used the pool.
    pool: PoolUse,
}

/// How long the requests of one kind took: how many were timed, their total, and the shortest
/// and the longest.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Latency {
    count: u64,
    total: Duration,
    /// Meaningful only while `count` is not 0.
    min: Duration,
    max: Duration,
}

impl Latency {
    fn record(&mut self, elapsed: Duration) {
        self.merge(&Latency {
            count: 1,
            total: elapsed,
            min: elapsed,
            max: elapsed,
        });
    }

    /// How many requests were timed.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The time they took together.
    pub fn total(&self) -> Duration {
        self.total
    }

    /// The shortest, or `None` when nothing was timed.
    pub fn shortest(&self) -> Option<Duration> {
        (self.count > 0).then_some(self.min)
    }

    /// The longest, or `None` when nothing was timed.
    pub fn longest(&self) -> Option<Duration> {
        (self.count > 0).then_some(self.max)
    }

    /// Adds the requests timed in `other`.
    pub fn merge(&mut self, other: &Latency) {
        if other.count == 0 {
            return;
        }
        self.min = if self.count == 0 {
            other.min
        } else {
            self.min.min(other.min)
        };
        self.max = self.max.max(other.max);
        self.total += other.total;
        self.count += other.count;
    }

    /// The mean, or zero when nothing was timed.
    pub fn mean(&self) -> Duration {
        match u32::try_from(self.count) {
            Ok(count) if count > 0 => self.total / count,
            _ => Duration::ZERO,
        }
    }
}

/// `n=<count> min=<ms> avg=<ms> max=<ms>`, for the log.
impl std::fmt::Display for Latency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "n={} min={} avg={} max={}",
            self.count,
            self.min.as_millis(),
            self.mean().as_millis(),
            self.max.as_millis()
        )
    }
}

/// How an enhancement run serves the wallet's requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnhanceOptions {
    /// Ask for the history of an address from the start of its spend search through the chain
    /// tip in one request (`EngineConfig::spend_search_range`), instead of the window the wallet
    /// asked for.
    pub(crate) wide_spend_search: bool,
    /// With Tor on and an OHTTP gateway: the transaction fetches share a pool of this many
    /// isolated connections (`EngineConfig::tor_tx_fetch_circuits`). `None`: a circuit each.
    pub(crate) tx_pool_size: Option<usize>,
    /// Replace a pool connection whose fetches stay slow (`EngineConfig::tor_fetch_health`).
    pub(crate) tx_pool_health: bool,
    /// Transaction fetches in flight at once (`EngineConfig::enhance_fetch_concurrency`).
    pub(crate) fetch_concurrency: usize,
    /// Leave the `Enhancement` requests that only complete what is displayed for a later run
    /// (`EngineConfig::defer_display_enhancement`): see [`DeferralGate`].
    pub(crate) defer_display: bool,
    /// Lock the transparent outputs the run stores with an unknown spend status until they are
    /// verified ([`lock_unverified_outputs`]): for the runs after a pass was reported complete.
    pub(crate) lock_unverified_outputs: bool,
    /// A run of the deferred enhancement is a slice, so that the session can let a new block
    /// through between slices: its limits. `None`: a run of a sync pass, with none.
    pub(crate) slice: Option<SliceLimits>,
}

/// The limits of one slice of the deferred enhancement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SliceLimits {
    /// Most `Enhancement` requests the run fetches, over all its rounds. Once they are spent,
    /// the run's later rounds serve what those fetches made the wallet ask for (the spend
    /// searches of the outputs they stored, status requests) and leave the other queued
    /// `Enhancement` requests for the next slice.
    pub(crate) max_enhancements: usize,
    /// Transaction fetches in a row that fail all their retries before the run ends with the
    /// last failure, so that a server that cannot be reached ends the slice instead of being
    /// tried for every queued transaction.
    pub(crate) max_failures_in_a_row: usize,
}

/// [`SliceLimits::max_failures_in_a_row`] of the deferred enhancement: each failed fetch has
/// made `1 + MAX_TXID_RETRIES` attempts, so 4 in a row are 16 failed attempts with none
/// answered in between.
pub(crate) const DEFERRED_MAX_TXID_FAILURES_IN_A_ROW: usize = 4;

impl EnhanceOptions {
    /// Every request served during the run, window by window, a circuit per transaction fetch:
    /// the behaviour without any of the options.
    pub(crate) const PLAIN: Self = Self {
        wide_spend_search: false,
        tx_pool_size: None,
        tx_pool_health: false,
        fetch_concurrency: ENHANCE_FETCH_CONCURRENCY,
        defer_display: false,
        lock_unverified_outputs: false,
        slice: None,
    };

    /// The options of the enhancement runs of a sync pass under `config`, with Tor on or off.
    pub(crate) fn for_pass(config: &crate::config::EngineConfig, tor_on: bool) -> Self {
        Self {
            wide_spend_search: config.wide_spend_search_enabled(tor_on),
            tx_pool_size: config.tor_tx_fetch_pool_size(),
            tx_pool_health: config.tor_fetch_health,
            fetch_concurrency: config.enhance_fetch_concurrency,
            defer_display: config.defer_display_enhancement_enabled(tor_on),
            lock_unverified_outputs: false,
            slice: None,
        }
    }

    /// The options of one slice of the deferred enhancement after a pass: as
    /// [`Self::for_pass`], but nothing is deferred, the run fetches the details of `max_txids`
    /// transactions at most ([`SliceLimits`]), and a transparent output it finds is locked
    /// until its spend status is known.
    pub(crate) fn for_deferred(
        config: &crate::config::EngineConfig,
        tor_on: bool,
        max_txids: usize,
    ) -> Self {
        Self {
            defer_display: false,
            lock_unverified_outputs: true,
            slice: Some(SliceLimits {
                max_enhancements: max_txids,
                max_failures_in_a_row: DEFERRED_MAX_TXID_FAILURES_IN_A_ROW,
            }),
            ..Self::for_pass(config, tor_on)
        }
    }
}

impl Default for EnhanceOptions {
    fn default() -> Self {
        Self::PLAIN
    }
}

/// Which `Enhancement` requests a run leaves for after the pass.
///
/// Fetching a transaction's details completes what is displayed (memos, outputs sent, fees),
/// and one thing more: it records the transaction's transparent inputs as spends of the
/// wallet's transparent outputs. The compact blocks of the scan carry no transparent data, so
/// for an output spent in a transaction of the wallet this is how the wallet learns of the
/// spend. A transaction that could spend an output the wallet holds as unspent is therefore
/// fetched during the pass, and only the others are deferred.
///
/// A transaction cannot spend an output before it exists, nor at or below a height the server
/// showed the output unspent at. So with the wallet's unspent outputs known unspent through a
/// height ([`WalletSession::transparent_unspent_through`]), every transaction mined at or
/// below it is safe to defer. A transaction the wallet does not know as mined is never
/// deferred while the wallet holds such an output.
///
/// A transaction's details matter for what is spendable in a second way: storing the full
/// transaction is what tells the wallet that an output it created is a coinbase output, which
/// cannot be spent before it has 100 confirmations. An output the UTXO refresh found is stored
/// without that, and counts as an ordinary output until its transaction is fetched. So the
/// transaction that created an unspent output of the wallet is not deferred while the wallet
/// lacks its data and it has fewer than 100 confirmations
/// ([`WalletSession::transactions_creating_unconfirmed_outputs`]).
#[derive(Debug, PartialEq, Eq)]
enum DeferralGate {
    /// None: the run was not asked to defer, or the wallet could not be read.
    Nothing,
    /// All: the wallet holds no transparent output that a mined transaction has not spent, so
    /// no transaction's details can change what is spendable (the notes it spends and the notes
    /// it pays the wallet are recorded by the scan).
    Everything,
    /// The transactions mined at or below `through`, the height through which every unspent
    /// transparent output of the wallet is known unspent, except the ones in `creating`.
    /// `mined` is the mined height of each transaction the wallet knows as mined; `creating`
    /// are the transactions whose data the wallet needs to tell whether an unspent output they
    /// created can be spent yet.
    MinedThrough {
        through: BlockHeight,
        mined: HashMap<TxId, BlockHeight>,
        creating: HashSet<TxId>,
    },
}

impl DeferralGate {
    /// The gate of a run with `options` over the wallet of `session`, decided once for the run:
    /// a transaction the run stores can add a transparent output, and the next run then decides
    /// anew.
    fn for_run(session: &mut WalletSession, options: EnhanceOptions) -> Self {
        if !options.defer_display {
            return Self::Nothing;
        }
        let gate = session.transparent_unspent_through().and_then(|through| {
            Ok(match through {
                None => Self::Everything,
                Some(through) => {
                    let tip = session
                        .db_mut()
                        .chain_height()
                        .map_err(|e| SlipstreamError::wallet("chain_height for the gate", &e))?;
                    Self::MinedThrough {
                        through,
                        mined: session.mined_heights()?,
                        creating: session.transactions_creating_unconfirmed_outputs(tip)?,
                    }
                }
            })
        });
        gate.unwrap_or_else(|err| {
            warn!(%err, "transparent outputs unreadable — enhancement is not deferred");
            Self::Nothing
        })
    }

    /// Whether the details of the transaction `txid` are left for after the pass.
    fn defers(&self, txid: &TxId) -> bool {
        match self {
            Self::Nothing => false,
            Self::Everything => true,
            Self::MinedThrough {
                through,
                mined,
                creating,
            } => {
                !creating.contains(txid) && mined.get(txid).is_some_and(|height| height <= through)
            }
        }
    }
}

/// The owner of the locks enhancement holds on transparent outputs whose spend status is not
/// known yet ([`lock_unverified_outputs`]).
const VERIFICATION_LOCK_OWNER: LockOwner = LockOwner::new(*b"slipstream:unverified-transparen");

/// Blocks a verification lock lasts. It is not renewed: an output whose spend status is still
/// unknown this many blocks after it was locked is spendable again, as it was before the locks
/// existed, so no lock can outlast this whatever keeps the check from running.
const VERIFICATION_LOCK_BLOCKS: u32 = 100;

/// Locks the transparent outputs of the transactions `stored` (the ones this run just stored)
/// whose spend status is unknown, so that the wallet does not offer them for spending until
/// [`settle_verification_locks`] finds them verified. Returns how many were locked.
///
/// A transaction fetched after the pass was reported complete can pay a transparent address of
/// the wallet with an output that was spent long ago in a transaction the wallet has not seen.
/// Until the spend search of its address has run, the wallet would count it as unspent. Input
/// selection leaves locked outputs out, and the balance reports them as locked, not spendable.
///
/// Only outputs of `stored` are locked. The host writes to the same wallet while a run is
/// under way, and an output it stored is its own to judge. An output at a single-use address
/// is not locked either: no check of the engine covers such an address
/// ([`WalletSession::unverified_transparent_outputs_of`]). An output another owner holds a lock
/// on is left to that owner: it is not spendable either.
fn lock_unverified_outputs(
    session: &mut WalletSession,
    stored: &[TxId],
) -> Result<u64, SlipstreamError> {
    let mut unverified = Vec::new();
    for txid in stored {
        unverified
            .extend(session.unverified_transparent_outputs_of(txid, VERIFICATION_LOCK_OWNER)?);
    }
    if unverified.is_empty() {
        return Ok(0);
    }
    let Some(tip) = session
        .db_mut()
        .chain_height()
        .map_err(|e| SlipstreamError::wallet("chain_height for verification locks", &e))?
    else {
        return Ok(0);
    };
    let mut locked = 0;
    for output in unverified {
        match session.db_mut().lock_outputs(
            &[output],
            VERIFICATION_LOCK_OWNER,
            tip + VERIFICATION_LOCK_BLOCKS,
        ) {
            Ok(_) => locked += 1,
            Err(LockError::Storage(e)) => {
                return Err(SlipstreamError::wallet("lock_outputs", &e));
            }
            Err(_) => debug!("an unverified transparent output is locked by another owner"),
        }
    }
    Ok(locked)
}

/// Releases the verification locks ([`lock_unverified_outputs`]) of the outputs whose spend
/// status is known by now: a spend is recorded, or the server showed the output unspent at or
/// after the chain tip the lock was taken at. A check at that tip or later is newer than
/// anything known when the output was locked; it does not have to be at the current tip, so a
/// block that arrives between the check and this run does not undo it. Locks that ran out are
/// cleared. Returns how many were released and how many are still held.
fn settle_verification_locks(session: &mut WalletSession) -> Result<(u64, u64), SlipstreamError> {
    let Some(tip) = session
        .db_mut()
        .chain_height()
        .map_err(|e| SlipstreamError::wallet("chain_height for verification locks", &e))?
    else {
        return Ok((0, 0));
    };
    let locked = session.transparent_outputs_locked_by(
        VERIFICATION_LOCK_OWNER,
        VERIFICATION_LOCK_BLOCKS,
        tip,
    )?;
    let (mut released, mut held) = (0, 0);
    for (output, state) in locked {
        match state {
            LockedOutput::Unverified => held += 1,
            LockedOutput::Verified | LockedOutput::Expired => {
                session
                    .db_mut()
                    .unlock_output(&output, VERIFICATION_LOCK_OWNER)
                    .map_err(|e| SlipstreamError::wallet("unlock_output", &e))?;
                if state == LockedOutput::Verified {
                    released += 1;
                }
            }
        }
    }
    Ok((released, held))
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
    /// receiver whose history the server does not support.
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
    /// Enhancement runs summed here: 1 for one run.
    pub runs: u64,
    /// Rounds of requests served.
    pub rounds: u64,
    /// `GetStatus` and `Enhancement` requests, each one `GetTransaction` plus its retries.
    pub txid_requests: u64,
    /// Attempts after the first, over all txid requests.
    pub txid_retries: u64,
    /// Txid requests left unserved after their retries.
    pub txid_failures: u64,
    /// From a txid request's first attempt to its answer, retries included.
    pub txid_latency: Latency,
    /// Address history requests of the wallet that passed the skip guards.
    pub address_requests: u64,
    /// Of those, the ones answered by a fetch made for another request of the same round: the
    /// same address and range, or with the wide spend search the same address.
    pub address_duplicates: u64,
    /// `GetTaddressTxids` fetches made for them, retries not counted.
    pub address_fetches: u64,
    /// Of those, the ones that asked from the request start through the chain tip.
    pub wide_fetches: u64,
    /// Addresses whose wide request was sent and failed: the rest of the sync pass asks the
    /// wallet's own windows for them.
    pub wide_fallbacks: u64,
    /// Wide requests asked again over a shorter range because the reply went past its limits.
    pub wide_splits: u64,
    /// Address fetches repeated on a fresh connection after a transport failure.
    pub address_retries: u64,
    /// Address fetches given up after their retry: the wallet asks again in a later run.
    pub address_failures: u64,
    /// Distinct addresses asked about in one run; summed runs keep the largest.
    pub addresses: u64,
    /// Isolated connections opened for address requests (Tor on).
    pub address_connects: u64,
    /// Address requests sent over a connection an earlier request of the same address opened.
    pub address_connection_reuses: u64,
    /// The connects counted in `address_connects`.
    pub address_connect_latency: Latency,
    /// The `GetTaddressTxids` calls, connect not included.
    pub address_latency: Latency,
    /// Transaction fetches that went over a pool connection an earlier fetch had opened (Tor
    /// on): each one is a circuit, an OHTTP client and a TLS session that was not set up.
    pub txid_pool_hits: u64,
    /// Transaction fetches that opened a pool connection.
    pub txid_pool_connects: u64,
    /// Pool connections replaced because their fetches stayed slow
    /// (`EngineConfig::tor_fetch_health`).
    pub txid_pool_rotations: u64,
    /// `Enhancement` requests a run left for after the pass
    /// (`EngineConfig::defer_display_enhancement`); summed runs keep the largest.
    pub enhancements_deferred: u64,
    /// `Enhancement` requests still queued when the run ended, counted only by a run that
    /// defers or that serves deferred requests; summed runs keep the last run's.
    pub enhancements_pending: u64,
    /// Transparent outputs locked because a run after the pass stored them with an unknown
    /// spend status: the wallet does not offer them for spending until they are released.
    pub outputs_locked: u64,
    /// Locked outputs released because their spend status became known.
    pub outputs_released: u64,
    /// Outputs still locked when the run ended; summed runs keep the last run's.
    pub outputs_unverified: u64,
}

impl EnhanceStats {
    /// Adds the counters and times of `other`, another run of the same sync pass.
    pub fn merge(&mut self, other: &EnhanceStats) {
        self.requests += other.requests;
        self.txs_stored += other.txs_stored;
        self.statuses_set += other.statuses_set;
        self.skipped += other.skipped;
        self.fetch_wait += other.fetch_wait;
        self.store += other.store;
        self.address += other.address;
        self.runs += other.runs;
        self.rounds += other.rounds;
        self.txid_requests += other.txid_requests;
        self.txid_retries += other.txid_retries;
        self.txid_failures += other.txid_failures;
        self.txid_latency.merge(&other.txid_latency);
        self.address_requests += other.address_requests;
        self.address_duplicates += other.address_duplicates;
        self.address_fetches += other.address_fetches;
        self.wide_fetches += other.wide_fetches;
        self.wide_fallbacks += other.wide_fallbacks;
        self.wide_splits += other.wide_splits;
        self.address_retries += other.address_retries;
        self.address_failures += other.address_failures;
        self.addresses = self.addresses.max(other.addresses);
        self.address_connects += other.address_connects;
        self.address_connection_reuses += other.address_connection_reuses;
        self.address_connect_latency
            .merge(&other.address_connect_latency);
        self.address_latency.merge(&other.address_latency);
        self.txid_pool_hits += other.txid_pool_hits;
        self.txid_pool_connects += other.txid_pool_connects;
        self.txid_pool_rotations += other.txid_pool_rotations;
        self.enhancements_deferred = self.enhancements_deferred.max(other.enhancements_deferred);
        self.outputs_locked += other.outputs_locked;
        self.outputs_released += other.outputs_released;
        if other.runs > 0 {
            self.enhancements_pending = other.enhancements_pending;
            self.outputs_unverified = other.outputs_unverified;
        }
    }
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
/// The server's post-quantum transparent support is read over `client`, in the OHTTP factory
/// scope the call runs in, when a post-quantum history request first needs it.
pub async fn run_enhancement(
    session: &mut WalletSession,
    client: &mut LwdClient,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
) -> Result<EnhanceStats, SlipstreamError> {
    let open = TrackedConnection::in_context(client.clone());
    // The host's client is the only connection there is: a failed request is not retried.
    let mut client = LazyConnection::fixed(move || std::future::ready(Ok(open.clone())));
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

/// Concurrent GetTransaction fetches (enhancement or status checks) by default
/// (`EngineConfig::enhance_fetch_concurrency`). Bounds the
/// concurrent heavy calls to respect the gateway's per-host cap (field evidence:
/// 4-32, tested at 8). Each fetch that hits the cap gets `grpc-status 14` and is
/// retried per-txid with backoff, so this bound prevents the all-at-once storm.
/// A device resync over Tor spent ~2.5 min on 111 txids at 4, each on a circuit of its own.
pub const ENHANCE_FETCH_CONCURRENCY: usize = 8;

/// [`run_enhancement`], with every wallet-identifying call on an isolated Tor circuit when
/// `isolate` names the OHTTP configuration, the Tor client and the endpoint, so that the relay
/// cannot link them to the sync traffic: the `GetTransaction` fetches over a pool of
/// `EngineConfig::DEFAULT_TOR_TX_FETCH_POOL_SIZE` isolated circuits when the endpoint is an
/// OHTTP gateway (each on a circuit of its own otherwise), and the `GetTaddressTxids` requests
/// of each address on one circuit of that address, which no other address and no other call
/// uses (requests that name the same address are linked by it already). `client` is used only
/// when `isolate` is `None` (Tor off).
///
/// With `isolate`, the search for the spend of a transparent output asks through the chain tip
/// in one request (the default of `EngineConfig::spend_search_range`). Nothing is deferred.
///
/// The server's post-quantum transparent support is read when a post-quantum history request
/// first needs it: over `client` with Tor off, as in [`run_enhancement`], and with Tor on over an
/// isolated Tor connection of its own, so that nothing of the run goes over `client`.
pub async fn run_enhancement_isolated(
    session: &mut WalletSession,
    client: &mut LwdClient,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
    isolate: Option<(&Arc<OhttpNetworks>, &TorConn, &Endpoint)>,
) -> Result<EnhanceStats, SlipstreamError> {
    let mut client = entry_connection(
        client,
        isolate.map(|(networks, tor, endpoint)| {
            move || -> ConnectFuture<'_> {
                Box::pin(tor.connect_isolated_tracked(networks, endpoint))
            }
        }),
    );
    run_enhancement_lazily_isolated(
        session,
        &mut client,
        network,
        progress,
        skipped_keys,
        &mut None,
        isolate,
        // The defaults of `EngineConfig` with Tor on or off, without the deferral: this is
        // one run of the host's, with no later run to defer to.
        EnhanceOptions {
            wide_spend_search: isolate.is_some(),
            tx_pool_size: Some(crate::config::EngineConfig::DEFAULT_TOR_TX_FETCH_POOL_SIZE),
            tx_pool_health: true,
            ..EnhanceOptions::PLAIN
        },
    )
    .await
}

/// A connect in progress, boxed so that [`enhancement_connection`] can name its type.
type ConnectFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<TrackedConnection, SlipstreamError>> + Send + 'a>,
>;

/// The connection a public enhancement entry point runs its pass over, opened at the first
/// request that needs it: with Tor off (`isolated` is `None`), the host's `client`, in the OHTTP
/// factory scope this is called in; with Tor on, a connection `isolated` opens, so that nothing
/// of the run goes over `client`.
///
/// With Tor on, the pass's own requests go over isolated connections of their own (one per
/// transaction fetch, one per address), so the only request this connection serves is the
/// server's post-quantum transparent support.
fn entry_connection<'a>(
    client: &LwdClient,
    isolated: Option<impl FnMut() -> ConnectFuture<'a> + Send + 'a>,
) -> LazyConnection<TrackedConnection, impl FnMut() -> ConnectFuture<'a> + Send + 'a> {
    let open = TrackedConnection::in_context(client.clone());
    let mut isolated = isolated;
    // With Tor off the host's client is the only connection there is.
    let reopens = isolated.is_some();
    let connect = move || -> ConnectFuture<'a> {
        match isolated.as_mut() {
            Some(connect) => connect(),
            None => Box::pin(std::future::ready(Ok(open.clone()))),
        }
    };
    if reopens {
        LazyConnection::new(connect)
    } else {
        LazyConnection::fixed(connect)
    }
}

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
/// [`fetch_address_history`], or a post-quantum history request that needs the server's
/// post-quantum transparent support. A run with nothing to fetch — no requests, or only checks
/// it skips, such as the ephemeral-address checks every account with a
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
        EnhanceOptions::default(),
    )
    .await
}

/// Lazy enhancement with Tor isolation for its identifying requests when `isolate` is given:
/// the transaction fetches over the pool or a circuit each, as `options` and the endpoint say
/// ([`TxConnections::over_tor`]), and one circuit per address for the address history requests
/// ([`TorConn::connect_for_address`]), which the requests of that address share and nothing
/// else uses.
#[allow(clippy::too_many_arguments)] // the run's inputs, its isolation and its options
pub(crate) async fn run_enhancement_lazily_isolated<F, Fut>(
    session: &mut WalletSession,
    client: &mut LazyConnection<TrackedConnection, F>,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
    pq_support: &mut Option<PqTransparentSupport>,
    isolate: Option<(&Arc<OhttpNetworks>, &TorConn, &Endpoint)>,
    options: EnhanceOptions,
) -> Result<EnhanceStats, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
{
    let mut address_connections = isolate.map(|(networks, tor, endpoint)| TorAddressConnections {
        networks,
        tor,
        endpoint,
    });
    let tx_connections = isolate.map(|(networks, tor, endpoint)| {
        TxConnections::over_tor(
            networks,
            tor,
            endpoint,
            options.tx_pool_size,
            options.tx_pool_health,
        )
    });
    run_enhancement_pass_over(
        session,
        client,
        &mut ServerAdvertisement,
        &SystemClock,
        network,
        progress,
        skipped_keys,
        pq_support,
        isolate,
        options,
        address_connections.as_mut(),
        tx_connections,
    )
    .await
}

/// Where the address history requests of a pass get their connections with Tor on: one per
/// address, kept for the address's later requests.
trait AddressConnector {
    /// The connection for the requests of `address`, and whether this call opened it or an
    /// earlier request of the address did.
    async fn connect(
        &mut self,
        address: &str,
    ) -> Result<(TrackedConnection, ConnectionUse), SlipstreamError>;

    /// Drops the connection of `address` after a request on it failed, so that the next
    /// [`connect`](Self::connect) opens a fresh one.
    fn forget(&mut self, address: &str);
}

/// The Tor client's per-address isolated connections to `endpoint`
/// ([`TorConn::connect_for_address`]).
struct TorAddressConnections<'a> {
    networks: &'a OhttpNetworks,
    tor: &'a TorConn,
    endpoint: &'a Endpoint,
}

impl AddressConnector for TorAddressConnections<'_> {
    async fn connect(
        &mut self,
        address: &str,
    ) -> Result<(TrackedConnection, ConnectionUse), SlipstreamError> {
        self.tor
            .connect_for_address(self.networks, self.endpoint, address)
            .await
    }

    fn forget(&mut self, address: &str) {
        self.tor.forget_address(self.endpoint, address);
    }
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
/// The support is asked only for a post-quantum history request whose request time has come,
/// and only if `pq_support` holds no answer yet: the answer is recorded there and holds for the
/// rest of the run and for the sync pass's later runs. `clock` is read once, at the start of the pass.
///
/// Address history requests are served as `options` says, over `address_connections` when it
/// is given (Tor on) and over `client` otherwise. Transaction fetches go over `tx_connections`
/// when it is given (Tor on) and over `client` otherwise; `Enhancement` requests are left
/// queued when the run defers them ([`DeferralGate`]).
#[allow(clippy::too_many_arguments)] // the pass's inputs, plus its capabilities and options
async fn run_enhancement_pass_over<F, Fut, S, A>(
    session: &mut WalletSession,
    client: &mut LazyConnection<TrackedConnection, F>,
    support_source: &mut S,
    clock: &impl Clock,
    network: crate::network::SlipstreamNetwork,
    progress: Option<Arc<Progress>>,
    skipped_keys: &mut HashSet<String>,
    pq_support: &mut Option<PqTransparentSupport>,
    isolate: Option<(&Arc<OhttpNetworks>, &TorConn, &Endpoint)>,
    options: EnhanceOptions,
    mut address_connections: Option<&mut A>,
    tx_connections: Option<TxConnections>,
) -> Result<EnhanceStats, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
    S: PqSupportSource<LazyConnection<TrackedConnection, F>>,
    A: AddressConnector,
{
    let fetch_concurrency = options.fetch_concurrency.max(1);
    let tx_isolation: Option<Isolation> = tx_connections.map(|connections| {
        (
            connections,
            Arc::new(tokio::sync::Semaphore::new(fetch_concurrency)),
        )
    });
    let gate = DeferralGate::for_run(session, options);
    let mut deferred: HashSet<TxId> = HashSet::new();
    let mut stats = EnhanceStats {
        runs: 1,
        ..Default::default()
    };
    let now = clock.now();
    let mut pq_rounds: usize = 0;
    let mut round: u32 = 0;
    // The addresses this run asked about, and the ones whose request it gave up: those are not
    // asked again in the run's later rounds.
    let mut addresses_asked: HashSet<String> = HashSet::new();
    let mut addresses_failed: HashSet<String> = HashSet::new();
    // A slice: the `Enhancement` requests it may still fetch, and the transaction fetches that
    // failed in a row.
    let mut enhancements_left = options.slice.map(|slice| slice.max_enhancements);
    let mut txid_failures_in_a_row: usize = 0;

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
        stats.rounds += 1;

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
                // Deferred: left queued in the wallet, for the run after the pass.
                TransactionDataRequest::Enhancement(txid) if gate.defers(&txid) => {
                    deferred.insert(txid);
                }
                TransactionDataRequest::Enhancement(txid) => match enhancements_left.as_mut() {
                    // The slice has fetched its share: left queued for the next one.
                    Some(0) => {}
                    Some(left) => {
                        *left -= 1;
                        txid_reqs.push((txid, true));
                    }
                    None => txid_reqs.push((txid, true)),
                },
                TransactionDataRequest::TransactionsInvolvingAddress(tia) => {
                    address_reqs.push(tia);
                }
            }
        }

        if !txid_reqs.is_empty() {
            served = served.max(RoundServed::OtherRequests);
        }
        stats.txid_requests += txid_reqs.len() as u64;

        // Fetched transactions stored only after the check of the addresses they pay.
        let mut held: Vec<HeldTx> = Vec::new();
        // The transactions the round's address replies stored.
        let mut stored_with_history: HashSet<TxId> = HashSet::new();
        // Phases 1 and 2. Whatever way they end, the held transactions are stored after them
        // (below), so that an error does not leave what the round fetched to be fetched again.
        let phases: Result<(), SlipstreamError> = async {
            // Fetch with retry: each txid is retried up to MAX_TXID_RETRIES times on
            // transient errors. buffer_unordered bounds the concurrency.
            let mut failed_txids = Vec::new();
            let open = if !txid_reqs.is_empty() && tx_isolation.is_none() {
                Some(client.get().await?.clone())
            } else {
                None
            };
            let isolate_for_fetches = tx_isolation.clone();
            let txid_fetches =
                futures_util::stream::iter(txid_reqs.into_iter().map(move |(txid, want_enhance)| {
                    let c = open.clone();
                    let iso = isolate_for_fetches.clone();
                    async move { fetch_with_retry(c, iso.as_ref(), txid, want_enhance).await }
                }))
                .buffer_unordered(fetch_concurrency);
            futures_util::pin_mut!(txid_fetches);

            // Collect results as they arrive and apply to DB immediately (serial apply).
            loop {
                // The wait for the next answer is the network-bound share of the phase.
                let wait_started = Instant::now();
                let Some(fetch) = txid_fetches.next().await else {
                    break;
                };
                stats.fetch_wait += wait_started.elapsed();
                let TxidFetch {
                    result: (txid, want_enhance, fetched),
                    elapsed,
                    retries,
                    pool,
                } = fetch;
                stats.txid_latency.record(elapsed);
                stats.txid_retries += u64::from(retries);
                stats.txid_pool_hits += pool.hits;
                stats.txid_pool_connects += pool.connects;
                stats.txid_pool_rotations += pool.rotations;
                if fetched.is_ok() {
                    // Liveness: each GetTransaction answer is forward progress — over Tor
                    // these take seconds each and most never store a transaction.
                    if let Some(p) = &progress {
                        p.touch();
                    }
                }
                let store_started = std::time::Instant::now();
                // After the pass: a transaction that would give the wallet a transparent output of
                // unknown spend status waits for the check of the addresses it pays (phase 2).
                if options.lock_unverified_outputs
                    && want_enhance
                    && let Ok(Some(raw)) = &fetched
                    && let Some(held_tx) = HeldTx::of(session, txid, raw)?
                {
                    txid_failures_in_a_row = 0;
                    held.push(held_tx);
                    stats.store += store_started.elapsed();
                    continue;
                }
                match apply_txid_fetch(
                    session,
                    txid,
                    want_enhance,
                    fetched,
                    &network,
                    &mut stats,
                    progress.as_deref(),
                ) {
                    Ok(()) => {
                        txid_failures_in_a_row = 0;
                        // Before anything else is awaited: an output the transaction paid the
                        // wallet is not offered for spending until its spend status is known.
                        if options.lock_unverified_outputs && want_enhance {
                            stats.outputs_locked += lock_unverified_outputs(session, &[txid])?;
                        }
                    }
                    Err(e) if e.is_transient() => {
                        // Transient error after all retries: leave un-enhanced, log it.
                        // The wallet DB keeps the request queued, so the next pass retries.
                        txid_failures_in_a_row += 1;
                        if let Some(slice) = options.slice
                            && txid_failures_in_a_row >= slice.max_failures_in_a_row
                        {
                            warn!(
                                failures_in_a_row = txid_failures_in_a_row,
                                %e,
                                "transaction fetches keep failing — ending the run"
                            );
                            return Err(e);
                        }
                        failed_txids.push((txid, want_enhance, e));
                    }
                    Err(e) => {
                        // Non-transient error (wallet DB corruption, scan logic bug, etc.):
                        // propagate.
                        return Err(e);
                    }
                }
                stats.store += store_started.elapsed();
            }

            stats.txid_failures += failed_txids.len() as u64;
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
            //
            // The requests that pass the skip guards are grouped ([`plan_address_groups`]): one
            // fetch per distinct address and range, or per address with the wide spend search.
            // Each group is fetched over the connection of its address, retried once on a fresh
            // one after a transport failure, and given up after that without failing the run:
            // the wallet keeps the request and a later run serves it.
            let address_started = std::time::Instant::now();
            let mut jobs: Vec<AddressJob> = Vec::new();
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
                            .map_err(|e| {
                                SlipstreamError::wallet("chain_height for PQ history", &e)
                            })?
                        else {
                            // The wallet issues no requests before it has a chain tip.
                            debug!("post-quantum history request with no chain tip — deferred");
                            continue;
                        };
                        if fetch_timing(tia.request_at(), now) == FetchTiming::Deferred {
                            debug!(
                                start = u32::from(tia.block_range_start()),
                                "post-quantum history request not due yet — deferred"
                            );
                            continue;
                        }
                        let support = match *pq_support {
                            Some(support) => support,
                            // An earlier run of this sync pass learned that the server cannot
                            // serve it, and counted the skip: asking again would only open a
                            // connection (with Tor on, a circuit).
                            None if skipped_keys.contains(&pq_skip_key(&tia)) => {
                                debug!("post-quantum history skip (duplicate, already counted)");
                                continue;
                            }
                            None => {
                                let support = support_source.pq_transparent_support(client).await?;
                                debug!(?support, "server's post-quantum transparent support");
                                *pq_support = Some(support);
                                support
                            }
                        };
                        match pq_history_action(support) {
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
                jobs.push(AddressJob {
                    tia,
                    address,
                    end: block_range_end,
                    serves,
                });
            }
            // The check of each address a held transaction pays: the spend search the wallet would
            // issue for the output once it is stored, asked before it is stored. Its reply holds
            // the transaction itself and the ones spending its outputs, which are stored together,
            // so that the output does not count in the balance while its spend is unknown.
            if !held.is_empty() {
                // Checked again now that phase 1 has stored the round's other transactions, whose
                // inputs record spends, and with the outputs that another held transaction spends
                // left out: those are stored with their spend after this phase, and the wallet
                // would not search for them.
                let spent_by_held: HashSet<OutPoint> = held
                    .iter()
                    .flat_map(|held_tx| held_tx.spends.iter().cloned())
                    .collect();
                for held_tx in &mut held {
                    let outputs: Vec<(u32, TransparentAddress)> = held_tx
                        .outputs
                        .iter()
                        .filter(|(index, _)| {
                            !spent_by_held.contains(&OutPoint::new(*held_tx.txid.as_ref(), *index))
                        })
                        .copied()
                        .collect();
                    held_tx.addresses =
                        session.wallet_addresses_paid_unverified(&held_tx.txid, &outputs)?;
                }
                let tip = session
                    .db_mut()
                    .chain_height()
                    .map_err(|e| {
                        SlipstreamError::wallet("chain_height for a held transaction", &e)
                    })?;
                if let Some(tip) = tip {
                    for held_tx in &held {
                        for address in &held_tx.addresses {
                            let Some(job) =
                                held_address_job(&network, *address, held_tx.mined_height, tip)?
                            else {
                                continue;
                            };
                            jobs.push(job);
                        }
                    }
                }
            }
            stats.address_requests += jobs.len() as u64;
            let wide_tip = if options.wide_spend_search && !jobs.is_empty() {
                session
                    .db_mut()
                    .chain_height()
                    .map_err(|e| SlipstreamError::wallet("chain_height for the spend search", &e))?
            } else {
                None
            };
            let groups = plan_address_groups(jobs, wide_tip, |address| {
                skipped_keys.contains(&wide_fallback_key(address))
            });
            for group in groups {
                if addresses_failed.contains(&group.address) {
                    continue;
                }
                addresses_asked.insert(group.address.clone());
                stats.address_fetches += 1;
                stats.address_duplicates += group.answers.saturating_sub(1);
                if group.range == AddressRange::ThroughTip {
                    stats.wide_fetches += 1;
                }
                let fetched = fetch_address_group(
                    client,
                    &mut address_connections,
                    isolate,
                    &group,
                    progress.as_deref(),
                    &mut stats,
                )
                .await?;
                match fetched {
                    AddressFetch::Fetched(history) => {
                        stats.wide_splits += u64::from(history.splits);
                        let stored = store_address_history(
                            session,
                            &network,
                            history,
                            &mut stats,
                            progress.as_deref(),
                        )?;
                        if options.lock_unverified_outputs {
                            stats.outputs_locked += lock_unverified_outputs(session, &stored)?;
                        }
                        stored_with_history.extend(stored);
                        served = served.max(group.serves);
                    }
                    AddressFetch::GaveUp { err, sent } => {
                        stats.address_failures += 1;
                        // Only a request the server was sent and did not answer suggests that the
                        // wide range is too much for it. A connection that never opened says
                        // nothing about the request.
                        if group.range == AddressRange::ThroughTip && sent == RequestSent::Yes {
                            skipped_keys.insert(wide_fallback_key(&group.address));
                            stats.wide_fallbacks += 1;
                        }
                        addresses_failed.insert(group.address.clone());
                        warn!(
                            %err,
                            failed = addresses_failed.len(),
                            "address history request failed after its retry — left for a later run"
                        );
                        if addresses_failed.len() >= MAX_FAILED_ADDRESSES_PER_RUN {
                            return Err(err);
                        }
                    }
                }
            }
            stats.address += address_started.elapsed();
            Ok(())
        }
        .await;

        // A held transaction that no address reply stored (the check failed, the reply did
        // not hold it, it needed no check, or the round ended with an error) is stored now, as
        // without the hold: an output still unverified is locked until a later check.
        held.retain(|held_tx| !stored_with_history.contains(&held_tx.txid));
        let stored_held = store_held(session, held, &network, &mut stats, progress.as_deref());
        phases?;
        stored_held?;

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

    stats.addresses = addresses_asked.len() as u64;
    // Every run: what an address request of this run verified is released, whichever run
    // locked it.
    let (released, held) = settle_verification_locks(session)?;
    stats.outputs_released = released;
    stats.outputs_unverified = held;
    stats.enhancements_deferred = deferred.len() as u64;
    if options.defer_display || options.slice.is_some() {
        // The deferred queue: what the run after the pass, or its next slice, has to fetch.
        stats.enhancements_pending = session
            .db_mut()
            .transaction_data_requests()
            .map_err(|e| SlipstreamError::wallet("transaction_data_requests", &e))?
            .iter()
            .filter(|request| matches!(request, TransactionDataRequest::Enhancement(_)))
            .count() as u64;
    }
    info!(
        requests = stats.requests,
        stored = stats.txs_stored,
        statuses = stats.statuses_set,
        skipped = stats.skipped,
        "enhancement done"
    );
    // What the run cost, for comparing runs: counts and durations only.
    debug!(
        rounds = stats.rounds,
        txid_requests = stats.txid_requests,
        txid_retries = stats.txid_retries,
        txid_failures = stats.txid_failures,
        txid_ms = %stats.txid_latency,
        address_requests = stats.address_requests,
        address_duplicates = stats.address_duplicates,
        address_fetches = stats.address_fetches,
        wide_fetches = stats.wide_fetches,
        wide_fallbacks = stats.wide_fallbacks,
        wide_splits = stats.wide_splits,
        address_retries = stats.address_retries,
        address_failures = stats.address_failures,
        addresses = stats.addresses,
        address_connects = stats.address_connects,
        address_connection_reuses = stats.address_connection_reuses,
        address_connect_ms = %stats.address_connect_latency,
        address_fetch_ms = %stats.address_latency,
        fetch_wait_ms = stats.fetch_wait.as_millis(),
        store_ms = stats.store.as_millis(),
        address_ms = stats.address.as_millis(),
        txid_pool_hits = stats.txid_pool_hits,
        txid_pool_connects = stats.txid_pool_connects,
        txid_pool_rotations = stats.txid_pool_rotations,
        enhancements_deferred = stats.enhancements_deferred,
        enhancements_pending = stats.enhancements_pending,
        outputs_locked = stats.outputs_locked,
        outputs_released = stats.outputs_released,
        outputs_unverified = stats.outputs_unverified,
        "enhancement run"
    );
    Ok(stats)
}

/// [`run_enhancement_pass_over`] with the window-by-window spend search, and with the address
/// connections of `isolate`, if given.
#[cfg(test)]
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
    let mut address_connections = isolate.map(|(networks, tor, endpoint)| TorAddressConnections {
        networks,
        tor,
        endpoint,
    });
    run_enhancement_pass_over(
        session,
        client,
        support_source,
        clock,
        network,
        progress,
        skipped_keys,
        pq_support,
        isolate,
        EnhanceOptions::default(),
        address_connections.as_mut(),
        isolate.map(|(networks, tor, endpoint)| TxConnections::PerFetch {
            networks: Arc::clone(networks),
            tor: tor.clone(),
            endpoint: endpoint.clone(),
        }),
    )
    .await
}

// ── Address history requests ──────────────────────────────────────────────────

/// Fetches repeated for one address history request after a transport failure, each on a fresh
/// connection (with Tor on, a fresh circuit).
const ADDRESS_REQUEST_RETRIES: u32 = 1;

/// Addresses one run gives up before it stops with the last failure. Each costs at most
/// `1 + ADDRESS_REQUEST_RETRIES` connects and fetches, so a server that cannot be reached ends
/// the run after 6 of each instead of after one try per address.
const MAX_FAILED_ADDRESSES_PER_RUN: usize = 3;

/// Most transactions accepted in the reply to a wide spend search request over more than one
/// block. A reply with more is dropped, and the request is asked again over the first part of
/// its range ([`WideReplyReceived::shorter_end`]) until a reply fits: the wallet records that
/// part as checked and asks for the rest in its next request.
const WIDE_SPEND_SEARCH_MAX_TXS: usize = 10_000;

/// Most bytes of transactions accepted in the reply to a wide spend search request, all of which
/// are held in memory until they are stored.
const WIDE_SPEND_SEARCH_MAX_BYTES: usize = 32 * 1024 * 1024;

/// One address history request that passed the skip guards.
struct AddressJob {
    tia: TransactionsInvolvingAddress,
    /// The address to ask the server about, encoded.
    address: String,
    /// The effective end-exclusive end of its range.
    end: BlockHeight,
    serves: RoundServed,
}

/// The address history requests of one round that one fetch answers.
#[derive(Debug)]
struct AddressGroup {
    /// The first of the wallet's requests in the group.
    first: TransactionsInvolvingAddress,
    address: String,
    /// The start of the range to fetch: `first`'s, or [`AddressRange::ThroughTip`] the lowest
    /// of the group.
    start: BlockHeight,
    /// The end-exclusive end of the range to fetch.
    end: BlockHeight,
    serves: RoundServed,
    /// The wallet's requests the fetch answers, `first` included.
    answers: u64,
    range: AddressRange,
}

/// The range an address history fetch asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddressRange {
    /// The window the wallet asked for.
    AsIssued,
    /// From the lowest start of the address's spend searches through the chain tip (the wide
    /// spend search).
    ThroughTip,
}

impl AddressGroup {
    /// The request to fetch and to record as checked: `first` as the wallet issued it, or
    /// through the tip the same request over `start..end`.
    ///
    /// The wallet records a legacy address as checked through the last block of the request it
    /// is notified of, for every unspent output of the address, so one notification of the
    /// widened request covers every request of the group.
    fn request(&self) -> Result<TransactionsInvolvingAddress, SlipstreamError> {
        match self.range {
            AddressRange::AsIssued => Ok(self.first.clone()),
            AddressRange::ThroughTip => with_range(&self.first, self.start, self.end),
        }
    }
}

/// `tia` over `start..end` instead of its own range, with its other fields as the wallet issued
/// them.
fn with_range(
    tia: &TransactionsInvolvingAddress,
    start: BlockHeight,
    end: BlockHeight,
) -> Result<TransactionsInvolvingAddress, SlipstreamError> {
    let ranged = TransactionDataRequest::transactions_involving_address(
        tia.address(),
        start,
        Some(end),
        tia.request_at(),
        tia.tx_status_filter().clone(),
        tia.output_status_filter().clone(),
    );
    match ranged {
        TransactionDataRequest::TransactionsInvolvingAddress(ranged) => Ok(ranged),
        _ => Err(SlipstreamError::Wallet(
            "an address request over another range is not an address request".into(),
        )),
    }
}

/// Whether `tia` is a search for the spend of an output of a legacy address, as the wallet
/// issues it: mined transactions with any outputs, over a closed window, to be served at once.
fn is_spend_search(tia: &TransactionsInvolvingAddress) -> bool {
    matches!(tia.address(), TransparentReceiver::Legacy(_))
        && tia.block_range_end().is_some()
        && tia.request_at().is_none()
        && *tia.tx_status_filter() == TransactionStatusFilter::Mined
        && *tia.output_status_filter() == OutputStatusFilter::All
}

/// The key under which an address is recorded, for the rest of the sync pass, as one whose spend
/// search is asked window by window: its wide request was sent and failed.
fn wide_fallback_key(address: &str) -> String {
    format!("{address}:wide-spend-search-fallback")
}

/// Groups the round's address history requests into the fetches that answer them, in the order
/// of each group's first request.
///
/// - Requests that are equal (the wallet issues one per output, so several outputs of one
///   address with the same unchecked range give equal requests) share one fetch.
/// - With `wide_tip` (the wallet's chain tip, when the wide spend search is on), every spend
///   search of one address shares one fetch from the lowest of their starts through the tip,
///   unless `windows_only` says the address is to be asked window by window.
///
/// Requests of different addresses never share a group.
fn plan_address_groups(
    jobs: Vec<AddressJob>,
    wide_tip: Option<BlockHeight>,
    windows_only: impl Fn(&str) -> bool,
) -> Vec<AddressGroup> {
    let mut groups: Vec<AddressGroup> = Vec::new();
    let mut wide_group_of: HashMap<String, usize> = HashMap::new();
    let mut group_of: HashMap<(TransactionsInvolvingAddress, BlockHeight), usize> = HashMap::new();
    for job in jobs {
        let start = job.tia.block_range_start();
        let wide_end = wide_tip
            .filter(|tip| is_spend_search(&job.tia) && start <= *tip && !windows_only(&job.address))
            .map(|tip| tip + 1);
        let joined = match wide_end {
            Some(_) => wide_group_of.get(&job.address).copied(),
            None => group_of.get(&(job.tia.clone(), job.end)).copied(),
        };
        if let Some(group) = joined.and_then(|index| groups.get_mut(index)) {
            group.answers += 1;
            group.start = group.start.min(start);
            continue;
        }
        match wide_end {
            Some(_) => wide_group_of.insert(job.address.clone(), groups.len()),
            None => group_of.insert((job.tia.clone(), job.end), groups.len()),
        };
        groups.push(AddressGroup {
            first: job.tia,
            address: job.address,
            start,
            end: wide_end.unwrap_or(job.end),
            serves: job.serves,
            answers: 1,
            range: match wide_end {
                Some(_) => AddressRange::ThroughTip,
                None => AddressRange::AsIssued,
            },
        });
    }
    groups
}

/// What the reply to a wide spend search request has delivered so far.
#[derive(Debug, Default)]
struct WideReplyReceived {
    transactions: usize,
    bytes: usize,
    /// The highest block of the transactions taken.
    highest: u64,
    /// Whether [`Self::take`] refused a transaction.
    overflow: bool,
}

impl WideReplyReceived {
    /// Takes the reply's next transaction, or refuses it when the reply goes past
    /// [`WIDE_SPEND_SEARCH_MAX_BYTES`] or, for a request over more than one block (`blocks`),
    /// past [`WIDE_SPEND_SEARCH_MAX_TXS`]. One block is not split further, so only the byte
    /// limit, which is far above what a block can hold, applies to it.
    fn take(
        &mut self,
        raw: RawTransaction,
        blocks: u32,
    ) -> Result<RawTransaction, SlipstreamError> {
        self.transactions = self.transactions.saturating_add(1);
        self.bytes = self.bytes.saturating_add(raw.data.len());
        if (blocks > 1 && self.transactions > WIDE_SPEND_SEARCH_MAX_TXS)
            || self.bytes > WIDE_SPEND_SEARCH_MAX_BYTES
        {
            self.overflow = true;
            // Ends the stream; the caller reads `overflow`, not this error.
            Err(SlipstreamError::MisbehavingServer)
        } else {
            self.highest = self.highest.max(raw.height);
            Ok(raw)
        }
    }

    /// The end-exclusive end to ask `start..end` again with, after its reply went past the
    /// limits: below `end`, and above `start`.
    ///
    /// A server that answers in block order stopped inside the highest block it sent, so the
    /// range up to that block is what fitted, and one more request gets it. That is only a
    /// guess at a good size: the shorter request is checked against the same limits, and when
    /// the highest block gives no shorter range (the server answers in another order, or
    /// everything was in the first block) the range is halved.
    fn shorter_end(&self, start: BlockHeight, end: BlockHeight) -> BlockHeight {
        let (first, past) = (u32::from(start), u32::from(end));
        let half = first.saturating_add(std::cmp::max(1, past.saturating_sub(first) / 2));
        let shorter = match u32::try_from(self.highest) {
            Ok(highest) if highest > first && highest < past => highest,
            _ => half,
        };
        BlockHeight::from_u32(shorter)
    }
}

/// The reply to one address history fetch, to be stored and recorded.
struct AddressHistory {
    raw_txs: Vec<RawTransaction>,
    /// The request that was fetched: the wallet records it as checked.
    request: TransactionsInvolvingAddress,
    /// The end-exclusive end of the range the reply covers.
    end: BlockHeight,
    /// Times a wide request was asked again over a shorter range before this reply fitted.
    splits: u32,
}

/// Whether a request that failed had been sent to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestSent {
    /// The request was sent and failed.
    Yes,
    /// The connection for it did not open.
    No,
}

/// What became of the fetch of one [`AddressGroup`].
enum AddressFetch {
    Fetched(AddressHistory),
    /// A transport failure, after the retry: the run goes on with the other addresses. `sent`
    /// is about the last attempt.
    GaveUp {
        err: SlipstreamError,
        sent: RequestSent,
    },
}

/// Fetches the history `group` asks for: over the connection of its address when
/// `address_connections` is given (Tor on), else over `client`.
///
/// A transport failure, of the connect or of the fetch, drops the connection the request went
/// over (the address's, or with Tor off the run's own) and is retried
/// [`ADDRESS_REQUEST_RETRIES`] times on a fresh one; after that the fetch is given up
/// ([`AddressFetch::GaveUp`]). A run that has no way to open a fresh connection (the host's
/// client, [`LazyConnection::fixed`]) gives up without the retry. Any other failure is returned as it is and ends the run: a rate
/// limit, which a new circuit does not lift, or a reply the server must not send.
async fn fetch_address_group<F, Fut, A>(
    client: &mut LazyConnection<TrackedConnection, F>,
    address_connections: &mut Option<&mut A>,
    isolate: Option<(&Arc<OhttpNetworks>, &TorConn, &Endpoint)>,
    group: &AddressGroup,
    progress: Option<&Progress>,
    stats: &mut EnhanceStats,
) -> Result<AddressFetch, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
    A: AddressConnector,
{
    let request = group.request()?;
    let mut retries: u32 = 0;
    loop {
        let connected = match address_connections.as_deref_mut() {
            Some(connections) => {
                let connect_started = Instant::now();
                let connected = connections.connect(&group.address).await;
                match &connected {
                    Ok((_, ConnectionUse::Reused)) => stats.address_connection_reuses += 1,
                    Ok((_, ConnectionUse::Opened)) => {
                        stats.address_connects += 1;
                        stats
                            .address_connect_latency
                            .record(connect_started.elapsed());
                    }
                    Err(_) => {}
                }
                connected.map(|(connection, _)| connection)
            }
            // A failed connect of the run's own connection fails the run, as it does for a
            // transaction fetch: it was retried with backoff already.
            None => Ok(client.get().await?.clone()),
        };
        let failure = match connected {
            Ok(connection) => {
                let route = match isolate {
                    Some((networks, _, endpoint)) => {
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
                let fetch_started = Instant::now();
                let fetched = grpc::with_ohttp_health_route(
                    route,
                    connection.call(async |client| {
                        Ok(fetch_address_history(
                            client,
                            request.clone(),
                            group.address.clone(),
                            group.end,
                            group.range,
                            PQ_HISTORY_REPLY_LIMITS,
                            progress,
                        )
                        .await)
                    }),
                )
                .await?;
                stats.address_latency.record(fetch_started.elapsed());
                match fetched {
                    Ok(history) => return Ok(AddressFetch::Fetched(history)),
                    Err(err) => {
                        // The retry goes over a fresh connection: the address's own with Tor
                        // on, else the run's, which would otherwise be handed out again as it
                        // is, dead or not. Without a fresh one there is no retry.
                        let fresh = match address_connections.as_deref_mut() {
                            Some(connections) => {
                                connections.forget(&group.address);
                                true
                            }
                            None => client.reset(),
                        };
                        // As before this change: a failed address check does not count
                        // towards an unreachable endpoint.
                        match err {
                            SlipstreamError::Transport(_) => (
                                SlipstreamError::Wallet(format!("get_taddress_txids: {err}")),
                                RequestSent::Yes,
                                fresh,
                            ),
                            other => return Err(other),
                        }
                    }
                }
            }
            Err(err @ SlipstreamError::Transport(_)) => (err, RequestSent::No, true),
            Err(err) => return Err(err),
        };
        let (failure, sent, fresh) = failure;
        if retries >= ADDRESS_REQUEST_RETRIES || !fresh {
            return Ok(AddressFetch::GaveUp { err: failure, sent });
        }
        retries += 1;
        stats.address_retries += 1;
        debug!(%failure, retries, "address history request failed — retrying on a fresh connection");
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// A transaction fetched by a run after the pass whose storing waits for the check of the
/// wallet addresses it pays ([`HeldTx::of`]).
struct HeldTx {
    txid: TxId,
    raw: RawTransaction,
    mined_height: BlockHeight,
    /// Index and address of each of its legacy transparent outputs.
    outputs: Vec<(u32, TransparentAddress)>,
    /// The outputs its transparent inputs spend.
    spends: Vec<OutPoint>,
    /// The wallet addresses that storing it would give an output of with an unknown spend
    /// status ([`WalletSession::wallet_addresses_paid_unverified`]).
    addresses: Vec<TransparentAddress>,
}

impl HeldTx {
    /// The fetched transaction `raw` as a held one, when it is mined and storing it would give
    /// the wallet a legacy transparent output whose spend status is unknown.
    ///
    /// Stored as it arrives, such an output would count in the wallet's total balance (a
    /// verification lock keeps it out of the spendable value only) until its spend search, a
    /// round later, found the transaction that spends it: with the deferred enhancement, after
    /// the pass was reported complete, a spent output would show in the balance meanwhile.
    fn of(
        session: &WalletSession,
        txid: TxId,
        raw: &RawTransaction,
    ) -> Result<Option<Self>, SlipstreamError> {
        // Mined-height rule of `apply_txid_fetch`; an unmined transaction is not held.
        let mined_height = match u32::try_from(raw.height) {
            Ok(height) if height > 0 => BlockHeight::from_u32(height),
            _ => return Ok(None),
        };
        // Placeholder branch id — harmless, see `apply_txid_fetch`.
        let Ok(tx) = Transaction::read(&raw.data[..], zcash_protocol::consensus::BranchId::Sapling)
        else {
            // Not held: storing it reports the parse failure as before.
            return Ok(None);
        };
        let outputs: Vec<(u32, TransparentAddress)> = tx
            .transparent_bundle()
            .map(|bundle| {
                bundle
                    .vout()
                    .iter()
                    .zip(0u32..)
                    .filter_map(|(output, index)| {
                        output.recipient_address().map(|address| (index, address))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let addresses = session.wallet_addresses_paid_unverified(&txid, &outputs)?;
        if addresses.is_empty() {
            return Ok(None);
        }
        let spends = tx
            .transparent_bundle()
            .map(|bundle| bundle.prevouts().cloned().collect())
            .unwrap_or_default();
        Ok(Some(Self {
            txid,
            raw: raw.clone(),
            mined_height,
            outputs,
            spends,
            addresses,
        }))
    }
}

/// Stores `held`, as a run without the hold stores a fetched transaction, in increasing mined
/// height (a transaction before the ones that spend its outputs), and locks the outputs left
/// with an unknown spend status. Every transaction is tried: one that fails to store stays
/// queued in the wallet for a later run, and the first failure is returned at the end.
fn store_held(
    session: &mut WalletSession,
    mut held: Vec<HeldTx>,
    network: &crate::network::SlipstreamNetwork,
    stats: &mut EnhanceStats,
    progress: Option<&Progress>,
) -> Result<(), SlipstreamError> {
    held.sort_by_key(|held_tx| held_tx.mined_height);
    let mut first_failure = None;
    for held_tx in held {
        let store_started = Instant::now();
        let txid = held_tx.txid;
        let stored = apply_txid_fetch(
            session,
            txid,
            true,
            Ok(Some(held_tx.raw)),
            network,
            stats,
            progress,
        )
        .and_then(|()| lock_unverified_outputs(session, &[txid]));
        stats.store += store_started.elapsed();
        match stored {
            Ok(locked) => stats.outputs_locked += locked,
            Err(err) => {
                warn!(%err, "a held transaction was not stored — left queued for a later run");
                first_failure.get_or_insert(err);
            }
        }
    }
    first_failure.map_or(Ok(()), Err)
}

/// The check of `address` for a held transaction mined at `mined_height`, with the wallet's
/// chain tip at `tip`: the spend search the wallet issues for an output it holds with an unknown
/// spend status (mined transactions with any outputs, from the block the output was mined in,
/// over one default expiry interval ending no later than the tip), widened through the tip by
/// the run as the wallet's own are. `None` when the transaction is above the tip.
fn held_address_job(
    network: &crate::network::SlipstreamNetwork,
    address: TransparentAddress,
    mined_height: BlockHeight,
    tip: BlockHeight,
) -> Result<Option<AddressJob>, SlipstreamError> {
    use zcash_protocol::consensus::{BranchId, default_tx_expiry_delta};
    if mined_height > tip {
        return Ok(None);
    }
    let delta = default_tx_expiry_delta(BranchId::for_height(network, mined_height));
    let end = tip.min(mined_height + delta) + 1;
    let request = TransactionDataRequest::transactions_involving_address(
        TransparentReceiver::Legacy(address),
        mined_height,
        Some(end),
        None,
        TransactionStatusFilter::Mined,
        OutputStatusFilter::All,
    );
    let TransactionDataRequest::TransactionsInvolvingAddress(tia) = request else {
        return Err(SlipstreamError::Wallet(
            "the check of a held transaction is not an address request".into(),
        ));
    };
    Ok(Some(AddressJob {
        tia,
        address: address.encode(network),
        end,
        serves: RoundServed::OtherRequests,
    }))
}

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
/// Each round fetches at most [`PQ_HISTORY_MAX_WINDOW_BLOCKS`] = 121 blocks of each account's
/// post-quantum address (the ZIP 333 window is 1), so 500 rounds cover about 60,500 blocks,
/// about 52 days of chain, per pass, as Android's per-address cap does. Requests left over are
/// served on the next pass.
///
/// A round counts here when it fetched at least one post-quantum history request. Such a
/// round lets the request loop run on past [`MAX_ROUNDS_WITHOUT_PQ_HISTORY`], but those extra
/// rounds serve post-quantum history requests only: transaction fetches and legacy address
/// checks keep their bound of [`MAX_ROUNDS_WITHOUT_PQ_HISTORY`] rounds per pass.
const PQ_HISTORY_MAX_ROUNDS_PER_PASS: usize = 500;

/// Most blocks one post-quantum history fetch asks for: `NU7_DEFAULT_TX_EXPIRY_DELTA + 1` = 121.
///
/// librustzcash issues a receiver's history request from its first unchecked height to the
/// chain tip (zcash/librustzcash#3735), which after a long time offline spans many thousands of
/// blocks. [`fetch_address_history`] fetches only the request's first
/// `PQ_HISTORY_MAX_WINDOW_BLOCKS` blocks and records that piece, and the wallet's next request
/// starts where the piece ended. That keeps every reply within the limits of
/// [`PQ_HISTORY_REPLY_LIMITS`] for 121 blocks.
const PQ_HISTORY_MAX_WINDOW_BLOCKS: u32 = NU7_DEFAULT_TX_EXPIRY_DELTA + 1;

/// Transactions per block of one receiver's history that [`PQ_HISTORY_MAX_TXS_PER_REQUEST`]
/// allows for: far more than any wallet's receiver takes part in, block after block.
const PQ_HISTORY_MAX_TXS_PER_BLOCK: usize = 100;

/// Most transactions accepted in the reply to a post-quantum history request for a window of
/// more than one block. A reply that goes past it is not stored and not recorded: the window
/// is asked again in halves (see [`fetch_address_history`]) until a reply fits. A window of one
/// block has no transaction limit, only the byte limits of [`PqReplyLimits`], because it cannot
/// be split further and a payer can put any number of transactions into one block.
///
/// One fetch covers one window of at most [`PQ_HISTORY_MAX_WINDOW_BLOCKS`] = 121 blocks, so the
/// limit is [`PQ_HISTORY_MAX_TXS_PER_BLOCK`] transactions in every one of them: 12,100, far
/// above what a receiver takes part in over a window of ordinary use. It bounds the work a
/// server that is not honest can cause per fetch; [`in_storage_order`] is linear in it.
// `u32` to `usize` is lossless on every target Slipstream builds for (32 and 64 bits).
const PQ_HISTORY_MAX_TXS_PER_REQUEST: usize =
    PQ_HISTORY_MAX_TXS_PER_BLOCK * PQ_HISTORY_MAX_WINDOW_BLOCKS as usize;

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
/// them together fit in `n` full blocks: at most 242,000,000 bytes for the 121 blocks that one
/// fetch asks for at most ([`PQ_HISTORY_MAX_WINDOW_BLOCKS`]). Without the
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
    /// At least one fetched post-quantum history request.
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
}

/// What enhancement does with a post-quantum history request against a server with `support`.
///
/// librustzcash starts the request no earlier than NU8 activation and issues none on a network
/// without an NU8 height (zcash/librustzcash#3735), so every request needs the server.
fn pq_history_action(support: PqTransparentSupport) -> PqHistoryAction {
    match support {
        PqTransparentSupport::Supported => PqHistoryAction::Fetch,
        PqTransparentSupport::Unsupported => PqHistoryAction::Skip(PqSkipReason::ServerUnsupported),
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
        }
        stats.skipped += 1;
    } else {
        debug!("TransactionsInvolvingAddress post-quantum skip (duplicate, already counted)");
    }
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

/// Skip guards 1-3 of [`fetch_address_history`] for one `TransactionsInvolvingAddress` request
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
///    post-quantum receiver's request is fetched over its first
///    [`PQ_HISTORY_MAX_WINDOW_BLOCKS`] blocks at most, its reply must stay within `pq_limits`
///    ([`PqReplyLimits`]), and its transactions are stored in [`in_storage_order`]. A
///    post-quantum reply over the count
///    limit for a window of more than one block is dropped unread and the first half of the
///    window is asked for instead, again and again until a reply fits; a reply over a byte
///    limit fails with [`SlipstreamError::MisbehavingServer`].
/// 5. On success: call `notify_address_checked` with `end - 1`, where `end` is the end of the
///    window the reply that fit covers (`block_range_end`, or less when the window was capped or
///    split, in which case the request is narrowed to match), so the wallet advances its check
///    watermark through that window and asks for the rest next. librustzcash accepts the
///    narrowed request: it records a receiver's history through the notified height when the
///    request starts at its first unchecked height. A failed stream or store
///    returns before it.
///
/// The skip guards (1-3) run in [`address_request_range_end`], before the caller opens a
/// connection; this function serves a request that passed them (4-5) with the address
/// they encoded. A post-quantum receiver's request comes here only when
/// [`pq_history_action`] says to fetch it, with its lookup address (`GetTaddressTxids` is
/// librustzcash's documented alias of `GetTaddressTransactions`).
///
/// This function is step 4, without the storing: it returns the reply, the request it answers
/// (narrowed when the window was capped or split) and the end of the range it covers.
/// [`store_address_history`] stores it and does step 5.
///
/// With [`AddressRange::ThroughTip`] (a legacy address's spend search asked through the chain
/// tip, see [`AddressGroup`]), a reply past [`WIDE_SPEND_SEARCH_MAX_TXS`] or
/// [`WIDE_SPEND_SEARCH_MAX_BYTES`] is dropped and the first part of the range is asked for
/// instead, until a reply fits. The wallet is then told that only that part was checked, so its
/// next request goes on from there, in this run or a later one: nothing has to be remembered
/// about the address.
async fn fetch_address_history(
    client: &mut LwdClient,
    tia: TransactionsInvolvingAddress,
    address: String,
    block_range_end: BlockHeight,
    range: AddressRange,
    pq_limits: PqReplyLimits,
    progress: Option<&Progress>,
) -> Result<AddressHistory, SlipstreamError> {
    let start = tia.block_range_start();
    let raw_txs;
    let mut tia = tia;
    let mut block_range_end = block_range_end;
    let mut splits: u32 = 0;
    match tia.address() {
        TransparentReceiver::PqP2sh(_) => {
            // The request runs to the chain tip, so only its first piece is fetched and recorded:
            // the wallet's next request continues from where the piece ends.
            let mut window_end = std::cmp::min(
                block_range_end,
                BlockHeight::from_u32(
                    u32::from(start).saturating_add(PQ_HISTORY_MAX_WINDOW_BLOCKS),
                ),
            );
            // A reply over the count limit splits the window: nothing of it is kept, and the
            // first half is asked for. Each pass of the loop halves a window of more than one
            // block, so it ends after at most 7 requests for a window of 121 blocks.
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
                tia = with_range(&tia, start, window_end)?;
                block_range_end = window_end;
            }
        }
        TransparentReceiver::Legacy(_) if range == AddressRange::ThroughTip => {
            // Each pass of the loop asks a shorter range, down to one block, which the count
            // limit does not apply to: it ends.
            let mut piece_end = block_range_end;
            let fetched = loop {
                let blocks = u32::from(piece_end).saturating_sub(u32::from(start));
                let mut received = WideReplyReceived::default();
                let result = grpc::get_taddress_txids_checked(
                    client,
                    address_filter(address.clone(), start, piece_end),
                    progress,
                    |raw| received.take(raw, blocks),
                )
                .await;
                if result.is_err() && received.overflow && blocks > 1 {
                    let shorter = received.shorter_end(start, piece_end);
                    debug!(
                        blocks,
                        shorter = u32::from(shorter).saturating_sub(u32::from(start)),
                        "wide spend search reply over its limits, asking a shorter range"
                    );
                    piece_end = shorter;
                    splits = splits.saturating_add(1);
                    continue;
                }
                break result;
            };
            raw_txs = fetched;
            if piece_end != block_range_end {
                tia = with_range(&tia, start, piece_end)?;
                block_range_end = piece_end;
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
    let raw_txs = raw_txs?;
    if let Some(p) = progress {
        p.touch(); // liveness: the address-history answer is forward progress
    }
    Ok(AddressHistory {
        raw_txs,
        request: tia,
        end: block_range_end,
        splits,
    })
}

/// Stores the transactions of `history` that its request's filter keeps, and notifies the wallet
/// that the request was checked through the last block of the range the reply covers (steps 4
/// and 5 of [`fetch_address_history`]). A failed store returns before the notification.
/// Returns the transactions it stored.
fn store_address_history(
    session: &mut WalletSession,
    network: &crate::network::SlipstreamNetwork,
    history: AddressHistory,
    stats: &mut EnhanceStats,
    progress: Option<&Progress>,
) -> Result<Vec<TxId>, SlipstreamError> {
    let AddressHistory {
        raw_txs,
        request: tia,
        end: block_range_end,
        splits: _,
    } = history;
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

    let mut stored = Vec::with_capacity(fetched.len());
    for FetchedTx { placement, tx, .. } in fetched {
        decrypt_and_store_transaction(network, session.db_mut(), &tx, placement.mined_height())
            .map_err(|e| SlipstreamError::wallet("decrypt_and_store (taddr)", &e))?;
        stored.push(tx.txid());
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

    Ok(stored)
}

/// One address history request fetched over `client` and stored, as one enhancement round does
/// for a request of its own: [`fetch_address_history`] over the window the wallet asked for, then
/// [`store_address_history`].
#[cfg(test)]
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
    let history = fetch_address_history(
        client,
        tia,
        address,
        block_range_end,
        AddressRange::AsIssued,
        pq_limits,
        progress,
    )
    .await
    .map_err(|e| {
        if e.counts_as_unreachable() {
            SlipstreamError::Wallet(format!("get_taddress_txids: {e}"))
        } else {
            e
        }
    })?;
    store_address_history(session, network, history, stats, progress).map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use prost::Message as _;
    use zcash_address::unified::{PqP2shReceiver, PqScheme};
    use zcash_keys::keys::transparent::pq::PqKeyIndex;
    use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

    use super::*;
    use crate::grpc::{GET_LIGHTD_INFO, lightd_info};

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
    fn pq_history_action_follows_the_server() {
        assert_eq!(
            pq_history_action(PqTransparentSupport::Supported),
            PqHistoryAction::Fetch
        );
        assert_eq!(
            pq_history_action(PqTransparentSupport::Unsupported),
            PqHistoryAction::Skip(PqSkipReason::ServerUnsupported)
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

    /// A request that runs far past [`PQ_HISTORY_MAX_WINDOW_BLOCKS`] blocks, as librustzcash
    /// issues one after a long time offline, is fetched over its first 121 blocks only, and
    /// that piece is recorded: the wallet's next request starts where the piece ended.
    #[tokio::test]
    async fn a_long_request_fetches_and_records_only_its_first_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 1_000);
        let request = pq_request(&mut session).expect("the receiver's history is due");
        assert_eq!(
            request.block_range_end(),
            Some(nu8 + 1_001),
            "the request runs to the chain tip"
        );

        let (outcome, seen, asked) = fetch_replies(
            &mut session,
            &request,
            vec![stream_reply(&[])],
            PQ_HISTORY_REPLY_LIMITS,
        )
        .await;
        outcome.expect("the first window is stored");
        assert_eq!(
            *seen.lock().expect("the fixture's record"),
            [GET_TADDRESS_TXIDS]
        );
        let first = u64::from(nu8 + 10);
        assert_eq!(asked, [(first, first + 120)], "the first 121 blocks only");
        assert_eq!(
            pq_request(&mut session).map(|next| next.block_range_start()),
            Some(request.block_range_start() + PQ_HISTORY_MAX_WINDOW_BLOCKS),
            "the first window was recorded"
        );
    }

    /// One pass catches a long request up window after window: each round fetches and records
    /// the next 121 blocks at most, from where the previous round's window ended, until the
    /// chain tip is checked.
    #[tokio::test]
    async fn a_long_request_continues_round_after_round() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 300);

        let replies = (0..3).map(|_| stream_reply(&[])).collect();
        let (transport, seen, bodies) = grpc::fixture_transport_requests(replies, false).await;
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

        assert_eq!(
            *seen.lock().expect("the fixture's record"),
            [GET_TADDRESS_TXIDS, GET_TADDRESS_TXIDS, GET_TADDRESS_TXIDS]
        );
        let asked: Vec<(u64, u64)> = bodies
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
        // 291 blocks: two full windows of 121 blocks, then the last 49.
        let first = u64::from(nu8 + 10);
        assert_eq!(
            asked,
            [
                (first, first + 120),
                (first + 121, first + 241),
                (first + 242, first + 290)
            ],
            "each round continues where the previous window ended"
        );
        assert_eq!(
            pq_request(&mut session),
            None,
            "the history is checked through the chain tip"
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

    /// With Tor on, the public isolated entry point runs over the connection its isolated
    /// connector opens: the server's post-quantum transparent support is asked there, and
    /// nothing goes over the host's client.
    #[tokio::test]
    async fn an_isolated_entry_asks_the_support_over_its_isolated_connection() {
        let (given, given_seen) = grpc::fixture_transport(lightd_info(false), false).await;
        let (isolated, isolated_seen) = grpc::fixture_transport(lightd_info(true), false).await;
        let mut connection = entry_connection(
            &LwdClient::new(given),
            Some(move || -> ConnectFuture<'static> {
                Box::pin(std::future::ready(Ok(TrackedConnection::plain(
                    isolated.clone(),
                ))))
            }),
        );

        let support = ServerAdvertisement
            .pq_transparent_support(&mut connection)
            .await
            .expect("the isolated connection answers");

        assert_eq!(support, PqTransparentSupport::Supported);
        assert_eq!(
            isolated_seen
                .lock()
                .expect("the fixture's record")
                .as_deref(),
            Some(GET_LIGHTD_INFO)
        );
        assert_eq!(
            given_seen.lock().expect("the fixture's record").as_deref(),
            None,
            "nothing goes over the host's client"
        );
    }

    /// With Tor off, the public entry point asks the support over the host's client.
    #[tokio::test]
    async fn a_direct_entry_asks_the_support_over_its_client() {
        let (given, given_seen) = grpc::fixture_transport(lightd_info(true), false).await;
        let mut connection = entry_connection(
            &LwdClient::new(given),
            None::<fn() -> ConnectFuture<'static>>,
        );

        let support = ServerAdvertisement
            .pq_transparent_support(&mut connection)
            .await
            .expect("the client answers");

        assert_eq!(support, PqTransparentSupport::Supported);
        assert_eq!(
            given_seen.lock().expect("the fixture's record").as_deref(),
            Some(GET_LIGHTD_INFO)
        );
    }

    /// On a custom network Slipstream does not know NU8's height (its activation heights have no
    /// NU8 field yet). librustzcash issues post-quantum history requests only from NU8
    /// activation (zcash/librustzcash#3735), so the wallet issues none here: the pass asks no
    /// server and opens no connection.
    #[tokio::test]
    async fn a_custom_network_issues_no_post_quantum_history_request() {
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
        assert_eq!(pq_request(&mut session), None, "no history request");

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

        assert_eq!(support.asked, 0, "the server's support was not asked");
        assert_eq!(connects.get(), 0, "no connection was opened");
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

    /// History before NU8 cannot hold a post-quantum output, so librustzcash requests none of
    /// it (zcash/librustzcash#3735): a wallet whose chain tip is below NU8 issues no request, and
    /// once the tip passes NU8 the receiver's history request starts at NU8.
    #[tokio::test]
    async fn pre_upgrade_history_is_not_requested() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let birthday = nu8 - 20_000;
        let mut session = pq_wallet(&dir, birthday, nu8 - 1);
        assert_eq!(
            pq_request(&mut session),
            None,
            "no history request below NU8"
        );

        let connects = std::cell::Cell::new(0u32);
        let mut support = Advertises::new(PqTransparentSupport::Supported);
        pass_without_server(&mut session, &connects, &mut support, SystemTime::now()).await;
        assert_eq!(connects.get(), 0, "no connection was opened");
        assert_eq!(support.asked, 0, "the server's support was not asked");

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

    // ── Spend search: one fetch per address and range, one connection per address ──

    /// The first block of the test wallets, and of the outputs queued in them: after Blossom, so
    /// the wallet's spend search windows are 41 blocks.
    const SPEND_SEARCH_FIRST: u32 = 663_150;

    /// A mainnet wallet in `dir` with one account, born just before [`SPEND_SEARCH_FIRST`], and
    /// its chain tip at `tip`.
    fn spend_search_wallet(dir: &tempfile::TempDir, tip: u32) -> WalletSession {
        let mut session = fresh_wallet(dir);
        let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(
            &session.network,
            crate::wallet_session::TEST_UFVK,
        )
        .expect("decode TEST_UFVK");
        let birthday = zcash_client_backend::proto::service::TreeState {
            network: "main".into(),
            height: u64::from(SPEND_SEARCH_FIRST) - 1,
            hash: "0".repeat(64),
            time: 1,
            ..Default::default()
        };
        session.import_account(&ufvk, birthday).expect("import");
        session.update_chain_tip(u64::from(tip)).expect("chain tip");
        session
    }

    /// Stores an unspent output of the wallet's `receiver`-th external transparent address,
    /// mined at `height` in a transaction of its own (`id` makes its txid), and queues the search
    /// for its spend, as storing a wallet transaction does. Returns the address.
    fn queue_spend_search(dir: &tempfile::TempDir, receiver: u32, id: u8, height: u32) -> String {
        let db = rusqlite::Connection::open(dir.path().join("data.db")).expect("side connection");
        let (address_id, account_id, address): (i64, i64, String) = db
            .query_row(
                "SELECT id, account_id, cached_transparent_receiver_address FROM addresses
                 WHERE key_scope = 0 AND cached_transparent_receiver_address IS NOT NULL
                 ORDER BY transparent_child_index LIMIT 1 OFFSET ?1",
                [receiver],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("an external transparent address of the account");
        db.execute(
            "INSERT INTO transactions (txid, mined_height, min_observed_height)
             VALUES (?1, ?2, ?2)",
            rusqlite::params![&[id; 32][..], height],
        )
        .expect("a mined transaction");
        let transaction = db.last_insert_rowid();
        db.execute(
            "INSERT INTO transparent_received_outputs
                 (transaction_id, output_index, account_id, address, script, value_zat, address_id)
             VALUES (?1, 0, ?2, ?3, ?4, 100000, ?5)",
            rusqlite::params![
                transaction,
                account_id,
                address,
                script_of(&address),
                address_id
            ],
        )
        .expect("an unspent output");
        db.execute(
            "INSERT INTO transparent_spend_search_queue (address, transaction_id, output_index)
             VALUES (?1, ?2, 0)",
            rusqlite::params![address, transaction],
        )
        .expect("a queued spend search");
        address
    }

    /// The script that pays the mainnet transparent address `address`.
    fn script_of(address: &str) -> Vec<u8> {
        let decoded = transparent::address::TransparentAddress::decode(
            &crate::network::SlipstreamNetwork::MAIN,
            address,
        )
        .expect("a transparent address");
        match decoded {
            transparent::address::TransparentAddress::PublicKeyHash(hash) => {
                [&[0x76, 0xa9, 0x14][..], &hash[..], &[0x88, 0xac][..]].concat()
            }
            transparent::address::TransparentAddress::ScriptHash(hash) => {
                [&[0xa9, 0x14][..], &hash[..], &[0x87][..]].concat()
            }
        }
    }

    /// The height through which each stored output is known unspent, in the order stored.
    fn checked_heights(dir: &tempfile::TempDir) -> Vec<Option<u32>> {
        let db = rusqlite::Connection::open(dir.path().join("data.db")).expect("side connection");
        let mut rows = db
            .prepare(
                "SELECT max_observed_unspent_height FROM transparent_received_outputs ORDER BY id",
            )
            .expect("a query");
        rows.query_map([], |row| row.get(0))
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("heights")
    }

    /// The spend searches the wallet is due.
    fn spend_searches(session: &mut WalletSession) -> Vec<TransactionsInvolvingAddress> {
        session
            .db_mut()
            .transaction_data_requests()
            .expect("requests")
            .into_iter()
            .filter_map(|request| match request {
                TransactionDataRequest::TransactionsInvolvingAddress(tia)
                    if is_spend_search(&tia) =>
                {
                    Some(tia)
                }
                _ => None,
            })
            .collect()
    }

    /// The address and the inclusive block range of each request a fixture server answered.
    fn asked_of(bodies: &Arc<std::sync::Mutex<Vec<Vec<u8>>>>) -> Vec<(String, u32, u32)> {
        bodies
            .lock()
            .expect("the fixture's record")
            .iter()
            .map(|body| {
                let filter = TransparentAddressBlockFilter::decode(&body[..]).expect("a filter");
                let range = filter.range.expect("a range");
                let height = |id: Option<BlockId>| {
                    u32::try_from(id.expect("a height").height).expect("a block height")
                };
                (filter.address, height(range.start), height(range.end))
            })
            .collect()
    }

    /// The servers of a test, by the address whose requests they answer.
    type Servers =
        HashMap<String, std::collections::VecDeque<Result<grpc::LwdTransport, SlipstreamError>>>;

    /// Address connections for tests: each connect for an address takes the next of the address's
    /// `servers`, and the connections are kept as the Tor client keeps them
    /// ([`crate::connector::AddressConnections`]).
    #[derive(Default)]
    struct FixtureConnections {
        kept: crate::connector::AddressConnections,
        servers: Servers,
        /// The address of each connection opened, in order.
        opened: Vec<String>,
        /// The address of each connection dropped, in order.
        forgotten: Vec<String>,
    }

    impl FixtureConnections {
        fn endpoint() -> Endpoint {
            Endpoint {
                host: "server.invalid".into(),
                port: 443,
                tls: true,
            }
        }

        /// The next connect for `address` opens a connection to `server`, or fails with it.
        fn serve(&mut self, address: &str, server: Result<grpc::LwdTransport, SlipstreamError>) {
            self.servers
                .entry(address.to_owned())
                .or_default()
                .push_back(server);
        }
    }

    impl AddressConnector for FixtureConnections {
        async fn connect(
            &mut self,
            address: &str,
        ) -> Result<(TrackedConnection, ConnectionUse), SlipstreamError> {
            let (servers, opened) = (&mut self.servers, &mut self.opened);
            self.kept
                .get_or_open(
                    &OhttpNetworks::default(),
                    &Self::endpoint(),
                    address,
                    Instant::now(),
                    || {
                        opened.push(address.to_owned());
                        let server = servers
                            .get_mut(address)
                            .and_then(std::collections::VecDeque::pop_front)
                            .expect("a server for every connect");
                        std::future::ready(server.map(TrackedConnection::plain))
                    },
                )
                .await
        }

        fn forget(&mut self, address: &str) {
            self.forgotten.push(address.to_owned());
            self.kept.forget(&Self::endpoint(), address);
        }
    }

    /// A fixture server that answers `replies` address history requests with no transactions.
    async fn quiet_server(
        replies: usize,
    ) -> (
        grpc::LwdTransport,
        grpc::SeenPaths,
        Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    ) {
        grpc::fixture_transport_requests((0..replies).map(|_| stream_reply(&[])).collect(), false)
            .await
    }

    /// One enhancement pass with the address history requests over `connections` (Tor on), or
    /// over `connection` when there are none (Tor off).
    async fn spend_search_pass<F, Fut, A>(
        session: &mut WalletSession,
        connection: &mut LazyConnection<TrackedConnection, F>,
        connections: Option<&mut A>,
        options: EnhanceOptions,
        skipped_keys: &mut HashSet<String>,
    ) -> Result<EnhanceStats, SlipstreamError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<TrackedConnection, SlipstreamError>>,
        A: AddressConnector,
    {
        run_enhancement_pass_over(
            session,
            connection,
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            skipped_keys,
            &mut None,
            None,
            options,
            connections,
            None,
        )
        .await
    }

    const WIDE: EnhanceOptions = EnhanceOptions {
        wide_spend_search: true,
        ..EnhanceOptions::PLAIN
    };
    const WINDOWS: EnhanceOptions = EnhanceOptions::PLAIN;

    /// The wallet issues one spend search per output. Three outputs of one address with the same
    /// unchecked range give three equal requests per round: each round fetches the range once,
    /// and the one answer records all three outputs as checked.
    #[tokio::test]
    async fn outputs_of_one_address_and_range_share_one_fetch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = spend_search_wallet(&dir, SPEND_SEARCH_FIRST + 250);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        queue_spend_search(&dir, 0, 2, SPEND_SEARCH_FIRST);
        queue_spend_search(&dir, 0, 3, SPEND_SEARCH_FIRST);
        assert_eq!(spend_searches(&mut session).len(), 3, "one per output");

        let (transport, seen, bodies) = quiet_server(3).await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("the server answers");

        assert_eq!(
            *seen.lock().expect("the fixture's record"),
            [GET_TADDRESS_TXIDS, GET_TADDRESS_TXIDS, GET_TADDRESS_TXIDS],
            "one fetch per round"
        );
        let first = SPEND_SEARCH_FIRST;
        assert_eq!(
            asked_of(&bodies),
            [
                (address.clone(), first, first + 40),
                (address.clone(), first + 41, first + 81),
                (address, first + 82, first + 122),
            ],
            "the wallet's 41-block windows, each asked once"
        );
        assert_eq!(stats.address_requests, 9);
        assert_eq!(stats.address_fetches, 3);
        assert_eq!(stats.address_duplicates, 6);
        assert_eq!(stats.wide_fetches, 0);
        assert_eq!(stats.addresses, 1);
        assert_eq!(
            checked_heights(&dir),
            [Some(first + 122); 3],
            "every output is recorded as checked through the last window"
        );
    }

    /// Requests of one address over different ranges are fetched separately, over the one
    /// connection of the address; another address gets a connection of its own, and nothing goes
    /// over the run's own connection.
    #[tokio::test]
    async fn the_requests_of_an_address_share_its_connection_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A tip within one window of every output: one round checks them through the tip.
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let first = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        queue_spend_search(&dir, 0, 2, SPEND_SEARCH_FIRST + 10);
        let second = queue_spend_search(&dir, 1, 3, SPEND_SEARCH_FIRST);
        assert_ne!(first, second);

        let mut connections = FixtureConnections::default();
        let (first_server, _, first_bodies) = quiet_server(2).await;
        let (second_server, _, second_bodies) = quiet_server(2).await;
        connections.serve(&first, Ok(first_server));
        connections.serve(&second, Ok(second_server));
        let own_connects = std::cell::Cell::new(0u32);
        let stats = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            Some(&mut connections),
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("the servers answer");

        let mut opened = connections.opened.clone();
        opened.sort();
        let mut expected = vec![first.clone(), second.clone()];
        expected.sort();
        assert_eq!(opened, expected, "one connection per address");
        let mut asked = asked_of(&first_bodies);
        asked.sort();
        assert_eq!(
            asked,
            [
                (first.clone(), SPEND_SEARCH_FIRST, tip),
                (first, SPEND_SEARCH_FIRST + 10, tip),
            ],
            "both ranges of the first address over its connection"
        );
        assert_eq!(
            asked_of(&second_bodies),
            [(second, SPEND_SEARCH_FIRST, tip)],
            "the second address over its own"
        );
        assert_eq!(stats.address_connects, 2);
        assert_eq!(stats.address_connection_reuses, 1);
        assert_eq!(stats.address_fetches, 3);
        assert_eq!(stats.addresses, 2);
        assert_eq!(
            own_connects.get(),
            0,
            "nothing over the run's own connection"
        );
        assert!(connections.forgotten.is_empty());
    }

    /// The connection of an address serves its windows round after round, and run after run of
    /// the same session.
    #[tokio::test]
    async fn an_address_connection_is_reused_across_rounds_and_runs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = spend_search_wallet(&dir, SPEND_SEARCH_FIRST + 250);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        let mut connections = FixtureConnections::default();
        let (server, seen, _) = quiet_server(6).await;
        connections.serve(&address, Ok(server));
        let own_connects = std::cell::Cell::new(0u32);
        let mut reuses = 0;
        for _run in 0..2 {
            let stats = spend_search_pass(
                &mut session,
                &mut no_server(&own_connects),
                Some(&mut connections),
                WINDOWS,
                &mut HashSet::new(),
            )
            .await
            .expect("the server answers");
            assert_eq!(stats.address_fetches, 3, "three rounds, a window each");
            reuses += stats.address_connection_reuses;
        }

        assert_eq!(connections.opened, [address], "one connect in all");
        assert_eq!(reuses, 5);
        assert_eq!(seen.lock().expect("the fixture's record").len(), 6);
        assert_eq!(
            checked_heights(&dir),
            [Some(SPEND_SEARCH_FIRST + 245)],
            "six windows of 41 blocks"
        );
    }

    /// A request that fails on its connection is retried once on a fresh connection for the same
    /// address, and the failed one is dropped.
    #[tokio::test]
    async fn a_failed_request_is_retried_once_on_a_fresh_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        let mut connections = FixtureConnections::default();
        // Unavailable (14), as a broken circuit or relay reads.
        let (failing, failing_seen, _) =
            grpc::fixture_transport_requests(vec![grpc::grpc_status_reply("14")], false).await;
        let (healthy, _, healthy_bodies) = quiet_server(1).await;
        connections.serve(&address, Ok(failing));
        connections.serve(&address, Ok(healthy));
        let own_connects = std::cell::Cell::new(0u32);
        let stats = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            Some(&mut connections),
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("the retry is answered");

        assert_eq!(
            connections.opened,
            [address.clone(), address.clone()],
            "a fresh connection for the retry"
        );
        assert_eq!(connections.forgotten, std::slice::from_ref(&address));
        assert_eq!(failing_seen.lock().expect("the fixture's record").len(), 1);
        assert_eq!(
            asked_of(&healthy_bodies),
            [(address, SPEND_SEARCH_FIRST, tip)]
        );
        assert_eq!(stats.address_retries, 1);
        assert_eq!(stats.address_failures, 0);
        assert_eq!(stats.address_latency.count(), 2);
        assert_eq!(checked_heights(&dir), [Some(tip)]);
    }

    /// An address whose request fails again on its retry is given up for the run: it is not
    /// recorded as checked and not asked again in the run's later rounds, and the run goes on
    /// to the other addresses and succeeds.
    #[tokio::test]
    async fn an_address_given_up_does_not_fail_the_others() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let failing = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        let healthy = queue_spend_search(&dir, 1, 2, SPEND_SEARCH_FIRST);

        let mut connections = FixtureConnections::default();
        for _ in 0..2 {
            connections.serve(
                &failing,
                Err(SlipstreamError::Transport("no circuit in this test".into())),
            );
        }
        let (server, _, bodies) = quiet_server(1).await;
        connections.serve(&healthy, Ok(server));
        let own_connects = std::cell::Cell::new(0u32);
        let stats = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            Some(&mut connections),
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("one address given up does not fail the run");

        assert_eq!(
            connections
                .opened
                .iter()
                .filter(|address| **address == failing)
                .count(),
            2,
            "one try and one retry, and no more in the run's later rounds"
        );
        assert_eq!(asked_of(&bodies), [(healthy, SPEND_SEARCH_FIRST, tip)]);
        assert_eq!(stats.address_retries, 1);
        assert_eq!(stats.address_failures, 1);
        assert_eq!(
            checked_heights(&dir),
            [None, Some(tip)],
            "only the answered address is recorded as checked"
        );
        assert_eq!(
            spend_searches(&mut session).len(),
            1,
            "the wallet still asks for the address given up"
        );
    }

    /// A run gives up at most [`MAX_FAILED_ADDRESSES_PER_RUN`] addresses: with the third it
    /// stops with that failure, after one try and one retry for each.
    #[tokio::test]
    async fn a_run_stops_after_three_addresses_given_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = spend_search_wallet(&dir, SPEND_SEARCH_FIRST + 20);
        let mut connections = FixtureConnections::default();
        for receiver in 0..4 {
            let address =
                queue_spend_search(&dir, receiver, 1 + receiver as u8, SPEND_SEARCH_FIRST);
            for _ in 0..2 {
                connections.serve(
                    &address,
                    Err(SlipstreamError::Transport("no circuit in this test".into())),
                );
            }
        }
        let own_connects = std::cell::Cell::new(0u32);
        let err = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            Some(&mut connections),
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect_err("the third address given up stops the run");

        assert!(matches!(err, SlipstreamError::Transport(_)), "{err}");
        assert_eq!(
            connections.opened.len(),
            2 * MAX_FAILED_ADDRESSES_PER_RUN,
            "the fourth address is not tried"
        );
        assert_eq!(checked_heights(&dir), [None; 4]);
    }

    /// A rate limit is not retried on a fresh connection, which would reach the same paused
    /// relay: it ends the run at once, for the caller's backoff.
    #[tokio::test]
    async fn a_rate_limited_connect_is_not_retried() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = spend_search_wallet(&dir, SPEND_SEARCH_FIRST + 20);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        let mut connections = FixtureConnections::default();
        connections.serve(
            &address,
            Err(SlipstreamError::RateLimited("paused in this test".into())),
        );
        let own_connects = std::cell::Cell::new(0u32);
        let err = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            Some(&mut connections),
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect_err("the rate limit ends the run");
        assert!(matches!(err, SlipstreamError::RateLimited(_)), "{err}");
        assert_eq!(connections.opened.len(), 1);
    }

    /// With the wide spend search, every search of one address is answered by one request from
    /// the lowest of their starts through the chain tip, and the wallet records every output of
    /// the address as checked through the tip: it issues no further search for it.
    #[tokio::test]
    async fn a_wide_spend_search_asks_once_through_the_tip() {
        let dir = tempfile::tempdir().expect("tempdir");
        // 250 blocks: seven of the wallet's 41-block windows.
        let tip = SPEND_SEARCH_FIRST + 250;
        let mut session = spend_search_wallet(&dir, tip);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST + 30);
        queue_spend_search(&dir, 0, 2, SPEND_SEARCH_FIRST);
        queue_spend_search(&dir, 0, 3, SPEND_SEARCH_FIRST + 30);

        let mut connections = FixtureConnections::default();
        let (server, seen, bodies) = quiet_server(1).await;
        connections.serve(&address, Ok(server));
        let own_connects = std::cell::Cell::new(0u32);
        let stats = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            Some(&mut connections),
            WIDE,
            &mut HashSet::new(),
        )
        .await
        .expect("the server answers");

        assert_eq!(
            *seen.lock().expect("the fixture's record"),
            [GET_TADDRESS_TXIDS]
        );
        assert_eq!(
            asked_of(&bodies),
            [(address.clone(), SPEND_SEARCH_FIRST, tip)],
            "one request, from the lowest start through the tip"
        );
        assert_eq!(stats.address_requests, 3);
        assert_eq!(stats.address_fetches, 1);
        assert_eq!(stats.wide_fetches, 1);
        assert_eq!(stats.address_duplicates, 2);
        assert_eq!(connections.opened, [address]);
        assert_eq!(
            checked_heights(&dir),
            [Some(tip); 3],
            "every output is recorded as checked through the tip"
        );
        assert!(
            spend_searches(&mut session).is_empty(),
            "the walk ended in one request"
        );
    }

    /// Without the wide spend search the same wallet is asked window by window, as before.
    #[tokio::test]
    async fn without_the_wide_spend_search_the_windows_are_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = spend_search_wallet(&dir, SPEND_SEARCH_FIRST + 250);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        let (transport, _, bodies) = quiet_server(3).await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("the server answers");

        assert_eq!(
            asked_of(&bodies).first(),
            Some(&(address, SPEND_SEARCH_FIRST, SPEND_SEARCH_FIRST + 40))
        );
        assert_eq!(
            spend_searches(&mut session).len(),
            1,
            "the walk goes on in the next run"
        );
    }

    /// A wide reply past its limits is dropped as soon as the transaction past the limit
    /// arrives, and the first part of the range is asked for instead. The wallet records that
    /// part, and its next request goes on from there through the tip. Nothing about the address
    /// is kept for the rest of the pass or for the next one: a later pass does not download the
    /// oversized reply again.
    #[tokio::test]
    async fn a_wide_reply_over_its_limits_is_asked_again_over_a_shorter_range() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 250;
        let mut session = spend_search_wallet(&dir, tip);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        let too_many: Vec<Vec<u8>> = (0..=WIDE_SPEND_SEARCH_MAX_TXS)
            .map(|_| {
                RawTransaction {
                    data: Vec::new(),
                    height: u64::from(SPEND_SEARCH_FIRST),
                }
                .encode_to_vec()
            })
            .collect();
        let (transport, _, bodies) = grpc::fixture_transport_requests(
            vec![
                stream_reply(&too_many),
                stream_reply(&[]),
                stream_reply(&[]),
            ],
            false,
        )
        .await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        let mut skipped_keys = HashSet::new();
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            WIDE,
            &mut skipped_keys,
        )
        .await
        .expect("the shorter ranges are answered");

        let first = SPEND_SEARCH_FIRST;
        assert_eq!(
            asked_of(&bodies),
            [
                (address.clone(), first, tip),
                (address.clone(), first, first + 124),
                (address.clone(), first + 125, tip),
            ],
            "the wide request, its first half, then the rest through the tip"
        );
        assert_eq!(stats.wide_fetches, 2);
        assert_eq!(stats.wide_splits, 1);
        assert_eq!(stats.wide_fallbacks, 0);
        assert!(
            !skipped_keys.contains(&wide_fallback_key(&address)),
            "the address is not marked for its windows"
        );
        assert_eq!(checked_heights(&dir), [Some(tip)]);

        // The next pass starts with no record of the address and has nothing left to ask: a
        // server that would fail any request is not reached.
        let own_connects = std::cell::Cell::new(0u32);
        let next = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            None::<&mut FixtureConnections>,
            WIDE,
            &mut HashSet::new(),
        )
        .await
        .expect("nothing to ask");
        assert_eq!(next.address_fetches, 0);
        assert_eq!(own_connects.get(), 0);
    }

    /// A reply that keeps going past the limits is asked over shorter and shorter ranges, down
    /// to one block. The count limit does not apply to one block, so the search always ends.
    #[tokio::test]
    async fn a_wide_range_is_shortened_down_to_one_block() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 3;
        let mut session = spend_search_wallet(&dir, tip);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        let too_many: Vec<Vec<u8>> = (0..=WIDE_SPEND_SEARCH_MAX_TXS)
            .map(|_| {
                RawTransaction {
                    data: Vec::new(),
                    height: 0,
                }
                .encode_to_vec()
            })
            .collect();
        // 4 blocks, then 2, both over; the single block answers, and so does the rest.
        let (transport, _, bodies) = grpc::fixture_transport_requests(
            vec![
                stream_reply(&too_many),
                stream_reply(&too_many),
                stream_reply(&[]),
                stream_reply(&[]),
            ],
            false,
        )
        .await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            WIDE,
            &mut HashSet::new(),
        )
        .await
        .expect("the single block is answered");

        let first = SPEND_SEARCH_FIRST;
        assert_eq!(
            asked_of(&bodies),
            [
                (address.clone(), first, tip),
                (address.clone(), first, first + 1),
                (address.clone(), first, first),
                (address.clone(), first + 1, tip),
            ]
        );
        assert_eq!(stats.wide_splits, 2);
        assert_eq!(checked_heights(&dir), [Some(tip)]);
    }

    /// The shorter range after a reply over the limits: up to the highest block received when
    /// that is inside the range, else the first half; always shorter, never empty.
    #[test]
    fn the_shorter_range_follows_the_reply_or_halves() {
        let height = BlockHeight::from_u32;
        let received = |highest: u64| WideReplyReceived {
            highest,
            overflow: true,
            ..WideReplyReceived::default()
        };
        // In block order the reply stopped inside block 140: 100..140 is what fitted.
        assert_eq!(
            received(140).shorter_end(height(100), height(1_000)),
            height(140)
        );
        // Everything in the first block, heights out of the range, or none: half.
        for highest in [100, 99, 0, 1_000, 5_000, u64::MAX] {
            assert_eq!(
                received(highest).shorter_end(height(100), height(1_000)),
                height(550),
                "highest {highest}"
            );
        }
        // Two blocks become one; one block is not asked to be shortened, and would stay one.
        assert_eq!(
            received(0).shorter_end(height(100), height(102)),
            height(101)
        );
        assert_eq!(
            received(101).shorter_end(height(100), height(102)),
            height(101)
        );

        // One block has no count limit, only the byte limit.
        let mut one_block = WideReplyReceived::default();
        let mut several = WideReplyReceived::default();
        let empty = || RawTransaction {
            data: Vec::new(),
            height: 100,
        };
        for _ in 0..WIDE_SPEND_SEARCH_MAX_TXS {
            one_block.take(empty(), 1).expect("within the limits");
            several.take(empty(), 2).expect("within the limits");
        }
        one_block
            .take(empty(), 1)
            .expect("no count limit for one block");
        assert!(several.take(empty(), 2).is_err());
        assert!(several.overflow && !one_block.overflow);
        let big = RawTransaction {
            data: vec![0; WIDE_SPEND_SEARCH_MAX_BYTES + 1],
            height: 100,
        };
        assert!(one_block.take(big, 1).is_err());
        assert!(one_block.overflow);
    }

    /// With Tor off the address requests go over the run's own connection. A request that fails
    /// on it is retried on a fresh one: the run connects again instead of sending the retry
    /// over the connection that just failed.
    #[tokio::test]
    async fn with_tor_off_a_failed_request_is_retried_on_a_fresh_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        // Unavailable (14), as a connection that went away reads. It has no second answer: a
        // retry over it would find the fixture closed.
        let (failing, failing_seen, _) =
            grpc::fixture_transport_requests(vec![grpc::grpc_status_reply("14")], false).await;
        let (healthy, _, healthy_bodies) = quiet_server(1).await;
        let mut servers = std::collections::VecDeque::from([failing, healthy]);
        let connects = std::cell::Cell::new(0u32);
        let mut connection = LazyConnection::new(|| {
            connects.set(connects.get() + 1);
            let server = servers.pop_front().expect("a server for every connect");
            std::future::ready(Ok(TrackedConnection::plain(server)))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("the retry is answered");

        assert_eq!(connects.get(), 2, "a fresh connection for the retry");
        assert_eq!(failing_seen.lock().expect("the fixture's record").len(), 1);
        assert_eq!(
            asked_of(&healthy_bodies),
            [(address, SPEND_SEARCH_FIRST, tip)]
        );
        assert_eq!(stats.address_retries, 1);
        assert_eq!(stats.address_failures, 0);
        assert_eq!(checked_heights(&dir), [Some(tip)]);
    }

    /// The engine's last run of a pass goes over the connection the pass has used since it
    /// started ([`LazyConnection::starting_with`]). A request that fails on it is retried on a
    /// connection opened for the retry, not on that one again.
    #[tokio::test]
    async fn a_run_over_a_held_connection_retries_on_a_new_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        // The held connection went silent: unavailable (14), and it has no second answer.
        let (held, held_seen, _) =
            grpc::fixture_transport_requests(vec![grpc::grpc_status_reply("14")], false).await;
        let (fresh, _, fresh_bodies) = quiet_server(1).await;
        let reconnects = std::cell::Cell::new(0u32);
        let mut connection = LazyConnection::starting_with(TrackedConnection::plain(held), || {
            reconnects.set(reconnects.get() + 1);
            std::future::ready(Ok(TrackedConnection::plain(fresh.clone())))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("the retry is answered");

        assert_eq!(held_seen.lock().expect("the fixture's record").len(), 1);
        assert_eq!(reconnects.get(), 1, "one connection opened, for the retry");
        assert_eq!(
            asked_of(&fresh_bodies),
            [(address, SPEND_SEARCH_FIRST, tip)]
        );
        assert_eq!((stats.address_retries, stats.address_failures), (1, 0));
        assert_eq!(checked_heights(&dir), [Some(tip)]);
    }

    /// A run over the host's client has no other connection to retry on
    /// ([`LazyConnection::fixed`]): a failed request is given up at once, not sent again over
    /// the connection that just failed.
    #[tokio::test]
    async fn a_run_over_the_hosts_client_does_not_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

        // One answer only: a second request over it would find the fixture closed.
        let (only, seen, _) =
            grpc::fixture_transport_requests(vec![grpc::grpc_status_reply("14")], false).await;
        let mut connection = LazyConnection::fixed(move || {
            std::future::ready(Ok(TrackedConnection::plain(only.clone())))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            WINDOWS,
            &mut HashSet::new(),
        )
        .await
        .expect("one address given up does not fail the run");

        assert_eq!(seen.lock().expect("the fixture's record").len(), 1);
        assert_eq!((stats.address_retries, stats.address_failures), (0, 1));
        assert_eq!(checked_heights(&dir), [None]);
    }

    /// A wide request that was sent and failed marks the address for its windows for the rest
    /// of the pass. A connection that never opened does not: the request was not sent, so
    /// nothing says it is too much for the server.
    #[tokio::test]
    async fn only_a_wide_request_that_was_sent_falls_back_to_the_windows() {
        for (sent, expect_fallback) in [(true, true), (false, false)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let tip = SPEND_SEARCH_FIRST + 250;
            let mut session = spend_search_wallet(&dir, tip);
            let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);

            let mut connections = FixtureConnections::default();
            for _ in 0..2 {
                let server = if sent {
                    let (failing, _, _) = grpc::fixture_transport_requests(
                        vec![grpc::grpc_status_reply("14")],
                        false,
                    )
                    .await;
                    Ok(failing)
                } else {
                    Err(SlipstreamError::Transport("no circuit in this test".into()))
                };
                connections.serve(&address, server);
            }
            let own_connects = std::cell::Cell::new(0u32);
            let mut skipped_keys = HashSet::new();
            let stats = spend_search_pass(
                &mut session,
                &mut no_server(&own_connects),
                Some(&mut connections),
                WIDE,
                &mut skipped_keys,
            )
            .await
            .expect("one address given up does not fail the run");

            assert_eq!(stats.address_failures, 1, "sent: {sent}");
            assert_eq!(
                stats.wide_fallbacks,
                u64::from(expect_fallback),
                "sent: {sent}"
            );
            assert_eq!(
                skipped_keys.contains(&wide_fallback_key(&address)),
                expect_fallback,
                "sent: {sent}"
            );
        }
    }

    /// A spend search request of the wallet for `address` (20 bytes of it) over `start..end`.
    fn spend_search_job(address: u8, start: u32, end: u32) -> AddressJob {
        let request = TransactionDataRequest::transactions_involving_address(
            transparent::address::TransparentAddress::PublicKeyHash([address; 20]),
            BlockHeight::from_u32(start),
            Some(BlockHeight::from_u32(end)),
            None,
            TransactionStatusFilter::Mined,
            OutputStatusFilter::All,
        );
        let TransactionDataRequest::TransactionsInvolvingAddress(tia) = request else {
            panic!("an address request");
        };
        AddressJob {
            tia,
            address: format!("address-{address}"),
            end: BlockHeight::from_u32(end),
            serves: RoundServed::OtherRequests,
        }
    }

    /// The (address, start, end, requests answered, wide) of each group.
    fn planned(groups: &[AddressGroup]) -> Vec<(&str, u32, u32, u64, bool)> {
        groups
            .iter()
            .map(|group| {
                (
                    group.address.as_str(),
                    u32::from(group.start),
                    u32::from(group.end),
                    group.answers,
                    group.range == AddressRange::ThroughTip,
                )
            })
            .collect()
    }

    /// Window by window, only equal requests share a fetch; addresses never share one.
    #[test]
    fn equal_requests_are_grouped_and_addresses_are_kept_apart() {
        let jobs = vec![
            spend_search_job(1, 100, 141),
            spend_search_job(2, 100, 141),
            spend_search_job(1, 100, 141),
            spend_search_job(1, 120, 161),
            spend_search_job(2, 100, 141),
        ];
        let groups = plan_address_groups(jobs, None, |_| false);
        assert_eq!(
            planned(&groups),
            [
                ("address-1", 100, 141, 2, false),
                ("address-2", 100, 141, 2, false),
                ("address-1", 120, 161, 1, false),
            ]
        );
        for group in &groups {
            assert_eq!(group.request().expect("a request"), group.first);
        }
    }

    /// With the wide spend search, the searches of one address share one fetch from their
    /// lowest start through the tip; an address marked for its windows, and a request that is
    /// not a spend search, keep the range the wallet asked for.
    #[test]
    fn the_wide_spend_search_groups_by_address() {
        let tip = BlockHeight::from_u32(1_000);
        let mut open_ended = spend_search_job(3, 100, 141);
        let TransactionDataRequest::TransactionsInvolvingAddress(tia) =
            TransactionDataRequest::transactions_involving_address(
                transparent::address::TransparentAddress::PublicKeyHash([3; 20]),
                BlockHeight::from_u32(100),
                None,
                None,
                TransactionStatusFilter::All,
                OutputStatusFilter::All,
            )
        else {
            panic!("an address request");
        };
        assert!(!is_spend_search(&tia));
        open_ended.tia = tia;
        open_ended.end = tip + 1;
        let jobs = vec![
            spend_search_job(1, 300, 341),
            spend_search_job(2, 500, 541),
            spend_search_job(1, 100, 141),
            spend_search_job(4, 200, 241),
            open_ended,
        ];
        let groups = plan_address_groups(jobs, Some(tip), |address| address == "address-4");
        assert_eq!(
            planned(&groups),
            [
                ("address-1", 100, 1_001, 2, true),
                ("address-2", 500, 1_001, 1, true),
                ("address-4", 200, 241, 1, false),
                ("address-3", 100, 1_001, 1, false),
            ]
        );
        let widened = groups
            .first()
            .expect("a group")
            .request()
            .expect("a request");
        assert_eq!(widened.block_range_start(), BlockHeight::from_u32(100));
        assert_eq!(widened.block_range_end(), Some(tip + 1));
        assert!(is_spend_search(&widened));
    }

    /// Latencies keep their count, total, shortest and longest, alone and merged.
    #[test]
    fn latency_keeps_min_mean_and_max() {
        let mut latency = Latency::default();
        assert_eq!(latency.mean(), Duration::ZERO);
        for millis in [300, 100, 200] {
            latency.record(Duration::from_millis(millis));
        }
        assert_eq!(latency.count(), 3);
        assert_eq!(latency.shortest(), Some(Duration::from_millis(100)));
        assert_eq!(latency.longest(), Some(Duration::from_millis(300)));
        assert_eq!(Latency::default().shortest(), None);
        assert_eq!(Latency::default().longest(), None);
        assert_eq!(latency.mean(), Duration::from_millis(200));
        assert_eq!(latency.to_string(), "n=3 min=100 avg=200 max=300");

        let mut merged = Latency::default();
        merged.merge(&latency);
        merged.merge(&Latency::default());
        assert_eq!(merged, latency);
        merged.record(Duration::from_millis(50));
        assert_eq!(merged.min, Duration::from_millis(50));
        assert_eq!(merged.count, 4);
    }

    /// The runs of a pass sum their counters and times; the distinct addresses keep the largest
    /// run's.
    #[test]
    fn enhance_stats_merge_sums_the_runs() {
        let run = |addresses: u64| EnhanceStats {
            runs: 1,
            requests: 4,
            address_fetches: 2,
            addresses,
            fetch_wait: Duration::from_secs(1),
            store: Duration::from_secs(2),
            address: Duration::from_secs(3),
            ..Default::default()
        };
        let mut pass = EnhanceStats::default();
        pass.merge(&run(2));
        pass.merge(&run(5));
        pass.merge(&run(1));
        assert_eq!(pass.runs, 3);
        assert_eq!(pass.requests, 12);
        assert_eq!(pass.address_fetches, 6);
        assert_eq!(pass.addresses, 5);
        assert_eq!(pass.fetch_wait, Duration::from_secs(3));
        assert_eq!(pass.store, Duration::from_secs(6));
        assert_eq!(pass.address, Duration::from_secs(9));
    }

    // ── Transaction fetches: the pool, and deferring what only completes the display ──

    const GET_TRANSACTION: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTransaction";

    /// A pool of transaction fetch connections for tests: each connect takes the next of
    /// `servers`, each fetch the next of `picks` as its slot (a random one once they run out),
    /// and the connections are kept as the Tor client keeps them
    /// ([`crate::connector::TxFetchPool`]).
    #[derive(Clone)]
    pub(super) struct FixtureTxPool {
        pool: crate::connector::TxFetchPool,
        size: usize,
        picks: Arc<std::sync::Mutex<std::collections::VecDeque<usize>>>,
        servers: Arc<
            std::sync::Mutex<
                std::collections::VecDeque<Result<grpc::LwdTransport, SlipstreamError>>,
            >,
        >,
        opened: Arc<std::sync::atomic::AtomicUsize>,
        forgotten: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FixtureTxPool {
        fn new(
            size: usize,
            picks: &[usize],
            servers: Vec<Result<grpc::LwdTransport, SlipstreamError>>,
        ) -> Self {
            Self {
                pool: crate::connector::TxFetchPool::default(),
                size,
                picks: Arc::new(std::sync::Mutex::new(picks.iter().copied().collect())),
                servers: Arc::new(std::sync::Mutex::new(servers.into())),
                opened: Arc::default(),
                forgotten: Arc::default(),
            }
        }

        fn opened(&self) -> usize {
            self.opened.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn forgotten(&self) -> usize {
            self.forgotten.load(std::sync::atomic::Ordering::SeqCst)
        }

        pub(super) async fn lease(&self) -> Result<PoolLease, SlipstreamError> {
            let pick = self
                .picks
                .lock()
                .expect("the picks")
                .pop_front()
                .unwrap_or_else(|| rand::random::<u32>() as usize);
            self.pool
                .get_or_open(
                    &OhttpNetworks::default(),
                    &FixtureConnections::endpoint(),
                    self.size,
                    pick,
                    || {
                        self.opened
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let server = self
                            .servers
                            .lock()
                            .expect("the servers")
                            .pop_front()
                            .expect("a server for every connect");
                        std::future::ready(server.map(TrackedConnection::plain))
                    },
                )
                .await
        }

        pub(super) async fn report(&self, lease: &PoolLease, elapsed: Duration) -> bool {
            self.pool
                .report(&FixtureConnections::endpoint(), lease, elapsed)
                .await
        }

        pub(super) async fn forget(&self, lease: &PoolLease) {
            self.forgotten
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.pool
                .forget(&FixtureConnections::endpoint(), lease)
                .await;
        }
    }

    /// A version 5 transaction with one transparent input, spending output 0 of the
    /// transaction `id` makes the txid of, and nothing else.
    fn transaction_spending(id: u8) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.extend_from_slice(&0x8000_0005u32.to_le_bytes()); // version 5, overwintered
        tx.extend_from_slice(&0x26A7_270Au32.to_le_bytes()); // version group id
        tx.extend_from_slice(&u32::from(zcash_protocol::consensus::BranchId::Nu5).to_le_bytes());
        tx.extend_from_slice(&0u32.to_le_bytes()); // lock time
        tx.extend_from_slice(&0u32.to_le_bytes()); // expiry height
        tx.push(1); // transparent inputs
        tx.extend_from_slice(&[id; 32]);
        tx.extend_from_slice(&0u32.to_le_bytes()); // output index
        tx.push(0); // empty script
        tx.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
        tx.push(0); // transparent outputs
        tx.extend_from_slice(&[0, 0, 0]); // Sapling spends and outputs, Orchard actions
        tx
    }

    /// The txid of [`transaction_spending`]`(id)`.
    fn txid_of_transaction_spending(id: u8) -> TxId {
        Transaction::read(
            &transaction_spending(id)[..],
            zcash_protocol::consensus::BranchId::Nu5,
        )
        .expect("the transaction parses")
        .txid()
    }

    /// A fixture server that answers a fetch of the transaction [`transaction_spending`] makes
    /// for one of `ids` with that transaction, mined, and any other fetch with "not found".
    async fn transactions_server(
        ids: std::ops::RangeInclusive<u8>,
    ) -> (grpc::LwdTransport, grpc::SeenPaths) {
        serving(ids.map(transaction_spending).collect()).await
    }

    /// A fixture server that answers a fetch of one of `transactions` with it, mined at
    /// [`SPEND_SEARCH_FIRST`], any other fetch with "not found", and an address history request
    /// with no transactions.
    async fn serving(transactions: Vec<Vec<u8>>) -> (grpc::LwdTransport, grpc::SeenPaths) {
        let known: HashMap<Vec<u8>, Vec<u8>> = transactions
            .into_iter()
            .map(|data| {
                let txid = Transaction::read(&data[..], zcash_protocol::consensus::BranchId::Nu5)
                    .expect("the transaction parses")
                    .txid();
                (txid.as_ref().to_vec(), data)
            })
            .collect();
        let (transport, seen, _) = grpc::fixture_transport_answering(
            move |path, message| {
                if path == GET_TADDRESS_TXIDS {
                    return stream_reply(&[]);
                }
                let asked = zcash_client_backend::proto::service::TxFilter::decode(message)
                    .expect("a transaction filter");
                match known.get(&asked.hash) {
                    Some(data) => grpc::grpc_reply(&[RawTransaction {
                        data: data.clone(),
                        height: u64::from(SPEND_SEARCH_FIRST),
                    }
                    .encode_to_vec()]),
                    None => grpc::grpc_status_reply("5"),
                }
            },
            false,
        )
        .await;
        (transport, seen)
    }

    /// Queues a request for the transaction with `txid`: its details (`Enhancement`), or with
    /// `status` its status (`GetStatus`).
    fn queue_transaction_request(dir: &tempfile::TempDir, txid: &[u8], status: bool) {
        rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .execute(
                "INSERT INTO tx_retrieval_queue (txid, query_type) VALUES (?1, ?2)",
                rusqlite::params![txid, if status { 0 } else { 1 }],
            )
            .expect("a queued request");
    }

    /// Queues a request for the details of the transaction [`transaction_spending`]`(id)`.
    fn queue_enhancement(dir: &tempfile::TempDir, id: u8) {
        queue_transaction_request(dir, txid_of_transaction_spending(id).as_ref(), false);
    }

    /// A wallet with a chain tip and queued requests for the details of the transactions
    /// [`transaction_spending`] makes for `1..=enhancements`: none of them is the wallet's, so
    /// each is answered once and stored as nothing.
    fn wallet_with_enhancements(dir: &tempfile::TempDir, enhancements: u8) -> WalletSession {
        let mut session = fresh_wallet(dir);
        session.update_chain_tip(663_200).expect("chain tip");
        for id in 1..=enhancements {
            queue_enhancement(dir, id);
        }
        session
    }

    /// One enhancement pass with the transaction fetches over `pool` and nothing else to
    /// connect with.
    async fn pooled_pass(
        session: &mut WalletSession,
        pool: &FixtureTxPool,
        options: EnhanceOptions,
    ) -> EnhanceStats {
        let own_connects = std::cell::Cell::new(0u32);
        let stats = run_enhancement_pass_over(
            session,
            &mut no_server(&own_connects),
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            options,
            None::<&mut FixtureConnections>,
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await
        .expect("the pool's servers answer");
        assert_eq!(
            own_connects.get(),
            0,
            "nothing over the run's own connection"
        );
        stats
    }

    /// Transaction fetches share the pool's connections: six fetches over a pool of two open
    /// two connections, each of which carries three fetches.
    #[tokio::test]
    async fn transaction_fetches_reuse_the_pool_connections() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = wallet_with_enhancements(&dir, 6);
        let (first, first_seen) = transactions_server(1..=6).await;
        let (second, second_seen) = transactions_server(1..=6).await;
        let pool = FixtureTxPool::new(2, &[0, 1, 0, 1, 0, 1], vec![Ok(first), Ok(second)]);
        let stats = pooled_pass(
            &mut session,
            &pool,
            // One at a time, so that the picks are taken in order.
            EnhanceOptions {
                fetch_concurrency: 1,
                ..EnhanceOptions::PLAIN
            },
        )
        .await;

        assert_eq!(pool.opened(), 2, "one connect per pool connection");
        assert_eq!(stats.txid_requests, 6);
        assert_eq!(stats.txid_pool_connects, 2);
        assert_eq!(stats.txid_pool_hits, 4, "four connects saved");
        assert_eq!(stats.txs_stored, 6, "every fetch was answered");
        assert_eq!(stats.rounds, 1, "an answered request is not asked again");
        for seen in [first_seen, second_seen] {
            assert_eq!(
                *seen.lock().expect("the fixture's record"),
                [GET_TRANSACTION, GET_TRANSACTION, GET_TRANSACTION]
            );
        }
        assert_eq!(pool.forgotten(), 0);
    }

    /// Without picks the slot of each fetch is random: forty fetches over a pool of four, eight
    /// at a time, open no more than four connections and spread over more than one.
    #[tokio::test]
    async fn transaction_fetches_are_spread_over_the_pool_at_random() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = wallet_with_enhancements(&dir, 40);
        let mut servers = Vec::new();
        let mut records = Vec::new();
        for _ in 0..4 {
            let (server, seen) = transactions_server(1..=40).await;
            servers.push(Ok(server));
            records.push(seen);
        }
        let pool = FixtureTxPool::new(4, &[], servers);
        let stats = pooled_pass(&mut session, &pool, EnhanceOptions::PLAIN).await;

        assert_eq!(stats.txs_stored, 40);
        assert_eq!(stats.txid_pool_hits + stats.txid_pool_connects, 40);
        assert_eq!(stats.txid_pool_connects, pool.opened() as u64);
        assert!(pool.opened() <= 4, "never more connections than the pool");
        let used = records
            .iter()
            .filter(|seen| !seen.lock().expect("the fixture's record").is_empty())
            .count();
        assert!(used > 1, "the fetches do not all share one circuit");
        assert_eq!(used, pool.opened());
    }

    /// A pool connection a fetch fails on is dropped and replaced: the fetch's retry opens a
    /// fresh one, which the next fetch reuses.
    #[tokio::test]
    async fn a_failed_pool_connection_is_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = wallet_with_enhancements(&dir, 2);
        // Unavailable (14), as a broken circuit or relay reads.
        let (failing, failing_seen, _) =
            grpc::fixture_transport_requests(vec![grpc::grpc_status_reply("14")], false).await;
        let (healthy, healthy_seen) = transactions_server(1..=2).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(failing), Ok(healthy)]);
        let stats = pooled_pass(
            &mut session,
            &pool,
            EnhanceOptions {
                fetch_concurrency: 1,
                ..EnhanceOptions::PLAIN
            },
        )
        .await;

        assert_eq!(pool.opened(), 2, "the failed connection was replaced");
        assert_eq!(pool.forgotten(), 1);
        assert_eq!(stats.txid_retries, 1);
        assert_eq!(stats.txid_failures, 0);
        assert_eq!(stats.txid_pool_connects, 2);
        assert_eq!(stats.txid_pool_hits, 1);
        assert_eq!(failing_seen.lock().expect("the fixture's record").len(), 1);
        assert_eq!(healthy_seen.lock().expect("the fixture's record").len(), 2);
    }

    /// Transaction fetches and address history requests never share a connection: the pool
    /// carries only `GetTransaction`, the address's connection only `GetTaddressTxids`.
    #[tokio::test]
    async fn the_pool_and_the_address_connections_are_kept_apart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        queue_enhancement(&dir, 7);
        queue_enhancement(&dir, 8);

        let (tx_server, tx_seen) = transactions_server(7..=8).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(tx_server)]);
        let mut connections = FixtureConnections::default();
        let (address_server, address_seen, _) = quiet_server(1).await;
        connections.serve(&address, Ok(address_server));
        let own_connects = std::cell::Cell::new(0u32);
        let stats = run_enhancement_pass_over(
            &mut session,
            &mut no_server(&own_connects),
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            EnhanceOptions::PLAIN,
            Some(&mut connections),
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await
        .expect("the servers answer");

        assert_eq!(
            *tx_seen.lock().expect("the fixture's record"),
            [GET_TRANSACTION, GET_TRANSACTION],
            "the pool carries the transaction fetches only"
        );
        assert_eq!(
            *address_seen.lock().expect("the fixture's record"),
            [GET_TADDRESS_TXIDS],
            "the address connection carries the address request only"
        );
        assert_eq!(pool.opened(), 1);
        assert_eq!(connections.opened, [address]);
        assert_eq!(stats.txid_pool_connects, 1);
        assert_eq!(stats.address_connects, 1);
        assert_eq!(own_connects.get(), 0);
    }

    /// The pool is used only for an OHTTP gateway and only when asked for: a server reached
    /// directly over Tor, and a run told to isolate, keep a circuit per fetch.
    #[test]
    fn the_pool_is_for_gateways_only() {
        let networks = crate::ohttp::tests::example_networks();
        let gateway = Endpoint {
            host: crate::ohttp::tests::testnet_gateway().into(),
            port: 443,
            tls: true,
        };
        let plain = FixtureConnections::endpoint();
        assert_eq!(pooled_size(&networks, &gateway, Some(4)), Some(4));
        assert_eq!(
            pooled_size(&networks, &gateway, None),
            None,
            "isolation asked for"
        );
        assert_eq!(
            pooled_size(&networks, &plain, Some(4)),
            None,
            "not a gateway"
        );
        assert_eq!(
            pooled_size(&OhttpNetworks::default(), &gateway, Some(4)),
            None,
            "OHTTP off"
        );
    }

    /// The options of a pass follow the configuration: the pool unless isolation is asked for,
    /// the configured concurrency, and the deferral with Tor on. A slice of the deferred
    /// enhancement defers nothing and bounds its rounds.
    #[test]
    fn enhance_options_follow_the_configuration() {
        let mut config = crate::config::EngineConfig::new(
            crate::Network::MainNetwork,
            std::path::PathBuf::from("/tmp/data.db"),
            FixtureConnections::endpoint(),
            OhttpNetworks::default(),
        );
        let with_tor = EnhanceOptions::for_pass(&config, true);
        assert_eq!(with_tor.tx_pool_size, Some(4));
        assert_eq!(with_tor.fetch_concurrency, 8);
        assert!(with_tor.defer_display && with_tor.wide_spend_search);
        assert_eq!(with_tor.slice, None);
        let without_tor = EnhanceOptions::for_pass(&config, false);
        assert!(!without_tor.defer_display && !without_tor.wide_spend_search);

        config.tor_tx_fetch_circuits = crate::config::TxFetchCircuits::PerFetch;
        config.enhance_fetch_concurrency = 16;
        config.defer_display_enhancement = crate::config::DeferDisplayEnhancement::Never;
        config.spend_search_range = crate::config::SpendSearchRange::Windows;
        config.tor_fetch_health = false;
        // The flags off: every request served during the run, a circuit per fetch.
        assert_eq!(
            EnhanceOptions::for_pass(&config, true),
            EnhanceOptions {
                fetch_concurrency: 16,
                ..EnhanceOptions::PLAIN
            }
        );

        config.defer_display_enhancement = crate::config::DeferDisplayEnhancement::FollowTor;
        let slice = EnhanceOptions::for_deferred(&config, true, 256);
        assert!(!slice.defer_display);
        assert_eq!(
            slice.slice,
            Some(SliceLimits {
                max_enhancements: 256,
                max_failures_in_a_row: DEFERRED_MAX_TXID_FAILURES_IN_A_ROW,
            })
        );
    }

    /// With the deferral, a run of the scan leaves the requests for transaction details queued
    /// and opens no connection for them, but still asks for a transaction's status. The run
    /// after the pass then fetches the details, a slice of its round limit at a time.
    #[tokio::test]
    async fn display_enhancement_is_deferred_and_fetched_after_the_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = wallet_with_enhancements(&dir, 3);
        queue_transaction_request(&dir, &[9u8; 32], true);
        let deferring = EnhanceOptions {
            defer_display: true,
            ..EnhanceOptions::PLAIN
        };

        // The scan's run: only the status request reaches the server.
        let (status_server, status_seen) = transactions_server(1..=3).await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(status_server.clone())))
        });
        let scan = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            deferring,
            &mut HashSet::new(),
        )
        .await
        .expect("the status is answered");
        assert!(
            !status_seen.lock().expect("the fixture's record").is_empty(),
            "the status request is not deferred"
        );
        assert_eq!(
            scan.statuses_set, scan.txid_requests,
            "only the status was asked"
        );
        assert_eq!(scan.enhancements_deferred, 3);
        assert_eq!(scan.enhancements_pending, 3);
        assert_eq!(scan.txs_stored, 0);

        // A second run of the scan defers the same requests again, without a connection.
        let connects = std::cell::Cell::new(0u32);
        let again = spend_search_pass(
            &mut session,
            &mut no_server(&connects),
            None::<&mut FixtureConnections>,
            deferring,
            &mut HashSet::new(),
        )
        .await
        .expect("nothing to fetch");
        assert_eq!(connects.get(), 0, "deferred requests open no connection");
        assert_eq!(again.enhancements_deferred, 3);

        // After the pass: slices of two transactions. The limit is for the whole run, not for
        // each of its rounds: the first slice fetches two and leaves one queued.
        let (server, _) = transactions_server(1..=3).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(server)]);
        let slice = EnhanceOptions {
            slice: Some(SliceLimits {
                max_enhancements: 2,
                max_failures_in_a_row: DEFERRED_MAX_TXID_FAILURES_IN_A_ROW,
            }),
            ..EnhanceOptions::PLAIN
        };
        let first = pooled_pass(&mut session, &pool, slice).await;
        assert_eq!(
            first.txs_stored, 2,
            "two transactions in the slice, not per round"
        );
        assert_eq!(
            first.enhancements_pending, 1,
            "one is left for the next slice"
        );
        let second = pooled_pass(&mut session, &pool, slice).await;
        assert_eq!(second.txs_stored, 1, "the deferred details are fetched");
        assert_eq!(second.enhancements_deferred, 0);
        assert_eq!(second.enhancements_pending, 0, "the queue is empty");
    }

    /// A slice whose transaction fetches keep failing ends with the failure after
    /// [`SliceLimits::max_failures_in_a_row`] of them, instead of trying every queued
    /// transaction: the session can then look at the server. A run of a pass has no such limit.
    #[tokio::test(start_paused = true)]
    async fn a_slice_ends_when_its_fetches_keep_failing() {
        let no_circuit = || Err(SlipstreamError::Transport("no circuit in this test".into()));
        let attempts = 1 + MAX_TXID_RETRIES as usize;

        // Six queued, one at a time: the slice stops after the second, with no connect left
        // for a third (the fixture has a server for 2 x 4 connects only).
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = wallet_with_enhancements(&dir, 6);
        let pool = FixtureTxPool::new(1, &[], (0..2 * attempts).map(|_| no_circuit()).collect());
        let own_connects = std::cell::Cell::new(0u32);
        let ended = run_enhancement_pass_over(
            &mut session,
            &mut no_server(&own_connects),
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            EnhanceOptions {
                fetch_concurrency: 1,
                slice: Some(SliceLimits {
                    max_enhancements: 256,
                    max_failures_in_a_row: 2,
                }),
                ..EnhanceOptions::PLAIN
            },
            None::<&mut FixtureConnections>,
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await;
        assert!(
            matches!(ended, Err(SlipstreamError::Transport(_))),
            "the slice ends with the failure: {ended:?}"
        );
        assert_eq!(pool.opened(), 2 * attempts);

        // The same in a run of a pass: every transaction is tried, and the run succeeds.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = wallet_with_enhancements(&dir, 3);
        // Three rounds over the three transactions.
        let pool = FixtureTxPool::new(
            1,
            &[],
            (0..3 * 3 * attempts).map(|_| no_circuit()).collect(),
        );
        let stats = pooled_pass(
            &mut session,
            &pool,
            EnhanceOptions {
                fetch_concurrency: 1,
                ..EnhanceOptions::PLAIN
            },
        )
        .await;
        assert_eq!(stats.txid_failures, 9);
    }

    /// Whether the wallet holds a transparent output no mined transaction spends.
    fn unspent_transparent(session: &WalletSession) -> bool {
        session
            .has_unspent_transparent_outputs()
            .expect("the wallet's transparent outputs")
    }

    /// While the wallet holds a transparent output, nothing is deferred: the details of a
    /// transaction that spends the output are fetched by the scan's run, so the output is
    /// recorded as spent before the pass ends, and cannot be spent again while the deferred
    /// enhancement is still to run.
    #[tokio::test]
    async fn a_transparent_spend_is_recorded_before_the_pass_ends() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        assert!(!unspent_transparent(&session), "no transparent output yet");
        // An unspent output of the wallet, mined in the transaction 1 makes the txid of, and
        // a request for the details of a transaction that spends it.
        queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        assert!(unspent_transparent(&session));
        let spending = transaction_spending(1);
        queue_enhancement(&dir, 1);

        let reply = RawTransaction {
            data: spending,
            height: u64::from(SPEND_SEARCH_FIRST + 5),
        }
        .encode_to_vec();
        // The transaction's details, then the spend search of the output's address.
        let (transport, seen, _) = grpc::fixture_transport_requests(
            vec![grpc::grpc_reply(&[reply]), stream_reply(&[])],
            false,
        )
        .await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            EnhanceOptions {
                defer_display: true,
                ..EnhanceOptions::PLAIN
            },
            &mut HashSet::new(),
        )
        .await
        .expect("the server answers");

        assert_eq!(
            seen.lock()
                .expect("the fixture's record")
                .first()
                .map(String::as_str),
            Some(GET_TRANSACTION),
            "the details are fetched during the pass"
        );
        assert_eq!(stats.enhancements_deferred, 0, "nothing is deferred");
        assert_eq!(stats.txs_stored, 1);
        let spends: u32 = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT COUNT(*) FROM transparent_received_output_spends",
                [],
                |row| row.get(0),
            )
            .expect("a count");
        assert_eq!(spends, 1, "the output's spend is recorded");
        assert!(
            !unspent_transparent(&session),
            "the output is not spendable any more when the pass ends"
        );
    }

    /// An output counts as at stake until a mined transaction spends it: a spend in a
    /// transaction that is not mined does not release the deferral.
    #[test]
    fn an_output_spent_only_by_an_unmined_transaction_is_at_stake() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = spend_search_wallet(&dir, SPEND_SEARCH_FIRST + 20);
        queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        let db = rusqlite::Connection::open(dir.path().join("data.db")).expect("side connection");
        db.execute(
            "INSERT INTO transactions (txid, min_observed_height) VALUES (?1, ?2)",
            rusqlite::params![&[2u8; 32][..], SPEND_SEARCH_FIRST],
        )
        .expect("an unmined transaction");
        let spender = db.last_insert_rowid();
        db.execute(
            "INSERT INTO transparent_received_output_spends
                 (transparent_received_output_id, transaction_id)
             SELECT id, ?1 FROM transparent_received_outputs",
            [spender],
        )
        .expect("a spend");
        assert!(
            unspent_transparent(&session),
            "spent only by an unmined transaction"
        );

        db.execute(
            "UPDATE transactions SET mined_height = ?1 WHERE id_tx = ?2",
            rusqlite::params![SPEND_SEARCH_FIRST + 1, spender],
        )
        .expect("mined");
        assert!(
            !unspent_transparent(&session),
            "spent by a mined transaction"
        );
        assert_eq!(
            DeferralGate::for_run(
                &mut session,
                EnhanceOptions {
                    defer_display: true,
                    ..EnhanceOptions::PLAIN
                }
            ),
            DeferralGate::Everything
        );
        assert_eq!(
            DeferralGate::for_run(&mut session, EnhanceOptions::PLAIN),
            DeferralGate::Nothing
        );
    }

    // ── The deferral gate by transaction, and outputs under verification ──

    /// A version 5 transaction with one transparent input (output 0 of the transaction `id`
    /// makes the txid of) and one output of `value` to `script`.
    fn transaction_paying(script: &[u8], value: u64, id: u8) -> Vec<u8> {
        let mut tx = transaction_spending(id);
        // Drop the empty output list and the three empty shielded counts, and write them again
        // with the output.
        tx.truncate(tx.len() - 4);
        tx.push(1); // transparent outputs
        tx.extend_from_slice(&value.to_le_bytes());
        tx.push(u8::try_from(script.len()).expect("a short script"));
        tx.extend_from_slice(script);
        tx.extend_from_slice(&[0, 0, 0]);
        tx
    }

    /// Records the transaction [`transaction_spending`]`(id)` as one of the wallet's, mined at
    /// `height`, as the scan does for a transaction it finds, and queues its details.
    fn queue_mined_enhancement(dir: &tempfile::TempDir, id: u8, height: u32) {
        rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .execute(
                "INSERT INTO transactions (txid, mined_height, min_observed_height)
                 VALUES (?1, ?2, ?2)",
                rusqlite::params![txid_of_transaction_spending(id).as_ref(), height],
            )
            .expect("a mined transaction");
        queue_enhancement(dir, id);
    }

    /// The values of the outputs of `address` the wallet offers for spending in a shielding
    /// transaction at its chain tip, locked outputs left out as input selection leaves them.
    fn spendable_values(session: &mut WalletSession, address: &str) -> Vec<u64> {
        use zcash_client_backend::data_api::wallet::input_selection::{
            LockFilter, LockedInputPolicy,
        };
        use zcash_client_backend::data_api::wallet::{
            ConfirmationsPolicy, SpendPurpose, TargetHeight,
        };
        use zcash_client_backend::data_api::{CoinbaseFilter, InputSource};
        let tip = session
            .db_mut()
            .chain_height()
            .expect("chain height")
            .expect("a chain tip");
        let receiver = TransparentReceiver::Legacy(
            transparent::address::TransparentAddress::decode(
                &crate::network::SlipstreamNetwork::MAIN,
                address,
            )
            .expect("a transparent address"),
        );
        let mut values: Vec<u64> = session
            .db_mut()
            .get_spendable_transparent_outputs(
                &receiver,
                TargetHeight::from(tip + 1),
                ConfirmationsPolicy::MIN,
                SpendPurpose::Shielding,
                CoinbaseFilter::AllTransparentOutputs,
                LockFilter::Policy(&LockedInputPolicy::Exclude),
            )
            .expect("the spendable outputs")
            .iter()
            .map(|output| u64::from(output.value()))
            .collect();
        values.sort_unstable();
        values
    }

    /// The gate defers by transaction: with an unspent transparent output known unspent
    /// through a height, the transactions mined at or below it are deferred, and the ones
    /// mined later or not known as mined are not.
    #[test]
    fn the_gate_defers_what_cannot_spend_an_unspent_output() {
        let txid = |byte: u8| TxId::from_bytes([byte; 32]);
        let height = BlockHeight::from_u32;
        let gate = DeferralGate::MinedThrough {
            through: height(100),
            mined: HashMap::from([
                (txid(1), height(99)),
                (txid(2), height(100)),
                (txid(3), height(101)),
                (txid(5), height(98)),
            ]),
            creating: HashSet::from([txid(5)]),
        };
        assert!(gate.defers(&txid(1)));
        assert!(gate.defers(&txid(2)), "mined at the height itself");
        assert!(
            !gate.defers(&txid(3)),
            "mined after it: could spend the output"
        );
        assert!(!gate.defers(&txid(4)), "not known as mined");
        assert!(
            !gate.defers(&txid(5)),
            "it created an output whose kind the wallet does not know yet"
        );
        assert!(DeferralGate::Everything.defers(&txid(4)));
        assert!(!DeferralGate::Nothing.defers(&txid(1)));
    }

    /// The height through which the wallet's unspent transparent outputs are known unspent: the
    /// lowest of their checked heights, the block before its own for one that was never checked,
    /// and none once every output is spent by a mined transaction.
    #[test]
    fn unspent_outputs_are_known_unspent_through_their_lowest_checked_height() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = BlockHeight::from_u32(SPEND_SEARCH_FIRST + 50);
        let mut session = spend_search_wallet(&dir, u32::from(tip));
        assert_eq!(session.transparent_unspent_through().expect("read"), None);

        queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST + 7);
        assert_eq!(
            session.transparent_unspent_through().expect("read"),
            Some(BlockHeight::from_u32(SPEND_SEARCH_FIRST + 6)),
            "never checked: it cannot be spent before its own block"
        );
        let db = rusqlite::Connection::open(dir.path().join("data.db")).expect("side connection");
        db.execute(
            "UPDATE transparent_received_outputs SET max_observed_unspent_height = ?1",
            [SPEND_SEARCH_FIRST + 40],
        )
        .expect("checked");
        queue_spend_search(&dir, 1, 2, SPEND_SEARCH_FIRST + 3);
        db.execute(
            "UPDATE transparent_received_outputs SET max_observed_unspent_height = ?1
             WHERE max_observed_unspent_height IS NULL",
            [SPEND_SEARCH_FIRST + 30],
        )
        .expect("checked");
        assert_eq!(
            session.transparent_unspent_through().expect("read"),
            Some(BlockHeight::from_u32(SPEND_SEARCH_FIRST + 30)),
            "the lowest of the two"
        );
        let creating = session
            .transactions_creating_unconfirmed_outputs(Some(tip))
            .expect("read");
        assert_eq!(
            creating,
            HashSet::from([TxId::from_bytes([1; 32]), TxId::from_bytes([2; 32])]),
            "both outputs are young and their transactions were never fetched"
        );
        assert_eq!(
            DeferralGate::for_run(
                &mut session,
                EnhanceOptions {
                    defer_display: true,
                    ..EnhanceOptions::PLAIN
                }
            ),
            DeferralGate::MinedThrough {
                through: BlockHeight::from_u32(SPEND_SEARCH_FIRST + 30),
                mined: session.mined_heights().expect("read"),
                creating,
            }
        );
        // With 100 confirmations an output can be spent whatever kind it is.
        assert!(
            session
                .transactions_creating_unconfirmed_outputs(Some(tip + 100))
                .expect("read")
                .is_empty()
        );
        assert_eq!(
            session
                .transactions_creating_unconfirmed_outputs(None)
                .expect("read")
                .len(),
            2,
            "without a chain tip nothing counts as confirmed"
        );
    }

    /// A wallet that holds an unspent transparent output now defers the details of the
    /// transactions that cannot spend it, and still fetches during the pass the ones that
    /// could. What it offers for spending is the same before and after.
    #[tokio::test]
    async fn a_wallet_with_a_transparent_output_defers_unrelated_enhancements() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        // An unspent output, last shown unspent by the server at `first + 10`.
        let address = queue_spend_search(&dir, 0, 1, SPEND_SEARCH_FIRST);
        rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .execute(
                "UPDATE transparent_received_outputs SET max_observed_unspent_height = ?1",
                [SPEND_SEARCH_FIRST + 10],
            )
            .expect("checked");
        let spendable = spendable_values(&mut session, &address);
        assert_eq!(spendable, [100_000], "the output is spendable");

        queue_mined_enhancement(&dir, 21, SPEND_SEARCH_FIRST + 5); // cannot spend it
        queue_mined_enhancement(&dir, 22, SPEND_SEARCH_FIRST + 10); // nor at that height
        queue_mined_enhancement(&dir, 23, SPEND_SEARCH_FIRST + 15); // could
        queue_enhancement(&dir, 24); // not known as mined: could

        let (transport, seen) = serving((21..=24).map(transaction_spending).collect()).await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            EnhanceOptions {
                defer_display: true,
                ..EnhanceOptions::PLAIN
            },
            &mut HashSet::new(),
        )
        .await
        .expect("the server answers");

        assert_eq!(
            stats.enhancements_deferred, 2,
            "the two that cannot spend it"
        );
        assert_eq!(stats.enhancements_pending, 2);
        assert_eq!(stats.txid_requests, 2, "the two that could are fetched");
        assert_eq!(stats.txs_stored, 2);
        let fetched = seen
            .lock()
            .expect("the fixture's record")
            .iter()
            .filter(|path| *path == GET_TRANSACTION)
            .count();
        assert_eq!(fetched, 2);
        assert_eq!(stats.outputs_locked, 0, "nothing is locked during a pass");
        assert_eq!(
            spendable_values(&mut session, &address),
            spendable,
            "what the wallet offers for spending is unchanged"
        );
    }

    /// A version 5 transaction with one transparent input, spending output 0 of `prevout`, and
    /// nothing else.
    fn transaction_spending_output_of(prevout: &TxId) -> Vec<u8> {
        let mut tx = transaction_spending(0);
        // The prevout hash follows the header (five 4-byte fields) and the input count (1 byte).
        tx[21..53].copy_from_slice(prevout.as_ref());
        tx
    }

    /// A transaction fetched after the pass that pays the wallet a transparent output, spent
    /// later by a transaction the wallet does not hold yet, is stored only with the reply to the
    /// check of its address, which holds the spend too: the spent output never counts in the
    /// wallet's balance, and is not locked.
    #[tokio::test]
    async fn a_spent_output_found_after_the_pass_is_stored_with_its_spend() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = first_transparent_address(&dir);
        let paying = transaction_paying(&script_of(&address), 250_000, 31);
        let paying_txid = Transaction::read(&paying[..], zcash_protocol::consensus::BranchId::Nu5)
            .expect("the transaction parses")
            .txid();
        let spending = transaction_spending_output_of(&paying_txid);
        queue_transaction_request(&dir, paying_txid.as_ref(), false);

        // The address check answers with both transactions, and notes how many transparent
        // outputs the wallet held when it was asked.
        let held_when_asked = Arc::new(std::sync::Mutex::new(Vec::<i64>::new()));
        let (history_server, _, _) = {
            let held_when_asked = held_when_asked.clone();
            let db_path = dir.path().join("data.db");
            let reply = vec![
                RawTransaction {
                    data: paying.clone(),
                    height: u64::from(SPEND_SEARCH_FIRST),
                }
                .encode_to_vec(),
                RawTransaction {
                    data: spending,
                    height: u64::from(SPEND_SEARCH_FIRST + 5),
                }
                .encode_to_vec(),
            ];
            grpc::fixture_transport_answering(
                move |path, _| {
                    if path != GET_TADDRESS_TXIDS {
                        return grpc::grpc_status_reply("5");
                    }
                    let outputs: i64 = rusqlite::Connection::open(&db_path)
                        .expect("side connection")
                        .query_row(
                            "SELECT COUNT(*) FROM transparent_received_outputs",
                            [],
                            |row| row.get(0),
                        )
                        .expect("a count");
                    held_when_asked.lock().expect("not poisoned").push(outputs);
                    stream_reply(&reply)
                },
                false,
            )
            .await
        };
        let mut connections = FixtureConnections::default();
        connections.serve(&address, Ok(history_server));

        let (tx_server, _) = serving(vec![paying]).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(tx_server)]);
        let own_connects = std::cell::Cell::new(0u32);
        let stats = run_enhancement_pass_over(
            &mut session,
            &mut no_server(&own_connects),
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            EnhanceOptions {
                wide_spend_search: true,
                ..after_the_pass()
            },
            Some(&mut connections),
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await
        .expect("the run ends");

        assert_eq!(
            *held_when_asked.lock().expect("not poisoned"),
            [0],
            "the address is checked once, before the payment is stored"
        );
        assert_eq!(stats.txs_stored, 2, "the payment and its spend");
        assert_eq!(stats.outputs_locked, 0, "nothing is left unverified");
        assert_eq!(connections.opened, [address.as_str()]);
        let unspent: i64 = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT COUNT(*) FROM transparent_received_outputs tro
                 WHERE NOT EXISTS (
                     SELECT 1 FROM transparent_received_output_spends spend
                     WHERE spend.transparent_received_output_id = tro.id
                 )",
                [],
                |row| row.get(0),
            )
            .expect("a count");
        assert_eq!(unspent, 0, "the output is stored with its spend");
        assert!(spendable_values(&mut session, &address).is_empty());
    }

    /// A run after the pass that ends because the checks of the addresses its held transactions
    /// pay keep failing still stores those transactions, locked, so that the next run does not
    /// fetch them again.
    #[tokio::test]
    async fn held_transactions_are_stored_when_the_run_ends_with_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let addresses: Vec<String> = {
            let db =
                rusqlite::Connection::open(dir.path().join("data.db")).expect("side connection");
            let mut statement = db
                .prepare(
                    "SELECT cached_transparent_receiver_address FROM addresses
                     WHERE key_scope = 0 AND cached_transparent_receiver_address IS NOT NULL
                     ORDER BY transparent_child_index LIMIT ?1",
                )
                .expect("a query");
            statement
                .query_map(
                    [i64::try_from(MAX_FAILED_ADDRESSES_PER_RUN).expect("small")],
                    |row| row.get(0),
                )
                .expect("rows")
                .collect::<Result<_, _>>()
                .expect("addresses")
        };
        assert_eq!(addresses.len(), MAX_FAILED_ADDRESSES_PER_RUN);
        let mut payments = Vec::new();
        for (id, address) in (31u8..).zip(&addresses) {
            let paying = transaction_paying(&script_of(address), 250_000, id);
            let txid = Transaction::read(&paying[..], zcash_protocol::consensus::BranchId::Nu5)
                .expect("the transaction parses")
                .txid();
            queue_transaction_request(&dir, txid.as_ref(), false);
            payments.push(paying);
        }
        let address_refs: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let (tx_server, _) = serving(payments).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(tx_server)]);
        let mut connections = FixtureConnections::default();
        for address in &address_refs {
            for _ in 0..2 {
                connections.serve(
                    address,
                    Err(SlipstreamError::Transport("no circuit in this test".into())),
                );
            }
        }
        let own_connects = std::cell::Cell::new(0u32);
        let ended = run_enhancement_pass_over(
            &mut session,
            &mut no_server(&own_connects),
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            after_the_pass(),
            Some(&mut connections),
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await;
        assert!(ended.is_err(), "the run ends with the last failed check");

        let (outputs, locked): (i64, i64) = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT COUNT(*), COUNT(lock_owner) FROM transparent_received_outputs",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("counts");
        let expected = i64::try_from(MAX_FAILED_ADDRESSES_PER_RUN).expect("small");
        assert_eq!(outputs, expected, "every held transaction is stored");
        assert_eq!(locked, expected, "and its output locked");
    }

    /// A support source whose question to the server fails, as an unreachable server's does.
    struct SupportUnreachable;

    impl<C> PqSupportSource<C> for SupportUnreachable {
        async fn pq_transparent_support(
            &mut self,
            _connection: &mut C,
        ) -> Result<PqTransparentSupport, SlipstreamError> {
            Err(SlipstreamError::Transport("no server in this test".into()))
        }
    }

    /// A run after the pass that ends with a network failure between holding a payment and
    /// checking its address (here the server's post-quantum support, asked for a due history
    /// request) still stores the payment, locked.
    #[tokio::test]
    async fn a_held_payment_is_stored_when_the_run_fails_on_the_network() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = pq_wallet(&dir, nu8 + 10, nu8 + 100);
        assert!(
            pq_request(&mut session).is_some(),
            "a post-quantum request is due"
        );
        let address = first_transparent_address(&dir);
        let paying = transaction_paying(&script_of(&address), 250_000, 31);
        let paying_txid = Transaction::read(&paying[..], zcash_protocol::consensus::BranchId::Nu5)
            .expect("the transaction parses")
            .txid();
        queue_transaction_request(&dir, paying_txid.as_ref(), false);

        let (tx_server, _) = serving(vec![paying]).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(tx_server)]);
        let mut connections = FixtureConnections::default();
        let own_connects = std::cell::Cell::new(0u32);
        let ended = run_enhancement_pass_over(
            &mut session,
            &mut no_server(&own_connects),
            &mut SupportUnreachable,
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            after_the_pass(),
            Some(&mut connections),
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await;
        assert!(ended.is_err(), "the run ends with the failure");
        assert!(connections.opened.is_empty(), "no address was checked");

        let (outputs, locked): (i64, i64) = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT COUNT(*), COUNT(lock_owner) FROM transparent_received_outputs",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("counts");
        assert_eq!(
            (outputs, locked),
            (1, 1),
            "the payment is stored, its output locked"
        );
    }

    /// A transaction fetched after the pass can pay the wallet a transparent output whose spend
    /// status is unknown. It is locked as it is stored, so the wallet does not offer it for
    /// spending while its address has not been checked, and released once it has.
    #[tokio::test]
    async fn an_output_found_after_the_pass_is_not_spendable_until_verified() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address: String = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT cached_transparent_receiver_address FROM addresses
                 WHERE key_scope = 0 AND cached_transparent_receiver_address IS NOT NULL
                 ORDER BY transparent_child_index LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("an external transparent address of the account");
        let paying = transaction_paying(&script_of(&address), 250_000, 31);
        let paying_txid = Transaction::read(&paying[..], zcash_protocol::consensus::BranchId::Nu5)
            .expect("the transaction parses")
            .txid();
        queue_transaction_request(&dir, paying_txid.as_ref(), false);
        assert!(spendable_values(&mut session, &address).is_empty());

        // The run after the pass: the transaction is fetched over the pool, and the check of
        // the address it pays fails for now.
        let (tx_server, _) = serving(vec![paying]).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(tx_server)]);
        let mut connections = FixtureConnections::default();
        for _ in 0..2 {
            connections.serve(
                &address,
                Err(SlipstreamError::Transport("no circuit in this test".into())),
            );
        }
        let own_connects = std::cell::Cell::new(0u32);
        let after_pass = EnhanceOptions {
            lock_unverified_outputs: true,
            slice: Some(SliceLimits {
                max_enhancements: 256,
                max_failures_in_a_row: DEFERRED_MAX_TXID_FAILURES_IN_A_ROW,
            }),
            ..EnhanceOptions::PLAIN
        };
        let stats = run_enhancement_pass_over(
            &mut session,
            &mut no_server(&own_connects),
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            after_pass,
            Some(&mut connections),
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await
        .expect("the transaction is stored");

        assert_eq!(stats.txs_stored, 1);
        assert_eq!(stats.outputs_locked, 1, "the output it pays is locked");
        assert_eq!(
            stats.address_failures, 1,
            "its address could not be checked"
        );
        assert_eq!((stats.outputs_released, stats.outputs_unverified), (0, 1));
        assert_eq!(checked_heights(&dir), [None]);
        assert!(
            spendable_values(&mut session, &address).is_empty(),
            "an attempt to spend now cannot use the output under verification"
        );

        // A later run checks the address: the output is unspent at the tip, and released.
        let mut connections = FixtureConnections::default();
        let (address_server, _, _) = quiet_server(1).await;
        connections.serve(&address, Ok(address_server));
        let stats = spend_search_pass(
            &mut session,
            &mut no_server(&own_connects),
            Some(&mut connections),
            EnhanceOptions::PLAIN,
            &mut HashSet::new(),
        )
        .await
        .expect("the address is checked");
        assert_eq!((stats.outputs_released, stats.outputs_unverified), (1, 0));
        assert_eq!(checked_heights(&dir), [Some(tip)]);
        assert_eq!(
            spendable_values(&mut session, &address),
            [250_000],
            "verified: the output is offered for spending"
        );
    }

    /// The first external transparent address of the wallet's account.
    fn first_transparent_address(dir: &tempfile::TempDir) -> String {
        rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT cached_transparent_receiver_address FROM addresses
                 WHERE key_scope = 0 AND cached_transparent_receiver_address IS NOT NULL
                 ORDER BY transparent_child_index LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("an external transparent address of the account")
    }

    /// The options of a run after the pass: outputs under verification are locked.
    fn after_the_pass() -> EnhanceOptions {
        EnhanceOptions {
            lock_unverified_outputs: true,
            slice: Some(SliceLimits {
                max_enhancements: 256,
                max_failures_in_a_row: DEFERRED_MAX_TXID_FAILURES_IN_A_ROW,
            }),
            ..EnhanceOptions::PLAIN
        }
    }

    /// A run after the pass that fetches the queued transactions from `transactions` and whose
    /// address checks all fail to connect: what it stores stays unverified.
    async fn run_after_the_pass_without_address_checks(
        session: &mut WalletSession,
        transactions: Vec<Vec<u8>>,
        addresses: &[&str],
    ) -> EnhanceStats {
        let (tx_server, _) = serving(transactions).await;
        let pool = FixtureTxPool::new(1, &[], vec![Ok(tx_server)]);
        let mut connections = FixtureConnections::default();
        for address in addresses {
            for _ in 0..2 {
                connections.serve(
                    address,
                    Err(SlipstreamError::Transport("no circuit in this test".into())),
                );
            }
        }
        let own_connects = std::cell::Cell::new(0u32);
        run_enhancement_pass_over(
            session,
            &mut no_server(&own_connects),
            &mut Advertises::new(PqTransparentSupport::Unsupported),
            &StoppedClock(SystemTime::now()),
            crate::network::SlipstreamNetwork::MAIN,
            None,
            &mut HashSet::new(),
            &mut None,
            None,
            after_the_pass(),
            Some(&mut connections),
            Some(TxConnections::Fixture(pool.clone())),
        )
        .await
        .expect("the run ends")
    }

    /// A run with nothing to fetch, whose check of `address` fails to connect: it only settles
    /// the verification locks.
    async fn settling_run(session: &mut WalletSession, address: &str) -> EnhanceStats {
        run_after_the_pass_without_address_checks(session, Vec::new(), &[address]).await
    }

    /// Stores, as a run after the pass does, a payment of 250,000 to `address` whose address
    /// check fails, so that the output stays locked. Returns the run's stats.
    async fn lock_a_payment(
        dir: &tempfile::TempDir,
        session: &mut WalletSession,
        address: &str,
    ) -> EnhanceStats {
        let paying = transaction_paying(&script_of(address), 250_000, 31);
        let paying_txid = Transaction::read(&paying[..], zcash_protocol::consensus::BranchId::Nu5)
            .expect("the transaction parses")
            .txid();
        queue_transaction_request(dir, paying_txid.as_ref(), false);
        run_after_the_pass_without_address_checks(session, vec![paying], &[address]).await
    }

    /// The lock is released by a check at or after the tip it was taken at, not only by one at
    /// the current tip: a block that arrives between the check and the next run does not keep
    /// the output locked.
    #[tokio::test]
    async fn a_check_at_the_lock_tip_releases_after_a_new_block() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = first_transparent_address(&dir);
        let stats = lock_a_payment(&dir, &mut session, &address).await;
        assert_eq!((stats.outputs_locked, stats.outputs_unverified), (1, 1));

        let db = rusqlite::Connection::open(dir.path().join("data.db")).expect("side connection");
        // A check below the tip the lock was taken at proves nothing new.
        db.execute(
            "UPDATE transparent_received_outputs SET max_observed_unspent_height = ?1",
            [tip - 1],
        )
        .expect("checked");
        let stats = settling_run(&mut session, &address).await;
        assert_eq!((stats.outputs_released, stats.outputs_unverified), (0, 1));

        // The host sees it unspent at that tip, and then a block arrives.
        db.execute(
            "UPDATE transparent_received_outputs SET max_observed_unspent_height = ?1",
            [tip],
        )
        .expect("checked");
        session
            .update_chain_tip(u64::from(tip) + 1)
            .expect("chain tip");
        let stats = settling_run(&mut session, &address).await;
        assert_eq!((stats.outputs_released, stats.outputs_unverified), (1, 0));
        assert_eq!(spendable_values(&mut session, &address), [250_000]);
    }

    /// A lock is not renewed. An output that no check reaches is spendable again once the lock
    /// has run out, whatever runs happen meanwhile: no lock outlasts its 100 blocks.
    #[tokio::test]
    async fn a_lock_that_is_never_verified_runs_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = first_transparent_address(&dir);
        lock_a_payment(&dir, &mut session, &address).await;

        // Runs at later tips do not extend it.
        for later in [1, 50, VERIFICATION_LOCK_BLOCKS - 1] {
            session
                .update_chain_tip(u64::from(tip + later))
                .expect("chain tip");
            let stats = settling_run(&mut session, &address).await;
            assert_eq!(
                (stats.outputs_released, stats.outputs_unverified),
                (0, 1),
                "{later} blocks later"
            );
            assert!(spendable_values(&mut session, &address).is_empty());
        }
        session
            .update_chain_tip(u64::from(tip + VERIFICATION_LOCK_BLOCKS))
            .expect("chain tip");
        let stats = settling_run(&mut session, &address).await;
        assert_eq!((stats.outputs_released, stats.outputs_unverified), (0, 0));
        assert_eq!(
            spendable_values(&mut session, &address),
            [250_000],
            "the lock ran out"
        );
        let locks: i64 = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT COUNT(*) FROM transparent_received_outputs WHERE lock_owner IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .expect("the locks");
        assert_eq!(locks, 0, "and it was cleared");
    }

    /// Only the outputs of the transactions the run itself stores are locked. A payment the
    /// host stores in the same wallet while the run is under way is the host's to judge, and it
    /// stays spendable, through this run and the later ones.
    #[tokio::test]
    async fn an_output_the_host_stored_is_not_locked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = first_transparent_address(&dir);

        // The host's payment: stored over the wallet's own API, never checked.
        let paying = transaction_paying(&script_of(&address), 250_000, 31);
        let paying = Transaction::read(&paying[..], zcash_protocol::consensus::BranchId::Nu5)
            .expect("the transaction parses");
        decrypt_and_store_transaction(
            &crate::network::SlipstreamNetwork::MAIN,
            session.db_mut(),
            &paying,
            Some(BlockHeight::from_u32(SPEND_SEARCH_FIRST)),
        )
        .expect("the host stores its payment");
        assert_eq!(spendable_values(&mut session, &address), [250_000]);

        // The run fetches an unrelated transaction and cannot check the address.
        queue_enhancement(&dir, 41);
        let stats = run_after_the_pass_without_address_checks(
            &mut session,
            vec![transaction_spending(41)],
            &[&address],
        )
        .await;
        assert_eq!(stats.txs_stored, 1);
        assert_eq!(
            (stats.outputs_locked, stats.outputs_unverified),
            (0, 0),
            "not this run's output"
        );
        assert_eq!(spendable_values(&mut session, &address), [250_000]);
        for later in [1, 150, 300] {
            session
                .update_chain_tip(u64::from(tip + later))
                .expect("chain tip");
            settling_run(&mut session, &address).await;
            assert_eq!(spendable_values(&mut session, &address), [250_000]);
        }
    }

    /// An output at a single-use (ephemeral) address is never locked, even when the run itself
    /// stores its transaction: the wallet issues no spend search for such an address, so no
    /// check of the engine could release the lock.
    #[tokio::test]
    async fn an_output_at_a_single_use_address_is_not_locked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        // A single-use address of the account, as the wallet keeps them.
        let address: String = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT cached_transparent_receiver_address FROM addresses
                 WHERE key_scope = 2 AND cached_transparent_receiver_address IS NOT NULL
                 ORDER BY transparent_child_index LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("a single-use transparent address of the account");

        // No server for an address check: the wallet asks for none.
        let paying = transaction_paying(&script_of(&address), 250_000, 31);
        let paying_txid = Transaction::read(&paying[..], zcash_protocol::consensus::BranchId::Nu5)
            .expect("the transaction parses")
            .txid();
        queue_transaction_request(&dir, paying_txid.as_ref(), false);
        let stats =
            run_after_the_pass_without_address_checks(&mut session, vec![paying], &[]).await;
        assert_eq!(stats.txs_stored, 1);
        let received: i64 = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT COUNT(*) FROM transparent_received_outputs WHERE address = ?1",
                [&address],
                |row| row.get(0),
            )
            .expect("the outputs");
        assert_eq!(received, 1, "the wallet holds the payment");
        assert_eq!((stats.outputs_locked, stats.outputs_unverified), (0, 0));
        let locks: i64 = rusqlite::Connection::open(dir.path().join("data.db"))
            .expect("side connection")
            .query_row(
                "SELECT COUNT(*) FROM transparent_received_outputs WHERE lock_owner IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .expect("the locks");
        assert_eq!(locks, 0);
    }

    /// A version 5 coinbase transaction with one output of `value` to `script`.
    fn coinbase_paying(script: &[u8], value: u64) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.extend_from_slice(&0x8000_0005u32.to_le_bytes()); // version 5, overwintered
        tx.extend_from_slice(&0x26A7_270Au32.to_le_bytes()); // version group id
        tx.extend_from_slice(&u32::from(zcash_protocol::consensus::BranchId::Nu5).to_le_bytes());
        tx.extend_from_slice(&0u32.to_le_bytes()); // lock time
        tx.extend_from_slice(&0u32.to_le_bytes()); // expiry height
        tx.push(1); // transparent inputs
        tx.extend_from_slice(&[0; 32]); // the null previous output of a coinbase input
        tx.extend_from_slice(&u32::MAX.to_le_bytes());
        tx.extend_from_slice(&[2, 0x51, 0x51]); // its script
        tx.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
        tx.push(1); // transparent outputs
        tx.extend_from_slice(&value.to_le_bytes());
        tx.push(u8::try_from(script.len()).expect("a short script"));
        tx.extend_from_slice(script);
        tx.extend_from_slice(&[0, 0, 0]); // Sapling spends and outputs, Orchard actions
        tx
    }

    /// The UTXO refresh stores a coinbase output without knowing that it is one, and records it
    /// as unspent at the tip. Only its full transaction tells the wallet that it cannot be spent
    /// before 100 confirmations, so that transaction is not deferred: when the pass is reported
    /// complete the immature output is not offered for spending.
    #[tokio::test]
    async fn the_transaction_of_an_unconfirmed_output_is_not_deferred() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tip = SPEND_SEARCH_FIRST + 20;
        let mut session = spend_search_wallet(&dir, tip);
        let address = first_transparent_address(&dir);
        let coinbase = coinbase_paying(&script_of(&address), 500_000);
        let coinbase_txid =
            Transaction::read(&coinbase[..], zcash_protocol::consensus::BranchId::Nu5)
                .expect("the transaction parses")
                .txid();

        // As the UTXO refresh leaves it: the output, mined 5 blocks below the tip, seen unspent
        // at the tip, and its transaction queued.
        let db = rusqlite::Connection::open(dir.path().join("data.db")).expect("side connection");
        let (address_id, account_id): (i64, i64) = db
            .query_row(
                "SELECT id, account_id FROM addresses
                 WHERE cached_transparent_receiver_address = ?1",
                [&address],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("the address");
        db.execute(
            "INSERT INTO transactions (txid, mined_height, min_observed_height)
             VALUES (?1, ?2, ?2)",
            rusqlite::params![coinbase_txid.as_ref(), tip - 5],
        )
        .expect("a mined transaction");
        db.execute(
            "INSERT INTO transparent_received_outputs
                 (transaction_id, output_index, account_id, address, script, value_zat,
                  address_id, max_observed_unspent_height)
             VALUES (?1, 0, ?2, ?3, ?4, 500000, ?5, ?6)",
            rusqlite::params![
                db.last_insert_rowid(),
                account_id,
                address,
                script_of(&address),
                address_id,
                tip
            ],
        )
        .expect("an unspent output");
        queue_transaction_request(&dir, coinbase_txid.as_ref(), false);
        // An unrelated transaction mined below the tip is still deferred.
        queue_mined_enhancement(&dir, 21, SPEND_SEARCH_FIRST + 5);
        assert_eq!(
            spendable_values(&mut session, &address),
            [500_000],
            "before its transaction is stored the wallet takes it for an ordinary output"
        );

        let (transport, _) = serving(vec![coinbase, transaction_spending(21)]).await;
        let mut connection = LazyConnection::new(move || {
            std::future::ready(Ok(TrackedConnection::plain(transport.clone())))
        });
        let stats = spend_search_pass(
            &mut session,
            &mut connection,
            None::<&mut FixtureConnections>,
            EnhanceOptions {
                defer_display: true,
                ..EnhanceOptions::PLAIN
            },
            &mut HashSet::new(),
        )
        .await
        .expect("the pass");

        assert_eq!(stats.enhancements_deferred, 1, "only the unrelated one");
        assert_eq!(stats.txs_stored, 1, "the coinbase transaction was fetched");
        assert!(
            spendable_values(&mut session, &address).is_empty(),
            "after the pass the immature coinbase output is not offered"
        );
    }
}
