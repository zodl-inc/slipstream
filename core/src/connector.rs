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

//! Lightwalletd connection factory honoring the engine's per-call Tor policy.
//!
//! With Tor on, every purpose and host uses Tor: **bulk** block fetch connections each get
//! a circuit of their own, while metadata uses the isolated, default, or shared circuit
//! selected by its [`ConnPurpose`]. With Tor off, connections are direct.
//!
//! **OHTTP gateways** (`crate::ohttp::relay_for(networks, host).is_some()`, for the OHTTP
//! configuration every connect is given) encapsulate EVERY purpose, bulk included. With Tor on,
//! their TCP leg to the relay also goes through Tor, so the relay never receives the device IP
//! while the user asked for Tor.
//!
//! Tor is transport-only — the bytes written to the wallet DB are identical either way, so the
//! golden + darkside oracles are unaffected.
//!
//! Runtime model (T-Tor.0, GO): the engine OWNS its arti [`TorConn`], bootstrapped on the
//! engine's own tokio runtime (`TorClient::with_runtime(PreferredRuntime::current())`), so no
//! `block_on` and no cross-runtime polling — see `tests/tor_runtime_spike.rs`.

use std::{
    collections::HashMap,
    future::Future,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use arti_client::{
    DataStream, StreamPrefs, TorClient,
    config::{BoolOrAuto, TorClientConfigBuilder},
};
use tonic::transport::{Endpoint as TonicEndpoint, Uri};
use tor_rtcompat::PreferredRuntime;
use tower_service::Service;

use crate::{
    config::Endpoint,
    error::SlipstreamError,
    grpc::{self, LwdClient, TrackedConnection},
    ohttp::{ConfigurationKey, Dialer, OhttpConnector, OhttpNetworks},
};

/// Why a lightwalletd connection is being opened — selects direct vs Tor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnPurpose {
    /// Bulk compact-block download. Direct with Tor off; with Tor ON it rides Tor for EVERY host
    /// (OHTTP gateway or clearnet lightwalletd), each fetch connection on a circuit of its own.
    /// Upstream Zashi kept bulk direct even with Tor on (`blockStream(.direct)`); Zodl changed
    /// that on 2026-09-14 so that a clearnet lightwalletd used as the OHTTP fallback never sees
    /// the device IP while Tor is on.
    BulkFetch,
    /// Wallet-identifying metadata (treestate, latest-block, tip). Isolated Tor (`.uniqueTor`).
    MetadataUnique,
    /// Server validation / lightd info. Default Tor circuit (`.defaultTor`).
    MetadataDefault,
    /// Public sync metadata asked many times per pass (chunk-boundary tree states, tip probes).
    /// With Tor ON: one session-wide connection on the default circuit, reused for up to
    /// `SHARED_CONN_MAX_AGE` (10 min), instead of a fresh isolated circuit per call (ZIP "Circuit
    /// isolation policy": public range data MAY share one circuit per session). Never use it
    /// for a wallet-identifying call.
    SyncShared,
}

/// Which Tor circuit a purpose uses, or `None` for direct. This is the single source of the
/// per-call policy (mirrors the old SDK's `ServiceMode` mapping); [`Connector::connect`] uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TorMode {
    Isolated,
    Default,
    /// The default circuit, through one cached connection per endpoint ([`TorConn::shared`]).
    Shared,
    /// A circuit of the connection's own, for throughput rather than unlinkability: the bulk
    /// fetch workers each get one, so the download is not capped by a single circuit's window.
    OwnCircuit,
}

/// How long [`ConnPurpose::SyncShared`] reuses one connection before opening a new one, so a long
/// session is not a single linkable stream at the Relay (arti retires a used circuit after 10 min
/// as well).
const SHARED_CONN_MAX_AGE: Duration = Duration::from_secs(10 * 60);

fn tor_mode(purpose: ConnPurpose) -> Option<TorMode> {
    match purpose {
        // Public range data: needs no isolation from itself, but one circuit per fetch worker.
        // Without congestion control a Tor circuit carries at most one flow-control window
        // (1000 cells, ~500 KB) per round trip, so workers sharing one circuit all ran at that
        // one circuit's rate, with no gain from 8 workers over 4; on circuits of their own, 4
        // workers fetched several times as much. That was measured on a build without the
        // `flowctl-cc` feature of arti. The build has it now ([`tor_congestion_control_built`]),
        // so a circuit to an exit that supports it grows its window; an onion-service circuit
        // still has the fixed windows (arti 0.44 does not negotiate it there). The workers keep
        // their own circuits: several circuits still spread the load over several paths.
        // The ZIP's circuit isolation policy lets public range data share a circuit; it does
        // not ask for it, and splitting public data over several circuits links nothing more.
        ConnPurpose::BulkFetch => Some(TorMode::OwnCircuit),
        ConnPurpose::MetadataUnique => Some(TorMode::Isolated),
        ConnPurpose::MetadataDefault => Some(TorMode::Default),
        ConnPurpose::SyncShared => Some(TorMode::Shared),
    }
}

/// The full routing decision for one connect. With a Tor handle present (Tor ON) NOTHING bypasses
/// Tor, whatever the host: OHTTP gateways and clearnet lightwalletd alike carry bulk on a circuit
/// per connection and metadata on its usual circuit. `is_ohttp_gateway` is kept for call-site
/// clarity and logging; it no longer changes the decision. Without Tor, [`connect_via`] goes direct (and
/// `grpc::connect` speaks OHTTP to gateways over the direct relay leg).
fn route(purpose: ConnPurpose, is_ohttp_gateway: bool) -> Option<TorMode> {
    let _ = is_ohttp_gateway;
    tor_mode(purpose)
}

/// Per-attempt timeout for building a Tor circuit + connecting to lightwalletd. A healthy circuit
/// builds in a few seconds; a STUCK one (dead relay / bad path) is cut here so we can retry on a
/// FRESH isolated circuit instead of blocking on arti's much longer internal circuit-build
/// timeout. Field evidence (2026-06-17, device, Tor ON): a single stuck circuit wedged a per-range
/// enhancement connect for ~58s, turning a ~90s restore into ~161s. 15s leaves a slow-but-healthy
/// circuit room while cutting a stuck one promptly.
const TOR_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Fresh-circuit attempts before giving up a single connect. With `Isolated` mode each attempt
/// draws a NEW isolated circuit, so a transient bad circuit recovers on the next try. The error
/// returned after all broken-circuit attempts is still `Transport` (transient); a relay pause
/// returns `RateLimited` immediately for caller backoff. Every higher resilience layer
/// (scan treestate retry, the per-range enhancement's non-fatal defer, the initial-pass
/// never-Error retry loop) still stacks on top. 3 attempts ⇒ ≤45s worst case vs the old single
/// ~58s-then-fail, and ~0 overhead in the healthy case (attempt 1 connects fast).
const TOR_CONNECT_ATTEMPTS: u32 = 3;

/// Deadline for one Tor bootstrap attempt. Connect timeouts only cover connections made AFTER
/// bootstrap; arti's directory bootstrap itself retries (128 attempts, growing jittered
/// backoff) for hours when the Tor network is blocked and the cache holds no usable directory, so
/// an unbounded attempt left the session reporting Syncing forever behind a firewall. 60s covers a
/// cold bootstrap on a slow mobile link (arti persists each downloaded document, so a retry
/// resumes from the cache rather than from scratch) while surfacing a blocked network within a
/// minute. An overrun is a transient `Transport` error: the session's bootstrap loop reports
/// Disconnected and retries with backoff, and never falls back to direct.
///
/// Dropping the timed-out attempt is clean: arti releases the state-dir lock on cancellation (its
/// unlock guard in `TorClient::bootstrap`), and its directory task holds the manager weakly, so it
/// exits once the dropped client is gone. A retry that overlaps a still-finishing download opens
/// the cache read-only and takes ownership when the old task lets go — a delay, not a failure.
pub(crate) const TOR_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs `fut` within [`TOR_BOOTSTRAP_TIMEOUT`]; an overrun drops it and is a transient
/// [`SlipstreamError::Transport`].
pub(crate) async fn with_deadline<T>(
    fut: impl std::future::Future<Output = T>,
) -> Result<T, SlipstreamError> {
    tokio::time::timeout(TOR_BOOTSTRAP_TIMEOUT, fut)
        .await
        .map_err(|_| SlipstreamError::Transport("tor bootstrap: deadline exceeded".into()))
}

/// Per-attempt timeout for an OHTTP-over-Tor connect. It has to build TWO circuits (gateway key
/// fetch + relay) and complete two TLS handshakes over them before the first RPC can go out, so it
/// gets more room than the single-stream direct-over-Tor case.
const TOR_OHTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

// Timeouts zcash_client_backend's `tor::Timeouts::default()` applies to gRPC-over-Tor channels.
const TOR_GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const TOR_GRPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const TOR_GRPC_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const TOR_GRPC_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// The per-attempt timeout of a Tor connect: `ohttp_per_attempt` to an OHTTP gateway,
/// [`TOR_CONNECT_TIMEOUT`] to any other host.
fn per_attempt_timeout(is_ohttp_gateway: bool, ohttp_per_attempt: Duration) -> Duration {
    if is_ohttp_gateway {
        ohttp_per_attempt
    } else {
        TOR_CONNECT_TIMEOUT
    }
}

/// One [`TorConn`] shared connection: the connection, the OHTTP configuration of its host it was
/// opened under ([`ConfigurationKey`]; `None` for a host that was a plain server) and when it was
/// opened.
type SharedConnection = (TrackedConnection, Option<ConfigurationKey>, Instant);

/// One connection of a [`TxFetchPool`].
#[cfg(feature = "zcash_client_sqlite")]
struct PooledConnection {
    connection: TrackedConnection,
    opened_under: Option<ConfigurationKey>,
    opened: Instant,
    /// Tells this connection from the one that replaces it in its slot.
    id: u64,
    /// Fetches in a row that were slow on it ([`TxFetchPool::report`]).
    slow_fetches: u32,
}

/// Fetch latencies a [`TxFetchPool`] keeps for its median.
#[cfg(feature = "zcash_client_sqlite")]
const POOL_LATENCY_SAMPLES: usize = 32;
/// Latencies below which no fetch is judged slow: too few to know what is usual.
#[cfg(feature = "zcash_client_sqlite")]
const POOL_LATENCY_MIN_SAMPLES: usize = 8;
/// A fetch is slow when it took more than this many times the median, and more than
/// [`POOL_SLOW_FLOOR`].
#[cfg(feature = "zcash_client_sqlite")]
const POOL_SLOW_FACTOR: u32 = 4;
#[cfg(feature = "zcash_client_sqlite")]
const POOL_SLOW_FLOOR: Duration = Duration::from_secs(3);
/// Slow fetches in a row on one connection before it is replaced.
#[cfg(feature = "zcash_client_sqlite")]
const POOL_SLOW_FETCHES: u32 = 2;
/// Most pool connections replaced as slow in any minute.
#[cfg(feature = "zcash_client_sqlite")]
const POOL_MAX_ROTATIONS_PER_MINUTE: usize = 6;

/// What a [`TxFetchPool`] knows of how its fetches go.
#[cfg(feature = "zcash_client_sqlite")]
#[derive(Default)]
struct PoolHealth {
    /// The latencies of the last fetches that were answered.
    latencies: std::collections::VecDeque<Duration>,
    /// When each connection replaced as slow in the last minute was replaced.
    rotations: std::collections::VecDeque<Instant>,
}

#[cfg(feature = "zcash_client_sqlite")]
impl PoolHealth {
    /// Records a fetch answered after `elapsed`; whether it was slow against the fetches
    /// before it.
    fn record(&mut self, elapsed: Duration) -> bool {
        let slow = self.latencies.len() >= POOL_LATENCY_MIN_SAMPLES && {
            let mut sorted: Vec<Duration> = self.latencies.iter().copied().collect();
            sorted.sort_unstable();
            let median = sorted.get(sorted.len() / 2).copied().unwrap_or_default();
            elapsed > POOL_SLOW_FLOOR && elapsed > median * POOL_SLOW_FACTOR
        };
        if self.latencies.len() >= POOL_LATENCY_SAMPLES {
            self.latencies.pop_front();
        }
        self.latencies.push_back(elapsed);
        slow
    }

    /// Whether one more replacement fits under the per-minute cap; counts it if so.
    fn allow_rotation(&mut self, now: Instant) -> bool {
        while self
            .rotations
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            self.rotations.pop_front();
        }
        if self.rotations.len() >= POOL_MAX_ROTATIONS_PER_MINUTE {
            return false;
        }
        self.rotations.push_back(now);
        true
    }
}

/// The slots of one endpoint's pool: each holds one connection, or none yet.
#[cfg(feature = "zcash_client_sqlite")]
type PoolSlots = Arc<Vec<tokio::sync::Mutex<Option<PooledConnection>>>>;

/// A connection handed out by a [`TxFetchPool`].
#[cfg(feature = "zcash_client_sqlite")]
pub(crate) struct PoolLease {
    pub(crate) connection: TrackedConnection,
    /// The slot it came from and its id there, for [`TxFetchPool::forget`].
    pub(crate) slot: usize,
    pub(crate) id: u64,
    /// Whether an earlier fetch opened it.
    pub(crate) reused: bool,
}

/// A small pool of isolated connections that the transaction fetches of enhancement share: each
/// slot has a circuit of its own and keeps its OHTTP client and channel, so a fetch reuses them
/// instead of building a circuit and a TLS session for one request.
///
/// A connection is reused under the OHTTP configuration it was opened under and while it is
/// younger than [`SHARED_CONN_MAX_AGE`]; it is replaced after that, or once a fetch on it failed
/// ([`Self::forget`]). The pool is separate from the per-address connections
/// ([`AddressConnections`]): no connection ever carries both a transaction fetch and an address
/// history request.
#[cfg(feature = "zcash_client_sqlite")]
#[derive(Clone, Default)]
pub(crate) struct TxFetchPool {
    /// By endpoint (`host:port`).
    endpoints: Arc<std::sync::Mutex<HashMap<String, PoolSlots>>>,
    next_id: Arc<std::sync::atomic::AtomicU64>,
    health: Arc<std::sync::Mutex<PoolHealth>>,
}

#[cfg(feature = "zcash_client_sqlite")]
impl TxFetchPool {
    /// The slots of `endpoint`'s pool of `size` connections. A pool of another size is replaced
    /// by an empty one.
    fn slots(&self, endpoint: &Endpoint, size: usize) -> PoolSlots {
        let key = format!("{}:{}", endpoint.host, endpoint.port);
        let mut endpoints = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
        match endpoints.get(&key) {
            Some(slots) if slots.len() == size => Arc::clone(slots),
            _ => {
                let slots: PoolSlots =
                    Arc::new((0..size).map(|_| tokio::sync::Mutex::new(None)).collect());
                endpoints.insert(key, Arc::clone(&slots));
                slots
            }
        }
    }

    /// The connection in slot `pick % size` of `endpoint`'s pool of `size` connections, or the
    /// one `open` opens for that slot. Fetches that pick an empty slot at the same time wait
    /// for one connect instead of each opening a connection.
    pub(crate) async fn get_or_open<F, Fut>(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
        size: usize,
        pick: usize,
        open: F,
    ) -> Result<PoolLease, SlipstreamError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<TrackedConnection, SlipstreamError>>,
    {
        let slots = self.slots(endpoint, size.max(1));
        let slot = pick % slots.len();
        let Some(entry) = slots.get(slot) else {
            return Err(SlipstreamError::Transport(
                "transaction fetch pool: no slot".into(),
            ));
        };
        let configuration = ConfigurationKey::of(networks, &endpoint.host);
        let mut entry = entry.lock().await;
        if let Some(pooled) = entry.as_ref()
            && pooled.opened_under == configuration
            && pooled.opened.elapsed() < SHARED_CONN_MAX_AGE
        {
            return Ok(PoolLease {
                connection: pooled.connection.clone(),
                slot,
                id: pooled.id,
                reused: true,
            });
        }
        *entry = None;
        let connection = open().await?;
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *entry = Some(PooledConnection {
            connection: connection.clone(),
            opened_under: configuration,
            opened: Instant::now(),
            id,
            slow_fetches: 0,
        });
        Ok(PoolLease {
            connection,
            slot,
            id,
            reused: false,
        })
    }

    /// Records that a fetch on the connection of `lease` was answered after `elapsed`, and
    /// replaces the connection when it stays slow: [`POOL_SLOW_FETCHES`] fetches in a row
    /// that each took more than [`POOL_SLOW_FACTOR`] times the median of the pool's recent
    /// fetches (and more than [`POOL_SLOW_FLOOR`]). A circuit through a slow relay answers,
    /// so it never fails, but every fetch that picks it waits. At most
    /// [`POOL_MAX_ROTATIONS_PER_MINUTE`] connections are replaced this way in a minute: when
    /// every circuit is slow, new ones do not help. Returns whether it was replaced.
    pub(crate) async fn report(
        &self,
        endpoint: &Endpoint,
        lease: &PoolLease,
        elapsed: Duration,
    ) -> bool {
        let slow = self
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(elapsed);
        let key = format!("{}:{}", endpoint.host, endpoint.port);
        let slots = self
            .endpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned();
        let Some(entry) = slots.as_ref().and_then(|slots| slots.get(lease.slot)) else {
            return false;
        };
        // Never waits for the slot: while another fetch is reopening it, which can take
        // several connect attempts, the connection of this lease is gone already and there is
        // nothing to record. An answered fetch must not be held back by that connect.
        let Ok(mut entry) = entry.try_lock() else {
            return false;
        };
        let Some(pooled) = entry.as_mut().filter(|pooled| pooled.id == lease.id) else {
            return false;
        };
        if !slow {
            pooled.slow_fetches = 0;
            return false;
        }
        pooled.slow_fetches += 1;
        if pooled.slow_fetches < POOL_SLOW_FETCHES {
            return false;
        }
        let allowed = self
            .health
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow_rotation(Instant::now());
        if allowed {
            *entry = None;
        }
        allowed
    }

    /// Drops the connection `lease` came from, after a fetch on it failed, unless its slot
    /// holds a newer one already: the next fetch that picks the slot opens a fresh connection,
    /// on a fresh circuit.
    pub(crate) async fn forget(&self, endpoint: &Endpoint, lease: &PoolLease) {
        let key = format!("{}:{}", endpoint.host, endpoint.port);
        let slots = self
            .endpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned();
        if let Some(entry) = slots.as_ref().and_then(|slots| slots.get(lease.slot)) {
            let mut entry = entry.lock().await;
            if entry.as_ref().is_some_and(|pooled| pooled.id == lease.id) {
                *entry = None;
            }
        }
    }
}

/// Most per-address connections a [`TorConn`] keeps at once; the oldest goes first.
#[cfg(feature = "zcash_client_sqlite")]
const ADDRESS_CONNECTIONS_MAX: usize = 16;

/// Whether a connection handed out for a request was opened for it or was open already.
#[cfg(feature = "zcash_client_sqlite")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectionUse {
    /// Opened for this request.
    Opened,
    /// Opened by an earlier request and kept.
    Reused,
}

/// The isolated connections that carry the history requests of one transparent address each,
/// kept so that the requests of an address share one circuit instead of building one each.
///
/// A connection is reused only for the address it was opened for, under the OHTTP configuration
/// it was opened under, and while it is younger than [`SHARED_CONN_MAX_AGE`]. Two addresses never
/// share one, and nothing else is sent over one, so the relay and the server can link only
/// requests that name the same address, which their content links already.
#[cfg(feature = "zcash_client_sqlite")]
#[derive(Clone, Default)]
pub(crate) struct AddressConnections {
    /// By endpoint and address ([`Self::key`]).
    open: Arc<std::sync::Mutex<HashMap<String, SharedConnection>>>,
}

#[cfg(feature = "zcash_client_sqlite")]
impl AddressConnections {
    fn key(endpoint: &Endpoint, address: &str) -> String {
        format!("{}:{}/{address}", endpoint.host, endpoint.port)
    }

    /// The connection kept for `address` at `endpoint`, or the one `open` opens, kept from
    /// `now` on. `now` is the caller's reading of the clock: a connection is reused while it is
    /// younger than [`SHARED_CONN_MAX_AGE`] at `now`.
    pub(crate) async fn get_or_open<F, Fut>(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
        address: &str,
        now: Instant,
        open: F,
    ) -> Result<(TrackedConnection, ConnectionUse), SlipstreamError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<TrackedConnection, SlipstreamError>>,
    {
        let key = Self::key(endpoint, address);
        let configuration = ConfigurationKey::of(networks, &endpoint.host);
        {
            let kept = self.open.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((connection, opened_under, opened)) = kept.get(&key)
                && *opened_under == configuration
                && now.saturating_duration_since(*opened) < SHARED_CONN_MAX_AGE
            {
                return Ok((connection.clone(), ConnectionUse::Reused));
            }
        }
        let connection = open().await?;
        let mut kept = self.open.lock().unwrap_or_else(|e| e.into_inner());
        kept.remove(&key);
        kept.retain(|_, (_, _, opened)| {
            now.saturating_duration_since(*opened) < SHARED_CONN_MAX_AGE
        });
        while kept.len() >= ADDRESS_CONNECTIONS_MAX {
            let Some(oldest) = kept
                .iter()
                .min_by_key(|(_, (_, _, opened))| *opened)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            kept.remove(&oldest);
        }
        kept.insert(key, (connection.clone(), configuration, now));
        Ok((connection, ConnectionUse::Opened))
    }

    /// Drops the connection kept for `address` at `endpoint`, after a request on it failed: the
    /// next one for the address opens a fresh connection, on a fresh circuit.
    pub(crate) fn forget(&self, endpoint: &Endpoint, address: &str) {
        self.open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&Self::key(endpoint, address));
    }
}

/// Where the Tor client keeps its state under the host's Tor directory `tor_dir`: the state
/// directory (guards, keys) and the cache directory (the directory consensus, descriptors).
///
/// Both live under the directory the host passes, so they last as long as that directory does:
/// a host that passes the same directory on every start gets a client that starts from the
/// consensus and the guards of the last run instead of downloading and choosing them again.
pub fn tor_state_dirs(tor_dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    (tor_dir.join("arti-data"), tor_dir.join("arti-cache"))
}

/// What a Tor client found under its directory when it started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorStateAtStart {
    /// No cache from an earlier run.
    Cold,
    /// A cache directory an earlier run left something in. That is all it says: a run whose
    /// bootstrap did not finish leaves files too, and the next start still downloads the
    /// directory consensus. The bootstrap time logged next to it tells the two apart.
    Warm,
    /// Not known: the client was handed over already built ([`TorConn::from_client`]).
    Unknown,
}

impl TorStateAtStart {
    /// From a look at the cache directory ([`tor_state_dirs`]): `Some(true)` when it has an
    /// entry, `Some(false)` when it is empty, `None` when it could not be read (it does not
    /// exist yet). Only a directory with an entry is [`Self::Warm`].
    pub(crate) fn from_cache(has_entries: Option<bool>) -> Self {
        match has_entries {
            Some(true) => Self::Warm,
            Some(false) | None => Self::Cold,
        }
    }
}

/// Whether this build of the Tor client can negotiate congestion control (proposal 324) with
/// an exit: whether it lists the `FlowCtrl=2` subprotocol among those it supports. `false`
/// means every circuit has the fixed flow-control windows.
///
/// It tells what the build can do, not what a circuit did: a circuit uses congestion control
/// when the consensus asks for it (it does by default) and its last relay supports it, and the
/// Tor client has no accessor for that, nor for a circuit's congestion window.
pub fn tor_congestion_control_built() -> bool {
    tor_proto::supported_client_protocols().supports_named_subver(tor_protover::named::FLOWCTRL_CC)
}

/// How a Tor client's start went, for the log ([`TorConn::start_stats`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TorStartStats {
    state: TorStateAtStart,
    bootstrap: Duration,
    first_connection: Option<Duration>,
    prewarmed: u64,
    prewarm: Option<Duration>,
}

impl TorStartStats {
    /// What the client found under its directory.
    pub fn state(&self) -> TorStateAtStart {
        self.state
    }

    /// How long the bootstrap took (zero for a client handed over already built).
    pub fn bootstrap(&self) -> Duration {
        self.bootstrap
    }

    /// From the start of the bootstrap to the first connection to a server: for an OHTTP
    /// gateway that includes the first request, for its key configuration. `None` until then.
    pub fn first_connection(&self) -> Option<Duration> {
        self.first_connection
    }

    /// Connections opened ahead of the first requests (`EngineConfig::tor_prewarm`), each on a
    /// circuit of its own.
    pub fn prewarmed(&self) -> u64 {
        self.prewarmed
    }

    /// How long opening them took. `None` until it is done.
    pub fn prewarm(&self) -> Option<Duration> {
        self.prewarm
    }
}

/// The shared record behind [`TorStartStats`].
struct TorStart {
    state: TorStateAtStart,
    started: Instant,
    bootstrap: Duration,
    first_connection: std::sync::OnceLock<Duration>,
    prewarmed: std::sync::atomic::AtomicU64,
    prewarm: std::sync::OnceLock<Duration>,
}

impl TorStart {
    fn new(state: TorStateAtStart, started: Instant) -> Arc<Self> {
        Arc::new(Self {
            state,
            started,
            bootstrap: started.elapsed(),
            first_connection: std::sync::OnceLock::new(),
            prewarmed: std::sync::atomic::AtomicU64::new(0),
            prewarm: std::sync::OnceLock::new(),
        })
    }

    fn stats(&self) -> TorStartStats {
        TorStartStats {
            state: self.state,
            bootstrap: self.bootstrap,
            first_connection: self.first_connection.get().copied(),
            prewarmed: self.prewarmed.load(std::sync::atomic::Ordering::Relaxed),
            prewarm: self.prewarm.get().copied(),
        }
    }
}

/// How long a connection opened ahead for a block download worker is handed out
/// ([`BulkWarm`]): a worker that connects later than this opens its own.
#[cfg(feature = "zcash_client_sqlite")]
const BULK_WARM_MAX_AGE: Duration = Duration::from_secs(120);

/// One connection opened ahead of the block download, on a circuit of its own, for the first
/// download worker that connects to its endpoint. It is handed out once, so no two workers and
/// no other call ever share it: the worker gets what it would have opened itself, sooner.
#[cfg(feature = "zcash_client_sqlite")]
#[derive(Clone, Default)]
pub(crate) struct BulkWarm {
    /// The endpoint (`host:port`) and the connection, as [`SharedConnection`] keeps one.
    ready: Arc<std::sync::Mutex<Option<(String, SharedConnection)>>>,
}

#[cfg(feature = "zcash_client_sqlite")]
impl BulkWarm {
    fn key(endpoint: &Endpoint) -> String {
        format!("{}:{}", endpoint.host, endpoint.port)
    }

    /// Whether a connection for `endpoint` under the configuration of `networks` is waiting and
    /// still fresh.
    fn holds(&self, networks: &OhttpNetworks, endpoint: &Endpoint) -> bool {
        let configuration = ConfigurationKey::of(networks, &endpoint.host);
        self.ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|(key, (_, opened_under, opened))| {
                *key == Self::key(endpoint)
                    && *opened_under == configuration
                    && opened.elapsed() < BULK_WARM_MAX_AGE
            })
    }

    /// Keeps `connection` for the next worker that connects to `endpoint`.
    fn put(&self, networks: &OhttpNetworks, endpoint: &Endpoint, connection: TrackedConnection) {
        *self.ready.lock().unwrap_or_else(|e| e.into_inner()) = Some((
            Self::key(endpoint),
            (
                connection,
                ConfigurationKey::of(networks, &endpoint.host),
                Instant::now(),
            ),
        ));
    }

    /// The connection waiting for `endpoint`, if [`Self::holds`] one. It is gone afterwards.
    pub(crate) fn take(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
    ) -> Option<TrackedConnection> {
        if !self.holds(networks, endpoint) {
            return None;
        }
        self.ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map(|(_, (connection, _, _))| connection)
    }
}

/// The connections [`prewarm_connections`] opened.
#[cfg(feature = "zcash_client_sqlite")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Prewarmed {
    /// Connections opened in the transaction fetch pool.
    pub(crate) pool: u64,
    /// Connections opened for a block download worker (0 or 1).
    pub(crate) bulk: u64,
}

/// Opens, ahead of the first requests and all at once: every empty slot of the transaction
/// fetch pool of `pool_size` connections to `endpoint` (none with `pool_size` `None`), with
/// `open_request` for each, and one connection for a block download worker with `open_bulk`,
/// unless one is waiting. A connection that fails to open is left for the request that needs
/// it. Nothing is opened twice: a second call while everything is still open opens nothing.
#[cfg(feature = "zcash_client_sqlite")]
pub(crate) async fn prewarm_connections<R, RFut, B, BFut>(
    pool: &TxFetchPool,
    bulk: &BulkWarm,
    networks: &OhttpNetworks,
    endpoint: &Endpoint,
    pool_size: Option<usize>,
    open_request: R,
    open_bulk: B,
) -> Prewarmed
where
    R: Fn() -> RFut,
    RFut: Future<Output = Result<TrackedConnection, SlipstreamError>>,
    B: FnOnce() -> BFut,
    BFut: Future<Output = Result<TrackedConnection, SlipstreamError>>,
{
    let open_request = &open_request;
    let warm_pool = async {
        let size = pool_size.unwrap_or(0);
        let leases = futures_util::future::join_all(
            (0..size).map(|slot| pool.get_or_open(networks, endpoint, size, slot, open_request)),
        )
        .await;
        leases
            .iter()
            .filter(|lease| matches!(lease, Ok(lease) if !lease.reused))
            .count() as u64
    };
    let warm_bulk = async {
        if bulk.holds(networks, endpoint) {
            return 0;
        }
        match open_bulk().await {
            Ok(connection) => {
                bulk.put(networks, endpoint, connection);
                1
            }
            Err(err) => {
                tracing::debug!(%err, "block download connection not opened ahead");
                0
            }
        }
    };
    let (pool, bulk) = futures_util::future::join(warm_pool, warm_bulk).await;
    Prewarmed { pool, bulk }
}

/// A bootstrapped arti Tor client, owned by the engine and driven on its own runtime.
#[derive(Clone)]
pub struct TorConn {
    client: Arc<TorClient<PreferredRuntime>>,
    client_trace_prefix: Option<String>,
    /// [`TorMode::Shared`] connections, one per endpoint (`host:port`). Clones share them, and a
    /// clone may serve a later session under another OHTTP configuration, so each is kept with
    /// the configuration it was opened under.
    shared: Arc<std::sync::Mutex<HashMap<String, SharedConnection>>>,
    /// The isolated connections of the address history requests, one per address. Clones share
    /// them, like `shared`.
    #[cfg(feature = "zcash_client_sqlite")]
    address_connections: AddressConnections,
    /// The isolated connections the transaction fetches share. Clones share them too.
    #[cfg(feature = "zcash_client_sqlite")]
    tx_fetch_pool: TxFetchPool,
    /// A connection opened ahead for a block download worker ([`Self::prewarm`]).
    #[cfg(feature = "zcash_client_sqlite")]
    bulk_warm: BulkWarm,
    /// How the client's start went. Clones share it.
    start: Arc<TorStart>,
}

/// The Tor client configuration for the host's Tor directory `tor_dir` ([`tor_state_dirs`]).
/// Arti checks the permissions of the directories unless the host says it cannot be done
/// (`dangerously_trust_everyone`, for a sandboxed application directory).
fn tor_client_config(
    tor_dir: &Path,
    dangerously_trust_everyone: bool,
) -> Result<arti_client::TorClientConfig, String> {
    let (state, cache) = tor_state_dirs(tor_dir);
    let mut config_builder = TorClientConfigBuilder::from_directories(state, cache);
    if dangerously_trust_everyone {
        config_builder
            .storage()
            .permissions()
            .dangerously_trust_everyone();
    }
    config_builder.build().map_err(|e| e.to_string())
}

impl TorConn {
    /// Bootstrap a Tor client on the CURRENT (engine's) runtime, from `tor_dir` — the same
    /// `arti-data` / `arti-cache` layout (and permission policy) `zcash_client_backend::tor::Client`
    /// uses, so the directory is shared with / warm from the SDK's own Tor client.
    /// Performs the one-time Tor bootstrap, bounded by `TOR_BOOTSTRAP_TIMEOUT`; call once at
    /// sync start when Tor is enabled.
    ///
    /// The client's state and cache are kept under `tor_dir` ([`tor_state_dirs`]) and nowhere
    /// else. Pass a directory that lasts across runs, and the same one every time: a start that
    /// finds the cache of an earlier run ([`TorStateAtStart::Warm`]) skips the download of the
    /// directory consensus and keeps its guards. Two clients may use one directory at a time
    /// (the second reads the state the first holds the lock on), but a directory is meant for
    /// one engine.
    pub async fn bootstrap(
        tor_dir: &Path,
        dangerously_trust_everyone: bool,
        client_trace_prefix: Option<String>,
    ) -> Result<Self, SlipstreamError> {
        // First: Arti builds its TLS to Tor relays from the process-wide default provider when
        // its runtime is created.
        crate::tls::install_default_crypto_provider();
        let boot =
            |e: &dyn std::fmt::Display| SlipstreamError::Transport(format!("tor bootstrap: {e}"));
        let runtime = PreferredRuntime::current().map_err(|e| boot(&e))?;
        if !tokio::fs::try_exists(tor_dir).await.map_err(|e| boot(&e))? {
            return Err(SlipstreamError::Config(format!(
                "tor bootstrap: directory {} does not exist",
                tor_dir.display()
            )));
        }
        let config =
            tor_client_config(tor_dir, dangerously_trust_everyone).map_err(|e| boot(&e))?;
        // The one look at the host's directory before the client starts, for the log.
        let (_, cache) = tor_state_dirs(tor_dir);
        let cache_has_entries = std::fs::read_dir(cache)
            .map(|mut entries| entries.next().is_some())
            .ok();
        let state = TorStateAtStart::from_cache(cache_has_entries);
        let started = Instant::now();
        tracing::debug!(dir = %tor_dir.display(), ?state, "bootstrapping arti Tor client (engine-owned)");
        let client = with_deadline(
            TorClient::with_runtime(runtime)
                .config(config)
                .create_bootstrapped(),
        )
        .await?
        .map_err(|e| boot(&e))?;
        let start = TorStart::new(state, started);
        tracing::info!(
            ?state,
            bootstrap_ms = start.bootstrap.as_millis(),
            congestion_control = tor_congestion_control_built(),
            "arti Tor client bootstrapped"
        );
        Ok(Self {
            client,
            client_trace_prefix,
            shared: Arc::default(),
            #[cfg(feature = "zcash_client_sqlite")]
            address_connections: AddressConnections::default(),
            #[cfg(feature = "zcash_client_sqlite")]
            tx_fetch_pool: TxFetchPool::default(),
            #[cfg(feature = "zcash_client_sqlite")]
            bulk_warm: BulkWarm::default(),
            start,
        })
    }

    /// Wrap an already-bootstrapped arti client (e.g. one shared with another component).
    ///
    /// Arti built that client's TLS from the process-wide default rustls provider when its
    /// runtime was created, so the host installs a default before it creates the client:
    /// [`crate::tls::install_default_crypto_provider`], or a provider of its own. Without one it
    /// panics in Arti. Which provider the client uses is the one installed then.
    pub fn from_client(
        client: Arc<TorClient<PreferredRuntime>>,
        client_trace_prefix: Option<String>,
    ) -> Self {
        Self {
            client,
            client_trace_prefix,
            shared: Arc::default(),
            #[cfg(feature = "zcash_client_sqlite")]
            address_connections: AddressConnections::default(),
            #[cfg(feature = "zcash_client_sqlite")]
            tx_fetch_pool: TxFetchPool::default(),
            #[cfg(feature = "zcash_client_sqlite")]
            bulk_warm: BulkWarm::default(),
            start: TorStart::new(TorStateAtStart::Unknown, Instant::now()),
        }
    }

    /// How the client's start went so far: its bootstrap, its first connection, and the
    /// connections opened ahead.
    pub fn start_stats(&self) -> TorStartStats {
        self.start.stats()
    }

    /// Opens ahead of the first requests, on circuits of their own: the connections of the
    /// transaction fetch pool to `endpoint` (`pool_size` of them; none with `None`) and one
    /// connection for a block download worker. Meant to run in the background as soon as the
    /// client is up, so that the first fetches find a circuit, a TLS session and, for an OHTTP
    /// gateway, its key configuration ready. What is open already is left as it is.
    ///
    /// Each connection is used exactly as the one its user would have opened: a pool connection
    /// by transaction fetches only, the other by one download worker only.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) async fn prewarm(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
        pool_size: Option<usize>,
    ) -> Prewarmed {
        let started = Instant::now();
        let warmed = prewarm_connections(
            &self.tx_fetch_pool,
            &self.bulk_warm,
            networks,
            endpoint,
            pool_size,
            || self.connect_isolated_for_request(networks, endpoint),
            || {
                self.connect_within(
                    networks,
                    TorMode::OwnCircuit,
                    endpoint,
                    TOR_OHTTP_CONNECT_TIMEOUT,
                )
            },
        )
        .await;
        self.start.prewarmed.fetch_add(
            warmed.pool + warmed.bulk,
            std::sync::atomic::Ordering::Relaxed,
        );
        let _ = self.start.prewarm.set(started.elapsed());
        warmed
    }

    /// The underlying arti handle.
    pub fn client(&self) -> &Arc<TorClient<PreferredRuntime>> {
        &self.client
    }

    /// Tor clients can become less bootstrapped over time (lost connectivity, expired directory);
    /// re-bootstrap before opening streams, as `zcash_client_backend` does. Bounded by
    /// `TOR_BOOTSTRAP_TIMEOUT` like the first bootstrap, so a blocked network fails the connect
    /// with a transient error instead of hanging it.
    async fn ensure_bootstrapped(&self) -> Result<(), SlipstreamError> {
        if !self.client.bootstrap_status().ready_for_traffic() {
            tracing::debug!("re-bootstrapping Tor");
            with_deadline(self.client.bootstrap())
                .await?
                .map_err(|e| SlipstreamError::Transport(format!("tor re-bootstrap: {e}")))?;
        }
        Ok(())
    }

    /// Open an isolated (`.uniqueTor`-style) lightwalletd client to `endpoint` through Tor.
    /// OHTTP gateways (of `networks`) are OHTTP-encapsulated with the relay leg dialled through
    /// Tor; other hosts are dialled directly over Tor. Public entry point for hosts that own the
    /// Tor runtime and need the engine's routing policy. The SDK's separate FFI Tor client
    /// refuses OHTTP gateways; its Swift OHTTP service handles them instead.
    pub async fn connect_isolated(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
    ) -> Result<LwdClient, SlipstreamError> {
        self.connect(networks, TorMode::Isolated, endpoint)
            .await
            .map(TrackedConnection::into_client)
    }

    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) async fn connect_isolated_tracked(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
    ) -> Result<TrackedConnection, SlipstreamError> {
        self.connect(networks, TorMode::Isolated, endpoint).await
    }

    /// The isolated connection that carries the history requests of `address`, and whether it
    /// was opened for this call or open already: one connection (circuit, OHTTP client and channel) per address, reused
    /// by the address's later requests ([`AddressConnections`]) and never by anything else. A
    /// new one is opened as [`Self::connect_isolated_for_request`] opens one.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) async fn connect_for_address(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
        address: &str,
    ) -> Result<(TrackedConnection, ConnectionUse), SlipstreamError> {
        self.address_connections
            .get_or_open(networks, endpoint, address, Instant::now(), || {
                self.connect_isolated_for_request(networks, endpoint)
            })
            .await
    }

    /// An isolated connection for one enhancement request (a transaction fetch, or the history
    /// requests of one address): [`Self::connect_isolated_tracked`] with the shorter per-attempt
    /// timeout
    /// [`EngineConfig::TOR_ISOLATED_CONNECT_TIMEOUT`](crate::config::EngineConfig::TOR_ISOLATED_CONNECT_TIMEOUT)
    /// when the endpoint is an OHTTP gateway, so that a stuck circuit is replaced sooner.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) async fn connect_isolated_for_request(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
    ) -> Result<TrackedConnection, SlipstreamError> {
        self.connect_within(
            networks,
            TorMode::Isolated,
            endpoint,
            crate::config::EngineConfig::TOR_ISOLATED_CONNECT_TIMEOUT,
        )
        .await
    }

    /// A connection for one transaction fetch from the pool of `size` isolated connections to
    /// `endpoint` ([`TxFetchPool`]), from a slot picked at random. A slot's connection is opened
    /// as [`Self::connect_isolated_for_request`] opens one.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) async fn connect_from_tx_pool(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
        size: usize,
    ) -> Result<PoolLease, SlipstreamError> {
        self.tx_fetch_pool
            .get_or_open(
                networks,
                endpoint,
                size,
                rand::random::<u32>() as usize,
                || self.connect_isolated_for_request(networks, endpoint),
            )
            .await
    }

    /// Records how long a fetch on the pool connection of `lease` took, and replaces the
    /// connection when it stays slow ([`TxFetchPool::report`]). Returns whether it did.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) async fn report_tx_pool_fetch(
        &self,
        endpoint: &Endpoint,
        lease: &PoolLease,
        elapsed: Duration,
    ) -> bool {
        self.tx_fetch_pool.report(endpoint, lease, elapsed).await
    }

    /// Drops the pool connection `lease` came from ([`Self::connect_from_tx_pool`]) after a
    /// fetch on it failed.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) async fn forget_tx_pool_connection(&self, endpoint: &Endpoint, lease: &PoolLease) {
        self.tx_fetch_pool.forget(endpoint, lease).await;
    }

    /// Drops the connection kept for `address` ([`Self::connect_for_address`]) after a request
    /// on it failed.
    #[cfg(feature = "zcash_client_sqlite")]
    pub(crate) fn forget_address(&self, endpoint: &Endpoint, address: &str) {
        self.address_connections.forget(endpoint, address);
    }

    async fn connect(
        &self,
        networks: &OhttpNetworks,
        mode: TorMode,
        endpoint: &Endpoint,
    ) -> Result<TrackedConnection, SlipstreamError> {
        if mode == TorMode::Shared {
            return self.connect_shared(networks, endpoint).await;
        }
        // A block download worker takes the connection opened ahead for one, if it is there.
        #[cfg(feature = "zcash_client_sqlite")]
        if mode == TorMode::OwnCircuit
            && let Some(connection) = self.bulk_warm.take(networks, endpoint)
        {
            return Ok(connection);
        }
        self.connect_within(networks, mode, endpoint, TOR_OHTTP_CONNECT_TIMEOUT)
            .await
    }

    /// [`Self::connect`] for a mode other than [`TorMode::Shared`], with `ohttp_per_attempt` as
    /// the per-attempt timeout when the endpoint is an OHTTP gateway.
    async fn connect_within(
        &self,
        networks: &OhttpNetworks,
        mode: TorMode,
        endpoint: &Endpoint,
        ohttp_per_attempt: Duration,
    ) -> Result<TrackedConnection, SlipstreamError> {
        self.ensure_bootstrapped().await?;
        let is_ohttp_gateway = crate::ohttp::relay_for(networks, &endpoint.host).is_some();
        let per_attempt = per_attempt_timeout(is_ohttp_gateway, ohttp_per_attempt);

        // Bounded circuit build + retry on a FRESH circuit (see TOR_CONNECT_* docs). A stuck
        // circuit is cut at the per-attempt timeout and the next attempt draws a new isolated
        // circuit, instead of blocking on arti's long internal timeout. The healthy case connects
        // on attempt 1 with no added latency.
        let connected = grpc::with_ohttp_endpoint(
            networks,
            endpoint,
            true,
            retry_tor_connect(per_attempt, |attempt| {
                // `.uniqueTor` (and a bulk worker's own circuit) = a fresh isolated circuit EACH
                // attempt (so a retry escapes a stuck circuit); `.defaultTor` = the default circuit
                // (a retry still gets a fresh isolated one, since the default one just failed us).
                let client = match (mode, attempt) {
                    (TorMode::Default | TorMode::Shared, 1) => self.client.clone(),
                    _ => self.client.isolated_client(),
                };
                let client_trace_prefix = self.client_trace_prefix.clone();
                async move {
                    if is_ohttp_gateway {
                        Self::connect_ohttp(networks, client, endpoint, client_trace_prefix).await
                    } else {
                        Self::connect_direct_over_tor(networks, client, endpoint).await
                    }
                }
            }),
        )
        .await;
        if connected.is_ok() {
            self.start
                .first_connection
                .get_or_init(|| self.start.started.elapsed());
        }
        connected
    }

    /// Drop the cached shared (`SyncShared`) connection to `endpoint` after a call on it failed, so
    /// the next `SyncShared` connect opens a fresh one instead of reusing a broken channel. It is
    /// dropped whatever configuration it was opened under.
    pub fn forget_shared(&self, endpoint: &Endpoint) {
        let key = format!("{}:{}", endpoint.host, endpoint.port);
        self.shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    /// [`TorMode::Shared`]: hand out the cached connection to `endpoint` while it is younger than
    /// [`SHARED_CONN_MAX_AGE`] and was opened under the configuration `networks` has for its
    /// host, else open one on the default circuit and cache it in its place. A connection opened
    /// under another configuration (another relay, signer or network for the gateway, or OHTTP
    /// turned on or off for the host) is never handed out. A tonic channel multiplexes concurrent
    /// calls and redials a broken transport itself; callers that retry after a failure use an
    /// isolated connection, so a bad shared one is never retried into.
    async fn connect_shared(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
    ) -> Result<TrackedConnection, SlipstreamError> {
        self.shared_or_open(networks, endpoint, || {
            Box::pin(self.connect(networks, TorMode::Default, endpoint))
        })
        .await
    }

    /// [`Self::connect_shared`], with `open` opening the connection when none can be reused
    /// (the tests open one without a network).
    async fn shared_or_open<F, Fut>(
        &self,
        networks: &OhttpNetworks,
        endpoint: &Endpoint,
        open: F,
    ) -> Result<TrackedConnection, SlipstreamError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<TrackedConnection, SlipstreamError>>,
    {
        let key = format!("{}:{}", endpoint.host, endpoint.port);
        let configuration = ConfigurationKey::of(networks, &endpoint.host);
        {
            let shared = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((client, opened_under, opened)) = shared.get(&key)
                && *opened_under == configuration
                && opened.elapsed() < SHARED_CONN_MAX_AGE
            {
                return Ok(client.clone());
            }
        }
        let client = open().await?;
        self.shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, (client.clone(), configuration, Instant::now()));
        Ok(client)
    }

    /// OHTTP gateway over Tor: tonic talks to the in-process OHTTP pipe exactly as in
    /// [`grpc::connect`]; the connector's TCP legs (relay POSTs, gateway key fetch) go through
    /// `client`. `warm_up` pulls the key config and opens the pooled relay connection NOW, inside
    /// the caller's per-attempt timeout, so a stuck circuit is retried instead of eating the first
    /// RPC's deadline.
    async fn connect_ohttp(
        networks: &OhttpNetworks,
        client: Arc<TorClient<PreferredRuntime>>,
        endpoint: &Endpoint,
        client_trace_prefix: Option<String>,
    ) -> Result<TrackedConnection, SlipstreamError> {
        tracing::info!(
            network = ?crate::ohttp::gateway_network(networks, &endpoint.host).ok(),
            "lightwalletd via OHTTP (RFC 9458) over Tor — relay leg dialled through arti"
        );
        let connector = OhttpConnector::with_dialer(
            networks,
            &endpoint.host,
            Dialer::Tor(client),
            client_trace_prefix,
        )
        .map_err(|e| SlipstreamError::Transport(format!("ohttp connector: {e}")))?;
        Self::connect_ohttp_channel(networks, connector, endpoint).await
    }

    async fn connect_ohttp_channel(
        networks: &OhttpNetworks,
        connector: OhttpConnector,
        endpoint: &Endpoint,
    ) -> Result<TrackedConnection, SlipstreamError> {
        connector.warm_up_typed().await?;
        // Plain `http://`: the transport tonic sees is an in-memory pipe; TLS happens inside the
        // connector, towards the relay (tonic refuses `https://` without a tls_config).
        let pipe_uri = format!("http://{}:{}", endpoint.host, endpoint.port);
        let channel = TonicEndpoint::from_shared(pipe_uri.clone())
            .map_err(|e| SlipstreamError::Transport(format!("endpoint uri: {e}")))?
            .connect_timeout(Duration::from_secs(10))
            .connect_with_connector(connector.clone())
            .await
            .map_err(|e| {
                tracing::debug!(host = %endpoint.host, err = %e, "ohttp connect over Tor failed");
                SlipstreamError::Transport(format!(
                    "ohttp connect {}: {e}",
                    crate::ohttp::gateway_label(networks, &endpoint.host)
                ))
            })?;
        Ok(TrackedConnection::ohttp(channel, connector, pipe_uri))
    }

    /// Non-OHTTP host: gRPC(+TLS) directly over a Tor stream — a port of
    /// `zcash_client_backend::tor::Client::connect_to_lightwalletd` (same tonic timeouts and
    /// keep-alives, webpki roots, `.onion` allowed when the host is one).
    async fn connect_direct_over_tor(
        networks: &OhttpNetworks,
        client: Arc<TorClient<PreferredRuntime>>,
        endpoint: &Endpoint,
    ) -> Result<TrackedConnection, SlipstreamError> {
        let uri: Uri = endpoint
            .uri()
            .parse()
            .map_err(|e| SlipstreamError::Config(format!("bad endpoint uri for tor: {e}")))?;
        let mut prefs = StreamPrefs::new();
        if endpoint.host.ends_with(".onion") {
            prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        }
        // TLS, when the endpoint has it, runs in the connector on Slipstream's provider
        // (X25519MLKEM768 offered), not the process-wide default (crate::tls::GrpcConnector).
        let (ep, connector) = if endpoint.tls {
            let ep = crate::tls::tls_endpoint(endpoint).map_err(SlipstreamError::Config)?;
            let config = crate::tls::grpc_client_config(crate::tls::webpki_root_store())
                .map_err(SlipstreamError::Transport)?;
            let connector = crate::tls::GrpcConnector::tls(
                TorTcpConnector { client, prefs },
                &endpoint.host,
                config,
            )
            .map_err(SlipstreamError::Config)?;
            (ep, connector)
        } else {
            (
                TonicEndpoint::from(uri),
                crate::tls::GrpcConnector::plain(TorTcpConnector { client, prefs }),
            )
        };
        let ep = ep
            .connect_timeout(TOR_GRPC_CONNECT_TIMEOUT)
            .timeout(TOR_GRPC_REQUEST_TIMEOUT)
            .http2_keep_alive_interval(TOR_GRPC_KEEPALIVE_INTERVAL)
            .keep_alive_timeout(TOR_GRPC_KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(false);
        let channel = ep.connect_with_connector(connector).await.map_err(|e| {
            let source = std::error::Error::source(&e)
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            SlipstreamError::Transport(format!(
                "tor connect {}: {e}{source}",
                crate::ohttp::log_host(networks, &endpoint.host)
            ))
        })?;
        Ok(TrackedConnection::plain(channel.into()))
    }
}

/// `tower::Service<Uri>` that opens the gRPC transport as an arti stream (the host is resolved at
/// the Tor exit, never locally).
struct TorTcpConnector {
    client: Arc<TorClient<PreferredRuntime>>,
    prefs: StreamPrefs,
}

impl Service<Uri> for TorTcpConnector {
    type Response = DataStream;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let client = self.client.clone();
        let prefs = self.prefs.clone();
        Box::pin(async move {
            let host = dst.host().ok_or("endpoint uri without host")?.to_string();
            let port = dst
                .port_u16()
                .unwrap_or(if dst.scheme_str() == Some("https") {
                    443
                } else {
                    80
                });
            tracing::debug!(host, port, "connecting through Tor");
            let stream = client
                .connect_with_prefs((host.as_str(), port), &prefs)
                .await?;
            Ok(stream)
        })
    }
}

/// Plan-chunk cap (blocks per `GetBlockRange`) whenever bulk goes over OHTTP, with or without
/// Tor. OHTTP responses stream as chunks, but the gateway rejects upstream responses over its
/// size cap (256 MiB). A 10k-block spam-era chunk (~height 1.7M+) exceeded the gateway's cap on
/// mainnet and stalled restores; 2k blocks keep every response bounded and let progress advance
/// (at Tor throughput, ~0.4 MB/s observed, it also keeps each round trip inside the OHTTP
/// deadlines). Direct gRPC streams incrementally and keeps the configured size.
pub const OHTTP_MAX_CHUNK_BLOCKS: u32 = 2_000;

/// Effective `chunk_blocks` for a bulk fetch of `endpoint`.
pub fn bulk_chunk_blocks(networks: &OhttpNetworks, configured: u32, endpoint: &Endpoint) -> u32 {
    if crate::ohttp::relay_for(networks, &endpoint.host).is_some() {
        configured.min(OHTTP_MAX_CHUNK_BLOCKS)
    } else {
        configured
    }
}

/// Builds lightwalletd clients honoring the per-call Tor policy.
#[derive(Clone)]
pub struct Connector {
    ohttp: Arc<OhttpNetworks>,
    endpoint: Endpoint,
    tor: Option<TorConn>,
}

impl Connector {
    /// Tor-off: every purpose dials directly. `ohttp` is the OHTTP configuration: an endpoint
    /// that is the gateway of a configured network is reached through OHTTP.
    pub fn direct(ohttp: Arc<OhttpNetworks>, endpoint: Endpoint) -> Self {
        Self {
            ohttp,
            endpoint,
            tor: None,
        }
    }

    /// Tor-on: every purpose uses Tor, with a circuit per bulk connection for every host.
    /// OHTTP gateways use Tor for the relay leg too.
    pub fn with_tor(ohttp: Arc<OhttpNetworks>, endpoint: Endpoint, tor: TorConn) -> Self {
        Self {
            ohttp,
            endpoint,
            tor: Some(tor),
        }
    }

    /// Open a lightwalletd client for `purpose`.
    pub async fn connect(&self, purpose: ConnPurpose) -> Result<LwdClient, SlipstreamError> {
        connect_via(&self.ohttp, &self.endpoint, self.tor.as_ref(), purpose).await
    }
}

/// Free-function form of [`Connector::connect`] for call sites that already thread the OHTTP
/// configuration and `endpoint` (from `EngineConfig`) and an optional Tor handle separately —
/// avoids restructuring the run path around the bundled [`Connector`]. Per-call policy: with
/// `tor` `Some` every purpose rides Tor (bulk on a circuit per connection, metadata on its own —
/// see `route` helper); with `tor` `None`, `connect_direct_with_retry` → `grpc::connect`, which
/// already speaks OHTTP to gateways over the direct relay leg.
pub async fn connect_via(
    networks: &OhttpNetworks,
    endpoint: &Endpoint,
    tor: Option<&TorConn>,
    purpose: ConnPurpose,
) -> Result<LwdClient, SlipstreamError> {
    let is_ohttp_gateway = crate::ohttp::relay_for(networks, &endpoint.host).is_some();
    match (tor, route(purpose, is_ohttp_gateway)) {
        (Some(t), Some(mode)) => t
            .connect(networks, mode, endpoint)
            .await
            .map(TrackedConnection::into_client),
        // Bulk streams get a relay connection of their own: a block-range body the scan is not
        // reading yet holds HTTP/2 flow-control window, and on a connection shared with the
        // tree-state and tip calls it stalled all of them (device, spam era: "no chunk received
        // in 30s" + GetTreeState timeouts until the pass restarted).
        _ if purpose == ConnPurpose::BulkFetch => {
            connect_direct_dedicated_with_retry(networks, endpoint).await
        }
        _ => connect_direct_with_retry(networks, endpoint).await,
    }
}

pub(crate) async fn connect_via_tracked(
    networks: &OhttpNetworks,
    endpoint: &Endpoint,
    tor: Option<&TorConn>,
    purpose: ConnPurpose,
) -> Result<TrackedConnection, SlipstreamError> {
    if let Some(tor) = tor {
        return tor
            .connect(
                networks,
                route(purpose, true).expect("Tor purpose"),
                endpoint,
            )
            .await;
    }
    retry_transient(
        || grpc::connect_tracked(networks, endpoint, purpose != ConnPurpose::BulkFetch),
        DIRECT_CONNECT_ATTEMPTS,
        direct_connect_backoff,
    )
    .await
}

/// Bounded transient-failure retries for the DIRECT (non-Tor) connect path. The Tor path refreshes
/// a fresh circuit per attempt ([`TOR_CONNECT_ATTEMPTS`]); the direct path has no circuit to
/// refresh, so it waits out a brief server outage with capped exponential backoff and resumes in
/// place — instead of letting a transient `connect` failure bubble up and restart the WHOLE sync
/// pass (which resets per-pass progress and re-establishes everything; field log syncLogsMac3,
/// 2026-06-29). 6 attempts with the backoff below ⇒ ~31s survival window; a genuinely-down or
/// misconfigured endpoint still surfaces after it, and the healthy case connects on attempt 1 with
/// ~0 overhead. A longer outage falls back to a pass restart, which the SDK's monotonic progress
/// floor keeps from visibly regressing.
const DIRECT_CONNECT_ATTEMPTS: u32 = 6;

/// Capped exponential backoff between direct-connect attempts: 1, 2, 4, 8, 16s (then held at 16s).
fn direct_connect_backoff(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(1u64 << attempt.saturating_sub(1).min(4))
}

/// Retry a transient connect/op with bounded backoff. Returns the first `Ok`, or the error from the
/// final attempt. A NON-transient error (config / logic) returns immediately — only `is_transient()`
/// failures are retried. Generic over the success type so the retry + backoff logic is unit-testable
/// without a live client.
async fn retry_transient<T, F, Fut>(
    mut op: F,
    attempts: u32,
    backoff: impl Fn(u32) -> std::time::Duration,
) -> Result<T, SlipstreamError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, SlipstreamError>>,
{
    let mut attempt: u32 = 1;
    loop {
        match op().await {
            Ok(v) => return Ok(v),
            Err(e) => {
                if !e.is_transient() || attempt >= attempts {
                    return Err(e);
                }
                tracing::warn!(attempt, err = %e, "direct connect failed (transient) — retrying after backoff");
                tokio::time::sleep(backoff(attempt)).await;
                attempt += 1;
            }
        }
    }
}

/// Direct (non-Tor) lightwalletd connect with bounded transient-failure retry (see
/// `DIRECT_CONNECT_ATTEMPTS`). Drop-in for `grpc::connect` at the sites that must survive a brief
/// server outage without restarting the sync pass: the bulk-fetch workers and the direct branch of
/// [`connect_via`].
pub async fn connect_direct_with_retry(
    networks: &OhttpNetworks,
    endpoint: &Endpoint,
) -> Result<LwdClient, SlipstreamError> {
    retry_transient(
        || grpc::connect(networks, endpoint),
        DIRECT_CONNECT_ATTEMPTS,
        direct_connect_backoff,
    )
    .await
}

/// Bound each circuit attempt independently; callers supply the circuit-specific operation.
async fn retry_tor_connect<T, F, Fut>(
    per_attempt: Duration,
    mut connect: F,
) -> Result<T, SlipstreamError>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, SlipstreamError>>,
{
    let mut last_err: Option<SlipstreamError> = None;
    for attempt in 1..=TOR_CONNECT_ATTEMPTS {
        let health = grpc::current_ohttp_health_route().map(|route| {
            Arc::new(crate::ohttp::RequestHealth::for_route(
                route,
                crate::transport_health::HealthScope::Route,
            ))
        });
        grpc::net_stats::record(grpc::net_stats::NetEvent::TorConnectAttempt);
        match tokio::time::timeout(
            per_attempt,
            grpc::with_owner_health(health.clone(), connect(attempt)),
        )
        .await
        {
            Ok(Ok(c)) => {
                grpc::net_stats::record(grpc::net_stats::NetEvent::TorChannel);
                return Ok(c);
            }
            Ok(Err(e @ SlipstreamError::RateLimited(_))) => {
                // A new circuit still reaches the same paused relay. Let the caller's
                // existing backoff run without counting this as an unreachable endpoint.
                return Err(e);
            }
            Ok(Err(e)) => {
                grpc::net_stats::record(grpc::net_stats::NetEvent::TorConnectFailure);
                tracing::warn!(attempt, err = %e, "tor connect failed — retrying on a fresh circuit");
                last_err = Some(match e {
                    SlipstreamError::Transport(detail) => {
                        SlipstreamError::Transport(format!("tor connect: {detail}"))
                    }
                    other => other,
                });
            }
            Err(_elapsed) => {
                grpc::net_stats::record(grpc::net_stats::NetEvent::TorConnectTimeout);
                if let Some(health) = health {
                    health.deadline(crate::transport_health::HealthStage::Connection);
                }
                tracing::warn!(
                    attempt,
                    timeout_secs = per_attempt.as_secs(),
                    "tor circuit build timed out — retrying on a fresh circuit"
                );
                last_err = Some(SlipstreamError::Transport(format!(
                    "tor connect: circuit build exceeded {}s",
                    per_attempt.as_secs()
                )));
            }
        }
    }
    // Preserve the final error's class for caller retry and endpoint-reachability decisions.
    Err(last_err.unwrap_or_else(|| {
        SlipstreamError::Transport("tor connect: failed to obtain a circuit".to_string())
    }))
}

/// A lightwalletd connection opened on first use and reused after that.
///
/// For connections a range often never needs: opened up front, each one costs a TLS
/// handshake and, with Tor on, an isolated circuit, whether or not anything is ever sent
/// over it. `connect` runs on the first [`get`](Self::get), and again only if that attempt
/// failed.
pub struct LazyConnection<C, F> {
    connect: F,
    client: Option<C>,
    /// Whether `connect` opens a connection of its own each time it runs. `false` when it can
    /// only hand out the one client its owner was given ([`Self::fixed`]).
    reopens: bool,
}

impl<C, F, Fut> LazyConnection<C, F>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<C, SlipstreamError>>,
{
    /// A connection `connect` opens when it is first needed.
    pub fn new(connect: F) -> Self {
        Self {
            connect,
            client: None,
            reopens: true,
        }
    }

    /// `first`, a connection that is open already, for as long as it serves; `reconnect` opens
    /// another after a [`reset`](Self::reset). For a run that goes over a connection its
    /// caller holds, such as the one a sync pass has used since it started, and that must not
    /// retry a failed request over that same connection.
    pub fn starting_with(first: C, reconnect: F) -> Self {
        Self {
            connect: reconnect,
            client: Some(first),
            reopens: true,
        }
    }

    /// A connection for an owner that holds one client and cannot open another: `same` hands
    /// that client out every time, so a [`reset`](Self::reset) gives nothing fresh.
    pub fn fixed(same: F) -> Self {
        Self {
            connect: same,
            client: None,
            reopens: false,
        }
    }

    /// Drops the connection, so that the next [`get`](Self::get) connects again: for a caller
    /// whose request failed on it and who retries on a fresh one. Returns whether the next
    /// connection is a fresh one. It is not for a [`fixed`](Self::fixed) connection, which is
    /// left as it is: a retry would go over the connection that just failed.
    pub fn reset(&mut self) -> bool {
        if self.reopens {
            self.client = None;
        }
        self.reopens
    }

    /// The client, connecting first if this is the first use, the last connect failed, or the
    /// connection was [`reset`](Self::reset).
    pub async fn get(&mut self) -> Result<&mut C, SlipstreamError> {
        let client = match self.client.take() {
            Some(client) => client,
            None => (self.connect)().await?,
        };
        Ok(self.client.insert(client))
    }
}

/// [`connect_direct_with_retry`] for bulk block download: an OHTTP gateway is reached over a relay
/// connection used by this client alone (`grpc::connect_dedicated`), never the process-wide one.
pub async fn connect_direct_dedicated_with_retry(
    networks: &OhttpNetworks,
    endpoint: &Endpoint,
) -> Result<LwdClient, SlipstreamError> {
    retry_transient(
        || grpc::connect_dedicated(networks, endpoint),
        DIRECT_CONNECT_ATTEMPTS,
        direct_connect_backoff,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ohttp_endpoint() -> Endpoint {
        Endpoint {
            host: crate::ohttp::tests::testnet_gateway().into(),
            port: 443,
            tls: true,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_tor_warmup_owner_preserves_native_key_pause() {
        use crate::transport_health::HealthOutcome;
        let (connector, subscription, route, dispatches) =
            crate::ohttp::tests::connector_with_trickling_key_pause().await;
        let attempts = std::sync::atomic::AtomicU32::new(0);
        let result = grpc::with_ohttp_health_route(
            Some(route),
            retry_tor_connect(Duration::from_secs(30), |_| {
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                connector.warm_up_typed()
            }),
        )
        .await;
        assert!(matches!(result, Err(SlipstreamError::RateLimited(_))));
        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the 429 is returned within the error-body bound, before the attempt's timeout"
        );
        assert_eq!(dispatches.load(std::sync::atomic::Ordering::SeqCst), 1);
        let snapshot = subscription.snapshot();
        assert!(
            snapshot
                .observations
                .iter()
                .any(|o| matches!(o.outcome, HealthOutcome::RateLimited { .. }))
        );
        assert!(
            !snapshot
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable),
            "{snapshot:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_tor_connect_deadline_is_recorded_before_fresh_circuit_retry() {
        use crate::transport_health::{self, HealthOutcome, HealthRoute, HealthScope, HealthStage};
        let route = HealthRoute {
            gateway_host: "health-connect.invalid".into(),
            relay_url: "https://health-connect-relay.invalid/relay".into(),
            via_tor: true,
        };
        let subscription = transport_health::subscribe(route.clone(), 42, Arc::new(|_| {}));
        let result = grpc::with_ohttp_health_route(
            Some(route),
            retry_tor_connect(Duration::from_secs(30), |attempt| {
                if attempt > 1 {
                    assert!(
                        subscription
                            .snapshot()
                            .observations
                            .iter()
                            .any(|o| o.scope == HealthScope::Route
                                && o.outcome == HealthOutcome::TransportUnavailable
                                && o.stage == HealthStage::Connection)
                    );
                }
                std::future::pending::<Result<(), SlipstreamError>>()
            }),
        )
        .await;
        assert!(result.is_err());
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    #[tokio::test]
    async fn cached_relay_pause_stays_typed_through_tor_warm_up_and_retry() {
        let connector = crate::ohttp::tests::connector_with_cached_relay_pause().await;
        let networks = crate::ohttp::tests::example_networks();
        let endpoint = ohttp_endpoint();
        let attempts = std::cell::Cell::new(0);
        let result = retry_tor_connect(TOR_OHTTP_CONNECT_TIMEOUT, |_| {
            attempts.set(attempts.get() + 1);
            TorConn::connect_ohttp_channel(&networks, connector.clone(), &endpoint)
        })
        .await;
        let Err(error) = result else {
            panic!("the relay's cached pause must hold warm-up");
        };
        assert!(
            matches!(error, SlipstreamError::RateLimited(_)),
            "{error:?}"
        );
        assert!(error.is_transient());
        assert!(!error.counts_as_unreachable());
        assert_eq!(
            attempts.get(),
            1,
            "a fresh circuit cannot escape a relay pause"
        );
    }

    #[tokio::test]
    async fn tor_ohttp_channel_keeps_authentic_outcomes() {
        for (outer, inner, expected) in [(429, 200, "rate"), (200, 403, "policy")] {
            let (connector, _) =
                crate::ohttp::tests::outcome_connector(&format!("tor-{expected}"), outer, inner)
                    .await;
            let mut client = TorConn::connect_ohttp_channel(
                &crate::ohttp::tests::example_networks(),
                connector,
                &ohttp_endpoint(),
            )
            .await
            .expect("channel")
            .into_client();
            let error = grpc::get_latest_block_height(&mut client)
                .await
                .unwrap_err();
            let kind = match &error {
                SlipstreamError::RateLimited(_) => "rate",
                SlipstreamError::PolicyDenied(_) => "policy",
                other => panic!("expected {expected}, got {other:?}"),
            };
            assert_eq!(kind, expected, "{error:?}");
        }
    }

    #[tokio::test]
    async fn fresh_key_fetch_rate_limit_stays_typed_through_tor_warm_up_and_retry() {
        let (connector, gets) =
            crate::ohttp::tests::connector_with_fresh_key_fetch_rate_limit().await;
        let networks = crate::ohttp::tests::example_networks();
        let endpoint = ohttp_endpoint();
        let attempts = std::cell::Cell::new(0);
        let result = retry_tor_connect(TOR_OHTTP_CONNECT_TIMEOUT, |_| {
            attempts.set(attempts.get() + 1);
            TorConn::connect_ohttp_channel(&networks, connector.clone(), &endpoint)
        })
        .await;
        let Err(error) = result else {
            panic!("the relay refused the key fetch");
        };
        assert!(
            matches!(error, SlipstreamError::RateLimited(_)),
            "{error:?}"
        );
        assert!(error.is_transient());
        assert!(!error.counts_as_unreachable());
        assert_eq!(attempts.get(), 1, "return to caller backoff immediately");
        assert_eq!(gets.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A Tor client, and with it its shared connections, outlives a session: a later session of
    /// the same handle may run under another OHTTP configuration. A shared connection is reused
    /// only under the configuration of its host it was opened under; another signer for the
    /// gateway's network, or no configuration at all, gets a connection of its own.
    /// `forget_shared` drops the endpoint's connection whatever it was opened under.
    #[tokio::test]
    async fn shared_connection_is_not_reused_under_another_configuration() {
        use crate::ohttp::tests::{example_networks, example_testnet_with_another_signer};
        let tor = TorConn::from_client(crate::ohttp::tests::unbootstrapped_tor_client(), None);
        let endpoint = ohttp_endpoint();
        let opens = std::cell::Cell::new(0);
        // Opens a connection without any network: a lazy channel, counted.
        let open = || {
            opens.set(opens.get() + 1);
            std::future::ready(Ok(TrackedConnection::plain(
                TonicEndpoint::from_static("http://shared-connection.invalid")
                    .connect_lazy()
                    .into(),
            )))
        };

        // An earlier session opened the endpoint's shared connection under the example
        // configuration; the same configuration reuses it.
        for _ in 0..2 {
            tor.shared_or_open(&example_networks(), &endpoint, open)
                .await
                .expect("a connection");
        }
        assert_eq!(opens.get(), 1, "the same configuration reuses it");

        for (other, case) in [
            (example_testnet_with_another_signer(), "another signer"),
            (OhttpNetworks::default(), "OHTTP turned off for the host"),
            (example_networks(), "OHTTP turned on again"),
        ] {
            let before = opens.get();
            tor.shared_or_open(&other, &endpoint, open)
                .await
                .expect("a connection");
            assert_eq!(opens.get(), before + 1, "{case}: opens its own connection");
        }

        tor.forget_shared(&endpoint);
        tor.shared_or_open(&example_networks(), &endpoint, open)
            .await
            .expect("a connection");
        assert_eq!(opens.get(), 5, "a forgotten connection is not reused");
    }

    /// The history requests of one address share one connection; another address, another
    /// configuration, or a forgotten connection gets its own.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn an_address_connection_is_reused_for_its_address_only() {
        use crate::ohttp::tests::{example_networks, example_testnet_with_another_signer};
        let connections = AddressConnections::default();
        let endpoint = ohttp_endpoint();
        let opens = std::cell::Cell::new(0);
        let open = || {
            opens.set(opens.get() + 1);
            std::future::ready(Ok(TrackedConnection::plain(
                TonicEndpoint::from_static("http://address-connection.invalid")
                    .connect_lazy()
                    .into(),
            )))
        };
        let networks = example_networks();

        let now = Instant::now();
        for expected in [
            ConnectionUse::Opened,
            ConnectionUse::Reused,
            ConnectionUse::Reused,
        ] {
            let (_, used) = connections
                .get_or_open(&networks, &endpoint, "first", now, open)
                .await
                .expect("a connection");
            assert_eq!(used, expected);
        }
        assert_eq!(opens.get(), 1, "one connection for the address's requests");

        let (_, used) = connections
            .get_or_open(&networks, &endpoint, "second", now, open)
            .await
            .expect("a connection");
        assert_eq!(
            used,
            ConnectionUse::Opened,
            "another address never shares it"
        );
        assert_eq!(opens.get(), 2);

        let (_, used) = connections
            .get_or_open(
                &example_testnet_with_another_signer(),
                &endpoint,
                "first",
                now,
                open,
            )
            .await
            .expect("a connection");
        assert_eq!(
            used,
            ConnectionUse::Opened,
            "nor does another configuration"
        );
        assert_eq!(opens.get(), 3);

        connections.forget(&endpoint, "second");
        let (_, used) = connections
            .get_or_open(&networks, &endpoint, "second", now, open)
            .await
            .expect("a connection");
        assert_eq!(
            used,
            ConnectionUse::Opened,
            "a forgotten connection is not reused"
        );
        assert_eq!(opens.get(), 4);
    }

    /// A connection is reused until it is [`SHARED_CONN_MAX_AGE`] old, and replaced from then on.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn an_address_connection_is_replaced_at_its_age_limit() {
        let connections = AddressConnections::default();
        let endpoint = ohttp_endpoint();
        let networks = crate::ohttp::tests::example_networks();
        let opens = std::cell::Cell::new(0);
        let open = || {
            opens.set(opens.get() + 1);
            std::future::ready(Ok(TrackedConnection::plain(
                TonicEndpoint::from_static("http://address-connection.invalid")
                    .connect_lazy()
                    .into(),
            )))
        };
        let opened = Instant::now();
        let just_under = opened + SHARED_CONN_MAX_AGE - Duration::from_millis(1);
        let at_limit = opened + SHARED_CONN_MAX_AGE;
        for (now, expected) in [
            (opened, ConnectionUse::Opened),
            (just_under, ConnectionUse::Reused),
            (at_limit, ConnectionUse::Opened),
            (at_limit, ConnectionUse::Reused),
        ] {
            let (_, used) = connections
                .get_or_open(&networks, &endpoint, "address", now, open)
                .await
                .expect("a connection");
            assert_eq!(used, expected);
        }
        assert_eq!(opens.get(), 2);
        assert_eq!(connections.open.lock().expect("the map").len(), 1);

        // Opening for another address drops the ones past the limit.
        connections
            .get_or_open(
                &networks,
                &endpoint,
                "other",
                at_limit + SHARED_CONN_MAX_AGE,
                open,
            )
            .await
            .expect("a connection");
        assert_eq!(connections.open.lock().expect("the map").len(), 1);
    }

    /// A lazy connection that opens nothing, for the tests of what is kept and handed out.
    #[cfg(feature = "zcash_client_sqlite")]
    fn idle_connection() -> TrackedConnection {
        TrackedConnection::plain(
            TonicEndpoint::from_static("http://warm.invalid")
                .connect_lazy()
                .into(),
        )
    }

    /// The Tor client keeps its state and its cache under the host's directory and nowhere
    /// else: a first client finds the directory cold and leaves a cache in it, and a second
    /// client started from the same directory finds it warm and opens the same files.
    #[tokio::test]
    async fn the_tor_state_lives_in_the_host_directory_and_is_reused() {
        crate::tls::install_default_crypto_provider();
        let dir = tempfile::tempdir().expect("tempdir");
        let (state, cache) = tor_state_dirs(dir.path());
        assert_eq!(state, dir.path().join("arti-data"));
        assert_eq!(cache, dir.path().join("arti-cache"));
        let has_entries = |path: &Path| {
            std::fs::read_dir(path)
                .map(|mut entries| entries.next().is_some())
                .ok()
        };
        assert_eq!(has_entries(&cache), None, "no cache directory yet");

        let build = || {
            TorClient::with_runtime(PreferredRuntime::current().expect("a runtime"))
                .config(tor_client_config(dir.path(), true).expect("a configuration"))
                .create_unbootstrapped()
                .expect("a client")
        };
        let entries = |path: &Path| {
            let mut names: Vec<_> = std::fs::read_dir(path)
                .expect("the directory")
                .map(|entry| entry.expect("an entry").file_name())
                .collect();
            names.sort();
            names
        };
        drop(build());
        assert_eq!(
            has_entries(&cache),
            Some(true),
            "the first client left its cache under the host's directory"
        );
        let first = entries(&cache);
        assert!(!first.is_empty());

        drop(build());
        assert_eq!(
            entries(&cache),
            first,
            "the second client uses the same cache, and adds no other"
        );
        assert!(
            entries(dir.path())
                .iter()
                .all(|name| name == "arti-data" || name == "arti-cache"),
            "nothing is kept outside the two directories"
        );
    }

    /// A start is warm only when the cache directory has an entry.
    #[test]
    fn a_start_is_warm_with_a_cache_entry_only() {
        assert_eq!(
            TorStateAtStart::from_cache(Some(true)),
            TorStateAtStart::Warm
        );
        assert_eq!(
            TorStateAtStart::from_cache(Some(false)),
            TorStateAtStart::Cold
        );
        assert_eq!(TorStateAtStart::from_cache(None), TorStateAtStart::Cold);
    }

    /// A start records its bootstrap time and what it found, and its first connection once.
    #[test]
    fn a_tor_start_records_its_first_connection_once() {
        let started = Instant::now() - Duration::from_secs(3);
        let start = TorStart::new(TorStateAtStart::Cold, started);
        let stats = start.stats();
        assert_eq!(stats.state, TorStateAtStart::Cold);
        assert!(stats.bootstrap >= Duration::from_secs(3));
        assert_eq!(stats.first_connection, None);
        assert_eq!((stats.prewarmed, stats.prewarm), (0, None));

        let first = *start.first_connection.get_or_init(|| started.elapsed());
        std::thread::sleep(Duration::from_millis(5));
        let again = *start.first_connection.get_or_init(|| started.elapsed());
        assert_eq!(first, again, "only the first connection counts");
        assert_eq!(start.stats().first_connection, Some(first));
    }

    /// A cold start opens every pool connection and one for the block download; a warm one,
    /// with all of them still open, opens nothing. The download connection is handed out once,
    /// only for its endpoint and configuration, and the next start opens another.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn prewarming_opens_what_is_missing_once() {
        use crate::ohttp::tests::{example_networks, example_testnet_with_another_signer};
        let pool = TxFetchPool::default();
        let bulk = BulkWarm::default();
        let endpoint = ohttp_endpoint();
        let networks = example_networks();
        let opened = std::cell::Cell::new((0u32, 0u32));
        let warm = |pool_size: Option<usize>| {
            prewarm_connections(
                &pool,
                &bulk,
                &networks,
                &endpoint,
                pool_size,
                || {
                    opened.set((opened.get().0 + 1, opened.get().1));
                    std::future::ready(Ok(idle_connection()))
                },
                || {
                    opened.set((opened.get().0, opened.get().1 + 1));
                    std::future::ready(Ok(idle_connection()))
                },
            )
        };

        assert_eq!(warm(Some(4)).await, Prewarmed { pool: 4, bulk: 1 });
        assert_eq!(opened.get(), (4, 1), "a cold start opens them all");
        assert_eq!(warm(Some(4)).await, Prewarmed::default());
        assert_eq!(opened.get(), (4, 1), "a warm start opens nothing");

        // A fetch finds its pool connection open.
        let lease = pool
            .get_or_open(&networks, &endpoint, 4, 2, || {
                std::future::ready(Err(SlipstreamError::Transport("not opened".into())))
            })
            .await
            .expect("the connection opened ahead");
        assert!(lease.reused);

        // Another configuration, or another endpoint, is not handed the download connection.
        assert!(
            bulk.take(&example_testnet_with_another_signer(), &endpoint)
                .is_none()
        );
        let other = Endpoint {
            host: "other.invalid".into(),
            ..endpoint.clone()
        };
        assert!(bulk.take(&networks, &other).is_none());
        assert!(
            bulk.take(&networks, &endpoint).is_some(),
            "the first worker"
        );
        assert!(bulk.take(&networks, &endpoint).is_none(), "handed out once");

        assert_eq!(warm(Some(4)).await, Prewarmed { pool: 0, bulk: 1 });
        // Without a pool only the download connection is opened ahead.
        let _ = bulk.take(&networks, &endpoint);
        assert_eq!(warm(None).await, Prewarmed { pool: 0, bulk: 1 });
    }

    /// A connection that cannot be opened ahead is left for the request that needs it.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn a_failed_prewarm_opens_nothing() {
        let pool = TxFetchPool::default();
        let bulk = BulkWarm::default();
        let endpoint = ohttp_endpoint();
        let networks = crate::ohttp::tests::example_networks();
        let failing = || {
            std::future::ready(Err::<TrackedConnection, _>(SlipstreamError::Transport(
                "no circuit in this test".into(),
            )))
        };
        let warmed = prewarm_connections(
            &pool,
            &bulk,
            &networks,
            &endpoint,
            Some(2),
            failing,
            failing,
        )
        .await;
        assert_eq!(warmed, Prewarmed::default());
        assert!(bulk.take(&networks, &endpoint).is_none());
        let lease = pool
            .get_or_open(&networks, &endpoint, 2, 0, || {
                std::future::ready(Ok(idle_connection()))
            })
            .await
            .expect("a connection");
        assert!(!lease.reused, "the fetch opens its own");
    }

    /// A pool slot keeps its connection for the fetches that pick it; another slot, another
    /// configuration, or a connection forgotten after a failure opens its own. Forgetting a
    /// connection that was replaced already leaves the new one in place.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn a_pool_slot_is_reused_until_it_fails() {
        use crate::ohttp::tests::{example_networks, example_testnet_with_another_signer};
        let pool = TxFetchPool::default();
        let endpoint = ohttp_endpoint();
        let opens = std::cell::Cell::new(0);
        let open = || {
            opens.set(opens.get() + 1);
            std::future::ready(Ok(TrackedConnection::plain(
                TonicEndpoint::from_static("http://tx-pool.invalid")
                    .connect_lazy()
                    .into(),
            )))
        };
        let networks = example_networks();

        let first = pool
            .get_or_open(&networks, &endpoint, 4, 1, open)
            .await
            .expect("a connection");
        assert!(!first.reused);
        // 5 % 4 picks the same slot.
        for pick in [1, 5, 1] {
            let again = pool
                .get_or_open(&networks, &endpoint, 4, pick, open)
                .await
                .expect("a connection");
            assert!(again.reused);
            assert_eq!((again.slot, again.id), (first.slot, first.id));
        }
        assert_eq!(opens.get(), 1, "one connect for the slot's fetches");

        let other = pool
            .get_or_open(&networks, &endpoint, 4, 2, open)
            .await
            .expect("a connection");
        assert!(!other.reused, "another slot has a connection of its own");
        assert_ne!(other.id, first.id);
        assert_eq!(opens.get(), 2);

        pool.forget(&endpoint, &first).await;
        let replaced = pool
            .get_or_open(&networks, &endpoint, 4, 1, open)
            .await
            .expect("a connection");
        assert!(!replaced.reused, "a failed connection is replaced");
        assert_eq!(opens.get(), 3);
        // A second fetch that failed on the old connection must not drop its replacement.
        pool.forget(&endpoint, &first).await;
        let kept = pool
            .get_or_open(&networks, &endpoint, 4, 1, open)
            .await
            .expect("a connection");
        assert!(kept.reused);
        assert_eq!(kept.id, replaced.id);
        // The other slot was not touched.
        let untouched = pool
            .get_or_open(&networks, &endpoint, 4, 2, open)
            .await
            .expect("a connection");
        assert!(untouched.reused);

        let reconfigured = pool
            .get_or_open(
                &example_testnet_with_another_signer(),
                &endpoint,
                4,
                2,
                open,
            )
            .await
            .expect("a connection");
        assert!(!reconfigured.reused, "another configuration opens its own");
        assert_eq!(opens.get(), 4);
    }

    /// A pool connection whose fetches stay slow against the pool's usual latency is
    /// replaced; one slow fetch is not enough, a fast one clears the record, and the
    /// replacements are capped per minute.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn a_slow_pool_connection_is_replaced() {
        let pool = TxFetchPool::default();
        let endpoint = ohttp_endpoint();
        let networks = crate::ohttp::tests::example_networks();
        let open = || std::future::ready(Ok(idle_connection()));
        let fast = Duration::from_millis(400);
        let slow = Duration::from_secs(8);

        let lease = pool
            .get_or_open(&networks, &endpoint, 2, 0, open)
            .await
            .expect("a connection");
        // Before the pool knows what is usual, nothing is slow.
        assert!(!pool.report(&endpoint, &lease, slow).await);
        for _ in 0..POOL_LATENCY_MIN_SAMPLES {
            assert!(!pool.report(&endpoint, &lease, fast).await);
        }
        assert!(
            !pool.report(&endpoint, &lease, slow).await,
            "one slow fetch"
        );
        assert!(
            !pool.report(&endpoint, &lease, fast).await,
            "a fast one clears it"
        );
        assert!(!pool.report(&endpoint, &lease, slow).await);
        assert!(
            pool.report(&endpoint, &lease, slow).await,
            "two slow fetches in a row"
        );
        let replaced = pool
            .get_or_open(&networks, &endpoint, 2, 0, open)
            .await
            .expect("a connection");
        assert!(!replaced.reused, "the slow connection was replaced");
        assert!(
            !pool.report(&endpoint, &lease, slow).await,
            "a report for the connection that is gone changes nothing"
        );
        // 2 s is not slow whatever the median: under the floor.
        for _ in 0..4 {
            assert!(
                !pool
                    .report(&endpoint, &replaced, Duration::from_secs(2))
                    .await
            );
        }

        // The cap: no more than six replacements in a minute.
        let mut health = PoolHealth::default();
        let now = Instant::now();
        for _ in 0..POOL_MAX_ROTATIONS_PER_MINUTE {
            assert!(health.allow_rotation(now));
        }
        assert!(!health.allow_rotation(now + Duration::from_secs(30)));
        assert!(health.allow_rotation(now + Duration::from_secs(61)));
    }

    /// A pool never holds more connections than its size, whatever the picks; a failed connect
    /// leaves its slot empty and the error goes to the fetch.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn a_pool_opens_at_most_its_size() {
        let pool = TxFetchPool::default();
        let endpoint = ohttp_endpoint();
        let networks = crate::ohttp::tests::example_networks();
        let opens = std::cell::Cell::new(0);
        let open = || {
            opens.set(opens.get() + 1);
            std::future::ready(Ok(TrackedConnection::plain(
                TonicEndpoint::from_static("http://tx-pool.invalid")
                    .connect_lazy()
                    .into(),
            )))
        };
        let mut slots = std::collections::HashSet::new();
        for pick in 0..100 {
            let lease = pool
                .get_or_open(&networks, &endpoint, 4, pick * 7 + 3, open)
                .await
                .expect("a connection");
            slots.insert(lease.slot);
        }
        assert_eq!(slots.len(), 4, "every slot is used");
        assert_eq!(opens.get(), 4, "one connect per slot");

        let failed = pool
            .get_or_open(&networks, &endpoint, 2, 0, || {
                std::future::ready(Err(SlipstreamError::Transport("no circuit".into())))
            })
            .await;
        assert!(matches!(failed, Err(SlipstreamError::Transport(_))));
        let lease = pool
            .get_or_open(&networks, &endpoint, 2, 0, open)
            .await
            .expect("a connection");
        assert!(!lease.reused, "the failed connect left the slot empty");
    }

    /// The connections kept are bounded: past the limit the oldest is dropped.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn address_connections_are_bounded() {
        let connections = AddressConnections::default();
        let endpoint = ohttp_endpoint();
        let networks = crate::ohttp::tests::example_networks();
        let open = || {
            std::future::ready(Ok(TrackedConnection::plain(
                TonicEndpoint::from_static("http://address-connection.invalid")
                    .connect_lazy()
                    .into(),
            )))
        };
        let started = Instant::now();
        let mut now = started;
        for address in 0..=ADDRESS_CONNECTIONS_MAX {
            now += Duration::from_millis(1);
            connections
                .get_or_open(&networks, &endpoint, &address.to_string(), now, open)
                .await
                .expect("a connection");
        }
        assert_eq!(
            connections.open.lock().expect("the map").len(),
            ADDRESS_CONNECTIONS_MAX
        );
        now += Duration::from_millis(1);
        let (_, used) = connections
            .get_or_open(&networks, &endpoint, "0", now, open)
            .await
            .expect("a connection");
        assert_eq!(
            used,
            ConnectionUse::Opened,
            "the oldest connection was dropped"
        );
        let (_, used) = connections
            .get_or_open(
                &networks,
                &endpoint,
                &ADDRESS_CONNECTIONS_MAX.to_string(),
                now,
                open,
            )
            .await
            .expect("a connection");
        assert_eq!(used, ConnectionUse::Reused, "the newest is kept");
    }

    #[tokio::test]
    async fn tor_connect_rate_limit_does_not_spend_fresh_circuit_retries() {
        let attempts = std::cell::Cell::new(0);
        let error = retry_tor_connect::<(), _, _>(TOR_CONNECT_TIMEOUT, |_| {
            attempts.set(attempts.get() + 1);
            async { Err(SlipstreamError::RateLimited("relay pause".into())) }
        })
        .await
        .expect_err("held by relay");
        assert!(
            matches!(error, SlipstreamError::RateLimited(_)),
            "{error:?}"
        );
        assert_eq!(attempts.get(), 1);
    }

    #[tokio::test]
    async fn tor_connect_recovers_on_a_fresh_circuit_before_the_budget_is_spent() {
        let attempts = std::cell::Cell::new(0);
        let client = retry_tor_connect(TOR_CONNECT_TIMEOUT, |attempt| {
            attempts.set(attempts.get() + 1);
            async move {
                if attempt == 1 {
                    Err(SlipstreamError::Transport("broken circuit".into()))
                } else {
                    Ok("connected")
                }
            }
        })
        .await
        .expect("the next circuit succeeds");
        assert_eq!(client, "connected");
        assert_eq!(attempts.get(), 2);
    }

    #[tokio::test]
    async fn tor_connect_transport_failures_use_all_circuit_attempts() {
        let attempts = std::cell::Cell::new(0);
        let error = retry_tor_connect::<(), _, _>(TOR_CONNECT_TIMEOUT, |attempt| {
            attempts.set(attempts.get() + 1);
            async move {
                Err(SlipstreamError::Transport(format!(
                    "broken circuit {attempt}"
                )))
            }
        })
        .await
        .expect_err("no usable circuit");
        assert!(
            matches!(&error, SlipstreamError::Transport(detail) if detail.contains("broken circuit 3")),
            "{error:?}"
        );
        assert_eq!(attempts.get(), TOR_CONNECT_ATTEMPTS);
    }

    #[tokio::test]
    async fn tor_connect_preserves_non_rate_error_classification() {
        let error = retry_tor_connect::<(), _, _>(TOR_CONNECT_TIMEOUT, |_| async {
            Err(SlipstreamError::Config("invalid endpoint".into()))
        })
        .await
        .expect_err("invalid configuration");
        assert!(matches!(error, SlipstreamError::Config(_)), "{error:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn tor_connect_timeouts_remain_transport_and_retry_fresh_circuits() {
        let attempts = std::cell::Cell::new(0);
        let start = tokio::time::Instant::now();
        let error = retry_tor_connect::<(), _, _>(TOR_CONNECT_TIMEOUT, |_| {
            attempts.set(attempts.get() + 1);
            std::future::pending()
        })
        .await
        .expect_err("all circuit attempts timed out");
        assert!(matches!(error, SlipstreamError::Transport(_)), "{error:?}");
        assert!(error.is_transient());
        assert!(error.counts_as_unreachable());
        assert_eq!(attempts.get(), TOR_CONNECT_ATTEMPTS);
        assert_eq!(start.elapsed(), TOR_CONNECT_TIMEOUT * TOR_CONNECT_ATTEMPTS);
    }

    /// The connect of an isolated enhancement request (a transaction fetch or an address
    /// history request) to an OHTTP gateway is cut after 10 s per attempt, not 30 s: a stuck
    /// circuit is given up after three fresh ones, in the time one attempt took before. Other
    /// gateway connects and other hosts keep their timeouts.
    #[tokio::test(start_paused = true)]
    async fn an_isolated_request_connect_fails_over_sooner() {
        let isolated = crate::config::EngineConfig::TOR_ISOLATED_CONNECT_TIMEOUT;
        assert_eq!(isolated, Duration::from_secs(10));
        assert_eq!(per_attempt_timeout(true, isolated), isolated);
        assert_eq!(
            per_attempt_timeout(true, TOR_OHTTP_CONNECT_TIMEOUT),
            TOR_OHTTP_CONNECT_TIMEOUT
        );
        assert_eq!(per_attempt_timeout(false, isolated), TOR_CONNECT_TIMEOUT);

        let attempts = std::cell::Cell::new(0);
        let start = tokio::time::Instant::now();
        let error = retry_tor_connect::<(), _, _>(per_attempt_timeout(true, isolated), |_| {
            attempts.set(attempts.get() + 1);
            std::future::pending()
        })
        .await
        .expect_err("all circuit attempts timed out");
        assert!(error.is_transient(), "{error:?}");
        assert_eq!(attempts.get(), TOR_CONNECT_ATTEMPTS);
        assert_eq!(start.elapsed(), isolated * TOR_CONNECT_ATTEMPTS);
        assert!(start.elapsed() <= TOR_OHTTP_CONNECT_TIMEOUT);
    }

    #[test]
    fn plain_hosts_route_every_purpose_through_tor_too() {
        // Tor ON + clearnet lightwalletd (the OHTTP fallback / a manual pick): bulk must NOT
        // bypass Tor — the device IP would otherwise reach the server during the block download.
        assert_eq!(tor_mode(ConnPurpose::BulkFetch), Some(TorMode::OwnCircuit));
        assert_eq!(
            route(ConnPurpose::BulkFetch, false),
            Some(TorMode::OwnCircuit)
        );
        assert_eq!(
            route(ConnPurpose::MetadataUnique, false),
            Some(TorMode::Isolated)
        );
        assert_eq!(
            route(ConnPurpose::MetadataDefault, false),
            Some(TorMode::Default)
        );
    }

    #[test]
    fn ohttp_gateway_routes_every_purpose_through_tor() {
        // With Tor on and an OHTTP gateway endpoint, nothing may bypass Tor: bulk rides a
        // circuit per fetch connection, metadata keeps its usual isolation.
        assert_eq!(
            route(ConnPurpose::BulkFetch, true),
            Some(TorMode::OwnCircuit)
        );
        assert_eq!(
            route(ConnPurpose::MetadataUnique, true),
            Some(TorMode::Isolated)
        );
        assert_eq!(
            route(ConnPurpose::MetadataDefault, true),
            Some(TorMode::Default)
        );
        assert!(
            crate::ohttp::relay_for(
                &crate::ohttp::tests::example_networks(),
                crate::ohttp::tests::testnet_gateway()
            )
            .is_some()
        );
        // Public sync metadata shares the session connection on the default circuit.
        assert_eq!(route(ConnPurpose::SyncShared, true), Some(TorMode::Shared));
        assert_eq!(route(ConnPurpose::SyncShared, false), Some(TorMode::Shared));
    }

    #[test]
    fn bulk_chunk_cap_applies_to_ohttp_only() {
        let gw = Endpoint {
            host: crate::ohttp::tests::testnet_gateway().into(),
            port: 443,
            tls: true,
        };
        let plain = Endpoint {
            host: "zec.rocks".into(),
            port: 443,
            tls: true,
        };
        let networks = crate::ohttp::tests::example_networks();
        assert_eq!(
            bulk_chunk_blocks(&networks, 10_000, &gw),
            OHTTP_MAX_CHUNK_BLOCKS
        );
        assert_eq!(bulk_chunk_blocks(&networks, 500, &gw), 500);
        assert_eq!(bulk_chunk_blocks(&networks, 10_000, &plain), 10_000);
        // Without a configuration of its network the gateway host is a plain server.
        assert_eq!(
            bulk_chunk_blocks(&OhttpNetworks::default(), 10_000, &gw),
            10_000
        );
        const {
            assert!(
                OHTTP_MAX_CHUNK_BLOCKS >= 100,
                "must satisfy EngineConfig's chunk_blocks >= 100"
            )
        };
        const { assert!(OHTTP_MAX_CHUNK_BLOCKS < crate::config::EngineConfig::DEFAULT_CHUNK_BLOCKS) };
    }

    #[test]
    fn ohttp_over_tor_timeout_leaves_room_for_two_circuits() {
        assert!(TOR_OHTTP_CONNECT_TIMEOUT >= TOR_CONNECT_TIMEOUT);
        // Every fresh-circuit dial attempt fits in the OHTTP connect budget, with room to spare.
        assert!(
            crate::ohttp::TOR_DIAL_TIMEOUT * crate::ohttp::TOR_DIAL_ATTEMPTS
                < TOR_OHTTP_CONNECT_TIMEOUT
        );
        assert!(TOR_OHTTP_CONNECT_TIMEOUT.as_secs() <= 60);
    }

    #[test]
    fn metadata_maps_to_isolated_and_default_circuits() {
        assert_eq!(
            tor_mode(ConnPurpose::MetadataUnique),
            Some(TorMode::Isolated)
        ); // .uniqueTor
        assert_eq!(
            tor_mode(ConnPurpose::MetadataDefault),
            Some(TorMode::Default)
        ); // .defaultTor
    }

    /// Locks the bounded-retry design intent: at least one fresh-circuit retry, and a per-attempt
    /// timeout that gives a healthy circuit room (>=5s) while cutting a stuck one promptly (<=30s).
    #[test]
    fn tor_connect_retry_constants_are_sane() {
        const {
            assert!(
                TOR_CONNECT_ATTEMPTS >= 2,
                "need at least one retry on a fresh circuit"
            )
        };
        let secs = TOR_CONNECT_TIMEOUT.as_secs();
        assert!(
            (5..=30).contains(&secs),
            "per-attempt timeout must be 5..=30s (room for a healthy circuit, cut a stuck one), got {secs}s"
        );
    }

    /// The bootstrap deadline gives a cold bootstrap on a slow link room, surfaces a blocked
    /// network within at most two minutes, and is longer than a single circuit connect.
    #[test]
    fn tor_bootstrap_timeout_is_sane() {
        let secs = TOR_BOOTSTRAP_TIMEOUT.as_secs();
        assert!(
            (30..=120).contains(&secs),
            "bootstrap deadline must be 30..=120s, got {secs}s"
        );
        assert!(TOR_BOOTSTRAP_TIMEOUT > TOR_CONNECT_TIMEOUT);
    }

    /// A bootstrap that never completes (arti retrying against a blocked Tor network) is cut at
    /// the deadline with a TRANSIENT error, so the session's retry loop keeps going.
    #[tokio::test(start_paused = true)]
    async fn with_deadline_cuts_a_stuck_bootstrap_with_a_transient_error() {
        let started = tokio::time::Instant::now();
        let err = with_deadline(std::future::pending::<()>())
            .await
            .expect_err("a stuck bootstrap must time out");
        assert_eq!(started.elapsed(), TOR_BOOTSTRAP_TIMEOUT);
        assert!(matches!(err, SlipstreamError::Transport(_)), "got: {err}");
        assert!(err.is_transient());
    }

    #[tokio::test]
    async fn retry_transient_recovers_from_a_brief_outage() {
        use std::cell::Cell;
        let calls = Cell::new(0u32);
        let out: Result<u32, SlipstreamError> = retry_transient(
            || {
                let n = calls.get() + 1;
                calls.set(n);
                async move {
                    if n < 3 {
                        Err(SlipstreamError::Transport("server down".into()))
                    } else {
                        Ok(n)
                    }
                }
            },
            DIRECT_CONNECT_ATTEMPTS,
            |_| std::time::Duration::ZERO,
        )
        .await;
        assert_eq!(out.expect("recovers in place — no pass restart"), 3);
        assert_eq!(
            calls.get(),
            3,
            "stops retrying the moment the connect succeeds"
        );
    }

    #[tokio::test]
    async fn retry_transient_gives_up_after_budget() {
        use std::cell::Cell;
        let calls = Cell::new(0u32);
        let out: Result<u32, SlipstreamError> = retry_transient(
            || {
                calls.set(calls.get() + 1);
                async { Err(SlipstreamError::Transport("still down".into())) }
            },
            4,
            |_| std::time::Duration::ZERO,
        )
        .await;
        assert!(
            out.is_err(),
            "a genuinely-down endpoint still surfaces (pass then falls back to a restart)"
        );
        assert_eq!(calls.get(), 4, "exactly `attempts` tries");
    }

    #[tokio::test]
    async fn retry_transient_does_not_retry_nontransient() {
        use std::cell::Cell;
        let calls = Cell::new(0u32);
        let out: Result<u32, SlipstreamError> = retry_transient(
            || {
                calls.set(calls.get() + 1);
                async { Err(SlipstreamError::Config("bad uri".into())) }
            },
            DIRECT_CONNECT_ATTEMPTS,
            |_| std::time::Duration::ZERO,
        )
        .await;
        assert!(out.is_err());
        assert_eq!(
            calls.get(),
            1,
            "a non-transient (config) error surfaces immediately, never retried"
        );
    }

    #[test]
    fn direct_connect_backoff_is_capped_exponential() {
        assert_eq!(direct_connect_backoff(1).as_secs(), 1);
        assert_eq!(direct_connect_backoff(2).as_secs(), 2);
        assert_eq!(direct_connect_backoff(5).as_secs(), 16);
        assert_eq!(
            direct_connect_backoff(99).as_secs(),
            16,
            "held at the 16s cap, never overflows"
        );
        const {
            assert!(
                DIRECT_CONNECT_ATTEMPTS >= 2,
                "need at least one retry to absorb a blip"
            )
        };
    }

    // ── LazyConnection ───────────────────────────────────────────────────────

    /// A connection that is never asked for is never opened.
    #[test]
    fn lazy_connection_unused_never_connects() {
        let calls = std::cell::Cell::new(0u32);
        {
            let _unused = LazyConnection::new(|| {
                calls.set(calls.get() + 1);
                async { Ok::<u32, SlipstreamError>(7) }
            });
        }
        assert_eq!(calls.get(), 0, "an unused lazy connection opens nothing");
    }

    /// The first use connects; later uses reuse that client.
    #[tokio::test]
    async fn lazy_connection_connects_on_first_use_and_reuses_the_client() {
        let calls = std::cell::Cell::new(0u32);
        let mut lazy = LazyConnection::new(|| {
            let n = calls.get() + 1;
            calls.set(n);
            async move { Ok::<u32, SlipstreamError>(n) }
        });
        assert_eq!(*lazy.get().await.expect("the first use connects"), 1);
        assert_eq!(*lazy.get().await.expect("later uses reuse it"), 1);
        assert_eq!(calls.get(), 1, "connected exactly once");
    }

    /// A failed connect leaves nothing behind; the next use connects again.
    #[tokio::test]
    async fn lazy_connection_retries_after_a_failed_connect() {
        let calls = std::cell::Cell::new(0u32);
        let mut lazy = LazyConnection::new(|| {
            let n = calls.get() + 1;
            calls.set(n);
            async move {
                if n == 1 {
                    Err(SlipstreamError::Transport("server down".into()))
                } else {
                    Ok::<u32, SlipstreamError>(n)
                }
            }
        });
        assert!(lazy.get().await.is_err(), "the failed connect surfaces");
        assert_eq!(*lazy.get().await.expect("the next use connects again"), 2);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn the_tor_client_is_built_with_congestion_control() {
        // Guards the `flowctl-cc` feature of arti-client: without it the client does not list
        // `FlowCtrl=2`, asks no exit for congestion control, and keeps the fixed windows.
        assert!(tor_congestion_control_built());
        let protocols = tor_proto::supported_client_protocols().to_string();
        assert!(protocols.contains("FlowCtrl=1-2"), "{protocols}");
    }
}
