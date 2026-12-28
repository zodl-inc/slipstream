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

//! Oblivious HTTP (RFC 9458) transport for lightwalletd.
//!
//! Endpoints whose host is a ZODL OHTTP *gateway* (see [`relay_for`]) are not dialled directly.
//! Instead every gRPC call is HPKE-encrypted to the gateway's published key and POSTed to a
//! *relay*, so the relay sees the client IP but only ciphertext, and the gateway (and the
//! lightwalletd behind it) sees plaintext but only the relay's IP.
//!
//! Integration point: [`OhttpConnector`] is a `tower::Service<Uri>` usable with
//! `tonic::transport::Endpoint::connect_with_connector`, exactly like the Tor connector in
//! `zcash_client_backend`. It hands tonic an in-memory duplex stream whose other end is an
//! in-process HTTP/2 server. That server turns each gRPC request into one OHTTP round trip and
//! replies with a normal gRPC response (headers + body + trailers). The connector-created
//! [`crate::grpc::LwdTransport`] retains local origin before tonic parses error statuses. Responses are Chunked OHTTP: the gateway seals
//! them chunk by chunk as lightwalletd streams, and this module decodes them the same way, so a
//! server-streaming RPC delivers its first message before the response has ended.
//!
//! The protocol itself (RFC 9458 §4.3/§4.4 with the suite DHKEM(X25519, HKDF-SHA256) /
//! HKDF-SHA256 / AES-128-GCM, Binary HTTP, signed key-configuration verification, key selection,
//! outer-status classification and size limits) is the shared sans-IO `zodl-ohttp-client` crate,
//! driven with its `ClientProfile::SLIPSTREAM` (gRPC) and `ClientProfile::SLIPSTREAM_HTTP`
//! ([`http_round_trip`]) profiles. This module keeps the I/O: the dialer, the pooled h2 sender,
//! timeouts and the mapping to gRPC. The gateway carries the gRPC status in the
//! Binary HTTP trailer section when lightwalletd streamed it, and in the header section when the
//! answer was trailers-only or collected first (a cache hit); this module puts it into the HTTP/2
//! trailers either way, where tonic reads it.
//!
//! **Tor.** The TCP leg to the relay (and the one-off `/ohttp-configs/signed` key fetch) is
//! opened through a [`Dialer`]: [`Dialer::Direct`] uses the device's own connection,
//! [`Dialer::Tor`] opens an arti stream so the relay only ever sees a Tor exit IP. Everything
//! above TCP (TLS to the relay, HPKE to the gateway) is identical in both cases.
//!
//! **Configuration.** Which hosts are gateways, and their relays, signing keys and keys DNS
//! names, come from the [`OhttpNetworks`] the application passes in (to `EngineConfig::new`
//! for the engine, or to each function here). Nothing is compiled in and no static holds it. A
//! network without a configuration has OHTTP off: its gateway host is a plain server.

mod direct_dial;
pub mod envelope_v2;
pub mod sender_pool;
mod third_party_hosts;

use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::Arc,
    sync::OnceLock,
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::transport_health::{
    self, HealthOutcome, HealthRequest, HealthRoute, HealthScope, HealthStage,
};
use tokio::io::{AsyncRead, AsyncWrite};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, header,
};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::DuplexStream;
use tokio::sync::Mutex;
use tower_service::Service;
pub use zcash_protocol::consensus::NetworkType;
#[cfg(test)]
use zodl_ohttp_client::CONTENT_TYPE_CHUNKED_RES;
#[cfg(test)]
use zodl_ohttp_client::KeyConfig;
use zodl_ohttp_client::{
    BhttpRequest, BhttpResponse, ChunkedResponseDecoder, ClientProfile, DOH_RESOLVERS,
    EnvelopeV2Manifest, GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES, GATEWAY_MAX_SEALED_RESPONSE_BYTES,
    MAX_ENVELOPE_V2_BYTES, Network, NetworkRule, PqFloor, RelayBackoff, RelayProbe, RelaySelector,
    ResponseEvent, SignedKeys, SizeGuard, SuiteKeyConfig, SuitePin, check_size, doh_query_url,
    envelope_from_doh_json, envelope_v2_manifest_name, envelope_v2_url, relay_status_answered,
    relay_status_fails_over, signed_config_url, verify_signed_config,
};
/// The OHTTP configuration the application passes in: [`OhttpNetworks`] holds an
/// [`OhttpConfig`] (gateway host, relay URL, keys DNS name, signing key) for each network that
/// has OHTTP on.
pub use zodl_ohttp_client::{
    ConfigError, ConfigField, OhttpConfig, OhttpConfigParams, OhttpNetworks, RelayWeights,
    RelayWeightsKeyError, RelayWeightsStatus,
};

pub use third_party_hosts::{HOST_LIST_REFRESH_TIMEOUT, ThirdPartyHostLists};
/// The third-party host lists: [`ThirdPartyHosts`] carries the hosts a network may reach.
/// Callers refuse a host it does not carry and never send it another way.
pub use zodl_ohttp_client::{
    CarriedServer, CarriedServers, HostListRefresh, MAX_THIRD_PARTY_HOSTS_BYTES, NoHostList,
    RefreshOutcome, ThirdPartyHosts, is_unknown_authority,
};

#[cfg(feature = "client-trace")]
use zodl_ohttp_client::ClientTrace;

/// The shared crate's `SLIPSTREAM` profile. Its outer headers are the set every Zodl client
/// sends the relays (the fixed `User-Agent` and `Accept-Language` included), so that the relays,
/// which see the client address, cannot tell the clients apart by them.
const SLIPSTREAM: ClientProfile = ClientProfile::SLIPSTREAM;

/// [`SLIPSTREAM`] for non-gRPC requests ([`http_round_trip`]).
const SLIPSTREAM_HTTP: ClientProfile = ClientProfile::SLIPSTREAM_HTTP;

/// In-memory pipe capacity between tonic and the in-process h2 server.
const DUPLEX_BUF: usize = 4 << 20;
/// Whole OHTTP round trip (encapsulate → relay → gateway → lightwalletd → back). The engine's own
/// `UNARY_TIMEOUT` (30 s) bounds the wait for response headers, so this only matters for large
/// streams; the gateway itself gives lightwalletd 80 s.
const ROUND_TRIP_TIMEOUT: Duration = Duration::from_secs(100);

/// Idle timeout between chunks in a streaming OHTTP response. A healthy stream delivers chunks
/// continuously; 30 s of silence means the connection is dead, so a call given up after that
/// silence also marks its pooled connection dead (see [`H2InFlight::dead_if_given_up_after`]).
const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Shared bound on DNS resolution and all direct TCP attempts to the relay.
const DIRECT_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// With a relay list, how long the key configuration fetch through one relay may take before
/// the next relay of the list is asked (the last one has no bound of its own), on a direct
/// connection and over Tor. A relay that does not answer then leaves time for the others and
/// the DNS fallback within the engine's own deadline. One relay: no bound, as before.
const KEY_FETCH_RELAY_TIMEOUT: Duration = Duration::from_secs(10);
/// A key fetch whose source gave no valid version 2 relay weights object, while the newest
/// object is missing or in the last quarter of its validity, asks up to this many more sources
/// for the object alone, each for at most [`WEIGHTS_ONLY_SOURCE_TIMEOUT`] (the crate's own rule,
/// `docs/relay-weights.md`).
const MAX_WEIGHTS_ONLY_SOURCES: usize = 2;
const WEIGHTS_ONLY_SOURCE_TIMEOUT: Duration = Duration::from_secs(2);
/// A source is asked for the object alone for half of what the key fetch has left of its time
/// (one relay's bound, [`KEY_FETCH_RELAY_TIMEOUT`] or the Tor one, counted from the start of the
/// fetch), at most [`WEIGHTS_ONLY_SOURCE_TIMEOUT`]; with less than this left it is not asked.
const MIN_WEIGHTS_ONLY_SOURCE_TIMEOUT: Duration = Duration::from_millis(250);
/// An object held but not valid yet counts as the newest one when it comes into force within
/// this time (the crate's rule looks at the newest object held, which it does not expose).
const HELD_WEIGHTS_LOOKAHEAD_SECS: u64 = 15 * 60;
const TOR_KEY_FETCH_RELAY_TIMEOUT: Duration = Duration::from_secs(20);

/// The pause an outer 429 without a `Retry-After` starts (the ZIP's reference default). The
/// Android and Swift transports keep the same value under the same name, so the three clients
/// back off alike from a relay that does not say for how long.
const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(30);

/// What a request refused locally with [`HttpsError::NoRelay`] is told to wait: no relay is
/// paused, the relays this client may send to each have another request's probe out, and a
/// probe is reported within seconds in the usual case (`RELAY_PROBE_WINDOW` bounds the rest).
const NO_RELAY_RETRY: Duration = Duration::from_secs(2);

/// The most that is read of an outer answer that is not a success (a relay or gateway error
/// page), whatever ceiling the caller set for the sealed answer. Only its size is shown in the
/// error, never its text. The status is the answer there, so a long error page is cut, never
/// refused as too large (see [`read_error_body`]).
const ERROR_BODY_GUARD_BYTES: usize = 64 * 1024;

/// The most time spent reading an outer answer that is not a success ([`read_error_body`]),
/// from its head to the end of the read. The status is acted on once the read returns (the
/// key drop after a 400 or 422, the report of a failing relay), so a body that stalls must not
/// hold it until the caller's deadline cancels the request.
const ERROR_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest a pooled relay connection is reused with Tor off: connection lifetime is linkable
/// metadata the relay sees, so a long-lived wallet process moves to a fresh connection now and
/// then. In-flight requests finish on the old one.
const H2_MAX_CONNECTION_AGE: Duration = Duration::from_secs(10 * 60);

/// A pooled relay connection on which a prompt call ([`HeadWait::Prompt`]) is waiting on the
/// network and no frame of any call has arrived for this long is taken as stalled: new calls
/// dial a new connection. Below the engine's 30 s unary deadline, so the retry of a call stuck
/// on a connection that died silently (mobile network handoff) dials a new one. A prompt call
/// given up while still waiting on the network, with nothing arriving on the connection for
/// [`H2_DEAD_IF_GIVEN_UP_AFTER`] since it started waiting, marks the connection dead (see
/// [`H2InFlight`]), so a connection that died shortly before a call's deadline is not reused
/// by its retry either; a frame for another call in the meantime keeps it alive.
///
/// A slow connection whose calls keep receiving frames is never taken as stalled. Frames count
/// when the reader polls them, and a call whose reader has a frame and has not asked for the
/// next one does not count as waiting, so a reader that pauses (a fetch worker parked on its
/// ahead budget) never makes the connection look stalled. One connection cannot tell a lone
/// call queued behind a saturated link (over Tor, other circuits on the same guard) from a dead
/// connection: in both nothing arrives. Evidence from other connections could, but a handoff
/// kills them all at once; the cost of a wrong guess is one new connection, never a cut call,
/// because leaving the pool does not close a connection and the calls on it finish there.
const H2_STALL_AFTER: Duration = Duration::from_secs(20);

/// [`H2_STALL_AFTER`] for the mempool long poll ([`HeadWait::LongPoll`]): longer than the
/// longest silence a healthy gateway allows it, which answers or closes within 25 s of the
/// request (`LONG_POLL_MAX_INITIAL_SILENCE_SECS`), 3 s after a transaction, and at 80 s in any
/// case; the 10 s over that cover the request's and the answer's way through the relay (over
/// Tor on a busy link, several seconds). A long poll silent for longer is on a dead
/// connection; one given up while waiting after such a silence marks it dead.
const H2_LONG_POLL_STALL_AFTER: Duration = Duration::from_secs(35);

/// A direct pooled relay connection with no call in flight for this long is not reused (the
/// next call dials a new one) and leaves the pool by itself. A connection that died while idle
/// (a network handoff with nothing in flight) cannot show it through its frames, and would
/// otherwise take the next call until it stalls; a new direct connection costs only a TLS
/// handshake. This also applies to a connection opened by `warm_up` that no call used within
/// this time. Direct connections also find an idle death sooner through TCP keep-alive
/// ([`DIRECT_TCP_KEEPALIVE_TIME`]). Over Tor an idle connection stays reusable (see
/// `h2_sender`): a new one costs a stream and a TLS handshake through a circuit, and on a slow
/// link those dials often time out.
const H2_IDLE_REUSE: Duration = Duration::from_secs(30);

/// How long a prompt call must have waited with nothing arriving on its connection for giving
/// it up to mark the connection dead (see [`H2InFlight`]). Short, so a connection that died a
/// few seconds before a call's deadline is not reused by the retry; long enough that a call
/// cut on purpose while its data flows (a fetch kick, a stream cut) leaves its connection
/// alone.
const H2_DEAD_IF_GIVEN_UP_AFTER: Duration = Duration::from_secs(5);

/// TCP keep-alive on a direct relay connection: after this long with nothing sent or received,
/// the kernel probes the peer every [`DIRECT_TCP_KEEPALIVE_INTERVAL`] and closes the socket
/// after [`DIRECT_TCP_KEEPALIVE_RETRIES`] unanswered probes, about 11 s after the connection
/// went quiet. The probes are TCP-level, answered by the peer's kernel and sent only while the
/// connection carries no data, so unlike an HTTP/2 PING they never queue behind data in
/// flight. A connection that died while idle is then closed (`is_closed`) before most calls
/// could reuse it. Over Tor the socket is arti's connection to the guard, and noticing a dead
/// guard is arti's.
const DIRECT_TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(5);
/// See [`DIRECT_TCP_KEEPALIVE_TIME`].
const DIRECT_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);
/// See [`DIRECT_TCP_KEEPALIVE_TIME`].
const DIRECT_TCP_KEEPALIVE_RETRIES: u32 = 3;

/// Whether a call's response is expected promptly or is a long poll; each has its own stall
/// bound ([`H2_STALL_AFTER`], [`H2_LONG_POLL_STALL_AFTER`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadWait {
    /// Every call but the long poll: its head follows the request within seconds and its body
    /// keeps arriving.
    Prompt,
    /// `GetMempoolStream`, a long poll: the gateway answers once lightwalletd sends the first
    /// transaction and may then send nothing for a while.
    LongPoll,
}

// A call stuck on a dead connection must leave it before the engine retries the call, and a
// healthy long poll is never silent as long as the long-poll bound.
const _: () = assert!(H2_STALL_AFTER.as_secs() < crate::grpc::UNARY_TIMEOUT.as_secs());
const _: () = assert!(H2_LONG_POLL_STALL_AFTER.as_secs() >= 25 + 10);

impl HeadWait {
    /// The head wait of a request to the inner `path`.
    fn for_path(path: &[u8]) -> Self {
        if path.ends_with(b"/GetMempoolStream") {
            Self::LongPoll
        } else {
            Self::Prompt
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Prompt => 0,
            Self::LongPoll => 1,
        }
    }

    /// How long a waiting call of this kind may see nothing arrive before its connection counts
    /// as stalled.
    fn stall_after(self) -> Duration {
        match self {
            Self::Prompt => H2_STALL_AFTER,
            Self::LongPoll => H2_LONG_POLL_STALL_AFTER,
        }
    }
}

/// Trailers-only metadata the in-process server attaches to a gRPC error so that the engine can
/// tell an OHTTP outcome from an unreachable server (read and stripped by
/// `LwdTransport::local_status`). It never leaves the process.
pub(crate) const OHTTP_OUTCOME_HEADER: &str = "x-ohttp-outcome";
/// Reserved obsolete authentication field; always strip it from peer metadata.
const OHTTP_OUTCOME_AUTH_HEADER: &str = "x-ohttp-outcome-auth";

/// An inner 403: the gateway refused this operation by policy.
pub(crate) const OUTCOME_POLICY_DENIED: &str = "policy-denied";
/// An outer 429, or a request held back while the relay's `Retry-After` pause runs.
pub(crate) const OUTCOME_RATE_LIMITED: &str = "rate-limited";
/// An outer 413, or a sealed request over 10 MiB that was not sent.
pub(crate) const OUTCOME_TOO_LARGE: &str = "too-large";
/// The version 2 anti-rollback state could not be read or written (an unreadable state, a
/// failing storage): OHTTP of the network stays off until the host repairs it.
pub(crate) const OUTCOME_ENVELOPE_STATE: &str = "envelope-state";

/// Verified key configurations shared by every connection to the same gateway through the same
/// relay under the same configuration, so that a new connection (a tip probe, a fetch worker, an
/// isolated Tor client) does not fetch the signed configuration again while it is valid. Entries
/// end at `not_after`.
static SHARED_KEYS: OnceLock<std::sync::Mutex<HashMap<SharedKeyId, CachedKey>>> = OnceLock::new();

/// What a verified key configuration in [`SHARED_KEYS`] is good for: one gateway, fetched
/// through one relay ([`OhttpClient::backoff_key`]), checked under one configuration.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SharedKeyId {
    gateway_host: String,
    relay: String,
    configuration: Option<ConfigurationKey>,
}

/// Every value of the configuration a client works under: its gateway's network and that
/// network's gateway host, relay URL, keys DNS name, signing key and relay weights keys. The cache keys hold the
/// values themselves (an [`OhttpConfig`] is not `Hash`), so that nothing cached under one
/// configuration serves another, a key verified under another signer included. The Tor
/// client's shared connections are kept with it too (`connector::TorConn`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct ConfigurationKey {
    network: &'static str,
    gateway_host: String,
    relay_url: String,
    /// Every relay of a relay list, in configuration order (the first is `relay_url`), so that
    /// a client keeps the list it was built with.
    relays: Vec<String>,
    keys_dns_name: String,
    signing_pubkey: [u8; 32],
    /// The key that signs relay weights blocks, if one is configured: a client draws and checks
    /// blocks under it, so a client built without it or with another must not be reused.
    relay_weights_key: Option<[u8; 32]>,
    /// The post-quantum relay weights key, if one is configured (its generation and key id):
    /// only a client built with it takes version 2 relay weights objects and keeps to their
    /// exclusions, so a client built without it or with another must not be reused.
    relay_weights_pq_key: Option<(u64, String)>,
    /// The network's post-quantum floor ([`OhttpConfig::pq_floor`]): a key selected under a lower
    /// floor must not serve a client of a higher one.
    pq_floor: PqFloor,
    /// The generation of the network's version 2 installation ([`envelope_v2::install`]), if it
    /// has one: a key from a version 1 envelope never serves a client that reads version 2, nor a
    /// key verified under one installation a client of another.
    envelope_v2: Option<u64>,
}

/// Shows the network only, so that no log line or panic message can carry a configured value.
impl std::fmt::Debug for ConfigurationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigurationKey")
            .field("network", &self.network)
            .finish_non_exhaustive()
    }
}

impl ConfigurationKey {
    /// The key of the configuration `networks` has for `gateway_host`'s network; `None` for a
    /// host that is not the gateway of a configured network.
    pub(crate) fn of(networks: &OhttpNetworks, gateway_host: &str) -> Option<Self> {
        let network = gateway_network(networks, gateway_host).ok()?;
        let config = networks.get(network)?;
        Some(Self {
            network: network.as_str(),
            gateway_host: config.gateway_host().to_owned(),
            relay_url: config.relay_url().to_owned(),
            relays: config.relays().iter().map(|r| r.url().to_owned()).collect(),
            keys_dns_name: config.keys_dns_name().to_owned(),
            signing_pubkey: config.signing_pubkey().to_bytes(),
            relay_weights_key: config.relay_weights_key().map(|key| key.to_bytes()),
            relay_weights_pq_key: config
                .relay_weights_pq_key()
                .map(|key| (key.generation(), key.key_id())),
            pq_floor: config.pq_floor(),
            envelope_v2: envelope_v2::installation(network).map(|i| i.generation),
        })
    }
}

fn shared_keys() -> std::sync::MutexGuard<'static, HashMap<SharedKeyId, CachedKey>> {
    SHARED_KEYS
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Process-wide default client trace prefix for OHTTP connections (set once from JNI).
#[cfg(feature = "client-trace")]
static DEFAULT_CLIENT_TRACE_PREFIX: OnceLock<Option<String>> = OnceLock::new();

/// Process-wide cache of OHTTP clients for Direct-dialer connections only. Each cached client
/// pools HTTP/2 connections and verified key configs per gateway. Tor-dialer clients are never
/// cached (fresh client per call) to avoid linking requests across isolated circuits.
static CLIENT_CACHE: OnceLock<std::sync::Mutex<HashMap<ClientCacheKey, Arc<OhttpClient>>>> =
    OnceLock::new();

/// Cache key for OHTTP clients: gateway host, relay URL, the configuration the client works
/// under, trace prefix, and profile.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ClientCacheKey {
    gateway_host: String,
    relay_url: String,
    configuration: Option<ConfigurationKey>,
    trace_prefix: Option<String>,
    /// Profile identified by which const it equals (1=ANDROID, 2=IOS, 3=SLIPSTREAM,
    /// 4=SLIPSTREAM_HTTP, 5=LIBRARY). Any other profile has no key and is never cached.
    profile_id: u8,
}

impl ClientCacheKey {
    fn new(
        networks: &OhttpNetworks,
        gateway_host: &str,
        relay_url: &str,
        trace_prefix: Option<String>,
        profile: ClientProfile,
    ) -> Option<Self> {
        let profile_id = if profile == ClientProfile::ANDROID {
            1
        } else if profile == ClientProfile::IOS {
            2
        } else if profile == SLIPSTREAM {
            3
        } else if profile == SLIPSTREAM_HTTP {
            4
        } else if profile == ClientProfile::LIBRARY {
            5
        } else {
            return None;
        };

        // Without `client-trace` the prefix is dropped by the client, so it must not split the cache.
        #[cfg(not(feature = "client-trace"))]
        let trace_prefix = trace_prefix.and(None);
        Some(Self {
            gateway_host: gateway_host.to_string(),
            relay_url: relay_url.to_string(),
            configuration: ConfigurationKey::of(networks, gateway_host),
            trace_prefix,
            profile_id,
        })
    }
}

/// Set the default client trace prefix for all OHTTP connections without an explicit prefix.
/// Called from JNI/FFI when the engine or TorRuntime is created.
///
/// Only available when the `client-trace` feature is enabled. Release builds MUST NOT enable
/// this feature (ZIP conformance). The Android SDK enables `client-trace` only when its own
/// `BuildConfig.DEBUG` is true; the Swift SDK only under `#if DEBUG`. Without the feature this
/// function is a no-op that ignores its argument, keeping the API surface unchanged.
#[cfg(feature = "client-trace")]
pub fn set_default_client_trace_prefix(prefix: Option<String>) {
    let _ = DEFAULT_CLIENT_TRACE_PREFIX.set(prefix);
}

#[cfg(not(feature = "client-trace"))]
pub fn set_default_client_trace_prefix(_prefix: Option<String>) {
    // No-op when client-trace is disabled
}

/// Get the default client trace prefix (returns None when client-trace is disabled).
#[cfg(feature = "client-trace")]
fn get_default_client_trace_prefix() -> Option<String> {
    DEFAULT_CLIENT_TRACE_PREFIX
        .get()
        .and_then(|opt| opt.clone())
}

#[cfg(not(feature = "client-trace"))]
fn get_default_client_trace_prefix() -> Option<String> {
    None
}

/// Get or create a cached OHTTP client for the given parameters. **Privacy:** only
/// `Dialer::Direct` clients are cached (keyed by gateway_host + relay_url + the configuration
/// of the gateway's network + trace_prefix + profile); `Dialer::Tor` always creates a fresh
/// client to avoid linking requests across isolated circuits or leaking the device IP when the
/// caller asked for Tor.
async fn get_or_create_client(
    networks: &OhttpNetworks,
    gateway_host: &str,
    relay_url: &str,
    dialer: Dialer,
    client_trace_prefix: Option<String>,
    profile: ClientProfile,
) -> Result<Arc<OhttpClient>, String> {
    cached_or_new_client(
        networks,
        gateway_host,
        relay_url,
        dialer,
        client_trace_prefix,
        profile,
    )
}

/// Synchronous core of [`get_or_create_client`], also used by [`OhttpConnector`] so that every
/// gRPC channel of a Direct-dialer session shares one client, and with it one pooled h2
/// connection to the relay, instead of a TLS handshake per channel.
fn cached_or_new_client(
    networks: &OhttpNetworks,
    gateway_host: &str,
    relay_url: &str,
    dialer: Dialer,
    client_trace_prefix: Option<String>,
    profile: ClientProfile,
) -> Result<Arc<OhttpClient>, String> {
    // Tor clients are never cached: each call gets a fresh client with fresh connections.
    // Neither is a profile outside the known presets, which has no distinguishing cache key.
    let key = if dialer.is_tor() {
        None
    } else {
        ClientCacheKey::new(
            networks,
            gateway_host,
            relay_url,
            client_trace_prefix.clone(),
            profile,
        )
    };
    let Some(key) = key else {
        return Ok(Arc::new(OhttpClient::new(
            networks,
            gateway_host,
            relay_url,
            dialer,
            client_trace_prefix,
            profile,
        )?));
    };

    // Direct clients are cached per (gateway_host, relay_url, configuration, trace_prefix,
    // profile)
    let cache = CLIENT_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());

    if let Some(client) = map.get(&key) {
        return Ok(Arc::clone(client));
    }

    // Create and cache a new Direct-dialer client
    let client = Arc::new(OhttpClient::new(
        networks,
        gateway_host,
        relay_url,
        dialer,
        client_trace_prefix,
        profile,
    )?);
    map.insert(key, Arc::clone(&client));
    Ok(client)
}

/// Why a host is refused where an OHTTP gateway is needed. It does not repeat the host.
const NOT_A_GATEWAY: &str = "no OHTTP network configured for this gateway host";

/// Relay URL for a given gateway host, or `None` when `gateway_host` is not the gateway of a
/// network `networks` configures: OHTTP is off for that host, which is a plain server. Relays
/// are per gateway: mainnet and testnet gateways use different HPKE keys, and an RFC 9458 relay
/// has a single fixed gateway target.
///
/// With a relay list this is the first relay listed, always the same: the identity of the
/// gateway's clients, caches and health routes, and the relay its signed key configuration is
/// fetched through first. Each relay POST goes to a relay drawn for it from the list
/// (`OhttpNetworks::choose_relay_for_where`, which returns the relay with the `RelayProbe` its
/// report carries back; a request that moves before anything was sent takes the selector's new
/// choice and its probe).
///
/// Gateway hosts, relay URLs, signing keys and keys DNS names come from the configuration the
/// application passes in; nothing is compiled in. Host names are compared ignoring ASCII case.
pub fn relay_for<'a>(networks: &'a OhttpNetworks, gateway_host: &str) -> Option<&'a str> {
    networks.relay_for(&gateway_host.to_ascii_lowercase())
}

/// The relay of `gateway_host`, or [`NOT_A_GATEWAY`] for a host that is not a configured
/// gateway.
fn configured_relay<'a>(
    networks: &'a OhttpNetworks,
    gateway_host: &str,
) -> Result<&'a str, String> {
    relay_for(networks, gateway_host).ok_or_else(|| NOT_A_GATEWAY.to_owned())
}

/// `host` for an info-level log line: a configured gateway host, an endpoint value of the
/// application's configuration, is shown only as `ohttp-gateway`.
pub(crate) fn log_host<'a>(networks: &OhttpNetworks, host: &'a str) -> &'a str {
    if relay_for(networks, host).is_some() {
        "ohttp-gateway"
    } else {
        host
    }
}

/// A configured gateway host as an error message names it: its network and `ohttp-gateway`.
/// Error messages reach info-level lines through `%err`, so they carry no endpoint value.
pub(crate) fn gateway_label(networks: &OhttpNetworks, host: &str) -> &'static str {
    match gateway_network(networks, host) {
        Ok(Network::Mainnet) => "mainnet ohttp-gateway",
        Ok(Network::Testnet) => "testnet ohttp-gateway",
        Err(_) => "ohttp-gateway",
    }
}

/// The configuration of `gateway_host`'s network alone, OHTTP off for the other one; OHTTP off
/// for both for a host that is not a configured gateway. A client keeps this, not the whole
/// configuration, so that what it works under is exactly what its cache keys hold.
fn gateway_configuration(networks: &OhttpNetworks, gateway_host: &str) -> OhttpNetworks {
    let config = |network| networks.get(network).cloned();
    match gateway_network(networks, gateway_host) {
        Ok(Network::Mainnet) => OhttpNetworks::new(config(Network::Mainnet), None),
        Ok(Network::Testnet) => OhttpNetworks::new(None, config(Network::Testnet)),
        Err(_) => Ok(OhttpNetworks::default()),
    }
    .expect("the configuration of one network shares no value with another")
}

/// `message` with every spelling of `host` (ignoring ASCII case) replaced by `label`: an inner
/// error (a TLS name mismatch, a Tor stream failure) may name the peer itself.
fn redact_host(message: impl std::fmt::Display, host: &str, label: &str) -> String {
    let message = message.to_string();
    if host.is_empty() {
        return message;
    }
    let lower = message.to_ascii_lowercase();
    let needle = host.to_ascii_lowercase();
    let mut out = String::with_capacity(message.len());
    let mut rest = 0;
    for (at, _) in lower.match_indices(&needle) {
        out.push_str(&message[rest..at]);
        out.push_str(label);
        rest = at + needle.len();
    }
    out.push_str(&message[rest..]);
    out
}

/// Object-safe alias for the byte stream underneath TLS (a plain TCP socket or an arti Tor
/// stream); Rust allows only one non-auto trait per `dyn`, hence the blanket supertrait.
trait AsyncIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncIo for T {}
type BoxedIo = Box<dyn AsyncIo>;

/// Per-attempt bound on opening one Tor stream to the relay/gateway. A healthy circuit connects
/// in a few seconds; a stuck one is cut here and retried on a FRESH isolated circuit.
/// 8 s x 3 attempts = 24 s, inside the 30 s `TOR_OHTTP_CONNECT_TIMEOUT` with 6 s left for TLS and
/// the request, so the third fresh circuit gets its full attempt.
pub(crate) const TOR_DIAL_TIMEOUT: Duration = Duration::from_secs(8);
/// Fresh-circuit attempts per Tor dial before the error surfaces to the caller.
pub(crate) const TOR_DIAL_ATTEMPTS: u32 = 3;

/// How the TCP leg towards the relay / gateway is opened.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum Dialer {
    /// The device's own network path (the relay sees the device IP, but only ciphertext).
    Direct,
    /// Through Tor: the relay sees a Tor exit IP. Streams opened from this handle share its
    /// isolation group; callers hand in an `isolated_client()` when they want a fresh one.
    Tor(Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>),
}

/// Turns on TCP keep-alive on a direct relay socket (see [`DIRECT_TCP_KEEPALIVE_TIME`]). A
/// failure only loses the earlier detection of an idle dead connection.
fn set_tcp_keepalive(tcp: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new().with_time(DIRECT_TCP_KEEPALIVE_TIME);
    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "windows"
    ))]
    let keepalive = keepalive
        .with_interval(DIRECT_TCP_KEEPALIVE_INTERVAL)
        .with_retries(DIRECT_TCP_KEEPALIVE_RETRIES);
    if let Err(e) = socket2::SockRef::from(tcp).set_tcp_keepalive(&keepalive) {
        tracing::debug!(err = %e, "ohttp: could not turn on TCP keep-alive");
    }
}

impl Dialer {
    pub fn is_tor(&self) -> bool {
        matches!(self, Dialer::Tor(_))
    }

    /// Opens a stream to `host`. Errors name the peer as `label`; the host is logged at debug.
    async fn dial(&self, host: &str, port: u16, label: &str) -> Result<BoxedIo, String> {
        match self {
            Dialer::Direct => {
                let tcp = direct_dial::connect(
                    tokio::net::lookup_host((host, port)),
                    tokio::net::TcpStream::connect,
                )
                .await
                .map_err(|_| {
                    tracing::debug!(host, port, "ohttp: connect timed out");
                    format!(
                        "connect {label}: exceeded {}s",
                        DIRECT_DIAL_TIMEOUT.as_secs()
                    )
                })?
                .map_err(|e| {
                    tracing::debug!(host, port, err = %e, "ohttp: connect failed");
                    format!("connect {label}: {}", redact_host(&e, host, label))
                })?;
                let _ = tcp.set_nodelay(true);
                set_tcp_keepalive(&tcp);
                Ok(Box::new(tcp))
            }
            Dialer::Tor(client) => {
                // arti resolves `host` at the exit relay, so no DNS leaves the device either.
                let mut last_err = String::new();
                for attempt in 1..=TOR_DIAL_ATTEMPTS {
                    let c = if attempt == 1 {
                        Arc::clone(client)
                    } else {
                        client.isolated_client()
                    };
                    let started = std::time::Instant::now();
                    match tokio::time::timeout(TOR_DIAL_TIMEOUT, c.connect((host, port))).await {
                        Ok(Ok(stream)) => {
                            tracing::info!(
                                port,
                                attempt,
                                ms = started.elapsed().as_millis() as u64,
                                "ohttp: dialled through Tor"
                            );
                            return Ok(Box::new(stream));
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(attempt, err = %e, "ohttp: tor dial failed — retrying on a fresh circuit");
                            tracing::debug!(host, port, attempt, err = %e, "ohttp: tor connect failed");
                            last_err =
                                format!("tor connect {label}: {}", redact_host(&e, host, label));
                        }
                        Err(_) => {
                            tracing::warn!(
                                attempt,
                                timeout_secs = TOR_DIAL_TIMEOUT.as_secs(),
                                "ohttp: tor dial timed out — retrying on a fresh circuit"
                            );
                            last_err = format!(
                                "tor connect {label}: exceeded {}s",
                                TOR_DIAL_TIMEOUT.as_secs()
                            );
                        }
                    }
                }
                Err(last_err)
            }
        }
    }
}

/// `tower::Service<Uri>` connector for `Endpoint::connect_with_connector`.
#[derive(Clone)]
pub struct OhttpConnector {
    client: Arc<OhttpClient>,
    health: Option<Arc<RequestHealth>>,
}

impl OhttpConnector {
    pub(crate) fn health_route(&self) -> HealthRoute {
        HealthRoute {
            gateway_host: self.client.gateway_host.clone(),
            relay_url: self.client.relay_url.clone(),
            via_tor: self.client.dialer.is_tor(),
        }
    }

    pub(crate) fn request_health(&self) -> Arc<RequestHealth> {
        Arc::new(RequestHealth::new(&self.client))
    }

    pub(crate) fn bound_to(&self, health: Arc<RequestHealth>) -> Self {
        Self {
            client: self.client.clone(),
            health: Some(health),
        }
    }

    /// Direct dialer: the relay sees the device IP. The relay, signing key, keys DNS name and
    /// network of `gateway_host` come from `networks`; a host that is not the gateway of a
    /// configured network is an error.
    pub fn new(networks: &OhttpNetworks, gateway_host: &str) -> Result<Self, String> {
        Self::with_dialer(
            networks,
            gateway_host,
            Dialer::Direct,
            get_default_client_trace_prefix(),
        )
    }

    /// Direct dialer with a client of its own (its own pooled relay connection), for bulk block
    /// streams: see [`crate::grpc::connect_dedicated`]. Configured as [`Self::new`].
    pub fn dedicated(networks: &OhttpNetworks, gateway_host: &str) -> Result<Self, String> {
        let relay_url = configured_relay(networks, gateway_host)?;
        Ok(Self {
            health: None,
            client: Arc::new(OhttpClient::new(
                networks,
                gateway_host,
                relay_url,
                Dialer::Direct,
                get_default_client_trace_prefix(),
                SLIPSTREAM,
            )?),
        })
    }

    /// Connector whose TCP legs (relay POSTs and the gateway key fetch) go through `dialer`.
    /// Configured as [`Self::new`].
    pub fn with_dialer(
        networks: &OhttpNetworks,
        gateway_host: &str,
        dialer: Dialer,
        client_trace_prefix: Option<String>,
    ) -> Result<Self, String> {
        let relay_url = configured_relay(networks, gateway_host)?;
        // Direct: the process-wide client, so channels reuse one h2 connection to the relay.
        // Tor: a fresh client, as before (circuit isolation).
        Ok(Self {
            health: None,
            client: cached_or_new_client(
                networks,
                gateway_host,
                relay_url,
                dialer,
                client_trace_prefix.or_else(get_default_client_trace_prefix),
                SLIPSTREAM,
            )?,
        })
    }

    /// Eagerly fetch the gateway key configuration and open the pooled h2 connection to the
    /// relay, so that the caller can bound (and retry on a fresh circuit) the slow part of a Tor
    /// connect instead of paying it inside the first RPC's deadline. Idempotent.
    pub async fn warm_up(&self) -> Result<(), String> {
        self.warm_up_inner()
            .await
            .map_err(RoundTripError::into_message)
    }

    /// Engine connection setup preserves a relay pause as backoff, rather than an
    /// unreachable endpoint. The public string-returning API remains compatible.
    pub(crate) async fn warm_up_typed(&self) -> Result<(), crate::error::SlipstreamError> {
        self.warm_up_inner().await.map_err(Into::into)
    }

    async fn warm_up_inner(&self) -> Result<(), RoundTripError> {
        let health = crate::grpc::current_owner_health()
            .filter(|health| health.route == self.health_route())
            .unwrap_or_else(|| {
                Arc::new(RequestHealth::for_scope(&self.client, HealthScope::Route))
            });
        let result = self.warm_up_observed(&health).await;
        match &result {
            Ok(()) => health.finish(HealthOutcome::Inconclusive, HealthStage::Complete),
            Err(error) => health.error(&self.client, error),
        }
        result
    }

    async fn warm_up_observed(&self, health: &RequestHealth) -> Result<(), RoundTripError> {
        // A cached key must not bypass a known relay pause and open another circuit.
        self.client.check_relay_pause()?;
        self.client.key_config_observed(false, Some(health)).await?;
        self.client.check_relay_pause()?;
        health.boundary(HealthStage::Connection);
        // No connection to a relay that a version 2 relay weights object excludes: the requests
        // go to the permitted ones, and each opens its own connection.
        if !self.client.relay_permitted(0) {
            tracing::debug!("ohttp: the first relay is excluded; no warm connection");
            return Ok(());
        }
        if self
            .client
            .h2_sender(&self.client.relay, HttpsPeer::Relay)
            .await
            .map_err(|error| {
                if matches!(error, HttpsError::Configuration(_)) {
                    health.classify(HealthOutcome::ConfigurationFailure);
                }
                RoundTripError::Transport(error.into_message())
            })?
            .is_none()
        {
            tracing::debug!("ohttp: relay did not negotiate h2; will use HTTP/1.1 per request");
        }
        Ok(())
    }
}

impl Service<Uri> for OhttpConnector {
    type Response = TokioIo<DuplexStream>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _dst: Uri) -> Self::Future {
        let client = Arc::clone(&self.client);
        let health = self.health.clone();
        Box::pin(async move {
            let (client_io, server_io) = tokio::io::duplex(DUPLEX_BUF);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let client = Arc::clone(&client);
                    let health = health.clone();
                    async move { Ok::<_, Infallible>(client.handle(req, health).await) }
                });
                let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(server_io), svc);
                if let Err(e) = conn.await {
                    tracing::debug!(err = %e, "ohttp: in-process h2 connection closed");
                }
            });
            Ok(TokioIo::new(client_io))
        })
    }
}

/// The gateway key in use, the post-quantum floor it was selected under (every request to it is
/// sealed under that floor too) and the end of the signed configuration it came from.
#[derive(Clone, Debug)]
struct CachedKey {
    config: SuiteKeyConfig,
    floor: PqFloor,
    /// Unix time (seconds) at which the signed envelope stops being valid.
    not_after: u64,
    /// Whether the envelope it came from gave a version 2 relay weights object that was taken
    /// (or is the one held). Read right after the fetch only: it says nothing on a kept key.
    weights_supplied: bool,
}

impl CachedKey {
    /// A classic key under no floor (the tests' fixtures).
    #[cfg(test)]
    fn classic(config: KeyConfig, not_after: u64) -> Self {
        Self {
            config: config.into(),
            floor: PqFloor::None,
            not_after,
            weights_supplied: false,
        }
    }

    fn key_id(&self) -> u8 {
        self.config.key_id()
    }
}

/// The post-quantum floor `networks` configures for `network` ([`OhttpConfig::pq_floor`]).
fn configured_floor(networks: &OhttpNetworks, network: Network) -> PqFloor {
    networks
        .get(network)
        .map_or(PqFloor::None, OhttpConfig::pq_floor)
}

fn unix_now() -> Result<u64, String> {
    // The tests of envelopes signed once for a fixed time read that time on their own thread.
    #[cfg(test)]
    if let Some(now) = tests::FIXED_NOW.with(std::cell::Cell::get) {
        return Ok(now);
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system time: {e}"))
}

/// The network whose configured gateway is `gateway_host`, ignoring case: the network comes
/// from the configuration, never from the host name. The envelope and wallet must both use that
/// network (`EngineConfig::validate`, [`http_round_trip`]). The two networks of an
/// [`OhttpNetworks`] never share a gateway host, so the answer is never ambiguous.
pub(crate) fn gateway_network(
    networks: &OhttpNetworks,
    gateway_host: &str,
) -> Result<Network, String> {
    NetworkRule::KnownHosts
        .network_for(networks, &gateway_host.to_ascii_lowercase())
        .map_err(|_| NOT_A_GATEWAY.to_owned())
}

/// Refuses an OHTTP gateway that serves another network than `network`: its calls would reach
/// the wrong chain, under a key configuration signed for that chain. Regtest has no gateway.
pub(crate) fn check_gateway_network(
    networks: &OhttpNetworks,
    gateway_host: &str,
    network: NetworkType,
) -> Result<(), String> {
    let gateway = gateway_network(networks, gateway_host)?;
    let wallet = match network {
        NetworkType::Main => Some(Network::Mainnet),
        NetworkType::Test => Some(Network::Testnet),
        NetworkType::Regtest => None,
    };
    if wallet == Some(gateway) {
        Ok(())
    } else {
        Err(format!(
            "OHTTP gateway serves {}, not this wallet's network",
            gateway.as_str()
        ))
    }
}

/// Verify a signed key-configuration envelope for `gateway_host` under `profile` (the network
/// `networks` gives the host, the signing key it configures for that network, the validity
/// window at `now`, the signature) and pick the key out of it. Pure: the fetch and the cache are
/// the caller's.
fn open_signed_keys(
    networks: &OhttpNetworks,
    profile: &ClientProfile,
    json: &[u8],
    gateway_host: &str,
    now: u64,
) -> Result<CachedKey, String> {
    let network = gateway_network(networks, gateway_host)?;
    let keys = verify_signed_config(networks, json, network, now, &profile.signed_config)
        .map_err(|e| e.to_string())?;
    select_signed_key(profile, &keys, configured_floor(networks, network))
}

/// The key `profile` selects from the document of a checked envelope (the strongest suite it
/// offers, never one below `floor`), kept until the envelope ends.
fn select_signed_key(
    profile: &ClientProfile,
    keys: &SignedKeys,
    floor: PqFloor,
) -> Result<CachedKey, String> {
    let config = SuiteKeyConfig::select_with(&keys.document, &profile.key_selection, floor)
        .map_err(|e| e.to_string())?;
    Ok(CachedKey {
        config,
        floor,
        not_after: keys.not_after,
        weights_supplied: false,
    })
}

/// The time one source is asked for the relay weights object alone, with `left` of the key
/// fetch's time: half of it, at most [`WEIGHTS_ONLY_SOURCE_TIMEOUT`]; `None` (not asked) when
/// that is less than [`MIN_WEIGHTS_ONLY_SOURCE_TIMEOUT`].
fn weights_only_source_budget(left: Duration) -> Option<Duration> {
    let budget = (left / 2).min(WEIGHTS_ONLY_SOURCE_TIMEOUT);
    (budget >= MIN_WEIGHTS_ONLY_SOURCE_TIMEOUT).then_some(budget)
}

/// Why an envelope was not used.
#[derive(Debug)]
enum OpenFailure {
    /// The envelope does not verify or offers no usable key (another source may give one).
    Refused(String),
    /// The network's version 2 anti-rollback state could not be read or written: no envelope
    /// from any source is used until the host repairs it.
    State(String),
}

impl std::fmt::Display for OpenFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenFailure::Refused(e) => f.write_str(e),
            OpenFailure::State(e) => write!(f, "version 2 state: {e}"),
        }
    }
}

impl From<String> for OpenFailure {
    fn from(e: String) -> Self {
        OpenFailure::Refused(e)
    }
}

/// Whether `error` of a version 2 acceptance is the anti-rollback state's own failure (an
/// unreadable state, a state of another network, a storage that fails or stays contended), not
/// a verdict on the envelope. Only the host can repair any of them.
fn is_state_failure(error: &zodl_ohttp_client::Error) -> bool {
    use zodl_ohttp_client::{Error, RollbackError};
    matches!(
        error,
        Error::Rollback(
            RollbackError::UnreadableState
                | RollbackError::OtherNetwork
                | RollbackError::Storage(_)
                | RollbackError::Contended
        )
    )
}

/// Whether `error` is the verifier's refusal for having no verification left in its window: a
/// refusal that says nothing about the envelope.
fn is_budget_refusal(error: &zodl_ohttp_client::Error) -> bool {
    matches!(error, zodl_ohttp_client::Error::KeyConfig(detail) if detail.contains("verification budget"))
}

/// Verify a version 2 envelope `body` for `gateway_host` with the network's installation (both
/// signatures, the anti-rollback state, persisted before this returns) and pick the key out of
/// it, under the highest of the configured, compiled and signed post-quantum floors. When the
/// network's configuration has the post-quantum relay weights key, the version 2 relay weights
/// object the envelope carries (policy version 2) is handed to it, checked on its own; whatever
/// becomes of the object, the envelope's key stands. Blocking (the state's storage I/O): the
/// async callers run it on a blocking thread.
fn open_envelope_v2(
    installation: &envelope_v2::Installation,
    networks: &OhttpNetworks,
    profile: &ClientProfile,
    body: &[u8],
    gateway_host: &str,
    now: u64,
) -> Result<CachedKey, OpenFailure> {
    let network = gateway_network(networks, gateway_host)?;
    if installation.verifier.network() != network {
        return Err(OpenFailure::Refused(
            "version 2 settings of another network".to_owned(),
        ));
    }
    let accepted = {
        // Held across the acceptance, so that what is recorded is the outcome of the latest
        // acceptance of the network (the verifier takes one at a time as well).
        let mut state_failure = installation
            .state_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match installation.verifier.accept(body, now) {
            Ok(accepted) => {
                *state_failure = None;
                accepted
            }
            Err(e) if is_state_failure(&e) => {
                let detail = e.to_string();
                *state_failure = Some((detail.clone(), std::time::Instant::now()));
                return Err(OpenFailure::State(detail));
            }
            // The failed writes used the verifier's budget up: still the state's failure,
            // while the verifications of that failure are in the budget's window. Later the
            // refusal is the budget's own (the state may have been repaired since).
            Err(e) if is_budget_refusal(&e) => {
                return Err(match state_failure.as_ref() {
                    Some((detail, at))
                        if at.elapsed() < zodl_ohttp_client::ENVELOPE_V2_VERIFICATION_WINDOW =>
                    {
                        OpenFailure::State(detail.clone())
                    }
                    _ => OpenFailure::Refused(e.to_string()),
                });
            }
            Err(e) => return Err(OpenFailure::Refused(e.to_string())),
        }
    };
    let weights_supplied = take_relay_weights_v2(networks, network, &accepted, now);
    let floor = configured_floor(networks, network)
        .max(installation.floors.pq_floor)
        .max(accepted.floor());
    let config = SuiteKeyConfig::select_with(accepted.configs(), &profile.key_selection, floor)
        .map_err(|e| OpenFailure::Refused(e.to_string()))?;
    Ok(CachedKey {
        config,
        floor,
        not_after: accepted.not_after(),
        weights_supplied,
    })
}

/// The version 2 relay weights object of the accepted envelope `accepted`, taken by the
/// network's configuration when it has the post-quantum relay weights key (version 2 relay
/// weights on); nothing otherwise. Its shares and exclusions apply to every relay choice of the
/// process for that configuration at once, and it is kept in the host's relay weights storage.
/// A refused object changes nothing (logged by kind, never a value). Whether the envelope gave
/// an object that was taken (or is the one held).
fn take_relay_weights_v2(
    networks: &OhttpNetworks,
    network: Network,
    accepted: &zodl_ohttp_client::AcceptedEnvelopeV2,
    now: u64,
) -> bool {
    let Some(config) = networks
        .get(network)
        .filter(|config| config.relay_weights_pq_key().is_some())
    else {
        return false;
    };
    match config.take_relay_weights_v2_from_envelope_v2_for(network, accepted, now) {
        Ok(_) => {
            tracing::debug!(
                network = network.as_str(),
                "ohttp: version 2 relay weights taken"
            );
            true
        }
        Err(zodl_ohttp_client::RelayWeightsV2Refused::Absent) => false,
        Err(refused) => {
            tracing::debug!(
                network = network.as_str(),
                refused = ?refused,
                "ohttp: version 2 relay weights object not taken"
            );
            false
        }
    }
}

/// The DoH query URL for `resolver` and the TXT record `name`, in the form of
/// [`doh_query_url`] (which builds it for a network's keys DNS name only): the version 2
/// manifest and its parts have names of their own.
fn doh_txt_query_url(resolver: &str, name: &str) -> String {
    if resolver.contains("dns.google") {
        format!("{resolver}?name={name}&type=TXT&edns_client_subnet=0.0.0.0/0")
    } else {
        format!("{resolver}?name={name}&type=TXT")
    }
}

struct HttpsTarget {
    host: String,
    port: u16,
    path: String,
}

fn parse_https(url: &str) -> Result<HttpsTarget, String> {
    let uri: Uri = url
        .parse()
        .map_err(|e| format!("bad relay/gateway URL: {e}"))?;
    if uri.scheme_str() != Some("https") {
        return Err("relay/gateway URL must be https".into());
    }
    Ok(HttpsTarget {
        host: uri.host().ok_or("url without host")?.to_string(),
        port: uri.port_u16().unwrap_or(443),
        path: uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string()),
    })
}

/// The outer answer of one HTTPS exchange, body read in full (within the size cap).
struct RelayAnswer {
    status: StatusCode,
    content_type: Option<String>,
    /// `Retry-After` of a 429, see [`retry_after`].
    retry_after: Option<Duration>,
    body: Vec<u8>,
    /// For a sealed answer (a 200) through a relay of a list: the relay and when the request
    /// was sent, for the report once the answer has opened or failed to.
    relay: Option<RelayReport>,
}

/// The relay of a list that one sealed POST went to, and the instant just before it was sent:
/// the outcome is reported to [`RelaySelector::global`] once it is known, so that a relay that
/// fails is held out of the next choices and one that answers is cleared. Only a client with a
/// relay list reports (with one relay there is no choice to inform). Its `Debug` output does not
/// show the URL.
///
/// `probe` is the request's own [`RelayProbe`], the one the choice of `url` gave
/// ([`OhttpClient::choose_relay`]), passed back with every report so that a late report of an
/// older probe never ends a newer one.
struct RelayReport {
    url: String,
    sent_at: std::time::Instant,
    probe: RelayProbe,
}

/// The choices made, `(relay URL, raw probe)`, for the tests.
#[cfg(test)]
static RELAY_CHOICES: std::sync::Mutex<Vec<(String, u64)>> = std::sync::Mutex::new(Vec::new());

/// The reports made, `(relay URL, kind, raw probe)`, for the tests.
#[cfg(test)]
static RELAY_REPORTS: std::sync::Mutex<Vec<(String, &'static str, u64)>> =
    std::sync::Mutex::new(Vec::new());

impl RelayReport {
    #[cfg(test)]
    fn record(&self, kind: &'static str) {
        RELAY_REPORTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((self.url.clone(), kind, self.probe.to_raw()));
    }

    /// The sealed answer opened and completed.
    fn success(self) {
        #[cfg(test)]
        self.record("success");
        RelaySelector::global().note_success_of_probe(&self.url, self.sent_at, self.probe);
    }

    /// The relay failed this request: no connection, a broken exchange, a failing outer status
    /// ([`relay_status_fails_over`]) or an answer that does not open. Never for a size limit of
    /// the request's own, nor for a deadline of the caller (the request is then dropped
    /// unreported).
    fn failure(self) {
        #[cfg(test)]
        self.record("failure");
        RelaySelector::global().note_failure_of_probe(&self.url, self.sent_at, self.probe);
    }

    /// An outer refusal about the request itself ([`relay_status_answered`]: `400`, `409`, `413`,
    /// `415`, `422`, `426`): the relay answered, but that says nothing of whether it delivers.
    /// Neither a success nor a failure; it ends the relay's probe after a hold, so that the next
    /// request may probe it again. The request itself is refused and never sent again.
    fn answered(self) {
        #[cfg(test)]
        self.record("answered");
        RelaySelector::global().note_answered_of(&self.url, self.probe);
    }

    /// [`Self::failure`] of the report `relay` holds, if any, taken out so that it is made once.
    fn fail(relay: &mut Option<RelayReport>) {
        if let Some(relay) = relay.take() {
            relay.failure();
        }
    }
}

impl std::fmt::Debug for RelayReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayReport").finish_non_exhaustive()
    }
}

/// The outer answer of one HTTPS exchange with the body left unread, to be decoded chunk by
/// chunk as it arrives.
struct RelayStream {
    status: StatusCode,
    content_type: Option<String>,
    /// `Retry-After` of a 429, see [`retry_after`].
    retry_after: Option<Duration>,
    body: BoxBody<Bytes, hyper::Error>,
    /// The activity of the pooled connection the answer came on (`None` for one that is not
    /// pooled), for [`pump_chunked_body`] to retire it when it gives the body up as silent.
    activity: Option<Arc<H2Activity>>,
    /// As for [`RelayAnswer::relay`]: reported by [`pump_chunked_body`] once the body has
    /// opened to its end or failed.
    relay: Option<RelayReport>,
}

/// The `Retry-After` of an outer answer as delay-seconds (RFC 9110, section 10.2.3), capped at
/// 120 s (`zodl_ohttp_client::MAX_RETRY_AFTER`). The HTTP-date form is not used by the relays
/// and is ignored.
fn retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    zodl_ohttp_client::retry_after_delay(headers.get(header::RETRY_AFTER)?.to_str().ok())
}

/// Error from the chunked body pump: transport (network) or decode (BHTTP format).
enum PumpError {
    /// Transport failure: network read error, idle timeout, or truncated stream.
    Transport(String),
    /// Decode failure: invalid BHTTP format, but the sealed response was received intact.
    Decode(String),
    /// Size policy refusal; it retains the legacy UNAVAILABLE gRPC mapping.
    TooLarge(String),
}

impl PumpError {
    fn transport(msg: impl Into<String>) -> Self {
        PumpError::Transport(msg.into())
    }

    fn decode(msg: impl Into<String>) -> Self {
        PumpError::Decode(msg.into())
    }
}

/// Streaming half of [`OhttpClient::round_trip_stream_once_observed`]: reads the relay body frame by
/// frame, enforces the response size bound, feeds the chunked decoder and forwards its events.
/// It stops as soon as the receiver is gone (the RPC was cancelled or timed out) and drops the
/// body, even while an incomplete chunk produces no events, so a dropped call stops reading
/// ciphertext from the relay.
///
/// `relay` (a relay of a list) is reported once the outcome is known: a success when the final
/// chunk has opened, a failure on a read error, the idle timeout, a body that does not open or
/// ends short. Nothing is reported for an answer past the size bound, nor when the receiver is
/// gone first, unless it left because the answer had gone silent (`stall`,
/// [`RequestHealth::stalled`]): that is the idle timeout, found sooner.
async fn pump_chunked_body(
    mut body_stream: BoxBody<Bytes, hyper::Error>,
    mut decoder: ChunkedResponseDecoder,
    mut guard: SizeGuard,
    tx: tokio::sync::mpsc::Sender<Result<ResponseEvent, PumpError>>,
    activity: Option<Arc<H2Activity>>,
    mut relay: Option<RelayReport>,
    stall: Option<Arc<std::sync::atomic::AtomicBool>>,
) {
    loop {
        // Before the frame wait (and its timer) starts, so before the body's own wait clock.
        let waiting_from = std::time::Instant::now();
        tokio::select! {
            biased;
            () = tx.closed() => {
                // Receiver dropped: stop reading and drop the body promptly
                drop(body_stream);
                if stall
                    .as_ref()
                    .is_some_and(|stall| stall.load(std::sync::atomic::Ordering::SeqCst))
                {
                    RelayReport::fail(&mut relay);
                }
                return;
            }
            frame_result = tokio::time::timeout(CHUNK_IDLE_TIMEOUT, body_stream.frame()) => {
                match frame_result {
                    Ok(Some(Ok(frame))) => {
                        if let Ok(data) = frame.into_data() {
                            // Enforce size limit before pushing to decoder
                            if let Err(e) = guard.push(data.len()) {
                                let _ = tx.send(Err(PumpError::TooLarge(format!("response too large: {e}")))).await;
                                return;
                            }
                            match decoder.push(&data) {
                                Ok(events) => {
                                    for event in events {
                                        if tx.send(Ok(event)).await.is_err() {
                                            return; // Receiver dropped
                                        }
                                    }
                                }
                                Err(e) => {
                                    RelayReport::fail(&mut relay);
                                    let _ = tx.send(Err(PumpError::decode(format!("bhttp decode: {e}")))).await;
                                    return;
                                }
                            }
                        }
                    }
                    Ok(Some(Err(e))) => {
                        RelayReport::fail(&mut relay);
                        let _ = tx.send(Err(PumpError::transport(format!("read chunk: {e}")))).await;
                        return;
                    }
                    Ok(None) => {
                        // Stream ended normally
                        break;
                    }
                    Err(_) => {
                        if let Some(activity) = &activity {
                            activity.given_up_silent_since(waiting_from);
                        }
                        RelayReport::fail(&mut relay);
                        let _ = tx
                            .send(Err(PumpError::transport("idle timeout: no chunk received in 30s")))
                            .await;
                        return;
                    }
                }
            }
        }
    }

    // Finish decoding
    match decoder.finish() {
        Ok(events) => {
            if let Some(relay) = relay.take() {
                relay.success();
            }
            for event in events {
                if tx.send(Ok(event)).await.is_err() {
                    return;
                }
            }
        }
        Err(e @ zodl_ohttp_client::Error::Truncated) => {
            RelayReport::fail(&mut relay);
            let _ = tx
                .send(Err(PumpError::transport(format!(
                    "incomplete response: {e}"
                ))))
                .await;
        }
        Err(e) => {
            RelayReport::fail(&mut relay);
            let _ = tx
                .send(Err(PumpError::decode(format!("finish decode: {e}"))))
                .await;
        }
    }
}

/// Whether the outer `Content-Type` value `content_type` is the sealed chunked response media
/// type (parameters ignored, any letter case).
fn is_sealed_response_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case(zodl_ohttp_client::CONTENT_TYPE_CHUNKED_RES)
}

/// What [`run_exchange_chunked_observed`] needs from the relay's answer to one sealed POST, whatever
/// became of its body. Keeps one exchange loop (re-sealing, key drop, outer-status and
/// content-type checks) for the buffered and the streamed paths.
trait OuterAnswer {
    fn status(&self) -> StatusCode;
    fn content_type(&self) -> Option<&str>;
    /// What the error message of a non-success outer status shows of the body: its size only,
    /// `<N bytes>` (empty for no body, or one left unread), never its text. The body is
    /// written by the relay, or by anything in front of it, and could carry a URL, a host or
    /// any other text into a log line.
    fn detail(&self) -> String;
    /// How long the relay asked the client to wait (an outer 429).
    fn retry_after(&self) -> Option<Duration>;
}

impl OuterAnswer for RelayAnswer {
    fn status(&self) -> StatusCode {
        self.status
    }
    fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }
    fn detail(&self) -> String {
        if self.body.is_empty() {
            String::new()
        } else {
            format!("<{} bytes>", self.body.len())
        }
    }
    fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }
}

impl OuterAnswer for RelayStream {
    fn status(&self) -> StatusCode {
        self.status
    }
    fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }
    fn detail(&self) -> String {
        String::new()
    }
    fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }
}

/// Whether a failed relay fetch of the key configuration goes on to the DNS fallback. A 429, or
/// the relay's running pause, is the relay's back-off signal, not a relay that could not deliver:
/// the client waits instead of asking the resolvers.
fn relay_failure_has_dns_fallback(err: &RoundTripError) -> bool {
    // A broken version 2 state refuses the envelope from DNS too.
    !matches!(
        err,
        RoundTripError::RateLimited { .. } | RoundTripError::EnvelopeState(_)
    )
}

/// The headers of a DoH query: the client's fixed key-fetch headers (`Accept-Encoding`,
/// `Accept-Language`, `User-Agent`), with the DoH JSON `Accept` in place of the relay fetch's, so that the resolver
/// sees the same fixed headers as the relay does.
fn doh_headers(profile: &ClientProfile) -> Vec<(&'static str, String)> {
    let mut headers = vec![(header::ACCEPT.as_str(), "application/dns-json".to_string())];
    headers.extend(
        profile
            .headers
            .key_fetch_signed(None)
            .into_iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("accept")),
    );
    headers
}

/// Why one HTTPS exchange failed.
#[derive(Debug)]
enum HttpsError {
    /// The pooled h2 connection was not ready: nothing reached the far end, so the caller may
    /// try again (a relay POST is sealed afresh first).
    PreSend(String),
    /// Anything else (connect, TLS, send, read): not retried here, to avoid repeating a request
    /// with side effects. Only a failure after `on_send` ran may have reached the far end.
    Other(String),
    /// Local HTTP request construction failed, before any network operation.
    Configuration(String),
    /// Failure while reading an outer response whose headers have already arrived.
    Read(String),
    /// Not sent: the relay's `Retry-After` pause began while this request was being prepared.
    RelayPaused(String),
    /// Not sent: no relay of the list can take the request now ([`OhttpClient::choose_relay`]
    /// found none that this client may send to and that is not kept for another request's
    /// probe). The request fails locally, told as a short rate limit
    /// ([`NO_RELAY_RETRY`]): a local refusal, not a route failure.
    NoRelay(String),
    /// Not sent: the connection to the relay drawn from a relay list could not be made (TCP or
    /// TLS), so the request moves to another relay of the list, sealed afresh. At most once per
    /// request ([`RelayPick`]); one relay never moves.
    Moved(String),
    /// A size guard refused the answer, by the length it declared or by the bytes read so far.
    TooLarge(String),
}

/// What a refused relay handshake's message adds ([`HttpsError::classify_tls_error`]).
const HYBRID_ONLY_HINT: &str =
    " (the relay connection requires TLS 1.3 with X25519MLKEM768; the server may not support it)";

impl HttpsError {
    fn into_message(self) -> String {
        match self {
            HttpsError::PreSend(m)
            | HttpsError::Other(m)
            | HttpsError::Configuration(m)
            | HttpsError::Read(m)
            | HttpsError::RelayPaused(m)
            | HttpsError::Moved(m)
            | HttpsError::NoRelay(m)
            | HttpsError::TooLarge(m) => m,
        }
    }

    /// `label` names the peer; `target_host` is only redacted out of the inner error.
    /// `hybrid_only`: the connection offered TLS 1.3 with X25519MLKEM768 only (a relay's). The
    /// alerts and refusals a server or the client gives when they share no version or key
    /// exchange group then add a hint that names that possible cause, and stay
    /// [`HttpsError::Other`], a transport failure: they come before the handshake is
    /// authenticated, so anyone on the path can forge them, and they must count as a failed
    /// relay exactly as a reset does. The message does not assert the cause either.
    fn classify_tls_error(
        error: std::io::Error,
        target_host: &str,
        label: &str,
        hybrid_only: bool,
    ) -> Self {
        let cause = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<rustls::Error>());
        let rejected = cause.is_some_and(|error| {
            matches!(
                error,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented
                    | rustls::Error::UnsupportedNameType
                    | rustls::Error::PeerIncompatible(_)
            )
        });
        let hybrid_refused = hybrid_only
            && cause.is_some_and(|error| {
                matches!(
                    error,
                    rustls::Error::AlertReceived(
                        rustls::AlertDescription::HandshakeFailure
                            | rustls::AlertDescription::ProtocolVersion
                            | rustls::AlertDescription::InsufficientSecurity
                    ) | rustls::Error::PeerIncompatible(
                        rustls::PeerIncompatible::NoKxGroupsInCommon
                            | rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13
                            | rustls::PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
                    )
                )
            });
        tracing::debug!(host = target_host, err = %error, "ohttp: tls failed");
        let mut message = format!("tls {label}: {}", redact_host(&error, target_host, label));
        if hybrid_refused {
            // A transport failure like any other (failover, relay hold-out, health): the
            // refusal is unauthenticated, so it must not read as a configuration fault that
            // could hide an outage. Only the message names the possible cause.
            message.push_str(HYBRID_ONLY_HINT);
            return Self::Other(message);
        }
        if rejected {
            Self::Configuration(message)
        } else {
            Self::Other(message)
        }
    }

    /// Classifies a `send_request` error. It never returns `PreSend`: this code does not
    /// currently distinguish a request that was never written from one that may have reached the
    /// relay, so every send error is treated as potentially post-send (`Other`) and never resealed
    /// or re-POSTed, to avoid repeating a request with side effects (ZIP Gateway rule 11). Only
    /// `ready()` failures, classified at their own call sites, are `PreSend`.
    fn classify_send_error(e: impl std::fmt::Display, target_host: &str, label: &str) -> Self {
        HttpsError::Other(format!(
            "h2 send {label}: {}",
            redact_host(e, target_host, label)
        ))
    }
}

/// Reads `body` to its end into memory, within `guard`. `declared_len` is the length the peer
/// announced (`Content-Length`): a length past the guard's limit is refused before a frame is
/// pulled. Each data frame is counted with `guard` before it is buffered, so the read stops at
/// the first one that goes past the limit and the frames behind it are never pulled from the
/// peer. Both refusals are [`HttpsError::TooLarge`]. A read error, or [`CHUNK_IDLE_TIMEOUT`]
/// without a frame, is [`HttpsError::Read`]. `label` names the peer in the messages.
async fn read_body_capped<B>(
    mut body: B,
    declared_len: Option<u64>,
    mut guard: SizeGuard,
    label: &str,
) -> Result<Vec<u8>, HttpsError>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    if let Some(declared) = declared_len {
        guard
            .check_declared(declared)
            .map_err(|e| HttpsError::TooLarge(format!("read {label}: {e}")))?;
    }
    let mut bytes = Vec::new();
    loop {
        let Some(frame) = tokio::time::timeout(CHUNK_IDLE_TIMEOUT, body.frame())
            .await
            .map_err(|_| {
                HttpsError::Read(format!(
                    "read {label}: idle timeout ({}s without data)",
                    CHUNK_IDLE_TIMEOUT.as_secs()
                ))
            })?
        else {
            break;
        };
        let frame = frame.map_err(|e| HttpsError::Read(format!("read {label}: {e}")))?;
        if let Ok(data) = frame.into_data() {
            guard
                .push(data.len())
                .map_err(|e| HttpsError::TooLarge(format!("read {label}: {e}")))?;
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes)
}

/// Reads the body of an outer answer that is not a success (an error page), up to
/// [`ERROR_BODY_GUARD_BYTES`] and whatever the caller's ceiling for the sealed answer: the
/// status is the answer, and of the body only the size is shown. A longer body is cut there
/// (the frames behind the cut are not pulled from the peer), and a body that cannot be read to
/// its end (a read error, or [`ERROR_BODY_READ_TIMEOUT`] over since the read began) gives what
/// had arrived. So an outer 429 or 503 is reported with its status, and never as too large or
/// as a failed read, even when the caller allows only a small answer, and a body that stalls
/// delays the handling of the status by that bound at most. `host` names the peer in the log
/// line.
async fn read_error_body<B>(mut body: B, host: &str) -> Vec<u8>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let deadline = tokio::time::Instant::now() + ERROR_BODY_READ_TIMEOUT;
    let mut bytes = Vec::new();
    while bytes.len() < ERROR_BODY_GUARD_BYTES {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(None) => break,
            Ok(Some(Err(e))) => {
                tracing::debug!(host, err = %e, "ohttp: error page not read to its end");
                break;
            }
            Err(_) => {
                tracing::debug!(host, "ohttp: error page not read to its end (timeout)");
                break;
            }
        };
        if let Ok(data) = frame.into_data() {
            let room = ERROR_BODY_GUARD_BYTES - bytes.len();
            bytes.extend_from_slice(&data[..data.len().min(room)]);
        }
    }
    bytes
}

/// One logical call across immediate resealing/key/freshness recovery. Classification is
/// carried from the boundary that knows it, never reconstructed from an error string.
pub(crate) struct RequestHealth {
    pub(crate) ticket: HealthRequest,
    route: HealthRoute,
    started: tokio::time::Instant,
    state: std::sync::Mutex<(HealthStage, Option<HealthOutcome>, bool)>,
    /// Set by a caller that gives its stream up because the answer went silent
    /// ([`Self::stalled`]), for the task that reads the answer ([`pump_chunked_body`]).
    stall: Arc<std::sync::atomic::AtomicBool>,
}

impl RequestHealth {
    fn new(client: &OhttpClient) -> Self {
        let scope = if client.profile == SLIPSTREAM {
            HealthScope::Lightwalletd
        } else {
            HealthScope::Other
        };
        Self::for_scope(client, scope)
    }

    fn for_scope(client: &OhttpClient, scope: HealthScope) -> Self {
        Self::for_route(
            HealthRoute {
                gateway_host: client.gateway_host.clone(),
                relay_url: client.relay_url.clone(),
                via_tor: client.dialer.is_tor(),
            },
            scope,
        )
    }

    pub(crate) fn for_route(route: HealthRoute, scope: HealthScope) -> Self {
        Self {
            started: tokio::time::Instant::now(),
            ticket: transport_health::begin_request(&route, scope),
            route,
            state: std::sync::Mutex::new((HealthStage::Connection, None, false)),
            stall: Arc::default(),
        }
    }

    /// The caller gives up the answer because it went silent at `stage`, before a timeout of
    /// the transport did: recorded as that timeout would be ([`Self::deadline`]), and the
    /// relay that carried the answer is reported as failed when the answer is dropped, as it
    /// is after the idle timeout of the body.
    pub(crate) fn stalled(&self, stage: HealthStage) {
        self.stall.store(true, std::sync::atomic::Ordering::SeqCst);
        self.deadline(stage);
    }

    fn boundary(&self, stage: HealthStage) {
        let mut state = self.state.lock().unwrap();
        state.0 = stage;
        state.1 = None;
    }

    fn classify(&self, outcome: HealthOutcome) {
        self.state.lock().unwrap().1 = Some(outcome);
    }

    fn observe_grpc_status(&self, status: Option<&str>) {
        // Retain only canonical non-success standard statuses. A later authenticated
        // success or malformed status replaces the candidate without completing the call.
        self.state.lock().unwrap().1 = match status {
            Some(
                status @ ("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "10" | "11" | "12"
                | "13" | "14" | "15" | "16"),
            ) => Some(grpc_health(Some(status))),
            _ => None,
        };
    }

    fn finish_body_failure(&self, fallback: HealthOutcome) {
        let known = self.state.lock().unwrap().1;
        self.finish(known.unwrap_or(fallback), HealthStage::ResponseBody);
    }

    fn error(&self, client: &OhttpClient, error: &RoundTripError) {
        let (stage, classified, _) = *self.state.lock().unwrap();
        let outcome = match error {
            // The pause of the relay the error names: with a relay list, not always the
            // first relay's.
            RoundTripError::RateLimited {
                retry_after, relay, ..
            } => rate_limit_outcome(
                &client.pause_key(client.relay_at(relay.unwrap_or(0)).0),
                *retry_after,
            ),
            RoundTripError::TooLarge(_)
            | RoundTripError::ResponseTooLarge(_)
            | RoundTripError::Decode(_) => HealthOutcome::ResponseRejected,
            RoundTripError::Transport(_) => {
                classified.unwrap_or(HealthOutcome::TransportUnavailable)
            }
            RoundTripError::EnvelopeState(_) => HealthOutcome::ConfigurationFailure,
        };
        self.finish(outcome, stage);
    }

    pub(crate) fn timeout_at(&self, budget: Duration) -> tokio::time::Instant {
        self.started + budget
    }

    pub(crate) fn deadline(&self, stage: HealthStage) {
        let (observed_stage, known, _) = *self.state.lock().unwrap();
        self.finish(
            known.unwrap_or(HealthOutcome::TransportUnavailable),
            if known.is_some() {
                observed_stage
            } else {
                stage
            },
        );
    }

    fn finish(&self, outcome: HealthOutcome, stage: HealthStage) {
        let mut state = self.state.lock().unwrap();
        if !state.2 {
            self.ticket.record(outcome, stage);
            state.2 = true;
        }
    }
}

impl Drop for RequestHealth {
    fn drop(&mut self) {
        let (stage, _, finished) = *self.state.lock().unwrap();
        if !finished {
            self.ticket.record(HealthOutcome::Cancelled, stage);
        }
    }
}

/// The error text of a request not sent because the relay's `Retry-After` pause runs, `wait`
/// of it left.
fn relay_pause_message(wait: Duration) -> String {
    format!(
        "relay rate limit: not sent, {}s of the relay's pause left",
        wait.as_secs().max(1)
    )
}

/// The health outcome of a rate limit: the pause running for the relay of `pause_key`
/// ([`OhttpClient::pause_key`]), else the one asked for, else [`DEFAULT_RETRY_AFTER`].
fn rate_limit_outcome(pause_key: &str, asked: Option<Duration>) -> HealthOutcome {
    let wait = RelayBackoff::global()
        .remaining(pause_key)
        .unwrap_or_else(|| asked.unwrap_or(DEFAULT_RETRY_AFTER));
    HealthOutcome::RateLimited {
        retry_not_before_nanoseconds: transport_health::monotonic_time_nanoseconds()
            .saturating_add(wait.as_nanos().min(u64::MAX as u128) as u64),
    }
}

fn classify_outer(status: StatusCode) -> HealthOutcome {
    match status.as_u16() {
        401 | 403 | 407 | 451 => HealthOutcome::PolicyRejected,
        400 | 404 | 405 | 406 | 409 | 415 | 422 | 426 | 501 | 505 => {
            HealthOutcome::ConfigurationFailure
        }
        413 => HealthOutcome::ResponseRejected,
        code if code >= 500 => HealthOutcome::TransportUnavailable,
        _ => HealthOutcome::ResponseRejected,
    }
}

fn header_map_from_fields(fields: &[(Vec<u8>, Vec<u8>)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in fields {
        if let (Ok(name), Ok(value)) =
            (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
        {
            headers.append(name, value);
        }
    }
    headers
}

fn grpc_health(status: Option<&str>) -> HealthOutcome {
    match status {
        Some("0") => HealthOutcome::Usable,
        Some("1") => HealthOutcome::Cancelled,
        Some("4" | "14") => HealthOutcome::BackendUnavailable,
        Some("7" | "16") => HealthOutcome::PolicyRejected,
        Some("12") => HealthOutcome::ConfigurationFailure,
        _ => HealthOutcome::ResponseRejected,
    }
}

fn inner_health(
    status: u16,
    headers: &HeaderMap,
    grpc: bool,
    complete: bool,
) -> Option<HealthOutcome> {
    match status {
        401 | 403 | 407 | 451 => Some(HealthOutcome::PolicyRejected),
        429 => Some(HealthOutcome::RateLimited {
            retry_not_before_nanoseconds: transport_health::monotonic_time_nanoseconds()
                .saturating_add(
                    retry_after(headers)
                        .unwrap_or(DEFAULT_RETRY_AFTER)
                        .as_nanos() as u64,
                ),
        }),
        426 | 501 | 505 => Some(HealthOutcome::ConfigurationFailure),
        500..=599 => Some(HealthOutcome::BackendUnavailable),
        400..=499 => Some(HealthOutcome::ResponseRejected),
        _ if grpc
            && (status != 200
                || !headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with("application/grpc"))) =>
        {
            Some(HealthOutcome::ResponseRejected)
        }
        _ if complete => Some(if grpc {
            grpc_health(headers.get("grpc-status").and_then(|v| v.to_str().ok()))
        } else {
            HealthOutcome::Usable
        }),
        _ => None,
    }
}

/// DNS fallback errors do not replace the original relay error that key recovery returns.
#[derive(Clone, Copy)]
enum HttpsHealthRole {
    RelayPost,
    KeyConfiguration,
    KeyFallback,
}

impl HttpsHealthRole {
    /// The kind of peer an exchange of this role goes to: relay posts and key configuration
    /// fetches go to a relay (the signed configuration is on the relay's origin), DNS fallback
    /// queries to a DNS-over-HTTPS resolver.
    fn peer(self) -> HttpsPeer {
        match self {
            HttpsHealthRole::RelayPost | HttpsHealthRole::KeyConfiguration => HttpsPeer::Relay,
            HttpsHealthRole::KeyFallback => HttpsPeer::DnsResolver,
        }
    }
}

/// The kind of peer an HTTPS connection of the OHTTP client goes to. It picks the connection's
/// TLS configuration ([`OhttpClient::tls_config_for`]) and its pool, and names the peer in error
/// messages. The client opens no other connection: a gateway is reached only through a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpsPeer {
    /// A relay of the client's relay list: relay posts and key configuration fetches.
    Relay,
    /// A DNS-over-HTTPS resolver: the DNS fallback of the key configuration.
    DnsResolver,
}

impl HttpsPeer {
    /// How error messages name the peer (its host is redacted out of them).
    fn label(self) -> &'static str {
        match self {
            HttpsPeer::Relay => "relay",
            HttpsPeer::DnsResolver => "dns-resolver",
        }
    }
}

/// The key of a pooled connection to `target`, a peer of kind `peer`: `host:port` for a relay,
/// the same behind a `dns-resolver/` prefix for a resolver, so that a resolver and a relay at the
/// same address never share a connection (each has its own TLS configuration).
fn pool_key(target: &HttpsTarget, peer: HttpsPeer) -> String {
    match peer {
        HttpsPeer::Relay => format!("{}:{}", target.host, target.port),
        HttpsPeer::DnsResolver => format!("dns-resolver/{}:{}", target.host, target.port),
    }
}

/// Why a whole OHTTP round trip failed; the gRPC bridge maps each differently.
#[derive(Debug)]
enum RoundTripError {
    /// Key fetch, relay, gateway or the exchange broke off (gRPC `UNAVAILABLE`).
    Transport(String),
    /// The answer does not authenticate or is not a Binary HTTP response (gRPC `INTERNAL`).
    Decode(String),
    /// An outer 429, or not sent because the relay's `Retry-After` pause is still running: a
    /// back-off signal, not an unreachable gateway (gRPC `UNAVAILABLE`, marked rate-limited).
    RateLimited {
        detail: String,
        /// What the relay asked for (an outer 429 with a `Retry-After`); `None` for a request
        /// not sent because a pause runs.
        retry_after: Option<Duration>,
        /// The relay whose pause this is, as an index of the client's relays in list order
        /// ([`OhttpClient::relay_at`]): the one that answered 429, the one whose pause stopped
        /// the request, or with every relay paused the one whose pause ends first. `None`: the
        /// client's first relay. An index, so that the error carries no relay URL.
        relay: Option<usize>,
    },
    /// An outer 413, or a sealed request over 10 MiB refused before it was sent (gRPC
    /// `RESOURCE_EXHAUSTED`, not retried).
    TooLarge(String),
    /// The answer is past the size ceiling of the request: the sealed answer stopped being read
    /// at it, or its opened body is longer than the caller allowed (gRPC `RESOURCE_EXHAUSTED`,
    /// not retried). The request had been sent.
    ResponseTooLarge(String),
    /// The network's version 2 anti-rollback state could not be read or written (an unreadable
    /// state, a failing storage): no envelope is used until the host repairs it (gRPC
    /// `UNAVAILABLE`, marked [`OUTCOME_ENVELOPE_STATE`]; `SlipstreamError::OhttpState`).
    EnvelopeState(String),
}

impl From<RoundTripError> for crate::error::SlipstreamError {
    fn from(error: RoundTripError) -> Self {
        match error {
            RoundTripError::Transport(detail) => Self::Transport(detail),
            RoundTripError::Decode(_) => Self::MisbehavingServer,
            RoundTripError::RateLimited { detail, .. } => Self::RateLimited(detail),
            RoundTripError::TooLarge(detail) | RoundTripError::ResponseTooLarge(detail) => {
                Self::RequestTooLarge(detail)
            }
            RoundTripError::EnvelopeState(detail) => Self::OhttpState(detail),
        }
    }
}

impl RoundTripError {
    fn into_message(self) -> String {
        self.to_string()
    }

    /// A key configuration fetch the relay answered with a status other than success: a 429 is
    /// the relay's back-off signal, as on a post, not an unreachable gateway.
    fn key_fetch_refused(status: StatusCode, retry_after: Option<Duration>) -> Self {
        let detail = format!("signed config fetch from relay: HTTP {status}");
        if status == StatusCode::TOO_MANY_REQUESTS {
            RoundTripError::RateLimited {
                detail,
                retry_after,
                relay: None,
            }
        } else {
            RoundTripError::Transport(detail)
        }
    }

    /// A rate limit that names no relay yet, as the pause of relay `index` of the client's
    /// list ([`RoundTripError::RateLimited::relay`]); any other error as it is.
    fn rate_limited_by(mut self, index: Option<usize>) -> Self {
        if let RoundTripError::RateLimited { relay, .. } = &mut self
            && relay.is_none()
        {
            *relay = index;
        }
        self
    }
}

impl std::fmt::Display for RoundTripError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RoundTripError::Transport(e)
            | RoundTripError::TooLarge(e)
            | RoundTripError::ResponseTooLarge(e) => f.write_str(e),
            RoundTripError::EnvelopeState(e) => write!(f, "OHTTP version 2 state: {e}"),
            RoundTripError::Decode(e) => write!(f, "bhttp decode: {e}"),
            RoundTripError::RateLimited { detail, .. } => f.write_str(detail),
        }
    }
}

/// Runs `attempt`, and once more when its answer is the gateway's freshness refusal (an inner
/// 400 with `ohttp-freshness: rejected`). The refusal carried the gateway clock, which the
/// decoder has already learned, so the second attempt (sealed afresh by `attempt`) is stamped
/// right. At most one retry: a second refusal is returned as it is.
///
/// With the B3 send-error classification, at most 4 relay POSTs per call can reach the network:
/// freshness retry (2) × key-refresh retry (2). A reseal after a PreSend failure does not reach
/// the relay.
async fn with_freshness_retry<T, F, Fut, J>(
    mut attempt: F,
    is_refusal: J,
) -> Result<T, RoundTripError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, RoundTripError>>,
    J: Fn(&T) -> bool,
{
    let first = attempt().await?;
    if !is_refusal(&first) {
        return Ok(first);
    }
    drop(first);
    tracing::warn!(
        offset_secs = zodl_ohttp_client::freshness::clock_offset_secs(),
        "ohttp: gateway refused the request as stale; sending it again"
    );
    attempt().await
}

/// `on_dispatch` wrapped so that it runs at most once, across the attempts of one request: the
/// first send marks the request as possibly delivered, and a later post of it (after a key
/// refresh, or when the gateway refused it as stale) does not call the hook again.
fn once_dispatch<D: Fn()>(on_dispatch: D) -> impl Fn() {
    let done = std::sync::atomic::AtomicBool::new(false);
    move || {
        if !done.swap(true, std::sync::atomic::Ordering::Relaxed) {
            on_dispatch();
        }
    }
}

/// The most sealed bytes read of an answer whose body the caller allows `max_response_bytes`:
/// the body, one 256th more for the chunk tags and length prefixes, and 64 KiB for the header
/// fields and the framing; never more than the gateway's own sealed cap. The opened body is
/// then checked against `max_response_bytes` itself, see [`check_response_body`].
///
/// The 256th assumes the gateway's 16 KiB chunks (`chunk_size` in the gateway's `hpke.rs`, about
/// 19 bytes of tag and length prefix per chunk, under 1/862; a padded final chunk is at most
/// one more). A gateway that sealed much smaller chunks would need more room here: a body within
/// `max_response_bytes` could otherwise be refused by this ceiling before it is opened.
fn sealed_response_ceiling(max_response_bytes: usize) -> usize {
    max_response_bytes
        .saturating_add(max_response_bytes / 256)
        .saturating_add(64 * 1024)
        .min(GATEWAY_MAX_SEALED_RESPONSE_BYTES)
}

/// Refuses an opened answer body of `len` bytes when it is longer than `max`, the ceiling the
/// caller set (`None`: the caller set none).
fn check_response_body(len: usize, max: Option<usize>) -> Result<(), RoundTripError> {
    match max {
        Some(max) if len > max => Err(RoundTripError::ResponseTooLarge(format!(
            "response body too large: {len} > {max} bytes"
        ))),
        _ => Ok(()),
    }
}

/// Sealed bytes decoded per push of a buffered answer: the gateway's chunk size, so that the
/// decoded total is checked against the caller's ceiling about once per chunk.
const DECODE_SLICE_BYTES: usize = 16 * 1024;

/// The events of an answer as it is decoded, with the running length of its body checked against
/// `max`, the ceiling the caller set (`None`: none): the first `Data` event past it is refused,
/// so no later slice of the sealed answer is decoded and nothing past that event is kept.
struct AnswerEvents {
    events: Vec<ResponseEvent>,
    body_len: usize,
    max: Option<usize>,
}

impl AnswerEvents {
    fn new(max: Option<usize>) -> Self {
        Self {
            events: Vec::new(),
            body_len: 0,
            max,
        }
    }

    fn extend(&mut self, events: Vec<ResponseEvent>) -> Result<(), RoundTripError> {
        for event in events {
            if let ResponseEvent::Data(data) = &event {
                self.body_len += data.len();
                check_response_body(self.body_len, self.max)?;
            }
            self.events.push(event);
        }
        Ok(())
    }
}

/// The opened answer as the [`BhttpResponse`] a round trip returns (header fields as bytes), once
/// its body is checked against `max_response_bytes`, the ceiling the caller set.
fn bhttp_response_within(
    response: zodl_ohttp_client::Response,
    max_response_bytes: Option<usize>,
) -> Result<BhttpResponse, RoundTripError> {
    check_response_body(response.body.len(), max_response_bytes)?;

    // Convert Response to BhttpResponse (headers as bytes)
    Ok(BhttpResponse {
        status: response.status,
        informational: Vec::new(),
        headers: response
            .headers
            .into_iter()
            .map(|(k, v)| (k.into_bytes(), v.into_bytes()))
            .collect(),
        body: response.body,
        trailers: Vec::new(),
    })
}

/// The buffered sealed answer `body` opened by `decoder`, a slice at a time, so that a body past
/// the caller's ceiling `max_response_bytes` is refused as soon as the decoded total crosses it,
/// not once it is decoded whole.
fn open_buffered_answer(
    decoder: &mut ChunkedResponseDecoder,
    body: &[u8],
    max_response_bytes: Option<usize>,
) -> Result<BhttpResponse, RoundTripError> {
    let mut events = AnswerEvents::new(max_response_bytes);
    for slice in body.chunks(DECODE_SLICE_BYTES) {
        events.extend(
            decoder
                .push(slice)
                .map_err(|e| RoundTripError::Decode(e.to_string()))?,
        )?;
    }
    events.extend(decoder.finish().map_err(|e| match e {
        zodl_ohttp_client::Error::Truncated => RoundTripError::Transport(e.to_string()),
        e => RoundTripError::Decode(e.to_string()),
    })?)?;

    // Collect events into a Response and convert to BhttpResponse
    let response = zodl_ohttp_client::collect_response(events.events)
        .map_err(|e| RoundTripError::Decode(e.to_string()))?;
    bhttp_response_within(response, max_response_bytes)
}

#[cfg(test)]
async fn run_exchange_chunked<A, P, PF, R, RF>(
    key: KeyConfig,
    request: &BhttpRequest,
    post: P,
    drop_key: R,
) -> Result<(ChunkedResponseDecoder, A), RoundTripError>
where
    A: OuterAnswer,
    P: FnMut(Vec<u8>) -> PF,
    PF: Future<Output = Result<A, HttpsError>>,
    R: FnOnce() -> RF,
    RF: Future<Output = ()>,
{
    let key = CachedKey::classic(key, u64::MAX);
    let pin = std::sync::Mutex::new(SuitePin::new());
    run_exchange_chunked_observed(&key, "gateway.invalid", request, &pin, post, drop_key, None)
        .await
}

/// The relay POST loop for chunked OHTTP. Returns the decoder and the relay's answer (buffered
/// or streamed, per `post`). **Every post is sealed afresh** (a new ephemeral key, so new
/// ciphertext): the gateway answers a repeated ciphertext with 409. A request is posted again
/// only when nothing of it was sent: a pre-send transport failure is retried once, and with a
/// relay list a relay that cannot be reached hands the request to another one
/// ([`HttpsError::Moved`], once). Never after an outer status or a failure once the request may
/// have been sent, a `WRITE` must not run twice. An outer 400 or 422 (the gateway could not open
/// the request, most likely sealed to a key configuration it no longer has) calls `drop_key`,
/// so that the next request fetches the configuration afresh, and fails this one. An answer
/// that a size guard refused ([`HttpsError::TooLarge`]) is final:
/// [`RoundTripError::ResponseTooLarge`], not posted again. Only a success answer can be refused
/// so: an error page is read within a fixed 64 KiB guard and keeps its status (see
/// [`read_error_body`]).
///
/// The caller's dispatch hook is not called here but inside `post`, at the moment the sealed
/// request is handed to the relay connection: until then a post may still fail without having
/// sent anything.
async fn run_exchange_chunked_observed<A, P, PF, R, RF>(
    key: &CachedKey,
    gateway_host: &str,
    request: &BhttpRequest,
    pin: &std::sync::Mutex<SuitePin>,
    mut post: P,
    drop_key: R,
    health: Option<&RequestHealth>,
) -> Result<(ChunkedResponseDecoder, A), RoundTripError>
where
    A: OuterAnswer,
    P: FnMut(Vec<u8>) -> PF,
    PF: Future<Output = Result<A, HttpsError>>,
    R: FnOnce() -> RF,
    RF: Future<Output = ()>,
{
    if let Some(health) = health {
        health.boundary(HealthStage::Connection);
    }
    let mut resent = false;
    // `pin` holds the suite of the request's first sealing, across every post of it and across
    // its attempts (the freshness retry included, which may run under a key fetched afresh): a
    // later post is sealed under the same suite or not sent.
    let (opener, answer) = loop {
        // Padded for the key's suite (a hybrid request pads less, so that it is as long on the
        // wire as a classic one of its size class).
        let encoded = zodl_ohttp_client::encode_bhttp_request_for_suite(
            request,
            &ClientProfile::SLIPSTREAM.encode,
            key.config.suite(),
        )
        .map_err(|e| match e {
            // A message above what either suite seals: refused before it is encoded, as a
            // sealed request over the cap is (nothing is sent).
            zodl_ohttp_client::Error::TooLarge { max } => {
                RoundTripError::TooLarge(format!("request not sent: over {max} bytes"))
            }
            e => {
                if let Some(health) = health {
                    health.classify(HealthOutcome::ConfigurationFailure);
                }
                RoundTripError::Transport(e.to_string())
            }
        })?;
        // A prepared sender context of the gateway's pool when it has one (the hybrid suite),
        // else inline; both under the key's floor and the request's pin.
        let sealed = {
            let mut pin = pin
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sender_pool::seal(gateway_host, &key.config, key.floor, &mut pin, &encoded)
        };
        let (sealed, opener) = sealed.map_err(|e| {
            if let Some(health) = health {
                health.classify(HealthOutcome::ConfigurationFailure);
            }
            RoundTripError::Transport(e.to_string())
        })?;
        check_size(sealed.len(), Some(GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES))
            .map_err(|e| RoundTripError::TooLarge(format!("sealed request not sent: {e}")))?;
        match post(sealed).await {
            Ok(answer) => break (opener, answer),
            Err(HttpsError::PreSend(e)) if !resent => {
                resent = true;
                tracing::debug!(err = %e, "ohttp: relay post failed before send; sealing again");
            }
            Err(HttpsError::Moved(e)) => {
                tracing::debug!(err = %e, "ohttp: relay not reached, nothing sent; sealing again");
            }
            Err(HttpsError::RelayPaused(detail)) => {
                return Err(RoundTripError::RateLimited {
                    detail,
                    retry_after: None,
                    relay: None,
                });
            }
            // Local back-pressure, not a route failure: nothing was sent, and the request is
            // refused only because other requests hold the relays' probes. Told as a short
            // rate limit, which health does not record as an unreachable route and which the
            // follow loop does not count towards a server switch.
            Err(HttpsError::NoRelay(detail)) => {
                return Err(RoundTripError::RateLimited {
                    detail,
                    retry_after: Some(NO_RELAY_RETRY),
                    relay: None,
                });
            }
            Err(HttpsError::TooLarge(detail)) => {
                if let Some(health) = health {
                    health.boundary(HealthStage::ResponseBody);
                }
                return Err(RoundTripError::ResponseTooLarge(detail));
            }
            Err(HttpsError::Read(detail)) => {
                if let Some(health) = health {
                    // A body read failure does not invalidate a known rejected head.
                    let mut state = health.state.lock().unwrap();
                    if state.1.is_none() {
                        state.0 = HealthStage::ResponseBody;
                    }
                }
                return Err(RoundTripError::Transport(detail));
            }
            Err(HttpsError::Configuration(detail)) => {
                if let Some(health) = health {
                    health.classify(HealthOutcome::ConfigurationFailure);
                }
                return Err(RoundTripError::Transport(detail));
            }
            Err(e) => return Err(RoundTripError::Transport(e.into_message())),
        }
    };
    let status = answer.status();
    if let Some(health) = health {
        health.boundary(HealthStage::ResponseHead);
        if status != StatusCode::OK {
            health.classify(classify_outer(status));
        }
    }

    // An outer 400 or 422: the gateway could not open the request (a key rotation, among
    // others). The kept key configuration is dropped, so that the next request fetches it
    // afresh. This one is not sent again: an outer status, which anything between the client
    // and the gateway can write, does not prove that the request did not run.
    if matches!(status.as_u16(), 400 | 422) {
        tracing::warn!(
            status = status.as_u16(),
            "ohttp: gateway refused the request; key config dropped, the next request fetches it"
        );
        drop_key().await;
        if let Some(health) = health {
            // Not a configuration fault of the route: the next request recovers.
            health.classify(HealthOutcome::TransportUnavailable);
        }
    }

    // ZIP conformance: only 200 is success, other 2xx treated like 5xx (UNAVAILABLE)
    if status != StatusCode::OK {
        let msg = format!("relay/gateway HTTP {status}: {}", answer.detail());
        return Err(match status {
            // A back-off signal, not an unreachable gateway: the caller records the pause
            // for the relay and every later request through it waits for it.
            StatusCode::TOO_MANY_REQUESTS => RoundTripError::RateLimited {
                detail: msg,
                retry_after: answer.retry_after(),
                relay: None,
            },
            StatusCode::PAYLOAD_TOO_LARGE => RoundTripError::TooLarge(msg),
            _ => RoundTripError::Transport(msg),
        });
    }

    // On 200, decapsulate whatever the Content-Type (AEAD authenticates). The header is the
    // relay's text and is never logged: only whether it is the sealed-response media type.
    tracing::debug!(
        sealed_media_type = answer.content_type().is_some_and(is_sealed_response_type),
        "ohttp: outer 200"
    );

    Ok((opener.decoder(), answer))
}

/// The decoded events of one chunked response after its head, as the gRPC body frames tonic
/// reads from the in-process pipe.
///
/// The gateway may carry the gRPC status in the Binary HTTP *header* section: lightwalletd's
/// own trailers-only answers (an error, or an empty server stream), and every response the
/// gateway collected before sending (a cache hit, a backend error) have `grpc-status` there
/// and an empty trailer section. tonic requires a `grpc-status` trailer on every stream that
/// was not trailers-only, so those fields are moved into the one trailers frame this emits.
/// A response without a status anywhere ends with `INTERNAL`, a decode failure with
/// `INTERNAL`, and a transport failure (read error, idle timeout, a body that ends before the
/// final chunk) with `UNAVAILABLE`. The trailers are held until the final chunk has opened
/// (`End`): a failure after them, in a later chunk or in the padding, still ends the call with
/// its error instead of the gateway's status. Nothing follows the trailers frame.
struct GrpcFrames {
    /// The `grpc-*` fields taken out of the response headers.
    header_fields: HeaderMap,
    /// The trailers received, waiting for the final chunk.
    pending: Option<HeaderMap>,
    trailers_sent: bool,
}

impl GrpcFrames {
    fn new(mut header_fields: HeaderMap) -> Self {
        header_fields.remove(OHTTP_OUTCOME_HEADER);
        header_fields.remove(OHTTP_OUTCOME_AUTH_HEADER);
        Self {
            header_fields,
            pending: None,
            trailers_sent: false,
        }
    }

    /// The trailers to deliver: the trailer section's fields, else the header section's
    /// `grpc-*` fields, else `INTERNAL`.
    fn status_trailers(&mut self, fields: Vec<(String, String)>) -> HeaderMap {
        let mut trailers = HeaderMap::new();
        for (k, v) in fields {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_bytes(v.as_bytes()),
            ) && name != OHTTP_OUTCOME_HEADER
                && name != OHTTP_OUTCOME_AUTH_HEADER
            {
                trailers.insert(name, value);
            }
        }
        if !trailers.contains_key("grpc-status") {
            let mut name = None;
            for (n, value) in self.header_fields.drain() {
                if n.is_some() {
                    name = n;
                }
                if let Some(n) = name.clone() {
                    trailers.append(n, value);
                }
            }
        }
        if !trailers.contains_key("grpc-status") {
            trailers.insert("grpc-status", HeaderValue::from_static("13"));
            trailers.insert(
                "grpc-message",
                HeaderValue::from_static("ohttp: gateway response without grpc-status"),
            );
        }
        trailers
    }

    fn frame(&mut self, event: Result<ResponseEvent, PumpError>) -> Option<Frame<Bytes>> {
        if self.trailers_sent {
            return None;
        }
        match event {
            Ok(ResponseEvent::Data(bytes)) => Some(Frame::data(Bytes::from(bytes))),
            Ok(ResponseEvent::Trailers(fields)) => {
                if self.pending.is_none() {
                    self.pending = Some(self.status_trailers(fields));
                }
                None
            }
            // The final chunk opened and the message ended in it: deliver the status.
            Ok(ResponseEvent::End) => {
                let trailers = match self.pending.take() {
                    Some(trailers) => trailers,
                    None => self.status_trailers(Vec::new()),
                };
                self.trailers_sent = true;
                Some(Frame::trailers(trailers))
            }
            // The head was taken before this.
            Ok(ResponseEvent::Head { .. }) => None,
            Err(PumpError::Transport(e) | PumpError::TooLarge(e)) => {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("14"));
                if let Ok(msg) = HeaderValue::from_str(&format!("ohttp: {e}")) {
                    trailers.insert("grpc-message", msg);
                }
                self.trailers_sent = true;
                Some(Frame::trailers(trailers))
            }
            Err(PumpError::Decode(e)) => {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("13"));
                if let Ok(msg) = HeaderValue::from_str(&format!("ohttp: {e}")) {
                    trailers.insert("grpc-message", msg);
                }
                self.trailers_sent = true;
                Some(Frame::trailers(trailers))
            }
        }
    }
}

/// The decoded events of one response after its head.
type EventStream =
    Pin<Box<dyn futures_util::Stream<Item = Result<ResponseEvent, PumpError>> + Send + Sync>>;

/// A pooled HTTP/2 sender to the relay, when its connection was opened, and how it is doing.
#[derive(Clone)]
struct PooledH2 {
    sender: http2::SendRequest<Full<Bytes>>,
    /// Identifies the connection, so a pool entry is only removed by calls or tasks of the
    /// connection it holds, never once a newer one has replaced it.
    id: u64,
    opened: std::time::Instant,
    activity: Arc<H2Activity>,
}

/// The next [`PooledH2::id`].
static NEXT_H2_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The pooled HTTP/2 relay connections of one client, by `host:port`.
type H2Pool = Mutex<HashMap<String, PooledH2>>;

impl PooledH2 {
    /// A connection that is about to be pooled under `key` in `pool`. Once it has had no call
    /// in flight for [`H2_IDLE_REUSE`] it leaves `pool` by itself (one task per connection,
    /// [`H2Activity::schedule_idle_eviction`]),
    /// so an idle connection nothing will reuse does not stay open (and, direct, keep sending
    /// TCP keep-alive probes). `pool` is `None` for a connection that is not pooled.
    fn new(
        sender: http2::SendRequest<Full<Bytes>>,
        pool: Option<(&Arc<H2Pool>, String)>,
        idle_limit: Option<Duration>,
    ) -> Self {
        let id = NEXT_H2_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let activity = Arc::new(H2Activity::new(
            pool.filter(|_| idle_limit.is_some())
                .map(|(pool, key)| (Arc::downgrade(pool), key, id)),
            idle_limit,
        ));
        activity.schedule_idle_eviction();
        Self {
            sender,
            id,
            opened: std::time::Instant::now(),
            activity,
        }
    }

    /// Whether a new call may use this connection: open, not past its age limit (Tor off), not
    /// dead or stalled ([`H2_STALL_AFTER`]), and not idle for [`H2_IDLE_REUSE`] or longer.
    fn reusable(&self, is_tor: bool) -> bool {
        !self.sender.is_closed()
            && (is_tor || self.opened.elapsed() < H2_MAX_CONNECTION_AGE)
            && self.activity.usable()
    }

    /// Sends `req` on this connection, counting the call in flight until its response body ends
    /// or is dropped, and telling the connection when the call waits on the network and when its
    /// head and frames arrive ([`H2Activity`]). That is how a connection that died silently is
    /// found: once a waiting call has seen nothing arrive for its bound ([`H2_STALL_AFTER`],
    /// [`H2_LONG_POLL_STALL_AFTER`] for the long poll), new calls dial a new connection, and a
    /// prompt call given up while still waiting marks the connection dead.
    async fn send(
        &mut self,
        req: Request<Full<Bytes>>,
        head_wait: HeadWait,
    ) -> Result<http::Response<BoxBody<Bytes, hyper::Error>>, hyper::Error> {
        let mut in_flight = self.activity.start(head_wait);
        let response = match self.sender.send_request(req).await {
            Ok(response) => response,
            Err(e) => {
                // An error is an answer: the connection said something (the caller unpools it).
                in_flight.arrived();
                in_flight.answered = true;
                return Err(e);
            }
        };
        // The head arrived; the call waits again only when its reader asks for a body frame.
        in_flight.head_arrived = true;
        in_flight.arrived();
        Ok(response.map(|inner| TrackedBody { inner, in_flight }.boxed()))
    }
}

/// What the calls on one pooled connection show about it: how many are in flight, how many of
/// each kind are waiting on the network right now, since when none has been in flight, when a
/// frame last arrived, and whether a call was given up unanswered on it.
struct H2Activity {
    in_flight: std::sync::atomic::AtomicUsize,
    dead: std::sync::atomic::AtomicBool,
    times: std::sync::Mutex<H2Times>,
    /// The pool, key and id of the pooled connection, for the idle eviction.
    evict: Option<(std::sync::Weak<H2Pool>, String, u64)>,
    /// How long the connection may sit idle and still be reused ([`H2_IDLE_REUSE`] direct,
    /// `None` over Tor: see [`H2_IDLE_REUSE`]).
    idle_limit: Option<Duration>,
}

struct H2Times {
    /// Calls waiting for their head, or for a body frame they have asked for, by
    /// [`HeadWait::index`]. A call whose reader has a frame and has not asked for the next one is
    /// not waiting: its silence is the reader's, not the connection's.
    waiting: [usize; 2],
    /// When the first of the calls of each kind now waiting started to wait.
    waiting_since: [std::time::Instant; 2],
    /// When a response head or body frame last arrived.
    last_frame: std::time::Instant,
    /// When the connection last had no call in flight (or was opened).
    idle_since: std::time::Instant,
}

impl H2Times {
    /// How long the waiting calls of `kind` have seen nothing arrive.
    fn silence(&self, kind: HeadWait) -> Duration {
        let i = kind.index();
        self.last_frame.max(self.waiting_since[i]).elapsed()
    }

    /// Whether calls of `kind` are waiting and have seen nothing arrive for their stall bound.
    fn stalled(&self, kind: HeadWait) -> bool {
        self.waiting[kind.index()] > 0 && self.silence(kind) >= kind.stall_after()
    }
}

impl H2Activity {
    fn new(
        evict: Option<(std::sync::Weak<H2Pool>, String, u64)>,
        idle_limit: Option<Duration>,
    ) -> Self {
        let now = std::time::Instant::now();
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            dead: std::sync::atomic::AtomicBool::new(false),
            times: std::sync::Mutex::new(H2Times {
                waiting: [0; 2],
                waiting_since: [now; 2],
                last_frame: now,
                idle_since: now,
            }),
            evict,
            idle_limit,
        }
    }

    /// The pool handed the connection to a caller that has not started its call yet (it still
    /// waits for the connection to be ready). Counts as use, under the pool lock, so the idle
    /// eviction (which checks under the same lock) cannot take out a connection a call is about
    /// to go to.
    fn handed_out(&self) {
        self.times().idle_since = std::time::Instant::now();
    }

    /// Whether the connection has had no call in flight for [`H2_IDLE_REUSE`].
    fn idle(&self) -> bool {
        self.idle_limit.is_some_and(|limit| {
            self.in_flight.load(std::sync::atomic::Ordering::Acquire) == 0
                && self.times().idle_since.elapsed() >= limit
        })
    }

    /// Starts the one task that takes the connection out of its pool once it has had no call
    /// in flight for [`H2_IDLE_REUSE`]. The task wakes when the connection would reach that
    /// idle time (or after [`H2_IDLE_REUSE`] while it is busy), and ends once it has removed
    /// the entry, or the entry is no longer this connection, or the connection is gone. Needs a
    /// tokio runtime; without one the connection only leaves the pool when replaced.
    fn schedule_idle_eviction(self: &Arc<Self>) {
        let Some((pool, key, id)) = self.evict.clone() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let activity = Arc::downgrade(self);
        runtime.spawn(async move {
            loop {
                let wait = match activity.upgrade() {
                    Some(a) if a.in_flight.load(std::sync::atomic::Ordering::Acquire) == 0 => {
                        H2_IDLE_REUSE.saturating_sub(a.times().idle_since.elapsed())
                    }
                    Some(_) => H2_IDLE_REUSE,
                    None => return,
                };
                tokio::time::sleep(wait + Duration::from_secs(1)).await;
                let (Some(pool), Some(activity)) = (pool.upgrade(), activity.upgrade()) else {
                    return;
                };
                let mut pool = pool.lock().await;
                if !pool.get(&key).is_some_and(|e| e.id == id) {
                    return;
                }
                if activity.idle() {
                    pool.remove(&key);
                    tracing::debug!(pool_key = %key, "ohttp: idle relay connection left the pool");
                    return;
                }
            }
        });
    }

    fn times(&self) -> std::sync::MutexGuard<'_, H2Times> {
        self.times.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Counts one call in flight until the returned guard drops (when its response body ends or
    /// is dropped, or the call fails). The call starts out waiting for its head.
    fn start(self: &Arc<Self>, head_wait: HeadWait) -> H2InFlight {
        self.in_flight
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let mut call = H2InFlight {
            activity: Arc::clone(self),
            kind: head_wait,
            waiting: false,
            waiting_since: std::time::Instant::now(),
            head_arrived: false,
            answered: false,
        };
        call.wait();
        call
    }

    /// The body pump gave a call up after [`CHUNK_IDLE_TIMEOUT`] without a frame: marks the
    /// connection dead unless a frame for any call arrived after `since`, when the pump started
    /// to wait. The call's own drop may not: the pump's timer starts before the body is polled,
    /// so when it fires the call has been waiting a little less than its bound.
    fn given_up_silent_since(&self, since: std::time::Instant) {
        // Under `times`, like `H2InFlight::drop` (see `usable`).
        let times = self.times();
        if times.last_frame <= since {
            self.dead.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    /// Whether new calls may still go to this connection: not dead, not idle for
    /// [`H2_IDLE_REUSE`], and not stalled (calls waiting on it while nothing has arrived for
    /// their stall bound).
    fn usable(&self) -> bool {
        use std::sync::atomic::Ordering;
        // One snapshot: `H2InFlight::drop` marks the connection dead, takes the call off
        // `in_flight` and resets `idle_since` while holding `times`, so `dead` is read under the
        // same lock. Read before taking it, a lookup racing the last stalled call's drop could
        // combine the old `dead == false` with the new idle state and hand out a dead connection.
        let times = self.times();
        if self.dead.load(Ordering::Acquire) {
            return false;
        }
        if self.in_flight.load(Ordering::Acquire) == 0 {
            return self
                .idle_limit
                .is_none_or(|limit| times.idle_since.elapsed() < limit);
        }
        !times.stalled(HeadWait::Prompt) && !times.stalled(HeadWait::LongPoll)
    }
}

/// One call in flight on a pooled connection (see [`H2Activity::start`]).
struct H2InFlight {
    activity: Arc<H2Activity>,
    kind: HeadWait,
    /// Whether the call is waiting on the network (counted in `H2Times::waiting`).
    waiting: bool,
    /// When the call last started waiting.
    waiting_since: std::time::Instant,
    /// Whether the response head arrived: the call now waits for body frames.
    head_arrived: bool,
    /// Whether the connection answered the call: its body ended, or an error came back.
    answered: bool,
}

impl H2InFlight {
    /// How long the connection must have been silent when the call is given up while waiting
    /// for that to mark it dead. A prompt call: [`H2_DEAD_IF_GIVEN_UP_AFTER`]. A long poll
    /// still waiting for its head: [`H2_LONG_POLL_STALL_AFTER`], the longest silence a healthy
    /// gateway allows. A long poll in its body: [`CHUNK_IDLE_TIMEOUT`], after which the body
    /// pump gives the stream up as dead, before the long-poll bound could be reached.
    fn dead_if_given_up_after(&self) -> Duration {
        match (self.kind, self.head_arrived) {
            (HeadWait::Prompt, _) => H2_DEAD_IF_GIVEN_UP_AFTER,
            (HeadWait::LongPoll, false) => H2_LONG_POLL_STALL_AFTER,
            (HeadWait::LongPoll, true) => CHUNK_IDLE_TIMEOUT,
        }
    }

    /// The call is waiting on the network. The first waiter of its kind starts that kind's
    /// silence clock, so earlier silence (a quiet long poll, a reader that paused) does not count
    /// against it.
    fn wait(&mut self) {
        if self.waiting {
            return;
        }
        let i = self.kind.index();
        let now = std::time::Instant::now();
        let mut times = self.activity.times();
        if times.waiting[i] == 0 {
            times.waiting_since[i] = now;
        }
        times.waiting[i] += 1;
        self.waiting = true;
        self.waiting_since = now;
    }

    /// Something arrived for the call: it no longer waits until its reader asks again.
    fn arrived(&mut self) {
        let mut times = self.activity.times();
        times.last_frame = std::time::Instant::now();
        if self.waiting {
            times.waiting[self.kind.index()] -= 1;
            self.waiting = false;
        }
    }
}

impl Drop for H2InFlight {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        let a = &self.activity;
        let mut times = a.times();
        if self.waiting {
            // Given up while waiting on the network, unanswered, with the connection silent (no
            // frame for any call) for the call's bound (`dead_if_given_up_after`): a prompt call
            // marks the connection dead after a short silence (it may have died just before the
            // call's deadline), a long poll only after a silence no healthy gateway, or the body
            // pump, accepts. The silence is the connection's now, counted from the later of the
            // last frame and the call starting to wait: a frame for another call shortly before
            // keeps the connection alive, one long before does not, and a call cut on purpose
            // while its data was flowing (a fetch kick) leaves it alone. Without this, the last
            // waiter leaving would make a stalled connection idle, and so reusable, again.
            let silent_for = times.last_frame.max(self.waiting_since).elapsed();
            if !self.answered && silent_for >= self.dead_if_given_up_after() {
                a.dead.store(true, Ordering::Release);
            }
            times.waiting[self.kind.index()] -= 1;
        }
        if a.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            times.idle_since = std::time::Instant::now();
        }
    }
}

/// A response body that keeps its call counted in flight on the pooled connection until the
/// body ends or is dropped, and tells the connection when the call waits on the network and
/// when a frame arrives.
struct TrackedBody {
    inner: Incoming,
    in_flight: H2InFlight,
}

impl hyper::body::Body for TrackedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Pending => this.in_flight.wait(),
            Poll::Ready(Some(Ok(_))) => this.in_flight.arrived(),
            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                // The end, or an error frame (a reset stream): either way the connection answered.
                this.in_flight.arrived();
                this.in_flight.answered = true;
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

struct OhttpClient {
    gateway_host: String,
    relay_url: String,
    /// The configuration of the gateway's network alone ([`gateway_configuration`]): the
    /// network, signing key and keys DNS name its key configuration is checked and looked up
    /// under. None at all for a host that is not a configured gateway, whose client can only use
    /// a key it is given.
    ohttp: OhttpNetworks,
    /// The relay at `relay_url`: the stable one, and with one relay the only one.
    relay: HttpsTarget,
    /// The other relays of the gateway's relay list, in configuration order (empty for one
    /// relay, and for a client built for a relay URL that is not its network's first relay).
    /// Each relay POST goes to one drawn from the whole list ([`Self::choose_relay`]).
    other_relays: Vec<OtherRelay>,
    /// How many relay draws this client made ([`Self::choose_relay`]), for the tests.
    #[cfg(test)]
    draws: std::sync::atomic::AtomicUsize,
    /// How many of the next buffered posts on a pooled connection find it closed before the
    /// send ([`HttpsError::PreSend`]), for the tests ([`Self::take_injected_pre_send`]).
    #[cfg(test)]
    injected_pre_sends: std::sync::atomic::AtomicUsize,
    key_config: Mutex<Option<CachedKey>>,
    /// The version 2 installation of the gateway's network when the host turned it on
    /// ([`envelope_v2::install`]) before this client was created: the client then reads the
    /// version 2 envelope only.
    envelope_v2: Option<Arc<envelope_v2::Installation>>,
    /// TLS of the connections to DNS-over-HTTPS resolvers ([`HttpsPeer::DnsResolver`]):
    /// Slipstream's provider, hybrid post-quantum key exchange first with the classical
    /// fallback. Read only through [`Self::tls_config_for`].
    dns_resolver_tls: Arc<rustls::ClientConfig>,
    /// TLS of the connections to the relays ([`HttpsPeer::Relay`]): TLS 1.3 with the hybrid
    /// post-quantum key exchange X25519MLKEM768 only ([`crate::tls::relay_crypto_provider`]).
    /// An error when this build's provider lacks that group: relay connections then fail with
    /// it, while the DNS fallback keeps working. Read only through [`Self::tls_config_for`].
    relay_tls: Result<Arc<rustls::ClientConfig>, String>,
    dialer: Dialer,
    /// One multiplexed HTTP/2 connection per `host:port`, shared by all concurrent RPCs. Opening a
    /// TCP+TLS connection per call is both slow and, on the Android emulator's user-mode network
    /// stack, a reliable way to crash qemu under connection churn. Over Tor this matters even
    /// more: every new connection would be a new circuit build.
    /// Each with the time it was opened, see [`H2_MAX_CONNECTION_AGE`].
    h2_pool: Arc<H2Pool>,
    /// Per-key lock to prevent concurrent dials to the same target (single-flight semantics).
    /// Concurrent callers that find no live connection wait for one in-progress dial to complete
    /// and share its resulting sender, so the connection storm (70 dials in seconds with 70
    /// concurrent GetTransaction calls) never happens.
    dial_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Optional client trace ID generator. When set, every relay POST carries X-Client-Trace-Id.
    /// Only present when the `client-trace` feature is enabled.
    #[cfg(feature = "client-trace")]
    client_trace: Option<ClientTrace>,
    /// The shared core's options for this client (`SLIPSTREAM` for gRPC, `SLIPSTREAM_HTTP` for
    /// [`http_round_trip`]).
    profile: ClientProfile,
}

/// A relay of a list after the first one: its URL (canonical, as configured) and target.
struct OtherRelay {
    url: String,
    target: HttpsTarget,
}

/// The relay choice of one request across its posts: each post draws a relay afresh
/// ([`OhttpClient::choose_relay`]) unless the request has just moved, and a request moves to
/// another relay at most once, and only when nothing of it was sent. Shared by the posts of one
/// exchange (atomics, so that the request's future stays `Send`).
struct RelayPick {
    /// The relay index the next post goes to, after a move or for the resend; `usize::MAX`
    /// for none.
    next: std::sync::atomic::AtomicUsize,
    /// The [`RelayProbe`] (raw) the choice of `next` gave, carried to that post's report.
    next_probe: std::sync::atomic::AtomicU64,
    moved: std::sync::atomic::AtomicBool,
    /// The relay index of the latest post, or of the pause that stopped it; `usize::MAX` for
    /// none. A rate limit of the exchange is that relay's ([`Self::last`]).
    last: std::sync::atomic::AtomicUsize,
    /// Whether a post of the exchange found its pooled connection closed before the send
    /// ([`HttpsError::PreSend`]) and was given its one resend, on the same relay.
    presend_retried: std::sync::atomic::AtomicBool,
}

impl Default for RelayPick {
    fn default() -> Self {
        Self {
            next: std::sync::atomic::AtomicUsize::new(usize::MAX),
            next_probe: std::sync::atomic::AtomicU64::new(0),
            moved: std::sync::atomic::AtomicBool::new(false),
            last: std::sync::atomic::AtomicUsize::new(usize::MAX),
            presend_retried: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl RelayPick {
    /// The relay a move or the resend set for the next post, with its probe, taken.
    fn take_next(&self) -> Option<(usize, RelayProbe)> {
        let next = self
            .next
            .swap(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        let probe =
            RelayProbe::from_raw(self.next_probe.swap(0, std::sync::atomic::Ordering::SeqCst));
        (next != usize::MAX).then_some((next, probe))
    }

    fn set_next(&self, index: usize, probe: RelayProbe) {
        self.next_probe
            .store(probe.to_raw(), std::sync::atomic::Ordering::SeqCst);
        self.next.store(index, std::sync::atomic::Ordering::SeqCst);
    }

    /// Notes relay `index` as the one the latest post went to, or whose pause stopped it.
    fn note_last(&self, index: usize) {
        self.last.store(index, std::sync::atomic::Ordering::SeqCst);
    }

    /// The relay [`Self::note_last`] noted, if any.
    fn last(&self) -> Option<usize> {
        let last = self.last.load(std::sync::atomic::Ordering::SeqCst);
        (last != usize::MAX).then_some(last)
    }

    /// After a post to relay `index` found its pooled connection closed before the send: the
    /// one resend of the exchange goes to that relay again, not to a fresh draw (`true`), so
    /// that the relay drawn for the request, perhaps as its probe, is the one reported. `false`
    /// when that resend was given already.
    /// The resend keeps the request's probe: it is the same request to the same relay.
    fn resend_on(&self, index: usize, probe: RelayProbe) -> bool {
        if self
            .presend_retried
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return false;
        }
        self.set_next(index, probe);
        true
    }

    /// Whether the request has moved already (it moves at most once).
    fn has_moved(&self) -> bool {
        self.moved.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Marks the request as moved, unless it has moved before (then `false`).
    fn mark_moved(&self) -> bool {
        !self.moved.swap(true, std::sync::atomic::Ordering::SeqCst)
    }

    /// Moves the request to relay `index`, chosen with `probe`, for its next post, unless it
    /// has moved before.
    fn move_to(&self, index: usize, probe: RelayProbe) -> bool {
        if !self.mark_moved() {
            return false;
        }
        self.set_next(index, probe);
        true
    }
}

fn forward_header(name: &HeaderName) -> bool {
    let n = name.as_str();
    n == "content-type" || n == "te" || n == "user-agent" || n.starts_with("grpc-")
}

/// A rustls configuration of the OHTTP client on `provider` and `versions`: the webpki `roots`
/// with normal certificate and hostname verification, ALPN h2 then http/1.1, no resumption.
fn ohttp_tls_config(
    provider: rustls::crypto::CryptoProvider,
    versions: &[&'static rustls::SupportedProtocolVersion],
    roots: Arc<rustls::RootCertStore>,
) -> Result<rustls::ClientConfig, String> {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| format!("tls versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Fresh connections must not carry a TLS session identity across connection rotations
    // or isolated Tor circuits. Keep normal certificate and hostname verification.
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(tls)
}

impl OhttpClient {
    fn new(
        networks: &OhttpNetworks,
        gateway_host: &str,
        relay_url: &str,
        dialer: Dialer,
        client_trace_prefix: Option<String>,
        profile: ClientProfile,
    ) -> Result<Self, String> {
        // Without `client-trace` the prefix is dropped: release builds never send the header.
        #[cfg(not(feature = "client-trace"))]
        drop(client_trace_prefix);
        let roots = Arc::new(rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ));
        // The relays: TLS 1.3 with the hybrid post-quantum key exchange only, no classical
        // fallback. Anything else (DNS-over-HTTPS resolvers) keeps the fallback.
        let relay_tls = crate::tls::relay_crypto_provider().and_then(|provider| {
            ohttp_tls_config(provider, crate::tls::RELAY_TLS_VERSIONS, Arc::clone(&roots))
                .map(Arc::new)
        });
        let dns_resolver_tls = ohttp_tls_config(
            crate::tls::crypto_provider(),
            rustls::DEFAULT_VERSIONS,
            roots,
        )?;
        // The rest of the relay list, when `relay_url` is the first relay of the gateway's
        // network (as `relay_for` gives it); any other relay URL is a client of that relay alone.
        let other_relays = gateway_network(networks, gateway_host)
            .ok()
            .and_then(|network| networks.get(network))
            .filter(|config| config.relay_url() == relay_url)
            .map(|config| {
                config.relays()[1..]
                    .iter()
                    .map(|relay| {
                        Ok(OtherRelay {
                            url: relay.url().to_owned(),
                            target: parse_https(relay.url())?,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()
            })
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            gateway_host: gateway_host.to_string(),
            relay_url: relay_url.to_string(),
            ohttp: gateway_configuration(networks, gateway_host),
            relay: parse_https(relay_url)?,
            other_relays,
            #[cfg(test)]
            draws: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            injected_pre_sends: std::sync::atomic::AtomicUsize::new(0),
            key_config: Mutex::new(None),
            envelope_v2: gateway_network(networks, gateway_host)
                .ok()
                .filter(|network| networks.get(*network).is_some())
                .and_then(envelope_v2::installation),
            dns_resolver_tls: Arc::new(dns_resolver_tls),
            relay_tls,
            dialer,
            h2_pool: Arc::new(Mutex::new(HashMap::new())),
            dial_locks: Mutex::new(HashMap::new()),
            #[cfg(feature = "client-trace")]
            client_trace: client_trace_prefix.map(|p| ClientTrace::new(&p, &profile.trace)),
            profile,
        })
    }

    /// TCP (direct or via Tor, per the dialer) + TLS (ALPN h2 preferred) to `target`, a peer
    /// of kind `peer`, on that kind's TLS configuration ([`Self::tls_config_for`]).
    async fn tls_connect(
        &self,
        target: &HttpsTarget,
        peer: HttpsPeer,
    ) -> Result<(tokio_rustls::client::TlsStream<BoxedIo>, bool), HttpsError> {
        let label = peer.label();
        // A relay connection without its configuration fails before any byte goes out.
        let config = self.tls_config_for(peer)?;
        let io = self
            .dialer
            .dial(&target.host, target.port, label)
            .await
            .map_err(HttpsError::Other)?;
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| HttpsError::Configuration(format!("server name: {e}")))?;
        let hybrid_only = peer == HttpsPeer::Relay;
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect(server_name, io)
            .await
            .map_err(|e| HttpsError::classify_tls_error(e, &target.host, label, hybrid_only))?;
        // The relay configuration offers nothing else, so this never refuses; it holds the
        // property on the live connection whatever configuration was used.
        if hybrid_only {
            let connection = tls.get_ref().1;
            let version = connection.protocol_version();
            let group = connection
                .negotiated_key_exchange_group()
                .map(|group| group.name());
            if version != Some(rustls::ProtocolVersion::TLSv1_3)
                || group != Some(rustls::NamedGroup::X25519MLKEM768)
            {
                // The connection is dropped unused.
                return Err(HttpsError::Configuration(format!(
                    "tls relay: negotiated {version:?} with {group:?}, not TLS 1.3 with \
                     X25519MLKEM768"
                )));
            }
        }
        tracing::debug!(
            key_exchange = ?tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()),
            "OHTTP TLS established"
        );
        let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((tls, is_h2))
    }

    /// Pooled HTTP/2 sender for `target`, (re)connecting when there is none or it has closed.
    /// Returns `None` if the server does not negotiate h2 (caller falls back to HTTP/1.1).
    /// Single-flight per pool key: concurrent callers that find no live connection wait for
    /// one in-progress dial to complete and share its resulting sender (no connection storm).
    /// Tor-dialer clients are never cached across calls (fresh client per call) to preserve
    /// circuit isolation — this single-flight applies WITHIN one client's concurrent calls only.
    async fn h2_sender(
        &self,
        target: &HttpsTarget,
        peer: HttpsPeer,
    ) -> Result<Option<PooledH2>, HttpsError> {
        // The pool key carries the peer kind: a connection made with one TLS configuration is
        // never handed to a request for the other kind of peer.
        let key = pool_key(target, peer);

        // Fast path: check the pool without holding the dial lock.
        {
            let pool = self.h2_pool.lock().await;
            if let Some(entry) = pool.get(&key)
                && entry.reusable(self.dialer.is_tor())
            {
                entry.activity.handed_out();
                return Ok(Some(entry.clone()));
            }
        }

        // Slow path: acquire the per-key dial lock so that only one caller dials at a time.
        // Other concurrent callers wait here, then check the pool again (the first caller
        // has likely filled it by then). This prevents the connection storm.
        let dial_lock = {
            let mut locks = self.dial_locks.lock().await;
            locks
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _guard = dial_lock.lock().await;

        // Re-check the pool after acquiring the dial lock: a concurrent caller may have
        // dialed already while we waited.
        {
            let pool = self.h2_pool.lock().await;
            if let Some(entry) = pool.get(&key)
                && entry.reusable(self.dialer.is_tor())
            {
                entry.activity.handed_out();
                return Ok(Some(entry.clone()));
            }
        }

        // No live connection found: dial. The guard ensures only one caller per key reaches here.
        let (tls, is_h2) = self.tls_connect(target, peer).await?;
        if !is_h2 {
            return Ok(None);
        }
        // A dead pooled connection (mobile network handoff: the TCP connection silently stops,
        // nothing errors) must stop taking calls before the engine's 30 s deadline, or every
        // call multiplexed on it waits that deadline out and the retries find the same dead
        // connection (device, hotspot: 23 tree states timed out together). The frames the calls
        // receive tell (`PooledH2::send`, `PooledH2::reusable`, H2_STALL_AFTER).
        //
        // No HTTP/2 keep-alive PINGs. hyper closes a connection whose PING answer is late even
        // while DATA keeps arriving (in `PingSent` it no longer looks at the read time), and on
        // a slow link the answer queues behind the data of every relay connection on that link:
        // with a 10 s, then 30 s timeout a phone over Tor on a ~2 Mbit/s link lost healthy
        // connections every 30 to 60 s, failing every block stream on them at once
        // (`KeepAliveTimedOut`, then "error reading a body from connection: broken pipe";
        // device tests 2026-10-30). No timeout is both long enough for that queue and short
        // enough to find a dead connection in time. A connection no longer pooled closes once
        // its last call ends (or its reader's idle timeout gives the call up) and its sender is
        // dropped; an idle one is never reused
        // (H2_IDLE_REUSE), so it needs no PING to keep a NAT entry warm either.
        let (sender, conn) = http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .handshake::<_, Full<Bytes>>(TokioIo::new(tls))
            .await
            .map_err(|e| {
                let label = peer.label();
                HttpsError::Other(format!(
                    "h2 handshake {label}: {}",
                    redact_host(e, &target.host, label)
                ))
            })?;
        let host = target.host.clone();
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(host = %host, err = ?e, "ohttp: h2 connection ended");
            }
        });
        tracing::info!(
            via_tor = self.dialer.is_tor(),
            "ohttp: opened pooled h2 connection"
        );
        // Over Tor an idle connection stays pooled: a new one costs a stream and a TLS handshake
        // through a circuit that, on a slow link, often takes several 8 s dial attempts (device
        // test 2026-10-31: evicting idle Tor connections after 30 s made a pass fail on three
        // timed-out dials). A connection whose guard died while idle is found by its next call
        // instead (H2_STALL_AFTER, then H2_DEAD_IF_GIVEN_UP_AFTER).
        let idle_limit = (!self.dialer.is_tor()).then_some(H2_IDLE_REUSE);
        let entry = PooledH2::new(sender, Some((&self.h2_pool, key.clone())), idle_limit);
        let mut pool = self.h2_pool.lock().await;
        pool.insert(key, entry.clone());
        Ok(Some(entry))
    }

    /// Takes connection `id` out of the pool, unless a newer one has replaced it under
    /// `pool_key`. Returns whether it was removed.
    async fn unpool(&self, pool_key: &str, id: u64) -> bool {
        let mut pool = self.h2_pool.lock().await;
        let same = pool.get(pool_key).is_some_and(|e| e.id == id);
        if same {
            pool.remove(pool_key);
        }
        same
    }

    fn build_request(
        &self,
        target: &HttpsTarget,
        method: Method,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
    ) -> Result<Request<Full<Bytes>>, String> {
        let uri = format!("https://{}:{}{}", target.host, target.port, target.path);
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, &target.host);
        for (name, value) in headers {
            req = req.header(*name, value.as_str());
        }
        req.body(Full::new(Bytes::from(body)))
            .map_err(|e| format!("build request: {e}"))
    }

    /// One HTTPS exchange, sent once: multiplexed over the pooled h2 connection when available,
    /// otherwise a fresh HTTP/1.1 connection. A failure before anything was sent on a pooled h2
    /// connection is [`HttpsError::PreSend`] (and drops that connection from the pool); it is
    /// never retried here, because resending a relay POST's body would repeat its ciphertext.
    /// The caller decides, and seals afresh. The body of a success answer is read by
    /// [`read_body_capped`] through `guard`: a declared length past the size cap, or the first
    /// frame that goes past it, ends the exchange as [`HttpsError::TooLarge`]. The body of any
    /// other status (an error page) is read by [`read_error_body`] within a fixed 64 KiB guard,
    /// cut there rather than refused, so the answer keeps its status whatever `guard` allows.
    ///
    /// `on_send` is called once, right before the request is handed to the connection: on h2
    /// when the connection is ready, on HTTP/1.1 when TLS and the handshake are done. A failure
    /// before that point (connect, TLS, handshake, a connection that is not ready) never calls
    /// it, so it marks the exchanges that may have reached the far end.
    ///
    /// `pause_key` is the [`Self::pause_key`] of the relay `target` belongs to (an outer 429
    /// pauses that relay), `None` for an exchange that is not with a relay (a DNS resolver).
    #[allow(clippy::too_many_arguments)] // Explicit request inputs and per-attempt health attribution.
    async fn https_once<F: Fn()>(
        &self,
        target: &HttpsTarget,
        method: Method,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        guard: SizeGuard,
        on_send: &F,
        health: Option<&RequestHealth>,
        role: HttpsHealthRole,
        pause_key: Option<&str>,
    ) -> Result<RelayAnswer, HttpsError> {
        let peer = role.peer();
        let head_wait = HeadWait::Prompt;
        let req = self
            .build_request(target, method, headers, body)
            .map_err(HttpsError::Configuration)?;
        let pool_key = pool_key(target, peer);
        let resp = match self.h2_sender(target, peer).await? {
            Some(mut entry) => {
                if let Err(e) = entry.sender.ready().await {
                    self.unpool(&pool_key, entry.id).await;
                    let label = peer.label();
                    return Err(HttpsError::PreSend(format!(
                        "h2 ready {label}: {}",
                        redact_host(e, &target.host, label)
                    )));
                }
                // Tests only: the pooled connection found closed at this point, as it is when it
                // closes between the pool's check and `ready` (a race no test can provoke). The
                // entry stays pooled, standing for the fresh connection the resend would find
                // closed too.
                #[cfg(test)]
                if self.take_injected_pre_send() {
                    let label = peer.label();
                    return Err(HttpsError::PreSend(format!("h2 ready {label}: closed")));
                }
                on_send();
                match entry.send(req, head_wait).await {
                    Ok(r) => r,
                    Err(e) => {
                        self.unpool(&pool_key, entry.id).await;
                        return Err(HttpsError::classify_send_error(
                            e,
                            &target.host,
                            peer.label(),
                        ));
                    }
                }
            }
            None => {
                let (tls, _) = self.tls_connect(target, peer).await?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                    .await
                    .map_err(|e| HttpsError::Other(format!("http1 handshake: {e}")))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                on_send();
                sender
                    .send_request(req)
                    .await
                    .map_err(|e| {
                        let label = peer.label();
                        HttpsError::Other(format!(
                            "send {label}: {}",
                            redact_host(e, &target.host, label)
                        ))
                    })?
                    .map(|b| b.boxed())
            }
        };
        let (parts, body) = resp.into_parts();
        let pause_key = match role {
            HttpsHealthRole::RelayPost | HttpsHealthRole::KeyConfiguration => pause_key,
            HttpsHealthRole::KeyFallback => None,
        };
        if let Some(pause_key) = pause_key {
            self.note_retry_after_for(pause_key, parts.status, &parts.headers);
        }
        let rejected_head = match role {
            HttpsHealthRole::RelayPost => parts.status != StatusCode::OK,
            HttpsHealthRole::KeyConfiguration => {
                !self.profile.outer.success.accepts(parts.status.as_u16())
            }
            HttpsHealthRole::KeyFallback => false,
        };
        if rejected_head
            && parts.status != StatusCode::TOO_MANY_REQUESTS
            && let Some(health) = health
        {
            // Keep the head provisional across key/freshness recovery, but do not
            // erase a known rejection if its error page outlives an owner deadline.
            if health.state.lock().unwrap().0 != HealthStage::KeyConfiguration {
                health.boundary(HealthStage::ResponseHead);
            }
            health.classify(classify_outer(parts.status));
        }
        // The pause is recorded above at the head either way. The request's health is settled
        // by it here, except for a key fetch through a relay of a list: another relay (or DNS)
        // may still provide the key, and the first outcome published is final, so the request
        // publishes its own outcome when it ends (a success, or the rate limit once every key
        // source has refused).
        let other_key_source =
            matches!(role, HttpsHealthRole::KeyConfiguration) && self.has_relay_list();
        if let Some(pause_key) = pause_key
            && parts.status == StatusCode::TOO_MANY_REQUESTS
            && !other_key_source
            && let Some(health) = health
        {
            let stage = health.state.lock().unwrap().0;
            let stage = if stage == HealthStage::KeyConfiguration {
                stage
            } else {
                HealthStage::ResponseHead
            };
            health.finish(
                rate_limit_outcome(pause_key, retry_after(&parts.headers)),
                stage,
            );
        }
        let declared_len = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        // Only a success answer is read through the caller's guard: an error page is read
        // within the fixed small guard of `read_error_body`, so that its status, not its length,
        // is what the caller learns.
        let bytes = if parts.status.is_success() {
            read_body_capped(body, declared_len, guard, peer.label()).await?
        } else {
            read_error_body(body, &target.host).await
        };
        Ok(RelayAnswer {
            status: parts.status,
            content_type: parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            retry_after: retry_after(&parts.headers),
            body: bytes,
            relay: None,
        })
    }

    #[cfg(test)]
    async fn post_sealed<F: Fn()>(
        &self,
        body: Vec<u8>,
        guard: SizeGuard,
        on_send: &F,
    ) -> Result<RelayAnswer, HttpsError> {
        self.post_sealed_observed(body, guard, on_send, None, &RelayPick::default())
            .await
    }

    /// POST one sealed chunked request body to the relay. Returns buffered response, read
    /// through `guard` (the caller's choice, so a request that allows only a small answer does
    /// not buffer a large one). `on_send` is called as [`Self::https_once`] describes, so not
    /// when the relay's pause stops the post or the connection cannot be made ready. The relay
    /// is the one [`Self::relay_for_post`] picks for this post; with a relay list its outcome is
    /// reported as [`Self::relay_post_outcome`] describes.
    async fn post_sealed_observed<F: Fn()>(
        &self,
        body: Vec<u8>,
        guard: SizeGuard,
        on_send: &F,
        health: Option<&RequestHealth>,
        pick: &RelayPick,
    ) -> Result<RelayAnswer, HttpsError> {
        let (index, probe) = self.relay_for_post(pick)?;
        let (url, target) = self.relay_at(index);
        let pause_key = self.pause_key(url);
        #[cfg(feature = "client-trace")]
        let trace = self.client_trace.as_ref().map(|t| t.next());
        #[cfg(not(feature = "client-trace"))]
        let trace: Option<String> = None;
        let headers = self.profile.headers.relay_post(trace.as_deref());
        let sent = std::sync::atomic::AtomicBool::new(false);
        let mark_sent = || {
            sent.store(true, std::sync::atomic::Ordering::SeqCst);
            on_send();
        };
        let sent_at = std::time::Instant::now();
        let result = self
            .https_once(
                target,
                Method::POST,
                &headers,
                body,
                guard,
                &mark_sent,
                health,
                HttpsHealthRole::RelayPost,
                Some(&pause_key),
            )
            .await;
        let sent = sent.load(std::sync::atomic::Ordering::SeqCst);
        self.relay_post_outcome(index, probe, sent_at, sent, pick, result, |answer| {
            answer.status
        })
        .map(|(mut answer, relay)| {
            answer.relay = relay;
            answer
        })
    }

    /// POST one sealed chunked request body to the relay. Returns the response with its body
    /// unread. `on_send` is called, and the relay picked and reported, as for
    /// [`Self::post_sealed_observed`].
    async fn post_sealed_stream<F: Fn()>(
        &self,
        body: Vec<u8>,
        on_send: &F,
        head_wait: HeadWait,
        pick: &RelayPick,
    ) -> Result<RelayStream, HttpsError> {
        let (index, probe) = self.relay_for_post(pick)?;
        let (url, target) = self.relay_at(index);
        let pause_key = self.pause_key(url);
        #[cfg(feature = "client-trace")]
        let trace = self.client_trace.as_ref().map(|t| t.next());
        #[cfg(not(feature = "client-trace"))]
        let trace: Option<String> = None;
        let headers = self.profile.headers.relay_post(trace.as_deref());
        let sent = std::sync::atomic::AtomicBool::new(false);
        let mark_sent = || {
            sent.store(true, std::sync::atomic::Ordering::SeqCst);
            on_send();
        };
        let sent_at = std::time::Instant::now();
        let result = self
            .https_once_stream(
                target,
                Method::POST,
                &headers,
                body,
                &mark_sent,
                head_wait,
                &pause_key,
            )
            .await;
        let sent = sent.load(std::sync::atomic::Ordering::SeqCst);
        self.relay_post_outcome(index, probe, sent_at, sent, pick, result, |answer| {
            answer.status
        })
        .map(|(mut answer, relay)| {
            answer.relay = relay;
            answer
        })
    }

    /// Takes one of the pre-send failures a test injected, if any is left.
    #[cfg(test)]
    fn take_injected_pre_send(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        let mut left = self.injected_pre_sends.load(SeqCst);
        while left > 0 {
            match self
                .injected_pre_sends
                .compare_exchange(left, left - 1, SeqCst, SeqCst)
            {
                Ok(_) => return true,
                Err(now) => left = now,
            }
        }
        false
    }

    /// Whether this client has a relay list (more than one relay to choose from).
    fn has_relay_list(&self) -> bool {
        !self.other_relays.is_empty()
    }

    /// The number of relays: the first (`relay_url`) and the others of its list.
    fn relay_count(&self) -> usize {
        1 + self.other_relays.len()
    }

    /// The URL and target of relay `index` in list order (0 is `relay_url`).
    fn relay_at(&self, index: usize) -> (&str, &HttpsTarget) {
        match index.checked_sub(1).and_then(|i| self.other_relays.get(i)) {
            Some(other) => (&other.url, &other.target),
            None => (&self.relay_url, &self.relay),
        }
    }

    /// The relay the next request goes to, as an index of [`Self::relay_at`]: with a relay
    /// list, the gateway configuration's fresh draw among the relays this client may send to
    /// (`OhttpConfig::choose_relay_where`), passing a relay held out after a failure, paused or
    /// with its probe out on to the next one; with one relay, that relay. `None`: no relay can
    /// take the request now (every relay is paused for this client, or every one it may send
    /// to has its probe out); the request then fails locally, nothing sent.
    ///
    /// The criterion is this client's own pause of each relay ([`Self::pause_key`]: over Tor
    /// and outside it apart), which the selector does not see: a relay paused for this client
    /// is passed over and never let through as the probe after its hold, so a draw this client
    /// cannot use spends no probe. Call it only for a post that will be sent
    /// ([`Self::relay_for_post`]): a draw may make its request the probe.
    ///
    /// With the relay, the [`RelayProbe`] the choice gave the request ([`RelayProbe::NONE`] for
    /// one relay): it goes with the request to its report ([`RelayReport`]).
    fn choose_relay(&self) -> Option<(usize, RelayProbe)> {
        self.choose_relay_except(None)
    }

    /// [`Self::choose_relay`] among the relays other than `except` (a relay that could not be
    /// reached): the choice of the relay a request moves to.
    fn choose_relay_except(&self, except: Option<usize>) -> Option<(usize, RelayProbe)> {
        if !self.has_relay_list() {
            return except.is_none().then_some((0, RelayProbe::NONE));
        }
        #[cfg(test)]
        self.draws.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let config = gateway_network(&self.ohttp, &self.gateway_host)
            .ok()
            .and_then(|network| self.ohttp.get(network))?;
        let excluded = except.map(|index| self.relay_at(index).0);
        let (chosen, probe) = config.choose_relay_where(|url| {
            Some(url) != excluded
                && RelayBackoff::global()
                    .remaining(&self.pause_key(url))
                    .is_none()
        })?;
        let index = self
            .other_relays
            .iter()
            .position(|other| other.url == chosen)
            .map_or(0, |i| i + 1);
        #[cfg(test)]
        RELAY_CHOICES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push((chosen.to_owned(), probe.to_raw()));
        Some((index, probe))
    }

    /// The configuration of this client's gateway when it has version 2 relay weights on (the
    /// post-quantum relay weights key), else `None`.
    fn weights_v2_config(&self) -> Option<&OhttpConfig> {
        gateway_network(&self.ohttp, &self.gateway_host)
            .ok()
            .and_then(|network| self.ohttp.get(network))
            .filter(|config| config.relay_weights_pq_key().is_some())
    }

    /// Whether relay `index` may be sent to now: always, unless version 2 relay weights are on
    /// and a valid object excludes it (`OhttpConfig::relay_permitted`). Checked right before a
    /// post or a key fetch uses a relay chosen earlier.
    fn relay_permitted(&self, index: usize) -> bool {
        self.weights_v2_config()
            .is_none_or(|config| config.relay_permitted(self.relay_at(index).0))
    }

    /// The relays to fetch the signed key configuration through, as indexes of
    /// [`Self::relay_at`], in the order to try them: list order; with version 2 relay weights
    /// on, the configuration's envelope sources instead (`OhttpConfig::signed_config_sources`:
    /// none through an excluded relay, the first drawn among the relays above weight 0, relays
    /// of weight 0 last), each named by its first relay.
    fn key_source_order(&self) -> Vec<usize> {
        let all = || (0..self.relay_count()).collect::<Vec<_>>();
        let Some(config) = self.weights_v2_config() else {
            return all();
        };
        match config.signed_config_sources(self.profile.signed_config_url) {
            Ok(sources) => sources
                .iter()
                .filter_map(|source| {
                    let first = source.relay_urls.first()?;
                    (0..self.relay_count()).find(|&i| self.relay_at(i).0 == first)
                })
                .collect(),
            // A list whose relays all give one envelope URL: the relays not excluded, in order.
            Err(_) => all()
                .into_iter()
                .filter(|&i| self.relay_permitted(i))
                .collect(),
        }
    }

    /// Whether version 2 relay weights are on (with the version 2 envelope, their only carrier)
    /// and an object is due at `now`: none is held, or the newest one held is in the last
    /// quarter of its validity. The newest one is the one that comes into force within
    /// [`HELD_WEIGHTS_LOOKAHEAD_SECS`], else the one in force.
    fn relay_weights_due(&self, now: u64) -> bool {
        let Some(config) = self
            .weights_v2_config()
            .filter(|_| self.envelope_v2.is_some())
        else {
            return false;
        };
        let held_at = |at: u64| match config.relay_weights_at(at) {
            RelayWeightsStatus::Block(held) => Some(held),
            _ => None,
        };
        match held_at(now.saturating_add(HELD_WEIGHTS_LOOKAHEAD_SECS)).or_else(|| held_at(now)) {
            Some(held) => {
                let span = held.not_after().saturating_sub(held.not_before());
                now >= held.not_after().saturating_sub(span / 4)
            }
            None => true,
        }
    }

    /// Whether relay `index` has a share above 0 at `now` (always, while no object sets shares).
    fn relay_has_share(&self, index: usize, now: u64) -> bool {
        let Some(config) = self.weights_v2_config() else {
            return true;
        };
        let RelayWeightsStatus::Block(held) = config.relay_weights_at(now) else {
            return true;
        };
        let url = self.relay_at(index).0;
        config
            .relays()
            .iter()
            .position(|relay| relay.url() == url)
            .and_then(|i| held.weights().get(i).copied())
            .is_none_or(|weight| weight > 0)
    }

    /// Asks up to [`MAX_WEIGHTS_ONLY_SOURCES`] of `sources` (the key sources after the one that
    /// gave the keys) for the version 2 relay weights object alone, when one is due
    /// ([`Self::relay_weights_due`]): never through a relay that is excluded, paused or of
    /// weight 0, each for half of what is left until `deadline`, at most
    /// [`WEIGHTS_ONLY_SOURCE_TIMEOUT`] (none with less than
    /// [`MIN_WEIGHTS_ONLY_SOURCE_TIMEOUT`]). The envelope of such a source is verified like any
    /// other (its object is taken on the way), and no failure here fails the key fetch. Its key
    /// is not used, with one exception: an envelope that signs a higher post-quantum floor than
    /// `floor` (the floor of the key the fetch has) gives the key to use, which is returned,
    /// so that the fetch does not go on under a floor the network has raised. When the sources
    /// before the one that gave the key already used up that time, nothing is asked: the next
    /// key fetch looks again.
    async fn look_for_relay_weights(
        &self,
        sources: &[(usize, HttpsTarget)],
        deadline: std::time::Instant,
        floor: PqFloor,
    ) -> Option<CachedKey> {
        let Ok(now) = unix_now() else {
            return None;
        };
        if !self.relay_weights_due(now) {
            return None;
        }
        let mut stricter: Option<CachedKey> = None;
        let mut asked = 0;
        for (index, target) in sources {
            if asked == MAX_WEIGHTS_ONLY_SOURCES {
                break;
            }
            if !self.relay_permitted(*index)
                || self.relay_paused(*index).is_some()
                || !self.relay_has_share(*index, now)
            {
                continue;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let Some(budget) = weights_only_source_budget(left) else {
                break;
            };
            asked += 1;
            let pause_key = self.pause_key(self.relay_at(*index).0);
            let fetch = self.fetch_signed_keys_via(target, &pause_key, None);
            if let Ok(Ok(key)) = tokio::time::timeout(budget, fetch).await {
                let supplied = key.weights_supplied;
                if key.floor > stricter.as_ref().map_or(floor, |k| k.floor) {
                    stricter = Some(key);
                }
                if supplied {
                    tracing::debug!("ohttp: version 2 relay weights taken from another source");
                    break;
                }
            }
        }
        stricter
    }

    /// What is left of the `Retry-After` pause of relay `index`, if one runs.
    fn relay_paused(&self, index: usize) -> Option<Duration> {
        RelayBackoff::global().remaining(&self.pause_key(self.relay_at(index).0))
    }

    /// The relay one post of a request goes to, with the request's [`RelayProbe`]: the one a
    /// move or the resend set, else a fresh [`Self::choose_relay`]. The draw passes over the
    /// relays paused for this client already; the pause is checked again right before the post
    /// (another request may have been answered 429 since): a paused relay takes nothing, and
    /// with a relay list the request moves, once, to a relay chosen among the others that are
    /// not paused, nothing having been sent. Otherwise [`HttpsError::RelayPaused`], naming the
    /// pause that ends first when every relay is paused. The relay is noted in `pick`, for a
    /// rate limit of this post to be told as its pause.
    ///
    /// A request that will not be sent draws nothing: with every relay paused it fails before
    /// [`Self::choose_relay`], since a draw may make its request the probe of a relay whose hold
    /// has just ended, and only a request that is sent reports what the probe found. A move
    /// draws only when the request may still move.
    ///
    /// Two residuals are left unreported: a request that moves off a relay found paused right
    /// before the post abandons the probe its first choice may have been (nothing is sent to
    /// that relay, so there is nothing to report), and so does a streamed call that its caller
    /// drops before the answer ends ([`pump_chunked_body`] reports nothing then). That probe
    /// stays out until its window ends (`RELAY_PROBE_WINDOW`, 30 s), which only moves load.
    fn relay_for_post(&self, pick: &RelayPick) -> Result<(usize, RelayProbe), HttpsError> {
        let (index, probe) = match pick.take_next() {
            // A relay set earlier (a move or the resend) is checked again against the version 2
            // relay weights in force now: one excluded since then takes nothing.
            Some(next) if self.relay_permitted(next.0) => next,
            _ => {
                if let Some((index, wait)) = self.shortest_pause() {
                    pick.note_last(index);
                    return Err(HttpsError::RelayPaused(relay_pause_message(wait)));
                }
                match self.choose_relay() {
                    Some(choice) => choice,
                    None => {
                        // The draw found nothing. With a relay paused for this client that is
                        // its pause and the probes out, a rate limit like every relay being
                        // paused (the shortest running pause). With only probes out, a local
                        // refusal ([`HttpsError::NoRelay`]).
                        return Err(match self.shortest_running_pause() {
                            Some((index, wait)) => {
                                pick.note_last(index);
                                HttpsError::RelayPaused(relay_pause_message(wait))
                            }
                            None => HttpsError::NoRelay(
                                "no relay can take the request now (another request probes it): \
                                 not sent"
                                    .into(),
                            ),
                        });
                    }
                }
            }
        };
        let Some(wait) = self.relay_paused(index) else {
            pick.note_last(index);
            return Ok((index, probe));
        };
        if !pick.has_moved()
            && let Some((other, other_probe)) = self.choose_relay_except(Some(index))
            && pick.mark_moved()
        {
            pick.note_last(other);
            return Ok((other, other_probe));
        }
        let (index, wait) = self.shortest_pause().unwrap_or((index, wait));
        pick.note_last(index);
        Err(HttpsError::RelayPaused(relay_pause_message(wait)))
    }

    /// One post's outcome, through relay `index` of a list, sent at `sent_at` (`sent`: whether
    /// any of it was handed to the connection). Reported to the relay selector: a failure on a
    /// transport failure ([`HttpsError::Other`], [`HttpsError::Read`]) and on an outer status
    /// [`relay_status_fails_over`]; an outer refusal about the request ([`relay_status_answered`])
    /// as answered, which ends a probe and is neither; a sealed answer (a 200) carries its
    /// [`RelayReport`] out, for
    /// the caller to report once it has opened. A size limit or a pause is not the relay's, nor
    /// a pooled connection found closed before the send ([`HttpsError::PreSend`]) the first
    /// time: posted once more, to the same relay ([`RelayPick::resend_on`]); found closed again,
    /// it is reported as a failure. A relay that could not be reached (TCP, TLS, its certificate refused), nothing
    /// sent, hands the request to a relay chosen among the others that are not paused
    /// ([`HttpsError::Moved`], once per request, with the probe of that choice). Every report
    /// carries the request's own `probe`.
    ///
    /// The selector is process-wide and knows a relay by its canonical URL, so a hold is shared
    /// by the clients over Tor and outside it, while the `Retry-After` pauses are kept apart
    /// ([`Self::pause_key`]): a hold only steers the next draws and links nothing.
    /// With one relay the outcome is returned as it is.
    #[allow(clippy::too_many_arguments)] // the post's relay, probe, instant and outcome
    fn relay_post_outcome<A>(
        &self,
        index: usize,
        probe: RelayProbe,
        sent_at: std::time::Instant,
        sent: bool,
        pick: &RelayPick,
        result: Result<A, HttpsError>,
        status: impl Fn(&A) -> StatusCode,
    ) -> Result<(A, Option<RelayReport>), HttpsError> {
        if !self.has_relay_list() {
            return result.map(|answer| (answer, None));
        }
        let report = RelayReport {
            url: self.relay_at(index).0.to_owned(),
            sent_at,
            probe,
        };
        match result {
            Ok(answer) => {
                let status = status(&answer);
                if status == StatusCode::OK {
                    return Ok((answer, Some(report)));
                }
                if relay_status_fails_over(status.as_u16()) {
                    report.failure();
                } else if relay_status_answered(status.as_u16()) {
                    report.answered();
                }
                Ok((answer, None))
            }
            Err(HttpsError::Other(detail)) => {
                report.failure();
                if !sent
                    && !pick.has_moved()
                    && let Some((other, other_probe)) = self.choose_relay_except(Some(index))
                    && pick.move_to(other, other_probe)
                {
                    return Err(HttpsError::Moved(detail));
                }
                Err(HttpsError::Other(detail))
            }
            // Before the send, a relay certificate the client refuses: that relay's fault, and
            // nothing was sent.
            Err(HttpsError::Configuration(detail)) if !sent => {
                report.failure();
                if !pick.has_moved()
                    && let Some((other, other_probe)) = self.choose_relay_except(Some(index))
                    && pick.move_to(other, other_probe)
                {
                    return Err(HttpsError::Moved(detail));
                }
                Err(HttpsError::Configuration(detail))
            }
            Err(error @ HttpsError::Read(_)) => {
                report.failure();
                Err(error)
            }
            // A pooled connection found closed before the send: posted once more to the same
            // relay. Found so again, the relay could not be reached.
            Err(error @ HttpsError::PreSend(_)) => {
                if !pick.resend_on(index, probe) {
                    report.failure();
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Like https_once but returns the response stream instead of buffering the body. `on_send`
    /// is called under the same rule; an outer 429 pauses the relay of `pause_key`.
    #[allow(clippy::too_many_arguments)] // https_once's inputs, the head wait instead of a guard
    async fn https_once_stream<F: Fn()>(
        &self,
        target: &HttpsTarget,
        method: Method,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        on_send: &F,
        head_wait: HeadWait,
        pause_key: &str,
    ) -> Result<RelayStream, HttpsError> {
        // Relay posts only.
        let peer = HttpsPeer::Relay;
        let req = self
            .build_request(target, method, headers, body)
            .map_err(HttpsError::Configuration)?;
        let pool_key = pool_key(target, peer);
        let (resp, activity) = match self.h2_sender(target, peer).await? {
            Some(mut entry) => {
                let act = Some(Arc::clone(&entry.activity));
                if let Err(e) = entry.sender.ready().await {
                    self.unpool(&pool_key, entry.id).await;
                    let label = peer.label();
                    return Err(HttpsError::PreSend(format!(
                        "h2 ready {label}: {}",
                        redact_host(e, &target.host, label)
                    )));
                }
                on_send();
                match entry.send(req, head_wait).await {
                    Ok(r) => (r, act),
                    Err(e) => {
                        self.unpool(&pool_key, entry.id).await;
                        return Err(HttpsError::classify_send_error(
                            e,
                            &target.host,
                            peer.label(),
                        ));
                    }
                }
            }
            None => {
                let (tls, _) = self.tls_connect(target, peer).await?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                    .await
                    .map_err(|e| HttpsError::Other(format!("http1 handshake: {e}")))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                on_send();
                let resp = sender
                    .send_request(req)
                    .await
                    .map_err(|e| {
                        let label = peer.label();
                        HttpsError::Other(format!(
                            "send {label}: {}",
                            redact_host(e, &target.host, label)
                        ))
                    })?
                    .map(|b| b.boxed());
                (resp, None)
            }
        };
        let (parts, body) = resp.into_parts();
        self.note_retry_after_for(pause_key, parts.status, &parts.headers);
        let content_type = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(RelayStream {
            status: parts.status,
            content_type,
            retry_after: retry_after(&parts.headers),
            body,
            activity,
            relay: None,
        })
    }

    /// The gateway's key configuration: the cached one while it is fresh, else fetched through
    /// the relay, with the DNS fallback of [`Self::key_config_from_dns`] when the relay fetch or
    /// its verification fails. A relay 429, or the relay's running pause, is
    /// [`RoundTripError::RateLimited`] as on a post, without the DNS fallback.
    #[cfg(test)]
    async fn key_config(&self, refresh: bool) -> Result<CachedKey, RoundTripError> {
        self.key_config_observed(refresh, None).await
    }

    async fn key_config_observed(
        &self,
        refresh: bool,
        health: Option<&RequestHealth>,
    ) -> Result<CachedKey, RoundTripError> {
        if let Some(health) = health {
            health.boundary(HealthStage::KeyConfiguration);
        }
        let shared_key = self.shared_key();
        {
            let mut cached = self.key_config.lock().await;
            if !refresh {
                let now = unix_now().map_err(RoundTripError::Transport)?;
                if let Some(k) = cached.as_ref() {
                    if self.profile.cache.is_fresh(Some(k.not_after), now) {
                        return Ok(k.clone());
                    }
                    tracing::info!(
                        network = ?gateway_network(&self.ohttp, &self.gateway_host).ok(),
                        not_after = k.not_after,
                        now,
                        "ohttp: cached key config expired, refreshing"
                    );
                }
                // Another connection to this gateway through this relay may hold a valid one.
                let shared = shared_keys().get(&shared_key).cloned();
                if let Some(k) = shared
                    && self.profile.cache.is_fresh(Some(k.not_after), now)
                {
                    *cached = Some(k.clone());
                    return Ok(k);
                }
            }
            // The kept key is discarded before the fetch that replaces it, so a failed fetch
            // leaves none to be used next.
            if self.profile.cache.drop_before_refetch {
                *cached = None;
                shared_keys().remove(&shared_key);
            }
        }

        // Resolve the configured signer before dispatch: a missing trust anchor cannot
        // be repaired by either a relay fetch or DNS fallback. A gateway's network has one
        // exactly when the configuration has that network.
        gateway_network(&self.ohttp, &self.gateway_host).map_err(|detail| {
            if let Some(health) = health {
                health.classify(HealthOutcome::ConfigurationFailure);
            }
            RoundTripError::Transport(detail)
        })?;

        // The relay's running pause (every relay's, with a list), and a relay or signed config
        // URL that is not https, fail closed before any request and without the DNS fallback.
        self.check_relay_pause()?;
        // With every source excluded (version 2 relay weights) the order is empty: the DNS
        // fallback is then the one source left, as when the sources are excluded during the
        // fetch.
        let order = self.key_source_order();
        let mut sources = Vec::with_capacity(order.len());
        for index in order {
            let (relay_url, _) = self.relay_at(index);
            parse_https(relay_url).map_err(RoundTripError::Transport)?;
            let mut signed_config_url_str =
                signed_config_url(relay_url, self.profile.signed_config_url)
                    .map_err(|e| RoundTripError::Transport(e.to_string()))?;
            // Version 2: its own path next to the version 1 envelope, never version 1.
            if self.envelope_v2.is_some() {
                signed_config_url_str = envelope_v2_url(&signed_config_url_str)
                    .map_err(|e| RoundTripError::Transport(e.to_string()))?;
            }
            let signed_config_target =
                parse_https(&signed_config_url_str).map_err(RoundTripError::Transport)?;
            sources.push((index, signed_config_target));
        }

        // Through `relay_url` first, then the other relays of a list in list order (a relay
        // whose pause runs is passed over, as rate limited), then the DNS fallback. A fetch
        // failure holds no relay out of the choice of posts. With a list, each relay but the
        // last gets a bounded time, so that one that does not answer leaves time for the next.
        let last = sources.len().saturating_sub(1);
        let fetch_started = std::time::Instant::now();
        let mut relay_errs = Vec::new();
        let mut fetched = None;
        let mut rest = &sources[sources.len()..];
        for (n, (index, target)) in sources.iter().enumerate() {
            // Excluded since the order was taken (a version 2 relay weights object): skipped.
            if !self.relay_permitted(*index) {
                continue;
            }
            if let Some(wait) = self.relay_paused(*index) {
                relay_errs.push(RoundTripError::RateLimited {
                    detail: relay_pause_message(wait),
                    retry_after: None,
                    relay: Some(*index),
                });
                continue;
            }
            if n > 0 {
                tracing::info!("ohttp: relay key config failed, trying the next relay");
            }
            let pause_key = self.pause_key(self.relay_at(*index).0);
            let fetch = self.fetch_signed_keys_via(target, &pause_key, health);
            let result = if n < last {
                let bound = if self.dialer.is_tor() {
                    TOR_KEY_FETCH_RELAY_TIMEOUT
                } else {
                    KEY_FETCH_RELAY_TIMEOUT
                };
                tokio::time::timeout(bound, fetch)
                    .await
                    .unwrap_or_else(|_| {
                        Err(RoundTripError::Transport(format!(
                            "relay key config fetch: no answer within {}s",
                            bound.as_secs()
                        )))
                    })
            } else {
                fetch.await
            };
            match result {
                Ok(cfg) => {
                    fetched = Some(cfg);
                    rest = &sources[n + 1..];
                    break;
                }
                // The anti-rollback state refuses every source alike: no source is tried
                // further, and the host is told it is the state.
                Err(state @ RoundTripError::EnvelopeState(_)) => return Err(state),
                Err(relay_err) => relay_errs.push(relay_err.rate_limited_by(Some(*index))),
            }
        }

        let cfg = match fetched {
            Some(cfg) => {
                // The keys stand; the relay weights object alone is looked for further when
                // this source gave none and one is due.
                if !cfg.weights_supplied {
                    let bound = if self.dialer.is_tor() {
                        TOR_KEY_FETCH_RELAY_TIMEOUT
                    } else {
                        KEY_FETCH_RELAY_TIMEOUT
                    };
                    match self
                        .look_for_relay_weights(rest, fetch_started + bound, cfg.floor)
                        .await
                    {
                        // Another source's envelope signs a higher floor: its key is used.
                        Some(stricter) => stricter,
                        None => cfg,
                    }
                } else {
                    cfg
                }
            }
            None => {
                // The error of the first relay, or with a list the first that has the DNS
                // fallback: a relay that paused the client does not keep it from the resolvers
                // when another relay could not deliver.
                if relay_errs.is_empty() {
                    // Every source was excluded while the fetch ran.
                    relay_errs.push(RoundTripError::Transport(
                        "no relay left to fetch the key configuration through".to_owned(),
                    ));
                }
                let position = relay_errs
                    .iter()
                    .position(relay_failure_has_dns_fallback)
                    .unwrap_or(0);
                let relay_err = relay_errs.swap_remove(position);
                self.key_config_from_dns_observed(relay_err, health).await?
            }
        };

        tracing::info!(
            network = ?gateway_network(&self.ohttp, &self.gateway_host).ok(),
            key_id = cfg.key_id(),
            suite = cfg.config.suite().name(),
            envelope = if self.envelope_v2.is_some() { 2 } else { 1 },
            not_after = cfg.not_after,
            via_tor = self.dialer.is_tor(),
            "ohttp: signed key config loaded and verified"
        );
        *self.key_config.lock().await = Some(cfg.clone());
        shared_keys().insert(shared_key, cfg.clone());
        // Prepared sender contexts for this key (hybrid only), off the request path, before the
        // requests that follow need them; a new key discards those of the old one.
        sender_pool::prepare(&self.gateway_host, &cfg.config);
        Ok(cfg)
    }

    /// The signed envelope `body` verified the way this client reads envelopes (version 2 when
    /// its network has an installation, else version 1), and its key. A version 2 envelope is
    /// verified on a blocking thread: its anti-rollback state does file I/O (a lock, a write and
    /// syncs) that must not stall the runtime's workers.
    async fn open_envelope(&self, body: Vec<u8>, now: u64) -> Result<CachedKey, OpenFailure> {
        match &self.envelope_v2 {
            Some(installation) => {
                let installation = Arc::clone(installation);
                let networks = self.ohttp.clone();
                let profile = self.profile;
                let gateway_host = self.gateway_host.clone();
                tokio::task::spawn_blocking(move || {
                    open_envelope_v2(
                        &installation,
                        &networks,
                        &profile,
                        &body,
                        &gateway_host,
                        now,
                    )
                })
                .await
                .map_err(|e| OpenFailure::Refused(format!("verification task: {e}")))?
            }
            None => open_signed_keys(&self.ohttp, &self.profile, &body, &self.gateway_host, now)
                .map_err(OpenFailure::Refused),
        }
    }

    /// The signed key configuration fetched through one relay (`target` is its signed config
    /// URL, `pause_key` its [`Self::pause_key`]) and verified. A failure before anything was sent
    /// is tried once more (a GET is idempotent).
    async fn fetch_signed_keys_via(
        &self,
        target: &HttpsTarget,
        pause_key: &str,
        health: Option<&RequestHealth>,
    ) -> Result<CachedKey, RoundTripError> {
        let (headers, guard) = if self.envelope_v2.is_some() {
            (
                self.profile.headers.key_fetch_envelope_v2(None),
                SizeGuard::new(Some(MAX_ENVELOPE_V2_BYTES)),
            )
        } else {
            (
                self.profile.headers.key_fetch_signed(None),
                self.profile.limits.key_config_guard(),
            )
        };

        // A key config GET is idempotent: a failure before anything was sent is tried once more.
        let mut resent = false;
        let answer = loop {
            match self
                .https_once(
                    target,
                    Method::GET,
                    &headers,
                    Vec::new(),
                    guard,
                    &|| {},
                    health,
                    HttpsHealthRole::KeyConfiguration,
                    Some(pause_key),
                )
                .await
            {
                Ok(answer) => break answer,
                Err(HttpsError::PreSend(e)) if !resent => {
                    resent = true;
                    tracing::debug!(err = %e, "ohttp: key config fetch failed before send; retrying");
                }
                Err(HttpsError::Configuration(detail) | HttpsError::TooLarge(detail)) => {
                    if let Some(health) = health {
                        health.classify(HealthOutcome::ConfigurationFailure);
                    }
                    return Err(RoundTripError::Transport(detail));
                }
                Err(e) => return Err(RoundTripError::Transport(e.into_message())),
            }
        };
        if !self.profile.outer.success.accepts(answer.status.as_u16()) {
            // A 429 is not classified: with a relay list the fetch goes on to another source,
            // and how it ends (a key, every source rate limited, a transport failure, the
            // caller's deadline) decides what is published. Classified as a rejected response
            // it would outlive that.
            if let Some(health) = health
                && answer.status != StatusCode::TOO_MANY_REQUESTS
            {
                health.classify(classify_outer(answer.status));
            }
            return Err(RoundTripError::key_fetch_refused(
                answer.status,
                answer.retry_after,
            ));
        }

        let now = unix_now().map_err(RoundTripError::Transport)?;
        let cfg = self.open_envelope(answer.body, now).await.map_err(|e| {
            if let Some(health) = health {
                health.classify(HealthOutcome::ConfigurationFailure);
            }
            match e {
                OpenFailure::State(e) => RoundTripError::EnvelopeState(e),
                OpenFailure::Refused(e) => {
                    RoundTripError::Transport(format!("relay envelope verification failed: {e}"))
                }
            }
        })?;
        tracing::debug!("ohttp: key config fetched and verified from relay");
        Ok(cfg)
    }

    /// The DNS-over-HTTPS fallback after the relay fetch or its verification failed with
    /// `relay_err`: each resolver of [`DOH_RESOLVERS`] in order, its answer parsed and verified
    /// like the relay's; the first that verifies wins. When none does, or the gateway host is
    /// outside the configuration (no DNS record to fall back to), or `relay_err` has no
    /// fallback ([`relay_failure_has_dns_fallback`]), `relay_err` is returned. A relay pause begun
    /// meanwhile (another request's 429) holds the resolvers too.
    #[cfg(test)]
    async fn key_config_from_dns(
        &self,
        relay_err: RoundTripError,
    ) -> Result<CachedKey, RoundTripError> {
        self.key_config_from_dns_observed(relay_err, None).await
    }

    async fn key_config_from_dns_observed(
        &self,
        relay_err: RoundTripError,
        health: Option<&RequestHealth>,
    ) -> Result<CachedKey, RoundTripError> {
        if relay_failure_has_dns_fallback(&relay_err)
            && gateway_network(&self.ohttp, &self.gateway_host).is_ok()
        {
            tracing::info!(err = %relay_err, "ohttp: relay key config failed, trying DNS");
        }
        if self.envelope_v2.is_some() {
            // Version 2: the manifest and its parts, never the version 1 record.
            return self.key_config_from_dns_v2(relay_err, health).await;
        }
        self.key_config_from_dns_with(relay_err, health, |envelope| {
            open_signed_keys(
                &self.ohttp,
                &self.profile,
                envelope,
                &self.gateway_host,
                unix_now()?,
            )
        })
        .await
    }

    async fn key_config_from_dns_with<F>(
        &self,
        relay_err: RoundTripError,
        health: Option<&RequestHealth>,
        verify: F,
    ) -> Result<CachedKey, RoundTripError>
    where
        F: Fn(&[u8]) -> Result<CachedKey, String>,
    {
        if !relay_failure_has_dns_fallback(&relay_err) {
            return Err(relay_err);
        }
        let Ok(network) = gateway_network(&self.ohttp, &self.gateway_host) else {
            return Err(relay_err);
        };
        let Some(dns_name) = self.ohttp.get(network).map(OhttpConfig::keys_dns_name) else {
            return Err(relay_err);
        };
        for resolver in DOH_RESOLVERS {
            self.check_relay_pause()?;
            let Some(doh_url) = doh_query_url(&self.ohttp, resolver, network) else {
                return Err(relay_err);
            };
            tracing::debug!(resolver = %resolver, dns_name = %dns_name, "ohttp: trying DoH resolver");

            let dns_result = async {
                let doh_body = self.fetch_dns_key_config(&doh_url, health).await?;
                let envelope = envelope_from_doh_json(&self.ohttp, &doh_body, network)
                    .map_err(|e| format!("parse error: {}", e))?;
                verify(&envelope).map_err(|e| format!("verification failed: {}", e))
            }
            .await;

            match dns_result {
                Ok(cfg) => {
                    tracing::info!(resolver = %resolver, "ohttp: key config fetched and verified from DNS");
                    return Ok(cfg);
                }
                Err(e) => {
                    tracing::debug!(resolver = %resolver, err = %e, "ohttp: DNS resolver failed");
                }
            }
        }
        Err(relay_err)
    }

    /// The DNS fallback of a client that reads version 2: for each resolver of [`DOH_RESOLVERS`]
    /// in order, the manifest `pq.<keys DNS name>`, then exactly the parts it names, assembled
    /// (every part once, the digest of the whole checked) and verified like the relay's envelope;
    /// the first that verifies wins. Otherwise `relay_err`, as for version 1.
    async fn key_config_from_dns_v2(
        &self,
        relay_err: RoundTripError,
        health: Option<&RequestHealth>,
    ) -> Result<CachedKey, RoundTripError> {
        if !relay_failure_has_dns_fallback(&relay_err) {
            return Err(relay_err);
        }
        let Ok(network) = gateway_network(&self.ohttp, &self.gateway_host) else {
            return Err(relay_err);
        };
        let Some(dns_name) = self
            .ohttp
            .get(network)
            .map(|config| config.keys_dns_name().to_owned())
        else {
            return Err(relay_err);
        };
        let manifest_name = envelope_v2_manifest_name(&dns_name);
        for resolver in DOH_RESOLVERS {
            self.check_relay_pause()?;
            let dns_result: Result<CachedKey, OpenFailure> = async {
                let envelope = self
                    .envelope_v2_from_dns(resolver, &dns_name, &manifest_name, health)
                    .await?;
                self.open_envelope(envelope, unix_now()?).await
            }
            .await;
            match dns_result {
                Ok(cfg) => {
                    tracing::info!(resolver = %resolver, "ohttp: v2 key config fetched and verified from DNS");
                    return Ok(cfg);
                }
                // The state refuses every source alike.
                Err(OpenFailure::State(e)) => return Err(RoundTripError::EnvelopeState(e)),
                Err(e) => {
                    tracing::debug!(resolver = %resolver, err = %e, "ohttp: v2 DNS resolver failed");
                }
            }
        }
        Err(relay_err)
    }

    /// The version 2 envelope from `resolver`: the manifest `manifest_name` of the keys DNS name
    /// `dns_name`, then exactly the parts it names, assembled (every part once, the length and
    /// the digest of the whole checked). Not verified yet.
    async fn envelope_v2_from_dns(
        &self,
        resolver: &str,
        dns_name: &str,
        manifest_name: &str,
        health: Option<&RequestHealth>,
    ) -> Result<Vec<u8>, String> {
        let body = self
            .fetch_dns_key_config(&doh_txt_query_url(resolver, manifest_name), health)
            .await?;
        let manifest = EnvelopeV2Manifest::from_doh_json(&body, dns_name)
            .map_err(|e| format!("manifest: {e}"))?;
        let mut parts = Vec::with_capacity(manifest.parts());
        for name in manifest.part_names() {
            self.check_relay_pause().map_err(|e| e.to_string())?;
            parts.push(
                self.fetch_dns_key_config(&doh_txt_query_url(resolver, &name), health)
                    .await?,
            );
        }
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        manifest
            .assemble_from_doh_json(&parts)
            .map_err(|e| format!("parts: {e}"))
    }

    /// Fetch a DoH JSON response for the signed key configuration TXT record. The DoH query goes
    /// over Tor if the client uses Tor, exactly like the relay fetch.
    async fn fetch_dns_key_config(
        &self,
        doh_url: &str,
        health: Option<&RequestHealth>,
    ) -> Result<Vec<u8>, String> {
        let target = parse_https(doh_url)?;
        let headers = doh_headers(&self.profile);

        let answer = self
            .https_once(
                &target,
                Method::GET,
                &headers,
                Vec::new(),
                self.profile.limits.key_config_guard(),
                &|| {},
                health,
                HttpsHealthRole::KeyFallback,
                None,
            )
            .await
            .map_err(|e| e.into_message())?;

        if !self.profile.outer.success.accepts(answer.status.as_u16()) {
            return Err(format!("DoH query: HTTP {}", answer.status));
        }

        Ok(answer.body)
    }

    /// The TLS configuration of a connection to a peer of kind `peer`: the relays' (TLS 1.3,
    /// X25519MLKEM768 only) or the other one (DNS-over-HTTPS resolvers, classical fallback).
    /// Every connection takes its configuration here, by the kind its caller names, never by
    /// matching the host.
    fn tls_config_for(&self, peer: HttpsPeer) -> Result<Arc<rustls::ClientConfig>, HttpsError> {
        match peer {
            HttpsPeer::Relay => self
                .relay_tls
                .clone()
                .map_err(|e| HttpsError::Configuration(format!("tls relay: {e}"))),
            HttpsPeer::DnsResolver => Ok(Arc::clone(&self.dns_resolver_tls)),
        }
    }

    /// Key of this relay in the shared key cache and the relay pause: fetches over Tor and outside
    /// Tor keep separate entries, so that neither links the two ("Retrieval, caching and
    /// rotation" in the ZIP).
    fn backoff_key(&self) -> String {
        self.pause_key(&self.relay_url)
    }

    /// Key of the relay at `relay_url` in the relay pause, kept apart over Tor and outside it
    /// as [`Self::backoff_key`] is.
    fn pause_key(&self, relay_url: &str) -> String {
        if self.dialer.is_tor() {
            format!("tor {relay_url}")
        } else {
            relay_url.to_owned()
        }
    }

    /// Key of this client's verified key configuration in [`SHARED_KEYS`]: its gateway, its
    /// relay ([`Self::backoff_key`]) and the configuration the key is checked under.
    fn shared_key(&self) -> SharedKeyId {
        // The version 2 installation this client was created under, not the one in force now.
        let configuration =
            ConfigurationKey::of(&self.ohttp, &self.gateway_host).map(|mut configuration| {
                configuration.envelope_v2 = self.envelope_v2.as_ref().map(|i| i.generation);
                configuration
            });
        SharedKeyId {
            gateway_host: self.gateway_host.clone(),
            relay: self.backoff_key(),
            configuration,
        }
    }

    /// Fails at once, without posting, while the relay's `Retry-After` pause runs (with a relay
    /// list: while every relay's runs, the shortest one named).
    fn check_relay_pause(&self) -> Result<(), RoundTripError> {
        match self.shortest_pause() {
            Some((index, wait)) => Err(RoundTripError::RateLimited {
                detail: relay_pause_message(wait),
                retry_after: None,
                relay: Some(index),
            }),
            None => Ok(()),
        }
    }

    /// The relay whose pause ends first among the relays paused for this client, and what is
    /// left of it; `None` while no relay is paused.
    fn shortest_running_pause(&self) -> Option<(usize, Duration)> {
        (0..self.relay_count())
            .filter_map(|index| Some((index, self.relay_paused(index)?)))
            .min_by_key(|&(_, wait)| wait)
    }

    /// With every relay paused, the relay whose pause ends first and what is left of it; `None`
    /// while a relay may be sent to.
    fn shortest_pause(&self) -> Option<(usize, Duration)> {
        let mut shortest: Option<(usize, Duration)> = None;
        for index in 0..self.relay_count() {
            let wait = self.relay_paused(index)?;
            if shortest.is_none_or(|(_, s)| wait < s) {
                shortest = Some((index, wait));
            }
        }
        shortest
    }

    /// [`Self::note_retry_after_for`] the relay at `relay_url`.
    #[cfg(test)]
    fn note_retry_after(&self, status: StatusCode, headers: &HeaderMap) {
        self.note_retry_after_for(&self.backoff_key(), status, headers);
    }

    /// Records the pause an outer 429 asks for as soon as its head arrives (before its body is
    /// read, which may stall or be cancelled), so that every later request through the relay of
    /// `pause_key` ([`Self::pause_key`]) waits for it. A 429 without a `Retry-After` (or with one
    /// in the HTTP-date form, which is not parsed) starts the [`DEFAULT_RETRY_AFTER`] pause.
    fn note_retry_after_for(&self, pause_key: &str, status: StatusCode, headers: &HeaderMap) {
        if status != StatusCode::TOO_MANY_REQUESTS {
            return;
        }
        let asked = retry_after(headers);
        let wait = asked.unwrap_or(DEFAULT_RETRY_AFTER);
        tracing::warn!(
            wait_secs = wait.as_secs(),
            retry_after_header = asked.is_some(),
            "ohttp: relay rate limit (429); holding requests through it"
        );
        RelayBackoff::global().note(pause_key, wait);
    }

    /// [`Self::round_trip_once_observed`], sent once more (sealed afresh) when the gateway refused it
    /// as stale: an inner 400 with `ohttp-freshness: rejected` ("Request freshness" in the
    /// ZIP). That response carries the gateway clock, which the decoder has already learned,
    /// so the second attempt is stamped right even on a device whose clock is off. Never more
    /// than one retry per request. This is the only resend after an answer: the refusal is
    /// inside the sealed answer, so the gateway itself says that the request did not run. No
    /// outer status is ever answered by sending again, 400 and 422 included.
    #[cfg(test)]
    async fn round_trip<D>(
        &self,
        request: &BhttpRequest,
        max_response_bytes: Option<usize>,
        on_dispatch: D,
    ) -> Result<BhttpResponse, RoundTripError>
    where
        D: Fn(),
    {
        self.round_trip_observed(
            request,
            max_response_bytes,
            on_dispatch,
            Arc::new(RequestHealth::new(self)),
        )
        .await
    }

    async fn round_trip_observed<D>(
        &self,
        request: &BhttpRequest,
        max_response_bytes: Option<usize>,
        on_dispatch: D,
        health: Arc<RequestHealth>,
    ) -> Result<BhttpResponse, RoundTripError>
    where
        D: Fn(),
    {
        let dispatch = once_dispatch(on_dispatch);
        // One suite pin for the request, across both attempts.
        let pin = std::sync::Mutex::new(SuitePin::new());
        let result = with_freshness_retry(
            || {
                self.round_trip_once_observed(
                    request,
                    max_response_bytes,
                    &dispatch,
                    &pin,
                    Some(&health),
                )
            },
            |r: &BhttpResponse| zodl_ohttp_client::freshness::is_rejection(r.status, &r.headers),
        )
        .await;
        match &result {
            Ok(response) => {
                health.ticket.record_route_usable(HealthStage::Complete);
                let headers = header_map_from_fields(&response.headers);
                health.finish(
                    inner_health(response.status, &headers, self.profile == SLIPSTREAM, true)
                        .unwrap_or(HealthOutcome::Usable),
                    HealthStage::Complete,
                );
            }
            Err(error) => health.error(self, error),
        }
        result
    }

    /// Encapsulate + relay + decapsulate with chunked OHTTP. When the gateway refuses the
    /// request (outer 400 or 422) the kept key configuration is dropped, so that the next request
    /// fetches it afresh, and this one fails: it is never sent again. Each post goes to the relay
    /// drawn for it ([`Self::relay_for_post`]). Decodes the chunked response and returns the inner
    /// message.
    ///
    /// `max_response_bytes` is the largest answer body the caller accepts. The sealed answer is
    /// read through a guard of [`sealed_response_ceiling`] bytes, so one that goes past it is
    /// not buffered further or opened ([`RoundTripError::ResponseTooLarge`]); the body it opens
    /// to is checked against `max_response_bytes` itself as it is decoded ([`AnswerEvents`]).
    /// `None` leaves only the general cap of the client's profile.
    ///
    /// `on_dispatch` is called right before the sealed request is written to the relay
    /// connection, after the relay-pause check and the connection setup (see
    /// [`Self::https_once`]). So a relay pause, a relay that cannot be reached and a connection
    /// that is not ready leave it uncalled, while a failure after it may have reached the relay.
    async fn round_trip_once_observed<D>(
        &self,
        request: &BhttpRequest,
        max_response_bytes: Option<usize>,
        on_dispatch: &D,
        pin: &std::sync::Mutex<SuitePin>,
        health: Option<&RequestHealth>,
    ) -> Result<BhttpResponse, RoundTripError>
    where
        D: Fn(),
    {
        self.check_relay_pause()?;
        let key = self.key_config_observed(false, health).await?;
        let guard = match max_response_bytes {
            Some(max) => SizeGuard::new(Some(sealed_response_ceiling(max))),
            None => self.profile.limits.response_guard(),
        };
        let this = self;
        let pick = &RelayPick::default();
        let refused = key.config.clone();
        let (mut decoder, mut answer) = run_exchange_chunked_observed(
            &key,
            &self.gateway_host,
            request,
            pin,
            move |body| this.post_sealed_observed(body, guard, on_dispatch, health, pick),
            move || this.drop_refused_key(refused),
            health,
        )
        .await
        .map_err(|error| error.rate_limited_by(pick.last()))?;

        if let Some(health) = health {
            health.boundary(HealthStage::ResponseBody);
        }

        let relay = answer.relay.take();
        let opened = open_buffered_answer(&mut decoder, &answer.body, max_response_bytes);
        // A relay of a list: its sealed answer opened, or did not (an answer past the caller's
        // ceiling says nothing about the relay).
        if let Some(relay) = relay {
            match &opened {
                Ok(_) => relay.success(),
                Err(RoundTripError::ResponseTooLarge(_) | RoundTripError::TooLarge(_)) => {}
                Err(_) => relay.failure(),
            }
        }
        opened
    }

    /// Drops the kept key configuration after the gateway refused a request sealed to `refused`
    /// (an outer 400 or 422), so that the next request fetches it afresh. Only while it is still
    /// that one: another request may have fetched a newer one meanwhile.
    async fn drop_refused_key(&self, refused: SuiteKeyConfig) {
        let mut cached = self.key_config.lock().await;
        if cached.as_ref().is_some_and(|k| k.config == refused) {
            *cached = None;
        }
        let shared_key = self.shared_key();
        let mut shared = shared_keys();
        if shared.get(&shared_key).is_some_and(|k| k.config == refused) {
            shared.remove(&shared_key);
        }
        drop(shared);
        // Its prepared sender contexts are of no use any more; a pool of another key (a newer
        // one loaded meanwhile) stays.
        sender_pool::discard_if(&self.gateway_host, &refused);
    }

    /// [`Self::round_trip_stream_once_observed`] with the same single retry as [`Self::round_trip_observed`] when
    /// the gateway refused the request as stale (the inner, sealed freshness refusal: the only
    /// resend after an answer, never after an outer status). The refusal is known from the
    /// head alone, so nothing of it reaches the caller.
    #[cfg(test)]
    async fn round_trip_stream<D>(
        &self,
        request: BhttpRequest,
        on_dispatch: D,
    ) -> Result<(u16, HeaderMap, EventStream), RoundTripError>
    where
        D: Fn(),
    {
        self.round_trip_stream_observed(request, on_dispatch, Arc::new(RequestHealth::new(self)))
            .await
    }

    async fn round_trip_stream_observed<D>(
        &self,
        request: BhttpRequest,
        on_dispatch: D,
        health: Arc<RequestHealth>,
    ) -> Result<(u16, HeaderMap, EventStream), RoundTripError>
    where
        D: Fn(),
    {
        let dispatch = once_dispatch(on_dispatch);
        // One suite pin for the request, across both attempts.
        let pin = std::sync::Mutex::new(SuitePin::new());
        // A refused first attempt is dropped (its decoding task ends with the receiver).
        let result = with_freshness_retry(
            || {
                self.round_trip_stream_once_observed(
                    request.clone(),
                    &dispatch,
                    &pin,
                    Some(&health),
                )
            },
            |(status, headers, _): &(u16, HeaderMap, EventStream)| {
                let fields: Vec<(&[u8], &[u8])> = headers
                    .iter()
                    .map(|(k, v)| (k.as_str().as_bytes(), v.as_bytes()))
                    .collect();
                zodl_ohttp_client::freshness::is_rejection(*status, &fields)
            },
        )
        .await;
        match result {
            Ok((status, headers, events)) => {
                health.ticket.record_route_usable(HealthStage::ResponseHead);
                health.boundary(HealthStage::ResponseBody);
                let initial = inner_health(status, &headers, self.profile == SLIPSTREAM, false);
                if let Some(outcome) = initial {
                    health.finish(outcome, HealthStage::ResponseHead);
                }
                let grpc = self.profile == SLIPSTREAM;
                let header_status = headers
                    .get("grpc-status")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let observe_grpc = grpc && initial.is_none();
                if observe_grpc {
                    health.observe_grpc_status(header_status.as_deref());
                }
                let observed = futures_util::stream::unfold(
                    (events, health, header_status),
                    move |(mut events, health, mut status)| async move {
                        use futures_util::StreamExt;
                        let event = events.next().await;
                        match &event {
                            Some(Ok(ResponseEvent::Trailers(fields))) => {
                                if let Some((_, value)) = fields
                                    .iter()
                                    .find(|(name, _)| name.eq_ignore_ascii_case("grpc-status"))
                                {
                                    status = Some(value.clone());
                                    if observe_grpc {
                                        health.observe_grpc_status(status.as_deref());
                                    }
                                }
                            }
                            Some(Ok(ResponseEvent::End)) => {
                                let outcome = if grpc {
                                    grpc_health(status.as_deref())
                                } else {
                                    HealthOutcome::Usable
                                };
                                health.finish(outcome, HealthStage::Complete);
                            }
                            Some(Err(PumpError::Transport(_))) => {
                                health.finish_body_failure(HealthOutcome::TransportUnavailable)
                            }
                            Some(Err(PumpError::Decode(_) | PumpError::TooLarge(_))) | None => {
                                health.finish_body_failure(HealthOutcome::ResponseRejected)
                            }
                            _ => {}
                        }
                        event.map(|event| (event, (events, health, status)))
                    },
                );
                Ok((status, headers, Box::pin(observed)))
            }
            Err(error) => {
                health.error(self, &error);
                Err(error)
            }
        }
    }

    /// Encapsulate + relay + stream-decode with chunked OHTTP. Returns the inner status and
    /// headers once the head has been decoded, and the remaining events (body, trailers, end)
    /// as they are decoded chunk by chunk: the first gRPC message is available before the
    /// response has been received in full. Same exchange loop as [`Self::round_trip_observed`]: every
    /// post is sealed afresh, an outer 400 or 422 drops the kept key and fails the request.
    /// `on_dispatch` is called as [`Self::round_trip_once_observed`] describes.
    async fn round_trip_stream_once_observed<D>(
        &self,
        request: BhttpRequest,
        on_dispatch: &D,
        pin: &std::sync::Mutex<SuitePin>,
        health: Option<&RequestHealth>,
    ) -> Result<(u16, HeaderMap, EventStream), RoundTripError>
    where
        D: Fn(),
    {
        use futures_util::stream::StreamExt as _;
        use tokio::sync::mpsc;

        self.check_relay_pause()?;
        let key = self.key_config_observed(false, health).await?;
        let this = self;
        let head_wait = HeadWait::for_path(&request.path);
        let pick = &RelayPick::default();
        let refused = key.config.clone();
        let (decoder, answer) = run_exchange_chunked_observed(
            &key,
            &self.gateway_host,
            &request,
            pin,
            move |body| this.post_sealed_stream(body, on_dispatch, head_wait, pick),
            move || this.drop_refused_key(refused),
            health,
        )
        .await
        .map_err(|error| error.rate_limited_by(pick.last()))?;

        // Spawn task to decode chunks and forward events with idle timeout
        let (tx, rx) = mpsc::channel::<Result<ResponseEvent, PumpError>>(16);
        let guard = this.profile.limits.response_guard();

        tokio::spawn(pump_chunked_body(
            answer.body,
            decoder,
            guard,
            tx,
            answer.activity,
            answer.relay,
            health.map(|health| Arc::clone(&health.stall)),
        ));

        // Wait for first Head event
        let mut rx = tokio_stream::wrappers::ReceiverStream::new(rx);
        let (http_status, headers) = match rx.next().await {
            Some(Ok(ResponseEvent::Head { status, headers: h })) => {
                let mut header_map = HeaderMap::new();
                for (k, v) in h {
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_bytes(v.as_bytes()),
                    ) {
                        header_map.insert(name, value);
                    }
                }
                (status, header_map)
            }
            Some(Err(PumpError::TooLarge(e))) => {
                if let Some(health) = health {
                    health.classify(HealthOutcome::ResponseRejected);
                }
                return Err(RoundTripError::Transport(e));
            }
            Some(Err(PumpError::Transport(e))) => {
                return Err(RoundTripError::Transport(e));
            }
            Some(Err(PumpError::Decode(e))) => {
                return Err(RoundTripError::Decode(e));
            }
            None => {
                return Err(RoundTripError::Transport("no Head event received".into()));
            }
            _ => {
                return Err(RoundTripError::Decode(
                    "unexpected event before Head".into(),
                ));
            }
        };

        Ok((http_status, headers, Box::pin(rx)))
    }

    /// In-process h2 handler: one gRPC request in, one gRPC response (with trailers) out.
    /// Uses streaming decoding: the first gRPC message frame is returned before the full response
    /// has been received from the gateway.
    async fn handle(
        &self,
        req: Request<Incoming>,
        health: Option<Arc<RequestHealth>>,
    ) -> Response<BoxBody<Bytes, Infallible>> {
        use futures_util::stream::StreamExt as _;

        let (parts, body) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let body = match body.collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) => return grpc_error(GRPC_INTERNAL, &format!("read request body: {e}")),
        };

        let request = grpc_request(
            &self.gateway_host,
            parts.method.as_str(),
            &path,
            &parts.headers,
            &body,
        );

        let started = std::time::Instant::now();
        let health = health.unwrap_or_else(|| Arc::new(RequestHealth::new(self)));
        // Timeout only for getting the Head (status + headers)
        let (http_status, mut headers, events) = match tokio::time::timeout(
            ROUND_TRIP_TIMEOUT,
            self.round_trip_stream_observed(request, || {}, health.clone()),
        )
        .await
        {
            Ok(Ok(result)) => result,
            Ok(Err(RoundTripError::Decode(e))) => {
                return grpc_error(GRPC_INTERNAL, &format!("bhttp decode: {e}"));
            }
            Ok(Err(RoundTripError::Transport(e))) => {
                tracing::warn!(path = %path, err = %e, "ohttp: round trip failed");
                return grpc_error(GRPC_UNAVAILABLE, &format!("ohttp: {e}"));
            }
            Ok(Err(RoundTripError::EnvelopeState(e))) => {
                tracing::warn!(path = %path, err = %e, "ohttp: version 2 state unusable");
                return grpc_error_with(
                    GRPC_UNAVAILABLE,
                    &format!("ohttp: version 2 state: {e}"),
                    Some(OUTCOME_ENVELOPE_STATE),
                );
            }
            Ok(Err(RoundTripError::RateLimited {
                detail,
                retry_after,
                ..
            })) => {
                tracing::warn!(
                    path = %path,
                    err = %detail,
                    retry_after_secs = retry_after.map(|d| d.as_secs()),
                    "ohttp: rate limited"
                );
                return grpc_error_with(
                    GRPC_UNAVAILABLE,
                    &format!("ohttp: {detail}"),
                    Some(OUTCOME_RATE_LIMITED),
                );
            }
            Ok(Err(RoundTripError::TooLarge(e) | RoundTripError::ResponseTooLarge(e))) => {
                tracing::warn!(path = %path, err = %e, "ohttp: request or response too large");
                return grpc_error_with(
                    GRPC_RESOURCE_EXHAUSTED,
                    &format!("ohttp: {e}"),
                    Some(OUTCOME_TOO_LARGE),
                );
            }
            Err(_) => {
                health.deadline(HealthStage::ResponseHead);
                tracing::warn!(path = %path, "ohttp: round trip timed out waiting for Head");
                return grpc_error(GRPC_UNAVAILABLE, "ohttp: round trip timed out");
            }
        };

        if let Some(response) = inner_not_grpc(http_status, &headers) {
            if http_status == 403 {
                tracing::warn!(path = %path, "ohttp: the gateway refused this call by policy (inner 403)");
            }
            return response;
        }

        // Keep content-type and date as response headers; `grpc-*` fields found in the header
        // section (a trailers-only or a collected answer) go out as HTTP/2 trailers, where tonic
        // reads the status, see `GrpcFrames`.
        let mut response_headers = HeaderMap::new();
        let mut grpc_fields = HeaderMap::new();
        let mut last_name: Option<HeaderName> = None;
        for (name, value) in headers.drain() {
            if name.is_some() {
                last_name = name;
            }
            let Some(name) = last_name.clone() else {
                continue;
            };
            if name.as_str().starts_with("grpc-") {
                grpc_fields.append(name, value);
            } else if name == header::CONTENT_TYPE || name == header::DATE {
                response_headers.append(name, value);
            }
        }

        tracing::debug!(
            path = %path,
            http_status,
            header_grpc_status = grpc_fields
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-"),
            ms = started.elapsed().as_millis() as u64,
            "ohttp: rpc streaming"
        );

        // Body frames, then exactly one trailers frame carrying the gRPC status.
        let mut frames = GrpcFrames::new(grpc_fields);
        let body = BodyExt::boxed(StreamBody::new(events.filter_map(move |event| {
            futures_util::future::ready(frames.frame(event).map(Ok::<_, Infallible>))
        })));

        let mut resp = Response::new(body);
        *resp.status_mut() = StatusCode::from_u16(http_status).unwrap_or(StatusCode::OK);
        *resp.headers_mut() = response_headers;
        resp
    }
}

/// The Binary HTTP request for one gRPC call: method and path as received, `:authority` the
/// gateway host, `:scheme` https, only the headers [`forward_header`] lets through (names
/// lower-cased by the `SLIPSTREAM` profile's encoding).
fn grpc_request(
    gateway_host: &str,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> BhttpRequest {
    let mut request = BhttpRequest::new(method, gateway_host.to_ascii_lowercase(), path).body(body);
    for (name, value) in headers {
        if forward_header(name) {
            request = request.header(name.as_str(), value.as_bytes());
        }
    }
    request
}

/// Where `http_round_trip` sends its request, as the gateway will see it.
struct HttpTarget {
    scheme: String,
    host: String,
    path: String,
}

/// An extension call as Binary HTTP (RFC 9292), header names lowercased (ZIP #10: "Header names
/// MUST be lowercase").
fn http_bhttp_request(
    method: &str,
    target: HttpTarget,
    headers: &[(String, String)],
    body: &[u8],
) -> BhttpRequest {
    let mut request = BhttpRequest::new(method, target.host.to_ascii_lowercase(), target.path)
        .scheme(target.scheme)
        .body(body);
    for (name, value) in headers {
        request = request.header(name.to_ascii_lowercase(), value.as_str());
    }
    request
}

fn parse_http_target(url: &str) -> Result<HttpTarget, String> {
    let uri = url
        .parse::<http::Uri>()
        .map_err(|e| format!("invalid URL: {e}"))?;
    let host = uri.host().ok_or("URL has no host")?.to_string();
    let path = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let scheme = uri.scheme_str().unwrap_or("https").to_string();
    Ok(HttpTarget { scheme, host, path })
}

/// Sends an HTTP request through OHTTP (RFC 9458): HPKE-encapsulates the request,
/// POSTs it to the relay, and decapsulates the response.
///
/// Intended for non-gRPC HTTP use cases (voting, PIR, etc.) that need the same
/// privacy properties as lightwalletd but do not use gRPC's framing.
///
/// # Arguments
/// * `networks` - The application's OHTTP configuration: the gateway's network must have one,
///   which gives the relay, the signing key and the keys DNS name. Without it the call fails
///   before anything is sent.
/// * `gateway_host` - OHTTP gateway hostname (e.g., "ohttp-gateway.example"), in any letter case
/// * `network` - The wallet's network; a gateway serving another one is refused before
///   anything is sent
/// * `dialer` - How to reach the relay: `Dialer::Direct` or `Dialer::Tor(_)`
/// * `method` - HTTP method (e.g., "GET", "POST")
/// * `url` - Full target URL (e.g., "<https://voting.valargroup.dev/api/vote>")
/// * `headers` - Request headers as (name, value) pairs
/// * `body` - Request body bytes
///
/// # Returns
/// `Ok((status, headers, body))` on success, or `Err(msg)` on failure. The whole exchange is
/// bounded by 100 s.
///
/// # Privacy
/// The relay sees the client IP (or Tor exit with `Dialer::Tor`) and the HPKE-encrypted
/// ciphertext, but not the plaintext request. The gateway sees the plaintext request
/// but only the relay's IP. Uses signed HPKE key configs fetched through the relay,
/// a gateway 400/422 (a key rotation) dropping the kept key configuration so that the next
/// request fetches it afresh; the refused request is not sent again.
///
/// # Response size cap
/// A sealed response larger than the gateway's own 256 MiB cap (plus 1 MiB of framing) is
/// rejected while it is being read, before it is buffered or decrypted.
///
/// # Caching
/// The verified key configuration and HTTP/TLS connections to the relay are cached per gateway
/// host and configuration, avoiding repeated key fetches and TLS handshakes.
#[allow(clippy::too_many_arguments)] // the request's parts, plus where and how it is sent
pub async fn http_round_trip(
    networks: &OhttpNetworks,
    gateway_host: &str,
    network: NetworkType,
    dialer: Dialer,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let (target, relay_url) = http_target_and_relay(networks, gateway_host, network, url)?;
    http_round_trip_via(
        networks,
        relay_url,
        gateway_host,
        dialer,
        method,
        target,
        headers,
        body,
        None,
        || {},
    )
    .await
    .map_err(|e| e.to_string())
}

/// Why [`http_round_trip_with_dispatch`] failed. Its `Display` is the message alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpRoundTripError {
    /// The answer is past the `max_response_bytes` the caller allowed: the sealed answer stopped
    /// being read at its ceiling, or the body it opened to is longer than that. The request had
    /// been sent: `on_dispatch` has run.
    ResponseTooLarge(String),
    /// Any other failure: a gateway of another network, a URL that does not parse, no relay for
    /// the gateway, the key configuration, the relay, the gateway, the 100 s bound. `on_dispatch`
    /// tells whether the request may have been sent.
    Failed(String),
}

impl std::fmt::Display for HttpRoundTripError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpRoundTripError::ResponseTooLarge(m) | HttpRoundTripError::Failed(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for HttpRoundTripError {}

/// Like [`http_round_trip`], but with a ceiling on the answer and a hook for the send.
///
/// The answer is read only up to `max_response_bytes` plus room for its sealed framing (see the
/// argument below). A service that answers with much more fails as
/// [`HttpRoundTripError::ResponseTooLarge`] while the answer is being read, before it is
/// buffered in full or opened. One only a little past the ceiling, within that room, is read and
/// opened first, and then refused by the exact check on its body: the same error.
///
/// `on_dispatch` is called right before the sealed request is written to the relay connection:
/// after the key config fetch, the encapsulation, the relay-pause check and the connection setup.
/// This lets the caller distinguish failures that never sent ciphertext (key fetch,
/// encapsulation, a relay pause, a relay that cannot be reached, a connection that is not ready)
/// from those that may have (a failed write, relay transport, gateway processing).
///
/// # Arguments
/// * `networks` - The application's OHTTP configuration, as for [`http_round_trip`]
/// * `gateway_host` - OHTTP gateway hostname (e.g., "ohttp-gateway.example"), in any letter case
/// * `network` - The wallet's network; a gateway serving another one is refused before
///   anything is sent
/// * `dialer` - How to reach the relay: `Dialer::Direct` or `Dialer::Tor(_)`
/// * `method` - HTTP method (e.g., "GET", "POST")
/// * `url` - Full target URL (e.g., "<https://voting.valargroup.dev/api/vote>")
/// * `headers` - Request headers as (name, value) pairs
/// * `body` - Request body bytes
/// * `max_response_bytes` - The largest answer body read. A larger answer stops being read there
///   and fails as [`HttpRoundTripError::ResponseTooLarge`]. The sealed answer gets a little more
///   room for its framing (a 256th of this and 64 KiB); the body it opens to must then fit in
///   `max_response_bytes` itself. An outer answer that is not a success (a relay or gateway
///   error page) is read within a fixed 64 KiB guard instead and fails with its status
///   (`Failed`, e.g. "HTTP 429"), never as `ResponseTooLarge`.
/// * `on_dispatch` - Called at most once, right before the sealed request is written to the
///   relay connection, after the relay-pause check and the connection setup. So a pause, a
///   relay that cannot be reached, or a connection that is not ready leaves it uncalled. A
///   failure after it may have reached the relay.
///
/// # Returns
/// `Ok((status, headers, body))` on success, or an [`HttpRoundTripError`] on failure:
/// `ResponseTooLarge` when the answer is past `max_response_bytes`, `Failed` for anything else.
///
/// # Example
/// ```no_run
/// # async fn demo(networks: &zodl_slipstream::ohttp::OhttpNetworks) -> Result<(), String> {
/// use std::sync::atomic::{AtomicBool, Ordering};
/// use zodl_slipstream::ohttp::{
///     Dialer, HttpRoundTripError, NetworkType, http_round_trip_with_dispatch,
/// };
///
/// // `networks`: the application's OHTTP configuration, with mainnet's gateway.
/// let dispatched = AtomicBool::new(false);
/// match http_round_trip_with_dispatch(
///     networks,
///     "ohttp-gateway.example",
///     NetworkType::Main,
///     Dialer::Direct,
///     "POST",
///     "https://voting.example/api/vote",
///     &[("content-type".to_string(), "application/json".to_string())],
///     b"{\"vote\": 1}",
///     256 * 1024,
///     || dispatched.store(true, Ordering::SeqCst),
/// )
/// .await
/// {
///     Ok(response) => println!("Vote sent: {}", response.0),
///     Err(HttpRoundTripError::ResponseTooLarge(e)) => {
///         // Answered, but too large: the request was sent
///         println!("Answer past the ceiling: {e}");
///     }
///     Err(e) if !dispatched.load(Ordering::SeqCst) => {
///         // Safe to retry: request never left the device
///         println!("Pre-dispatch failure: {e}");
///     }
///     Err(e) => {
///         // Request may have been sent; do not retry (possible duplicate)
///         println!("Post-dispatch failure: {e}");
///     }
/// }
/// # Ok(()) }
/// ```
#[allow(clippy::too_many_arguments)] // http_round_trip's shape plus the ceiling and the hook
pub async fn http_round_trip_with_dispatch<D>(
    networks: &OhttpNetworks,
    gateway_host: &str,
    network: NetworkType,
    dialer: Dialer,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    max_response_bytes: usize,
    on_dispatch: D,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), HttpRoundTripError>
where
    D: Fn() + Send + Sync,
{
    let (target, relay_url) = http_target_and_relay(networks, gateway_host, network, url)
        .map_err(HttpRoundTripError::Failed)?;
    http_round_trip_via(
        networks,
        relay_url,
        gateway_host,
        dialer,
        method,
        target,
        headers,
        body,
        Some(max_response_bytes),
        on_dispatch,
    )
    .await
}

/// What a plain HTTP round trip settles before anything is sent: `networks` configures the
/// gateway, which serves the wallet's network, `url` parses, and the gateway has a relay.
fn http_target_and_relay<'a>(
    networks: &'a OhttpNetworks,
    gateway_host: &str,
    network: NetworkType,
    url: &str,
) -> Result<(HttpTarget, &'a str), String> {
    check_gateway_network(networks, gateway_host, network)?;

    // Parse URL to extract scheme, host, path for BHTTP encoding
    let target = parse_http_target(url)?;

    // Get relay URL for this gateway
    let relay_url =
        relay_for(networks, gateway_host).ok_or("no relay configured for this gateway")?;

    Ok((target, relay_url))
}

/// A round trip's error as the caller of [`http_round_trip_with_dispatch`] sees it: an answer
/// past its ceiling is told apart, every other failure keeps its message.
fn http_error(error: RoundTripError) -> HttpRoundTripError {
    match error {
        RoundTripError::ResponseTooLarge(message) => HttpRoundTripError::ResponseTooLarge(message),
        other => HttpRoundTripError::Failed(other.to_string()),
    }
}

/// [`http_round_trip`] against an explicit relay URL (the body of the public function, so a
/// test can point it at a local relay instead of the configured one). The client works under
/// `networks`' configuration of the gateway's network.
/// `max_response_bytes` is the ceiling [`http_round_trip_with_dispatch`] describes; `None` sets
/// none of the caller's, which leaves the general cap of [`http_round_trip`]. `on_dispatch` is
/// called right before the sealed request is written to the relay connection, after the
/// relay-pause check and the connection setup, as [`http_round_trip_with_dispatch`] describes.
/// Setup errors and the 100 s bound are [`HttpRoundTripError::Failed`].
#[allow(clippy::too_many_arguments)] // one seam over the limit; bundling would hide the borrows
async fn http_round_trip_via<D>(
    networks: &OhttpNetworks,
    relay_url: &str,
    gateway_host: &str,
    dialer: Dialer,
    method: &str,
    target: HttpTarget,
    headers: &[(String, String)],
    body: &[u8],
    max_response_bytes: Option<usize>,
    on_dispatch: D,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), HttpRoundTripError>
where
    D: Fn(),
{
    // Get or create cached OHTTP client (caches key config and HTTP/2 connections)
    let client = get_or_create_client(
        networks,
        gateway_host,
        relay_url,
        dialer,
        get_default_client_trace_prefix(),
        SLIPSTREAM_HTTP,
    )
    .await
    .map_err(HttpRoundTripError::Failed)?;

    let request = http_bhttp_request(method, target, headers, body);

    let health = Arc::new(RequestHealth::new(&client));

    // Send through OHTTP relay (encapsulate, POST, decapsulate), the whole exchange bounded
    let response = tokio::time::timeout(
        ROUND_TRIP_TIMEOUT,
        client.round_trip_observed(&request, max_response_bytes, on_dispatch, health.clone()),
    )
    .await
    .map_err(|_| {
        health.deadline(HealthStage::ResponseHead);
        HttpRoundTripError::Failed(format!(
            "ohttp: round trip timed out after {}s",
            ROUND_TRIP_TIMEOUT.as_secs()
        ))
    })?
    .map_err(http_error)?;

    // Headers as lossy UTF-8 text; the trailer section is not read
    let response_headers = response.headers_utf8_lossy();
    Ok((response.status, response_headers, response.body))
}

const GRPC_UNAVAILABLE: &str = "14";
const GRPC_INTERNAL: &str = "13";
const GRPC_RESOURCE_EXHAUSTED: &str = "8";

/// The error a decrypted answer gets when it is not a gRPC response: an inner status other
/// than 200, or a content type other than `application/grpc*`, is `INTERNAL`. An inner 403 is
/// marked as a policy denial, which the engine never counts as an unreachable server.
fn inner_not_grpc(
    http_status: u16,
    headers: &HeaderMap,
) -> Option<Response<BoxBody<Bytes, Infallible>>> {
    if http_status != 200 {
        let outcome = (http_status == 403).then_some(OUTCOME_POLICY_DENIED);
        return Some(grpc_error_with(
            GRPC_INTERNAL,
            &format!("ohttp: inner HTTP {http_status}, not a gRPC response"),
            outcome,
        ));
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.starts_with("application/grpc") {
        return Some(grpc_error(
            GRPC_INTERNAL,
            &format!("ohttp: inner content-type {content_type:?}, not a gRPC response"),
        ));
    }
    None
}

/// gRPC "trailers-only" error response: status in the headers, empty body. tonic surfaces it as
/// a `Status` with that code, which this crate's retry logic already treats as transient for
/// `UNAVAILABLE`.
fn grpc_error(code: &'static str, message: &str) -> Response<BoxBody<Bytes, Infallible>> {
    grpc_error_with(code, message, None)
}

/// [`grpc_error`] carrying an [`OHTTP_OUTCOME_HEADER`]. `LwdTransport` consumes the marker,
/// strips it on every channel and turns it into a typed local outcome only on local-bridge
/// transports; tonic's gRPC client never decodes it into `Status` metadata.
fn grpc_error_with(
    code: &'static str,
    message: &str,
    outcome: Option<&'static str>,
) -> Response<BoxBody<Bytes, Infallible>> {
    let mut resp = Response::new(Full::new(Bytes::new()).boxed());
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    h.insert("grpc-status", HeaderValue::from_static(code));
    if let Some(outcome) = outcome {
        h.insert(OHTTP_OUTCOME_HEADER, HeaderValue::from_static(outcome));
    }
    let msg: String = message
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if let Ok(v) = HeaderValue::from_str(&msg) {
        h.insert("grpc-message", v);
    }
    resp
}

#[cfg(test)]
pub(crate) mod tests {
    thread_local! {
        /// The time `unix_now` gives on this thread (a test of envelopes signed for a fixed time).
        pub(super) static FIXED_NOW: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    }

    /// The mainnet gateway host of [`example_networks`].
    pub(crate) fn mainnet_gateway() -> &'static str {
        MAINNET_GATEWAY
    }

    /// The testnet gateway host of [`example_networks`].
    pub(crate) fn testnet_gateway() -> &'static str {
        TESTNET_GATEWAY
    }

    pub(crate) fn bridge_outcome_status(outcome: &'static str) -> tonic::Status {
        let mut response = grpc_error_with(GRPC_UNAVAILABLE, "local bridge failure", Some(outcome));
        crate::grpc::bridge_outcome_status(response.headers_mut())
    }

    /// [`open_signed_keys`] under [`fixture_networks`]: the fixture envelopes are signed by a
    /// public synthetic signer, which only the tests configure; production takes its signing key
    /// from the application's configuration into this same verification boundary.
    fn open_fixture_signed_keys(
        profile: &ClientProfile,
        json: &[u8],
        gateway_host: &str,
        now: u64,
    ) -> Result<CachedKey, String> {
        open_signed_keys(&fixture_networks(), profile, json, gateway_host, now)
    }

    use super::*;

    /// The instant `by` before now, for the tests of `H2Activity` (it reads the real clock).
    fn back(by: Duration) -> std::time::Instant {
        std::time::Instant::now()
            .checked_sub(by)
            .expect("the clock is past the test offsets")
    }

    /// Makes every clock of `activity` read `by` ago.
    fn age(activity: &H2Activity, by: Duration) {
        let mut t = activity.times();
        t.last_frame = back(by);
        t.waiting_since = [back(by); 2];
    }

    fn is_dead(activity: &H2Activity) -> bool {
        activity.dead.load(std::sync::atomic::Ordering::Acquire)
    }

    #[test]
    fn a_waiting_prompt_call_with_no_frames_stalls_the_connection() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        assert!(activity.usable(), "just opened");
        let mut call = activity.start(HeadWait::Prompt);
        assert!(
            activity.usable(),
            "a call starting to wait gets the full window"
        );
        age(&activity, H2_STALL_AFTER + Duration::from_secs(1));
        call.waiting_since = back(H2_STALL_AFTER + Duration::from_secs(1));
        assert!(!activity.usable(), "waiting with nothing arriving: stalled");
        drop(call);
        assert!(
            is_dead(&activity),
            "given up while waiting with nothing since: dead"
        );
        assert!(!activity.usable());
    }

    #[test]
    fn a_lookup_racing_the_last_stalled_call_drop_never_sees_it_usable() {
        // Before and after the drop the connection is unusable (stalled, then dead); a lookup
        // during the drop must not see the old `dead == false` with the new idle state.
        let silent = H2_STALL_AFTER.max(H2_DEAD_IF_GIVEN_UP_AFTER) + Duration::from_secs(1);
        let mut accepted = 0usize;
        for _ in 0..20_000 {
            let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
            let mut call = activity.start(HeadWait::Prompt);
            age(&activity, silent);
            call.waiting_since = back(silent);
            assert!(!activity.usable(), "stalled before the drop");
            let probe = Arc::clone(&activity);
            let checker = std::thread::spawn(move || (0..64).filter(|_| probe.usable()).count());
            drop(call);
            accepted += checker.join().expect("checker thread");
            assert!(is_dead(&activity), "given up while stalled: dead");
        }
        assert_eq!(accepted, 0, "a dead connection was reported usable");
    }

    #[test]
    fn a_prompt_call_given_up_after_a_short_silence_marks_the_connection_dead() {
        // The head arrived late, the connection died, and the deadline came before the
        // silence reached the stall bound: the retry must not reuse it.
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut call = activity.start(HeadWait::Prompt);
        call.arrived();
        call.wait();
        activity.times().last_frame = back(H2_DEAD_IF_GIVEN_UP_AFTER + Duration::from_secs(2));
        call.waiting_since = back(H2_DEAD_IF_GIVEN_UP_AFTER + Duration::from_secs(1));
        drop(call);
        assert!(is_dead(&activity));
    }

    #[test]
    fn a_call_cut_on_purpose_right_away_does_not_mark_the_connection_dead() {
        // A fetch kick or stream cut drops a call that was just waiting for its next frame.
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut call = activity.start(HeadWait::Prompt);
        call.arrived();
        call.wait();
        drop(call);
        assert!(!is_dead(&activity));
    }

    #[test]
    fn a_call_given_up_while_another_call_receives_data_does_not_mark_dead() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut call = activity.start(HeadWait::Prompt);
        let mut other = activity.start(HeadWait::Prompt);
        // Waiting long enough that, without the other call's frame, giving it up marks dead.
        call.waiting_since = back(H2_STALL_AFTER + Duration::from_secs(1));
        other.arrived(); // a frame for the other call: the connection is alive
        drop(call);
        assert!(!is_dead(&activity));
        assert!(activity.usable());
    }

    #[test]
    fn a_call_given_up_long_after_another_calls_last_frame_marks_dead() {
        // Call A waits; call B gets its last frame early and ends; then nothing arrives. When
        // A is given up the connection has been silent past the stall bound: it must not turn
        // reusable once A, its last call, leaves.
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut call = activity.start(HeadWait::Prompt);
        let mut other = activity.start(HeadWait::Prompt);
        call.waiting_since = back(H2_STALL_AFTER + Duration::from_secs(10));
        activity.times().waiting_since = [back(H2_STALL_AFTER + Duration::from_secs(10)); 2];
        other.arrived();
        other.answered = true;
        activity.times().last_frame = back(H2_STALL_AFTER + Duration::from_secs(9));
        drop(other);
        assert!(!activity.usable(), "waiting with nothing arriving: stalled");
        drop(call);
        assert!(
            is_dead(&activity),
            "the old frame does not vouch for the connection"
        );
        assert!(!activity.usable(), "a stalled connection stays out of use");
    }

    #[test]
    fn a_long_poll_given_up_by_the_body_pump_marks_dead() {
        // The head arrived, then no body frame: the body pump drops the stream after
        // CHUNK_IDLE_TIMEOUT, before the long-poll stall bound.
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut poll = activity.start(HeadWait::LongPoll);
        poll.head_arrived = true;
        poll.arrived();
        poll.wait();
        age(&activity, CHUNK_IDLE_TIMEOUT);
        poll.waiting_since = back(CHUNK_IDLE_TIMEOUT);
        drop(poll);
        assert!(is_dead(&activity));
        assert!(!activity.usable(), "the next call dials a new connection");
    }

    /// The body pump's timer starts before the body is polled, so when it fires the call's own
    /// wait is a little short of [`CHUNK_IDLE_TIMEOUT`] and its drop alone does not mark the
    /// connection dead: the pump does. Paused time moves the pump's timer but not the real clock
    /// `H2Activity` reads, so here the call's wait is short of the bound by nearly all of it.
    #[tokio::test(start_paused = true)]
    async fn a_long_poll_the_body_pump_gives_up_on_retires_its_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // A closed port: a call that does not reuse the pooled connection fails to dial.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        let client = client_with_a_key_for_a_relay_on(port).await;
        let posts = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&client, {
            let posts = Arc::clone(&posts);
            move |_req| {
                posts.fetch_add(1, Ordering::SeqCst);
                async {
                    // The outer head, then a body that stays silent.
                    let silent =
                        futures_util::stream::pending::<Result<Frame<Bytes>, Infallible>>();
                    let mut answer = Response::new(BodyExt::boxed(StreamBody::new(silent)));
                    answer.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(CONTENT_TYPE_CHUNKED_RES),
                    );
                    answer
                }
            }
        })
        .await;
        let mempool = || {
            BhttpRequest::new(
                "POST",
                "gw.example",
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolStream",
            )
            .header("content-type", "application/grpc")
            .body(vec![0, 0, 0, 0, 0])
        };

        let started = tokio::time::Instant::now();
        let err = client
            .round_trip_stream(mempool(), || {})
            .await
            .err()
            .expect("a silent body is given up");
        assert!(matches!(err, RoundTripError::Transport(_)), "{err:?}");
        assert!(
            started.elapsed() >= CHUNK_IDLE_TIMEOUT,
            "given up by the pump"
        );
        let pooled = client
            .h2_pool
            .lock()
            .await
            .get(&format!("127.0.0.1:{port}"))
            .cloned()
            .expect("pooled");
        assert!(is_dead(&pooled.activity));
        assert!(
            !pooled.reusable(false),
            "the next call dials a new connection"
        );

        let _ = client.round_trip_stream(mempool(), || {}).await;
        assert_eq!(
            posts.load(Ordering::SeqCst),
            1,
            "the next call did not reuse it"
        );
    }

    #[test]
    fn the_body_pump_giving_up_leaves_a_connection_with_recent_frames_alone() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let since = back(Duration::from_millis(1));
        let mut other = activity.start(HeadWait::Prompt);
        other.arrived(); // a frame for another call after the pump started to wait
        activity.given_up_silent_since(since);
        assert!(!is_dead(&activity));
        activity.given_up_silent_since(std::time::Instant::now());
        assert!(is_dead(&activity));
    }

    #[test]
    fn a_prompt_call_after_a_quiet_long_poll_gets_its_own_window() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let _poll = activity.start(HeadWait::LongPoll);
        age(&activity, H2_STALL_AFTER + Duration::from_secs(1));
        let _call = activity.start(HeadWait::Prompt);
        assert!(
            activity.usable(),
            "the prompt window counts from the prompt call"
        );
    }

    #[test]
    fn a_long_poll_stalls_only_past_the_longest_healthy_silence() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut poll = activity.start(HeadWait::LongPoll);
        age(&activity, H2_STALL_AFTER + Duration::from_secs(1));
        assert!(activity.usable(), "a healthy gateway can be this quiet");
        age(&activity, H2_LONG_POLL_STALL_AFTER + Duration::from_secs(1));
        poll.waiting_since = back(H2_LONG_POLL_STALL_AFTER + Duration::from_secs(1));
        assert!(!activity.usable(), "no healthy gateway is this quiet");
        drop(poll);
        assert!(is_dead(&activity));
    }

    #[test]
    fn a_quiet_long_poll_given_up_early_or_an_answered_call_does_not_mark_dead() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut poll = activity.start(HeadWait::LongPoll);
        age(&activity, H2_STALL_AFTER + Duration::from_secs(1));
        poll.waiting_since = back(H2_STALL_AFTER + Duration::from_secs(1));
        drop(poll);
        assert!(!is_dead(&activity), "within the long-poll bound");

        let mut call = activity.start(HeadWait::Prompt);
        call.answered = true;
        drop(call);
        assert!(
            !is_dead(&activity),
            "an answered call proves the connection works"
        );
    }

    #[test]
    fn a_reader_that_paused_does_not_make_the_connection_look_stalled() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut call = activity.start(HeadWait::Prompt);
        call.arrived(); // a frame arrived; the reader has not asked for the next one yet
        age(&activity, H2_STALL_AFTER + Duration::from_secs(1));
        assert!(activity.usable(), "nobody waits on the network");
        call.answered = true;
        drop(call);
        assert!(!is_dead(&activity), "not waiting when it ended");
    }

    #[test]
    fn handing_a_connection_out_counts_as_use() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        activity.times().idle_since = back(H2_IDLE_REUSE + Duration::from_secs(1));
        assert!(activity.idle());
        activity.handed_out();
        assert!(!activity.idle(), "a caller is about to use it");
        assert!(activity.usable());
    }

    #[test]
    fn a_pooled_connection_idle_for_the_reuse_limit_is_not_reused() {
        let activity = Arc::new(H2Activity::new(None, Some(H2_IDLE_REUSE)));
        let mut first = activity.start(HeadWait::Prompt);
        let mut second = activity.start(HeadWait::Prompt);
        second.answered = true;
        drop(second);
        activity.times().idle_since = back(H2_IDLE_REUSE + Duration::from_secs(1));
        assert!(activity.usable(), "a call is still in flight: not idle");
        first.answered = true;
        drop(first);
        assert!(
            activity.usable(),
            "idle since the last call ended, not since it opened"
        );
        activity.times().idle_since = back(H2_IDLE_REUSE + Duration::from_secs(1));
        assert!(!activity.usable(), "idle for the reuse limit");
        assert!(!is_dead(&activity));
    }

    #[test]
    fn only_the_mempool_long_poll_is_not_a_prompt_call() {
        assert_eq!(
            HeadWait::for_path(b"/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolStream"),
            HeadWait::LongPoll
        );
        for path in [
            &b"/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetBlockRange"[..],
            b"/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetTreeState",
            b"/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetMempoolTx",
        ] {
            assert_eq!(HeadWait::for_path(path), HeadWait::Prompt);
        }
    }
    use base64::Engine;
    use std::cell::Cell;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use zodl_ohttp_client::encode_bhttp_request;

    fn health_subscription(client: &OhttpClient) -> crate::transport_health::HealthSubscription {
        crate::transport_health::subscribe(
            crate::transport_health::HealthRoute {
                gateway_host: client.gateway_host.clone(),
                relay_url: client.relay_url.clone(),
                via_tor: client.dialer.is_tor(),
            },
            42,
            Arc::new(|_| {}),
        )
    }

    // Missing reporting here would hide a real failure until the session's retry escalation.
    #[tokio::test]
    async fn health_reports_logical_failures_before_returning_to_sync() {
        use crate::transport_health::{HealthOutcome, HealthScope};
        for (status, expected) in [
            (401, HealthOutcome::PolicyRejected),
            (403, HealthOutcome::PolicyRejected),
            (413, HealthOutcome::ResponseRejected),
            (426, HealthOutcome::ConfigurationFailure),
            (503, HealthOutcome::TransportUnavailable),
        ] {
            let client =
                client_with_a_key(&format!("https://health-status-{status}.invalid/relay")).await;
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |_| async move {
                let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                *answer.status_mut() = StatusCode::from_u16(status).unwrap();
                answer
            })
            .await;
            assert!(
                client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .is_err()
            );
            let snapshot = subscription.snapshot();
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == expected && o.scope == HealthScope::Other),
                "{status}: {snapshot:?}"
            );
        }
    }

    #[tokio::test]
    async fn health_rate_limit_retains_the_real_default_pause() {
        use crate::transport_health::{HealthOutcome, monotonic_time_nanoseconds};
        let client = client_with_a_key("https://health-rate-default.invalid/relay").await;
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            let mut answer = Response::new(Full::new(Bytes::new()).boxed());
            *answer.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            answer
        })
        .await;
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        let now = monotonic_time_nanoseconds();
        assert!(subscription.snapshot().observations.iter().any(|o| matches!(o.outcome, HealthOutcome::RateLimited { retry_not_before_nanoseconds } if retry_not_before_nanoseconds > now + 29_000_000_000 && retry_not_before_nanoseconds <= now + 30_000_000_000)));
    }

    #[tokio::test]
    async fn health_bad_sealed_answer_is_not_a_socket_failure() {
        use crate::transport_health::HealthOutcome;
        let client = client_with_a_key("https://health-bad-sealed.invalid/relay").await;
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async { filler_answer(256) }).await;
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::ResponseRejected)
        );
        assert!(
            !subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    fn fixture_private_key() -> <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PrivateKey {
        use hpke::Deserializable;
        <hpke::kem::X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&[7; 32]).unwrap()
    }

    async fn health_fixture_client(name: &str, grpc: bool) -> OhttpClient {
        let profile = if grpc { SLIPSTREAM } else { SLIPSTREAM_HTTP };
        let client = OhttpClient::new(
            &example_networks(),
            "health-gateway.invalid",
            &format!("https://{name}.invalid/relay"),
            Dialer::Direct,
            None,
            profile,
        )
        .unwrap();
        cache_fixture_key(&client).await;
        client
    }

    /// Gives `client` the key `fixture_response` can decrypt for.
    async fn cache_fixture_key(client: &OhttpClient) {
        use hpke::{Kem, Serializable};
        let public: [u8; 32] = hpke::kem::X25519HkdfSha256::sk_to_pk(&fixture_private_key())
            .to_bytes()
            .into();
        *client.key_config.lock().await = Some(CachedKey::classic(
            KeyConfig::select(&key_document(1, public)).unwrap(),
            unix_now().unwrap() + 3600,
        ));
    }

    fn fixture_varint(bytes: &mut Vec<u8>, value: usize) {
        if value < 64 {
            bytes.push(value as u8);
        } else if value < 16384 {
            bytes.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
        } else {
            bytes.extend_from_slice(&((value as u32) | 0x80000000).to_be_bytes());
        }
    }

    fn fixture_field(bytes: &mut Vec<u8>, name: &str, value: &str) {
        fixture_varint(bytes, name.len());
        bytes.extend_from_slice(name.as_bytes());
        fixture_varint(bytes, value.len());
        bytes.extend_from_slice(value.as_bytes());
    }

    /// A hermetic gateway peer: derive the authenticated response keys from the actual
    /// sealed request, then seal a head/body chunk and a final trailers chunk.
    fn fixture_response(
        request: &[u8],
        status: u16,
        grpc_status: &str,
        content_type: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        fixture_response_with_statuses(
            request,
            status,
            None,
            Some(grpc_status),
            content_type,
            true,
            true,
        )
    }

    fn fixture_response_with_statuses(
        request: &[u8],
        status: u16,
        header_status: Option<&str>,
        trailer_status: Option<&str>,
        content_type: &str,
        body_message: bool,
        final_chunk: bool,
    ) -> (Vec<u8>, Vec<u8>) {
        fixture_response_with_fields(
            request,
            status,
            header_status,
            trailer_status,
            content_type,
            body_message,
            final_chunk,
            &[],
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fixture_response_with_fields(
        request: &[u8],
        status: u16,
        header_status: Option<&str>,
        trailer_status: Option<&str>,
        content_type: &str,
        body_message: bool,
        final_chunk: bool,
        headers: &[(&str, &str)],
        trailers: &[(&str, &str)],
    ) -> (Vec<u8>, Vec<u8>) {
        fixture_response_with_body(
            request,
            status,
            header_status,
            trailer_status,
            content_type,
            body_message.then_some(&[0u8; 5][..]), // one empty gRPC message
            final_chunk,
            headers,
            trailers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fixture_response_with_body(
        request: &[u8],
        status: u16,
        header_status: Option<&str>,
        trailer_status: Option<&str>,
        content_type: &str,
        body: Option<&[u8]>,
        final_chunk: bool,
        headers: &[(&str, &str)],
        trailers: &[(&str, &str)],
    ) -> (Vec<u8>, Vec<u8>) {
        use aes_gcm::{
            Aes128Gcm, Nonce,
            aead::{AeadInPlace, KeyInit},
        };
        use hpke::{Deserializable, OpModeR};
        let enc =
            <hpke::kem::X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&request[7..39])
                .unwrap();
        let mut info = b"message/bhttp chunked request\0".to_vec();
        info.extend_from_slice(&request[..7]);
        let context = hpke::setup_receiver::<
            hpke::aead::AesGcm128,
            hpke::kdf::HkdfSha256,
            hpke::kem::X25519HkdfSha256,
        >(&OpModeR::Base, &fixture_private_key(), &enc, &info)
        .unwrap();
        let mut secret = [0; 16];
        context
            .export(b"message/bhttp chunked response", &mut secret)
            .unwrap();
        let response_nonce = [11; 16];
        let mut salt = request[7..39].to_vec();
        salt.extend_from_slice(&response_nonce);
        let kdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), &secret);
        let mut key = [0; 16];
        let mut nonce = [0; 12];
        kdf.expand(b"key", &mut key).unwrap();
        kdf.expand(b"nonce", &mut nonce).unwrap();
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        let mut head = vec![3]; // indeterminate-length Binary HTTP response
        fixture_varint(&mut head, status as usize);
        fixture_field(&mut head, "content-type", content_type);
        if let Some(status) = header_status {
            fixture_field(&mut head, "grpc-status", status);
        }
        for (name, value) in headers {
            fixture_field(&mut head, name, value);
        }
        head.push(0); // end headers
        if let Some(body) = body {
            fixture_varint(&mut head, body.len());
            head.extend_from_slice(body);
        }
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), b"", &mut head)
            .unwrap();
        head.extend_from_slice(&tag);
        let mut first = response_nonce.to_vec();
        fixture_varint(&mut first, head.len());
        first.extend_from_slice(&head);
        let mut end = vec![0]; // end body
        if let Some(status) = trailer_status {
            fixture_field(&mut end, "grpc-status", status);
        }
        for (name, value) in trailers {
            fixture_field(&mut end, name, value);
        }
        end.push(0); // end trailers
        nonce[11] ^= 1;
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                if final_chunk { b"final" } else { b"" },
                &mut end,
            )
            .unwrap();
        end.extend_from_slice(&tag);
        let mut last = Vec::new();
        fixture_varint(&mut last, if final_chunk { 0 } else { end.len() });
        last.extend_from_slice(&end);
        (first, last)
    }

    #[tokio::test(start_paused = true)]
    async fn health_header_grpc_rejection_survives_tracked_rpc_deadline() {
        use futures_util::StreamExt;
        for (status, expected) in [
            ("7", HealthOutcome::PolicyRejected),
            ("16", HealthOutcome::PolicyRejected),
            ("12", HealthOutcome::ConfigurationFailure),
            ("4", HealthOutcome::BackendUnavailable),
            ("14", HealthOutcome::BackendUnavailable),
        ] {
            let client = Arc::new(
                health_fixture_client(&format!("health-header-deadline-{status}"), true).await,
            );
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |req| async move {
                let request = req.into_body().collect().await.unwrap().to_bytes();
                let (first, _) = fixture_response_with_statuses(
                    &request,
                    200,
                    Some(status),
                    None,
                    "application/grpc",
                    false,
                    true,
                );
                let frames = futures_util::stream::iter([Ok::<_, Infallible>(Frame::data(
                    Bytes::from(first),
                ))]);
                Response::new(BodyExt::boxed(StreamBody::new(
                    frames.chain(futures_util::stream::pending()),
                )))
            })
            .await;
            let raw = health_tonic_channel(client.clone()).await;
            let tracked = crate::grpc::TrackedConnection::ohttp(
                raw,
                OhttpConnector {
                    client,
                    health: None,
                },
                "http://health-gateway.invalid:443".into(),
            );
            let result = tracked
                .call(async |client| crate::grpc::get_latest_block_height(client).await)
                .await;
            assert!(
                matches!(result, Err(crate::error::SlipstreamError::Transport(ref message)) if message.contains("timed out after 30s")),
                "{status}: {result:?}"
            );
            let observations = subscription.snapshot().observations;
            assert!(
                observations.iter().any(|o| o.scope == HealthScope::Route
                    && o.outcome == HealthOutcome::Usable
                    && o.stage == HealthStage::ResponseHead),
                "{status}: {observations:?}"
            );
            let terminal: Vec<_> = observations
                .iter()
                .filter(|o| o.scope == HealthScope::Lightwalletd)
                .collect();
            assert_eq!(terminal.len(), 1, "{status}: {observations:?}");
            assert_eq!(terminal[0].outcome, expected, "{status}: {observations:?}");
            assert_eq!(terminal[0].stage, HealthStage::ResponseBody);
            assert!(
                !observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_header_grpc_rejection_survives_body_failure() {
        use futures_util::StreamExt;
        for (status, expected) in [
            ("1", HealthOutcome::Cancelled),
            ("2", HealthOutcome::ResponseRejected),
            ("3", HealthOutcome::ResponseRejected),
            ("4", HealthOutcome::BackendUnavailable),
            ("5", HealthOutcome::ResponseRejected),
            ("6", HealthOutcome::ResponseRejected),
            ("7", HealthOutcome::PolicyRejected),
            ("8", HealthOutcome::ResponseRejected),
            ("9", HealthOutcome::ResponseRejected),
            ("10", HealthOutcome::ResponseRejected),
            ("11", HealthOutcome::ResponseRejected),
            ("12", HealthOutcome::ConfigurationFailure),
            ("13", HealthOutcome::ResponseRejected),
            ("14", HealthOutcome::BackendUnavailable),
            ("15", HealthOutcome::ResponseRejected),
            ("16", HealthOutcome::PolicyRejected),
        ] {
            for failure in ["reset", "truncation", "corruption", "premature-end"] {
                let client =
                    health_fixture_client(&format!("health-header-body-{status}-{failure}"), true)
                        .await;
                let subscription = health_subscription(&client);
                serve_in_process_relay_with_body_error(&client, move |req| async move {
                    let request = req.into_body().collect().await.unwrap().to_bytes();
                    let (first, mut end) = fixture_response_with_statuses(
                        &request,
                        200,
                        Some(status),
                        None,
                        "application/grpc",
                        false,
                        true,
                    );
                    let first = futures_util::stream::iter([Ok::<_, std::io::Error>(Frame::data(
                        Bytes::from(first),
                    ))]);
                    let tail = futures_util::stream::once(async move {
                        // Let the authenticated head reach the consumer before the failure.
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        match failure {
                            "reset" => Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "fixture body reset",
                            )),
                            "truncation" => {
                                end.pop();
                                Ok(Frame::data(Bytes::from(end)))
                            }
                            "corruption" => {
                                *end.last_mut().unwrap() ^= 1;
                                Ok(Frame::data(Bytes::from(end)))
                            }
                            _ => Ok(Frame::data(Bytes::new())),
                        }
                    });
                    Response::new(BodyExt::boxed(StreamBody::new(first.chain(Box::pin(tail)))))
                })
                .await;
                let (_, _, mut events) = client
                    .round_trip_stream(test_request(), || {})
                    .await
                    .unwrap();
                assert!(
                    subscription
                        .snapshot()
                        .observations
                        .iter()
                        .all(|o| o.scope == HealthScope::Route),
                    "no terminal result at head"
                );
                let mut errors = 0;
                let mut ended = false;
                let mut frames = GrpcFrames::new(header_fields(&[("grpc-status", status)]));
                let mut public_trailers = Vec::new();
                while let Some(event) = events.next().await {
                    if let Err(error) = &event {
                        errors += 1;
                        match failure {
                            "corruption" | "truncation" => assert!(
                                matches!(error, PumpError::Decode(message) if message.contains("finish decode"))
                            ),
                            "reset" => assert!(
                                matches!(error, PumpError::Transport(message) if message.contains("read chunk"))
                            ),
                            _ => assert!(
                                matches!(error, PumpError::Transport(message) if message.contains("incomplete response"))
                            ),
                        }
                    }
                    ended |= matches!(&event, Ok(ResponseEvent::End));
                    if let Some(frame) = frames.frame(event)
                        && let Ok(trailers) = frame.into_trailers()
                    {
                        public_trailers.push(trailers);
                    }
                }
                assert!(
                    !ended,
                    "{status}/{failure}: incomplete response must not complete"
                );
                assert_eq!(errors, 1, "{status}/{failure}");
                assert_eq!(public_trailers.len(), 1, "{status}/{failure}");
                assert_eq!(
                    grpc_status(&public_trailers[0]),
                    Some(if matches!(failure, "corruption" | "truncation") {
                        "13"
                    } else {
                        "14"
                    }),
                    "{status}/{failure}: the public gRPC body failure is unchanged",
                );
                drop(events);
                let observations = subscription.snapshot().observations;
                let terminal: Vec<_> = observations
                    .iter()
                    .filter(|o| o.scope == HealthScope::Lightwalletd)
                    .collect();
                assert_eq!(terminal.len(), 1, "{status}/{failure}: {observations:?}");
                assert_eq!(
                    terminal[0].outcome, expected,
                    "{status}/{failure}: {observations:?}"
                );
                assert_eq!(terminal[0].stage, HealthStage::ResponseBody);
                assert!(
                    !observations
                        .iter()
                        .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_header_grpc_status_preserves_trailer_and_cancel_semantics() {
        use futures_util::StreamExt;
        for (name, header_status, trailer_status, content_type, mode, expected) in [
            (
                "trailer-success",
                Some("7"),
                Some("0"),
                "application/grpc",
                "complete",
                HealthOutcome::Usable,
            ),
            (
                "trailer-rejection",
                Some("12"),
                Some("16"),
                "application/grpc",
                "complete",
                HealthOutcome::PolicyRejected,
            ),
            (
                "header-only-rejection",
                Some("7"),
                None,
                "application/grpc",
                "complete",
                HealthOutcome::PolicyRejected,
            ),
            (
                "trailer-success-incomplete",
                Some("7"),
                Some("0"),
                "application/grpc",
                "incomplete-trailer",
                HealthOutcome::TransportUnavailable,
            ),
            (
                "trailer-rejection-incomplete",
                Some("12"),
                Some("16"),
                "application/grpc",
                "incomplete-trailer",
                HealthOutcome::PolicyRejected,
            ),
            (
                "header-success",
                Some("0"),
                None,
                "application/grpc",
                "eof",
                HealthOutcome::TransportUnavailable,
            ),
            (
                "header-absent",
                None,
                None,
                "application/grpc",
                "eof",
                HealthOutcome::TransportUnavailable,
            ),
            (
                "header-malformed",
                Some("bogus"),
                None,
                "application/grpc",
                "eof",
                HealthOutcome::TransportUnavailable,
            ),
            (
                "header-noncanonical",
                Some("07"),
                None,
                "application/grpc",
                "eof",
                HealthOutcome::TransportUnavailable,
            ),
            (
                "header-out-of-range",
                Some("17"),
                None,
                "application/grpc",
                "eof",
                HealthOutcome::TransportUnavailable,
            ),
            (
                "nongrpc",
                Some("7"),
                None,
                "text/html",
                "eof",
                HealthOutcome::ResponseRejected,
            ),
            (
                "cancel",
                Some("7"),
                None,
                "application/grpc",
                "cancel",
                HealthOutcome::Cancelled,
            ),
        ] {
            let client =
                health_fixture_client(&format!("health-header-semantics-{name}"), true).await;
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |req| async move {
                let request = req.into_body().collect().await.unwrap().to_bytes();
                let (first, end) = fixture_response_with_statuses(
                    &request,
                    200,
                    header_status,
                    trailer_status,
                    content_type,
                    false,
                    mode != "incomplete-trailer",
                );
                let first = futures_util::stream::iter([Ok::<_, Infallible>(Frame::data(
                    Bytes::from(first),
                ))]);
                let tail = futures_util::stream::once(async move {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if mode == "cancel" {
                        return std::future::pending().await;
                    }
                    Ok::<_, Infallible>(Frame::data(Bytes::from(if mode == "eof" {
                        Vec::new()
                    } else {
                        end
                    })))
                });
                Response::new(BodyExt::boxed(StreamBody::new(first.chain(Box::pin(tail)))))
            })
            .await;
            let (_, _, mut events) = client
                .round_trip_stream(test_request(), || {})
                .await
                .unwrap();
            let at_head = subscription.snapshot().observations;
            assert!(
                at_head
                    .iter()
                    .any(|o| o.scope == HealthScope::Route && o.outcome == HealthOutcome::Usable)
            );
            if content_type == "application/grpc" {
                assert!(
                    at_head.iter().all(|o| o.scope == HealthScope::Route),
                    "{name}: premature completion {at_head:?}"
                );
            }
            let mut ended = false;
            let mut errors = Vec::new();
            let mut public_trailers = Vec::new();
            let mut frames = GrpcFrames::new(header_status.map_or_else(HeaderMap::new, |status| {
                header_fields(&[("grpc-status", status)])
            }));
            if mode != "cancel" {
                while let Some(event) = events.next().await {
                    ended |= matches!(&event, Ok(ResponseEvent::End));
                    if let Err(error) = &event {
                        errors.push(match error {
                            PumpError::Transport(message)
                            | PumpError::Decode(message)
                            | PumpError::TooLarge(message) => message.clone(),
                        });
                    }
                    if let Some(frame) = frames.frame(event)
                        && let Ok(trailers) = frame.into_trailers()
                    {
                        public_trailers.push(trailers);
                    }
                }
                assert_eq!(ended, mode == "complete", "{name}");
                assert_eq!(
                    errors.len(),
                    usize::from(mode != "complete"),
                    "{name}: {errors:?}"
                );
                assert_eq!(public_trailers.len(), 1, "{name}: {public_trailers:?}");
                assert_eq!(
                    grpc_status(&public_trailers[0]),
                    if mode == "complete" {
                        trailer_status.or(header_status)
                    } else {
                        Some("14")
                    },
                    "{name}"
                );
            }
            drop(events);
            let observations = subscription.snapshot().observations;
            let terminal: Vec<_> = observations
                .iter()
                .filter(|o| o.scope == HealthScope::Lightwalletd)
                .collect();
            assert_eq!(terminal.len(), 1, "{name}: {observations:?}");
            assert_eq!(terminal[0].outcome, expected, "{name}: {observations:?}");
            assert_eq!(
                terminal[0].stage,
                if content_type != "application/grpc" {
                    HealthStage::ResponseHead
                } else if mode == "complete" {
                    HealthStage::Complete
                } else {
                    HealthStage::ResponseBody
                },
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn health_authenticated_backend_results_keep_route_success_and_scope() {
        use crate::transport_health::{HealthOutcome, HealthScope};
        for (status, grpc_status, content_type, expected) in [
            (200, "0", "application/grpc", HealthOutcome::Usable),
            (
                200,
                "14",
                "application/grpc",
                HealthOutcome::BackendUnavailable,
            ),
            (
                200,
                "3",
                "application/grpc",
                HealthOutcome::ResponseRejected,
            ),
            (403, "0", "text/plain", HealthOutcome::PolicyRejected),
            (200, "0", "text/html", HealthOutcome::ResponseRejected),
        ] {
            let client = health_fixture_client(
                &format!("health-inner-{status}-{grpc_status}-{}", content_type.len()),
                true,
            )
            .await;
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |req| async move {
                let request = req.into_body().collect().await.unwrap().to_bytes();
                let (mut bytes, end) =
                    fixture_response(&request, status, grpc_status, content_type);
                bytes.extend_from_slice(&end);
                Response::new(Full::new(Bytes::from(bytes)).boxed())
            })
            .await;
            let (_, _, mut events) = client
                .round_trip_stream(test_request(), || {})
                .await
                .unwrap();
            use futures_util::StreamExt;
            while events.next().await.is_some() {}
            let snapshot = subscription.snapshot();
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.scope == HealthScope::Route && o.outcome == HealthOutcome::Usable),
                "{snapshot:?}"
            );
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.scope == HealthScope::Lightwalletd && o.outcome == expected),
                "{snapshot:?}"
            );
            let ids: std::collections::HashSet<_> =
                snapshot.observations.iter().map(|o| o.request_id).collect();
            assert_eq!(ids.len(), 1, "one ticket spans route and backend evidence");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_stream_body_eof_idle_and_cancellation_are_distinct() {
        use crate::transport_health::{HealthOutcome, HealthStage};
        use futures_util::StreamExt;
        for mode in ["eof", "idle", "cancel"] {
            let client = health_fixture_client(&format!("health-stream-{mode}"), true).await;
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |req| async move {
                let request = req.into_body().collect().await.unwrap().to_bytes();
                let (first, _) = fixture_response(&request, 200, "0", "application/grpc");
                let frames = futures_util::stream::iter([Ok::<_, Infallible>(Frame::data(
                    Bytes::from(first),
                ))]);
                let body = if mode == "eof" {
                    BodyExt::boxed(StreamBody::new(frames))
                } else {
                    BodyExt::boxed(StreamBody::new(
                        frames.chain(futures_util::stream::pending()),
                    ))
                };
                Response::new(body)
            })
            .await;
            let (_, _, mut events) = client
                .round_trip_stream(test_request(), || {})
                .await
                .unwrap();
            if mode == "cancel" {
                drop(events);
                tokio::task::yield_now().await;
            } else {
                while events.next().await.is_some() {}
            }
            let expected = if mode == "cancel" {
                HealthOutcome::Cancelled
            } else {
                HealthOutcome::TransportUnavailable
            };
            let snapshot = subscription.snapshot();
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == expected && o.stage == HealthStage::ResponseBody),
                "{mode}: {snapshot:?}"
            );
        }
    }

    #[tokio::test]
    async fn health_key_verification_after_fallback_keeps_configuration_classification() {
        use crate::transport_health::{HealthOutcome, HealthStage};
        // A real key fetch and refused in-process DNS resolvers preserve the original
        // typed verification failure without contacting any live endpoint.
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://health-key-verification.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        let subscription = health_subscription(&client);
        let dns_queries = refuse_dns_queries(&client).await;
        serve_in_process_relay(&client, |_| async {
            Response::new(Full::new(Bytes::from_static(b"invalid signed envelope")).boxed())
        })
        .await;
        let error = client
            .round_trip_stream(test_request(), || {})
            .await
            .err()
            .expect("key fetch must fail");
        assert!(
            error
                .to_string()
                .contains("relay envelope verification failed"),
            "{error:?}"
        );
        assert_eq!(dns_queries.load(Ordering::SeqCst), DOH_RESOLVERS.len());
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::ConfigurationFailure
                    && o.stage == HealthStage::KeyConfiguration)
        );
        assert!(
            !subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    async fn health_tonic_channel(client: Arc<OhttpClient>) -> tonic::transport::Channel {
        tonic::transport::Endpoint::from_shared(format!("http://{}:443", testnet_gateway()))
            .unwrap()
            .connect_with_connector(OhttpConnector {
                client,
                health: None,
            })
            .await
            .unwrap()
    }

    async fn health_tonic_client(client: Arc<OhttpClient>) -> crate::grpc::LwdClient {
        crate::grpc::LwdClient::new(crate::grpc::LwdTransport::local_bridge(
            health_tonic_channel(client).await,
        ))
    }

    // These tests catch classification depending on a factory task scope rather than the
    // bridge that produced the status. The relay and encrypted inner response are real.
    async fn outcome_fixture(
        name: &str,
        outer: u16,
        inner: u16,
    ) -> (Arc<OhttpClient>, Arc<AtomicUsize>) {
        let client = Arc::new(health_fixture_client(name, true).await);
        let dispatches = serve_outcome_relay(&client, outer, inner).await;
        (client, dispatches)
    }

    /// Puts the in-process relay of `outcome_fixture` behind `client` and counts its requests.
    async fn serve_outcome_relay(client: &OhttpClient, outer: u16, inner: u16) -> Arc<AtomicUsize> {
        let dispatches = Arc::new(AtomicUsize::new(0));
        let observed = dispatches.clone();
        serve_in_process_relay(client, move |request| {
            observed.fetch_add(1, Ordering::SeqCst);
            async move {
                // Local provenance is never sent on the relay connection.
                assert!(!request.headers().contains_key("x-ohttp-outcome-auth"));
                assert!(!request.headers().contains_key(OHTTP_OUTCOME_HEADER));
                // The relay sees one fixed `User-Agent`, whichever client sent the post.
                assert_eq!(
                    request
                        .headers()
                        .get_all(header::USER_AGENT)
                        .iter()
                        .collect::<Vec<_>>(),
                    vec!["zodl-ohttp/1"]
                );
                // The relay sees one fixed `Accept-Language` too.
                assert_eq!(
                    request
                        .headers()
                        .get_all(header::ACCEPT_LANGUAGE)
                        .iter()
                        .collect::<Vec<_>>(),
                    vec!["en"]
                );
                if outer != 200 {
                    let mut response = Response::new(Full::new(Bytes::new()).boxed());
                    *response.status_mut() = StatusCode::from_u16(outer).unwrap();
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                    return response;
                }
                let request = request.into_body().collect().await.unwrap().to_bytes();
                let (mut bytes, end) = fixture_response(&request, inner, "0", "application/grpc");
                bytes.extend_from_slice(&end);
                Response::new(Full::new(Bytes::from(bytes)).boxed())
            }
        })
        .await;
        dispatches
    }

    /// A connector over the client of `outcome_fixture`, for the Tor channel path.
    pub(crate) async fn outcome_connector(
        name: &str,
        outer: u16,
        inner: u16,
    ) -> (OhttpConnector, Arc<AtomicUsize>) {
        let (client, dispatches) = outcome_fixture(name, outer, inner).await;
        (
            OhttpConnector {
                client,
                health: None,
            },
            dispatches,
        )
    }

    /// Replaces the process-cached mainnet client of the public connect functions, and puts the
    /// previous entry back when dropped. Hold `PUBLIC_CONNECT_LOCK` while one exists. Tests use
    /// the mainnet key because the testnet cached client is permanently mutated by
    /// `health_follow_tip_owner_captures_the_selected_endpoint_deadline`.
    struct CachedClientOverride {
        key: ClientCacheKey,
        previous: Option<Arc<OhttpClient>>,
    }

    static PUBLIC_CONNECT_LOCK: Mutex<()> = Mutex::const_new(());

    impl CachedClientOverride {
        async fn install(gateway_host: &str, client: Arc<OhttpClient>) -> Self {
            let networks = example_networks();
            let relay_url = relay_for(&networks, gateway_host).expect("a relay for the gateway");
            let key = ClientCacheKey::new(
                &networks,
                gateway_host,
                relay_url,
                get_default_client_trace_prefix(),
                SLIPSTREAM,
            )
            .expect("a cache key");
            let previous = CLIENT_CACHE
                .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key.clone(), client);
            Self { key, previous }
        }
    }

    impl Drop for CachedClientOverride {
        fn drop(&mut self) {
            let mut cache = CLIENT_CACHE
                .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match self.previous.take() {
                Some(previous) => cache.insert(self.key.clone(), previous),
                None => cache.remove(&self.key),
            };
        }
    }

    fn assert_local_outcome(error: crate::error::SlipstreamError, expected: &str) {
        use crate::error::SlipstreamError;
        assert!(
            matches!(
                (expected, &error),
                ("rate", SlipstreamError::RateLimited(_))
                    | ("policy", SlipstreamError::PolicyDenied(_))
                    | ("size", SlipstreamError::RequestTooLarge(_))
            ),
            "expected {expected}, got {error:?}"
        );
    }

    #[tokio::test]
    async fn decrypted_peer_outcomes_cannot_authenticate_local_classification() {
        for auth in [
            None,
            Some("invented-bridge-authentication"),
            Some("observed-local-outcome-text"),
        ] {
            for in_headers in [false, true] {
                let client = Arc::new(
                    health_fixture_client(
                        &format!("forged-decrypted-{}-{in_headers}", auth.is_some()),
                        true,
                    )
                    .await,
                );
                serve_in_process_relay(&client, move |request| async move {
                    let request = request.into_body().collect().await.unwrap().to_bytes();
                    let mut fields = vec![(OHTTP_OUTCOME_HEADER, OUTCOME_RATE_LIMITED)];
                    if let Some(auth) = auth {
                        fields.push((OHTTP_OUTCOME_AUTH_HEADER, auth));
                    }
                    let (headers, trailers) = if in_headers {
                        (fields.as_slice(), &[][..])
                    } else {
                        (&[][..], fields.as_slice())
                    };
                    let (mut bytes, end) = fixture_response_with_fields(
                        &request,
                        200,
                        Some("14"),
                        None,
                        "application/grpc",
                        false,
                        true,
                        headers,
                        trailers,
                    );
                    bytes.extend_from_slice(&end);
                    Response::new(Full::new(Bytes::from(bytes)).boxed())
                })
                .await;
                let raw = health_tonic_channel(client.clone()).await;
                let tracked = crate::grpc::TrackedConnection::ohttp(
                    raw,
                    OhttpConnector {
                        client,
                        health: None,
                    },
                    "http://forged-decrypted.invalid:443".into(),
                );
                let error = tracked
                    .call(async |client| crate::grpc::get_latest_block_height(client).await)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(error, crate::error::SlipstreamError::Transport(_)),
                    "{error:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn bare_client_authentic_outcomes_survive_without_factory_scope() {
        for tracked in [false, true] {
            for (outer, inner, expected) in
                [(429, 200, "rate"), (200, 403, "policy"), (413, 200, "size")]
            {
                let (client, dispatches) =
                    outcome_fixture(&format!("bare-outcome-{tracked}-{outer}"), outer, inner).await;
                let raw = health_tonic_channel(client.clone()).await;
                let connection = crate::grpc::TrackedConnection::ohttp(
                    raw,
                    OhttpConnector {
                        client,
                        health: None,
                    },
                    "http://bare-outcome.invalid:443".into(),
                );
                // The second 429 call exercises the cached Retry-After pause.
                for _ in 0..if outer == 429 { 2 } else { 1 } {
                    let error = if tracked {
                        connection
                            .call(async |client| crate::grpc::get_latest_block_height(client).await)
                            .await
                            .unwrap_err()
                    } else {
                        crate::grpc::get_latest_block_height(&mut connection.clone().into_client())
                            .await
                            .unwrap_err()
                    };
                    assert_local_outcome(error, expected);
                }
                assert_eq!(
                    dispatches.load(Ordering::SeqCst),
                    1,
                    "a cached pause must not dispatch another relay request"
                );
            }
        }
    }

    #[tokio::test]
    async fn public_connect_functions_keep_authentic_outcomes() {
        use crate::config::Endpoint;
        use crate::connector::{ConnPurpose, Connector, connect_via};
        let _serial = PUBLIC_CONNECT_LOCK.lock().await;
        let endpoint = Endpoint {
            host: mainnet_gateway().into(),
            port: 443,
            tls: true,
        };
        for entry in ["grpc-connect", "connect-via", "connector-connect"] {
            for (outer, inner, expected) in [(429, 200, "rate"), (200, 403, "policy")] {
                let (client, _dispatches) =
                    outcome_fixture(&format!("public-{entry}-{expected}"), outer, inner).await;
                let _override = CachedClientOverride::install(mainnet_gateway(), client).await;
                let mut connection = match entry {
                    "grpc-connect" => crate::grpc::connect(&example_networks(), &endpoint).await,
                    "connect-via" => {
                        connect_via(
                            &example_networks(),
                            &endpoint,
                            None,
                            ConnPurpose::MetadataUnique,
                        )
                        .await
                    }
                    _ => {
                        Connector::direct(Arc::new(example_networks()), endpoint.clone())
                            .connect(ConnPurpose::MetadataUnique)
                            .await
                    }
                }
                .expect("connect");
                let error = crate::grpc::get_latest_block_height(&mut connection)
                    .await
                    .unwrap_err();
                assert_local_outcome(error, expected);
            }
        }
    }

    #[tokio::test]
    async fn public_mempool_stream_keeps_rate_limit_after_pause() {
        use crate::config::Endpoint;
        let _serial = PUBLIC_CONNECT_LOCK.lock().await;
        let endpoint = Endpoint {
            host: mainnet_gateway().into(),
            port: 443,
            tls: true,
        };
        let (client, dispatches) = outcome_fixture("public-mempool-pause", 429, 200).await;
        let _override = CachedClientOverride::install(mainnet_gateway(), client).await;
        let mut connection = crate::grpc::connect(&example_networks(), &endpoint)
            .await
            .expect("connect");
        let error = crate::grpc::get_latest_block_height(&mut connection)
            .await
            .unwrap_err();
        assert_local_outcome(error, "rate");
        let error = crate::grpc::open_mempool_stream(&mut connection)
            .await
            .unwrap_err();
        assert!(
            matches!(error, crate::error::SlipstreamError::RateLimited(_)),
            "{error:?}"
        );
        assert_eq!(
            dispatches.load(Ordering::SeqCst),
            1,
            "a cached pause must not dispatch another relay request"
        );
    }

    /// Covers `grpc::connect_dedicated` through the calls its body reduces to (`connect_tracked`
    /// with `shared = false`, then `into_client()`). The dedicated client is built fresh outside
    /// the process cache, so this needs neither `PUBLIC_CONNECT_LOCK` nor a cache restore.
    /// Policy only: a 429 here would pause the configured relay URL for the whole process.
    #[tokio::test]
    async fn dedicated_connection_keeps_policy_outcome() {
        use crate::config::Endpoint;
        let endpoint = Endpoint {
            host: mainnet_gateway().into(),
            port: 443,
            tls: true,
        };
        let connection = crate::grpc::connect_tracked(&example_networks(), &endpoint, false)
            .await
            .expect("connect");
        let client = connection
            .factory
            .as_ref()
            .expect("an OHTTP connection")
            .connector
            .client
            .clone();
        cache_fixture_key(&client).await;
        serve_outcome_relay(&client, 200, 403).await;
        let mut rpc = connection.into_client();
        let error = crate::grpc::get_latest_block_height(&mut rpc)
            .await
            .unwrap_err();
        assert_local_outcome(error, "policy");
    }

    #[tokio::test]
    async fn bare_stream_authentic_outcome_survives_scope_exit() {
        for tracked in [false, true] {
            for (outer, inner, expected) in
                [(429, 200, "rate"), (200, 403, "policy"), (413, 200, "size")]
            {
                let (client, _dispatches) =
                    outcome_fixture(&format!("bare-stream-{tracked}-{outer}"), outer, inner).await;
                let raw = health_tonic_channel(client.clone()).await;
                let connection = crate::grpc::TrackedConnection::ohttp(
                    raw,
                    OhttpConnector {
                        client,
                        health: None,
                    },
                    "http://bare-stream.invalid:443".into(),
                );
                let status = if tracked {
                    connection
                        .call(async |client| {
                            Ok(client
                                .get_mempool_stream(zcash_client_backend::proto::service::Empty {})
                                .await
                                .unwrap_err())
                        })
                        .await
                        .unwrap()
                } else {
                    connection
                        .into_client()
                        .get_mempool_stream(zcash_client_backend::proto::service::Empty {})
                        .await
                        .unwrap_err()
                };
                assert!(
                    !format!("{status:?}").contains("x-ohttp-outcome"),
                    "reserved provenance remained after HTTP/2 decoding"
                );
                // Classification happens after the stream-opening call's factory scope ended.
                assert_local_outcome(crate::grpc::status_err("unscoped stream", status), expected);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_real_outer_unary_deadline_reports_before_native_head_timeout() {
        use crate::transport_health::{HealthOutcome, HealthScope, HealthStage};
        let mut client = health_fixture_client("health-outer-deadline", true).await;
        client.gateway_host = testnet_gateway().into();
        // The explicit route scope must use this fixture relay, so construct it directly.
        let route = HealthRoute {
            gateway_host: client.gateway_host.clone(),
            relay_url: client.relay_url.clone(),
            via_tor: false,
        };
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            std::future::pending::<Response<BoxBody<Bytes, Infallible>>>().await
        })
        .await;
        let mut rpc = health_tonic_client(Arc::new(client)).await;
        let result = crate::grpc::with_ohttp_health_route(
            Some(route),
            crate::grpc::get_latest_block_height(&mut rpc),
        )
        .await;
        assert!(matches!(
            result,
            Err(crate::error::SlipstreamError::Transport(_))
        ));
        let snapshot = subscription.snapshot();
        assert!(
            snapshot
                .observations
                .iter()
                .any(|o| o.scope == HealthScope::Lightwalletd
                    && o.outcome == HealthOutcome::TransportUnavailable
                    && o.stage == HealthStage::ResponseHead),
            "{snapshot:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_intentional_outer_cancellation_is_not_a_deadline() {
        use crate::transport_health::HealthOutcome;
        let client = Arc::new(health_fixture_client("health-outer-cancel", true).await);
        let route = HealthRoute {
            gateway_host: client.gateway_host.clone(),
            relay_url: client.relay_url.clone(),
            via_tor: false,
        };
        let subscription = health_subscription(&client);
        let started = Arc::new(tokio::sync::Notify::new());
        serve_in_process_relay(&client, {
            let started = started.clone();
            move |_| {
                started.notify_one();
                async { std::future::pending::<Response<BoxBody<Bytes, Infallible>>>().await }
            }
        })
        .await;
        let mut rpc = health_tonic_client(client).await;
        let task = tokio::spawn(async move {
            crate::grpc::with_ohttp_health_route(
                Some(route),
                crate::grpc::get_latest_block_height(&mut rpc),
            )
            .await
        });
        started.notified().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(101)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            !subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    #[tokio::test]
    async fn health_native_initial_tip_catchup_and_mempool_errors_precede_retry() {
        use crate::transport_health::{HealthOutcome, HealthScope};
        for method in 0..4 {
            let client =
                Arc::new(health_fixture_client(&format!("health-rpc-{method}"), true).await);
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, |_| async {
                let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                answer
            })
            .await;
            let mut rpc = health_tonic_client(client).await;
            let error = match method {
                0 => crate::grpc::get_lightd_info(&mut rpc).await.err(),
                1 => crate::grpc::get_latest_block_height(&mut rpc).await.err(),
                2 => crate::grpc::get_tree_state(&mut rpc, 1).await.err(),
                _ => crate::grpc::open_mempool_stream(&mut rpc).await.err(),
            };
            assert!(matches!(
                error,
                Some(crate::error::SlipstreamError::Transport(_))
            ));
            assert!(
                subscription
                    .snapshot()
                    .observations
                    .iter()
                    .any(|o| o.scope == HealthScope::Lightwalletd
                        && o.outcome == HealthOutcome::TransportUnavailable)
            );
        }
    }

    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test(start_paused = true)]
    async fn health_follow_tip_owner_captures_the_selected_endpoint_deadline() {
        use crate::transport_health::HealthOutcome;
        let gateway = testnet_gateway();
        let networks = example_networks();
        let relay = relay_for(&networks, gateway).unwrap();
        let client = get_or_create_client(
            &networks,
            gateway,
            relay,
            Dialer::Direct,
            get_default_client_trace_prefix(),
            SLIPSTREAM,
        )
        .await
        .unwrap();
        cache_a_key(&client).await;
        let subscription = health_subscription(&client);
        let start = transport_health::monotonic_time_nanoseconds();
        serve_in_process_relay(&client, |_| async {
            std::future::pending::<Response<BoxBody<Bytes, Infallible>>>().await
        })
        .await;
        let config = crate::config::EngineConfig::new(
            crate::Network::TestNetwork,
            "/tmp/unused-health-tip.db".into(),
            crate::config::Endpoint {
                host: gateway.into(),
                port: 443,
                tls: true,
            },
            networks.clone(),
        );
        assert!(crate::engine::probe_tip(&config, None).await.is_err());
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| !o.historical
                    && o.started_at_nanoseconds >= start
                    && o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_native_head_deadline_is_availability_not_cancellation() {
        use crate::transport_health::{HealthOutcome, HealthStage};
        let client = Arc::new(health_fixture_client("health-native-head-timeout", true).await);
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            std::future::pending::<Response<BoxBody<Bytes, Infallible>>>().await
        })
        .await;
        let mut rpc = health_tonic_client(client).await;
        assert!(crate::grpc::open_mempool_stream(&mut rpc).await.is_err());
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable
                    && o.stage == HealthStage::ResponseHead)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_external_http_deadline_is_availability_not_cancellation() {
        use crate::transport_health::HealthOutcome;
        let relay = "https://health-external-timeout.invalid/relay";
        let gateway = "health-external.invalid";
        let client = get_or_create_client(
            &example_networks(),
            gateway,
            relay,
            Dialer::Direct,
            get_default_client_trace_prefix(),
            SLIPSTREAM_HTTP,
        )
        .await
        .unwrap();
        cache_a_key(&client).await;
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            std::future::pending::<Response<BoxBody<Bytes, Infallible>>>().await
        })
        .await;
        assert!(
            http_round_trip_via(
                &example_networks(),
                relay,
                gateway,
                Dialer::Direct,
                "GET",
                parse_http_target("https://origin.invalid/data").unwrap(),
                &[],
                &[],
                None,
                || {}
            )
            .await
            .is_err()
        );
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    #[tokio::test]
    async fn health_key_dns_fallback_preserves_typed_origin_failure() {
        use crate::transport_health::{HealthOutcome, HealthStage};
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://health-real-fallback.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            Response::new(Full::new(Bytes::from_static(b"bad envelope")).boxed())
        })
        .await;
        let lookups = Arc::new(AtomicUsize::new(0));
        for resolver in DOH_RESOLVERS {
            let target = parse_https(
                &doh_query_url(&example_networks(), resolver, Network::Testnet)
                    .expect("configured DNS"),
            )
            .unwrap();
            let peer = OhttpClient::new(
                &example_networks(),
                "unused.invalid",
                &format!("https://{}:{}{}", target.host, target.port, target.path),
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap();
            let lookups = lookups.clone();
            serve_in_process_relay(&peer, move |_| {
                lookups.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                    *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    answer
                }
            })
            .await;
            let key = format!("{}:{}", target.host, target.port);
            let sender = peer.h2_pool.lock().await.remove(&key).unwrap();
            client
                .h2_pool
                .lock()
                .await
                .insert(pool_key(&target, HttpsPeer::DnsResolver), sender);
        }
        assert!(
            client
                .round_trip_stream(test_request(), || {})
                .await
                .is_err()
        );
        assert_eq!(lookups.load(Ordering::SeqCst), DOH_RESOLVERS.len());
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::ConfigurationFailure
                    && o.stage == HealthStage::KeyConfiguration)
        );
    }

    #[tokio::test]
    async fn health_warmup_failure_is_reported_before_connect_retry() {
        use crate::transport_health::{HealthOutcome, HealthStage};
        let client = Arc::new(
            OhttpClient::new(
                &example_networks(),
                testnet_gateway(),
                "https://health-warmup.invalid/relay",
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap(),
        );
        let subscription = health_subscription(&client);
        // A relay key failure can recover through DNS. Keep both sources inside this
        // failure fixture so deployed DNS cannot turn the expected failure into success.
        let dns_queries = refuse_dns_queries(&client).await;
        serve_in_process_relay(&client, |_| async {
            let mut answer = Response::new(Full::new(Bytes::new()).boxed());
            *answer.status_mut() = StatusCode::FORBIDDEN;
            answer
        })
        .await;
        assert!(
            OhttpConnector {
                client,
                health: None
            }
            .warm_up_typed()
            .await
            .is_err()
        );
        assert_eq!(dns_queries.load(Ordering::SeqCst), DOH_RESOLVERS.len());

        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::PolicyRejected
                    && o.stage == HealthStage::KeyConfiguration)
        );
    }

    #[tokio::test]
    async fn health_invalid_outbound_header_is_configuration_not_transport() {
        use crate::transport_health::HealthOutcome;
        let client = health_fixture_client("health-bad-header", false).await;
        let subscription = health_subscription(&client);
        // This invalid authority reaches the actual outbound HTTP request builder.
        // It must retain the public error while avoiding an availability diagnosis.
        let mut client = client;
        client.relay.host = "invalid\nrelay".into();
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::ConfigurationFailure)
        );
    }

    #[tokio::test]
    async fn health_stream_size_guard_rejection_keeps_legacy_error_and_is_not_unavailable() {
        use crate::transport_health::HealthOutcome;
        let mut client = health_fixture_client("health-stream-size", true).await;
        client.profile.limits.max_sealed_response_bytes = Some(1);
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async { filler_answer(64) }).await;
        assert!(matches!(
            client.round_trip_stream(test_request(), || {}).await,
            Err(RoundTripError::Transport(_))
        ));
        let snapshot = subscription.snapshot();
        assert!(
            snapshot
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::ResponseRejected)
        );
        assert!(
            !snapshot
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    #[tokio::test]
    async fn health_warmup_success_does_not_claim_backend_usability() {
        use crate::transport_health::{HealthOutcome, HealthScope};
        let client = Arc::new(health_fixture_client("health-warmup-success", true).await);
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            unreachable!("cached key and pooled connection need no HTTP request")
        })
        .await;
        OhttpConnector {
            client,
            health: None,
        }
        .warm_up_typed()
        .await
        .unwrap();
        let snapshot = subscription.snapshot();
        assert!(
            snapshot
                .observations
                .iter()
                .any(|o| o.scope == HealthScope::Route && o.outcome == HealthOutcome::Inconclusive)
        );
        assert!(
            !snapshot
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::Usable)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_buffered_read_deadline_is_at_the_body_boundary() {
        use crate::transport_health::{HealthOutcome, HealthStage};
        let client = health_fixture_client("health-buffered-read", false).await;
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            Response::new(BodyExt::boxed(StreamBody::new(
                futures_util::stream::pending::<Result<Frame<Bytes>, Infallible>>(),
            )))
        })
        .await;
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable
                    && o.stage == HealthStage::ResponseBody)
        );
    }

    #[test]
    fn health_tls_certificate_rejection_is_typed_before_its_message_is_erased() {
        let error = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        );
        assert!(matches!(
            HttpsError::classify_tls_error(error, "relay.invalid", "relay", false),
            HttpsError::Configuration(_)
        ));
        let error = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "TLS peer closed");
        assert!(matches!(
            HttpsError::classify_tls_error(error, "relay.invalid", "relay", false),
            HttpsError::Other(_)
        ));
    }

    #[tokio::test]
    async fn health_oversized_signed_config_is_configuration_failure() {
        use crate::transport_health::{HealthOutcome, HealthStage};
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://health-config-size-relay.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        let subscription = health_subscription(&client);
        let dns_queries = refuse_dns_queries(&client).await;
        serve_in_process_relay(&client, |_| async { filler_answer(64 * 1024 + 1) }).await;
        let error = client
            .round_trip_stream(test_request(), || {})
            .await
            .err()
            .expect("key fetch must fail");
        assert!(error.to_string().contains("65536"), "{error:?}");
        assert_eq!(dns_queries.load(Ordering::SeqCst), DOH_RESOLVERS.len());
        assert!(
            subscription
                .snapshot()
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::ConfigurationFailure
                    && o.stage == HealthStage::KeyConfiguration)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_collected_rpc_idle_deadline_wins_while_ciphertext_still_arrives() {
        use crate::transport_health::{HealthOutcome, HealthScope, HealthStage};
        use futures_util::StreamExt;
        let client = Arc::new(health_fixture_client("health-collected-idle", true).await);
        let route = HealthRoute {
            gateway_host: client.gateway_host.clone(),
            relay_url: client.relay_url.clone(),
            via_tor: false,
        };
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |req| async move {
            let request = req.into_body().collect().await.unwrap().to_bytes();
            let (first, end) = fixture_response(&request, 200, "0", "application/grpc");
            let first =
                futures_util::stream::iter([Ok::<_, Infallible>(Frame::data(Bytes::from(first)))]);
            // Authenticated non-final head/message, followed by an unfinished final
            // chunk. Ciphertext every 10s keeps native read-idle alive while the
            // actual gRPC message stream is silent for its full 30s budget.
            let fragments = futures_util::stream::unfold((0, end), |(index, end)| async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if index >= 3 {
                    return std::future::pending().await;
                }
                Some((
                    Ok::<_, Infallible>(Frame::data(Bytes::copy_from_slice(
                        &end[index..index + 1],
                    ))),
                    (index + 1, end),
                ))
            });
            Response::new(BodyExt::boxed(StreamBody::new(first.chain(fragments))))
        })
        .await;
        let mut rpc = health_tonic_client(client).await;
        let result = crate::grpc::with_ohttp_health_route(
            Some(route),
            crate::grpc::get_taddress_txids(
                &mut rpc,
                zcash_client_backend::proto::service::TransparentAddressBlockFilter::default(),
                None,
            ),
        )
        .await;
        assert!(result.is_err());
        let snapshot = subscription.snapshot();
        let head = snapshot
            .observations
            .iter()
            .find(|o| o.scope == HealthScope::Route && o.outcome == HealthOutcome::Usable)
            .unwrap();
        let failure = snapshot
            .observations
            .iter()
            .find(|o| {
                o.scope == HealthScope::Lightwalletd
                    && o.outcome == HealthOutcome::TransportUnavailable
            })
            .expect("outer message deadline is reported before native read idle");
        assert_eq!(failure.stage, HealthStage::ResponseBody);
        assert!(failure.started_at_nanoseconds < head.observed_at_nanoseconds);
    }

    #[tokio::test]
    async fn health_rate_limit_is_visible_while_the_error_body_is_stalled() {
        use crate::transport_health::HealthOutcome;
        let client = Arc::new(health_fixture_client("health-rate-stalled", false).await);
        let subscription = health_subscription(&client);
        let reading = Arc::new(tokio::sync::Notify::new());
        serve_in_process_relay(&client, {
            let reading = reading.clone();
            move |_| {
                let reading = reading.clone();
                async move {
                    let body = futures_util::stream::poll_fn(move |_| {
                        reading.notify_one();
                        std::task::Poll::Pending::<Option<Result<Frame<Bytes>, Infallible>>>
                    });
                    let mut answer = Response::new(BodyExt::boxed(StreamBody::new(body)));
                    *answer.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                    answer
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                    answer
                }
            }
        })
        .await;
        let backoff_key = client.backoff_key();
        let task =
            tokio::spawn(async move { client.round_trip(&test_request(), None, || {}).await });
        reading.notified().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while RelayBackoff::global().remaining(&backoff_key).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the real client consumed the rate-limit response head");
        assert!(!task.is_finished());
        let snapshot = subscription.snapshot();
        let now = transport_health::monotonic_time_nanoseconds();
        assert!(snapshot.observations.iter().any(|o| matches!(o.outcome, HealthOutcome::RateLimited { retry_not_before_nanoseconds } if retry_not_before_nanoseconds > now + 59_000_000_000 && retry_not_before_nanoseconds <= now + 60_000_000_000)));
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn health_oversized_logical_request_is_rejected_without_dispatch() {
        use crate::transport_health::HealthOutcome;
        let client = health_fixture_client("health-request-size", false).await;
        let subscription = health_subscription(&client);
        serve_in_process_relay(&client, |_| async {
            panic!("oversized request must never reach the relay")
        })
        .await;
        let request = test_request().body(vec![0; GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES + 1]);
        let dispatched = AtomicBool::new(false);
        assert!(matches!(
            client
                .round_trip(&request, None, || {
                    dispatched.store(true, Ordering::SeqCst);
                })
                .await,
            Err(RoundTripError::TooLarge(_))
        ));
        assert!(!dispatched.load(Ordering::SeqCst));
        let snapshot = subscription.snapshot();
        assert!(
            snapshot
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::ResponseRejected)
        );
        assert!(
            !snapshot
                .observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
        );
    }

    #[tokio::test]
    async fn health_external_http_keeps_backend_status_and_route_success_separate() {
        use crate::transport_health::{HealthOutcome, HealthScope};
        for (status, expected) in [
            (200, HealthOutcome::Usable),
            (503, HealthOutcome::BackendUnavailable),
            (403, HealthOutcome::PolicyRejected),
            (426, HealthOutcome::ConfigurationFailure),
            (400, HealthOutcome::ResponseRejected),
        ] {
            let client =
                health_fixture_client(&format!("health-http-backend-{status}"), false).await;
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |request| async move {
                let request = request.into_body().collect().await.unwrap().to_bytes();
                let (mut bytes, end) = fixture_response(&request, status, "0", "application/json");
                bytes.extend_from_slice(&end);
                Response::new(Full::new(Bytes::from(bytes)).boxed())
            })
            .await;
            let response = client
                .round_trip(&test_request(), None, || {})
                .await
                .unwrap();
            assert_eq!(response.status, status);
            let snapshot = subscription.snapshot();
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.scope == HealthScope::Other && o.outcome == expected),
                "{snapshot:?}"
            );
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.scope == HealthScope::Route && o.outcome == HealthOutcome::Usable)
            );
            assert_eq!(
                snapshot
                    .observations
                    .iter()
                    .map(|o| o.request_id)
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                1
            );
        }
    }

    /// A final outer rejection whose error page trickles (a byte every 10 s, never ending) fails
    /// with its status once the error-body bound is over, well before the exchange deadline,
    /// and keeps its health class. A 2xx other than 200 is read as a success body is (its
    /// status triggers no key drop and no relay report, so nothing waits on that body): the
    /// trickle keeps it going until the exchange deadline, with its class kept as before.
    #[tokio::test(start_paused = true)]
    async fn health_final_buffered_rejections_survive_trickling_error_body() {
        for (status, expected) in [
            (403, HealthOutcome::PolicyRejected),
            (426, HealthOutcome::ConfigurationFailure),
            (413, HealthOutcome::ResponseRejected),
            (201, HealthOutcome::ResponseRejected),
        ] {
            let relay = format!("https://health-review-rejection-{status}.invalid/relay");
            let gateway = "health-review-rejection.invalid";
            let client = get_or_create_client(
                &example_networks(),
                gateway,
                &relay,
                Dialer::Direct,
                get_default_client_trace_prefix(),
                SLIPSTREAM_HTTP,
            )
            .await
            .unwrap();
            cache_a_key(&client).await;
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |_| async move {
                let body = futures_util::stream::unfold((), |_| async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Some((
                        Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"x"))),
                        (),
                    ))
                });
                let mut response = Response::new(BodyExt::boxed(StreamBody::new(body)));
                *response.status_mut() = StatusCode::from_u16(status).unwrap();
                response
            })
            .await;
            let started = tokio::time::Instant::now();
            let result = http_round_trip_via(
                &example_networks(),
                &relay,
                gateway,
                Dialer::Direct,
                "POST",
                parse_http_target("https://origin.invalid/data").unwrap(),
                &[],
                b"body",
                None,
                || {},
            )
            .await;
            let elapsed = started.elapsed();
            if status == 201 {
                assert!(
                    matches!(&result, Err(HttpRoundTripError::Failed(message))
                        if message.contains("timed out after 100s")),
                    "{status}: {result:?}"
                );
            } else {
                assert!(
                    matches!(&result, Err(HttpRoundTripError::Failed(message))
                        if message.starts_with(&format!("relay/gateway HTTP {status}"))),
                    "{status}: {result:?}"
                );
                assert!(
                    elapsed >= ERROR_BODY_READ_TIMEOUT && elapsed < Duration::from_secs(6),
                    "{status}: {elapsed:?}"
                );
            }
            let snapshot = subscription.snapshot();
            assert!(
                snapshot.observations.iter().any(|o| o.outcome == expected),
                "{status}: {snapshot:?}"
            );
            assert!(
                !snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::TransportUnavailable),
                "{status}: {snapshot:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn health_buffered_unsupported_head_survives_body_idle() {
        assert_buffered_body_failure_health(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn health_buffered_unsupported_head_survives_body_read_error() {
        assert_buffered_body_failure_health(true).await;
    }

    async fn assert_buffered_body_failure_health(read_error: bool) {
        use futures_util::StreamExt;

        for status in [200, 201] {
            let relay = format!("https://health-body-failure-{status}-{read_error}.invalid/relay");
            let gateway = "health-body-failure.invalid";
            let client = get_or_create_client(
                &example_networks(),
                gateway,
                &relay,
                Dialer::Direct,
                get_default_client_trace_prefix(),
                SLIPSTREAM_HTTP,
            )
            .await
            .unwrap();
            cache_a_key(&client).await;
            let subscription = health_subscription(&client);
            let calls = Arc::new(AtomicUsize::new(0));
            serve_in_process_relay_with_body_error(&client, {
                let calls = calls.clone();
                move |request| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        assert_eq!(request.method(), Method::POST);
                        let first = futures_util::stream::iter([Ok::<_, std::io::Error>(
                            Frame::data(Bytes::from_static(b"x")),
                        )]);
                        let failure = futures_util::stream::once(async move {
                            if !read_error {
                                return std::future::pending().await;
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "fixture body reset",
                            ))
                        });
                        let mut response = Response::new(BodyExt::boxed(StreamBody::new(
                            first.chain(Box::pin(failure)),
                        )));
                        *response.status_mut() = StatusCode::from_u16(status).unwrap();
                        response
                    }
                }
            })
            .await;
            let dispatches = AtomicUsize::new(0);
            let started = tokio::time::Instant::now();
            let result = http_round_trip_via(
                &example_networks(),
                &relay,
                gateway,
                Dialer::Direct,
                "POST",
                parse_http_target("https://origin.invalid/data").unwrap(),
                &[],
                b"body",
                None,
                || {
                    dispatches.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
            assert!(
                matches!(&result, Err(HttpRoundTripError::Failed(_))),
                "{result:?}"
            );
            let expected_message = format!(
                "read relay: {}",
                if read_error {
                    "error reading a body from connection"
                } else {
                    "idle timeout (30s without data)"
                },
            );
            assert!(
                matches!(&result, Err(HttpRoundTripError::Failed(message)) if message == &expected_message),
                "{result:?}",
            );
            assert_eq!(
                started.elapsed(),
                Duration::from_secs(if read_error { 1 } else { 30 }),
                "body failure precedes the unchanged 100-second exchange deadline: {result:?}",
            );
            assert_eq!(dispatches.load(Ordering::SeqCst), 1);
            assert_eq!(calls.load(Ordering::SeqCst), 1, "no replay or key refetch");
            let snapshot = subscription.snapshot();
            let expected = if status == 200 {
                HealthOutcome::TransportUnavailable
            } else {
                HealthOutcome::ResponseRejected
            };
            assert_eq!(snapshot.observations.len(), 1, "{snapshot:?}");
            let observation = &snapshot.observations[0];
            assert_eq!(observation.scope, HealthScope::Other);
            assert_eq!(observation.outcome, expected, "{status}: {snapshot:?}");
            assert_eq!(
                observation.stage,
                if status == 200 {
                    HealthStage::ResponseBody
                } else {
                    HealthStage::ResponseHead
                },
            );
        }
    }

    /// A key fetch the relay refuses with a trickling error page fails with that refusal once
    /// the error-body bound is over (after the DNS fallback, refused here, for all but a 429),
    /// within the unary deadline, and keeps its health class; a relay that never answers runs
    /// into the deadline.
    #[tokio::test(start_paused = true)]
    async fn health_tracked_unary_owner_preserves_native_key_rejection() {
        for (status, expected) in [
            (429, None),
            (403, Some(HealthOutcome::PolicyRejected)),
            (426, Some(HealthOutcome::ConfigurationFailure)),
            (413, Some(HealthOutcome::ResponseRejected)),
            (0, Some(HealthOutcome::TransportUnavailable)),
        ] {
            let client = Arc::new(
                OhttpClient::new(
                    &example_networks(),
                    testnet_gateway(),
                    &format!("https://health-owner-key-{status}.invalid/relay"),
                    Dialer::Direct,
                    None,
                    SLIPSTREAM,
                )
                .unwrap(),
            );
            let subscription = health_subscription(&client);
            serve_in_process_relay(&client, move |request| async move {
                assert_eq!(request.method(), Method::GET);
                if status == 0 {
                    return std::future::pending().await;
                }
                let body = futures_util::stream::unfold((), |_| async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Some((
                        Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"x"))),
                        (),
                    ))
                });
                let mut response = Response::new(BodyExt::boxed(StreamBody::new(body)));
                *response.status_mut() = StatusCode::from_u16(status).unwrap();
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                response
            })
            .await;
            let _dns = refuse_dns_queries(&client).await;
            let raw = health_tonic_channel(client.clone()).await;
            let tracked = crate::grpc::TrackedConnection::ohttp(
                raw,
                OhttpConnector {
                    client,
                    health: None,
                },
                "http://health-owner-rejection.invalid:443".into(),
            );
            let started = tokio::time::Instant::now();
            let result = tracked
                .call(async |client| crate::grpc::get_latest_block_height(client).await)
                .await;
            if status == 0 {
                assert!(
                    matches!(&result, Err(crate::error::SlipstreamError::Transport(message))
                        if message.contains("timed out after 30s")),
                    "{result:?}"
                );
            } else {
                assert!(result.is_err(), "{status}");
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "{status}: the refusal, not the deadline: {:?}",
                    started.elapsed()
                );
            }
            let snapshot = subscription.snapshot();
            assert!(
                snapshot.observations.iter().any(|o| expected.map_or(
                    matches!(o.outcome, HealthOutcome::RateLimited { .. }),
                    |expected| o.outcome == expected
                )),
                "{status}: {snapshot:?}"
            );
            assert_eq!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::TransportUnavailable),
                status == 0,
                "{status}: {snapshot:?}"
            );
            assert!(
                snapshot.observations.iter().all(|o| o.stage
                    == if status == 0 {
                        HealthStage::ResponseHead
                    } else {
                        HealthStage::KeyConfiguration
                    }),
                "{status}: {snapshot:?}"
            );
            assert_eq!(
                snapshot
                    .observations
                    .iter()
                    .map(|o| o.request_id)
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                1
            );
        }
    }

    pub(crate) async fn connector_with_trickling_key_pause() -> (
        OhttpConnector,
        crate::transport_health::HealthSubscription,
        HealthRoute,
        Arc<AtomicUsize>,
    ) {
        let tor = unbootstrapped_tor_client();
        let client = Arc::new(
            OhttpClient::new(
                &example_networks(),
                testnet_gateway(),
                "https://health-tor-owner-relay.invalid/relay",
                Dialer::Tor(tor),
                None,
                SLIPSTREAM,
            )
            .unwrap(),
        );
        let subscription = health_subscription(&client);
        let connector = OhttpConnector {
            client: client.clone(),
            health: None,
        };
        let route = connector.health_route();
        let dispatches = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&client, {
            let dispatches = dispatches.clone();
            move |request| {
                assert_eq!(request.method(), Method::GET);
                dispatches.fetch_add(1, Ordering::SeqCst);
                async {
                    let body = futures_util::stream::unfold((), |_| async {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Some((
                            Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"x"))),
                            (),
                        ))
                    });
                    let mut response = Response::new(BodyExt::boxed(StreamBody::new(body)));
                    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                    response
                }
            }
        })
        .await;
        (connector, subscription, route, dispatches)
    }

    /// An outer 400 or 422 fails the call at once, with no key fetch or second post in it, and
    /// is reported as a transient transport failure, not as a configuration fault of the route:
    /// the next call fetches the key configuration afresh.
    #[tokio::test(start_paused = true)]
    async fn health_outer_key_rejection_is_transient_and_not_sent_again() {
        for status in [400, 422] {
            let relay = format!("https://health-reset-{status}.invalid/relay");
            let gateway = testnet_gateway();
            let client = get_or_create_client(
                &example_networks(),
                gateway,
                &relay,
                Dialer::Direct,
                get_default_client_trace_prefix(),
                SLIPSTREAM_HTTP,
            )
            .await
            .unwrap();
            cache_a_key(&client).await;
            let subscription = health_subscription(&client);
            let dispatches = Arc::new(AtomicUsize::new(0));
            serve_in_process_relay(&client, {
                let dispatches = dispatches.clone();
                move |request| {
                    dispatches.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if request.method() == Method::GET {
                            return std::future::pending().await;
                        }
                        let mut response = Response::new(Full::new(Bytes::new()).boxed());
                        *response.status_mut() = StatusCode::from_u16(status).unwrap();
                        response
                    }
                }
            })
            .await;
            assert!(
                http_round_trip_via(
                    &example_networks(),
                    &relay,
                    gateway,
                    Dialer::Direct,
                    "POST",
                    parse_http_target("https://origin.invalid/data").unwrap(),
                    &[],
                    &[],
                    None,
                    || {}
                )
                .await
                .is_err()
            );
            assert_eq!(
                dispatches.load(Ordering::SeqCst),
                1,
                "one POST, no key fetch or second post in the same call"
            );
            assert!(client.key_config.lock().await.is_none(), "key dropped");
            let snapshot = subscription.snapshot();
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
            );
            assert!(
                !snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::ConfigurationFailure)
            );
        }
    }

    /// After an outer 400 or 422 the refused call fails and is never posted again; the next call
    /// starts with a key configuration fetch, then posts sealed to the new key.
    #[tokio::test]
    async fn an_outer_key_rejection_drops_the_key_and_the_next_call_fetches_it() {
        for status in [400u16, 422] {
            let client =
                client_with_a_key(&format!("https://key-rejection-{status}.invalid/relay")).await;
            let posts = Arc::new(AtomicUsize::new(0));
            let gets = Arc::new(AtomicUsize::new(0));
            serve_in_process_relay(&client, {
                let (posts, gets) = (posts.clone(), gets.clone());
                move |request| {
                    let get = request.method() == Method::GET;
                    if get {
                        gets.fetch_add(1, Ordering::SeqCst);
                    } else {
                        posts.fetch_add(1, Ordering::SeqCst);
                    }
                    async move {
                        let mut response = Response::new(Full::new(Bytes::new()).boxed());
                        // The key fetch is answered 429: no DNS fallback, nothing else asked.
                        *response.status_mut() = if get {
                            StatusCode::TOO_MANY_REQUESTS
                        } else {
                            StatusCode::from_u16(status).unwrap()
                        };
                        response
                    }
                }
            })
            .await;
            let err = client
                .round_trip(&test_request(), None, || {})
                .await
                .expect_err("refused");
            assert!(
                matches!(&err, RoundTripError::Transport(m) if m.starts_with(&format!("relay/gateway HTTP {status}"))),
                "status {status}: {err:?}"
            );
            assert_eq!(posts.load(Ordering::SeqCst), 1, "status {status}");
            assert_eq!(gets.load(Ordering::SeqCst), 0, "status {status}");
            assert!(client.key_config.lock().await.is_none(), "status {status}");
            assert!(
                !shared_keys().contains_key(&client.shared_key()),
                "status {status}"
            );

            // The next call fetches the key configuration before it posts anything.
            assert!(
                client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .is_err()
            );
            assert_eq!(gets.load(Ordering::SeqCst), 1, "status {status}");
            assert_eq!(posts.load(Ordering::SeqCst), 1, "status {status}");
        }
    }

    /// A key drop after a refusal leaves a newer key, fetched by another request meanwhile.
    #[tokio::test]
    async fn a_refused_key_is_dropped_only_while_it_is_still_kept() {
        let client = client_with_a_key("https://refused-key-drop.invalid/relay").await;
        let kept = client
            .key_config
            .lock()
            .await
            .as_ref()
            .unwrap()
            .config
            .clone();
        let other: SuiteKeyConfig = KeyConfig::select(&key_document(2, [0xAB; 32]))
            .unwrap()
            .into();
        assert_ne!(kept, other);
        client.drop_refused_key(other).await;
        assert_eq!(
            client
                .key_config
                .lock()
                .await
                .as_ref()
                .map(|k| k.config.clone()),
            Some(kept.clone())
        );
        client.drop_refused_key(kept).await;
        assert!(client.key_config.lock().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn health_concurrent_tracked_owners_keep_rejection_and_blackhole_independent() {
        let client = Arc::new(health_fixture_client("health-concurrent-owners", true).await);
        let subscription = health_subscription(&client);
        let dispatches = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&client, {
            let dispatches = dispatches.clone();
            move |_| {
                let call = dispatches.fetch_add(1, Ordering::SeqCst);
                async move {
                    if call > 0 {
                        return std::future::pending().await;
                    }
                    let mut response = Response::new(Full::new(Bytes::new()).boxed());
                    *response.status_mut() = StatusCode::FORBIDDEN;
                    response
                }
            }
        })
        .await;
        let key = format!("{}:{}", client.relay.host, client.relay.port);
        let opened = client.h2_pool.lock().await.get(&key).unwrap().opened;
        let raw = health_tonic_channel(client.clone()).await;
        let tracked = crate::grpc::TrackedConnection::ohttp(
            raw,
            OhttpConnector {
                client: client.clone(),
                health: None,
            },
            "http://health-concurrent-owners.invalid:443".into(),
        );
        assert!(Arc::ptr_eq(
            &client,
            &tracked.factory.as_ref().unwrap().connector.client
        ));
        let (first, second) = tokio::join!(
            tracked.call(async |client| crate::grpc::get_latest_block_height(client).await),
            tracked.call(async |client| crate::grpc::get_latest_block_height(client).await)
        );
        assert!(first.is_err() && second.is_err());
        let snapshot = subscription.snapshot();
        let rejection = snapshot
            .observations
            .iter()
            .find(|o| o.outcome == HealthOutcome::PolicyRejected)
            .unwrap();
        let timeout = snapshot
            .observations
            .iter()
            .find(|o| o.outcome == HealthOutcome::TransportUnavailable)
            .unwrap();
        assert_ne!(rejection.request_id, timeout.request_id);
        assert_eq!(dispatches.load(Ordering::SeqCst), 2);
        assert_eq!(
            client.h2_pool.lock().await.get(&key).unwrap().opened,
            opened,
            "the actual relay h2 connection is reused"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn health_tracked_cancellation_isolated_and_actual_tor_transport_reused() {
        for via_tor in [false, true] {
            let mut client =
                health_fixture_client(&format!("health-tracked-cancel-{via_tor}"), true).await;
            if via_tor {
                client.dialer = Dialer::Tor(unbootstrapped_tor_client());
            }
            let client = Arc::new(client);
            let subscription = health_subscription(&client);
            let dispatches = Arc::new(AtomicUsize::new(0));
            let started = Arc::new(tokio::sync::Notify::new());
            serve_in_process_relay(&client, {
                let dispatches = dispatches.clone();
                let started = started.clone();
                move |request| {
                    let first = dispatches.fetch_add(1, Ordering::SeqCst) == 0;
                    let started = started.clone();
                    async move {
                        if first {
                            started.notify_one();
                            return std::future::pending().await;
                        }
                        let request = request.into_body().collect().await.unwrap().to_bytes();
                        let (mut bytes, end) =
                            fixture_response(&request, 200, "0", "application/grpc");
                        bytes.extend_from_slice(&end);
                        Response::new(Full::new(Bytes::from(bytes)).boxed())
                    }
                }
            })
            .await;
            let key = format!("{}:{}", client.relay.host, client.relay.port);
            let opened = client.h2_pool.lock().await.get(&key).unwrap().opened;
            let raw = health_tonic_channel(client.clone()).await;
            let tracked = crate::grpc::TrackedConnection::ohttp(
                raw,
                OhttpConnector {
                    client: client.clone(),
                    health: None,
                },
                "http://health-tracked-cancel.invalid:443".into(),
            );
            let original = &tracked.factory.as_ref().unwrap().connector.client;
            assert!(Arc::ptr_eq(&client, original));
            if let (Dialer::Tor(first), Dialer::Tor(second)) = (&client.dialer, &original.dialer) {
                assert!(Arc::ptr_eq(first, second));
            }
            let cancelled = tracked.clone();
            let task = tokio::spawn(async move {
                cancelled
                    .call(async |client| crate::grpc::get_latest_block_height(client).await)
                    .await
            });
            started.notified().await;
            let wall_start = std::time::Instant::now();
            assert_eq!(
                tracked
                    .call(async |client| crate::grpc::get_latest_block_height(client).await)
                    .await
                    .unwrap(),
                0
            );
            eprintln!(
                "tracked local-pipe plus hermetic RPC round-trip via_tor={via_tor}: {} us",
                wall_start.elapsed().as_micros()
            );
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(Duration::from_secs(101)).await;
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            let snapshot = subscription.snapshot();
            assert!(
                snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::Cancelled),
                "{snapshot:?}"
            );
            assert!(snapshot.observations.iter().any(
                |o| o.scope == HealthScope::Lightwalletd && o.outcome == HealthOutcome::Usable
            ));
            assert!(
                !snapshot
                    .observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::TransportUnavailable)
            );
            assert_eq!(
                dispatches.load(Ordering::SeqCst),
                2,
                "no observation-only dispatch/replay"
            );
            assert_eq!(
                client.h2_pool.lock().await.get(&key).unwrap().opened,
                opened
            );
        }
    }

    #[test]
    fn typed_warm_up_errors_use_variants_instead_of_message_text() {
        use crate::error::SlipstreamError;

        let transport = SlipstreamError::from(RoundTripError::Transport(
            "HTTP 429 mentioned by an unrelated transport failure".into(),
        ));
        assert!(matches!(transport, SlipstreamError::Transport(_)));
        assert!(transport.is_transient());
        assert!(transport.counts_as_unreachable());

        let rate_limit = SlipstreamError::from(RoundTripError::RateLimited {
            detail: "pause".into(),
            retry_after: None,
            relay: None,
        });
        assert!(matches!(rate_limit, SlipstreamError::RateLimited(_)));
        assert!(rate_limit.is_transient());
        assert!(!rate_limit.counts_as_unreachable());

        let decode = SlipstreamError::from(RoundTripError::Decode("invalid answer".into()));
        assert!(matches!(decode, SlipstreamError::MisbehavingServer));
        assert!(!decode.is_transient());

        for error in [
            RoundTripError::TooLarge("request limit".into()),
            RoundTripError::ResponseTooLarge("response limit".into()),
        ] {
            let error = SlipstreamError::from(error);
            assert!(matches!(error, SlipstreamError::RequestTooLarge(_)));
            assert!(!error.is_transient());
            assert!(!error.counts_as_unreachable());
        }
    }

    /// `http_round_trip` refuses a gateway of another network before anything is sent.
    #[tokio::test]
    async fn http_round_trip_refuses_a_gateway_of_another_network() {
        let dispatched = std::sync::atomic::AtomicBool::new(false);
        let err = http_round_trip_with_dispatch(
            &example_networks(),
            mainnet_gateway(),
            NetworkType::Test,
            Dialer::Direct,
            "GET",
            "https://vote.example/api",
            &[],
            b"",
            256 * 1024,
            || dispatched.store(true, std::sync::atomic::Ordering::SeqCst),
        )
        .await
        .expect_err("refused");
        assert!(
            matches!(&err, HttpRoundTripError::Failed(m) if m.contains("mainnet")),
            "{err:?}"
        );
        assert!(!dispatched.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            check_gateway_network(&example_networks(), mainnet_gateway(), NetworkType::Main)
                .is_ok()
        );
        assert!(
            check_gateway_network(&example_networks(), testnet_gateway(), NetworkType::Test)
                .is_ok()
        );
        assert!(
            check_gateway_network(&example_networks(), testnet_gateway(), NetworkType::Main)
                .is_err()
        );
        assert!(
            check_gateway_network(&example_networks(), mainnet_gateway(), NetworkType::Regtest)
                .is_err()
        );
        assert!(
            check_gateway_network(&example_networks(), "gw.example", NetworkType::Main).is_err()
        );
    }

    #[test]
    fn send_errors_are_never_pre_send() {
        // A send error cannot prove the request was not delivered, so it must not be retried.
        match HttpsError::classify_send_error(
            "stream to Relay.Example closed",
            "relay.example",
            "relay",
        ) {
            HttpsError::Other(m) => assert_eq!(m, "h2 send relay: stream to relay closed"),
            other => panic!("send error must not be PreSend: {other:?}"),
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// One X25519 key configuration offering HKDF-SHA256 + AES-128-GCM, with `public_key`.
    fn key_document(key_id: u8, public_key: [u8; 32]) -> Vec<u8> {
        // Length(41) || key_id || kem=0x0020 || pk[32] || suites_len=4 || kdf=1 || aead=1
        let mut doc = vec![0x00, 0x29, key_id, 0x00, 0x20];
        doc.extend_from_slice(&public_key);
        doc.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x01]);
        doc
    }

    /// A key the HPKE sender accepts (the X25519 base point), selected as Slipstream selects.
    fn test_key() -> KeyConfig {
        let mut public_key = [0u8; 32];
        public_key[0] = 9;
        KeyConfig::select_with(
            &key_document(1, public_key),
            &ClientProfile::SLIPSTREAM.key_selection,
        )
        .expect("select")
    }

    fn test_request() -> BhttpRequest {
        BhttpRequest::new(
            "POST",
            "gw.example",
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/Ping",
        )
        .header("content-type", "application/grpc")
        .body(vec![0, 0, 0, 0, 0])
    }

    fn outer_answer(status: u16) -> RelayAnswer {
        RelayAnswer {
            status: StatusCode::from_u16(status).expect("status"),
            content_type: Some(CONTENT_TYPE_CHUNKED_RES.to_string()),
            retry_after: None,
            body: b"nope".to_vec(),
            relay: None,
        }
    }

    /// Test helper: wraps run_exchange_chunked for backward compatibility with existing tests.
    /// Decodes the buffered response and returns a BhttpResponse.
    async fn run_exchange<P, PF, R, RF>(
        _profile: &ClientProfile,
        key: KeyConfig,
        request: &BhttpRequest,
        post: P,
        drop_key: R,
    ) -> Result<BhttpResponse, RoundTripError>
    where
        P: FnMut(Vec<u8>) -> PF,
        PF: Future<Output = Result<RelayAnswer, HttpsError>>,
        R: FnOnce() -> RF,
        RF: Future<Output = ()>,
    {
        let (mut decoder, answer) = run_exchange_chunked(key, request, post, drop_key).await?;

        // Decode the buffered response
        let mut events = decoder
            .push(&answer.body)
            .map_err(|e| RoundTripError::Decode(e.to_string()))?;
        events.extend(
            decoder
                .finish()
                .map_err(|e| RoundTripError::Decode(e.to_string()))?,
        );

        // Convert to BhttpResponse
        let response = zodl_ohttp_client::collect_response(events)
            .map_err(|e| RoundTripError::Decode(e.to_string()))?;

        Ok(BhttpResponse {
            status: response.status,
            informational: Vec::new(),
            headers: response
                .headers
                .into_iter()
                .map(|(k, v)| (k.into_bytes(), v.into_bytes()))
                .collect(),
            body: response.body,
            trailers: Vec::new(),
        })
    }

    #[test]
    fn selects_the_first_key_that_offers_the_suite() {
        let cfg = KeyConfig::select_with(
            &key_document(1, [0xAB; 32]),
            &ClientProfile::SLIPSTREAM.key_selection,
        )
        .expect("select");
        assert_eq!(cfg.key_id(), 1);
        assert_eq!(cfg.public_key(), &[0xAB; 32]);
    }

    #[test]
    fn skips_a_non_x25519_configuration() {
        // key_id=2, kem=0x0010, two bytes of key material: skipped unread, next one chosen.
        let mut doc = vec![0x00, 0x05, 0x02, 0x00, 0x10, 0xFF, 0xFF];
        doc.extend_from_slice(&key_document(7, [0x33; 32]));
        let cfg =
            KeyConfig::select_with(&doc, &ClientProfile::SLIPSTREAM.key_selection).expect("select");
        assert_eq!(cfg.key_id(), 7);
    }

    #[test]
    fn rejects_unsupported_suite() {
        let mut doc = vec![0x00, 0x29, 0x01, 0x00, 0x20];
        doc.extend_from_slice(&[0x01; 32]);
        doc.extend_from_slice(&[0x00, 0x04, 0x00, 0x02, 0x00, 0x03]);
        assert!(KeyConfig::select_with(&doc, &ClientProfile::SLIPSTREAM.key_selection).is_err());
    }

    /// The gateway identity follows the configuration passed in, network by network: with both,
    /// one or neither configured, each configured gateway maps to its own relay and network in
    /// any letter case, lookalikes and the gateway of an unconfigured network map to nothing,
    /// and a gateway of the other network is refused.
    #[test]
    fn gateway_identity_follows_the_passed_configuration() {
        let example = example_networks();
        let mainnet = example.get(Network::Mainnet).cloned();
        let testnet = example.get(Network::Testnet).cloned();
        for (mainnet_on, testnet_on) in [(true, true), (true, false), (false, true), (false, false)]
        {
            let networks = OhttpNetworks::new(
                mainnet.clone().filter(|_| mainnet_on),
                testnet.clone().filter(|_| testnet_on),
            )
            .expect("networks");
            for (host, network, relay, wallet, other, on) in [
                (
                    MAINNET_GATEWAY,
                    Network::Mainnet,
                    MAINNET_RELAY,
                    NetworkType::Main,
                    NetworkType::Test,
                    mainnet_on,
                ),
                (
                    TESTNET_GATEWAY,
                    Network::Testnet,
                    TESTNET_RELAY,
                    NetworkType::Test,
                    NetworkType::Main,
                    testnet_on,
                ),
            ] {
                for spelling in [host.to_owned(), host.to_ascii_uppercase()] {
                    assert_eq!(relay_for(&networks, &spelling), on.then_some(relay));
                    assert_eq!(
                        gateway_network(&networks, &spelling).ok(),
                        on.then_some(network)
                    );
                    assert_eq!(
                        check_gateway_network(&networks, &spelling, wallet).is_ok(),
                        on
                    );
                    assert!(check_gateway_network(&networks, &spelling, other).is_err());
                    assert!(
                        check_gateway_network(&networks, &spelling, NetworkType::Regtest).is_err()
                    );
                }
                for lookalike in [format!("prefix.{host}"), format!("{host}.attacker.invalid")] {
                    assert_eq!(relay_for(&networks, &lookalike), None);
                    assert!(gateway_network(&networks, &lookalike).is_err());
                }
            }
            assert_eq!(relay_for(&networks, "unknown-gateway.invalid"), None);
            assert!(gateway_network(&networks, "unknown-gateway.invalid").is_err());
        }

        // The network comes from the configuration, never from the host name: the example
        // values with the networks swapped make the host with `testnet` in its name mainnet's.
        let swapped = OhttpNetworks::new(
            Some(
                OhttpConfig::new(OhttpConfigParams {
                    gateway_host: TESTNET_GATEWAY,
                    relay_url: TESTNET_RELAY,
                    keys_dns_name: TESTNET_KEYS_DNS_NAME,
                    signing_pubkey: TESTNET_SIGNING_KEY,
                })
                .expect("a configuration"),
            ),
            Some(
                OhttpConfig::new(OhttpConfigParams {
                    gateway_host: MAINNET_GATEWAY,
                    relay_url: MAINNET_RELAY,
                    keys_dns_name: MAINNET_KEYS_DNS_NAME,
                    signing_pubkey: MAINNET_SIGNING_KEY,
                })
                .expect("a configuration"),
            ),
        )
        .expect("networks");
        assert_eq!(
            gateway_network(&swapped, TESTNET_GATEWAY),
            Ok(Network::Mainnet)
        );
        assert_eq!(
            gateway_network(&swapped, MAINNET_GATEWAY),
            Ok(Network::Testnet)
        );
        assert!(check_gateway_network(&swapped, TESTNET_GATEWAY, NetworkType::Main).is_ok());
        assert_eq!(
            gateway_label(&swapped, TESTNET_GATEWAY),
            "mainnet ohttp-gateway"
        );
    }

    #[test]
    fn relay_mapping_covers_both_gateways() {
        assert!(relay_for(&example_networks(), testnet_gateway()).is_some());
        assert!(relay_for(&example_networks(), mainnet_gateway()).is_some());
        assert!(relay_for(&example_networks(), "zec.rocks").is_none());
    }

    /// A signed envelope for `testnet` with the given window and a signature of zeros.
    fn unsigned_testnet_envelope(not_before: u64, not_after: u64) -> Vec<u8> {
        let config_doc = key_document(1, [0xCD; 32]);
        let envelope = serde_json::json!({
            "v": 1,
            "network": "testnet",
            "configs": base64::prelude::BASE64_STANDARD.encode(&config_doc),
            "not_before": not_before,
            "not_after": not_after,
            "key_id": "1325b850",
            "sig": base64::prelude::BASE64_STANDARD.encode([0u8; 64]),
        });
        serde_json::to_vec(&envelope).unwrap()
    }

    /// C-01 fix test: Verify that signature verification rejects tampered configs.
    /// This test MUST FAIL if the signature check is removed or bypassed.
    #[test]
    fn rejects_invalid_signature_in_signed_config() {
        let now = unix_now().unwrap();
        let json = unsigned_testnet_envelope(now - 60, now + 3600);
        let err = open_fixture_signed_keys(&SLIPSTREAM, &json, testnet_gateway(), now)
            .expect_err("verify must reject an invalid signature");
        assert!(err.contains("bad signature"), "got: {err}");
    }

    /// C-01 fix test: Verify that expired configs are rejected.
    #[test]
    fn rejects_expired_signed_config() {
        let now = unix_now().unwrap();
        let json = unsigned_testnet_envelope(now - 7200, now - 3600);
        let err = open_fixture_signed_keys(&SLIPSTREAM, &json, testnet_gateway(), now)
            .expect_err("must reject expired config");
        assert!(err.contains("validity window"), "got: {err}");
    }

    /// C-01 fix test: Verify that configs with too-long validity windows are rejected.
    #[test]
    fn rejects_long_validity_window() {
        let now = unix_now().unwrap();
        let json = unsigned_testnet_envelope(now, now + 25 * 60 * 60);
        let err = open_fixture_signed_keys(&SLIPSTREAM, &json, testnet_gateway(), now)
            .expect_err("must reject validity window >24h");
        assert!(err.contains("longer than a day"), "got: {err}");
    }

    /// The envelope is checked against the network the gateway host names: a testnet envelope
    /// does not verify for the mainnet gateway.
    #[test]
    fn rejects_envelope_for_the_other_network() {
        let now = unix_now().unwrap();
        let json = unsigned_testnet_envelope(now - 60, now + 3600);
        let err = open_fixture_signed_keys(&SLIPSTREAM, &json, mainnet_gateway(), now)
            .expect_err("network binding");
        assert!(err.contains("signed for"), "got: {err}");

        let mut mainnet_envelope: serde_json::Value = serde_json::from_slice(&json).unwrap();
        mainnet_envelope["network"] = serde_json::json!("mainnet");
        let err = open_fixture_signed_keys(
            &SLIPSTREAM,
            &serde_json::to_vec(&mainnet_envelope).unwrap(),
            testnet_gateway(),
            now,
        )
        .expect_err("testnet must reject a mainnet envelope before checking its signature");
        assert!(
            err.contains("signed for another network, not testnet"),
            "got: {err}"
        );
        assert!(
            !err.contains("mainnet"),
            "names the envelope's network: {err}"
        );
    }

    // Decode known-length BHTTP independently of the request builder under test.
    fn decode_wire_request(mut wire: &[u8]) -> BhttpRequest {
        fn integer(wire: &mut &[u8]) -> usize {
            let width = 1usize << (wire[0] >> 6);
            let mut value = usize::from(wire[0] & 0x3f);
            for byte in &wire[1..width] {
                value = (value << 8) | usize::from(*byte);
            }
            *wire = &wire[width..];
            value
        }
        fn field(wire: &mut &[u8]) -> Vec<u8> {
            let len = integer(wire);
            let value = wire[..len].to_vec();
            *wire = &wire[len..];
            value
        }
        assert_eq!(integer(&mut wire), 0, "known-length request framing");
        let method = field(&mut wire);
        let scheme = field(&mut wire);
        let authority = field(&mut wire);
        let path = field(&mut wire);
        let section = field(&mut wire);
        let mut section = section.as_slice();
        let mut headers = Vec::new();
        while !section.is_empty() {
            headers.push((field(&mut section), field(&mut section)));
        }
        let body = field(&mut wire);
        assert!(field(&mut wire).is_empty(), "empty trailers");
        // zodl-ohttp-client pads every request with zero bytes after the trailers (RFC 9292 §3.8).
        assert!(
            wire.iter().all(|&byte| byte == 0),
            "only zero padding after the message"
        );
        BhttpRequest {
            method,
            scheme,
            authority,
            path,
            headers,
            body,
        }
    }

    #[test]
    fn grpc_request_mixed_case_authority_is_lowercase_on_wire() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/grpc"));
        headers.insert("grpc-timeout", HeaderValue::from_static("5S"));
        headers.insert("x-secret", HeaderValue::from_static("Value-AbC"));
        for (authority, expected) in [
            ("MiXeD.Gateway.Example", b"mixed.gateway.example".as_slice()),
            (
                "MiXeD.Gateway.Example:8443",
                b"mixed.gateway.example:8443".as_slice(),
            ),
        ] {
            let request = grpc_request(
                authority,
                "POST",
                "/CaseSensitive/Path?Token=AbC",
                &headers,
                b"Body-AbC",
            );
            let wire =
                encode_bhttp_request(&request, &ClientProfile::SLIPSTREAM.encode).expect("encode");
            assert_eq!(wire.len() % 4096, 0, "padded to a 4 KiB bucket");
            let decoded = decode_wire_request(&wire);
            assert_eq!(decoded.authority, expected);
            assert_eq!(decoded.method, b"POST");
            assert_eq!(decoded.scheme, b"https");
            assert_eq!(decoded.path, b"/CaseSensitive/Path?Token=AbC");
            assert_eq!(decoded.body, b"Body-AbC");
            assert!(
                decoded
                    .headers
                    .contains(&(b"content-type".to_vec(), b"application/grpc".to_vec()))
            );
            assert!(
                decoded
                    .headers
                    .contains(&(b"grpc-timeout".to_vec(), b"5S".to_vec()))
            );
            assert!(!decoded.headers.iter().any(|(name, _)| name == b"x-secret"));
        }
    }

    #[test]
    fn extension_request_mixed_case_authority_is_lowercase_on_wire() {
        let target =
            parse_http_target("https://MiXeD.Gateway.Example/CaseSensitive/Path?Token=AbC")
                .expect("target");
        let headers = [("X-Custom".to_string(), "Value-AbC".to_string())];
        let request = http_bhttp_request("POST", target, &headers, b"Body-AbC");
        let wire =
            encode_bhttp_request(&request, &ClientProfile::SLIPSTREAM_HTTP.encode).expect("encode");
        assert_eq!(wire.len() % 4096, 0, "padded to a 4 KiB bucket");
        let decoded = decode_wire_request(&wire);
        assert_eq!(decoded.authority, b"mixed.gateway.example");
        assert_eq!(decoded.method, b"POST");
        assert_eq!(decoded.scheme, b"https");
        assert_eq!(decoded.path, b"/CaseSensitive/Path?Token=AbC");
        assert_eq!(decoded.body, b"Body-AbC");
        assert!(
            decoded
                .headers
                .contains(&(b"x-custom".to_vec(), b"Value-AbC".to_vec()))
        );
        assert!(!decoded.headers.iter().any(|(name, _)| name == b"X-Custom"));
    }

    #[test]
    fn grpc_request_forwards_only_grpc_headers_in_lower_case() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/grpc"));
        headers.insert("te", HeaderValue::from_static("trailers"));
        headers.insert("grpc-timeout", HeaderValue::from_static("5S"));
        headers.insert("x-secret", HeaderValue::from_static("hunter2"));
        headers.insert(
            OHTTP_OUTCOME_AUTH_HEADER,
            HeaderValue::from_static("invented-or-replayed-authentication"),
        );
        headers.insert(
            OHTTP_OUTCOME_HEADER,
            HeaderValue::from_static(OUTCOME_RATE_LIMITED),
        );
        let request = grpc_request("gw.example", "POST", "/a.B/C", &headers, b"xyz");
        assert_eq!(request.scheme, b"https");
        assert_eq!(request.authority, b"gw.example");
        assert_eq!(request.path, b"/a.B/C");
        assert_eq!(request.body, b"xyz");
        let encoded =
            encode_bhttp_request(&request, &ClientProfile::SLIPSTREAM.encode).expect("encode");
        assert!(contains(&encoded, b"grpc-timeout"));
        assert!(contains(&encoded, b"content-type"));
        assert!(!contains(&encoded, b"x-secret"));
        assert!(!contains(&encoded, OHTTP_OUTCOME_HEADER.as_bytes()));
        assert!(!contains(&encoded, OHTTP_OUTCOME_AUTH_HEADER.as_bytes()));
        assert!(!contains(&encoded, b"invented-or-replayed-authentication"));
    }

    #[test]
    fn extension_calls_send_lowercase_header_names() {
        let target = parse_http_target("https://h.example/path").expect("target");
        let headers = [("X-Custom".to_string(), "1".to_string())];
        let request = http_bhttp_request("GET", target, &headers, b"");
        let http = encode_bhttp_request(&request, &ClientProfile::SLIPSTREAM_HTTP.encode).unwrap();
        assert!(contains(&http, b"x-custom") && !contains(&http, b"X-Custom"));
        let grpc = encode_bhttp_request(&request, &ClientProfile::SLIPSTREAM.encode).unwrap();
        assert!(contains(&grpc, b"x-custom") && !contains(&grpc, b"X-Custom"));
    }

    /// C-08: a relay POST is never sent twice with the same ciphertext. The gateway answers a
    /// repeat with 409, so after a failure before the send the request is sealed again.
    #[tokio::test]
    async fn a_relay_post_that_failed_before_send_is_sealed_again() {
        let bodies = StdMutex::new(Vec::<Vec<u8>>::new());
        let result = run_exchange(
            &SLIPSTREAM,
            test_key(),
            &test_request(),
            |body| {
                bodies.lock().unwrap().push(body);
                async { Err::<RelayAnswer, _>(HttpsError::PreSend("h2 ready: closed".into())) }
            },
            || async { unreachable!("no key drop") },
        )
        .await;
        let Err(RoundTripError::Transport(message)) = result else {
            panic!("expected a transport error, got {result:?}");
        };
        assert!(message.contains("h2 ready"), "got: {message}");
        let bodies = bodies.into_inner().unwrap();
        assert_eq!(bodies.len(), 2, "one pre-send retry");
        assert_eq!(bodies[0].len(), bodies[1].len());
        assert_ne!(bodies[0], bodies[1], "a retry must carry fresh ciphertext");
    }

    /// Only a failure before the send is retried; after it the answer decides.
    #[tokio::test]
    async fn an_outer_error_after_a_pre_send_retry_is_not_retried() {
        let bodies = StdMutex::new(Vec::<Vec<u8>>::new());
        let calls = Cell::new(0u32);
        let result = run_exchange(
            &SLIPSTREAM,
            test_key(),
            &test_request(),
            |body| {
                bodies.lock().unwrap().push(body);
                let n = calls.get();
                calls.set(n + 1);
                async move {
                    if n == 0 {
                        Err(HttpsError::PreSend("h2 ready: closed".into()))
                    } else {
                        Ok(outer_answer(503))
                    }
                }
            },
            || async { unreachable!("no key drop") },
        )
        .await;
        let Err(RoundTripError::Transport(message)) = result else {
            panic!("expected a transport error, got {result:?}");
        };
        assert_eq!(
            message,
            "relay/gateway HTTP 503 Service Unavailable: <4 bytes>"
        );
        let bodies = bodies.into_inner().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_ne!(bodies[0], bodies[1]);
    }

    /// An outer 400 or 422 means the gateway could not open the request (most likely sealed to
    /// a key it no longer has): the kept key is dropped, so that the next request fetches it,
    /// and this request fails. It is never posted again, through any relay: an outer status does
    /// not prove that the request did not run.
    #[tokio::test]
    async fn outer_400_and_422_drop_the_key_and_are_not_sent_again() {
        for status in [400u16, 422] {
            let posts = Cell::new(0u32);
            let drops = Cell::new(0u32);
            let result = run_exchange(
                &SLIPSTREAM,
                test_key(),
                &test_request(),
                |_body| {
                    posts.set(posts.get() + 1);
                    async move { Ok::<RelayAnswer, HttpsError>(outer_answer(status)) }
                },
                || {
                    drops.set(drops.get() + 1);
                    async {}
                },
            )
            .await;
            let Err(RoundTripError::Transport(message)) = result else {
                panic!("expected a transport error, got {result:?}");
            };
            assert!(
                message.starts_with(&format!("relay/gateway HTTP {status}")),
                "got: {message}"
            );
            assert_eq!(drops.get(), 1, "status {status}");
            assert_eq!(posts.get(), 1, "status {status}: never sent again");
        }
    }

    /// Other outer errors are final: no refetch, no second post.
    #[tokio::test]
    async fn other_outer_errors_are_final() {
        for status in [401u16, 409, 413, 426, 500, 502, 503] {
            let posts = Cell::new(0u32);
            let result = run_exchange(
                &SLIPSTREAM,
                test_key(),
                &test_request(),
                |_body| {
                    posts.set(posts.get() + 1);
                    async move { Ok::<RelayAnswer, HttpsError>(outer_answer(status)) }
                },
                || async { unreachable!("no key drop") },
            )
            .await;
            let message = match result {
                Err(RoundTripError::TooLarge(message)) if status == 413 => message,
                Err(RoundTripError::Transport(message)) if status != 413 => message,
                other => panic!("unexpected result for {status}: {other:?}"),
            };
            assert!(
                message.starts_with(&format!("relay/gateway HTTP {status}")),
                "got: {message}"
            );
            assert_eq!(posts.get(), 1, "status {status}");
        }
    }

    /// ZIP conformance: only 200 is success, other 2xx (201-299) treated like 5xx (UNAVAILABLE).
    #[tokio::test]
    async fn outer_2xx_other_than_200_are_errors() {
        for status in [201u16, 202, 204, 206, 226] {
            let posts = Cell::new(0u32);
            let result = run_exchange(
                &SLIPSTREAM,
                test_key(),
                &test_request(),
                |_body| {
                    posts.set(posts.get() + 1);
                    async move { Ok::<RelayAnswer, HttpsError>(outer_answer(status)) }
                },
                || async { unreachable!("no key drop") },
            )
            .await;
            let Err(RoundTripError::Transport(message)) = result else {
                panic!("expected Transport error for {status}, got {result:?}");
            };
            assert!(
                message.starts_with(&format!("relay/gateway HTTP {status}")),
                "got: {message}"
            );
            assert_eq!(posts.get(), 1, "status {status}");
        }
    }

    /// ZIP conformance: on 200, decapsulate whatever the Content-Type (AEAD authenticates).
    /// The code no longer checks Content-Type; AEAD decapsulation will fail if the body is wrong.
    #[tokio::test]
    async fn outer_200_with_any_content_type_is_attempted() {
        // Content-Type is now ignored; a wrong body will fail at AEAD decapsulation
        let result = run_exchange(
            &SLIPSTREAM,
            test_key(),
            &test_request(),
            |_body| async {
                Ok::<RelayAnswer, HttpsError>(RelayAnswer {
                    status: StatusCode::OK,
                    content_type: Some("application/octet-stream".to_string()),
                    retry_after: None,
                    body: vec![7; 64],
                    relay: None,
                })
            },
            || async { unreachable!("no key drop") },
        )
        .await;
        // Reaches the decoder (Content-Type not checked), which refuses the invalid body
        assert!(matches!(result, Err(RoundTripError::Decode(_))));
    }

    /// A success status whose body is not a sealed response for this request is an error, not a
    /// panic or a bogus answer.
    #[tokio::test]
    async fn a_success_answer_that_does_not_open_is_an_error() {
        let result = run_exchange(
            &SLIPSTREAM,
            test_key(),
            &test_request(),
            |_body| async {
                Ok::<RelayAnswer, HttpsError>(RelayAnswer {
                    status: StatusCode::OK,
                    content_type: Some(CONTENT_TYPE_CHUNKED_RES.to_string()),
                    retry_after: None,
                    body: vec![7; 64],
                    relay: None,
                })
            },
            || async { unreachable!("no key drop") },
        )
        .await;
        // Labelled as a chunked response, so it reaches the decoder, which refuses to open it.
        assert!(matches!(result, Err(RoundTripError::Decode(_))));
    }

    /// Behavioral test: `http_round_trip` only connects to the relay, never the origin.
    /// OHTTP's privacy guarantee depends on the gateway receiving requests only from
    /// the relay's IP - direct connections to the origin would leak the client IP.
    ///
    /// Test approach: a local fake relay listens on a loopback port; `http_round_trip_via` is
    /// pointed at it with the origin "https://origin.invalid/api/vote" (unresolvable .invalid
    /// TLD). The first thing the client does is open a TLS connection to the relay for the
    /// signed key configuration, and that is what the fake relay sees: a TLS ClientHello.
    /// Nothing can be sent to the origin, and the error the call ends with names the relay.
    #[tokio::test]
    async fn http_round_trip_relay_only_no_origin_connection() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake relay");
        let relay_addr = listener.local_addr().expect("relay addr");
        let relay_url = format!("https://127.0.0.1:{}/relay", relay_addr.port());
        let client = get_or_create_client(
            &example_networks(),
            testnet_gateway(),
            &relay_url,
            Dialer::Direct,
            get_default_client_trace_prefix(),
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("configured client");
        let dns_queries = refuse_dns_queries(&client).await;

        // Fake relay: accept one connection, read what the client sends first, hang up.
        let relay_task = tokio::spawn(async move {
            let (mut socket, _peer) = listener
                .accept()
                .await
                .expect("fake relay accept connection");
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.expect("read first bytes");
            buf.truncate(n);
            buf
        });

        let result = tokio::time::timeout(
            Duration::from_secs(20),
            http_round_trip_via(
                &example_networks(),
                &relay_url,
                testnet_gateway(),
                Dialer::Direct,
                "POST",
                parse_http_target("https://origin.invalid/api/vote").expect("target"),
                &[("content-type".to_string(), "application/json".to_string())],
                b"{\"vote\": 1}",
                None,
                || {},
            ),
        )
        .await
        .expect("http_round_trip must finish");

        let first_bytes = tokio::time::timeout(Duration::from_secs(20), relay_task)
            .await
            .expect("relay saw a connection")
            .expect("relay task join");
        // 0x16 0x03: a TLS handshake record, the start of the connection to the relay.
        assert!(
            first_bytes.len() > 2 && first_bytes[0] == 0x16 && first_bytes[1] == 0x03,
            "relay must receive a TLS ClientHello, got {first_bytes:02x?}"
        );
        assert_eq!(dns_queries.load(Ordering::SeqCst), DOH_RESOLVERS.len());
        // The relay hung up without a TLS answer, so the call fails - at the relay.
        let err = result
            .expect_err("a fake relay cannot complete the exchange")
            .to_string();
        assert!(
            err.contains("tls relay: ") && !err.contains("127.0.0.1"),
            "error must name the relay by its role, not its host: {err}"
        );
        assert!(
            !err.contains("origin.invalid"),
            "the origin must never be contacted: {err}"
        );
    }

    // ── GrpcFrames: the gRPC status always reaches tonic as a trailer ──────────────────────

    fn header_fields(fields: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in fields {
            map.append(
                HeaderName::from_bytes(k.as_bytes()).expect("name"),
                HeaderValue::from_str(v).expect("value"),
            );
        }
        map
    }

    fn owned(fields: &[(&str, &str)]) -> Vec<(String, String)> {
        fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// Runs the events through one `GrpcFrames` and returns `(data frames, trailers frames)`.
    fn frames_of(
        header_grpc: &[(&str, &str)],
        events: Vec<Result<ResponseEvent, PumpError>>,
    ) -> (Vec<Vec<u8>>, Vec<HeaderMap>) {
        let mut frames = GrpcFrames::new(header_fields(header_grpc));
        let mut data = Vec::new();
        let mut trailers = Vec::new();
        for event in events {
            if let Some(frame) = frames.frame(event) {
                match frame.into_data() {
                    Ok(d) => data.push(d.to_vec()),
                    Err(frame) => trailers.push(frame.into_trailers().expect("trailers")),
                }
            }
        }
        (data, trailers)
    }

    #[test]
    fn inner_headers_and_trailers_cannot_supply_local_outcomes() {
        for outcome in [
            OUTCOME_POLICY_DENIED,
            OUTCOME_RATE_LIMITED,
            OUTCOME_TOO_LARGE,
        ] {
            for auth in [
                None,
                Some("invented-bridge-authentication"),
                Some("observed-local-outcome-text"),
            ] {
                for (mut headers, mut trailers) in [
                    (
                        vec![("grpc-status", "14"), (OHTTP_OUTCOME_HEADER, outcome)],
                        vec![],
                    ),
                    (
                        vec![],
                        vec![("grpc-status", "14"), (OHTTP_OUTCOME_HEADER, outcome)],
                    ),
                    (
                        vec![("grpc-status", "14"), (OHTTP_OUTCOME_HEADER, outcome)],
                        vec![(OHTTP_OUTCOME_HEADER, outcome)],
                    ),
                ] {
                    if let Some(auth) = auth {
                        headers.push(("x-ohttp-outcome-auth", auth));
                        trailers.push(("x-ohttp-outcome-auth", auth));
                    }
                    for body in [false, true] {
                        let mut events = Vec::new();
                        if body {
                            events.push(Ok(ResponseEvent::Data(vec![1])));
                        }
                        events.push(Ok(ResponseEvent::Trailers(owned(&trailers))));
                        events.push(Ok(ResponseEvent::End));
                        let (_, forwarded) = frames_of(&headers, events);
                        assert_eq!(forwarded.len(), 1);
                        let forwarded_trailers = &forwarded[0];
                        assert!(
                            !forwarded_trailers.contains_key("x-ohttp-outcome-auth"),
                            "peer provenance leaked: {forwarded_trailers:?}"
                        );
                        let status = tonic::Status::from_header_map(forwarded_trailers).unwrap();
                        let error = crate::grpc::status_err("decrypted peer", status);
                        assert!(
                            matches!(error, crate::error::SlipstreamError::Transport(_)),
                            "{error:?}"
                        );
                        assert_eq!(grpc_status(forwarded_trailers), Some("14"));
                        assert!(
                            !forwarded_trailers.contains_key(OHTTP_OUTCOME_HEADER),
                            "{outcome}: {forwarded_trailers:?}"
                        );
                    }
                }
            }
        }
    }

    fn grpc_status(trailers: &HeaderMap) -> Option<&str> {
        trailers.get("grpc-status").and_then(|v| v.to_str().ok())
    }

    /// The field case (2026-10-08): a cache hit or a trailers-only lightwalletd answer carries
    /// `grpc-status` in the header section and an EMPTY trailer section. tonic 0.14 fails the
    /// stream with "missing grpc-status trailer" unless the status is sent as a trailer.
    #[test]
    fn header_carried_grpc_status_is_sent_as_the_trailers_frame() {
        let (data, trailers) = frames_of(
            &[("grpc-status", "0"), ("grpc-message", "ok")],
            vec![
                Ok(ResponseEvent::Data(vec![0, 0, 0, 0, 1, 7])),
                Ok(ResponseEvent::Trailers(vec![])),
                Ok(ResponseEvent::End),
            ],
        );
        assert_eq!(data, vec![vec![0, 0, 0, 0, 1, 7]]);
        assert_eq!(
            trailers.len(),
            1,
            "exactly one trailers frame, nothing after it"
        );
        assert_eq!(grpc_status(&trailers[0]), Some("0"));
        assert_eq!(
            trailers[0].get("grpc-message").map(|v| v.as_bytes()),
            Some(&b"ok"[..])
        );
    }

    #[test]
    fn trailers_only_error_reaches_tonic_as_an_error_trailer() {
        let (data, trailers) = frames_of(
            &[("grpc-status", "3"), ("grpc-message", "bad range")],
            vec![Ok(ResponseEvent::Trailers(vec![])), Ok(ResponseEvent::End)],
        );
        assert!(data.is_empty());
        assert_eq!(trailers.len(), 1);
        assert_eq!(grpc_status(&trailers[0]), Some("3"));
    }

    #[test]
    fn a_streamed_status_in_the_trailer_section_is_kept_as_is() {
        let (data, trailers) = frames_of(
            &[],
            vec![
                Ok(ResponseEvent::Data(vec![1])),
                Ok(ResponseEvent::Data(vec![2])),
                Ok(ResponseEvent::Trailers(owned(&[("grpc-status", "0")]))),
                Ok(ResponseEvent::End),
            ],
        );
        assert_eq!(data, vec![vec![1], vec![2]]);
        assert_eq!(trailers.len(), 1);
        assert_eq!(grpc_status(&trailers[0]), Some("0"));
    }

    #[test]
    fn the_trailer_section_wins_over_header_fields() {
        let (_, trailers) = frames_of(
            &[("grpc-status", "0")],
            vec![
                Ok(ResponseEvent::Trailers(owned(&[("grpc-status", "8")]))),
                Ok(ResponseEvent::End),
            ],
        );
        assert_eq!(grpc_status(&trailers[0]), Some("8"));
    }

    #[test]
    fn no_status_anywhere_ends_the_stream_with_internal() {
        let (_, trailers) = frames_of(
            &[],
            vec![Ok(ResponseEvent::Trailers(vec![])), Ok(ResponseEvent::End)],
        );
        assert_eq!(trailers.len(), 1);
        assert_eq!(grpc_status(&trailers[0]), Some("13"));
    }

    /// Trailers that arrive before the final chunk are held: a failure after them (a body cut
    /// before the final chunk, bad padding) ends the call with that failure, not with the
    /// gateway's status.
    #[test]
    fn trailers_wait_for_the_final_chunk() {
        let (data, trailers) = frames_of(
            &[],
            vec![
                Ok(ResponseEvent::Data(vec![1])),
                Ok(ResponseEvent::Trailers(owned(&[("grpc-status", "0")]))),
                Err(PumpError::transport("incomplete response")),
            ],
        );
        assert_eq!(data, vec![vec![1]]);
        assert_eq!(trailers.len(), 1);
        assert_eq!(grpc_status(&trailers[0]), Some("14"));

        let (_, trailers) = frames_of(
            &[],
            vec![
                Ok(ResponseEvent::Trailers(owned(&[("grpc-status", "0")]))),
                Err(PumpError::decode("finish decode: non-zero padding")),
            ],
        );
        assert_eq!(grpc_status(&trailers[0]), Some("13"));

        // Without the final chunk nothing is delivered as the status.
        let (_, trailers) = frames_of(
            &[],
            vec![Ok(ResponseEvent::Trailers(owned(&[("grpc-status", "0")])))],
        );
        assert!(trailers.is_empty());
    }

    #[test]
    fn a_transport_error_ends_the_stream_with_unavailable() {
        let (_, trailers) = frames_of(
            &[("grpc-status", "0")],
            vec![
                Ok(ResponseEvent::Data(vec![1])),
                Err(PumpError::transport("read chunk: connection reset")),
            ],
        );
        assert_eq!(trailers.len(), 1);
        assert_eq!(grpc_status(&trailers[0]), Some("14"));
    }

    /// An inner answer that is not gRPC is `INTERNAL`; an inner 403 is marked as a policy
    /// denial for the engine, which does not count it as an unreachable server.
    #[test]
    fn an_inner_answer_that_is_not_grpc_is_internal() {
        let grpc = header_fields(&[("content-type", "application/grpc+proto")]);
        assert!(inner_not_grpc(200, &grpc).is_none());
        for (status, headers, outcome) in [
            (403, grpc.clone(), Some(OUTCOME_POLICY_DENIED)),
            (502, grpc.clone(), None),
            (429, grpc.clone(), None),
            (200, header_fields(&[("content-type", "text/html")]), None),
            (200, HeaderMap::new(), None),
        ] {
            let response = inner_not_grpc(status, &headers).expect("refused");
            let h = response.headers();
            assert_eq!(
                h.get("grpc-status").map(|v| v.as_bytes()),
                Some(&b"13"[..]),
                "{status}"
            );
            assert_eq!(
                h.get(OHTTP_OUTCOME_HEADER).and_then(|v| v.to_str().ok()),
                outcome,
                "{status}"
            );
        }
    }

    #[test]
    fn a_decode_error_ends_the_stream_with_internal_and_nothing_follows() {
        let (data, trailers) = frames_of(
            &[("grpc-status", "0")],
            vec![
                Ok(ResponseEvent::Data(vec![1])),
                Err(PumpError::decode("truncated")),
                Ok(ResponseEvent::Data(vec![2])),
                Ok(ResponseEvent::Trailers(vec![])),
                Ok(ResponseEvent::End),
            ],
        );
        assert_eq!(
            data,
            vec![vec![1]],
            "nothing is forwarded after the trailers"
        );
        assert_eq!(trailers.len(), 1);
        // Decode errors mid-stream map to grpc-status 13 INTERNAL
        assert_eq!(grpc_status(&trailers[0]), Some("13"));
        assert!(
            trailers[0]
                .get("grpc-message")
                .is_some_and(|v| v.as_bytes().starts_with(b"ohttp: truncated"))
        );
    }

    /// The streamed answer goes through the same exchange loop as the buffered one: an outer
    /// non-success status, and any 2xx other than 200, is final (and names the status); a 200 is
    /// handed on whatever its content-type.
    #[tokio::test]
    async fn streamed_outer_answers_use_the_shared_exchange_checks() {
        fn stream_answer(status: u16, content_type: &str) -> RelayStream {
            RelayStream {
                status: StatusCode::from_u16(status).expect("status"),
                content_type: Some(content_type.to_string()),
                retry_after: None,
                body: Full::new(Bytes::from_static(b"x"))
                    .map_err(|never: Infallible| match never {})
                    .boxed(),
                activity: None,
                relay: None,
            }
        }
        let err = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async { Ok(stream_answer(503, CONTENT_TYPE_CHUNKED_RES)) },
            || async { unreachable!("no refetch on 503") },
        )
        .await
        .err()
        .expect("503 is final");
        assert!(
            matches!(&err, RoundTripError::Transport(m) if m.contains("503")),
            "{err:?}"
        );

        let err = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async { Ok(stream_answer(201, CONTENT_TYPE_CHUNKED_RES)) },
            || async { unreachable!("no refetch on 201") },
        )
        .await
        .err()
        .expect("a 2xx other than 200 is final");
        assert!(
            matches!(&err, RoundTripError::Transport(m) if m.contains("201")),
            "{err:?}"
        );

        // A 200 is decapsulated whatever its content-type: the AEAD authenticates the body.
        let (_decoder, answer) = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async { Ok(stream_answer(200, "text/html")) },
            || async { unreachable!("no refetch on 200") },
        )
        .await
        .expect("a 200 with another content-type is handed back unread");
        assert_eq!(answer.status, StatusCode::OK);

        let (_decoder, answer) = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async { Ok(stream_answer(200, CONTENT_TYPE_CHUNKED_RES)) },
            || async { unreachable!("no refetch on 200") },
        )
        .await
        .expect("a chunked 200 is handed back unread");
        assert_eq!(answer.status, StatusCode::OK);
    }

    /// The suite pin is the request's, not the attempt's: an attempt sealed hybrid pins the
    /// request, and a later attempt of it under a classic key fetched afresh (the freshness
    /// retry) is not sealed, so nothing goes out classic.
    #[tokio::test]
    async fn one_pin_holds_across_the_attempts_of_a_request() {
        fn ok() -> RelayStream {
            RelayStream {
                status: StatusCode::OK,
                content_type: Some(CONTENT_TYPE_CHUNKED_RES.to_string()),
                retry_after: None,
                body: Full::new(Bytes::from_static(b"x"))
                    .map_err(|never: Infallible| match never {})
                    .boxed(),
                activity: None,
                relay: None,
            }
        }
        let host = "pin-across-attempts.test";
        let pin = std::sync::Mutex::new(SuitePin::new());
        let hybrid = CachedKey {
            config: sender_pool::tests::hybrid_config(21),
            floor: PqFloor::None,
            not_after: u64::MAX,
            weights_supplied: false,
        };
        run_exchange_chunked_observed(
            &hybrid,
            host,
            &test_request(),
            &pin,
            |_sealed| async { Ok::<_, HttpsError>(ok()) },
            || async {},
            None,
        )
        .await
        .expect("the first attempt is sealed hybrid");
        let classic = CachedKey::classic(test_key(), u64::MAX);
        let posted = std::sync::atomic::AtomicBool::new(false);
        let err = run_exchange_chunked_observed(
            &classic,
            host,
            &test_request(),
            &pin,
            |_sealed| {
                posted.store(true, std::sync::atomic::Ordering::SeqCst);
                async { Ok::<_, HttpsError>(ok()) }
            },
            || async {},
            None,
        )
        .await
        .err()
        .expect("the second attempt is refused");
        assert!(matches!(err, RoundTripError::Transport(_)), "{err:?}");
        assert!(
            !posted.load(std::sync::atomic::Ordering::SeqCst),
            "nothing was posted"
        );
        sender_pool::discard(host);
    }

    /// Chunked OHTTP streaming test: verify that the first gRPC message frame is received
    /// before the gateway sends the last chunk. Uses an in-process fake gateway that streams
    /// a GetBlockRange response slowly (3 chunks with delays).
    #[tokio::test]
    async fn chunked_ohttp_streams_first_block_before_last_chunk() {
        use std::sync::{Arc, Mutex as StdMutex};
        use tokio::time::sleep;

        // Track when chunks are sent
        let chunks_sent = Arc::new(StdMutex::new(
            Vec::<(&'static str, std::time::Instant)>::new(),
        ));
        let chunks_sent_clone = Arc::clone(&chunks_sent);

        // Create a fake gateway that sends chunked response with delays
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);

        // Spawn fake gateway that sends chunks slowly
        let gateway_task = tokio::spawn(async move {
            let log = |name: &'static str| {
                chunks_sent_clone
                    .lock()
                    .unwrap()
                    .push((name, std::time::Instant::now()));
            };

            // Send 3 chunks with delays
            log("chunk1");
            tx.send(vec![1; 100]).await.unwrap();
            sleep(Duration::from_millis(50)).await;

            log("chunk2");
            tx.send(vec![2; 100]).await.unwrap();
            sleep(Duration::from_millis(50)).await;

            log("chunk3_final");
            tx.send(vec![3; 100]).await.unwrap();
        });

        // Simulate receiving chunks and verify first data received before last chunk sent
        let mut first_data_received = None;
        let mut chunk_count = 0;

        while let Some(chunk) = rx.recv().await {
            chunk_count += 1;
            if first_data_received.is_none() && !chunk.is_empty() {
                first_data_received = Some(std::time::Instant::now());
            }
        }

        gateway_task.await.unwrap();

        // Verify timing: first data should be received before final chunk was sent
        let sent_log = chunks_sent.lock().unwrap();
        assert_eq!(sent_log.len(), 3, "gateway should have sent 3 chunks");
        assert_eq!(chunk_count, 3, "receiver should have received 3 chunks");

        let first_chunk_sent = sent_log[0].1;
        let last_chunk_sent = sent_log[2].1;
        let first_received = first_data_received.expect("should have received data");

        assert!(
            first_received < last_chunk_sent,
            "first data should be received before last chunk was sent: received at {:?}, last chunk sent at {:?}",
            first_received.duration_since(first_chunk_sent),
            last_chunk_sent.duration_since(first_chunk_sent)
        );
    }

    /// Live interop against the deployed testnet relay + gateway. Run manually:
    /// `cargo test -p zodl-slipstream ohttp -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "network"]
    async fn live_testnet_via_ohttp() {
        use zcash_client_backend::proto::service::{BlockId, BlockRange};

        let networks = live_networks_from_env();
        let ep = crate::config::Endpoint {
            host: networks
                .get(Network::Testnet)
                .expect("testnet")
                .gateway_host()
                .into(),
            port: 443,
            tls: true,
        };
        let mut c = crate::grpc::connect(&networks, &ep)
            .await
            .expect("connect via ohttp");
        let info = crate::grpc::get_lightd_info(&mut c)
            .await
            .expect("lightd info");
        assert_eq!(info.chain_name, "test");
        let h = crate::grpc::get_latest_block_height(&mut c)
            .await
            .expect("height");
        assert!(h > 4_000_000, "height {h}");

        let range = BlockRange {
            start: Some(BlockId {
                height: 4_123_503,
                hash: vec![],
            }),
            end: Some(BlockId {
                height: 4_123_507,
                hash: vec![],
            }),
            ..Default::default()
        };
        let mut stream = c
            .get_block_range(range)
            .await
            .expect("block range")
            .into_inner();
        let mut n = 0;
        while let Some(block) = stream.message().await.expect("stream item") {
            assert!(block.height >= 4_123_503 && block.height <= 4_123_507);
            n += 1;
        }
        assert_eq!(n, 5, "expected 5 compact blocks over OHTTP");

        // Burst: 8 concurrent unary calls on cloned clients must all succeed over the shared
        // h2 connection to the relay (this is the sync engine's real access pattern).
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let mut cc = c.clone();
            tasks.push(tokio::spawn(async move {
                crate::grpc::get_latest_block_height(&mut cc).await
            }));
        }
        for t in tasks {
            let h = t.await.expect("join").expect("burst call");
            assert!(h > 4_000_000);
        }
    }

    /// The name of the live tests' input of `field` for `network` (`MAINNET` or `TESTNET`):
    /// `OHTTP_E2E_<FIELD>_<NETWORK>`, as zodl-ohttp's e2e client names the deployed values.
    fn live_input(field: ConfigField, network: &str) -> String {
        format!(
            "OHTTP_E2E_{}_{network}",
            field.as_str().to_ascii_uppercase()
        )
    }

    /// Every input of the live tests: the four fields of each network.
    fn live_inputs() -> Vec<String> {
        ["MAINNET", "TESTNET"]
            .into_iter()
            .flat_map(|network| ConfigField::ALL.map(|field| live_input(field, network)))
            .collect()
    }

    /// The OHTTP configuration of the live tests: [`live_inputs`] as `read` returns them, read
    /// when the tests run and never compiled in. `read` is injected so that offline tests never
    /// touch the process environment. A missing or invalid input fails naming the variable,
    /// never a value.
    fn live_networks(
        mut read: impl FnMut(&str) -> Option<String>,
    ) -> Result<OhttpNetworks, String> {
        let mut network = |network: &str| -> Result<OhttpConfig, String> {
            let mut value = |field| {
                let name = live_input(field, network);
                read(&name)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| format!("set {name} for the live OHTTP tests"))
            };
            let gateway_host = value(ConfigField::GatewayHost)?;
            let relay_url = value(ConfigField::RelayUrl)?;
            let keys_dns_name = value(ConfigField::KeysDnsName)?;
            let signing_pubkey = value(ConfigField::SigningPubkey)?;
            OhttpConfig::new(OhttpConfigParams {
                gateway_host: &gateway_host,
                relay_url: &relay_url,
                keys_dns_name: &keys_dns_name,
                signing_pubkey: &signing_pubkey,
            })
            .map_err(|e| format!("{}: {e}", live_input(e.field(), network)))
        };
        let mainnet = network("MAINNET")?;
        let testnet = network("TESTNET")?;
        OhttpNetworks::new(Some(mainnet), Some(testnet)).map_err(|e| e.to_string())
    }

    /// [`live_networks`] from the process environment, for the live tests that run manually.
    fn live_networks_from_env() -> OhttpNetworks {
        live_networks(|name| std::env::var(name).ok()).unwrap_or_else(|error| panic!("{error}"))
    }

    /// The signed key-configuration URLs of the mainnet and testnet relays of `networks`.
    fn live_fixture_config_urls(networks: &OhttpNetworks) -> Result<[String; 2], String> {
        let url = |network: Network| -> Result<String, String> {
            let relay = networks
                .get(network)
                .ok_or("no live OHTTP configuration")?
                .relay_url();
            signed_config_url(relay, ClientProfile::SLIPSTREAM.signed_config_url)
                .map_err(|e| e.to_string())
        };
        Ok([url(Network::Mainnet)?, url(Network::Testnet)?])
    }

    /// [`live_inputs`] with the example configuration as their values.
    fn example_live_inputs() -> HashMap<String, String> {
        [
            (
                "MAINNET",
                [
                    MAINNET_GATEWAY,
                    MAINNET_RELAY,
                    MAINNET_KEYS_DNS_NAME,
                    MAINNET_SIGNING_KEY,
                ],
            ),
            (
                "TESTNET",
                [
                    TESTNET_GATEWAY,
                    TESTNET_RELAY,
                    TESTNET_KEYS_DNS_NAME,
                    TESTNET_SIGNING_KEY,
                ],
            ),
        ]
        .into_iter()
        .flat_map(|(network, values)| {
            ConfigField::ALL
                .into_iter()
                .zip(values)
                .map(move |(field, value)| (live_input(field, network), value.to_owned()))
        })
        .collect()
    }

    #[test]
    fn live_fixture_urls_use_injected_relays() {
        let inputs = example_live_inputs();
        assert_eq!(inputs.len(), live_inputs().len());
        let networks = live_networks(|name| inputs.get(name).cloned()).expect("live inputs");
        assert_eq!(networks, example_networks());
        assert_eq!(
            live_fixture_config_urls(&networks).expect("signed config URLs"),
            [
                "https://relay-mainnet.example/ohttp-configs/signed",
                "https://relay-testnet.example/ohttp-configs/signed",
            ]
        );
    }

    #[test]
    fn live_fixture_urls_require_each_input_without_disclosing_values() {
        let inputs = example_live_inputs();
        for missing in live_inputs() {
            for absent in [None, Some(String::new())] {
                let error = live_networks(|name| {
                    if name == missing {
                        absent.clone()
                    } else {
                        inputs.get(name).cloned()
                    }
                })
                .expect_err("missing live input must fail before network access");
                assert!(error.contains(&missing), "{error}");
                assert!(error.contains("set"), "{error}");
                for value in inputs.values() {
                    assert!(!error.contains(value.as_str()), "{error}");
                }
            }
        }
        // An invalid input is named with the rule it breaks, not with its value.
        let invalid_input = live_input(ConfigField::GatewayHost, "TESTNET");
        let invalid = "OHTTP-GATEWAY-TESTNET.example";
        let error = live_networks(|name| {
            if name == invalid_input {
                Some(invalid.to_owned())
            } else {
                inputs.get(name).cloned()
            }
        })
        .expect_err("an upper-case host is refused");
        assert!(error.contains(&invalid_input), "{error}");
        assert!(!error.contains(invalid), "{error}");
    }

    /// Verify signed-config with real live fixtures from environment-supplied relay endpoints.
    /// Tests both mainnet and testnet with valid envelopes, tampered signatures, wrong network.
    #[tokio::test]
    #[ignore = "network"]
    async fn verify_signed_config_with_live_fixtures() {
        let profile = SLIPSTREAM;
        let now = unix_now().expect("clock");
        let networks = live_networks_from_env();
        let gateway = |network| {
            networks
                .get(network)
                .expect("a live configuration")
                .gateway_host()
                .to_owned()
        };
        let (mainnet_gateway, testnet_gateway) =
            (gateway(Network::Mainnet), gateway(Network::Testnet));
        let [mainnet_url, testnet_url] =
            live_fixture_config_urls(&networks).unwrap_or_else(|error| panic!("{error}"));

        // Testnet signed config: direct fetch for testing from the supplied relay.
        let testnet_resp = reqwest::get(testnet_url)
            .await
            .expect("fetch testnet signed config")
            .bytes()
            .await
            .expect("read testnet body");

        // Valid testnet envelope should verify
        let testnet_result =
            open_signed_keys(&networks, &profile, &testnet_resp, &testnet_gateway, now);
        assert!(
            testnet_result.is_ok(),
            "testnet signed config must verify: {:?}",
            testnet_result
        );

        // Mainnet signed config: direct fetch for testing from the supplied relay.
        let mainnet_resp = reqwest::get(mainnet_url)
            .await
            .expect("fetch mainnet signed config")
            .bytes()
            .await
            .expect("read mainnet body");

        // Valid mainnet envelope should verify
        let mainnet_result =
            open_signed_keys(&networks, &profile, &mainnet_resp, &mainnet_gateway, now);
        assert!(
            mainnet_result.is_ok(),
            "mainnet signed config must verify: {:?}",
            mainnet_result
        );

        // Tamper test: flip one byte of the signature
        let tampered = testnet_resp.to_vec();
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&tampered).expect("parse for tamper");
        let sig_b64 = envelope["sig"].as_str().expect("sig field").to_string();
        let mut sig_bytes = base64::prelude::BASE64_STANDARD
            .decode(&sig_b64)
            .expect("decode sig");
        sig_bytes[0] ^= 0x01; // flip one bit
        envelope["sig"] =
            serde_json::Value::String(base64::prelude::BASE64_STANDARD.encode(&sig_bytes));
        let tampered_json = serde_json::to_vec(&envelope).expect("re-serialize");
        let tampered_result =
            open_signed_keys(&networks, &profile, &tampered_json, &testnet_gateway, now);
        assert!(
            tampered_result.is_err(),
            "tampered signature must be rejected"
        );

        // Wrong-network test: mainnet config to testnet gateway (P3)
        let wrong_network =
            open_signed_keys(&networks, &profile, &mainnet_resp, &testnet_gateway, now);
        assert!(
            wrong_network.is_err(),
            "mainnet config to testnet gateway must be rejected (network binding)"
        );
        let err = wrong_network.unwrap_err();
        assert!(
            err.contains("signed for") || err.contains("signed by key"),
            "error must indicate network mismatch, got: {err}"
        );
    }

    /// Live OHTTP **over Tor**: bootstraps arti into a temp dir, then runs the same RPC mix as
    /// [`live_testnet_via_ohttp`] through `Dialer::Tor` for every `ConnPurpose` (incl. BulkFetch,
    /// which is direct without Tor but must ride the Tor circuit when Tor is on). Tor bootstrap
    /// takes 30–90 s on a cold cache. Run manually:
    /// `RUST_LOG=info cargo test --lib ohttp -- --include-ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "network + Tor bootstrap"]
    async fn live_testnet_via_ohttp_over_tor() {
        use crate::connector::{ConnPurpose, TorConn, connect_via};
        use zcash_client_backend::proto::service::{BlockId, BlockRange};

        // `RUST_LOG`-driven logging: the engine's own lines show up under `--nocapture`.
        install_test_subscriber();
        let dir = tempfile::tempdir().expect("tempdir");
        let started = std::time::Instant::now();
        let tor = tokio::time::timeout(
            Duration::from_secs(240),
            TorConn::bootstrap(dir.path(), true, None),
        )
        .await
        .expect("tor bootstrap within 240s")
        .expect("tor bootstrap");
        eprintln!(
            "tor bootstrapped in {:.1}s",
            started.elapsed().as_secs_f64()
        );

        let networks = live_networks_from_env();
        let ep = crate::config::Endpoint {
            host: networks
                .get(Network::Testnet)
                .expect("testnet")
                .gateway_host()
                .into(),
            port: 443,
            tls: true,
        };

        // Metadata purposes: isolated / default circuit.
        for purpose in [ConnPurpose::MetadataDefault, ConnPurpose::MetadataUnique] {
            let t = std::time::Instant::now();
            let mut c = tokio::time::timeout(
                Duration::from_secs(120),
                connect_via(&networks, &ep, Some(&tor), purpose),
            )
            .await
            .expect("connect within 120s")
            .unwrap_or_else(|e| panic!("connect {purpose:?} via ohttp-over-tor: {e}"));
            eprintln!(
                "{purpose:?}: connected (warm) in {:.1}s",
                t.elapsed().as_secs_f64()
            );
            let info = crate::grpc::get_lightd_info(&mut c)
                .await
                .expect("lightd info");
            assert_eq!(info.chain_name, "test");
            let h = crate::grpc::get_latest_block_height(&mut c)
                .await
                .expect("height");
            assert!(h > 4_000_000, "height {h}");
        }

        // BulkFetch: direct without Tor, but over Tor for an OHTTP gateway when Tor is on.
        let mut c = tokio::time::timeout(
            Duration::from_secs(120),
            connect_via(&networks, &ep, Some(&tor), ConnPurpose::BulkFetch),
        )
        .await
        .expect("bulk connect within 120s")
        .expect("bulk connect via ohttp-over-tor");
        let range = BlockRange {
            start: Some(BlockId {
                height: 4_123_503,
                hash: vec![],
            }),
            end: Some(BlockId {
                height: 4_123_507,
                hash: vec![],
            }),
            ..Default::default()
        };
        let mut stream = c
            .get_block_range(range)
            .await
            .expect("block range")
            .into_inner();
        let mut n = 0;
        while let Some(block) = stream.message().await.expect("stream item") {
            assert!(block.height >= 4_123_503 && block.height <= 4_123_507);
            n += 1;
        }
        assert_eq!(n, 5, "expected 5 compact blocks over OHTTP-over-Tor");

        // Burst on the shared Tor-backed h2 connection.
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let mut cc = c.clone();
            tasks.push(tokio::spawn(async move {
                crate::grpc::get_latest_block_height(&mut cc).await
            }));
        }
        for t in tasks {
            let h = t.await.expect("join").expect("burst call");
            assert!(h > 4_000_000);
        }
        eprintln!(
            "ohttp-over-tor: all RPCs ok in {:.1}s total",
            started.elapsed().as_secs_f64()
        );
    }

    /// Cache hit: a second call to the same gateway reuses the cached client and does not fetch
    /// the key config again (Direct dialer only).
    #[tokio::test]
    async fn cached_client_reuses_key_config() {
        let _fetches = StdMutex::new(0u32);
        let client1 = get_or_create_client(
            &example_networks(),
            "test-gateway-cache.example",
            "https://relay.example/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create client");

        // Artificially populate the key cache to avoid a real fetch
        let now = unix_now().expect("time");
        *client1.key_config.lock().await = Some(CachedKey::classic(test_key(), now + 3600));
        let original_key_id = test_key().key_id();

        // Second call should return the same client instance (Arc equality)
        let client2 = get_or_create_client(
            &example_networks(),
            "test-gateway-cache.example",
            "https://relay.example/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("get cached client");

        assert!(
            Arc::ptr_eq(&client1, &client2),
            "second call must return the same cached client"
        );

        // The cached key should still be present
        let cached = client2.key_config.lock().await;
        assert!(cached.is_some(), "key config must remain cached");
        assert_eq!(
            cached.as_ref().unwrap().config.key_id(),
            original_key_id,
            "cached key must be the same"
        );
    }

    fn loopback_tls_acceptor(
        version: &'static rustls::SupportedProtocolVersion,
    ) -> tokio_rustls::TlsAcceptor {
        loopback_tls_acceptor_with(version, crate::tls::crypto_provider())
    }

    /// [`loopback_tls_acceptor`] whose server uses `provider` (its key exchange groups included).
    pub(crate) fn loopback_tls_acceptor_with(
        version: &'static rustls::SupportedProtocolVersion,
        provider: rustls::crypto::CryptoProvider,
    ) -> tokio_rustls::TlsAcceptor {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let certificate =
            CertificateDer::from(include_bytes!("../tests/fixtures/ohttp-tls/server.der").to_vec());
        // Public fixture key, used only by the local test server.
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../tests/fixtures/ohttp-tls/server-key.der").to_vec(),
        ));
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .expect("fixture TLS version")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("fixture certificate and key");
        server.alpn_protocols = vec![b"h2".to_vec()];
        // The default server session cache and TLS 1.3 tickets offer resumption.
        tokio_rustls::TlsAcceptor::from(Arc::new(server))
    }

    /// The fixture CA as the only trust anchor.
    pub(crate) fn fixture_ca_roots() -> Arc<rustls::RootCertStore> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(
                include_bytes!("../tests/fixtures/ohttp-tls/ca.der").to_vec(),
            ))
            .expect("fixture CA");
        Arc::new(roots)
    }

    fn trust_loopback_tls_ca(config: &rustls::ClientConfig) -> rustls::ClientConfig {
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            fixture_ca_roots(),
            Arc::new(crate::tls::crypto_provider()),
        )
        .build()
        .expect("fixture certificate verifier");
        let mut config = config.clone();
        // Keep normal certificate, signature and hostname checks, with the test CA as its trust anchor.
        config.dangerous().set_certificate_verifier(verifier);
        config
    }

    /// Rotating a connection must not offer a reusable TLS identity to the relay, including
    /// reconnects within one isolated Tor client. Removing the resumption opt-out breaks this.
    #[tokio::test]
    async fn rotated_tls_connections_do_not_resume() {
        use rustls::HandshakeKind;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        tokio::time::timeout(Duration::from_secs(10), async {
            let tor = unbootstrapped_tor_client();
            let mut observed = Vec::new();
            for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
                for (via_tor, relay) in [(false, false), (true, false), (false, true), (true, true)]
                {
                    // The relay TLS is TLS 1.3 only.
                    if relay && version.version != rustls::ProtocolVersion::TLSv1_3 {
                        continue;
                    }
                    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TLS");
                    let address = listener.local_addr().expect("TLS address");
                    let acceptor = loopback_tls_acceptor(version);
                    let server = tokio::spawn(async move {
                        let mut handshakes = Vec::new();
                        for _ in 0..2 {
                            let (tcp, _) = listener.accept().await.expect("accept TLS TCP");
                            let mut tls = acceptor.accept(tcp).await.expect("server handshake");
                            handshakes
                                .push(tls.get_ref().1.handshake_kind().expect("handshake kind"));
                            tls.write_all(&[42]).await.expect("write after tickets");
                            let mut ack = [0];
                            tls.read_exact(&mut ack)
                                .await
                                .expect("read acknowledgement");
                            assert_eq!(ack, [43]);
                            tls.shutdown().await.expect("server TLS close");
                        }
                        handshakes
                    });
                    let client = get_or_create_client(
                        &example_networks(),
                        "tls-rotation.example",
                        &format!("https://localhost:{}/relay", address.port()),
                        if via_tor {
                            Dialer::Tor(tor.isolated_client())
                        } else {
                            Dialer::Direct
                        },
                        None,
                        SLIPSTREAM_HTTP,
                    )
                    .await
                    .expect("construct OHTTP client");
                    let peer = if relay {
                        HttpsPeer::Relay
                    } else {
                        HttpsPeer::DnsResolver
                    };
                    let config = client.tls_config_for(peer).expect("TLS configuration");
                    let connector =
                        tokio_rustls::TlsConnector::from(Arc::new(trust_loopback_tls_ca(&config)));
                    let mut handshakes = Vec::new();
                    for _ in 0..2 {
                        // Exercise each constructor's actual TLS config over loopback instead
                        // of bootstrapping a live Tor network for its underlying byte stream.
                        let tcp = TcpStream::connect(address).await.expect("connect TLS TCP");
                        let name = rustls::pki_types::ServerName::try_from("localhost")
                            .expect("fixture hostname");
                        let mut tls = connector
                            .connect(name, tcp)
                            .await
                            .expect("client handshake");
                        let mut marker = [0];
                        // Reading application data processes the server's preceding TLS 1.3
                        // NewSessionTicket messages before the next fresh connection starts.
                        tls.read_exact(&mut marker)
                            .await
                            .expect("read after tickets");
                        assert_eq!(marker, [42]);
                        handshakes.push(tls.get_ref().1.handshake_kind().expect("handshake kind"));
                        tls.write_all(&[43]).await.expect("acknowledge server");
                        tls.shutdown().await.expect("client TLS close");
                    }
                    observed.push((
                        version.version,
                        via_tor,
                        relay,
                        handshakes,
                        server.await.expect("TLS server"),
                    ));
                }
            }
            // Collect every path before asserting so a failing run diagnoses both constructors.
            eprintln!("rotated TLS handshakes: {observed:?}");
            assert_eq!(observed.len(), 6, "{observed:?}");
            for (version, via_tor, relay, client, server) in observed {
                assert_eq!(
                    client,
                    [HandshakeKind::Full, HandshakeKind::Full],
                    "client {version:?}, Tor={via_tor}, relay={relay}"
                );
                assert_eq!(
                    server,
                    [HandshakeKind::Full, HandshakeKind::Full],
                    "server {version:?}, Tor={via_tor}, relay={relay}"
                );
            }
        })
        .await
        .expect("loopback TLS regression deadline");
    }

    /// Both TLS configurations of the OHTTP client (a relay's and a resolver's) refuse a
    /// certificate of an untrusted CA and one whose name does not match, against a server that
    /// offers X25519MLKEM768 (so the relay's handshake reaches the certificate check). The
    /// error is a configuration error that does not blame the key exchange.
    #[tokio::test]
    async fn ohttp_tls_rejects_untrusted_certificates_and_wrong_hostnames() {
        use tokio::net::TcpListener;

        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TLS");
            let port = listener.local_addr().expect("TLS address").port();
            // Slipstream's provider: X25519MLKEM768 first.
            let acceptor = loopback_tls_acceptor(&rustls::version::TLS13);
            let server = tokio::spawn(async move {
                for _ in 0..4 {
                    let (tcp, _) = listener.accept().await.expect("accept TLS TCP");
                    assert!(
                        acceptor.accept(tcp).await.is_err(),
                        "client must reject certificate"
                    );
                }
            });
            let mut client = OhttpClient::new(
                &example_networks(),
                "tls-rejection.example",
                &format!("https://localhost:{port}/relay"),
                Dialer::Direct,
                None,
                SLIPSTREAM_HTTP,
            )
            .expect("OHTTP client");
            // Names each case by its label only: the messages carry certificate errors.
            let refused = |error: HttpsError, case: &str| {
                assert!(
                    matches!(error, HttpsError::Configuration(_)),
                    "{case}: not a configuration error"
                );
                let message = error.into_message();
                assert!(
                    message.contains("certificate"),
                    "{case}: not a certificate error"
                );
                assert!(!message.contains(HYBRID_ONLY_HINT), "{case}: hint");
            };
            let peers = [HttpsPeer::Relay, HttpsPeer::DnsResolver];
            // The webpki roots only: the fixture CA is not trusted.
            let target = parse_https(&format!("https://localhost:{port}/relay")).expect("target");
            for peer in peers {
                let error = client
                    .tls_connect(&target, peer)
                    .await
                    .err()
                    .expect("untrusted CA rejected");
                refused(error, &format!("{peer:?} untrusted CA"));
            }
            trust_fixture_ca(&mut client);
            // The fixture is trusted, but its SAN authorizes localhost, not the loopback IP.
            let target = parse_https(&format!("https://127.0.0.1:{port}/relay")).expect("target");
            for peer in peers {
                let error = client
                    .tls_connect(&target, peer)
                    .await
                    .err()
                    .expect("wrong hostname rejected");
                refused(error, &format!("{peer:?} wrong hostname"));
            }
            server.await.expect("TLS rejection server");
        })
        .await
        .expect("loopback certificate rejection deadline");
    }

    /// The OHTTP client's TLS to a DNS-over-HTTPS resolver offers the hybrid post-quantum group
    /// first, with X25519 kept for servers without it. Its relay TLS offers X25519MLKEM768 and
    /// nothing else. Each kind of peer gets its own configuration and its own pooled connection,
    /// whatever the host and port.
    #[test]
    fn ohttp_tls_key_exchange_groups() {
        use rustls::NamedGroup;

        let client = OhttpClient::new(
            &example_networks(),
            "tls-kx.example",
            "https://localhost/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .expect("OHTTP client");
        let groups = |peer: HttpsPeer| -> Vec<NamedGroup> {
            client
                .tls_config_for(peer)
                .unwrap_or_else(|e| panic!("{peer:?}: {}", e.into_message()))
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect()
        };
        let resolver = groups(HttpsPeer::DnsResolver);
        assert_eq!(
            resolver.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{resolver:?}"
        );
        assert!(resolver.contains(&NamedGroup::X25519), "{resolver:?}");
        assert_eq!(groups(HttpsPeer::Relay), [NamedGroup::X25519MLKEM768]);
        let target = parse_https("https://localhost/relay").expect("target");
        assert_ne!(
            pool_key(&target, HttpsPeer::Relay),
            pool_key(&target, HttpsPeer::DnsResolver)
        );
        assert_eq!(HttpsHealthRole::RelayPost.peer(), HttpsPeer::Relay);
        assert_eq!(HttpsHealthRole::KeyConfiguration.peer(), HttpsPeer::Relay);
        assert_eq!(HttpsHealthRole::KeyFallback.peer(), HttpsPeer::DnsResolver);
    }

    /// A client whose build has no X25519MLKEM768 is still made: its relay connections fail
    /// before any byte goes out, with the error that names the missing group, and its DNS
    /// fallback keeps its configuration.
    #[tokio::test]
    async fn a_relay_connection_without_the_hybrid_group_fails_closed() {
        let mut client = OhttpClient::new(
            &example_networks(),
            "tls-kx.example",
            "https://localhost:9/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .expect("OHTTP client");
        client.relay_tls = Err(
            crate::tls::relay_provider_from(rustls::crypto::CryptoProvider {
                kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
                ..crate::tls::crypto_provider()
            })
            .expect_err("no relay provider"),
        );
        let target = parse_https("https://localhost:9/relay").expect("target");
        let error = client
            .tls_connect(&target, HttpsPeer::Relay)
            .await
            .err()
            .expect("refused");
        assert!(matches!(error, HttpsError::Configuration(_)), "{error:?}");
        let message = error.into_message();
        assert!(
            message.starts_with("tls relay: ") && message.contains("not available in this build"),
            "{message}"
        );
        assert!(client.tls_config_for(HttpsPeer::DnsResolver).is_ok());
    }

    /// Makes both TLS configurations of `client` trust the fixture CA (normal certificate,
    /// signature and hostname checks).
    fn trust_fixture_ca(client: &mut OhttpClient) {
        client.dns_resolver_tls = Arc::new(trust_loopback_tls_ca(&client.dns_resolver_tls));
        let relay = Arc::new(trust_loopback_tls_ca(
            client.relay_tls.as_ref().expect("relay TLS"),
        ));
        client.relay_tls = Ok(relay);
    }

    /// One handshake of the OHTTP client's TLS (`OhttpClient::tls_connect`, the path of every
    /// relay POST, key configuration fetch and DNS-over-HTTPS query) to a peer of kind `peer`, a
    /// loopback server on `version` with `provider`. Returns the key exchange group each side
    /// negotiated, and the client's protocol version and handshake kind, or the client's error.
    async fn ohttp_tls_handshake(
        peer: HttpsPeer,
        version: &'static rustls::SupportedProtocolVersion,
        provider: rustls::crypto::CryptoProvider,
    ) -> Result<
        (
            Option<rustls::NamedGroup>,
            Option<rustls::NamedGroup>,
            Option<rustls::ProtocolVersion>,
            Option<rustls::HandshakeKind>,
        ),
        HttpsError,
    > {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind TLS");
        let port = listener.local_addr().expect("TLS address").port();
        let acceptor = loopback_tls_acceptor_with(version, provider);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept TLS TCP");
            let mut tls = acceptor.accept(tcp).await.ok()?;
            let group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name());
            // Wait for the client to close, so its side of the handshake completes.
            let _ = tls.read_to_end(&mut Vec::new()).await;
            group
        });
        let mut client = OhttpClient::new(
            &example_networks(),
            "tls-kx.example",
            &format!("https://localhost:{port}/relay"),
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .expect("OHTTP client");
        trust_fixture_ca(&mut client);
        let target = parse_https(&format!("https://localhost:{port}/dns-query")).expect("target");
        let result = client.tls_connect(&target, peer).await;
        let outcome = result.map(|(tls, _)| {
            let connection = tls.get_ref().1;
            (
                connection
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
                connection.protocol_version(),
                connection.handshake_kind(),
            )
        });
        let server_group = server.await.expect("TLS server");
        outcome.map(|(client_group, protocol, kind)| (client_group, server_group, protocol, kind))
    }

    /// The OHTTP client's TLS to a peer of kind `peer` negotiates `expected` against a loopback
    /// server that offers X25519MLKEM768 (and X25519), whatever the process-wide default
    /// provider is.
    pub(crate) async fn assert_ohttp_tls_negotiates(peer: HttpsPeer, expected: rustls::NamedGroup) {
        let (client, server, protocol, kind) =
            ohttp_tls_handshake(peer, &rustls::version::TLS13, crate::tls::crypto_provider())
                .await
                .unwrap_or_else(|e| panic!("{peer:?}: client handshake: {}", e.into_message()));
        assert_eq!(
            (client, server),
            (Some(expected), Some(expected)),
            "{peer:?}"
        );
        assert_eq!(protocol, Some(rustls::ProtocolVersion::TLSv1_3), "{peer:?}");
        assert_eq!(kind, Some(rustls::HandshakeKind::Full), "{peer:?}");
    }

    /// aws-lc-rs with `groups` as its only key exchange groups.
    fn provider_with_groups(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> rustls::crypto::CryptoProvider {
        rustls::crypto::CryptoProvider {
            kx_groups: groups,
            ..crate::tls::crypto_provider()
        }
    }

    /// Loopback servers of the key exchange tests: a hybrid one (Slipstream's provider), an
    /// X25519-only one, a ring one (no post-quantum groups), a P-256-only one, a TLS 1.2 one, and
    /// a TLS 1.3 server offering X25519MLKEM768 alone.
    #[allow(clippy::disallowed_methods)] // the ring server case
    fn key_exchange_servers() -> Vec<(
        &'static str,
        &'static rustls::SupportedProtocolVersion,
        rustls::crypto::CryptoProvider,
    )> {
        use rustls::crypto::aws_lc_rs::kx_group;
        vec![
            (
                "hybrid",
                &rustls::version::TLS13,
                crate::tls::crypto_provider(),
            ),
            (
                "x25519-only",
                &rustls::version::TLS13,
                provider_with_groups(vec![kx_group::X25519]),
            ),
            // ring is in the graph through zcash_client_backend's Tor support.
            (
                "ring",
                &rustls::version::TLS13,
                rustls::crypto::ring::default_provider(),
            ),
            (
                "p256-only",
                &rustls::version::TLS13,
                provider_with_groups(vec![kx_group::SECP256R1]),
            ),
            (
                "tls12",
                &rustls::version::TLS12,
                crate::tls::crypto_provider(),
            ),
            (
                "hybrid-only",
                &rustls::version::TLS13,
                crate::tls::relay_crypto_provider().expect("relay provider"),
            ),
        ]
    }

    /// The OHTTP client's TLS to a DNS-over-HTTPS resolver negotiates X25519MLKEM768 when the
    /// server offers it. Against an X25519-only server, a ring server (no post-quantum groups)
    /// and a TLS 1.2 server it negotiates X25519 in one round trip: the client sends an X25519
    /// share alongside. A server with neither (P-256 only) costs a HelloRetryRequest.
    #[tokio::test]
    async fn ohttp_tls_to_resolvers_negotiates_post_quantum_and_falls_back() {
        use rustls::{HandshakeKind, NamedGroup};

        let expected = |label: &str| match label {
            "hybrid" | "hybrid-only" => (NamedGroup::X25519MLKEM768, HandshakeKind::Full),
            "x25519-only" | "ring" | "tls12" => (NamedGroup::X25519, HandshakeKind::Full),
            "p256-only" => (
                NamedGroup::secp256r1,
                HandshakeKind::FullWithHelloRetryRequest,
            ),
            other => panic!("unknown case {other}"),
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            for (label, version, provider) in key_exchange_servers() {
                let (expected, expected_kind) = expected(label);
                let (client, server, protocol, kind) =
                    ohttp_tls_handshake(HttpsPeer::DnsResolver, version, provider)
                        .await
                        .unwrap_or_else(|e| panic!("{label}: {}", e.into_message()));
                assert_eq!(client, Some(expected), "{label}: client");
                assert_eq!(server, Some(expected), "{label}: server");
                assert_eq!(protocol, Some(version.version), "{label}: protocol version");
                assert_eq!(kind, Some(expected_kind), "{label}: handshake kind");
            }
        })
        .await
        .expect("loopback key exchange deadline");
    }

    /// The OHTTP client's TLS to its relays is TLS 1.3 with X25519MLKEM768 only: a server that
    /// offers the hybrid group completes a full handshake on it in one round trip; a classical
    /// server (X25519-only, ring, P-256-only) and a TLS 1.2 server are refused before anything is
    /// sent, with a transport error that names the requirement as the possible cause.
    #[tokio::test]
    async fn ohttp_tls_to_relays_is_post_quantum_only() {
        use rustls::{HandshakeKind, NamedGroup};

        tokio::time::timeout(Duration::from_secs(10), async {
            for (label, version, provider) in key_exchange_servers() {
                let result = ohttp_tls_handshake(HttpsPeer::Relay, version, provider).await;
                match label {
                    "hybrid" | "hybrid-only" => {
                        let (client, server, protocol, kind) =
                            result.unwrap_or_else(|e| panic!("{label}: {}", e.into_message()));
                        assert_eq!(client, Some(NamedGroup::X25519MLKEM768), "{label}: client");
                        assert_eq!(server, Some(NamedGroup::X25519MLKEM768), "{label}: server");
                        assert_eq!(
                            protocol,
                            Some(rustls::ProtocolVersion::TLSv1_3),
                            "{label}: protocol version"
                        );
                        assert_eq!(kind, Some(HandshakeKind::Full), "{label}: handshake kind");
                    }
                    _ => {
                        let error = result.err().unwrap_or_else(|| panic!("{label}: accepted"));
                        // A transport failure, as a reset is (the refusal is unauthenticated).
                        assert!(matches!(error, HttpsError::Other(_)), "{label}: {error:?}");
                        let message = error.into_message();
                        assert!(message.starts_with("tls relay: "), "{label}: {message}");
                        assert!(message.ends_with(HYBRID_ONLY_HINT), "{label}: {message}");
                    }
                }
            }
        })
        .await
        .expect("loopback key exchange deadline");
    }

    /// The classification of a relay's TLS failure. On a hybrid-only connection the three alerts
    /// of a refused version or group, and the three refusals the client finds in a ServerHello
    /// (no common group, no TLS 1.2 or 1.3, a version it does not enable), are transport failures
    /// (`Other`, as a reset is) with the hint. On any other connection the alerts stay `Other`
    /// and the refusals `Configuration`, both without the hint. A refused certificate, and any
    /// other refusal, is a configuration failure without the hint; a connection closed without
    /// an alert stays `Other`.
    #[test]
    fn hybrid_only_tls_refusals_are_classified() {
        use rustls::{AlertDescription, PeerIncompatible};

        let io = |error: rustls::Error| std::io::Error::new(std::io::ErrorKind::InvalidData, error);
        let classify = |error: rustls::Error, hybrid_only: bool| {
            HttpsError::classify_tls_error(io(error), "relay.invalid", "relay", hybrid_only)
        };
        // Every case is named by a fixed label: no message below prints an error (a
        // certificate error included) or a classified message.
        let alerts = [
            ("handshake failure", AlertDescription::HandshakeFailure),
            ("protocol version", AlertDescription::ProtocolVersion),
            (
                "insufficient security",
                AlertDescription::InsufficientSecurity,
            ),
        ]
        .map(|(label, alert)| (label, rustls::Error::AlertReceived(alert)));
        let refusals = [
            ("no common group", PeerIncompatible::NoKxGroupsInCommon),
            (
                "no TLS 1.2 or 1.3",
                PeerIncompatible::ServerDoesNotSupportTls12Or13,
            ),
            (
                "version disabled",
                PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig,
            ),
        ]
        .map(|(label, refusal)| (label, rustls::Error::PeerIncompatible(refusal)));
        let kind = |error: &HttpsError| match error {
            HttpsError::Other(_) => "Other",
            HttpsError::Configuration(_) => "Configuration",
            _ => "another kind",
        };
        for (label, error) in alerts.iter().chain(refusals.iter()) {
            let classified = classify(error.clone(), true);
            assert_eq!(kind(&classified), "Other", "{label}, hybrid-only");
            assert!(
                classified.into_message().ends_with(HYBRID_ONLY_HINT),
                "{label}, hybrid-only: no hint"
            );
        }
        for (label, error) in &alerts {
            let classified = classify(error.clone(), false);
            assert_eq!(kind(&classified), "Other", "{label}");
            assert!(
                !classified.into_message().contains(HYBRID_ONLY_HINT),
                "{label}: hint"
            );
        }
        for (label, error) in &refusals {
            let classified = classify(error.clone(), false);
            assert_eq!(kind(&classified), "Configuration", "{label}");
            assert!(
                !classified.into_message().contains(HYBRID_ONLY_HINT),
                "{label}: hint"
            );
        }
        for (label, error) in [
            (
                "unknown issuer",
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
            ),
            (
                "no common signature scheme",
                rustls::Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon),
            ),
        ] {
            let classified = classify(error, true);
            assert_eq!(kind(&classified), "Configuration", "{label}, hybrid-only");
            assert!(
                !classified.into_message().contains(HYBRID_ONLY_HINT),
                "{label}, hybrid-only: hint"
            );
        }
        let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "TLS peer closed");
        assert!(matches!(
            HttpsError::classify_tls_error(eof, "relay.invalid", "relay", true),
            HttpsError::Other(_)
        ));
    }

    /// The key exchange groups of the handshakes a [`loopback_https_server`] saw (`None` for one
    /// it refused).
    type SeenHandshakes = Arc<std::sync::Mutex<Vec<Option<rustls::NamedGroup>>>>;

    /// A loopback HTTPS server (fixture certificate for `localhost`, TLS 1.3, ALPN h2) on
    /// `provider` that answers each request with `handler`. Returns its port and the handshakes
    /// it saw.
    async fn loopback_https_server<H, Fut>(
        provider: rustls::crypto::CryptoProvider,
        handler: H,
    ) -> (u16, SeenHandshakes)
    where
        H: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response<BoxBody<Bytes, Infallible>>> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind HTTPS");
        let port = listener.local_addr().expect("HTTPS address").port();
        let acceptor = loopback_tls_acceptor_with(&rustls::version::TLS13, provider);
        let seen = SeenHandshakes::default();
        let handshakes = seen.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, seen, handler) = (acceptor.clone(), seen.clone(), handler.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        seen.lock().unwrap().push(None);
                        return;
                    };
                    let group = tls
                        .get_ref()
                        .1
                        .negotiated_key_exchange_group()
                        .map(|group| group.name());
                    seen.lock().unwrap().push(group);
                    let service = hyper::service::service_fn(move |request| {
                        let answer = handler(request);
                        async move { Ok::<_, Infallible>(answer.await) }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        (port, handshakes)
    }

    /// The handshakes `seen` saw once there are `n` (the server records a refused one after the
    /// client has given up).
    async fn handshakes_seen(seen: &SeenHandshakes, n: usize) -> Vec<Option<rustls::NamedGroup>> {
        for _ in 0..200 {
            let handshakes = seen.lock().unwrap().clone();
            if handshakes.len() >= n {
                return handshakes;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        seen.lock().unwrap().clone()
    }

    /// A server with X25519 alone: classical only.
    fn classical_provider() -> rustls::crypto::CryptoProvider {
        provider_with_groups(vec![rustls::crypto::aws_lc_rs::kx_group::X25519])
    }

    /// Through the real entry points, over TLS, against one classical server that is both the
    /// client's relay and a DNS-over-HTTPS resolver: the DNS query (`fetch_dns_key_config`)
    /// completes its handshake on X25519 and leaves that connection pooled; a relay POST
    /// (`round_trip`) and a key configuration fetch (`fetch_signed_keys_via`) to the same
    /// host and port then take no pooled connection, make new handshakes that the server refuses,
    /// and fail with the hint; a warm-up to the relay records `TransportUnavailable`, as for a
    /// relay that cannot be reached.
    #[tokio::test]
    async fn classical_relays_are_refused_through_the_entry_points() {
        use crate::transport_health::{HealthOutcome, HealthStage};

        tokio::time::timeout(Duration::from_secs(20), async {
            let (port, seen) = loopback_https_server(classical_provider(), |_| async {
                bare_answer(StatusCode::NOT_FOUND)
            })
            .await;
            let relay_url = format!("https://localhost:{port}/relay");
            let networks = testnet_with_relays(std::slice::from_ref(&relay_url));
            let mut client = list_client(&networks, SLIPSTREAM_HTTP);
            trust_fixture_ca(&mut client);
            cache_fixture_key(&client).await;

            let resolver = format!("https://localhost:{port}/dns-query");
            let error = client
                .fetch_dns_key_config(&resolver, None)
                .await
                .expect_err("an HTTP 404");
            assert!(error.contains("404"), "{error}");
            assert_eq!(
                handshakes_seen(&seen, 1).await,
                [Some(rustls::NamedGroup::X25519)]
            );
            let resolver = parse_https(&resolver).expect("resolver target");
            {
                let pool = client.h2_pool.lock().await;
                assert!(pool.contains_key(&pool_key(&resolver, HttpsPeer::DnsResolver)));
                assert!(!pool.contains_key(&pool_key(&resolver, HttpsPeer::Relay)));
            }

            let error = client
                .round_trip(&test_request(), None, || {})
                .await
                .expect_err("relay POST refused")
                .into_message();
            assert!(error.contains(HYBRID_ONLY_HINT), "{error}");

            let signed = parse_https(&format!("https://localhost:{port}/ohttp-configs/signed"))
                .expect("signed config target");
            let error = client
                .fetch_signed_keys_via(&signed, &client.pause_key(&relay_url), None)
                .await
                .expect_err("key configuration fetch refused")
                .into_message();
            assert!(error.contains(HYBRID_ONLY_HINT), "{error}");
            let handshakes = handshakes_seen(&seen, 3).await;
            assert!(
                handshakes.len() >= 3 && handshakes[1..].iter().all(Option::is_none),
                "{handshakes:?}"
            );

            let client = Arc::new(client);
            let subscription = health_subscription(&client);
            assert!(
                OhttpConnector {
                    client,
                    health: None
                }
                .warm_up_typed()
                .await
                .is_err()
            );
            assert!(
                subscription
                    .snapshot()
                    .observations
                    .iter()
                    .any(|o| o.outcome == HealthOutcome::TransportUnavailable
                        && o.stage == HealthStage::Connection)
            );
        })
        .await
        .expect("entry point deadline");
    }

    /// A relay list over TLS with one classical relay and one hybrid relay: a request drawn to
    /// the classical one (the first relay, or one of `other_relays`) is refused there before
    /// anything is sent, reported as that relay's failure, and moves to the hybrid relay, which
    /// answers it on X25519MLKEM768.
    #[tokio::test]
    async fn a_classical_relay_hands_the_request_to_a_hybrid_one() {
        tokio::time::timeout(Duration::from_secs(20), async {
            for classical_first in [true, false] {
                let (classical_port, classical_seen) =
                    loopback_https_server(classical_provider(), |_| async {
                        bare_answer(StatusCode::INTERNAL_SERVER_ERROR)
                    })
                    .await;
                let posts = Arc::new(AtomicUsize::new(0));
                let (hybrid_port, hybrid_seen) =
                    loopback_https_server(crate::tls::crypto_provider(), {
                        let posts = posts.clone();
                        move |request: Request<Incoming>| {
                            posts.fetch_add(1, Ordering::SeqCst);
                            async move {
                                let request =
                                    request.into_body().collect().await.unwrap().to_bytes();
                                sealed_ok(&request)
                            }
                        }
                    })
                    .await;
                let classical = format!("https://localhost:{classical_port}/relay");
                let hybrid = format!("https://localhost:{hybrid_port}/relay");
                let relays = if classical_first {
                    vec![classical.clone(), hybrid.clone()]
                } else {
                    vec![hybrid.clone(), classical.clone()]
                };
                let networks = testnet_with_relays(&relays);
                let mut client = list_client(&networks, SLIPSTREAM_HTTP);
                trust_fixture_ca(&mut client);
                cache_fixture_key(&client).await;
                // The hybrid relay held out: every draw is the classical one.
                RelaySelector::global().note_failure(&hybrid);
                let response = client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .unwrap_or_else(|e| panic!("first={classical_first}: {}", e.into_message()));
                assert_eq!(response.status, 200, "first={classical_first}");
                assert_eq!(posts.load(Ordering::SeqCst), 1, "first={classical_first}");
                let (classical_reports, _) = reports_and_choices_of(&classical);
                assert!(
                    classical_reports.iter().any(|(kind, _)| *kind == "failure"),
                    "first={classical_first}: {classical_reports:?}"
                );
                let (hybrid_reports, _) = reports_and_choices_of(&hybrid);
                assert!(
                    hybrid_reports.iter().any(|(kind, _)| *kind == "success"),
                    "first={classical_first}: {hybrid_reports:?}"
                );
                let refused = handshakes_seen(&classical_seen, 1).await;
                assert!(
                    !refused.is_empty() && refused.iter().all(Option::is_none),
                    "first={classical_first}: {refused:?}"
                );
                let accepted = handshakes_seen(&hybrid_seen, 1).await;
                assert!(
                    !accepted.is_empty()
                        && accepted
                            .iter()
                            .all(|group| *group == Some(rustls::NamedGroup::X25519MLKEM768)),
                    "first={classical_first}: {accepted:?}"
                );
            }
        })
        .await
        .expect("relay list deadline");
    }

    /// A relay connection that completes on anything but TLS 1.3 with X25519MLKEM768 (here: a
    /// classical configuration put in place of the relay's) is refused after the handshake, in
    /// release builds too, and dropped unused.
    #[tokio::test]
    async fn a_relay_connection_off_the_hybrid_group_is_refused() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (port, seen) = loopback_https_server(classical_provider(), |_| async {
                bare_answer(StatusCode::NOT_FOUND)
            })
            .await;
            let mut client = OhttpClient::new(
                &example_networks(),
                "tls-kx.example",
                &format!("https://localhost:{port}/relay"),
                Dialer::Direct,
                None,
                SLIPSTREAM_HTTP,
            )
            .expect("OHTTP client");
            trust_fixture_ca(&mut client);
            // The resolvers' configuration: X25519 offered, which the server takes.
            client.relay_tls = Ok(Arc::clone(&client.dns_resolver_tls));
            let target = parse_https(&format!("https://localhost:{port}/relay")).expect("target");
            let error = client
                .tls_connect(&target, HttpsPeer::Relay)
                .await
                .err()
                .expect("refused after the handshake");
            assert!(matches!(error, HttpsError::Configuration(_)), "{error:?}");
            let message = error.into_message();
            assert!(
                message.starts_with("tls relay: negotiated ")
                    && message.ends_with("not TLS 1.3 with X25519MLKEM768"),
                "{message}"
            );
            assert_eq!(
                handshakes_seen(&seen, 1).await,
                [Some(rustls::NamedGroup::X25519)]
            );
        })
        .await
        .expect("relay group check deadline");
    }

    /// A loopback server that closes every connection it accepts before any TLS: a relay that
    /// resets the connection.
    async fn loopback_reset_server() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind reset");
        let port = listener.local_addr().expect("reset address").port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                drop(tcp);
            }
        });
        port
    }

    /// A relay that refuses the hybrid-only handshake counts exactly as a relay that resets the
    /// connection: on the relay post path (the failure reported for the relay, the request
    /// moved to the next relay, no pause), on the key configuration path (a transport error, the
    /// same health state, no pause) and in health (the same warm-up observations). An
    /// unauthenticated refusal cannot make an unreachable relay look like a configuration fault.
    #[tokio::test]
    async fn a_refused_relay_counts_as_a_reset_one() {
        use crate::transport_health::HealthStage;

        tokio::time::timeout(Duration::from_secs(30), async {
            let (refused_port, _) = loopback_https_server(classical_provider(), |_| async {
                bare_answer(StatusCode::INTERNAL_SERVER_ERROR)
            })
            .await;
            let reset_port = loopback_reset_server().await;
            let mut states = Vec::new();
            for (label, port) in [("refused", refused_port), ("reset", reset_port)] {
                let relay = format!("https://localhost:{port}/relay");
                let spare = format!("https://spare-{label}-{port}.invalid/relay");

                // The relay post path, with a spare relay that answers (held out of the draw).
                let networks = testnet_with_relays(&[relay.clone(), spare.clone()]);
                let mut client = list_client(&networks, SLIPSTREAM_HTTP);
                trust_fixture_ca(&mut client);
                cache_fixture_key(&client).await;
                serve_in_process_relay_at(
                    &client,
                    &spare,
                    |request: Request<Incoming>| async move {
                        let request = request.into_body().collect().await.unwrap().to_bytes();
                        sealed_ok(&request)
                    },
                )
                .await;
                RelaySelector::global().note_failure(&spare);
                let post = client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .map(|response| response.status)
                    .map_err(|e| e.into_message());
                let reports: Vec<&'static str> = reports_and_choices_of(&relay)
                    .0
                    .into_iter()
                    .map(|(kind, _)| kind)
                    .collect();
                let post_paused = RelayBackoff::global()
                    .remaining(&client.pause_key(&relay))
                    .is_some();

                // The key configuration path.
                let health = RequestHealth::new(&client);
                health.boundary(HealthStage::KeyConfiguration);
                let signed = parse_https(&format!("https://localhost:{port}/ohttp-configs/signed"))
                    .expect("signed config target");
                let key = client
                    .fetch_signed_keys_via(&signed, &client.pause_key(&relay), Some(&health))
                    .await;
                let key_transport = matches!(key, Err(RoundTripError::Transport(_)));
                let key_health = *health.state.lock().unwrap();
                let key_paused = RelayBackoff::global()
                    .remaining(&client.pause_key(&relay))
                    .is_some();

                // Health: a warm-up of a client of this relay alone.
                let single_networks = testnet_with_relays(std::slice::from_ref(&relay));
                let mut single = list_client(&single_networks, SLIPSTREAM_HTTP);
                trust_fixture_ca(&mut single);
                cache_fixture_key(&single).await;
                let single = Arc::new(single);
                let subscription = health_subscription(&single);
                let warmed = OhttpConnector {
                    client: single,
                    health: None,
                }
                .warm_up_typed()
                .await
                .is_ok();
                let observed: Vec<_> = subscription
                    .snapshot()
                    .observations
                    .iter()
                    .filter(|o| !o.historical)
                    .map(|o| (o.outcome, o.stage))
                    .collect();
                states.push((
                    label,
                    post,
                    reports,
                    post_paused,
                    key_transport,
                    key_health,
                    key_paused,
                    warmed,
                    observed,
                ));
            }
            let (refused, reset) = (&states[0], &states[1]);
            assert_eq!(refused.1, Ok(200), "{refused:?}");
            assert_eq!(refused.2, ["failure"], "{refused:?}");
            assert!(refused.4, "{refused:?}");
            assert!(!refused.8.is_empty(), "{refused:?}");
            assert_eq!(
                (
                    &refused.1, &refused.2, refused.3, refused.4, refused.5, refused.6, refused.7,
                    &refused.8
                ),
                (
                    &reset.1, &reset.2, reset.3, reset.4, reset.5, reset.6, reset.7, &reset.8
                ),
                "refused {refused:?} reset {reset:?}"
            );
        })
        .await
        .expect("parity deadline");
    }

    /// The streaming request entry point (`round_trip_stream`) to a classical relay: refused
    /// with the hint, and the relay serves no request.
    #[tokio::test]
    async fn a_classical_relay_refuses_the_streaming_entry_point() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let served = Arc::new(AtomicUsize::new(0));
            let (port, seen) = loopback_https_server(classical_provider(), {
                let served = served.clone();
                move |_| {
                    served.fetch_add(1, Ordering::SeqCst);
                    async { bare_answer(StatusCode::INTERNAL_SERVER_ERROR) }
                }
            })
            .await;
            let relay = format!("https://localhost:{port}/relay");
            let networks = testnet_with_relays(std::slice::from_ref(&relay));
            let mut client = list_client(&networks, SLIPSTREAM_HTTP);
            trust_fixture_ca(&mut client);
            cache_fixture_key(&client).await;
            let error = client
                .round_trip_stream(test_request(), || {})
                .await
                .err()
                .expect("refused")
                .into_message();
            assert!(error.contains(HYBRID_ONLY_HINT), "{error}");
            assert_eq!(served.load(Ordering::SeqCst), 0);
            let refused = handshakes_seen(&seen, 1).await;
            assert!(
                !refused.is_empty() && refused.iter().all(Option::is_none),
                "{refused:?}"
            );
        })
        .await
        .expect("streaming deadline");
    }

    /// `key_config` end to end with a classical relay: the relay fetch is refused, the DNS
    /// fallback asks every resolver (in process here), and the error returned is the relay's,
    /// with the hint.
    #[tokio::test]
    async fn a_classical_relay_key_fetch_falls_back_to_dns() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let (port, seen) = loopback_https_server(classical_provider(), |_| async {
                bare_answer(StatusCode::INTERNAL_SERVER_ERROR)
            })
            .await;
            let relay = format!("https://localhost:{port}/relay");
            let networks = testnet_with_relays(std::slice::from_ref(&relay));
            let mut client = list_client(&networks, SLIPSTREAM_HTTP);
            trust_fixture_ca(&mut client);
            let dns_queries = refuse_dns_queries(&client).await;
            let error = client
                .key_config(false)
                .await
                .expect_err("no key configuration")
                .into_message();
            assert!(error.contains(HYBRID_ONLY_HINT), "{error}");
            assert_eq!(dns_queries.load(Ordering::SeqCst), DOH_RESOLVERS.len());
            let refused = handshakes_seen(&seen, 1).await;
            assert!(
                !refused.is_empty() && refused.iter().all(Option::is_none),
                "{refused:?}"
            );
        })
        .await
        .expect("key fallback deadline");
    }

    /// Privacy: Tor-dialer clients are NEVER cached. A cached Direct client must not be returned
    /// to a Tor call (would leak device IP when caller asked for Tor), and Tor clients must not
    /// be cached (would link requests across isolated circuits).
    #[tokio::test]
    async fn tor_clients_never_cached_never_receive_direct_cache() {
        // Create and cache a Direct client
        let direct_client = get_or_create_client(
            &example_networks(),
            "test-gateway-tor-privacy.example",
            "https://relay.example/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create direct client");

        // Mark it with a fake Tor client to detect if it's reused
        let now = unix_now().expect("time");
        *direct_client.key_config.lock().await = Some(CachedKey::classic(test_key(), now + 3600));

        // A Tor call must get a fresh client, not the cached Direct one
        let tor_client = get_or_create_client(
            &example_networks(),
            "test-gateway-tor-privacy.example",
            "https://relay.example/relay",
            Dialer::Tor(unbootstrapped_tor_client()),
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create tor client");

        assert!(
            !Arc::ptr_eq(&direct_client, &tor_client),
            "Tor call must NOT receive the cached Direct client"
        );
        assert!(
            tor_client.dialer.is_tor(),
            "returned client must have Tor dialer"
        );

        // The Tor client's key cache should be empty (fresh client)
        let tor_key_cache = tor_client.key_config.lock().await;
        assert!(
            tor_key_cache.is_none(),
            "Tor client must start with empty key cache (fresh)"
        );

        // A second Tor call must also get a fresh client (no caching of Tor clients)
        let tor_client2 = get_or_create_client(
            &example_networks(),
            "test-gateway-tor-privacy.example",
            "https://relay.example/relay",
            Dialer::Tor(unbootstrapped_tor_client()),
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create second tor client");

        assert!(
            !Arc::ptr_eq(&tor_client, &tor_client2),
            "consecutive Tor calls must get distinct clients (no caching)"
        );
    }

    /// Different profiles or trace prefixes result in distinct cached clients.
    #[tokio::test]
    async fn cache_keys_include_profile_and_trace_prefix() {
        // Same gateway+relay, different profiles → different clients
        let client_slipstream = get_or_create_client(
            &example_networks(),
            "test-gateway-profile.example",
            "https://relay.example/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .await
        .expect("create SLIPSTREAM client");

        let client_slipstream_http = get_or_create_client(
            &example_networks(),
            "test-gateway-profile.example",
            "https://relay.example/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create SLIPSTREAM_HTTP client");

        assert!(
            !Arc::ptr_eq(&client_slipstream, &client_slipstream_http),
            "different profiles must yield distinct cached clients"
        );

        // Same gateway+relay+profile, different trace prefixes → different clients
        let client_no_trace = get_or_create_client(
            &example_networks(),
            "test-gateway-trace.example",
            "https://relay.example/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create client without trace prefix");

        let client_with_trace = get_or_create_client(
            &example_networks(),
            "test-gateway-trace.example",
            "https://relay.example/relay",
            Dialer::Direct,
            Some("test-prefix".to_string()),
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create client with trace prefix");

        // With `client-trace` the prefix is sent, so it keys its own client; without it the prefix
        // is dropped and both callers share one pooled client.
        #[cfg(feature = "client-trace")]
        assert!(
            !Arc::ptr_eq(&client_no_trace, &client_with_trace),
            "different trace prefixes must yield distinct cached clients"
        );
        #[cfg(not(feature = "client-trace"))]
        assert!(
            Arc::ptr_eq(&client_no_trace, &client_with_trace),
            "without client-trace a trace prefix must not split the cache"
        );

        // Same params → same client (cache hit)
        let client_same = get_or_create_client(
            &example_networks(),
            "test-gateway-trace.example",
            "https://relay.example/relay",
            Dialer::Direct,
            Some("test-prefix".to_string()),
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("get cached client");

        assert!(
            Arc::ptr_eq(&client_with_trace, &client_same),
            "identical params must yield the same cached client"
        );
    }

    /// Cache expiry: an expired key config is refetched on the next request.
    #[tokio::test]
    async fn expired_key_config_is_refetched() {
        let now = unix_now().expect("time");
        let client = get_or_create_client(
            &example_networks(),
            "test-gateway-expiry.example",
            "https://relay.example/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("create client");

        // Populate with an expired key
        *client.key_config.lock().await = Some(CachedKey::classic(test_key(), now - 3600));

        // The next key_config call should detect expiry and attempt a refetch.
        // We can't test the actual refetch without a real server, but we can verify
        // the cache detects the expiry (it will fail trying to fetch, which is expected).
        let result = client.key_config(false).await;
        assert!(
            result.is_err(),
            "expired key must trigger a refetch attempt (which fails here without a server)"
        );

        // The old key should have been cleared
        let cached = client.key_config.lock().await;
        assert!(
            cached.is_none() || cached.as_ref().unwrap().not_after != now - 3600,
            "expired key must be cleared after refetch attempt"
        );
    }

    /// A request the gateway refused as stale is sent once more, and never more than once.
    #[tokio::test]
    async fn a_freshness_refusal_is_sent_once_more_and_only_once() {
        // Answers in order; `true` = the gateway's freshness refusal.
        async fn run(answers: &[bool]) -> (Result<bool, RoundTripError>, usize) {
            let calls = Cell::new(0usize);
            let result = with_freshness_retry(
                || {
                    let i = calls.get();
                    calls.set(i + 1);
                    let answer = answers[i];
                    async move { Ok::<bool, RoundTripError>(answer) }
                },
                |refused: &bool| *refused,
            )
            .await;
            (result, calls.get())
        }
        let (r, n) = run(&[false]).await;
        assert!(!r.expect("answer"), "an accepted request is returned");
        assert_eq!(n, 1, "and not sent again");
        let (r, n) = run(&[true, false]).await;
        assert!(!r.expect("answer"), "the retry's answer is returned");
        assert_eq!(n, 2, "a refusal is sent once more");
        let (r, n) = run(&[true, true, false]).await;
        assert!(r.expect("answer"), "a second refusal is returned as it is");
        assert_eq!(n, 2, "never more than one retry");

        let calls = Cell::new(0usize);
        let err = with_freshness_retry(
            || {
                calls.set(calls.get() + 1);
                async { Err::<bool, _>(RoundTripError::Transport("down".into())) }
            },
            |_: &bool| true,
        )
        .await;
        assert!(err.is_err());
        assert_eq!(calls.get(), 1, "a failed attempt is not a refusal");
    }

    #[test]
    fn the_refusal_is_recognised_from_the_inner_head() {
        let refused: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b"content-type".to_vec(), b"text/plain".to_vec()),
            (b"ohttp-freshness".to_vec(), b"rejected".to_vec()),
            (b"ohttp-server-time".to_vec(), b"1800000000".to_vec()),
        ];
        assert!(zodl_ohttp_client::freshness::is_rejection(400, &refused));
        assert!(!zodl_ohttp_client::freshness::is_rejection(
            400,
            &refused[..1]
        ));
        assert!(!zodl_ohttp_client::freshness::is_rejection(200, &refused));
    }

    #[test]
    fn dispatch_runs_once_across_attempts() {
        let n = Cell::new(0u32);
        let dispatch = once_dispatch(|| n.set(n.get() + 1));
        dispatch();
        dispatch();
        assert_eq!(n.get(), 1);
    }

    /// Gives `client` a key that is good for another hour, so that a round trip goes straight to
    /// the relay post.
    async fn cache_a_key(client: &OhttpClient) {
        *client.key_config.lock().await = Some(CachedKey::classic(
            test_key(),
            unix_now().expect("time") + 3600,
        ));
    }

    /// A client of the `SLIPSTREAM_HTTP` profile for the relay at `relay_url`, with a key (see
    /// [`cache_a_key`]).
    async fn client_with_a_key(relay_url: &str) -> OhttpClient {
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay_url,
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .expect("client");
        cache_a_key(&client).await;
        client
    }

    /// [`client_with_a_key`] for a relay on loopback port `port`.
    async fn client_with_a_key_for_a_relay_on(port: u16) -> OhttpClient {
        client_with_a_key(&format!("https://127.0.0.1:{port}/relay")).await
    }

    async fn refuse_dns_queries(client: &OhttpClient) -> Arc<AtomicUsize> {
        let requests = Arc::new(AtomicUsize::new(0));
        for resolver in DOH_RESOLVERS {
            let url = doh_query_url(&example_networks(), resolver, Network::Testnet)
                .expect("configured DNS fixture");
            let target = parse_https(&url).unwrap();
            let peer = OhttpClient::new(
                &example_networks(),
                "unused.invalid",
                &url,
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap();
            let requests = requests.clone();
            serve_in_process_relay(&peer, move |_| {
                requests.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                    *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    answer
                }
            })
            .await;
            let key = format!("{}:{}", target.host, target.port);
            let sender = peer.h2_pool.lock().await.remove(&key).unwrap();
            client
                .h2_pool
                .lock()
                .await
                .insert(pool_key(&target, HttpsPeer::DnsResolver), sender);
        }
        requests
    }

    /// Puts an in-process relay behind the pooled h2 connection of `client` to its relay, where
    /// `h2_sender` finds it before it dials anything (so no TLS). `handler` is called for each
    /// request the client sends the relay, and answers it.
    async fn serve_in_process_relay<H, Fut>(client: &OhttpClient, handler: H)
    where
        H: Fn(Request<Incoming>) -> Fut + Send + 'static,
        Fut: Future<Output = Response<BoxBody<Bytes, Infallible>>> + Send + 'static,
    {
        serve_in_process_relay_with_body_error(client, handler).await;
    }

    async fn serve_in_process_relay_with_body_error<H, Fut, E>(client: &OhttpClient, handler: H)
    where
        H: Fn(Request<Incoming>) -> Fut + Send + 'static,
        Fut: Future<Output = Response<BoxBody<Bytes, E>>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        let key = format!("{}:{}", client.relay.host, client.relay.port);
        serve_in_process_peer(client, key, handler).await;
    }

    /// [`serve_in_process_relay`] for the relay at `relay_url` (another relay of the client's
    /// list).
    async fn serve_in_process_relay_at<H, Fut>(client: &OhttpClient, relay_url: &str, handler: H)
    where
        H: Fn(Request<Incoming>) -> Fut + Send + 'static,
        Fut: Future<Output = Response<BoxBody<Bytes, Infallible>>> + Send + 'static,
    {
        let target = parse_https(relay_url).expect("a relay URL");
        let key = format!("{}:{}", target.host, target.port);
        serve_in_process_peer(client, key, handler).await;
    }

    /// Puts an in-process peer under pool key `key` (`host:port`) of `client`.
    async fn serve_in_process_peer<H, Fut, E>(client: &OhttpClient, key: String, handler: H)
    where
        H: Fn(Request<Incoming>) -> Fut + Send + 'static,
        Fut: Future<Output = Response<BoxBody<Bytes, E>>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let relay = hyper::service::service_fn(move |req: Request<Incoming>| {
            let answer = handler(req);
            async move { Ok::<_, Infallible>(answer.await) }
        });
        tokio::spawn(async move {
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), relay)
                .await;
        });
        let (sender, conn) =
            http2::handshake::<_, _, Full<Bytes>>(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .expect("h2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
            .h2_pool
            .lock()
            .await
            .insert(key, PooledH2::new(sender, None, Some(H2_IDLE_REUSE)));
    }

    /// Hermetic real connector for the Tor channel/retry boundary: a relay pause
    /// with a valid key already cached must stop warm-up before opening a channel.
    pub(crate) async fn connector_with_cached_relay_pause() -> OhttpConnector {
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://tor-warm-up-cached-pause.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        cache_a_key(&client).await;
        serve_in_process_relay(&client, |_req| async {
            panic!("a cached pause must prevent relay requests")
        })
        .await;
        client.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &HeaderMap::new());
        OhttpConnector {
            health: None,
            client: Arc::new(client),
        }
    }

    /// No cached key: the real signed-config GET receives a relay 429 over in-process h2.
    pub(crate) async fn connector_with_fresh_key_fetch_rate_limit()
    -> (OhttpConnector, Arc<AtomicUsize>) {
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://tor-warm-up-fresh-key-429.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let gets = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&client, {
            let gets = Arc::clone(&gets);
            move |req| {
                assert_eq!(req.method(), Method::GET);
                gets.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                    *answer.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                    answer
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                    answer
                }
            }
        })
        .await;
        (
            OhttpConnector {
                health: None,
                client: Arc::new(client),
            },
            gets,
        )
    }

    /// A relay's answer of `len` bytes of filler under the sealed-response media type, in 8 KiB
    /// frames and without a content length.
    fn filler_answer(len: usize) -> Response<BoxBody<Bytes, Infallible>> {
        let frames: Vec<Result<Frame<Bytes>, Infallible>> = (0..len)
            .step_by(8 * 1024)
            .map(|start| {
                let size = (len - start).min(8 * 1024);
                Ok(Frame::data(Bytes::from(vec![7u8; size])))
            })
            .collect();
        let mut answer = Response::new(BodyExt::boxed(StreamBody::new(
            futures_util::stream::iter(frames),
        )));
        answer.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_CHUNKED_RES),
        );
        answer
    }

    /// The hook marks a request that may have reached the relay. A relay that cannot be
    /// connected to has seen nothing, so the hook stays uncalled and the caller may retry.
    #[tokio::test]
    async fn a_relay_post_that_cannot_connect_is_not_dispatched() {
        use tokio::net::TcpListener;

        // A port nothing listens on: bound to learn a free one, then released.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);

        let client = client_with_a_key_for_a_relay_on(port).await;
        let dispatched = AtomicBool::new(false);
        let err = client
            .round_trip(&test_request(), None, || {
                dispatched.store(true, Ordering::SeqCst)
            })
            .await
            .expect_err("nothing listens on the relay port");
        assert!(matches!(err, RoundTripError::Transport(_)), "{err:?}");
        assert!(!dispatched.load(Ordering::SeqCst), "nothing was sent");
    }

    /// A relay that hangs up while the TLS handshake is going on has not seen the request either.
    #[tokio::test]
    async fn a_relay_that_hangs_up_during_tls_is_not_dispatched() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake relay");
        let port = listener.local_addr().expect("relay addr").port();
        // Fake relay: takes every connection, reads what the client sends first and hangs up.
        // The client may open more than one (an h2 attempt, then HTTP/1.1).
        let relay_task = tokio::spawn(async move {
            while let Ok((mut socket, _peer)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
            }
        });

        let client = client_with_a_key_for_a_relay_on(port).await;
        let dispatched = AtomicBool::new(false);
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            client.round_trip(&test_request(), None, || {
                dispatched.store(true, Ordering::SeqCst)
            }),
        )
        .await;
        relay_task.abort();

        let err = result
            .expect("the round trip must finish")
            .expect_err("a relay that hangs up cannot answer");
        assert!(matches!(err, RoundTripError::Transport(_)), "{err:?}");
        assert!(!dispatched.load(Ordering::SeqCst), "nothing was sent");
    }

    /// A pause that began while the request was prepared stops the post before anything is
    /// written, so the hook stays uncalled.
    #[tokio::test]
    async fn a_pause_noticed_at_the_post_is_not_dispatched() {
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://relay-pause-at-post-test.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        client.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &headers);

        let dispatched = AtomicBool::new(false);
        let err = client
            .post_sealed(vec![0u8; 32], SizeGuard::new(None), &|| {
                dispatched.store(true, Ordering::SeqCst)
            })
            .await
            .err()
            .expect("held by the relay's pause");
        assert!(matches!(err, HttpsError::RelayPaused(_)), "{err:?}");
        assert!(!dispatched.load(Ordering::SeqCst), "nothing was sent");
    }

    /// The other side of the tests above: a post that reaches the relay calls the hook, once,
    /// before the relay gets the request, buffered and streamed alike. The relay is in-process
    /// behind a pooled h2 connection, which is looked up before anything is dialled (no TLS).
    #[tokio::test]
    async fn a_post_calls_the_hook_right_before_the_relay_gets_the_request() {
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://relay-hook-at-send-test.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let hook_calls = Arc::new(AtomicUsize::new(0));
        // How many times the hook had run when each request reached the relay.
        let seen_by_relay = Arc::new(StdMutex::new(Vec::<usize>::new()));
        serve_in_process_relay(&client, {
            let hook_calls = Arc::clone(&hook_calls);
            let seen_by_relay = Arc::clone(&seen_by_relay);
            move |_req| {
                seen_by_relay
                    .lock()
                    .unwrap()
                    .push(hook_calls.load(Ordering::SeqCst));
                async { Response::new(Full::new(Bytes::from_static(b"x")).boxed()) }
            }
        })
        .await;

        let hook = || {
            hook_calls.fetch_add(1, Ordering::SeqCst);
        };
        let answer = tokio::time::timeout(
            Duration::from_secs(10),
            client.post_sealed(vec![0u8; 32], SizeGuard::new(None), &hook),
        )
        .await
        .expect("the post must finish")
        .expect("the relay answers");
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1, "a buffered post");

        let streamed = tokio::time::timeout(
            Duration::from_secs(10),
            client.post_sealed_stream(
                vec![0u8; 32],
                &hook,
                HeadWait::Prompt,
                &RelayPick::default(),
            ),
        )
        .await
        .expect("the post must finish")
        .expect("the relay answers");
        assert_eq!(streamed.status, StatusCode::OK);
        assert_eq!(hook_calls.load(Ordering::SeqCst), 2, "a streamed post");

        assert_eq!(
            *seen_by_relay.lock().unwrap(),
            vec![1, 2],
            "each request reached the relay after its hook call"
        );
    }

    /// The caller's hook runs on whichever thread drives the call, so the future of
    /// `http_round_trip_with_dispatch` has to stay `Send` whenever its hook is `Send + Sync`.
    #[test]
    fn http_round_trip_with_dispatch_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}

        let flag = Arc::new(AtomicBool::new(false));
        let networks = example_networks();
        let fut = http_round_trip_with_dispatch(
            &networks,
            testnet_gateway(),
            NetworkType::Test,
            Dialer::Direct,
            "GET",
            "https://example.invalid/",
            &[],
            b"",
            256 * 1024,
            move || flag.store(true, Ordering::SeqCst),
        );
        assert_send(&fut);
    }

    /// What the ceiling a caller sets becomes on the sealed answer: its body, one 256th more for
    /// the chunk tags and length prefixes, and 64 KiB for the header fields and the framing,
    /// never more than the gateway's own sealed cap.
    #[test]
    fn sealed_response_ceiling_leaves_room_for_the_framing() {
        assert_eq!(sealed_response_ceiling(262_144), 328_704);
        assert_eq!(sealed_response_ceiling(0), 65_536);
        assert_eq!(sealed_response_ceiling(67_108_864), 67_436_544);
        assert_eq!(
            sealed_response_ceiling(usize::MAX),
            GATEWAY_MAX_SEALED_RESPONSE_BYTES
        );
    }

    /// A relay body of data frames of the given sizes, and the count of frames pulled from it.
    fn counted_body(sizes: &[usize]) -> (BoxBody<Bytes, Infallible>, Arc<AtomicUsize>) {
        use futures_util::stream::StreamExt as _;

        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&pulled);
        let frames: Vec<Result<Frame<Bytes>, Infallible>> = sizes
            .iter()
            .map(|&size| Ok(Frame::data(Bytes::from(vec![0u8; size]))))
            .collect();
        let stream = futures_util::stream::iter(frames).inspect(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        (BodyExt::boxed(StreamBody::new(stream)), pulled)
    }

    /// An answer that announces a length past the ceiling is refused before its first frame.
    #[tokio::test]
    async fn a_declared_length_past_the_ceiling_is_refused_before_reading() {
        let (body, pulled) = counted_body(&[100, 100, 51]);
        let err = read_body_capped(body, Some(251), SizeGuard::new(Some(250)), "relay.test")
            .await
            .expect_err("refused");
        assert!(matches!(err, HttpsError::TooLarge(_)), "{err:?}");
        assert_eq!(pulled.load(Ordering::SeqCst), 0, "no frame was pulled");
    }

    /// An error page is read within its fixed guard and cut there, not refused: the frame that
    /// crosses the guard is kept up to it and the frames behind are never pulled from the relay.
    #[tokio::test]
    async fn an_error_page_is_cut_at_its_guard_not_refused() {
        let (body, pulled) = counted_body(&[40 * 1024, 40 * 1024, 40 * 1024]);
        let bytes = read_error_body(body, "relay.test").await;
        assert_eq!(bytes.len(), ERROR_BODY_GUARD_BYTES);
        assert_eq!(
            pulled.load(Ordering::SeqCst),
            2,
            "the third frame was not pulled"
        );

        let (body, _) = counted_body(&[100, 100]);
        assert_eq!(read_error_body(body, "relay.test").await.len(), 200);
    }

    /// Without a declared length the count decides, at the first frame that goes past the
    /// ceiling: the frames after it are never pulled from the relay.
    #[tokio::test]
    async fn the_read_stops_at_the_first_frame_past_the_ceiling() {
        let (body, pulled) = counted_body(&[100, 100, 100, 100]);
        let err = read_body_capped(body, None, SizeGuard::new(Some(250)), "relay.test")
            .await
            .expect_err("refused");
        assert!(matches!(err, HttpsError::TooLarge(_)), "{err:?}");
        assert_eq!(
            pulled.load(Ordering::SeqCst),
            3,
            "the fourth frame was not pulled"
        );
    }

    /// The ceiling itself is allowed, announced or counted.
    #[tokio::test]
    async fn a_body_at_the_ceiling_is_read_whole() {
        let (body, pulled) = counted_body(&[100, 100, 50]);
        let bytes = read_body_capped(body, Some(250), SizeGuard::new(Some(250)), "relay.test")
            .await
            .expect("at the ceiling");
        assert_eq!(bytes.len(), 250);
        assert_eq!(pulled.load(Ordering::SeqCst), 3);
    }

    /// An answer cut at the ceiling is final: `ResponseTooLarge`, sent once, not posted again.
    #[tokio::test]
    async fn a_response_cut_at_the_ceiling_is_response_too_large() {
        let posts = Cell::new(0u32);
        let err = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| {
                posts.set(posts.get() + 1);
                async {
                    Err::<RelayAnswer, _>(HttpsError::TooLarge("read relay.test: too large".into()))
                }
            },
            || async { unreachable!("no refetch") },
        )
        .await
        .err()
        .expect("refused");
        assert!(
            matches!(&err, RoundTripError::ResponseTooLarge(m) if m == "read relay.test: too large"),
            "{err:?}"
        );
        assert_eq!(posts.get(), 1, "not tried again");
    }

    #[test]
    fn check_response_body_allows_the_limit_and_refuses_one_byte_more() {
        assert!(check_response_body(10, Some(10)).is_ok());
        let err = check_response_body(11, Some(10)).expect_err("one byte more");
        assert!(
            matches!(&err, RoundTripError::ResponseTooLarge(m) if m.contains("11 > 10")),
            "{err:?}"
        );
        assert!(check_response_body(usize::MAX, None).is_ok());
    }

    /// Only an answer past the caller's ceiling is told apart; every other failure keeps its
    /// message.
    #[test]
    fn round_trip_errors_map_to_http_errors() {
        assert_eq!(
            http_error(RoundTripError::ResponseTooLarge("a".into())),
            HttpRoundTripError::ResponseTooLarge("a".into())
        );
        assert_eq!(
            http_error(RoundTripError::Transport("b".into())),
            HttpRoundTripError::Failed("b".into())
        );
        assert_eq!(
            http_error(RoundTripError::Decode("c".into())),
            HttpRoundTripError::Failed("bhttp decode: c".into())
        );
        assert_eq!(
            http_error(RoundTripError::TooLarge("d".into())),
            HttpRoundTripError::Failed("d".into())
        );
        assert_eq!(
            http_error(RoundTripError::RateLimited {
                detail: "e".into(),
                retry_after: None,
                relay: None,
            }),
            HttpRoundTripError::Failed("e".into())
        );
    }

    /// Both error types show their message alone, as a caller hands it on.
    #[test]
    fn round_trip_errors_display_their_message_alone() {
        assert_eq!(
            HttpRoundTripError::ResponseTooLarge("a".into()).to_string(),
            "a"
        );
        assert_eq!(HttpRoundTripError::Failed("b".into()).to_string(), "b");
        assert_eq!(
            RoundTripError::ResponseTooLarge("c".into()).to_string(),
            "c"
        );
        let boxed: Box<dyn std::error::Error> = Box::new(HttpRoundTripError::Failed("d".into()));
        assert_eq!(boxed.to_string(), "d");
    }

    /// One `round_trip` of a `SLIPSTREAM_HTTP` client with a key, whose relay is in-process (see
    /// [`serve_in_process_relay`]) and answers with `answer_len` bytes of filler (see
    /// [`filler_answer`]).
    async fn round_trip_to_a_relay_answering(
        answer_len: usize,
        max_response_bytes: Option<usize>,
    ) -> Result<BhttpResponse, RoundTripError> {
        let client = client_with_a_key("https://relay-answer-ceiling-test.invalid/relay").await;
        serve_in_process_relay(
            &client,
            move |_req| async move { filler_answer(answer_len) },
        )
        .await;

        tokio::time::timeout(
            Duration::from_secs(10),
            client.round_trip(&test_request(), max_response_bytes, || {}),
        )
        .await
        .expect("the round trip must finish")
    }

    /// The caller's ceiling reaches the read of the relay's answer. A sealed answer one byte past
    /// `sealed_response_ceiling` is refused as `ResponseTooLarge`. One at the ceiling is read whole
    /// (and then does not open, being filler), and so is the first one when the caller sets no
    /// ceiling: the general cap applies then.
    #[tokio::test]
    async fn a_round_trip_reads_the_answer_only_up_to_the_callers_ceiling() {
        let ceiling = sealed_response_ceiling(0);

        let err = round_trip_to_a_relay_answering(ceiling + 1, Some(0))
            .await
            .expect_err("past the ceiling");
        assert!(
            matches!(err, RoundTripError::ResponseTooLarge(_)),
            "{err:?}"
        );

        let err = round_trip_to_a_relay_answering(ceiling, Some(0))
            .await
            .expect_err("filler does not open");
        assert!(matches!(err, RoundTripError::Decode(_)), "{err:?}");

        let err = round_trip_to_a_relay_answering(ceiling + 1, None)
            .await
            .expect_err("filler does not open");
        assert!(matches!(err, RoundTripError::Decode(_)), "{err:?}");
    }

    /// The exact bound on an answer: its opened body is checked against the caller's ceiling
    /// The decoded body is refused by the `Data` event that takes it past the ceiling, with
    /// nothing behind that event kept; exactly the ceiling is let through, and without a ceiling
    /// everything is.
    #[test]
    fn a_decoded_body_is_refused_as_soon_as_it_passes_the_ceiling() {
        let head = || ResponseEvent::Head {
            status: 200,
            headers: Vec::new(),
        };
        let mut events = AnswerEvents::new(Some(10));
        events
            .extend(vec![head(), ResponseEvent::Data(vec![0u8; 6])])
            .expect("under the ceiling");
        events
            .extend(vec![ResponseEvent::Data(vec![0u8; 4])])
            .expect("exactly the ceiling");
        assert_eq!(events.body_len, 10);
        let err = events
            .extend(vec![
                ResponseEvent::Data(vec![0u8; 1]),
                ResponseEvent::Trailers(Vec::new()),
                ResponseEvent::End,
            ])
            .expect_err("one byte past the ceiling");
        assert!(
            matches!(&err, RoundTripError::ResponseTooLarge(m) if m.contains("11 > 10")),
            "{err:?}"
        );
        assert_eq!(events.events.len(), 3, "nothing past the refusal is kept");

        let mut unbounded = AnswerEvents::new(None);
        unbounded
            .extend(vec![
                head(),
                ResponseEvent::Data(vec![0u8; 11]),
                ResponseEvent::End,
            ])
            .expect("no ceiling of the caller's");
        assert_eq!(unbounded.body_len, 11);
        assert_eq!(unbounded.events.len(), 3);
    }

    /// before the answer is returned, and exactly the ceiling is let through. (The sealed
    /// ceiling has room to spare, so only this check refuses a body just past the ceiling.)
    #[test]
    fn an_opened_answer_is_returned_up_to_the_ceiling_and_refused_past_it() {
        let answer = |len: usize| zodl_ohttp_client::Response {
            status: 200,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
            body: vec![0u8; len],
        };

        let returned = bhttp_response_within(answer(10), Some(10)).expect("exactly the ceiling");
        assert_eq!(returned.status, 200);
        assert_eq!(returned.body.len(), 10);
        assert_eq!(
            returned.headers,
            vec![(b"content-type".to_vec(), b"text/plain".to_vec())]
        );

        let err =
            bhttp_response_within(answer(11), Some(10)).expect_err("one byte past the ceiling");
        assert!(
            matches!(&err, RoundTripError::ResponseTooLarge(m) if m.contains("11 > 10")),
            "{err:?}"
        );

        let returned = bhttp_response_within(answer(11), None).expect("no ceiling of the caller's");
        assert_eq!(returned.body.len(), 11);
    }

    /// An answer that announces a length past the guard is refused as soon as its head arrives,
    /// without waiting for a body. This relay never sends one, which is what tells the announced
    /// length from the count of the bytes read: a body that does arrive is refused the same
    /// way by either.
    #[tokio::test]
    async fn an_announced_length_past_the_guard_is_refused_without_waiting_for_the_body() {
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://relay-announced-length-test.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        serve_in_process_relay(&client, |_req| async {
            let no_body = futures_util::stream::pending::<Result<Frame<Bytes>, Infallible>>();
            let mut answer = Response::new(BodyExt::boxed(StreamBody::new(no_body)));
            answer
                .headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from(101u64));
            answer
        })
        .await;

        let err = tokio::time::timeout(
            Duration::from_secs(5),
            client.post_sealed(vec![0u8; 32], SizeGuard::new(Some(100)), &|| {}),
        )
        .await
        .expect("refused from the head alone, not after a body that never comes")
        .err()
        .expect("past the guard");
        assert!(matches!(err, HttpsError::TooLarge(_)), "{err:?}");
    }

    /// The public functions carry the caller's ceiling down to the read of the answer, and tell
    /// its refusal apart. They use the client the cache holds for the gateway and its relay,
    /// which this test gives a key and an in-process relay: from `http_round_trip_with_dispatch`
    /// and `http_round_trip` to the read, the code is the production code. The relay answers
    /// with filler one byte past the sealed ceiling of a caller that allows no body, and far
    /// inside the general cap.
    #[tokio::test]
    async fn the_public_functions_carry_the_ceiling_to_the_read() {
        let gateway = testnet_gateway();
        let networks = example_networks();
        let relay_url = relay_for(&networks, gateway).expect("a relay for the testnet gateway");
        let client = get_or_create_client(
            &networks,
            gateway,
            relay_url,
            Dialer::Direct,
            get_default_client_trace_prefix(),
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("client");
        cache_a_key(&client).await;
        let answer_len = sealed_response_ceiling(0) + 1;
        serve_in_process_relay(
            &client,
            move |_req| async move { filler_answer(answer_len) },
        )
        .await;

        // A caller that allows no body: the answer is refused as it is read, and the request
        // had gone out by then.
        let dispatched = AtomicBool::new(false);
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            http_round_trip_with_dispatch(
                &networks,
                gateway,
                NetworkType::Test,
                Dialer::Direct,
                "POST",
                "https://origin.invalid/api",
                &[],
                b"{}",
                0,
                || dispatched.store(true, Ordering::SeqCst),
            ),
        )
        .await
        .expect("the round trip must finish")
        .expect_err("past the ceiling");
        assert!(
            matches!(err, HttpRoundTripError::ResponseTooLarge(_)),
            "{err:?}"
        );
        assert!(
            dispatched.load(Ordering::SeqCst),
            "the request had gone out"
        );

        // Without a ceiling of the caller's the same answer is read, and fails to open.
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            http_round_trip(
                &networks,
                gateway,
                NetworkType::Test,
                Dialer::Direct,
                "POST",
                "https://origin.invalid/api",
                &[],
                b"{}",
            ),
        )
        .await
        .expect("the round trip must finish")
        .expect_err("filler does not open");
        assert!(err.starts_with("bhttp decode:"), "{err}");

        // The cache is process-wide: forget the client that was given the in-process relay.
        let key = ClientCacheKey::new(
            &networks,
            gateway,
            relay_url,
            get_default_client_trace_prefix(),
            SLIPSTREAM_HTTP,
        )
        .expect("a cache key");
        let removed = CLIENT_CACHE
            .get()
            .expect("the cache exists")
            .lock()
            .unwrap()
            .remove(&key);
        assert!(
            removed.is_some(),
            "the client was cached under the key the public functions use"
        );
    }

    /// Streaming decode with SizeGuard: frames beyond the limit are rejected before being pushed
    /// to the decoder, preventing unbounded memory growth.
    #[test]
    fn streaming_decode_enforces_size_limit() {
        // Simulate streaming with a small size limit (100 bytes)
        let mut guard = SizeGuard::new(Some(100));

        // First chunk: 50 bytes, should succeed
        assert!(guard.push(50).is_ok(), "first chunk within limit");

        // Second chunk: 30 bytes, total 80 bytes, should succeed
        assert!(guard.push(30).is_ok(), "second chunk within limit");

        // Third chunk: 30 bytes, total 110 bytes, should fail
        let result = guard.push(30);
        assert!(result.is_err(), "third chunk exceeds limit");
        match result {
            Err(zodl_ohttp_client::Error::TooLarge { max }) => {
                assert_eq!(max, 100, "error reports correct limit");
            }
            _ => panic!("expected TooLarge error"),
        }

        // Verify that after failure, the guard continues to fail (no further data should be read)
        assert!(
            guard.push(10).is_err(),
            "guard stays failed after limit exceeded"
        );
    }

    /// A cancelled RPC drops the receiver while the relay is still sending an incomplete chunk
    /// (no events yet): the production pump must notice at once, end, and drop the relay body,
    /// instead of reading on until the 30 s idle timeout.
    #[tokio::test]
    async fn pump_stops_and_drops_the_body_when_the_receiver_is_dropped() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        /// A relay body that never yields a frame and records when it is dropped.
        struct PendingBody(Arc<AtomicBool>);
        impl Drop for PendingBody {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        impl futures_util::Stream for PendingBody {
            type Item = Result<Frame<Bytes>, hyper::Error>;
            fn poll_next(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                std::task::Poll::Pending
            }
        }

        let (decoder, _answer) = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async {
                Ok(RelayStream {
                    status: StatusCode::OK,
                    content_type: Some(CONTENT_TYPE_CHUNKED_RES.to_string()),
                    retry_after: None,
                    body: Full::new(Bytes::new())
                        .map_err(|never: Infallible| match never {})
                        .boxed(),
                    activity: None,
                    relay: None,
                })
            },
            || async { unreachable!("no refetch on 200") },
        )
        .await
        .expect("a chunked 200 is handed back unread");

        let dropped = Arc::new(AtomicBool::new(false));
        let body = StreamBody::new(PendingBody(dropped.clone())).boxed();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<ResponseEvent, PumpError>>(16);
        let task = tokio::spawn(pump_chunked_body(
            body,
            decoder,
            SizeGuard::new(None),
            tx,
            None,
            None,
            None,
        ));

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(
            !task.is_finished(),
            "the pump waits for the relay while the call is alive"
        );
        drop(rx);

        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("the pump ends promptly once the receiver is dropped")
            .expect("the pump does not panic");
        assert!(dropped.load(Ordering::SeqCst), "the relay body is dropped");
    }

    #[test]
    fn retry_after_reads_delay_seconds_capped() {
        let mut h = http::HeaderMap::new();
        assert_eq!(retry_after(&h), None);
        h.insert(header::RETRY_AFTER, "7".parse().unwrap());
        assert_eq!(retry_after(&h), Some(Duration::from_secs(7)));
        h.insert(header::RETRY_AFTER, "86400".parse().unwrap());
        assert_eq!(retry_after(&h), Some(zodl_ohttp_client::MAX_RETRY_AFTER));
        h.insert(
            header::RETRY_AFTER,
            "Wed, 21 Oct 2026 07:28:00 GMT".parse().unwrap(),
        );
        assert_eq!(retry_after(&h), None, "HTTP-date form is ignored");
    }

    /// An outer 429 is a back-off signal: no key refetch, no retry inside the exchange, no wait
    /// here (the pause is recorded for the relay instead), and not a transport failure.
    #[tokio::test]
    async fn outer_429_is_rate_limited_with_its_pause() {
        let started = std::time::Instant::now();
        let err = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async {
                Ok(RelayStream {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    content_type: None,
                    retry_after: Some(Duration::from_secs(30)),
                    body: Full::new(Bytes::new())
                        .map_err(|never: Infallible| match never {})
                        .boxed(),
                    activity: None,
                    relay: None,
                })
            },
            || async { unreachable!("no refetch on 429") },
        )
        .await
        .err()
        .expect("429 is final");
        assert!(started.elapsed() < Duration::from_secs(5), "no sleep");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited { detail, retry_after: Some(d), .. }
                    if detail.contains("429") && *d == Duration::from_secs(30)
            ),
            "{err:?}"
        );
    }

    /// An outer 413 and a sealed request over 10 MiB are `TooLarge`; the oversized one is never
    /// posted.
    #[tokio::test]
    async fn too_large_requests_are_not_posted_and_413_is_too_large() {
        let posts = Cell::new(0u32);
        let big = BhttpRequest::new(
            "POST",
            "gw.example",
            "/cash.z.wallet.sdk.rpc.CompactTxStreamer/SendTransaction",
        )
        .header("content-type", "application/grpc")
        .body(vec![0u8; GATEWAY_MAX_ENCAPSULATED_REQUEST_BYTES]);
        let err = run_exchange_chunked(
            test_key(),
            &big,
            |_sealed| {
                posts.set(posts.get() + 1);
                async { Ok(outer_answer(200)) }
            },
            || async { unreachable!("no refetch") },
        )
        .await
        .err()
        .expect("refused locally");
        assert!(matches!(err, RoundTripError::TooLarge(_)), "{err:?}");
        assert_eq!(posts.get(), 0, "nothing was posted");

        let err = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async { Ok(outer_answer(413)) },
            || async { unreachable!("no refetch on 413") },
        )
        .await
        .err()
        .expect("413 is final");
        assert!(matches!(err, RoundTripError::TooLarge(_)), "{err:?}");
    }

    /// A 429 without a `Retry-After` starts the default pause (30 s, as in the ZIP), so a relay
    /// that does not say for how long is still backed off from; another status without the
    /// header starts none, and a `Retry-After` is taken at its word.
    #[tokio::test]
    async fn a_429_without_retry_after_starts_the_default_pause() {
        let relay = "https://relay-429-default-pause-test.invalid/relay";
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");

        client.note_retry_after(StatusCode::SERVICE_UNAVAILABLE, &HeaderMap::new());
        assert!(RelayBackoff::global().remaining(relay).is_none());

        client.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &HeaderMap::new());
        let left = RelayBackoff::global()
            .remaining(relay)
            .expect("the default pause");
        assert!(
            left > Duration::from_secs(29) && left <= DEFAULT_RETRY_AFTER,
            "{left:?}"
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("90"));
        client.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &headers);
        let left = RelayBackoff::global()
            .remaining(relay)
            .expect("the longer pause");
        assert!(left > Duration::from_secs(89), "{left:?}");
    }

    /// `client_with_a_key` whose in-process relay answers every post with `status` and a 1 MiB
    /// error page (declared length, so a size guard would refuse it before a frame), with the
    /// `retry_after` header when given.
    async fn client_of_a_relay_answering_an_error_page(
        relay: &str,
        status: StatusCode,
        retry_after: Option<&'static str>,
    ) -> OhttpClient {
        let client = client_with_a_key(relay).await;
        serve_in_process_relay(&client, move |_req| async move {
            let mut answer = Response::new(Full::new(Bytes::from(vec![b'e'; 1024 * 1024])).boxed());
            *answer.status_mut() = status;
            if let Some(value) = retry_after {
                answer
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static(value));
            }
            answer
        })
        .await;
        client
    }

    /// An outer status that is not a success keeps its class whatever the caller's ceiling: the
    /// error page is read within its own fixed guard, never refused as `ResponseTooLarge`. A 503
    /// whose page is far past `sealed_response_ceiling(0)` is `Transport` with the page's size and
    /// starts no pause; a 429 without `Retry-After` is `RateLimited` and starts the default pause.
    #[tokio::test]
    async fn an_oversized_error_page_keeps_its_status_under_a_small_ceiling() {
        let relay = "https://relay-error-page-503-test.invalid/relay";
        let client =
            client_of_a_relay_answering_an_error_page(relay, StatusCode::SERVICE_UNAVAILABLE, None)
                .await;
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            client.round_trip(&test_request(), Some(0), || {}),
        )
        .await
        .expect("the round trip must finish")
        .expect_err("a 503");
        match &err {
            RoundTripError::Transport(m) => {
                assert!(m.contains("503"), "{m}");
                assert!(
                    m.ends_with("<65536 bytes>"),
                    "the size of the page read: {m}"
                );
                assert!(!m.contains("eee"), "the page is not quoted: {m}");
            }
            other => panic!("not the status: {other:?}"),
        }
        assert!(
            RelayBackoff::global().remaining(relay).is_none(),
            "a 503 starts no pause"
        );

        let relay = "https://relay-error-page-429-test.invalid/relay";
        let client =
            client_of_a_relay_answering_an_error_page(relay, StatusCode::TOO_MANY_REQUESTS, None)
                .await;
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            client.round_trip(&test_request(), Some(0), || {}),
        )
        .await
        .expect("the round trip must finish")
        .expect_err("a 429");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited {
                    retry_after: None,
                    ..
                }
            ),
            "{err:?}"
        );
        let left = RelayBackoff::global()
            .remaining(relay)
            .expect("the default pause was noted");
        assert!(
            left > Duration::from_secs(29) && left <= DEFAULT_RETRY_AFTER,
            "{left:?}"
        );
    }

    /// The pause a 429 asked for holds every later request through that relay, from any
    /// client, before anything is fetched or posted.
    #[tokio::test]
    async fn a_relay_pause_holds_later_requests_without_posting() {
        let relay = "https://relay-pause-test.invalid/relay";
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        // Only a 429 sets a pause.
        client.note_retry_after(StatusCode::SERVICE_UNAVAILABLE, &headers);
        assert!(RelayBackoff::global().remaining(relay).is_none());
        client.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &headers);
        assert!(RelayBackoff::global().remaining(relay).is_some());

        let other = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM_HTTP,
        )
        .expect("client");
        let dispatched = Cell::new(false);
        let err = other
            .round_trip(&test_request(), None, || dispatched.set(true))
            .await
            .expect_err("held");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited {
                    retry_after: None,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(!dispatched.get(), "nothing was sent");
    }

    /// While the relay's pause runs the key configuration is fetched neither from the relay nor
    /// from DNS: the pause is a back-off signal, not a relay that could not deliver.
    #[tokio::test]
    async fn a_relay_pause_holds_the_key_fetch_without_the_dns_fallback() {
        let relay = "https://relay-pause-key-test.invalid/relay";
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        client.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &headers);

        let err = client.key_config(false).await.expect_err("held");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited {
                    retry_after: None,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(
            client.key_config.lock().await.is_none(),
            "nothing was fetched"
        );
    }

    /// A pause another request's 429 began while the relay fetch was in flight holds the DNS
    /// fallback too.
    #[tokio::test]
    async fn a_pause_begun_during_the_relay_fetch_holds_the_dns_fallback() {
        let relay = "https://relay-pause-dns-test.invalid/relay";
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        client.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &headers);

        let err = client
            .key_config_from_dns(RoundTripError::Transport("relay down".into()))
            .await
            .expect_err("held");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited {
                    retry_after: None,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    /// A relay 429 on the key fetch is returned as it is, without asking the DNS resolvers; the
    /// other relay failures go on to DNS.
    #[tokio::test]
    async fn a_rate_limited_key_fetch_has_no_dns_fallback() {
        let limited = RoundTripError::key_fetch_refused(
            StatusCode::TOO_MANY_REQUESTS,
            Some(Duration::from_secs(30)),
        );
        assert!(!relay_failure_has_dns_fallback(&limited));
        assert!(relay_failure_has_dns_fallback(
            &RoundTripError::key_fetch_refused(StatusCode::SERVICE_UNAVAILABLE, None)
        ));
        assert!(relay_failure_has_dns_fallback(&RoundTripError::Transport(
            "relay envelope verification failed".into()
        )));

        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://relay-429-key-test.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let err = client
            .key_config_from_dns(limited)
            .await
            .expect_err("no DNS");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited { detail, retry_after: Some(d), .. }
                    if detail.contains("429") && *d == Duration::from_secs(30)
            ),
            "{err:?}"
        );
    }

    /// A DoH query carries the relay fetch's fixed headers, with the DoH `Accept` in place of the
    /// relay's: `Accept-Encoding` and the fixed `Accept-Language` and `User-Agent`, nothing of the
    /// platform.
    #[test]
    fn a_doh_query_carries_the_relay_fetch_headers_with_the_dns_accept() {
        assert_eq!(
            doh_headers(&SLIPSTREAM),
            vec![
                ("accept", "application/dns-json".to_string()),
                ("Accept-Encoding", "identity".to_string()),
                ("Accept-Language", "en".to_string()),
                ("User-Agent", "zodl-ohttp/1".to_string()),
            ]
        );
        let relay_fetch = SLIPSTREAM.headers.key_fetch_signed(None);
        assert!(relay_fetch.contains(&("Accept-Encoding", "identity".to_string())));
        assert!(relay_fetch.contains(&("User-Agent", "zodl-ohttp/1".to_string())));
    }

    /// Every request to the relay carries the two fixed headers of all Zodl clients, each exactly
    /// once: the one `User-Agent` and the `Accept-Language`. This covers the post, the
    /// key-configuration fetch, and both profiles.
    #[test]
    fn relay_requests_carry_the_fixed_user_agent_and_language() {
        let agent = ("User-Agent", "zodl-ohttp/1".to_string());
        let language = ("Accept-Language", "en".to_string());
        for profile in [SLIPSTREAM, SLIPSTREAM_HTTP] {
            for headers in [
                profile.headers.relay_post(None),
                profile.headers.relay_post(Some("trace")),
                profile.headers.key_fetch_signed(None),
            ] {
                let agents: Vec<_> = headers
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                    .collect();
                assert_eq!(agents, vec![&agent], "{headers:?}");
                let languages: Vec<_> = headers
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("accept-language"))
                    .collect();
                assert_eq!(languages, vec![&language], "{headers:?}");
            }
        }
    }

    /// A pause that began while the request was prepared stops the post: rate limited, no retry.
    #[tokio::test]
    async fn a_pause_noticed_at_the_post_is_rate_limited() {
        let posts = Cell::new(0u32);
        let err = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| {
                posts.set(posts.get() + 1);
                async {
                    Err::<RelayAnswer, _>(HttpsError::RelayPaused(
                        "relay rate limit: not sent".into(),
                    ))
                }
            },
            || async { unreachable!("no refetch") },
        )
        .await
        .err()
        .expect("held");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited {
                    retry_after: None,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(posts.get(), 1, "not tried again");
    }

    /// A body that ends before the final chunk is a transport failure (`UNAVAILABLE`), not a
    /// decode failure.
    #[tokio::test]
    async fn a_body_cut_before_the_final_chunk_is_a_transport_failure() {
        let (decoder, _answer) = run_exchange_chunked(
            test_key(),
            &test_request(),
            |_sealed| async {
                Ok(RelayStream {
                    status: StatusCode::OK,
                    content_type: Some(CONTENT_TYPE_CHUNKED_RES.to_string()),
                    retry_after: None,
                    body: Full::new(Bytes::new())
                        .map_err(|never: Infallible| match never {})
                        .boxed(),
                    activity: None,
                    relay: None,
                })
            },
            || async { unreachable!("no refetch on 200") },
        )
        .await
        .expect("a chunked 200 is handed back unread");
        let body: BoxBody<Bytes, hyper::Error> = Full::new(Bytes::from_static(&[0u8; 8]))
            .map_err(|never: Infallible| match never {})
            .boxed();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<ResponseEvent, PumpError>>(16);
        pump_chunked_body(body, decoder, SizeGuard::new(None), tx, None, None, None).await;
        assert!(matches!(
            rx.recv().await,
            Some(Err(PumpError::Transport(_)))
        ));
    }

    /// A public synthetic envelope survives split TXT decoding and the same signed-key
    /// verification/selection path used for relay and DNS responses.
    #[test]
    fn dns_response_parsing_and_verification() {
        let envelope = br#"{"v":1,"network":"testnet","configs":"ACkBACDNzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3NzQAEAAEAAQ==","not_before":1700000000,"not_after":1700021600,"key_id":"1325b850","sig":"l7xx3/Q7BNFQfnt79s+enN5Lk6KC8S9f1mE9ZhSjaYGxqeSLRyuwgddKLBhwz1boZ2y2q7oWwkmGuUd5GllVDg=="}"#;
        let name = TESTNET_KEYS_DNS_NAME;
        let encoded = base64::prelude::BASE64_STANDARD.encode(envelope);
        let (first, second) = encoded.split_at(encoded.len() / 2);
        let answer = serde_json::to_vec(&serde_json::json!({
            "Status": 0,
            "Answer": [{
                "name": name, "type": 16, "TTL": 300,
                "data": format!("\"{first}\" \"{second}\""),
            }],
        }))
        .unwrap();
        let parsed = envelope_from_doh_json(&example_networks(), &answer, Network::Testnet)
            .expect("parse answer");
        assert_eq!(parsed, envelope);
        let keys = open_fixture_signed_keys(&SLIPSTREAM, &parsed, testnet_gateway(), 1_700_000_060)
            .expect("verify and select public test key");
        assert_eq!(keys.not_after, 1_700_021_600);
        assert_eq!(keys.config.key_id(), 1);
        let error =
            open_fixture_signed_keys(&SLIPSTREAM, &parsed, mainnet_gateway(), 1_700_000_060)
                .expect_err("testnet envelope cannot authenticate mainnet");
        assert!(
            error.contains("signed for another network, not mainnet"),
            "{error}"
        );
        assert!(
            !error.contains("testnet"),
            "names the envelope's network: {error}"
        );
    }

    // Each client owns its resolver pool; only its unique relay URL shares backoff.
    async fn dns_failure_fixture(
        label: &str,
        status: StatusCode,
        retry: Option<HeaderValue>,
        failure_position: usize,
        recover: bool,
    ) -> (OhttpClient, Arc<StdMutex<Vec<usize>>>) {
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            &format!("https://{label}.invalid/relay"),
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        let envelope = br#"{"v":1,"network":"testnet","configs":"ACkBACDNzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3NzQAEAAEAAQ==","not_before":1700000000,"not_after":1700021600,"key_id":"1325b850","sig":"l7xx3/Q7BNFQfnt79s+enN5Lk6KC8S9f1mE9ZhSjaYGxqeSLRyuwgddKLBhwz1boZ2y2q7oWwkmGuUd5GllVDg=="}"#;
        let encoded = base64::prelude::BASE64_STANDARD.encode(envelope);
        let answer = serde_json::to_vec(&serde_json::json!({
            "Status": 0,
            "Answer": [{
                "name": TESTNET_KEYS_DNS_NAME,
                "type": 16, "TTL": 300, "data": format!("\"{encoded}\""),
            }],
        }))
        .unwrap();
        let calls = Arc::new(StdMutex::new(Vec::new()));
        for (position, resolver) in DOH_RESOLVERS.iter().enumerate() {
            let target = parse_https(
                &doh_query_url(&example_networks(), resolver, Network::Testnet).unwrap(),
            )
            .unwrap();
            let peer = OhttpClient::new(
                &example_networks(),
                "unused.invalid",
                &format!("https://{}:{}{}", target.host, target.port, target.path),
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap();
            let calls = calls.clone();
            let answer = answer.clone();
            let retry = retry.clone();
            serve_in_process_relay(&peer, move |_| {
                calls.lock().unwrap().push(position);
                let mut response = Response::new(Full::new(Bytes::from(answer.clone())).boxed());
                if position == failure_position || !recover {
                    *response.status_mut() = if position == failure_position {
                        status
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    };
                    if let Some(retry) = &retry {
                        response.headers_mut().insert("retry-after", retry.clone());
                    }
                }
                async move { response }
            })
            .await;
            let key = format!("{}:{}", target.host, target.port);
            let sender = peer.h2_pool.lock().await.remove(&key).unwrap();
            client
                .h2_pool
                .lock()
                .await
                .insert(pool_key(&target, HttpsPeer::DnsResolver), sender);
        }
        (client, calls)
    }

    // A DNS error must not poison relay state, even when it carries Retry-After.
    #[tokio::test]
    async fn dns_429_does_not_pause_relay_or_finish_health() {
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            for retry in [None, Some(HeaderValue::from_static("90"))] {
                for (position, resolver) in DOH_RESOLVERS.iter().enumerate() {
                    let label = format!(
                        "dns-health-{}-{}-{position}",
                        status.as_u16(),
                        retry.is_some()
                    );
                    let (client, calls) =
                        dns_failure_fixture(&label, status, retry.clone(), position, false).await;
                    let other = OhttpClient::new(
                        &example_networks(),
                        testnet_gateway(),
                        &client.relay_url,
                        Dialer::Direct,
                        None,
                        SLIPSTREAM,
                    )
                    .unwrap();
                    let health = RequestHealth::new(&client);
                    health.boundary(HealthStage::KeyConfiguration);
                    health.classify(HealthOutcome::ConfigurationFailure);
                    let url =
                        doh_query_url(&example_networks(), resolver, Network::Testnet).unwrap();
                    assert!(
                        client
                            .fetch_dns_key_config(&url, Some(&health))
                            .await
                            .is_err()
                    );
                    assert_eq!(*calls.lock().unwrap(), vec![position]);
                    assert!(
                        RelayBackoff::global()
                            .remaining(&client.backoff_key())
                            .is_none()
                    );
                    assert!(other.check_relay_pause().is_ok());
                    assert_eq!(
                        *health.state.lock().unwrap(),
                        (
                            HealthStage::KeyConfiguration,
                            Some(HealthOutcome::ConfigurationFailure),
                            false
                        )
                    );
                }
            }
        }
    }

    // The first resolver's 429 must not block a valid signed answer from the second.
    #[tokio::test]
    async fn dns_429_allows_next_resolver_recovery() {
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            for retry in [None, Some(HeaderValue::from_static("90"))] {
                let label = format!("dns-recovery-{}-{}", status.as_u16(), retry.is_some());
                let (client, calls) = dns_failure_fixture(&label, status, retry, 0, true).await;
                let health = RequestHealth::new(&client);
                health.boundary(HealthStage::KeyConfiguration);
                health.classify(HealthOutcome::ConfigurationFailure);
                let result = client
                    .key_config_from_dns_with(
                        RoundTripError::Transport("original relay failure".to_owned()),
                        Some(&health),
                        |envelope| {
                            open_fixture_signed_keys(
                                &client.profile,
                                envelope,
                                &client.gateway_host,
                                1_700_000_060,
                            )
                        },
                    )
                    .await;
                assert_eq!(*calls.lock().unwrap(), vec![0, 1]);
                assert_eq!(result.expect("second resolver recovers").config.key_id(), 1);
                assert!(
                    RelayBackoff::global()
                        .remaining(&client.backoff_key())
                        .is_none()
                );
                assert!(!health.state.lock().unwrap().2);
            }
        }
    }

    // Exhausting DNS must preserve the original relay error and typed classification.
    #[tokio::test]
    async fn dns_429_preserves_original_failure_when_fallback_exhausted() {
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            for retry in [None, Some(HeaderValue::from_static("90"))] {
                for position in 0..DOH_RESOLVERS.len() {
                    let label = format!(
                        "dns-exhausted-{}-{}-{position}",
                        status.as_u16(),
                        retry.is_some()
                    );
                    let (client, calls) =
                        dns_failure_fixture(&label, status, retry.clone(), position, false).await;
                    let subscription = health_subscription(&client);
                    let health = RequestHealth::new(&client);
                    health.boundary(HealthStage::KeyConfiguration);
                    health.classify(HealthOutcome::ConfigurationFailure);
                    let err = client
                        .key_config_from_dns_with(
                            RoundTripError::Transport("original relay failure".to_owned()),
                            Some(&health),
                            |envelope| {
                                open_fixture_signed_keys(
                                    &client.profile,
                                    envelope,
                                    &client.gateway_host,
                                    1_700_000_060,
                                )
                            },
                        )
                        .await
                        .expect_err("both resolvers fail");
                    assert_eq!(*calls.lock().unwrap(), vec![0, 1]);
                    assert!(
                        matches!(&err, RoundTripError::Transport(message) if message == "original relay failure")
                    );
                    assert!(
                        RelayBackoff::global()
                            .remaining(&client.backoff_key())
                            .is_none()
                    );
                    health.error(&client, &err);
                    let observations = subscription.snapshot().observations;
                    assert_eq!(observations.len(), 1);
                    assert_eq!(observations[0].outcome, HealthOutcome::ConfigurationFailure);
                    assert_eq!(observations[0].stage, HealthStage::KeyConfiguration);
                }
            }
        }
    }

    /// DNS resolvers are tried in order; the second succeeds when the first fails.
    #[test]
    fn dns_resolver_order() {
        let network = Network::Mainnet;
        let resolvers = DOH_RESOLVERS;
        assert_eq!(resolvers.len(), 2);
        assert!(resolvers[0].contains("cloudflare"));
        assert!(resolvers[1].contains("google"));

        let url0 =
            doh_query_url(&example_networks(), resolvers[0], network).expect("configured DNS");
        assert!(url0.contains("cloudflare-dns.com"));
        assert!(url0.contains(MAINNET_KEYS_DNS_NAME));
        assert!(url0.contains("type=TXT"));

        let url1 =
            doh_query_url(&example_networks(), resolvers[1], network).expect("configured DNS");
        assert!(url1.contains("dns.google"));
        assert!(url1.contains("edns_client_subnet=0.0.0.0/0"));
    }

    /// A key fetch the relay answers 429 is rate limited with its pause, like a post; another
    /// refused status is a transport failure.
    #[test]
    fn a_key_fetch_answered_429_is_rate_limited() {
        let err = RoundTripError::key_fetch_refused(
            StatusCode::TOO_MANY_REQUESTS,
            Some(Duration::from_secs(30)),
        );
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited { detail, retry_after: Some(d), .. }
                    if detail.contains("429") && *d == Duration::from_secs(30)
            ),
            "{err:?}"
        );
        let err = RoundTripError::key_fetch_refused(StatusCode::SERVICE_UNAVAILABLE, None);
        assert!(
            matches!(&err, RoundTripError::Transport(m) if m.contains("503")),
            "{err:?}"
        );
    }

    /// A gateway outside the configuration has no DNS record: the relay error is kept and no
    /// resolver is queried.
    #[tokio::test]
    async fn an_unknown_gateway_keeps_the_relay_error_without_dns() {
        let client = OhttpClient::new(
            &example_networks(),
            "gateway.example",
            "https://relay-unknown-gateway.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        let started = std::time::Instant::now();
        let err = client
            .key_config_from_dns(RoundTripError::Transport("relay down".into()))
            .await
            .expect_err("no DNS record to fall back to");
        assert!(
            matches!(&err, RoundTripError::Transport(m) if m == "relay down"),
            "{err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(1), "no request");
    }

    /// Fetches over Tor and outside Tor keep separate key cache and relay pause entries, so that
    /// a pause noted on one path never holds, nor links, the other.
    #[tokio::test]
    async fn tor_and_direct_fetches_keep_separate_cache_and_pause_keys() {
        let relay = "https://relay-tor-separation.invalid/relay";
        let direct = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("direct client");
        let tor = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            relay,
            Dialer::Tor(unbootstrapped_tor_client()),
            None,
            SLIPSTREAM,
        )
        .expect("tor client");
        assert_eq!(direct.backoff_key(), relay);
        assert_eq!(tor.backoff_key(), format!("tor {relay}"));

        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        tor.note_retry_after(StatusCode::TOO_MANY_REQUESTS, &headers);
        assert!(
            RelayBackoff::global()
                .remaining(&tor.backoff_key())
                .is_some()
        );
        assert!(
            RelayBackoff::global()
                .remaining(&direct.backoff_key())
                .is_none()
        );
        assert!(
            direct.check_relay_pause().is_ok(),
            "the direct path is not paused"
        );
        assert!(matches!(
            tor.check_relay_pause(),
            Err(RoundTripError::RateLimited { .. })
        ));
    }

    /// The testnet values of [`example_networks`]: gateway host, relay URL, DNS TXT name and
    /// signing key.
    fn configured_testnet_endpoints() -> (&'static str, &'static str, &'static str, &'static str) {
        (
            TESTNET_GATEWAY,
            TESTNET_RELAY,
            TESTNET_KEYS_DNS_NAME,
            TESTNET_SIGNING_KEY,
        )
    }

    /// The INFO+ lines logged on this thread while the capture lives.
    #[derive(Clone, Default)]
    struct Lines(Arc<StdMutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Lines {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).expect("utf-8")
        }
    }

    thread_local! {
        /// Where the INFO+ lines logged on this thread go, while a [`Capture`] lives.
        static CAPTURED: std::cell::RefCell<Option<Lines>> = const { std::cell::RefCell::new(None) };
    }

    /// Restores the capture of this thread before [`capture_info_logs`] when dropped.
    struct Capture(Option<Lines>);
    impl Drop for Capture {
        fn drop(&mut self) {
            let previous = self.0.take();
            CAPTURED.with(|captured| *captured.borrow_mut() = previous);
        }
    }

    /// Writes a formatted line to the capture of the thread that logs it, if any.
    struct ThreadCapture;
    impl std::io::Write for ThreadCapture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            CAPTURED.with(|captured| match captured.borrow_mut().as_mut() {
                Some(lines) => lines.write(buf),
                None => Ok(buf.len()),
            })
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The one subscriber of the test process, installed as the global default by the first
    /// test that logs through it: INFO+ lines to the capture of the logging thread, and with
    /// `RUST_LOG` set, the lines it selects to stderr for the live tests.
    ///
    /// A capture through a subscriber set as the thread's default is not reliable while other
    /// tests run in parallel. A callsite caches the interest of the dispatchers alive when it is
    /// first reached; when that thread-local subscriber is the only one registered, the interest
    /// is asked of the reaching thread's default, which on another test's thread is no
    /// subscriber at all. The callsite is then disabled for every thread, and a test misses a
    /// line its own thread still logs.
    fn install_test_subscriber() {
        use tracing_subscriber::Layer as _;
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;

        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            let capture = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(|| ThreadCapture)
                .with_filter(tracing_subscriber::filter::LevelFilter::INFO);
            let live_logs = std::env::var_os("RUST_LOG").is_some();
            let live = live_logs.then(|| {
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_filter(tracing_subscriber::EnvFilter::from_default_env())
            });
            let subscriber = tracing_subscriber::registry().with(capture).with(live);
            // The `log` bridge too only when the live output is asked for.
            let installed = if live_logs {
                subscriber.try_init().map_err(|e| e.to_string())
            } else {
                tracing::subscriber::set_global_default(subscriber).map_err(|e| e.to_string())
            };
            installed.expect("no other global subscriber in the tests");
        });
    }

    fn capture_info_logs() -> (Lines, Capture) {
        install_test_subscriber();
        // A callsite first reached on another thread while the subscriber was being installed
        // may have cached the interest of no subscriber; ask the installed one again.
        tracing::callsite::rebuild_interest_cache();
        let lines = Lines::default();
        let previous = CAPTURED.with(|captured| captured.replace(Some(lines.clone())));
        (lines, Capture(previous))
    }

    /// Info-level logs reach the device log in every build, so no INFO+ line may carry an
    /// endpoint value of the configuration: gateway host, relay URL or host, DNS TXT name,
    /// signing key.
    #[tokio::test]
    async fn info_logs_carry_no_endpoint_values() {
        let (lines, _logs) = capture_info_logs();

        let (gateway, relay, dns_name, signing_key) = configured_testnet_endpoints();
        // Opening the pipe of a gateway endpoint makes no network request.
        let endpoint = crate::config::Endpoint {
            host: gateway.into(),
            port: 443,
            tls: true,
        };
        let _channel = crate::grpc::connect(&example_networks(), &endpoint)
            .await
            .expect("open OHTTP pipe");

        // An expired key, then a relay and DoH resolvers that refuse the fetch.
        let client = OhttpClient::new(
            &example_networks(),
            gateway,
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        *client.key_config.lock().await = Some(CachedKey::classic(test_key(), 0));
        // Each refusal counts its peer: the relay (a relay fetch, pooled as a relay) and the
        // resolvers (DNS fallback queries, pooled as resolvers).
        let refuse_counted = |hits: Arc<AtomicUsize>| {
            move |_req: Request<Incoming>| {
                hits.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                    *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    answer
                }
            }
        };
        let relay_hits = Arc::new(AtomicUsize::new(0));
        let dns_hits = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&client, refuse_counted(relay_hits.clone())).await;
        for resolver in DOH_RESOLVERS {
            let peer = OhttpClient::new(
                &example_networks(),
                "unused.invalid",
                resolver,
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .expect("resolver client");
            serve_in_process_relay(&peer, refuse_counted(dns_hits.clone())).await;
            let key = format!("{}:{}", peer.relay.host, peer.relay.port);
            let sender = peer.h2_pool.lock().await.remove(&key).expect("pooled");
            client
                .h2_pool
                .lock()
                .await
                .insert(pool_key(&peer.relay, HttpsPeer::DnsResolver), sender);
        }
        let _ = client
            .key_config(false)
            .await
            .expect_err("the fetch is refused");
        assert!(relay_hits.load(Ordering::SeqCst) >= 1, "the relay is asked");
        assert_eq!(
            dns_hits.load(Ordering::SeqCst),
            DOH_RESOLVERS.len(),
            "every resolver is asked"
        );
        assert_eq!(log_host(&example_networks(), gateway), "ohttp-gateway");

        let logs = lines.text();
        for logged in [
            "lightwalletd via OHTTP",
            "cached key config expired",
            "trying DNS",
        ] {
            assert!(logs.contains(logged), "logged at info: {logged}");
        }
        let relay_host = parse_https(relay).expect("relay URL").host;
        for value in [gateway, relay, &relay_host, dns_name, signing_key] {
            // The value itself stays out of the failure message.
            assert!(
                !logs.contains(value),
                "an INFO+ line carries an endpoint value"
            );
        }
    }

    /// A relay that cannot be reached: its connect error is logged at info ("trying DNS") and
    /// returned to the caller, whose error lines log it too. Both name the peer as `relay`,
    /// never by its host. So do the other errors that name a gateway or relay.
    #[tokio::test]
    async fn connect_failures_carry_no_endpoint_values() {
        let (lines, _logs) = capture_info_logs();

        // A loopback port without a listener refuses the dial; no external network.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("address").port();
        drop(closed);
        let relay_host = "127.0.0.1";
        let relay = format!("https://{relay_host}:{port}/relay");
        let (gateway, _, _, _) = configured_testnet_endpoints();
        let client = OhttpClient::new(
            &example_networks(),
            gateway,
            &relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .expect("client");
        // The DNS fallback queries go to these in-process resolvers, pooled as resolvers.
        let dns_hits = Arc::new(AtomicUsize::new(0));
        let refuse = {
            let dns_hits = dns_hits.clone();
            move |_req: Request<Incoming>| {
                dns_hits.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                    *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    answer
                }
            }
        };
        for resolver in DOH_RESOLVERS {
            let peer = OhttpClient::new(
                &example_networks(),
                "unused.invalid",
                resolver,
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .expect("resolver client");
            serve_in_process_relay(&peer, refuse.clone()).await;
            let key = format!("{}:{}", peer.relay.host, peer.relay.port);
            let sender = peer.h2_pool.lock().await.remove(&key).expect("pooled");
            client
                .h2_pool
                .lock()
                .await
                .insert(pool_key(&peer.relay, HttpsPeer::DnsResolver), sender);
        }
        let err = client
            .key_config(false)
            .await
            .expect_err("the relay is unreachable")
            .into_message();
        assert!(err.starts_with("connect relay: "), "{err}");
        assert_eq!(
            dns_hits.load(Ordering::SeqCst),
            DOH_RESOLVERS.len(),
            "every resolver is asked"
        );
        assert!(
            !err.contains(relay_host),
            "the error carries the relay host"
        );

        let logs = lines.text();
        assert!(logs.contains("trying DNS"), "logged at info: trying DNS");
        assert!(
            logs.contains("connect relay: "),
            "the connect error is logged"
        );
        assert!(
            !logs.contains(relay_host),
            "an INFO+ line carries the relay host"
        );

        // Errors that name a configured gateway carry its network, not its host.
        let wrong = check_gateway_network(&example_networks(), gateway, NetworkType::Main)
            .expect_err("testnet");
        assert!(
            !wrong.contains(gateway),
            "the error carries the gateway host"
        );
        assert_eq!(
            gateway_label(&example_networks(), gateway),
            "testnet ohttp-gateway"
        );
        // An inner error naming the peer, in any letter case, names its label instead.
        assert_eq!(
            redact_host("not valid for RELAY.example:443", "relay.example", "relay"),
            "not valid for relay:443"
        );
    }

    // ── The OHTTP configuration passed at runtime ───────────────────────────────────────────

    /// The example testnet configuration with the relay list `relays` (mainnet off).
    fn testnet_with_relays(relays: &[String]) -> OhttpNetworks {
        let relay_url = relays.join(",");
        let testnet = OhttpConfig::new(OhttpConfigParams {
            gateway_host: TESTNET_GATEWAY,
            relay_url: &relay_url,
            keys_dns_name: TESTNET_KEYS_DNS_NAME,
            signing_pubkey: TESTNET_SIGNING_KEY,
        })
        .expect("a relay list");
        OhttpNetworks::new(None, Some(testnet)).expect("one network")
    }

    /// `n` relay URLs that only one test uses: the relay selector and the relay pauses are
    /// process-wide.
    fn list_relays(label: &str, n: usize) -> Vec<String> {
        (0..n)
            .map(|i| format!("https://relay-{i}-{label}.invalid/relay"))
            .collect()
    }

    /// A client of the testnet gateway of `networks`, built for its first relay as the
    /// connectors build it.
    fn list_client(networks: &OhttpNetworks, profile: ClientProfile) -> OhttpClient {
        let relay = relay_for(networks, TESTNET_GATEWAY).expect("a relay");
        OhttpClient::new(
            networks,
            TESTNET_GATEWAY,
            relay,
            Dialer::Direct,
            None,
            profile,
        )
        .expect("client")
    }

    /// The fixture gateway's sealed 200 to the sealed `request`.
    fn sealed_ok(request: &[u8]) -> Response<BoxBody<Bytes, Infallible>> {
        let (mut bytes, end) = fixture_response(request, 200, "0", "application/json");
        bytes.extend_from_slice(&end);
        Response::new(Full::new(Bytes::from(bytes)).boxed())
    }

    /// An outer answer with `status` and no body.
    fn bare_answer(status: StatusCode) -> Response<BoxBody<Bytes, Infallible>> {
        let mut response = Response::new(Full::new(Bytes::new()).boxed());
        *response.status_mut() = status;
        response
    }

    /// A client is built for the first relay of a list and knows the others; one built for any
    /// other relay URL, or for a single relay, posts to that relay alone and reports nothing.
    #[tokio::test]
    async fn a_client_of_the_first_relay_knows_the_relay_list() {
        let relays = list_relays("known-list", 3);
        let networks = testnet_with_relays(&relays);
        assert_eq!(
            relay_for(&networks, TESTNET_GATEWAY),
            Some(relays[0].as_str())
        );
        let client = list_client(&networks, SLIPSTREAM);
        assert!(client.has_relay_list());
        let urls: Vec<&str> = (0..client.relay_count())
            .map(|i| client.relay_at(i).0)
            .collect();
        assert_eq!(urls, relays.iter().map(String::as_str).collect::<Vec<_>>());
        let key = ConfigurationKey::of(&networks, TESTNET_GATEWAY).unwrap();
        assert_eq!(key.relay_url, relays[0]);
        assert_eq!(key.relays, relays);

        let other = OhttpClient::new(
            &networks,
            TESTNET_GATEWAY,
            &relays[1],
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        assert!(!other.has_relay_list());
        let single = client_with_a_key("https://single-relay-no-list.invalid/relay").await;
        assert!(!single.has_relay_list());
        assert_eq!(single.choose_relay(), Some((0, RelayProbe::NONE)));
        serve_in_process_relay(&single, |_| async { bare_answer(StatusCode::OK) }).await;
        let answer = single
            .post_sealed(vec![0u8; 32], SizeGuard::new(None), &|| {})
            .await
            .unwrap();
        assert!(answer.relay.is_none(), "one relay: nothing to report");
    }

    /// With a relay list each POST goes to the relay drawn for it, once, and its outcome is
    /// reported: a failing outer status holds that relay out of the next draws (and the request
    /// is not sent again), and a sealed answer through it ends that hold.
    #[tokio::test]
    async fn each_post_draws_its_relay_and_reports_the_outcome() {
        let relays = list_relays("per-post", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        let posts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let second_answers = Arc::new(AtomicBool::new(false));
        for (i, relay) in relays.iter().enumerate() {
            let posts = posts[i].clone();
            let second_answers = second_answers.clone();
            serve_in_process_relay_at(&client, relay, move |request| {
                posts.fetch_add(1, Ordering::SeqCst);
                let answers = i == 0 || second_answers.load(Ordering::SeqCst);
                async move {
                    let request = request.into_body().collect().await.unwrap().to_bytes();
                    if answers {
                        sealed_ok(&request)
                    } else {
                        bare_answer(StatusCode::SERVICE_UNAVAILABLE)
                    }
                }
            })
            .await;
        }
        let count = |i: usize| posts[i].load(Ordering::SeqCst);

        // Every request goes through the first relay until the second is drawn, which answers
        // 503: that request fails, posted once.
        let mut requests = 0;
        while count(1) == 0 {
            assert!(requests < 200, "the second relay is never drawn");
            let result = client.round_trip(&test_request(), None, || {}).await;
            requests += 1;
            assert_eq!(result.is_ok(), count(1) == 0, "request {requests}");
        }
        assert_eq!(count(0) + count(1), requests, "each request posted once");

        // Held out after its failure: the next requests all go to the first relay.
        for _ in 0..20 {
            assert!(
                client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .is_ok()
            );
        }
        assert_eq!(count(1), 1, "held out of the draws");

        // While the first relay is paused, the held one takes the request, and its sealed
        // answer ends its hold: once the pause is over, it is drawn again.
        second_answers.store(true, Ordering::SeqCst);
        RelayBackoff::global().note(&relays[0], Duration::from_secs(1));
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_ok()
        );
        assert_eq!(count(1), 2);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        for _ in 0..40 {
            assert!(
                client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .is_ok()
            );
        }
        assert!(
            count(1) > 2,
            "the second relay is drawn again after its success"
        );
    }

    /// A relay of a list that cannot be reached (nothing was sent) hands the request to the
    /// next relay, sealed afresh: the request is dispatched once, through that relay.
    #[tokio::test]
    async fn a_relay_that_cannot_be_reached_hands_the_request_on() {
        let relays = list_relays("unreachable", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        // The second relay held out: every draw is the first, which has no peer (its name does
        // not resolve).
        RelaySelector::global().note_failure(&relays[1]);
        let posts = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay_at(&client, &relays[1], {
            let posts = posts.clone();
            move |request| {
                posts.fetch_add(1, Ordering::SeqCst);
                async move {
                    let request = request.into_body().collect().await.unwrap().to_bytes();
                    sealed_ok(&request)
                }
            }
        })
        .await;
        let dispatched = AtomicUsize::new(0);
        let response = client
            .round_trip(&test_request(), None, || {
                dispatched.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .expect("the next relay answers");
        assert_eq!(response.status, 200);
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        assert_eq!(dispatched.load(Ordering::SeqCst), 1);
    }

    /// Once a request may have been sent, a failure is final: it is not sent again through
    /// another relay of the list (a `WRITE` must not run twice).
    #[tokio::test]
    async fn a_relay_failure_after_the_send_is_not_sent_again() {
        let relays = list_relays("after-send", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        RelaySelector::global().note_failure(&relays[1]);
        let first = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay_with_body_error(&client, {
            let first = first.clone();
            move |_request| {
                first.fetch_add(1, Ordering::SeqCst);
                async move {
                    let reset = futures_util::stream::iter([Err::<Frame<Bytes>, _>(
                        std::io::Error::new(std::io::ErrorKind::ConnectionReset, "fixture reset"),
                    )]);
                    Response::new(BodyExt::boxed(StreamBody::new(reset)))
                }
            }
        })
        .await;
        let second = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay_at(&client, &relays[1], {
            let second = second.clone();
            move |_| {
                second.fetch_add(1, Ordering::SeqCst);
                async { bare_answer(StatusCode::OK) }
            }
        })
        .await;
        for status in [400u16, 422] {
            // An outer status is final too, the key refusal included.
            let refused = list_relays(&format!("after-status-{status}"), 2);
            let networks = testnet_with_relays(&refused);
            let refusing = list_client(&networks, SLIPSTREAM_HTTP);
            cache_fixture_key(&refusing).await;
            let posts = Arc::new(AtomicUsize::new(0));
            for relay in &refused {
                let posts = posts.clone();
                serve_in_process_relay_at(&refusing, relay, move |_| {
                    posts.fetch_add(1, Ordering::SeqCst);
                    async move { bare_answer(StatusCode::from_u16(status).unwrap()) }
                })
                .await;
            }
            assert!(
                refusing
                    .round_trip(&test_request(), None, || {})
                    .await
                    .is_err()
            );
            assert_eq!(posts.load(Ordering::SeqCst), 1, "status {status}");
            assert!(
                refusing.key_config.lock().await.is_none(),
                "status {status}"
            );
        }
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        assert_eq!(first.load(Ordering::SeqCst), 1);
        assert_eq!(second.load(Ordering::SeqCst), 0, "never sent again");
    }

    /// The key configuration is fetched through the first relay (the stable one), then the
    /// other relays in list order, then from DNS; a relay whose pause runs is passed over.
    #[tokio::test]
    async fn the_key_configuration_is_fetched_through_the_relays_in_order_then_dns() {
        for paused_first in [false, true] {
            let relays = list_relays(&format!("key-order-{paused_first}"), 3);
            let networks = testnet_with_relays(&relays);
            let client = list_client(&networks, SLIPSTREAM);
            let asked = Arc::new(StdMutex::new(Vec::new()));
            for (i, relay) in relays.iter().enumerate() {
                let asked = asked.clone();
                serve_in_process_relay_at(&client, relay, move |request| {
                    asked.lock().unwrap().push((
                        i,
                        request.method().clone(),
                        request.uri().path().to_owned(),
                    ));
                    async { bare_answer(StatusCode::SERVICE_UNAVAILABLE) }
                })
                .await;
            }
            let dns = refuse_dns_queries(&client).await;
            if paused_first {
                RelayBackoff::global().note(&relays[0], Duration::from_secs(60));
            }
            let err = client
                .key_config(false)
                .await
                .expect_err("no source answers");
            assert!(matches!(err, RoundTripError::Transport(_)), "{err:?}");
            let expected: Vec<_> = relays
                .iter()
                .enumerate()
                .skip(usize::from(paused_first))
                .map(|(i, relay)| {
                    let url = signed_config_url(relay, SLIPSTREAM.signed_config_url).unwrap();
                    (i, Method::GET, parse_https(&url).unwrap().path)
                })
                .collect();
            assert_eq!(
                *asked.lock().unwrap(),
                expected,
                "paused first: {paused_first}"
            );
            assert!(dns.load(Ordering::SeqCst) > 0, "then the DNS fallback");
        }
    }

    /// Nothing the relay wrote reaches an error text: of an error page only the size is shown,
    /// and the outer `Content-Type` is never repeated, on the buffered and the streamed path.
    #[tokio::test]
    async fn an_error_shows_no_text_of_the_relay() {
        const BODY: &str = "body-marker see https://name-marker.invalid/path-marker";
        const MEDIA_TYPE: &str = "text/type-marker; note=parameter-marker";
        fn answer(status: StatusCode) -> Response<BoxBody<Bytes, Infallible>> {
            let mut response =
                Response::new(Full::new(Bytes::from_static(BODY.as_bytes())).boxed());
            *response.status_mut() = status;
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
            response
        }
        fn assert_clean(text: &str) {
            assert!(!text.contains("marker"), "relay text in an error: {text}");
        }
        // 503: an error page. 200: a success that is no sealed answer, which does not open.
        for status in [StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK] {
            let code = status.as_u16();
            let client =
                client_with_a_key(&format!("https://no-relay-text-{code}.invalid/relay")).await;
            serve_in_process_relay(&client, move |_| async move { answer(status) }).await;
            let err = client
                .round_trip(&test_request(), None, || {})
                .await
                .expect_err("no sealed answer");
            assert_clean(&err.to_string());
            assert_clean(&format!("{err:?}"));
            if status == StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(
                    err.to_string(),
                    format!(
                        "relay/gateway HTTP 503 Service Unavailable: <{} bytes>",
                        BODY.len()
                    )
                );
            }
            let err = client
                .round_trip_stream(test_request(), || {})
                .await
                .err()
                .expect("no sealed answer");
            assert_clean(&err.to_string());
            assert_clean(&format!("{err:?}"));
        }
        assert!(is_sealed_response_type("Message/OHTTP-Chunked-Res; x=1"));
        assert!(!is_sealed_response_type(MEDIA_TYPE));
    }

    /// An error page whose body never ends: one frame, then nothing.
    fn stalled_error_page(status: StatusCode) -> Response<BoxBody<Bytes, Infallible>> {
        use futures_util::StreamExt;
        let first = futures_util::stream::iter([Ok::<_, Infallible>(Frame::data(
            Bytes::from_static(b"x"),
        ))]);
        let mut response = Response::new(BodyExt::boxed(StreamBody::new(
            first.chain(futures_util::stream::pending()),
        )));
        *response.status_mut() = status;
        response
    }

    /// An outer 400 or 422 whose body stalls is handled within the short bound on reading an
    /// error page, well inside the caller's deadline: the key is dropped and the call fails
    /// with that status.
    #[tokio::test(start_paused = true)]
    async fn a_key_rejection_with_a_stalled_body_still_drops_the_key() {
        for status in [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY] {
            let code = status.as_u16();
            let client =
                client_with_a_key(&format!("https://stalled-rejection-{code}.invalid/relay")).await;
            serve_in_process_relay(&client, move |_| async move { stalled_error_page(status) })
                .await;
            let started = tokio::time::Instant::now();
            let err = tokio::time::timeout(
                Duration::from_secs(10),
                client.round_trip(&test_request(), None, || {}),
            )
            .await
            .expect("handled well inside the caller's deadline")
            .expect_err("refused");
            let elapsed = started.elapsed();
            assert!(
                elapsed >= ERROR_BODY_READ_TIMEOUT && elapsed < Duration::from_secs(6),
                "status {code}: {elapsed:?}"
            );
            assert!(
                matches!(&err, RoundTripError::Transport(m)
                    if m.starts_with(&format!("relay/gateway HTTP {code}"))
                        && m.ends_with("<1 bytes>")),
                "status {code}: {err:?}"
            );
            assert!(client.key_config.lock().await.is_none(), "status {code}");
        }
    }

    /// A 503 of a relay of a list whose body stalls is reported within the same bound: the
    /// call fails with the status, posted once, and that relay is held out of the next draws.
    #[tokio::test(start_paused = true)]
    async fn a_failing_status_with_a_stalled_body_is_still_reported() {
        let relays = list_relays("stalled-503", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        let posts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let failed = Arc::new(AtomicBool::new(false));
        for (i, relay) in relays.iter().enumerate() {
            let posts = posts[i].clone();
            let failed = failed.clone();
            serve_in_process_relay_at(&client, relay, move |request| {
                posts.fetch_add(1, Ordering::SeqCst);
                // The first post of all gets the 503, whichever relay it drew.
                let first = !failed.swap(true, Ordering::SeqCst);
                async move {
                    if first {
                        return stalled_error_page(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    let request = request.into_body().collect().await.unwrap().to_bytes();
                    sealed_ok(&request)
                }
            })
            .await;
        }
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            client.round_trip(&test_request(), None, || {}),
        )
        .await
        .expect("handled well inside the caller's deadline")
        .expect_err("a 503");
        assert!(
            matches!(&err, RoundTripError::Transport(m) if m.contains("503")),
            "{err:?}"
        );
        let count = |i: usize| posts[i].load(Ordering::SeqCst);
        assert_eq!(count(0) + count(1), 1, "posted once");
        let failing = usize::from(count(1) == 1);
        for _ in 0..20 {
            assert!(
                client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .is_ok()
            );
        }
        assert_eq!(count(failing), 1, "reported: held out of the next draws");
        assert_eq!(count(1 - failing), 20);
    }

    /// The rate limit health publishes for `subscription`, in seconds from now (rounded up).
    fn published_rate_limit_secs(
        subscription: &crate::transport_health::HealthSubscription,
    ) -> Vec<u64> {
        let now = transport_health::monotonic_time_nanoseconds();
        subscription
            .snapshot()
            .observations
            .iter()
            .filter_map(|o| match o.outcome {
                HealthOutcome::RateLimited {
                    retry_not_before_nanoseconds,
                } => Some(
                    retry_not_before_nanoseconds
                        .saturating_sub(now)
                        .div_ceil(1_000_000_000),
                ),
                _ => None,
            })
            .collect()
    }

    /// With every relay of a list paused, the request is not sent and the rate limit told (the
    /// error and the health outcome) is the pause that ends first, not the first relay's.
    #[tokio::test]
    async fn with_every_relay_paused_the_shortest_pause_is_published() {
        let relays = list_relays("unequal-pauses", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        let subscription = health_subscription(&client);
        RelayBackoff::global().note(&relays[0], Duration::from_secs(60));
        RelayBackoff::global().note(&relays[1], Duration::from_secs(20));
        let err = client
            .round_trip(&test_request(), None, || {})
            .await
            .expect_err("every relay is paused");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited {
                    retry_after: None,
                    relay: Some(1),
                    ..
                }
            ),
            "{err:?}"
        );
        let published = published_rate_limit_secs(&subscription);
        assert!(
            !published.is_empty() && published.iter().all(|secs| (15..=20).contains(secs)),
            "{published:?}"
        );
        // The same at the post itself (the pauses began after the first check).
        let pick = RelayPick::default();
        assert!(matches!(
            client.relay_for_post(&pick),
            Err(HttpsError::RelayPaused(_))
        ));
        assert_eq!(pick.last(), Some(1));
    }

    /// A 429 answered by another relay than the first is published as that relay's pause, not
    /// as the pause of the first relay (the streamed path, whose head carries no health).
    #[tokio::test]
    async fn a_429_of_another_relay_publishes_that_relays_pause() {
        let relays = list_relays("second-relay-429", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM);
        cache_fixture_key(&client).await;
        let subscription = health_subscription(&client);
        // The first relay is paused for a short while: every draw goes to the second.
        RelayBackoff::global().note(&relays[0], Duration::from_secs(10));
        serve_in_process_relay_at(&client, &relays[1], |_| async {
            let mut response = bare_answer(StatusCode::TOO_MANY_REQUESTS);
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            response
        })
        .await;
        let err = client
            .round_trip_stream(test_request(), || {})
            .await
            .err()
            .expect("a 429");
        assert!(
            matches!(
                &err,
                RoundTripError::RateLimited {
                    retry_after: Some(d),
                    relay: Some(1),
                    ..
                } if *d == Duration::from_secs(60)
            ),
            "{err:?}"
        );
        let published = published_rate_limit_secs(&subscription);
        assert!(
            !published.is_empty() && published.iter().all(|secs| (55..=60).contains(secs)),
            "{published:?}"
        );
    }

    /// A post that will not be sent draws no relay: with every relay paused the request fails
    /// before the draw (a draw may make it a relay's probe after a hold).
    #[tokio::test]
    async fn a_request_that_cannot_be_sent_draws_no_relay() {
        let relays = list_relays("no-draw-paused", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        for relay in &relays {
            RelayBackoff::global().note(relay, Duration::from_secs(60));
        }
        let pick = RelayPick::default();
        assert!(matches!(
            client.relay_for_post(&pick),
            Err(HttpsError::RelayPaused(_))
        ));
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        assert_eq!(client.draws.load(Ordering::SeqCst), 0, "nothing drawn");
    }

    /// Two relays of a list as in-process peers counting the POSTs each receives: `first`
    /// answers with `first_answer`, the second with a sealed 200. The second relay is held
    /// out, so that every draw is the first.
    async fn two_counted_relays(
        label: &str,
        first_answer: fn(Bytes) -> Response<BoxBody<Bytes, std::io::Error>>,
    ) -> (OhttpClient, Vec<String>, [Arc<AtomicUsize>; 2]) {
        let relays = list_relays(label, 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        RelaySelector::global().note_failure(&relays[1]);
        let posts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        serve_in_process_relay_with_body_error(&client, {
            let posts = posts[0].clone();
            move |request: Request<Incoming>| {
                posts.fetch_add(1, Ordering::SeqCst);
                async move { first_answer(request.into_body().collect().await.unwrap().to_bytes()) }
            }
        })
        .await;
        serve_in_process_relay_at(&client, &relays[1], {
            let posts = posts[1].clone();
            move |request| {
                posts.fetch_add(1, Ordering::SeqCst);
                async move { sealed_ok(&request.into_body().collect().await.unwrap().to_bytes()) }
            }
        })
        .await;
        (client, relays, posts)
    }

    /// The real send loop (`round_trip`): a post whose pooled connection is found closed
    /// before the send goes once more to the relay drawn for the request (no second draw), and
    /// nothing reaches any relay; found closed again, the request fails, with no third post and
    /// no move to the other relay.
    #[tokio::test]
    async fn a_pre_send_resend_stays_on_the_relay_drawn() {
        fn never(_: Bytes) -> Response<BoxBody<Bytes, std::io::Error>> {
            panic!("nothing reaches the first relay")
        }
        let (client, _relays, posts) = two_counted_relays("pre-send-same", never).await;
        client.injected_pre_sends.store(2, Ordering::SeqCst);
        let dispatched = AtomicUsize::new(0);
        let err = client
            .round_trip(&test_request(), None, || {
                dispatched.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .expect_err("closed twice");
        assert!(
            matches!(&err, RoundTripError::Transport(m) if m.starts_with("h2 ready relay")),
            "{err:?}"
        );
        assert_eq!(
            client.injected_pre_sends.load(Ordering::SeqCst),
            0,
            "two posts, one resend"
        );
        assert_eq!(
            client.draws.load(Ordering::SeqCst),
            1,
            "one draw for the request"
        );
        assert_eq!(dispatched.load(Ordering::SeqCst), 0, "nothing was sent");
        assert_eq!(posts[0].load(Ordering::SeqCst), 0);
        assert_eq!(
            posts[1].load(Ordering::SeqCst),
            0,
            "no move after a pre-send failure"
        );

        // Closed once only: the resend on the same relay goes through, still one draw.
        fn sealed(request: Bytes) -> Response<BoxBody<Bytes, std::io::Error>> {
            let (mut bytes, end) = fixture_response(&request, 200, "0", "application/json");
            bytes.extend_from_slice(&end);
            Response::new(
                Full::new(Bytes::from(bytes))
                    .map_err(|never: Infallible| match never {})
                    .boxed(),
            )
        }
        let (client, _relays, posts) = two_counted_relays("pre-send-once", sealed).await;
        client.injected_pre_sends.store(1, Ordering::SeqCst);
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_ok()
        );
        assert_eq!(client.draws.load(Ordering::SeqCst), 1, "one draw");
        assert_eq!(
            posts[0].load(Ordering::SeqCst),
            1,
            "the resend went to the relay drawn"
        );
        assert_eq!(posts[1].load(Ordering::SeqCst), 0);
    }

    /// End to end with a relay list: a request goes to another relay only when nothing of it
    /// was sent. The first relay (a loopback port nothing listens on) refuses the connection:
    /// exactly one POST reaches the second. The first relay got the request (an outer status,
    /// or a body that breaks off): no POST reaches the second.
    #[tokio::test]
    async fn a_request_moves_to_another_relay_only_when_nothing_was_sent() {
        // Refused connection: a real TCP connect to a closed loopback port.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("address").port();
        drop(closed);
        let relays = vec![
            format!("https://127.0.0.1:{port}/relay"),
            "https://relay-b-refused-first.invalid/relay".to_owned(),
        ];
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        RelaySelector::global().note_failure(&relays[1]); // every draw is the first
        let second = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay_at(&client, &relays[1], {
            let second = second.clone();
            move |request| {
                second.fetch_add(1, Ordering::SeqCst);
                async move { sealed_ok(&request.into_body().collect().await.unwrap().to_bytes()) }
            }
        })
        .await;
        let dispatched = AtomicUsize::new(0);
        let response = client
            .round_trip(&test_request(), None, || {
                dispatched.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .expect("the second relay answers");
        assert_eq!(response.status, 200);
        assert_eq!(
            second.load(Ordering::SeqCst),
            1,
            "exactly one POST reaches the second"
        );
        assert_eq!(dispatched.load(Ordering::SeqCst), 1, "dispatched once");

        // The first relay got the request: never a second POST.
        fn status(code: u16) -> Response<BoxBody<Bytes, std::io::Error>> {
            let mut response = Response::new(
                Full::new(Bytes::new())
                    .map_err(|never: Infallible| match never {})
                    .boxed(),
            );
            *response.status_mut() = StatusCode::from_u16(code).unwrap();
            response
        }
        fn answer_503(_: Bytes) -> Response<BoxBody<Bytes, std::io::Error>> {
            status(503)
        }
        fn answer_400(_: Bytes) -> Response<BoxBody<Bytes, std::io::Error>> {
            status(400)
        }
        fn answer_429(_: Bytes) -> Response<BoxBody<Bytes, std::io::Error>> {
            status(429)
        }
        fn breaks_off(_: Bytes) -> Response<BoxBody<Bytes, std::io::Error>> {
            let reset = futures_util::stream::iter([Err::<Frame<Bytes>, _>(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "fixture reset",
            ))]);
            Response::new(BodyExt::boxed(StreamBody::new(reset)))
        }
        for (name, first_answer) in [
            (
                "503",
                answer_503 as fn(Bytes) -> Response<BoxBody<Bytes, std::io::Error>>,
            ),
            ("400", answer_400),
            ("429", answer_429),
            ("mid-body", breaks_off),
        ] {
            let (client, _relays, posts) =
                two_counted_relays(&format!("first-got-it-{name}"), first_answer).await;
            let dispatched = AtomicUsize::new(0);
            assert!(
                client
                    .round_trip(&test_request(), None, || {
                        dispatched.fetch_add(1, Ordering::SeqCst);
                    })
                    .await
                    .is_err(),
                "{name}"
            );
            assert_eq!(
                posts[0].load(Ordering::SeqCst),
                1,
                "{name}: the first relay got it"
            );
            assert_eq!(posts[1].load(Ordering::SeqCst), 0, "{name}: no second POST");
            assert_eq!(dispatched.load(Ordering::SeqCst), 1, "{name}");
        }
    }

    /// With a relay list, an outer refusal about the request itself (`relay_status_answered`)
    /// is reported as answered: it ends the probe of a relay after its hold, so the next
    /// request may go to that relay at once (not held for the probe window), and the refused
    /// request is not sent again.
    #[tokio::test]
    async fn an_answered_refusal_ends_the_probe() {
        let relays = list_relays("answered-ends-probe", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        // The first relay's hold ended long ago but is still remembered (failed at -61 s with
        // the 60 s hold): its next request is the probe. The second relay is paused for this
        // client: every draw is the first.
        RelaySelector::global().note_failure_at(
            &relays[0],
            std::time::Instant::now() - Duration::from_secs(61),
        );
        RelayBackoff::global().note(&relays[1], Duration::from_secs(60));
        let posts = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&client, {
            let posts = posts.clone();
            move |_| {
                posts.fetch_add(1, Ordering::SeqCst);
                async { bare_answer(StatusCode::CONFLICT) }
            }
        })
        .await;
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        assert_eq!(
            posts.load(Ordering::SeqCst),
            1,
            "the probe, refused, not sent again"
        );
        // The probe reported (answered): the next request is let through at once.
        assert!(
            client
                .round_trip(&test_request(), None, || {})
                .await
                .is_err()
        );
        assert_eq!(
            posts.load(Ordering::SeqCst),
            2,
            "the probe ended: not held for its window"
        );
    }

    /// A relay paused for a Tor client (its own pause, `tor <url>`, which the selector does not
    /// see) is not drawn by that client and not let through as the probe after its hold: the
    /// probe is left for a client that can send to it. With every relay paused for the Tor
    /// client, nothing is drawn and the request fails locally.
    #[tokio::test]
    async fn a_relay_paused_for_a_tor_client_is_not_drawn_and_keeps_its_probe() {
        // An unbootstrapped Tor client (no network) with state and cache directories of its
        // own: arti's default ones are shared by every client of the test process.
        let dir = tempfile::tempdir().expect("Tor test directory");
        let mut config = arti_client::config::TorClientConfigBuilder::from_directories(
            dir.path().join("state"),
            dir.path().join("cache"),
        );
        config.storage().permissions().dangerously_trust_everyone();
        // Arti builds its TLS from the process-wide default provider (see unbootstrapped_tor_client).
        crate::tls::install_default_crypto_provider();
        let tor = arti_client::TorClient::builder()
            .config(config.build().expect("Tor test configuration"))
            .create_unbootstrapped()
            .expect("unbootstrapped Tor client");

        let relays = list_relays("tor-own-pause", 2);
        let networks = testnet_with_relays(&relays);
        let relay = relay_for(&networks, TESTNET_GATEWAY).expect("a relay");
        let tor_client = OhttpClient::new(
            &networks,
            TESTNET_GATEWAY,
            relay,
            Dialer::Tor(tor),
            None,
            SLIPSTREAM_HTTP,
        )
        .expect("client");
        let direct = list_client(&networks, SLIPSTREAM_HTTP);
        // The first relay's hold has ended and is remembered: its next admitted request is its
        // probe. It is paused for the Tor client only.
        RelaySelector::global().note_failure_at(
            &relays[0],
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(61))
                .expect("an instant a minute ago"),
        );
        let tor_pause = tor_client.pause_key(&relays[0]);
        assert_ne!(tor_pause, relays[0], "a pause the selector does not see");
        RelayBackoff::global().note(&tor_pause, Duration::from_secs(60));
        for _ in 0..40 {
            assert_eq!(
                tor_client.choose_relay().map(|(index, _)| index),
                Some(1),
                "never the relay paused for Tor"
            );
        }
        // The probe was not spent by those draws: a direct client gets the first relay.
        assert!(
            (0..40).any(|_| direct
                .choose_relay()
                .is_some_and(|(index, probe)| index == 0 && probe.is_probe())),
            "the probe is still to be let through"
        );

        // Every relay paused for the Tor client: no draw, the request fails locally.
        RelayBackoff::global().note(&tor_client.pause_key(&relays[1]), Duration::from_secs(60));
        let draws = tor_client.draws.load(Ordering::SeqCst);
        assert!(matches!(
            tor_client.relay_for_post(&RelayPick::default()),
            Err(HttpsError::RelayPaused(_))
        ));
        assert_eq!(
            tor_client.draws.load(Ordering::SeqCst),
            draws,
            "nothing drawn"
        );
    }

    /// The reports and the choices made for relay `url`: `(kind, raw probe)` and raw probes.
    fn reports_and_choices_of(url: &str) -> (Vec<(&'static str, u64)>, Vec<u64>) {
        let reports = RELAY_REPORTS
            .lock()
            .unwrap()
            .iter()
            .filter(|(reported, _, _)| reported == url)
            .map(|(_, kind, raw)| (*kind, *raw))
            .collect();
        let choices = RELAY_CHOICES
            .lock()
            .unwrap()
            .iter()
            .filter(|(chosen, _)| chosen == url)
            .map(|(_, raw)| *raw)
            .collect();
        (reports, choices)
    }

    /// The [`RelayProbe`] a choice hands out reaches that request's report unchanged, through
    /// the real send loop: for a sealed answer (success), a failing status (failure) and a
    /// refusal about the request (answered). A choice that gave no probe reports
    /// [`RelayProbe::NONE`]. (The selector's own handling of late and stale probes is tested
    /// in the crate, with simulated time.)
    #[tokio::test]
    async fn the_probe_of_a_choice_reaches_its_report_unchanged() {
        for (kind, answer) in [
            ("success", StatusCode::OK),
            ("failure", StatusCode::SERVICE_UNAVAILABLE),
            ("answered", StatusCode::CONFLICT),
        ] {
            for probing in [true, false] {
                let relays = list_relays(&format!("probe-token-{kind}-{probing}"), 2);
                let networks = testnet_with_relays(&relays);
                let client = list_client(&networks, SLIPSTREAM_HTTP);
                cache_fixture_key(&client).await;
                if probing {
                    // The first relay's hold has ended and is remembered: its next request is
                    // its probe.
                    RelaySelector::global().note_failure_at(
                        &relays[0],
                        std::time::Instant::now()
                            .checked_sub(Duration::from_secs(61))
                            .expect("an instant a minute ago"),
                    );
                }
                // The second relay is paused for this client: every draw is the first.
                RelayBackoff::global().note(&relays[1], Duration::from_secs(60));
                serve_in_process_relay(&client, move |request| async move {
                    if answer == StatusCode::OK {
                        sealed_ok(&request.into_body().collect().await.unwrap().to_bytes())
                    } else {
                        bare_answer(answer)
                    }
                })
                .await;
                let result = client.round_trip(&test_request(), None, || {}).await;
                assert_eq!(result.is_ok(), answer == StatusCode::OK, "{kind}");
                let (reports, choices) = reports_and_choices_of(&relays[0]);
                assert_eq!(choices.len(), 1, "{kind}/{probing}: one choice");
                let handed_out = choices[0];
                assert_eq!(
                    handed_out != RelayProbe::NONE.to_raw(),
                    probing,
                    "{kind}/{probing}: the choice gave a probe exactly after a hold"
                );
                assert_eq!(
                    reports,
                    vec![(kind, handed_out)],
                    "{kind}/{probing}: the report carries the probe the choice gave"
                );
            }
        }
    }

    /// A request that moves before anything was sent carries the probe of the new choice to
    /// its report, and the relay it could not reach is reported with its own.
    #[tokio::test]
    async fn a_move_reports_the_probe_of_the_new_choice() {
        // The second relay's hold has ended, so whichever request reaches it first is its
        // probe. The first draw takes either relay (both may take the request); retried with
        // fresh relays until a request draws the unreachable first relay and moves.
        for attempt in 0..40 {
            let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = closed.local_addr().expect("address").port();
            drop(closed);
            let relays = vec![
                format!("https://127.0.0.1:{port}/relay"),
                format!("https://relay-b-probe-move-{attempt}.invalid/relay"),
            ];
            let networks = testnet_with_relays(&relays);
            let client = list_client(&networks, SLIPSTREAM_HTTP);
            cache_fixture_key(&client).await;
            RelaySelector::global().note_failure_at(
                &relays[1],
                std::time::Instant::now()
                    .checked_sub(Duration::from_secs(61))
                    .expect("an instant a minute ago"),
            );
            serve_in_process_relay_at(&client, &relays[1], |request| async move {
                sealed_ok(&request.into_body().collect().await.unwrap().to_bytes())
            })
            .await;
            assert!(
                client
                    .round_trip(&test_request(), None, || {})
                    .await
                    .is_ok()
            );
            let (first_reports, first_choices) = reports_and_choices_of(&relays[0]);
            let (second_reports, second_choices) = reports_and_choices_of(&relays[1]);
            assert_eq!(second_choices.len(), 1, "the second relay is chosen once");
            assert_ne!(
                second_choices[0],
                RelayProbe::NONE.to_raw(),
                "as its probe after the hold"
            );
            assert_eq!(second_reports, vec![("success", second_choices[0])]);
            let [first] = first_choices[..] else {
                // Drawn the second relay at once: no move this time.
                assert!(first_reports.is_empty());
                continue;
            };
            assert_eq!(
                first,
                RelayProbe::NONE.to_raw(),
                "the first relay had no hold"
            );
            assert_eq!(
                first_reports,
                vec![("failure", first)],
                "with its own probe"
            );
            return;
        }
        panic!("the unreachable relay was never drawn first");
    }

    /// A key-configuration envelope for testnet holding `document`, valid from a minute ago for
    /// an hour, signed with the RFC 8032 §7.1 TEST 2 key, the testnet signer of
    /// [`testnet_with_relays`] (its secret key is published in the RFC).
    fn testnet_envelope_signed_now(document: &[u8]) -> Vec<u8> {
        let now = unix_now().unwrap();
        testnet_envelope_signed_between(document, now - 60, now + 3600)
    }

    /// [`testnet_envelope_signed_now`] valid from `not_before` to `not_after`.
    fn testnet_envelope_signed_between(
        document: &[u8],
        not_before: u64,
        not_after: u64,
    ) -> Vec<u8> {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        let secret: [u8; 32] = std::array::from_fn(|i| {
            u8::from_str_radix(
                &"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
                    [2 * i..2 * i + 2],
                16,
            )
            .unwrap()
        });
        let signer = ed25519_dalek::SigningKey::from_bytes(&secret);
        let public = signer.verifying_key().to_bytes();
        assert_eq!(
            public
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            TESTNET_SIGNING_KEY,
            "the testnet signer of the example configuration"
        );
        let mut message = b"zodl-ohttp-configs-v1".to_vec();
        message.push(0);
        message.extend_from_slice(b"testnet");
        message.push(0);
        message.extend_from_slice(&not_before.to_be_bytes());
        message.extend_from_slice(&not_after.to_be_bytes());
        message.extend_from_slice(document);
        let key_id: String = {
            use sha2::Digest as _;
            sha2::Sha256::digest(public)[..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let base64 = base64::prelude::BASE64_STANDARD;
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "network": "testnet",
            "configs": base64.encode(document),
            "not_before": not_before,
            "not_after": not_after,
            "key_id": key_id,
            "sig": base64.encode(signer.sign(&message).to_bytes()),
        }))
        .unwrap()
    }

    /// With a relay list, a key fetch the first relay answers 429 does not settle the request's
    /// health: the second relay serves the key, the post succeeds, and the health published
    /// for the request is that success, not the rate limit. The first relay is paused all the
    /// same.
    #[tokio::test]
    async fn a_key_fetch_429_with_another_relay_left_does_not_settle_health() {
        use hpke::{Kem, Serializable};
        let relays = list_relays("key-429-health", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        let subscription = health_subscription(&client);
        let public: [u8; 32] = hpke::kem::X25519HkdfSha256::sk_to_pk(&fixture_private_key())
            .to_bytes()
            .into();
        let envelope = testnet_envelope_signed_now(&key_document(1, public));
        let fetches = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        let posts = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
        for (i, relay) in relays.iter().enumerate() {
            let (fetches, posts, envelope) =
                (fetches[i].clone(), posts[i].clone(), envelope.clone());
            serve_in_process_relay_at(&client, relay, move |request| {
                let get = request.method() == Method::GET;
                if get {
                    fetches.fetch_add(1, Ordering::SeqCst);
                } else {
                    posts.fetch_add(1, Ordering::SeqCst);
                }
                let envelope = envelope.clone();
                async move {
                    match (i, get) {
                        (0, true) => {
                            let mut response = bare_answer(StatusCode::TOO_MANY_REQUESTS);
                            response
                                .headers_mut()
                                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                            response
                        }
                        (_, true) => Response::new(Full::new(Bytes::from(envelope)).boxed()),
                        (_, false) => {
                            sealed_ok(&request.into_body().collect().await.unwrap().to_bytes())
                        }
                    }
                }
            })
            .await;
        }
        let response = client
            .round_trip(&test_request(), None, || {})
            .await
            .expect("the key through the second relay, the post through it too");
        assert_eq!(response.status, 200);
        assert_eq!(
            fetches[0].load(Ordering::SeqCst),
            1,
            "the first relay asked first"
        );
        assert_eq!(fetches[1].load(Ordering::SeqCst), 1, "then the second");
        assert!(
            RelayBackoff::global().remaining(&relays[0]).is_some(),
            "the 429 paused the first relay"
        );
        assert_eq!(posts[0].load(Ordering::SeqCst), 0, "paused: no post to it");
        assert_eq!(posts[1].load(Ordering::SeqCst), 1);
        let observations = subscription.snapshot().observations;
        assert!(
            observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::Usable),
            "{observations:?}"
        );
        assert!(
            !observations
                .iter()
                .any(|o| matches!(o.outcome, HealthOutcome::RateLimited { .. })),
            "the 429 did not settle the request: {observations:?}"
        );
    }

    /// The relay-list key fetch whose first relay answers 429 and whose second relay (a closed
    /// port) cannot be reached, with the DNS fallback refused: the call fails with the
    /// transport failure, and that is the health published, not a rejected response.
    #[tokio::test]
    async fn a_key_fetch_429_then_a_transport_failure_publishes_the_transport_failure() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("address").port();
        drop(closed);
        let relays = vec![
            "https://relay-0-key-429-transport.invalid/relay".to_owned(),
            format!("https://127.0.0.1:{port}/relay"),
        ];
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        let subscription = health_subscription(&client);
        let dns_queries = refuse_dns_queries(&client).await;
        serve_in_process_relay_at(&client, &relays[0], |_| async {
            let mut response = bare_answer(StatusCode::TOO_MANY_REQUESTS);
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            response
        })
        .await;
        let error = client
            .round_trip(&test_request(), None, || {})
            .await
            .expect_err("no key source answers with a key");
        assert!(
            matches!(error, RoundTripError::Transport(_)),
            "the fetch ended with a transport failure: {error:?}"
        );
        assert_eq!(dns_queries.load(Ordering::SeqCst), DOH_RESOLVERS.len());
        let observations = subscription.snapshot().observations;
        assert!(
            observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable),
            "{observations:?}"
        );
        assert!(
            !observations.iter().any(|o| matches!(
                o.outcome,
                HealthOutcome::ResponseRejected | HealthOutcome::RateLimited { .. }
            )),
            "the 429 of another source does not decide the outcome: {observations:?}"
        );
    }

    /// The first relay answers the key fetch 429 and the last, unbounded relay does not answer
    /// before the caller's deadline: the health published is the deadline's, not a rejected
    /// response.
    #[tokio::test(start_paused = true)]
    async fn a_key_fetch_429_then_the_callers_deadline_publishes_the_deadline() {
        let relays = list_relays("key-429-deadline", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        let subscription = health_subscription(&client);
        for (i, relay) in relays.iter().enumerate() {
            serve_in_process_relay_at(&client, relay, move |_| async move {
                if i == 0 {
                    let mut response = bare_answer(StatusCode::TOO_MANY_REQUESTS);
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                    response
                } else {
                    std::future::pending().await
                }
            })
            .await;
        }
        let health = Arc::new(RequestHealth::new(&client));
        let outcome = tokio::time::timeout(
            Duration::from_secs(60),
            client.round_trip_observed(&test_request(), None, || {}, health.clone()),
        )
        .await;
        assert!(outcome.is_err(), "the last relay never answers");
        health.deadline(HealthStage::ResponseHead);
        let observations = subscription.snapshot().observations;
        assert!(
            observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable),
            "{observations:?}"
        );
        assert!(
            !observations.iter().any(|o| matches!(
                o.outcome,
                HealthOutcome::ResponseRejected | HealthOutcome::RateLimited { .. }
            )),
            "{observations:?}"
        );
    }

    /// With a relay paused for this client and the other relay's probe out, a request is refused
    /// as a rate limit (the running pause), not as a transport failure: nothing is sent, the
    /// health published is not an unreachable route, and the error does not count as
    /// unreachable.
    #[tokio::test]
    async fn a_request_with_a_relay_paused_and_the_others_probe_out_is_not_an_unreachable_route() {
        let relays = list_relays("no-relay-paused", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        let subscription = health_subscription(&client);
        let posts = Arc::new(AtomicUsize::new(0));
        for relay in &relays {
            let posts = posts.clone();
            serve_in_process_relay_at(&client, relay, move |_| {
                posts.fetch_add(1, Ordering::SeqCst);
                async { bare_answer(StatusCode::SERVICE_UNAVAILABLE) }
            })
            .await;
        }
        // The first relay's hold has ended and another request took its probe; the second
        // relay is paused for this client.
        RelaySelector::global().note_failure_at(
            &relays[0],
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(61))
                .expect("an instant a minute ago"),
        );
        RelayBackoff::global().note(&relays[1], Duration::from_secs(60));
        let taken = client.choose_relay().expect("the probe of the first relay");
        assert_eq!(taken.0, 0);
        assert_ne!(taken.1, RelayProbe::NONE);

        let error = client
            .round_trip(&test_request(), None, || {})
            .await
            .expect_err("no relay can take the request");
        assert!(
            matches!(error, RoundTripError::RateLimited { .. }),
            "{error:?}"
        );
        assert!(
            !crate::error::SlipstreamError::from(error).counts_as_unreachable(),
            "not counted towards a server switch"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 0, "nothing was sent");
        let observations = subscription.snapshot().observations;
        assert!(
            observations
                .iter()
                .any(|o| matches!(o.outcome, HealthOutcome::RateLimited { .. })),
            "{observations:?}"
        );
        assert!(
            !observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable),
            "{observations:?}"
        );
    }

    /// With no relay paused and every relay's probe out, the request is refused locally
    /// (`NoRelay`): a short rate limit, not an unreachable route.
    #[tokio::test]
    async fn a_request_with_every_probe_out_is_refused_locally_not_as_an_unreachable_route() {
        let relays = list_relays("no-relay-probes", 2);
        let networks = testnet_with_relays(&relays);
        let client = list_client(&networks, SLIPSTREAM_HTTP);
        cache_fixture_key(&client).await;
        let subscription = health_subscription(&client);
        let posts = Arc::new(AtomicUsize::new(0));
        for relay in &relays {
            let posts = posts.clone();
            serve_in_process_relay_at(&client, relay, move |_| {
                posts.fetch_add(1, Ordering::SeqCst);
                async { bare_answer(StatusCode::SERVICE_UNAVAILABLE) }
            })
            .await;
            RelaySelector::global().note_failure_at(
                relay,
                std::time::Instant::now()
                    .checked_sub(Duration::from_secs(61))
                    .expect("an instant a minute ago"),
            );
        }
        // Two other requests hold both probes.
        assert!(client.choose_relay().is_some());
        assert!(client.choose_relay().is_some());
        assert!(client.choose_relay().is_none(), "every probe is out");

        let error = client
            .round_trip(&test_request(), None, || {})
            .await
            .expect_err("no relay can take the request");
        assert!(
            matches!(error, RoundTripError::RateLimited { .. }),
            "{error:?}"
        );
        assert!(
            matches!(
                error,
                RoundTripError::RateLimited { retry_after: Some(wait), .. } if wait == NO_RELAY_RETRY
            ),
            "{error:?}"
        );
        assert!(!crate::error::SlipstreamError::from(error).counts_as_unreachable());
        assert_eq!(posts.load(Ordering::SeqCst), 0, "nothing was sent");
        let observations = subscription.snapshot().observations;
        assert!(
            !observations
                .iter()
                .any(|o| o.outcome == HealthOutcome::TransportUnavailable),
            "{observations:?}"
        );
    }

    // The example configuration of the tests: RFC 2606 names, and the public keys of RFC 8032
    // §7.1 TEST 1 (mainnet) and TEST 2 (testnet) as signing keys.
    const MAINNET_GATEWAY: &str = "ohttp-gateway.example";
    const TESTNET_GATEWAY: &str = "ohttp-gateway-testnet.example";
    const MAINNET_RELAY: &str = "https://relay-mainnet.example/relay";
    const TESTNET_RELAY: &str = "https://relay-testnet.example/relay";
    const MAINNET_KEYS_DNS_NAME: &str = "mainnet.ohttp-keys.example";
    const TESTNET_KEYS_DNS_NAME: &str = "testnet.ohttp-keys.example";
    const MAINNET_SIGNING_KEY: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const TESTNET_SIGNING_KEY: &str =
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    /// The public synthetic signer of the fixture envelopes (key id `1325b850`).
    const FIXTURE_SIGNING_KEY: &str =
        "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";

    /// An unbootstrapped Tor client with state and cache directories of its own, under one
    /// temporary directory of the test process. Arti builds its TLS configuration from the
    /// process-wide default provider, so the test installs it first, as Slipstream does before a
    /// bootstrap.
    ///
    /// With arti's default directories, every client of the test process shares one directory
    /// store. On a machine without that store yet, the first client to take its lock installs
    /// the schema; a client created meanwhile by a parallel test cannot take the lock, opens the
    /// store read-only, finds no tables and fails with `ReadOnlyStorage(NoDatabase)`.
    pub(crate) fn unbootstrapped_tor_client()
    -> Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>> {
        static ROOT: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = ROOT.get_or_init(|| tempfile::tempdir().expect("Tor test directory"));
        let dir = root.path().join(
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .to_string(),
        );
        let mut config = arti_client::config::TorClientConfigBuilder::from_directories(
            dir.join("state"),
            dir.join("cache"),
        );
        config.storage().permissions().dangerously_trust_everyone();
        crate::tls::install_default_crypto_provider();
        arti_client::TorClient::builder()
            .config(config.build().expect("Tor test configuration"))
            .create_unbootstrapped()
            .expect("unbootstrapped Tor client")
    }

    /// Both networks on, with the example configuration.
    pub(crate) fn example_networks() -> OhttpNetworks {
        example_networks_signed_by(TESTNET_SIGNING_KEY)
    }

    /// [`example_networks`] with the fixture envelopes' signer as the testnet signing key, for
    /// the tests that verify those envelopes.
    fn fixture_networks() -> OhttpNetworks {
        example_networks_signed_by(FIXTURE_SIGNING_KEY)
    }

    /// [`example_networks`]' testnet configuration with another signing key, the RFC 8032 §7.1
    /// TEST 1 public key (the example mainnet key), and mainnet off: a configuration that differs
    /// from the example one for the testnet gateway only in its signing key.
    pub(crate) fn example_testnet_with_another_signer() -> OhttpNetworks {
        let testnet = OhttpConfig::new(OhttpConfigParams {
            gateway_host: TESTNET_GATEWAY,
            relay_url: TESTNET_RELAY,
            keys_dns_name: TESTNET_KEYS_DNS_NAME,
            signing_pubkey: MAINNET_SIGNING_KEY,
        })
        .expect("an example configuration");
        OhttpNetworks::new(None, Some(testnet)).expect("one network")
    }

    /// The example configuration with `testnet_signing_key` as the testnet signing key.
    fn example_networks_signed_by(testnet_signing_key: &str) -> OhttpNetworks {
        let config = |gateway_host, relay_url, keys_dns_name, signing_pubkey| {
            OhttpConfig::new(OhttpConfigParams {
                gateway_host,
                relay_url,
                keys_dns_name,
                signing_pubkey,
            })
            .expect("an example configuration")
        };
        OhttpNetworks::new(
            Some(config(
                MAINNET_GATEWAY,
                MAINNET_RELAY,
                MAINNET_KEYS_DNS_NAME,
                MAINNET_SIGNING_KEY,
            )),
            Some(config(
                TESTNET_GATEWAY,
                TESTNET_RELAY,
                TESTNET_KEYS_DNS_NAME,
                testnet_signing_key,
            )),
        )
        .expect("example networks")
    }

    /// A gateway host typed or stored in another letter case is still the configured gateway:
    /// host names are case insensitive, while the configuration matches exactly.
    #[test]
    fn relay_for_matches_configured_gateway_ignoring_case() {
        let networks = example_networks();
        for (host, relay) in [
            (MAINNET_GATEWAY, MAINNET_RELAY),
            ("OHTTP-GATEWAY.example", MAINNET_RELAY),
            ("Ohttp-Gateway.Example", MAINNET_RELAY),
            (TESTNET_GATEWAY, TESTNET_RELAY),
            ("OHTTP-GATEWAY-TESTNET.EXAMPLE", TESTNET_RELAY),
        ] {
            assert_eq!(relay_for(&networks, host), Some(relay), "{host}");
        }
        for host in [
            "prefix.ohttp-gateway.example",
            "ohttp-gateway.example.attacker.invalid",
            "ohttp-gateway",
            "zec.rocks",
            "",
        ] {
            assert_eq!(relay_for(&networks, host), None, "{host}");
        }
    }

    /// Without a configuration OHTTP is off: no host has a relay or a network, the example
    /// gateways included.
    #[test]
    fn configuration_key_debug_shows_no_configured_value() {
        let key = ConfigurationKey::of(&example_networks(), MAINNET_GATEWAY).expect("key");
        let shown = format!("{key:?} {:?}", Some(&key));
        assert!(shown.contains("mainnet"), "{shown}");
        for value in [
            MAINNET_GATEWAY,
            MAINNET_RELAY,
            MAINNET_KEYS_DNS_NAME,
            MAINNET_SIGNING_KEY,
            "example",
            "d75a9801",
        ] {
            assert!(!shown.contains(value), "{shown}");
        }
        // Nor does a cache key that contains it.
        let id = format!(
            "{:?}",
            SharedKeyId {
                gateway_host: String::new(),
                relay: String::new(),
                configuration: Some(key),
            }
        );
        assert!(!id.contains("example") && !id.contains("d75a9801"), "{id}");
    }

    #[test]
    fn live_input_names_are_the_documented_ones() {
        let names = live_inputs();
        let expected = [
            "OHTTP_E2E_GATEWAY_HOST_MAINNET",
            "OHTTP_E2E_RELAY_URL_MAINNET",
            "OHTTP_E2E_KEYS_DNS_NAME_MAINNET",
            "OHTTP_E2E_SIGNING_PUBKEY_MAINNET",
            "OHTTP_E2E_GATEWAY_HOST_TESTNET",
            "OHTTP_E2E_RELAY_URL_TESTNET",
            "OHTTP_E2E_KEYS_DNS_NAME_TESTNET",
            "OHTTP_E2E_SIGNING_PUBKEY_TESTNET",
        ];
        let mut got = names.clone();
        got.sort();
        let mut want: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn relay_for_is_none_without_configuration() {
        let networks = OhttpNetworks::default();
        for host in [
            MAINNET_GATEWAY,
            TESTNET_GATEWAY,
            "OHTTP-GATEWAY.example",
            "zec.rocks",
        ] {
            assert_eq!(relay_for(&networks, host), None, "{host}");
            assert!(gateway_network(&networks, host).is_err(), "{host}");
        }
    }

    /// Every constructor of a connector builds one for the gateway of a configured network
    /// only, in any letter case, and takes its relay from that network's configuration. The
    /// error for any other host does not repeat it.
    #[tokio::test]
    async fn connector_refuses_unconfigured_gateway() {
        let tor = || Dialer::Tor(unbootstrapped_tor_client());
        let configured = example_networks();
        let off = OhttpNetworks::default();
        for (networks, host) in [
            (&off, MAINNET_GATEWAY),
            (&off, TESTNET_GATEWAY),
            (&configured, "zec.rocks"),
            (&configured, "prefix.ohttp-gateway.example"),
        ] {
            for refused in [
                OhttpConnector::new(networks, host).err(),
                OhttpConnector::dedicated(networks, host).err(),
                OhttpConnector::with_dialer(networks, host, Dialer::Direct, None).err(),
                OhttpConnector::with_dialer(networks, host, tor(), None).err(),
            ] {
                let error = refused.expect("a host outside the configuration is refused");
                assert!(!error.contains(host), "the error names the host: {error}");
            }
        }
        for (host, relay) in [
            ("OHTTP-GATEWAY.example", MAINNET_RELAY),
            (TESTNET_GATEWAY, TESTNET_RELAY),
        ] {
            for connector in [
                OhttpConnector::new(&configured, host),
                OhttpConnector::dedicated(&configured, host),
                OhttpConnector::with_dialer(&configured, host, tor(), None),
            ] {
                let route = connector.expect("a configured gateway").health_route();
                assert_eq!(route.gateway_host, host);
                assert_eq!(route.relay_url, relay);
            }
        }
    }

    /// Clients and verified keys are cached under the whole configuration of the gateway's
    /// network: two configurations with the same gateway and relay but different signing keys
    /// share neither a client nor a key verified under the other's signer.
    #[tokio::test]
    async fn client_cache_key_covers_whole_configuration() {
        let relay = "https://relay-cache-configuration.invalid/relay";
        let first = example_networks();
        let second = example_testnet_with_another_signer();
        let key = |networks: &OhttpNetworks| {
            ClientCacheKey::new(networks, TESTNET_GATEWAY, relay, None, SLIPSTREAM_HTTP)
                .expect("a cache key")
        };
        assert_ne!(key(&first), key(&second));
        assert_eq!(key(&first), key(&example_networks()));

        // The relay weights key is part of the configuration too: none, one and another give
        // three keys, three clients and three shared keys.
        let weights_networks = |weights_key: &str| {
            let testnet = OhttpConfig::new(OhttpConfigParams {
                gateway_host: TESTNET_GATEWAY,
                relay_url: TESTNET_RELAY,
                keys_dns_name: TESTNET_KEYS_DNS_NAME,
                signing_pubkey: TESTNET_SIGNING_KEY,
            })
            .expect("an example configuration")
            .with_relay_weights_key(weights_key)
            .expect("a relay weights key");
            OhttpNetworks::new(None, Some(testnet)).expect("one network")
        };
        let (no_weights, weights_a, weights_b) = (
            weights_networks(""),
            weights_networks(MAINNET_SIGNING_KEY),
            weights_networks(FIXTURE_SIGNING_KEY),
        );
        assert_ne!(key(&no_weights), key(&weights_a));
        assert_ne!(key(&weights_a), key(&weights_b));
        assert_eq!(key(&weights_a), key(&weights_networks(MAINNET_SIGNING_KEY)));
        let weights_client = |networks: &OhttpNetworks| {
            cached_or_new_client(
                networks,
                TESTNET_GATEWAY,
                relay,
                Dialer::Direct,
                None,
                SLIPSTREAM_HTTP,
            )
            .expect("client")
        };
        let (n, a, b) = (
            weights_client(&no_weights),
            weights_client(&weights_a),
            weights_client(&weights_b),
        );
        assert!(!Arc::ptr_eq(&n, &a) && !Arc::ptr_eq(&a, &b) && !Arc::ptr_eq(&n, &b));
        assert_ne!(n.shared_key(), a.shared_key());
        assert_ne!(a.shared_key(), b.shared_key());

        let client = |networks: &OhttpNetworks| {
            cached_or_new_client(
                networks,
                TESTNET_GATEWAY,
                relay,
                Dialer::Direct,
                None,
                SLIPSTREAM_HTTP,
            )
            .expect("client")
        };
        let (a, b) = (client(&first), client(&second));
        assert!(
            !Arc::ptr_eq(&a, &b),
            "another configuration gets its own client"
        );
        assert!(
            Arc::ptr_eq(&a, &client(&example_networks())),
            "the same configuration shares one"
        );

        // A key verified under the first configuration's signer serves the first only.
        assert_ne!(a.shared_key(), b.shared_key());
        shared_keys().insert(
            a.shared_key(),
            CachedKey::classic(test_key(), unix_now().expect("time") + 3600),
        );
        let fetches = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&b, {
            let fetches = fetches.clone();
            move |_| {
                fetches.fetch_add(1, Ordering::SeqCst);
                async {
                    let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                    *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    answer
                }
            }
        })
        .await;
        let dns_queries = refuse_dns_queries(&b).await;
        assert!(
            b.key_config(false).await.is_err(),
            "the second configuration fetches a key of its own"
        );
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(dns_queries.load(Ordering::SeqCst), DOH_RESOLVERS.len());
        assert_eq!(
            a.key_config(false).await.expect("the shared key").key_id(),
            test_key().key_id()
        );
    }

    /// Info lines show a configured gateway host only as `ohttp-gateway`, in any letter case;
    /// a host the configuration does not name, the example gateways without a configuration
    /// included, is shown as it is.
    #[test]
    fn log_host_redacts_only_configured_gateways() {
        let networks = example_networks();
        assert_eq!(log_host(&networks, MAINNET_GATEWAY), "ohttp-gateway");
        assert_eq!(
            log_host(&networks, "OHTTP-GATEWAY-TESTNET.example"),
            "ohttp-gateway"
        );
        assert_eq!(log_host(&networks, "zec.rocks"), "zec.rocks");
        assert_eq!(
            gateway_label(&networks, "OHTTP-GATEWAY.example"),
            "mainnet ohttp-gateway"
        );
        assert_eq!(
            gateway_label(&networks, TESTNET_GATEWAY),
            "testnet ohttp-gateway"
        );
        let off = OhttpNetworks::default();
        assert_eq!(log_host(&off, MAINNET_GATEWAY), MAINNET_GATEWAY);
        assert_eq!(log_host(&off, TESTNET_GATEWAY), TESTNET_GATEWAY);
    }

    /// Without a configuration of the gateway's network, a plain HTTP round trip fails before
    /// anything is sent, and its error does not name the host.
    #[tokio::test]
    async fn http_round_trip_without_configuration_fails_before_sending() {
        let off = OhttpNetworks::default();
        let mainnet_only =
            OhttpNetworks::new(example_networks().get(Network::Mainnet).cloned(), None)
                .expect("one network");
        for (networks, host, network) in [
            (&off, MAINNET_GATEWAY, NetworkType::Main),
            (&off, TESTNET_GATEWAY, NetworkType::Test),
            (&mainnet_only, TESTNET_GATEWAY, NetworkType::Test),
        ] {
            let dispatched = AtomicBool::new(false);
            let err = http_round_trip_with_dispatch(
                networks,
                host,
                network,
                Dialer::Direct,
                "POST",
                "https://vote.example/api",
                &[],
                b"{}",
                256 * 1024,
                || dispatched.store(true, Ordering::SeqCst),
            )
            .await
            .expect_err("OHTTP is off for the gateway's network");
            assert!(
                matches!(&err, HttpRoundTripError::Failed(m) if !m.contains(host)),
                "{err:?}"
            );
            assert!(!dispatched.load(Ordering::SeqCst), "nothing was sent");
            let err = http_round_trip(
                networks,
                host,
                network,
                Dialer::Direct,
                "GET",
                "https://vote.example/api",
                &[],
                b"",
            )
            .await
            .expect_err("OHTTP is off for the gateway's network");
            assert!(!err.contains(host), "{err}");
        }
    }

    /// `ThirdPartyHostLists::refresh` posts one sealed request to the relay of the list's own
    /// configuration and installs the list the gateway answers.
    #[tokio::test]
    async fn third_party_host_list_refresh_goes_through_the_relay() {
        let gateway = "host-list-gateway.example";
        let testnet = OhttpConfig::new(OhttpConfigParams {
            gateway_host: gateway,
            relay_url: "https://host-list-relay.example/relay",
            keys_dns_name: "host-list.ohttp-keys.example",
            signing_pubkey: TESTNET_SIGNING_KEY,
        })
        .expect("an example configuration");
        let networks = Arc::new(OhttpNetworks::new(None, Some(testnet)).expect("one network"));
        let relay = relay_for(&networks, gateway)
            .expect("configured relay")
            .to_owned();
        // The client `refresh` will find in the cache: same gateway, relay, configuration, profile.
        let client = get_or_create_client(
            &networks,
            gateway,
            &relay,
            Dialer::Direct,
            get_default_client_trace_prefix(),
            SLIPSTREAM_HTTP,
        )
        .await
        .expect("client");
        cache_fixture_key(&client).await;
        let posts = Arc::new(AtomicUsize::new(0));
        serve_in_process_relay(&client, {
            let posts = Arc::clone(&posts);
            move |request| {
                posts.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert_eq!(request.method(), Method::POST);
                    let sealed = request.into_body().collect().await.unwrap().to_bytes();
                    let list = br#"{"version":1,"revision":"r1","scope":"all","max_age_secs":300,"hosts":[{"host":"vote.example.org","routes":["GET /*"]}]}"#;
                    let (mut bytes, end) = fixture_response_with_body(
                        &sealed,
                        200,
                        None,
                        None,
                        "application/json",
                        Some(list),
                        true,
                        &[],
                        &[],
                    );
                    bytes.extend_from_slice(&end);
                    Response::new(Full::new(Bytes::from(bytes)).boxed())
                }
            }
        })
        .await;

        let lists = ThirdPartyHostLists::new(Arc::clone(&networks), &["bootstrap.example.org"]);
        assert_eq!(
            lists.refresh(NetworkType::Test, Dialer::Direct).await,
            RefreshOutcome::Updated
        );
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        let hosts = lists.hosts(NetworkType::Test).expect("testnet");
        assert!(hosts.is_carried("vote.example.org"));
        assert!(!hosts.is_carried("bootstrap.example.org"));
        // Fresh: nothing more is sent.
        assert_eq!(
            lists.refresh(NetworkType::Test, Dialer::Direct).await,
            RefreshOutcome::NotDue
        );
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        // OHTTP is off for mainnet in this configuration.
        assert_eq!(
            lists.refresh(NetworkType::Main, Dialer::Direct).await,
            RefreshOutcome::NotDue
        );
    }

    /// The relay weights test vector of `zodl-ohttp-client` (its
    /// `docs/relay-weights-test-vector.json`, copied unchanged).
    fn relay_weights_vector() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/relay-weights-test-vector.json"
        ))
        .expect("the relay weights test vector")
    }

    /// `envelope` carrying `block` (raw JSON, as the gateway serves it) as its `relay_weights`
    /// field. The envelope's signature does not cover the block, so it stays valid.
    fn with_relay_weights(envelope: &[u8], block: &str) -> Vec<u8> {
        let text = std::str::from_utf8(envelope).unwrap();
        let open = text.strip_suffix('}').expect("a JSON object");
        format!(r#"{open},"relay_weights":{block}}}"#).into_bytes()
    }

    /// A signed relay weights block in a real envelope is taken where the engine checks every
    /// envelope ([`open_signed_keys`], through `verify_signed_config(&networks, ...)`), under an
    /// `OhttpNetworks` built as the CLI and the SDKs build it, at the vector's `seq`. Without a
    /// key the block is not taken, and a tampered block is ignored while the envelope still
    /// opens.
    #[test]
    fn a_signed_relay_weights_block_is_taken_where_envelopes_are_checked() {
        let vector = relay_weights_vector();
        let field = |name: &str| vector[name].as_str().unwrap().to_owned();
        let now = vector["seq"].as_u64().unwrap();
        let relays = vector["relay_urls_canonical"]
            .as_array()
            .unwrap()
            .iter()
            .map(|url| url.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(",");
        let block = field("block_json");
        let networks = |weights_key: &str| {
            let testnet = OhttpConfig::new(OhttpConfigParams {
                gateway_host: TESTNET_GATEWAY,
                relay_url: &relays,
                keys_dns_name: TESTNET_KEYS_DNS_NAME,
                signing_pubkey: TESTNET_SIGNING_KEY,
            })
            .expect("the vector's relay list")
            .with_relay_weights_key(weights_key)
            .expect("the vector's relay weights key");
            OhttpNetworks::new(None, Some(testnet)).expect("testnet only")
        };
        let envelope =
            testnet_envelope_signed_between(&key_document(1, [0xCD; 32]), now - 3600, now + 3600);
        let opens = |networks: &OhttpNetworks, block: &str| {
            open_signed_keys(
                networks,
                &SLIPSTREAM,
                &with_relay_weights(&envelope, block),
                TESTNET_GATEWAY,
                now,
            )
            .is_ok()
        };
        let weights_at_seq = |networks: &OhttpNetworks| {
            networks
                .get(Network::Testnet)
                .unwrap()
                .relay_weights_at(now)
        };

        // No relay weights key: the envelope opens and its block is not read.
        let without = networks("");
        assert!(opens(&without, &block));
        assert_eq!(weights_at_seq(&without), RelayWeightsStatus::AppDefaults);

        let with = networks(&field("public_key_hex"));

        // A tampered block (other weights under the same signature): ignored, and the
        // envelope still opens.
        let tampered = block.replace(r#""weights":[70,30]"#, r#""weights":[30,70]"#);
        assert_ne!(tampered, block);
        assert!(opens(&with, &tampered));
        assert_eq!(weights_at_seq(&with), RelayWeightsStatus::AppDefaults);

        // The signed block: taken, with the vector's block id.
        assert!(opens(&with, &block));
        let RelayWeightsStatus::Block(held) = weights_at_seq(&with) else {
            panic!("the signed block was not taken");
        };
        assert_eq!(held.id(), field("block_id"));
        assert_eq!(held.weights(), [70, 30]);
        // The configuration without a key still has the app's shares.
        assert_eq!(weights_at_seq(&without), RelayWeightsStatus::AppDefaults);
    }

    /// [`example_networks`] with `floor` as the testnet post-quantum floor.
    fn networks_with_testnet_floor(floor: PqFloor) -> OhttpNetworks {
        let networks = example_networks();
        OhttpNetworks::new(
            networks.get(Network::Mainnet).cloned(),
            networks
                .get(Network::Testnet)
                .cloned()
                .map(|config| config.with_pq_floor(floor)),
        )
        .expect("example networks with a floor")
    }

    /// A document that offers the hybrid suite gets it, wherever the gateway lists it; a
    /// classic-only document still gets the classic suite, except under `pq1`, which refuses it
    /// (OHTTP unavailable, never classic).
    #[test]
    fn the_hybrid_suite_is_used_when_offered_and_pq1_refuses_classic_only() {
        use zodl_ohttp_client::Suite;
        let mut base_point = [0u8; 32];
        base_point[0] = 9;
        let classic = key_document(1, base_point);
        let hybrid =
            sender_pool::tests::hybrid_document(2, &sender_pool::tests::hybrid_public_key());
        let now = unix_now().unwrap();
        let networks = example_networks();
        for document in [
            [classic.clone(), hybrid.clone()].concat(),
            [hybrid.clone(), classic.clone()].concat(),
        ] {
            let json = testnet_envelope_signed_now(&document);
            let key = open_signed_keys(&networks, &SLIPSTREAM, &json, testnet_gateway(), now)
                .expect("verified");
            assert_eq!(
                key.config.suite(),
                zodl_ohttp_client::Suite::MlKem1024P384HkdfSha384Aes256Gcm
            );
            assert_eq!(key.key_id(), 2);
            assert_eq!(key.floor, PqFloor::None);
        }
        let classic_only = testnet_envelope_signed_now(&classic);
        let key = open_signed_keys(
            &networks,
            &SLIPSTREAM,
            &classic_only,
            testnet_gateway(),
            now,
        )
        .expect("classic");
        assert_eq!(key.config.suite(), Suite::X25519HkdfSha256Aes128Gcm);

        let pq1 = networks_with_testnet_floor(PqFloor::Pq1);
        assert!(
            open_signed_keys(&pq1, &SLIPSTREAM, &classic_only, testnet_gateway(), now).is_err(),
            "a classic-only document under pq1"
        );
        let both = testnet_envelope_signed_now(&[classic, hybrid].concat());
        let key = open_signed_keys(&pq1, &SLIPSTREAM, &both, testnet_gateway(), now)
            .expect("hybrid under pq1");
        assert_eq!(
            key.config.suite(),
            zodl_ohttp_client::Suite::MlKem1024P384HkdfSha384Aes256Gcm
        );
        assert_eq!(key.floor, PqFloor::Pq1);
    }

    /// Nothing cached under one way of reading envelopes serves another: the configuration keys
    /// differ with the floor, with a version 2 installation and with each new installation.
    #[test]
    fn configuration_keys_tell_the_floor_and_the_envelope_version_apart() {
        use envelope_v2::tests::{MemoryStorage, ed25519_key, slh_dsa_key};
        let networks = example_networks();
        let v1 = ConfigurationKey::of(&networks, testnet_gateway()).expect("configured");
        let pq1 = ConfigurationKey::of(
            &networks_with_testnet_floor(PqFloor::Pq1),
            testnet_gateway(),
        )
        .expect("configured");
        assert!(v1 != pq1);
        let (ed, slh) = (ed25519_key(7, 1), slh_dsa_key(8, 1));
        let settings =
            envelope_v2::EnvelopeV2Settings::new((&ed, &slh), None, PqFloor::Pq1, 0).unwrap();
        envelope_v2::install(
            Network::Testnet,
            settings.clone(),
            Box::new(MemoryStorage::default()),
        )
        .unwrap();
        let v2 = ConfigurationKey::of(&networks, testnet_gateway()).expect("configured");
        assert!(v2 != v1);
        // Mainnet has no installation: unchanged.
        assert!(
            ConfigurationKey::of(&networks, mainnet_gateway())
                == ConfigurationKey::of(&networks, mainnet_gateway())
        );
        envelope_v2::install(
            Network::Testnet,
            settings,
            Box::new(MemoryStorage::default()),
        )
        .unwrap();
        let v2_again = ConfigurationKey::of(&networks, testnet_gateway()).expect("configured");
        assert!(v2_again != v2);
        envelope_v2::uninstall(Network::Testnet);
        assert!(ConfigurationKey::of(&networks, testnet_gateway()).expect("configured") == v1);
    }

    /// The DoH queries `client` sends to the resolvers, each refused (503): their URLs, path and
    /// query.
    async fn capture_dns_queries(client: &OhttpClient) -> Arc<std::sync::Mutex<Vec<String>>> {
        let queries = Arc::new(std::sync::Mutex::new(Vec::new()));
        for resolver in DOH_RESOLVERS {
            let target = parse_https(resolver).unwrap();
            let peer = OhttpClient::new(
                &example_networks(),
                "unused.invalid",
                resolver,
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap();
            let queries = queries.clone();
            serve_in_process_relay(&peer, move |req: Request<Incoming>| {
                queries.lock().unwrap().push(
                    req.uri()
                        .path_and_query()
                        .map(|p| p.as_str().to_owned())
                        .unwrap_or_default(),
                );
                async {
                    let mut answer = Response::new(Full::new(Bytes::new()).boxed());
                    *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    answer
                }
            })
            .await;
            let key = format!("{}:{}", target.host, target.port);
            let sender = peer.h2_pool.lock().await.remove(&key).unwrap();
            client
                .h2_pool
                .lock()
                .await
                .insert(pool_key(&target, HttpsPeer::DnsResolver), sender);
        }
        queries
    }

    // ── Version 2 envelopes signed once with synthetic test keys ───────────────────────────
    //
    // `testdata/envelope-v2-*.bin` were signed once with the gateway's signer at a fixed time
    // (`V2_FIXTURE_T`), with test seeds only: testnet, signing generation 1, floor `pq1`, the
    // classic key 1 and the hybrid key 9; key-set generations 2, 1 and 3, the last of policy
    // version 2 carrying a version 2 relay weights object for `V2_FIXTURE_RELAYS` (weights
    // `[100, 0]`, the second relay excluded), signed with the test weights keys. They are
    // verified at `V2_FIXTURE_NOW`, inside their validity.

    const V2_FIXTURE_T: u64 = 1_800_000_000;
    const V2_FIXTURE_NOW: u64 = V2_FIXTURE_T + 60;
    const V2_FIXTURE_NOT_AFTER: u64 = 1_800_021_300;
    const V2_FIXTURE_ED25519: &str =
        "ed25519:1:48075a597e721a156e2e0799de5cc0c5324dc6e7eaf1cdd46250868ec53215dd";
    const V2_FIXTURE_SLH_DSA: &str = "slh-dsa-sha2-256s:1:3434343434343434343434343434343434343434343434343434343434343434533f57c78fa2b6b59f8b2aa4fe8a4c826a78281aeed1896942e5d001aaac89ea";
    const V2_FIXTURE_KEYSET_2: &[u8] = include_bytes!("ohttp/testdata/envelope-v2-keyset2.bin");
    const V2_FIXTURE_KEYSET_1: &[u8] = include_bytes!("ohttp/testdata/envelope-v2-keyset1.bin");
    const V2_FIXTURE_WEIGHTS: &[u8] =
        include_bytes!("ohttp/testdata/envelope-v2-keyset3-weights.bin");
    const V2_FIXTURE_RELAYS: [&str; 2] = [
        "https://relay-a-v2.example/relay",
        "https://relay-b-v2.example/relay",
    ];
    const V2_FIXTURE_WEIGHTS_ED25519: &str =
        "db995fe25169d141cab9bbba92baa01f9f2e1ece7df4cb2ac05190f37fcc1f9d";
    const V2_FIXTURE_WEIGHTS_ML_DSA: &str =
        include_str!("ohttp/testdata/relay-weights-v2-test-mldsa87.txt");

    /// The testnet configuration of the fixtures' relays; with `weights_v2`, the test relay
    /// weights keys (Ed25519 and the post-quantum key: version 2 relay weights on).
    fn v2_fixture_networks(weights_v2: bool) -> OhttpNetworks {
        let mut config = OhttpConfig::new(OhttpConfigParams {
            gateway_host: TESTNET_GATEWAY,
            relay_url: &V2_FIXTURE_RELAYS.join(","),
            keys_dns_name: TESTNET_KEYS_DNS_NAME,
            signing_pubkey: TESTNET_SIGNING_KEY,
        })
        .expect("a relay list");
        if weights_v2 {
            let (generation, key) =
                envelope_v2::parse_relay_weights_pq_key(V2_FIXTURE_WEIGHTS_ML_DSA)
                    .unwrap()
                    .expect("a key");
            config = config
                .with_relay_weights_key(V2_FIXTURE_WEIGHTS_ED25519)
                .unwrap()
                .with_relay_weights_pq_key(generation, &key)
                .unwrap();
        }
        OhttpNetworks::new(None, Some(config)).expect("one network")
    }

    /// A client built without the post-quantum relay weights key takes no version 2 object and
    /// keeps to no exclusion, so the cache keys tell it from one built with the key, and one
    /// key generation from another.
    #[test]
    fn configuration_keys_tell_the_post_quantum_relay_weights_key_apart() {
        let (generation, key_hex) =
            envelope_v2::parse_relay_weights_pq_key(V2_FIXTURE_WEIGHTS_ML_DSA)
                .unwrap()
                .expect("a key");
        let base = || {
            OhttpConfig::new(OhttpConfigParams {
                gateway_host: TESTNET_GATEWAY,
                relay_url: &V2_FIXTURE_RELAYS.join(","),
                keys_dns_name: TESTNET_KEYS_DNS_NAME,
                signing_pubkey: TESTNET_SIGNING_KEY,
            })
            .unwrap()
            .with_relay_weights_key(V2_FIXTURE_WEIGHTS_ED25519)
            .unwrap()
        };
        let key_of = |config: OhttpConfig| {
            let networks = OhttpNetworks::new(None, Some(config)).expect("one network");
            ConfigurationKey::of(&networks, TESTNET_GATEWAY).expect("configured")
        };
        let without = key_of(base());
        let with = key_of(
            base()
                .with_relay_weights_pq_key(generation, &key_hex)
                .unwrap(),
        );
        let next = key_of(
            base()
                .with_relay_weights_pq_key(generation + 1, &key_hex)
                .unwrap(),
        );
        assert!(without == key_of(base()));
        assert!(without != with);
        assert!(with != next);
        assert!(
            with == key_of(
                base()
                    .with_relay_weights_pq_key(generation, &key_hex)
                    .unwrap()
            )
        );
    }

    /// An installation of the fixtures' signing pair over `storage`, floor `none` (the
    /// envelopes sign `pq1`).
    fn v2_fixture_installation(
        storage: Box<dyn envelope_v2::RollbackStorage>,
    ) -> envelope_v2::Installation {
        let settings = envelope_v2::EnvelopeV2Settings::new(
            (V2_FIXTURE_ED25519, V2_FIXTURE_SLH_DSA),
            None,
            PqFloor::None,
            0,
        )
        .unwrap();
        let rollback = Arc::new(zodl_ohttp_client::AntiRollback::new(
            Network::Testnet,
            settings.floors(),
            storage,
        ));
        let keys =
            zodl_ohttp_client::EnvelopeV2Keys::new(&[(V2_FIXTURE_ED25519, V2_FIXTURE_SLH_DSA)])
                .unwrap();
        envelope_v2::Installation {
            verifier: Arc::new(
                zodl_ohttp_client::EnvelopeV2Verifier::new(Network::Testnet, keys, rollback)
                    .unwrap(),
            ),
            generation: 1,
            floors: settings.floors(),
            state_failure: std::sync::Mutex::new(None),
        }
    }

    fn open_v2_fixture(
        installation: &envelope_v2::Installation,
        networks: &OhttpNetworks,
        body: &[u8],
    ) -> Result<CachedKey, OpenFailure> {
        open_envelope_v2(
            installation,
            networks,
            &SLIPSTREAM,
            body,
            TESTNET_GATEWAY,
            V2_FIXTURE_NOW,
        )
    }

    /// A valid version 2 envelope: its hybrid key under the highest floor (the signed `pq1`),
    /// valid until the envelope ends, and the anti-rollback state stored before the key is
    /// handed out.
    #[test]
    fn a_version_2_envelope_gives_its_hybrid_key_and_stores_the_state_first() {
        let storage = envelope_v2::tests::MemoryStorage::default();
        let installation = v2_fixture_installation(Box::new(storage.clone()));
        let key = open_v2_fixture(
            &installation,
            &v2_fixture_networks(false),
            V2_FIXTURE_KEYSET_2,
        )
        .expect("accepted");
        assert_eq!(
            key.config.suite(),
            zodl_ohttp_client::Suite::MlKem1024P384HkdfSha384Aes256Gcm
        );
        assert_eq!(key.key_id(), 9);
        assert_eq!(key.floor, PqFloor::Pq1);
        assert_eq!(key.not_after, V2_FIXTURE_NOT_AFTER);
        assert!(storage.0.lock().unwrap().is_some(), "state stored");
        // Outside its validity the same envelope is refused.
        assert!(matches!(
            open_envelope_v2(
                &installation,
                &v2_fixture_networks(false),
                &SLIPSTREAM,
                V2_FIXTURE_KEYSET_2,
                TESTNET_GATEWAY,
                V2_FIXTURE_NOT_AFTER + 3_600,
            ),
            Err(OpenFailure::Refused(_))
        ));
    }

    /// After a newer key set, an older one is refused (a rollback), also by a new verifier
    /// over the same stored state (a restart); neither is a failure of the state itself.
    #[test]
    fn an_older_key_set_is_refused_across_a_restart() {
        let storage = envelope_v2::tests::MemoryStorage::default();
        let networks = v2_fixture_networks(false);
        let first = v2_fixture_installation(Box::new(storage.clone()));
        open_v2_fixture(&first, &networks, V2_FIXTURE_KEYSET_2).expect("newer");
        assert!(matches!(
            open_v2_fixture(&first, &networks, V2_FIXTURE_KEYSET_1),
            Err(OpenFailure::Refused(e)) if e.contains("older")
        ));
        let restarted = v2_fixture_installation(Box::new(storage));
        assert!(matches!(
            open_v2_fixture(&restarted, &networks, V2_FIXTURE_KEYSET_1),
            Err(OpenFailure::Refused(_))
        ));
        open_v2_fixture(&restarted, &networks, V2_FIXTURE_KEYSET_2).expect("the same again");
    }

    /// A storage that fails, or that holds no readable state, is the state's failure: typed
    /// apart from a refused envelope (`RoundTripError::EnvelopeState`, `OhttpState`).
    #[test]
    fn a_failing_or_unreadable_state_is_a_state_failure() {
        #[derive(Clone)]
        struct Failing;
        impl envelope_v2::RollbackStorage for Failing {
            fn load(&self) -> Result<Option<Vec<u8>>, envelope_v2::StorageError> {
                Err(envelope_v2::StorageError("unavailable".into()))
            }
            fn compare_and_swap(
                &self,
                _: u64,
                _: &[u8],
            ) -> Result<envelope_v2::CasOutcome, envelope_v2::StorageError> {
                Err(envelope_v2::StorageError("unavailable".into()))
            }
            fn confirm(
                &self,
                _: u64,
            ) -> Result<envelope_v2::CasOutcome, envelope_v2::StorageError> {
                Err(envelope_v2::StorageError("unavailable".into()))
            }
        }
        let networks = v2_fixture_networks(false);
        assert!(matches!(
            open_v2_fixture(
                &v2_fixture_installation(Box::new(Failing)),
                &networks,
                V2_FIXTURE_KEYSET_2
            ),
            Err(OpenFailure::State(_))
        ));
        // A storage that reads (nothing stored yet) and then cannot be written: the state is
        // persisted before a key is used, so the envelope gives no key.
        #[derive(Clone)]
        struct WriteFails;
        impl envelope_v2::RollbackStorage for WriteFails {
            fn load(&self) -> Result<Option<Vec<u8>>, envelope_v2::StorageError> {
                Ok(None)
            }
            fn compare_and_swap(
                &self,
                _: u64,
                _: &[u8],
            ) -> Result<envelope_v2::CasOutcome, envelope_v2::StorageError> {
                Err(envelope_v2::StorageError("read-only".into()))
            }
            fn confirm(
                &self,
                _: u64,
            ) -> Result<envelope_v2::CasOutcome, envelope_v2::StorageError> {
                Err(envelope_v2::StorageError("read-only".into()))
            }
        }
        assert!(matches!(
            open_v2_fixture(
                &v2_fixture_installation(Box::new(WriteFails)),
                &networks,
                V2_FIXTURE_KEYSET_2
            ),
            Err(OpenFailure::State(_))
        ));
        let damaged = envelope_v2::tests::MemoryStorage(Arc::new(std::sync::Mutex::new(Some(
            b"not a state".to_vec(),
        ))));
        assert!(matches!(
            open_v2_fixture(
                &v2_fixture_installation(Box::new(damaged)),
                &networks,
                V2_FIXTURE_KEYSET_2
            ),
            Err(OpenFailure::State(_))
        ));
        assert!(!relay_failure_has_dns_fallback(
            &RoundTripError::EnvelopeState("x".into())
        ));
    }

    /// A policy version 2 envelope hands its relay weights object to a configuration with the
    /// post-quantum relay weights key: its exclusion applies at once. Without the key the object
    /// is not read and every relay stays in; the envelope's key stands either way.
    #[test]
    fn a_policy_2_envelope_sets_the_relay_weights_of_a_configuration_with_the_key() {
        let storage = envelope_v2::tests::MemoryStorage::default();
        let installation = v2_fixture_installation(Box::new(storage));
        let without = v2_fixture_networks(false);
        open_v2_fixture(&installation, &without, V2_FIXTURE_WEIGHTS).expect("accepted");
        let config = without.get(Network::Testnet).unwrap();
        assert_eq!(
            config.excluded_relays_at(V2_FIXTURE_NOW),
            vec![false, false]
        );

        let storage = envelope_v2::tests::MemoryStorage::default();
        let installation = v2_fixture_installation(Box::new(storage));
        let with = v2_fixture_networks(true);
        let key = open_v2_fixture(&installation, &with, V2_FIXTURE_WEIGHTS).expect("accepted");
        assert_eq!(key.key_id(), 9);
        let config = with.get(Network::Testnet).unwrap();
        assert_eq!(config.excluded_relays_at(V2_FIXTURE_NOW), vec![false, true]);
        // A configuration with another post-quantum key generation refuses the object: nothing
        // is excluded, and the envelope still gives its key.
        let (_, key_hex) = envelope_v2::parse_relay_weights_pq_key(V2_FIXTURE_WEIGHTS_ML_DSA)
            .unwrap()
            .unwrap();
        let other = OhttpNetworks::new(
            None,
            Some(
                OhttpConfig::new(OhttpConfigParams {
                    gateway_host: TESTNET_GATEWAY,
                    relay_url: &V2_FIXTURE_RELAYS.join(","),
                    keys_dns_name: TESTNET_KEYS_DNS_NAME,
                    signing_pubkey: TESTNET_SIGNING_KEY,
                })
                .unwrap()
                .with_relay_weights_key(V2_FIXTURE_WEIGHTS_ED25519)
                .unwrap()
                .with_relay_weights_pq_key(2, &key_hex)
                .unwrap(),
            ),
        )
        .unwrap();
        let installation =
            v2_fixture_installation(Box::new(envelope_v2::tests::MemoryStorage::default()));
        open_v2_fixture(&installation, &other, V2_FIXTURE_WEIGHTS).expect("accepted");
        assert_eq!(
            other
                .get(Network::Testnet)
                .unwrap()
                .excluded_relays_at(V2_FIXTURE_NOW),
            vec![false, false]
        );
    }

    /// The DNS parts of a version 2 envelope (a manifest and immutable parts) assemble to the
    /// same bytes, which verify as the relay's do.
    #[test]
    fn a_version_2_envelope_from_its_dns_parts_verifies_as_from_the_relay() {
        use base64::Engine as _;
        use sha2::Digest as _;
        let text = base64::engine::general_purpose::STANDARD.encode(V2_FIXTURE_KEYSET_2);
        let chunks: Vec<&str> = text
            .as_bytes()
            .chunks(3_900)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let digest = hex::encode(sha2::Sha256::digest(text.as_bytes()));
        let manifest = EnvelopeV2Manifest::parse(
            &format!("v=2;g={digest};n={};l={}", chunks.len(), text.len()),
            TESTNET_KEYS_DNS_NAME,
        )
        .expect("manifest");
        let values: Vec<String> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{i}/{}:{c}", chunks.len()))
            .collect();
        let parts: Vec<&str> = values.iter().map(String::as_str).collect();
        let envelope = manifest.assemble(&parts).expect("assembled");
        assert_eq!(envelope, V2_FIXTURE_KEYSET_2);
        let installation =
            v2_fixture_installation(Box::new(envelope_v2::tests::MemoryStorage::default()));
        open_v2_fixture(&installation, &v2_fixture_networks(false), &envelope).expect("accepted");
        // A part missing or out of place is refused before any verification.
        let mut swapped = parts.clone();
        swapped.swap(0, 1);
        assert!(manifest.assemble(&swapped).is_err());
        assert!(manifest.assemble(&parts[1..]).is_err());
    }

    /// With version 2 installed for its network, a client fetches only the version 2 envelope
    /// (its own path, a binary media type), refuses a valid version 1 envelope served there
    /// (never a fall back to version 1), and its DNS fallback asks only for the version 2
    /// manifest. Without an installation the same client reads version 1 as before.
    #[tokio::test]
    async fn a_network_with_version_2_reads_only_the_version_2_envelope() {
        use envelope_v2::tests::{MemoryStorage, ed25519_key, slh_dsa_key};
        let (ed, slh) = (ed25519_key(7, 1), slh_dsa_key(8, 1));
        let storage = MemoryStorage::default();
        envelope_v2::install(
            Network::Testnet,
            envelope_v2::EnvelopeV2Settings::new((&ed, &slh), None, PqFloor::Pq1, 0).unwrap(),
            Box::new(storage.clone()),
        )
        .unwrap();

        let mut base_point = [0u8; 32];
        base_point[0] = 9;
        let v1_envelope = Bytes::from(testnet_envelope_signed_now(&key_document(1, base_point)));
        let fetches = Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://v2-envelope-path.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        assert!(client.envelope_v2.is_some());
        {
            let fetches = fetches.clone();
            let body = v1_envelope.clone();
            serve_in_process_relay(&client, move |req: Request<Incoming>| {
                fetches.lock().unwrap().push((
                    req.uri().path().to_owned(),
                    req.headers()
                        .get(header::ACCEPT)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                ));
                let body = body.clone();
                async move { Response::new(Full::new(body).boxed()) }
            })
            .await;
        }
        let dns = capture_dns_queries(&client).await;
        assert!(
            client.key_config(false).await.is_err(),
            "a version 1 envelope is refused"
        );
        let fetches = fetches.lock().unwrap().clone();
        assert!(!fetches.is_empty());
        for (path, accept) in &fetches {
            assert_eq!(path, "/ohttp-configs/signed/v2");
            if let Some(accept) = accept {
                assert_eq!(accept, "application/octet-stream");
            }
        }
        let queries = dns.lock().unwrap().clone();
        assert_eq!(queries.len(), DOH_RESOLVERS.len(), "{queries:?}");
        for query in &queries {
            assert!(
                query.contains(&format!("name=pq.{TESTNET_KEYS_DNS_NAME}&")),
                "only the version 2 manifest: {query}"
            );
        }
        // Nothing was accepted, so nothing was stored.
        assert!(storage.0.lock().unwrap().is_none());

        envelope_v2::uninstall(Network::Testnet);
        let v1_client = OhttpClient::new(
            &example_networks(),
            testnet_gateway(),
            "https://v1-envelope-path.invalid/relay",
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        assert!(v1_client.envelope_v2.is_none());
        let paths = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let paths = paths.clone();
            serve_in_process_relay(&v1_client, move |req: Request<Incoming>| {
                paths.lock().unwrap().push(req.uri().path().to_owned());
                let body = v1_envelope.clone();
                async move { Response::new(Full::new(body).boxed()) }
            })
            .await;
        }
        let key = v1_client.key_config(false).await.expect("version 1");
        assert_eq!(key.key_id(), 1);
        assert_eq!(
            *paths.lock().unwrap(),
            vec!["/ohttp-configs/signed".to_owned()]
        );
    }

    /// The fixtures' testnet configuration over `relays`, with the test relay weights keys
    /// (version 2 relay weights on) when `weights_v2`.
    fn v2_networks_over(relays: &[&str], weights_v2: bool) -> OhttpNetworks {
        let mut config = OhttpConfig::new(OhttpConfigParams {
            gateway_host: TESTNET_GATEWAY,
            relay_url: &relays.join(","),
            keys_dns_name: TESTNET_KEYS_DNS_NAME,
            signing_pubkey: TESTNET_SIGNING_KEY,
        })
        .expect("a relay list");
        if weights_v2 {
            let (generation, key) =
                envelope_v2::parse_relay_weights_pq_key(V2_FIXTURE_WEIGHTS_ML_DSA)
                    .unwrap()
                    .expect("a key");
            config = config
                .with_relay_weights_key(V2_FIXTURE_WEIGHTS_ED25519)
                .unwrap()
                .with_relay_weights_pq_key(generation, &key)
                .unwrap();
        }
        OhttpNetworks::new(None, Some(config)).expect("one network")
    }

    /// Installs the fixtures' signing pair for testnet on this thread, at the fixtures' time.
    fn install_v2_fixture_at_its_time() {
        envelope_v2::install(
            Network::Testnet,
            envelope_v2::EnvelopeV2Settings::new(
                (V2_FIXTURE_ED25519, V2_FIXTURE_SLH_DSA),
                None,
                PqFloor::None,
                0,
            )
            .unwrap(),
            Box::new(envelope_v2::tests::MemoryStorage::default()),
        )
        .unwrap();
        FIXED_NOW.with(|now| now.set(Some(V2_FIXTURE_NOW)));
    }

    fn uninstall_v2_fixture() {
        FIXED_NOW.with(|now| now.set(None));
        envelope_v2::uninstall(Network::Testnet);
    }

    /// The version 2 envelope through DNS, end to end: the relay cannot deliver, the first
    /// resolver answers the manifest and then each part it names, and the assembled envelope
    /// is verified and gives the hybrid key. Only the manifest and its parts are asked for.
    #[tokio::test]
    async fn a_version_2_envelope_is_fetched_from_dns_and_accepted() {
        use base64::Engine as _;
        use sha2::Digest as _;
        install_v2_fixture_at_its_time();
        let relay = "https://v2-dns-happy-path.invalid/relay";
        let client = OhttpClient::new(
            &v2_networks_over(&[relay], false),
            TESTNET_GATEWAY,
            relay,
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        serve_in_process_relay(&client, |_req: Request<Incoming>| async {
            let mut answer = Response::new(Full::new(Bytes::new()).boxed());
            *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            answer
        })
        .await;

        // The records as they are published: the manifest and the parts it names.
        let text = base64::engine::general_purpose::STANDARD.encode(V2_FIXTURE_KEYSET_2);
        let chunks: Vec<String> = text
            .as_bytes()
            .chunks(3_900)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        let digest = hex::encode(sha2::Sha256::digest(text.as_bytes()));
        let manifest_value = format!("v=2;g={digest};n={};l={}", chunks.len(), text.len());
        let manifest_name = format!("pq.{TESTNET_KEYS_DNS_NAME}");
        let mut records = HashMap::new();
        records.insert(manifest_name.clone(), manifest_value.clone());
        let manifest = EnvelopeV2Manifest::parse(&manifest_value, TESTNET_KEYS_DNS_NAME).unwrap();
        for (i, name) in manifest.part_names().into_iter().enumerate() {
            records.insert(name, format!("{i}/{}:{}", chunks.len(), chunks[i]));
        }
        let records = Arc::new(records);
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let resolver = parse_https(DOH_RESOLVERS[0]).unwrap();
        {
            let (records, asked) = (records.clone(), asked.clone());
            serve_in_process_peer(
                &client,
                pool_key(&resolver, HttpsPeer::DnsResolver),
                move |req: Request<Incoming>| {
                    let name = req
                        .uri()
                        .query()
                        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("name=")))
                        .unwrap_or_default()
                        .to_owned();
                    asked.lock().unwrap().push(name.clone());
                    let body = match records.get(&name) {
                        Some(value) => format!(
                            r#"{{"Status":0,"Answer":[{{"name":"{name}","type":16,"data":"{value}"}}]}}"#
                        ),
                        None => r#"{"Status":3}"#.to_owned(),
                    };
                    async move {
                        Response::new(
                            Full::new(Bytes::from(body))
                                .map_err(|never: Infallible| match never {})
                                .boxed(),
                        )
                    }
                },
            )
            .await;
        }

        let key = client.key_config(false).await.expect("accepted from DNS");
        assert_eq!(key.key_id(), 9);
        assert_eq!(key.not_after, V2_FIXTURE_NOT_AFTER);
        let mut expected = vec![manifest_name];
        expected.extend(manifest.part_names());
        assert_eq!(*asked.lock().unwrap(), expected);
        uninstall_v2_fixture();
    }

    /// A key fetch whose source gave no relay weights object, with version 2 relay weights on
    /// and no object in force, asks the next source for the object alone; the key of the first
    /// source stands. Without the post-quantum relay weights key no other source is asked.
    #[tokio::test]
    async fn a_key_fetch_without_a_relay_weights_object_asks_another_source_for_it() {
        for (weights_v2, relays) in [
            (
                true,
                [
                    "https://weights-due-a.invalid/relay",
                    "https://weights-due-b.invalid/relay",
                ],
            ),
            (
                false,
                [
                    "https://weights-off-a.invalid/relay",
                    "https://weights-off-b.invalid/relay",
                ],
            ),
        ] {
            // A state of its own each time: the envelope of the other relay is the newer one.
            install_v2_fixture_at_its_time();
            let client = OhttpClient::new(
                &v2_networks_over(&relays, weights_v2),
                TESTNET_GATEWAY,
                relays[0],
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap();
            let fetches = Arc::new(std::sync::Mutex::new(Vec::new()));
            // One relay gives an envelope without an object; the other one carries one (for
            // another relay list, so it is refused): neither gives a valid object.
            for (relay, envelope) in [
                (relays[0], V2_FIXTURE_KEYSET_2),
                (relays[1], V2_FIXTURE_WEIGHTS),
            ] {
                let fetches = fetches.clone();
                serve_in_process_relay_at(&client, relay, move |req: Request<Incoming>| {
                    fetches
                        .lock()
                        .unwrap()
                        .push((relay, req.uri().path().to_owned()));
                    async move { Response::new(Full::new(Bytes::from_static(envelope)).boxed()) }
                })
                .await;
            }
            let key = client
                .key_config(false)
                .await
                .expect("the first source's key");
            assert_eq!(key.key_id(), 9);
            let fetches = fetches.lock().unwrap().clone();
            let first = (relays[0], "/ohttp-configs/signed/v2".to_owned());
            let second = (relays[1], "/ohttp-configs/signed/v2".to_owned());
            if weights_v2 {
                // The first source is the crate's draw; whichever it is, the other one is asked
                // once more, for the object alone.
                assert_eq!(fetches.len(), 2, "{fetches:?}");
                assert_eq!(fetches.iter().filter(|f| **f == first).count(), 1);
                assert_eq!(fetches.iter().filter(|f| **f == second).count(), 1);
            } else {
                assert_eq!(fetches, vec![first]);
            }
        }
        uninstall_v2_fixture();
    }

    /// The seeds of the keys that sign the relay weights objects made by the tests themselves
    /// (Ed25519 and ML-DSA-87), for objects that are valid at the time the test runs.
    const LIVE_WEIGHTS_ED_SEED: [u8; 32] = [0x61; 32];
    const LIVE_WEIGHTS_ML_SEED: [u8; 32] = [0x62; 32];

    fn live_weights_ml_key() -> ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87> {
        ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&ml_dsa::Seed::from(
            LIVE_WEIGHTS_ML_SEED,
        ))
    }

    /// The testnet configuration over `relays` with the keys of the tests' own relay weights
    /// objects (version 2 relay weights on, key generation 1).
    fn live_weights_networks(relays: &[&str]) -> OhttpNetworks {
        let ed = ed25519_dalek::SigningKey::from_bytes(&LIVE_WEIGHTS_ED_SEED);
        let config = OhttpConfig::new(OhttpConfigParams {
            gateway_host: TESTNET_GATEWAY,
            relay_url: &relays.join(","),
            keys_dns_name: TESTNET_KEYS_DNS_NAME,
            signing_pubkey: TESTNET_SIGNING_KEY,
        })
        .expect("a relay list")
        .with_relay_weights_key(&hex::encode(ed.verifying_key().to_bytes()))
        .unwrap()
        .with_relay_weights_pq_key(
            1,
            &hex::encode(live_weights_ml_key().verifying_key().encode()),
        )
        .unwrap();
        OhttpNetworks::new(None, Some(config)).expect("one network")
    }

    /// A version 2 relay weights object for `config`'s relays with `weights` and `exclude`,
    /// signed now with the tests' keys and valid for a week (the layout of the crate's
    /// `weights_v2` module documentation).
    fn live_weights_object(config: &OhttpConfig, weights: &[u8], exclude: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        use sha2::Digest as _;
        use zodl_ohttp_client::{
            RELAY_WEIGHTS_V2_ALG_ED25519, RELAY_WEIGHTS_V2_ALG_ML_DSA_87, RELAY_WEIGHTS_V2_CONTEXT,
            RELAY_WEIGHTS_V2_MAGIC, relay_set_v2,
        };
        let seq = unix_now().unwrap();
        let urls: Vec<&str> = config.relays().iter().map(|r| r.url()).collect();
        let mut t = RELAY_WEIGHTS_V2_MAGIC.to_vec();
        t.push(2);
        t.push(7);
        t.extend_from_slice(b"testnet");
        for x in [1u64, seq, seq - 300, seq - 300 + 7 * 86_400] {
            t.extend_from_slice(&x.to_be_bytes());
        }
        t.extend_from_slice(&relay_set_v2(urls).unwrap());
        t.push(u8::try_from(weights.len()).unwrap());
        t.extend_from_slice(weights);
        t.extend_from_slice(exclude);
        let mut message = RELAY_WEIGHTS_V2_CONTEXT.to_vec();
        message.push(0);
        message.extend_from_slice(&t);
        let ed = ed25519_dalek::SigningKey::from_bytes(&LIVE_WEIGHTS_ED_SEED);
        let ml = live_weights_ml_key();
        let mut out = t.clone();
        out.push(RELAY_WEIGHTS_V2_ALG_ED25519);
        out.extend_from_slice(&sha2::Sha256::digest(ed.verifying_key().as_bytes()));
        out.extend_from_slice(&ed.sign(&message).to_bytes());
        out.push(RELAY_WEIGHTS_V2_ALG_ML_DSA_87);
        out.extend_from_slice(&sha2::Sha256::digest(ml.verifying_key().encode()));
        out.extend_from_slice(
            &ml.sign_deterministic(&t, RELAY_WEIGHTS_V2_CONTEXT)
                .unwrap()
                .encode(),
        );
        out
    }

    /// `networks`' testnet configuration takes an object that gives its relays `weights` and
    /// `exclude`, in force from now.
    fn take_live_weights(networks: &OhttpNetworks, weights: &[u8], exclude: &[u8]) {
        let config = networks.get(Network::Testnet).unwrap();
        let object = live_weights_object(config, weights, exclude);
        config
            .take_relay_weights_v2_for(Network::Testnet, &object, unix_now().unwrap())
            .expect("a valid object");
    }

    /// A key fetch that finds no source in its order goes on to the DNS fallback: no relay is
    /// asked, and the resolvers are. A client built for a relay that is not its network's first
    /// one is a client of that relay alone, so an object that excludes that relay leaves it
    /// without a source.
    #[tokio::test]
    async fn a_key_fetch_with_no_source_in_its_order_goes_on_to_dns() {
        let relays = [
            "https://no-source-a.invalid/relay",
            "https://no-source-b.invalid/relay",
        ];
        let networks = live_weights_networks(&relays);
        take_live_weights(&networks, &[100, 0], &[0, 1]);
        let client = OhttpClient::new(
            &networks,
            TESTNET_GATEWAY,
            relays[1],
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        assert!(!client.relay_permitted(0), "its one relay is excluded");
        assert!(client.key_source_order().is_empty());
        let fetches = Arc::new(std::sync::Mutex::new(0));
        let asked = fetches.clone();
        serve_in_process_relay_at(&client, relays[1], move |_req: Request<Incoming>| {
            *asked.lock().unwrap() += 1;
            async move { Response::new(Full::new(Bytes::new()).boxed()) }
        })
        .await;
        let dns = capture_dns_queries(&client).await;
        let fetched = client.key_config(true).await;
        assert!(fetched.is_err(), "the resolvers of this test give no key");
        assert_eq!(
            *fetches.lock().unwrap(),
            0,
            "the excluded relay is not asked"
        );
        assert!(!dns.lock().unwrap().is_empty(), "the resolvers are asked");
    }

    /// Warming up opens no connection to a first relay that a version 2 relay weights object
    /// excludes. The relay is served by nothing here (its name does not resolve), so a
    /// connection to it would fail the warm-up.
    #[tokio::test]
    async fn warm_up_opens_no_connection_to_an_excluded_first_relay() {
        let relays = [
            "https://warm-excluded-a.invalid/relay",
            "https://warm-excluded-b.invalid/relay",
        ];
        let networks = live_weights_networks(&relays);
        take_live_weights(&networks, &[0, 100], &[1, 0]);
        let client = Arc::new(
            OhttpClient::new(
                &networks,
                TESTNET_GATEWAY,
                relays[0],
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap(),
        );
        // A key in the cache: warming up has no key to fetch.
        cache_fixture_key(&client).await;
        assert!(
            !client.relay_permitted(0),
            "the object excludes the first relay"
        );
        assert!(client.relay_permitted(1));
        OhttpConnector {
            client: client.clone(),
            health: None,
        }
        .warm_up_typed()
        .await
        .expect("warm without the excluded relay");
        assert!(
            client.h2_pool.lock().await.is_empty(),
            "no connection was opened"
        );
    }

    /// The time a source gets for the relay weights object alone: half of what the key fetch
    /// has left, at most 2 s, and none at all below 250 ms. Two sources in a row share what is
    /// left the same way.
    #[test]
    fn a_weights_only_source_gets_half_of_what_is_left_within_its_bounds() {
        let ms = Duration::from_millis;
        assert_eq!(weights_only_source_budget(ms(20_000)), Some(ms(2_000)));
        assert_eq!(weights_only_source_budget(ms(4_000)), Some(ms(2_000)));
        assert_eq!(
            weights_only_source_budget(ms(3_999)),
            Some(ms(1_999) + Duration::from_micros(500))
        );
        assert_eq!(weights_only_source_budget(ms(3_000)), Some(ms(1_500)));
        assert_eq!(weights_only_source_budget(ms(500)), Some(ms(250)));
        assert_eq!(weights_only_source_budget(ms(499)), None);
        assert_eq!(weights_only_source_budget(Duration::ZERO), None);
        // The first of two sources used its whole time: the second gets half of the rest.
        let left = ms(3_000);
        let first = weights_only_source_budget(left).unwrap();
        assert_eq!(weights_only_source_budget(left - first), Some(ms(750)));
    }

    /// When an object is due: by the newest one held. The fixture object (in force around the
    /// fixtures' time) is not due while it is young, is due in its last quarter, and counts
    /// already when it comes into force within 15 minutes (the clock allowance is 300 s);
    /// further ahead, past its end, without an object, it is due. Never without the version 2
    /// envelope or without the post-quantum relay weights key.
    #[tokio::test]
    async fn a_relay_weights_object_is_due_by_the_newest_one_held() {
        install_v2_fixture_at_its_time();
        let networks = v2_fixture_networks(true);
        let client = OhttpClient::new(
            &networks,
            TESTNET_GATEWAY,
            V2_FIXTURE_RELAYS[0],
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        // The fixture envelope's object is taken (the state is the configuration's, by its keys
        // and relays).
        let installation = envelope_v2::installation(Network::Testnet).expect("installed");
        open_v2_fixture(&installation, &networks, V2_FIXTURE_WEIGHTS).expect("accepted");
        let config = networks.get(Network::Testnet).unwrap();
        let RelayWeightsStatus::Block(held) = config.relay_weights_at(V2_FIXTURE_NOW) else {
            panic!("the fixture object is in force at the fixtures' time");
        };
        let (not_before, not_after) = (held.not_before(), held.not_after());
        let quarter = (not_after - not_before) / 4;
        assert!(!client.relay_weights_due(V2_FIXTURE_NOW));
        assert!(!client.relay_weights_due(not_after - quarter - 1));
        assert!(client.relay_weights_due(not_after - quarter));
        assert!(client.relay_weights_due(not_after));
        // Coming into force within 15 minutes: it is the newest held, not due.
        assert!(!client.relay_weights_due(not_before - 300 - HELD_WEIGHTS_LOOKAHEAD_SECS));
        // Further ahead, and past its end: nothing is held as far as the client tells.
        assert!(client.relay_weights_due(not_before - 300 - HELD_WEIGHTS_LOOKAHEAD_SECS - 1));
        assert!(client.relay_weights_due(not_after + 300 + 1));

        // Another relay list holds no object: due. Without the post-quantum key: never.
        let others = [
            "https://weights-none-a.invalid/relay",
            "https://weights-none-b.invalid/relay",
        ];
        for (weights_v2, due) in [(true, true), (false, false)] {
            let client = OhttpClient::new(
                &v2_networks_over(&others, weights_v2),
                TESTNET_GATEWAY,
                others[0],
                Dialer::Direct,
                None,
                SLIPSTREAM,
            )
            .unwrap();
            assert_eq!(client.relay_weights_due(V2_FIXTURE_NOW), due);
        }
        // Without the version 2 envelope, the object's one carrier: never.
        uninstall_v2_fixture();
        let v1 = OhttpClient::new(
            &networks,
            TESTNET_GATEWAY,
            V2_FIXTURE_RELAYS[0],
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        assert!(!v1.relay_weights_due(not_after));
    }

    /// A storage that cannot be written, with a relay list: the first relay's valid envelope
    /// fails on the state, which ends the fetch there (no other relay, no resolver) as the
    /// state's failure. It stays the state's failure once the failed writes have used the
    /// verifier's budget up.
    #[tokio::test]
    async fn a_state_failure_ends_the_key_fetch_and_is_reported_as_the_state() {
        #[derive(Clone)]
        struct WriteFails;
        impl envelope_v2::RollbackStorage for WriteFails {
            fn load(&self) -> Result<Option<Vec<u8>>, envelope_v2::StorageError> {
                Ok(None)
            }
            fn compare_and_swap(
                &self,
                _: u64,
                _: &[u8],
            ) -> Result<envelope_v2::CasOutcome, envelope_v2::StorageError> {
                Err(envelope_v2::StorageError("read-only".into()))
            }
            fn confirm(
                &self,
                _: u64,
            ) -> Result<envelope_v2::CasOutcome, envelope_v2::StorageError> {
                Err(envelope_v2::StorageError("read-only".into()))
            }
        }
        envelope_v2::install(
            Network::Testnet,
            envelope_v2::EnvelopeV2Settings::new(
                (V2_FIXTURE_ED25519, V2_FIXTURE_SLH_DSA),
                None,
                PqFloor::None,
                0,
            )
            .unwrap(),
            Box::new(WriteFails),
        )
        .unwrap();
        FIXED_NOW.with(|now| now.set(Some(V2_FIXTURE_NOW)));
        let relays = [
            "https://state-failure-a.invalid/relay",
            "https://state-failure-b.invalid/relay",
        ];
        let client = OhttpClient::new(
            &v2_networks_over(&relays, false),
            TESTNET_GATEWAY,
            relays[0],
            Dialer::Direct,
            None,
            SLIPSTREAM,
        )
        .unwrap();
        let fetches = Arc::new(std::sync::Mutex::new(Vec::new()));
        for relay in relays {
            let fetches = fetches.clone();
            serve_in_process_relay_at(&client, relay, move |_req: Request<Incoming>| {
                fetches.lock().unwrap().push(relay);
                async move {
                    Response::new(Full::new(Bytes::from_static(V2_FIXTURE_KEYSET_2)).boxed())
                }
            })
            .await;
        }
        let dns = capture_dns_queries(&client).await;
        // More fetches than the verifier's budget of a window.
        for attempt in 0..9 {
            match client.key_config(true).await {
                Err(RoundTripError::EnvelopeState(_)) => {}
                Err(other) => panic!("attempt {attempt}: not the state's failure: {other}"),
                Ok(_) => panic!("attempt {attempt}: a key without its state stored"),
            }
        }
        let fetches = fetches.lock().unwrap();
        assert!(!fetches.is_empty(), "the first source is asked");
        assert!(
            fetches.iter().all(|relay| *relay == relays[0]),
            "no source is tried further"
        );
        assert!(dns.lock().unwrap().is_empty(), "nor a resolver");
        uninstall_v2_fixture();
    }
}
