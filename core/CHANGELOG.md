# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Future releases are
indicated by the `PLANNED` status in order to make it possible to correctly
represent the transitive `semver` implications of changes within the enclosing
workspace.

## [Unreleased]

## [0.11.0] - 2026-12-28

### Changed

- **Breaking for relay operators.** The OHTTP client's TLS connections to its relays (relay
  requests and key configuration fetches, which go to the relay's origin) are post-quantum
  only: TLS 1.3 with the hybrid key exchange X25519MLKEM768 as the only group offered, with no
  classical fallback and no setting to turn it off. A relay must accept X25519MLKEM768 on TLS
  1.3; one that does not is refused before anything is sent. To check a relay, complete a
  TLS 1.3 handshake offering that group alone, for example with OpenSSL 3.5 or later:
  `openssl s_client -connect <relay host>:443 -servername <relay host> -tls1_3 -groups
  X25519MLKEM768`, which must connect and report the group as the negotiated key exchange.
  - A refusal by alert (handshake failure, protocol version or insufficient security) or by
    the client finding no common version or group in the server's answer is a transport
    failure, exactly like a reset connection: the relay is reported failed and held out of the
    next choices, a request drawn to it moves to another relay of the list, and health records
    `TransportUnavailable` (outage evidence). Such a refusal comes before the handshake is
    authenticated, so it is never taken as a configuration fault; its message (`tls relay:
    ...`) only adds the requirement as a possible cause.
  - A relay connection that completes on anything but TLS 1.3 with X25519MLKEM768 is refused
    after the handshake, in release builds too (a configuration error; the relay
    configuration offers nothing else, so this does not happen with it).
  - A build whose rustls provider has no X25519MLKEM768 (a FIPS build of rustls, for one) gets
    a client whose relay connections fail with "relay TLS requires the key exchange
    X25519MLKEM768, not available in this build"; its DNS fallback still works.
  - Each connection takes its TLS configuration by the kind of peer it goes to (relay or
    DNS-over-HTTPS resolver), never by matching the host, and the two kinds never share a pooled
    connection. The client opens no connection to a gateway: a gateway is reached only through
    a relay.
  - Cipher suites, ALPN, trust anchors, hostname checks and the disabled resumption are
    unchanged. Every other TLS connection is unchanged: the OHTTP client's DNS-over-HTTPS
    queries and lightwalletd gRPC (direct and over Tor) offer X25519MLKEM768 first with the
    classical fallback, and the process-wide default provider
    (`install_default_crypto_provider`, used by Arti for its TLS to Tor relays) is not changed.
- **Breaking:** `zodl-ohttp-client` is updated to 3.0.0 (same features), on `ed25519-dalek` 3
  (was 2). The re-exported `ohttp` types (`OhttpConfig`, `OhttpNetworks` and the others) and the
  `ohttp::envelope_v2` types (`EnvelopeV2Verifier` among them) are now the 3.0 types, so
  `EngineConfig::new`, `envelope_v2::install_verifier` and the other functions that take them
  need values built with `zodl-ohttp-client` 3.0.0 (or through these re-exports). Callers that
  use `zodl-ohttp-client` 2.x must move to 3.0.0 with this release. A signing or relay weights
  key that is a non-canonical encoding or has a small-order component is now refused where the
  configuration is built (`ConfigError`, `RelayWeightsKeyError`); an honestly generated key is
  never either. Envelope verification and the wire format are unchanged. The client crate's own
  HTTP client, whose relay TLS 3.0.0 makes hybrid only, is not compiled into Slipstream.

### Fixed

- Deferred enhancement: a transaction that a run after the pass fetches and that pays the
  wallet a legacy transparent output with an unknown spend status (no spend recorded, not a
  single-use address) is no longer stored as it arrives. The run first checks each address it
  pays, with the spend search the wallet would issue for that output once stored, and stores it
  with the reply, which holds it and the transactions spending its outputs. Before, its output,
  locked but counted in the total balance, showed until the spend search of a later round found
  its spend: after a restore with Tor on, the balance could read too high for a while after the
  sync was reported complete. An output that another transaction of the round spends needs no
  check. A transaction whose check fails, or that the reply does not hold, is stored after the
  round's checks, also when the round ends with an error, and its outputs are locked as
  before.
  Not covered: a transaction paying several wallet addresses is stored with the first reply
  that holds it, so its output at another address counts until that address's reply is stored
  in the same round, and a transaction of a reply that pays another wallet address is stored
  as before. Runs of the sync pass are unchanged.

## [0.10.0] - 2026-12-24

### Added

- Broadcast guard: `Progress::broadcast_guard()` and `SlipstreamHandle::broadcast_guard()`
  (async) return a `BroadcastGuard`; `SlipstreamHandle::broadcast_guard_waiter()` returns a
  `BroadcastGuardWaiter` for hosts that cannot await. With Tor on, the deferred enhancement
  fetches the wallet's own transactions by txid after the session has reported the pass
  complete, so a broadcast refused only while the state is `Syncing` can go out while those
  fetches run, and the server can link the new transaction to the wallet's history by their
  timing. Before a migration transfer, or any other broadcast, take a guard and keep it until
  the broadcast has returned; drop it afterwards. The guard guarantees:
  - Taking it waits until the deferred enhancement run in progress has ended. A run stops at
    its next safe point, after the slice in flight (at most 256 transactions) or the tip probe
    after it, and leaves the rest queued.
  - While any guard is held, no deferred enhancement run starts: a pass that would start one
    leaves the work queued. Sync passes, stops and shutdown are never held back by a guard.
  - After the last guard is dropped, the queued work resumes, no sooner than
    `broadcast::DEFERRED_RESUME_DELAY` (5 s) after the release. Guards are counted.
  - With Tor off nothing is deferred: the guard is ready at once and changes nothing.

  Take the guard first, then check the state: a pass may have started while the guard was
  being taken, since the guard does not hold passes back. A host that refuses a migration
  broadcast while the state is `Syncing` makes that check once the guard is ready, and drops
  the guard when it refuses.

  The C and JNI wrappers call `SlipstreamHandle::broadcast_guard_waiter()`, which returns at
  once with the guard counted, then `BroadcastGuardWaiter::wait()` on a host thread (never on a
  task of the handle's runtime), and keep the guard until the broadcast has returned, for
  example boxed behind an opaque pointer that a release call frees. Neither the wait nor the
  release needs the handle, so they do not go through the wrapper's one-call-at-a-time handle
  queue, and a stop or a snapshot is not held up by the wait. A stop ends the wait. Dropping
  the waiter before it is ready releases the guard.

- `EngineConfig::spend_search_range` (`SpendSearchRange::FollowTor` by default: through the
  tip with Tor on, window by window with Tor off; `ThroughTip` and `Windows` set it whatever Tor
  is) and `EngineConfig::wide_spend_search_enabled`. When it is on, the search for the spend of
  a transparent output asks for the address's history from the start of the wallet's request
  through the chain tip in one `GetTaddressTxids`, and records the address as checked through
  the tip, instead of one request per window of the default expiry delta (41 blocks).
  - A reply of more than 10,000 transactions or 32 MiB is dropped, and the first part of the
    range is asked for instead (up to the highest block received, else half), until a reply
    fits. The wallet records that part as checked and its next request goes on from there, so
    nothing is remembered about the address and a later pass does not ask the oversized range
    again.
  - After a wide request that was sent and failed, the address is asked window by window for
    the rest of the sync pass. A connection that did not open does not count.
- `EngineConfig::TOR_ISOLATED_CONNECT_TIMEOUT` (10 s): the per-attempt timeout of the Tor
  connect of an isolated enhancement request (a transaction fetch or an address history request)
  to an OHTTP gateway. The other OHTTP-over-Tor connects keep 30 s per attempt.
- `enhance::EnhanceStats`: counters of the transaction fetches and the address history requests
  (requests, duplicates, fetches, retries, failures, distinct addresses, connections opened and
  reused) with `enhance::Latency` (`count`, `total`, `shortest`, `longest`, `mean`; its fields
  are private) of the transaction fetches,
  the address connects and the address fetches, and `EnhanceStats::merge`.
  `grpc::net_stats::Totals`: `tor_connect_attempts`, `tor_connect_timeouts`,
  `tor_connect_failures` and `rpc_timeouts`. The pass summary logs them (`enhance requests`, and
  the new fields of `pass network split`), and every enhancement run logs its own at debug level
  (`enhancement run`). The lines carry counts and durations only.

- Transaction fetch pool. `EngineConfig::tor_tx_fetch_circuits` (`TxFetchCircuits::Pool(4)` by
  default, 1 to 16): with Tor on and an OHTTP gateway, the transaction fetches of enhancement
  (`GetTransaction`, for a transaction's details or its status) share a pool of that many
  isolated connections. Each has a circuit of its own and keeps its OHTTP client and channel; a
  fetch goes over one picked at random, and a connection is replaced after a failed fetch or
  after 10 minutes. Address history requests never use the pool. `TxFetchCircuits::PerFetch`
  gives every fetch a circuit of its own, as before; a server reached directly over Tor always
  gets that. `EngineConfig::enhance_fetch_concurrency` (default 8, 1 to 16) sets how many
  fetches are in flight at once.
- Deferred enhancement. `EngineConfig::defer_display_enhancement`
  (`DeferDisplayEnhancement::FollowTor` by default: on with Tor on, off with Tor off; `Always`
  and `Never` set it whatever Tor is) and `EngineConfig::defer_display_enhancement_enabled`.
  When it is on, the enhancement runs of a pass leave the `Enhancement` requests queued, so the
  pass ends when the scan does, and the session fetches them after it has reported the pass
  complete (`engine::enhance_deferred`), in slices:
  - A slice fetches the details of 256 transactions at most, over all its rounds; its later
    rounds serve what those made the wallet ask for (the spend searches of the outputs they
    stored), so that search runs in the same slice.
  - After a slice the session looks for a new block. With one, it probes the tip at once and
    runs the catch-up pass before the next slice.
  - A slice ends with the failure once 4 transaction fetches in a row have failed all their
    retries. When the server could not be reached, the session counts it like a failed
    catch-up pass (`Idle`, then `Error(3)`).
  - A slice that stores no transaction and leaves the queue as long as it was ends the run
    until the next probe; a status answer does not count as progress.

  They are deferred only while the wallet holds no transparent output that a mined
  transaction has not spent (`WalletSession::has_unspent_transparent_outputs`): with one, a
  transaction's details can record its spend, and are fetched during the pass as before.
  `GetStatus` requests and address history requests are never deferred.
  `Progress::deferred_enhancements` is the number of requests still queued and
  `Progress::deferred_enhancing` whether they are being fetched.
- `enhance::EnhanceStats`: `txid_pool_hits`, `txid_pool_connects`, `enhancements_deferred` and
  `enhancements_pending`, in the `enhance requests` line of the pass summary. The session logs
  `deferred enhancement` when the fetches after a pass end: slices, transactions, pool use,
  the time they took, and the time to the end of the scan against the time to the end of the
  enhancement.

- The deferral of enhancement is decided by transaction, not by wallet. While the wallet holds
  transparent outputs that no mined transaction spends, the details of a transaction are
  deferred when it is mined at or below the height through which every one of those outputs is
  known unspent (the lowest height the server last showed one unspent at, or the block before
  its own for one never checked): it cannot spend any of them. A transaction mined later, or
  not known as mined, is fetched during the pass as before. So is the transaction that created
  one of those outputs, while the wallet has neither its data nor its position in its block
  and it has fewer than 100 confirmations: only its data tells the wallet whether the output is
  a coinbase output, which cannot be spent before that. With no such output everything is
  deferred, as before.
- Outputs under verification. A transparent output of a transaction that a run after the pass
  stores, with an unknown spend status, is locked (`OutputLockStore::lock_outputs`, under an
  owner of the engine's, for 100 blocks, not renewed), so the wallet leaves it out of input
  selection and reports it as locked, not spendable. It is released at the end of the run that
  finds a spend of it or sees it checked at or after the chain tip it was locked at; a lock
  that no check releases runs out after its 100 blocks. Outputs of transactions the run did not
  store itself (the host writes to the same wallet) and outputs at single-use addresses, which
  no check of the engine covers, are not locked.
  `EnhanceStats::outputs_locked`, `outputs_released` and `outputs_unverified` count them.
- Tor start. `connector::tor_state_dirs`: the Tor client keeps its state and its cache under
  the directory the host passes and nowhere else, and a start is `TorStateAtStart::Warm` when
  an earlier run left something in the cache directory. `TorConn::start_stats`
  (`TorStartStats`, read through its methods): what the start found, the bootstrap time, the
  time to the first connection and the connections opened ahead. The session logs `tor client ready`, `tor connections
  opened ahead` and `tor start summary`.
- `EngineConfig::tor_prewarm` (default `true`): with Tor on, the session opens in the
  background, as soon as the Tor client is up, the connections of the transaction fetch pool
  and one for a block download worker, which the first worker that connects takes. Each is
  used as the one its user would have opened.

- Block download over Tor. `EngineConfig::tor_fetch_streams` (default 4, as `fetch_streams`):
  the download workers with Tor on, each on a circuit of its own; a device with a derated
  memory budget keeps `fetch_streams`, and a boost adds no stream beyond 6. More streams are
  not the default because the streams of a fetch were measured to share one bound: six
  delivered what four did. `EngineConfig::tor_chunk_blocks` (default `None`: unchanged) caps
  the span of one request over Tor.
- Stream health (`fetch::StreamHealth`, `EngineConfig::tor_fetch_health`, default on with
  Tor). The fetch watches every worker's stream once a second. A stream that delivers nothing
  past an adaptive deadline (5 to 20 s, from what the other streams deliver; 10 to 45 s for a
  request whose answer has not begun) is cut. With `EngineConfig::tor_fetch_cut_slow` (default
  off) so is one under 30 % of the median rate for two 10 s windows in a row; it is off
  because a stream that is slow beside the others competes for the bound they share, and a
  fresh circuit gets it no more. The worker hands on what it received and requests the rest of
  its plan chunk from the next height on a fresh connection (over Tor, a fresh circuit): no
  block is fetched twice or skipped, and the release order is unchanged. At most 6 streams
  are cut in a minute. A cut for silence is recorded in the transport health as the timeout
  it comes before, and the relay that carried the stream is reported as failed, as after the
  idle timeout. After 3 cuts in a row that brought a worker nothing, its request is left to
  the request and idle timeouts, so a server that stops answering still fails the fetch. A transaction fetch pool connection whose fetches stay slow (two in a
  row over four times the pool's median and over 3 s) is replaced, at most 6 a minute.
- `fetch::FetchStats::health` (`FetchHealth`: stalls, re-dispatched, rotated, capped,
  failures) and `FetchStats::workers` (`WorkerRate`: blocks, bytes and time waited on the
  network per worker), summed over a pass in `SyncReport::fetch`;
  `EnhanceStats::txid_pool_rotations`; `FetchPlan::buffer_bound_bytes`. The pass summary logs
  `block download`: each worker's blocks per second, the health counters, and the time the
  scan waited for blocks against the time it spent scanning.

### Changed

- The Tor client is built with congestion control (the `flowctl-cc` feature of `arti-client`,
  Tor proposal 324). It was compiled out, because `arti-client` is used without its default
  features, so every circuit had the fixed flow-control windows of 1000 cells. A circuit to an
  exit that supports it now negotiates it when the consensus asks for it (the default). An
  onion-service circuit keeps the fixed windows: `arti-client` 0.44 does not negotiate it there.
  The bootstrap log line tells whether the build has it, as `congestion_control`.
- Enhancement, address history requests (`GetTaddressTxids`):
  - The requests of one round that are equal (the wallet issues one per output, so several
    outputs of one address with the same unchecked range give equal requests) are fetched once.
  - With Tor on, the requests of one address go over one isolated connection (circuit, OHTTP
    client and channel), which is kept for the address's later requests for up to 10 minutes and
    dropped when a request on it fails. No other address and no other call uses it. Before, each
    request opened a connection of its own. At most 16 are kept.
  - A request that fails with a transport error is retried once on a fresh connection (with
    Tor off, the run's own connection is dropped and another is opened; a run over a client
    the host passed, which cannot open another, gives the address up without the retry). If
    that
    fails too, the address is left for a later run and the run goes on with the other addresses;
    before, the first failure ended the run. A run that gives up 3 addresses ends with the last
    failure. A rate limit still ends the run at once.
- Enhancement, transaction fetches (`GetTransaction`) with Tor on: the connect of each fetch to
  an OHTTP gateway is cut after 10 s per attempt instead of 30 s. Their concurrency (8) and
  their retries (3 per transaction, each on a fresh circuit) are unchanged.
- `enhance::EnhanceStats` has new public fields: code that builds one with a struct literal needs
  `..Default::default()`.

### Fixed

- `EnhanceStats::fetch_wait` (`enhance split` in the pass summary) measured nothing: it now
  measures the wait for the answers of the transaction fetches. The per-range enhancement runs
  now add their `fetch_wait`, `store` and `address` times to the pass summary.

## [0.9.0] - 2026-12-18

### Added

- Post-quantum OHTTP (the version 2 envelope and version 2 relay weights stay off until the host
  turns them on; the hybrid suite and its pool apply whenever a key document offers it):
  - The hybrid HPKE suite MLKEM1024-P384 (`0x0051`) is used whenever the gateway's key document
    offers it (the strongest suite offered, never one below the network's
    `OhttpConfig::pq_floor`); requests are padded for their suite, and every post of one request,
    across its attempts (the freshness retry included), is sealed under the suite of its first
    sealing or not at all.
  - `ohttp::sender_pool`: a per-process pool of prepared HPKE sender contexts per gateway key
    (hybrid suite only; 16 contexts, filled when a key is loaded and after requests use it, never
    on a timer, on low-priority background threads, at most 2 on devices of up to 4 cores and 4
    otherwise, never more than the contexts missing; taken oldest first; dropped unused once 5
    minutes old by the monotonic or the wall clock, when the pool is next used; discarded with
    its fill threads stopped on a key change, a classic key or a refused key; zeroized, never
    persisted; inline sealing when empty), `clear()` for the host (on going to the background:
    empties every pool and stops its fill threads until the next key load or request), and
    `seal_stats()` / `reset_seal_stats()`: counts and durations of the sealings for the
    measurement of a sync burst (no request, host or transaction data); `seal_stats_json()` with
    the debug-only feature `client-trace`, for an SDK's debug FFI.
  - `ohttp::envelope_v2`: the version 2 key-configuration envelope (Ed25519 + SLH-DSA-SHA2-256s)
    with its anti-rollback state in a `RollbackStorage` the host provides
    (`envelope_v2::install(network, EnvelopeV2Settings, storage)`, or
    `envelope_v2::install_verifier` with the host's own verifier, one per process). Without an
    installation a network reads the version 1 envelope exactly as before. With one, its clients
    read the version 2 envelope only, through the relays and then the version 2 DNS manifest and
    parts, verified on a blocking thread. `EnvelopeV2Settings::new` reads keys trimmed in either
    case, names the field of a refused value and refuses a `min_signing_generation` above the
    highest configured signing generation.
  - `SlipstreamError::OhttpState`: the version 2 anti-rollback state could not be read or written
    (an unreadable state, a failing storage); no envelope is used until the host repairs it.
  - Version 2 relay weights (Ed25519 + ML-DSA-87, per-relay exclusion): with the network's
    post-quantum relay weights key on its `OhttpConfig` (`envelope_v2::parse_relay_weights_pq_key`)
    and its state loaded (`envelope_v2::relay_weights_storage_path`, `FileRelayWeightsStorage`),
    the object every accepted version 2 envelope carries sets the relays' shares and exclusions;
    an excluded relay gets no request, probe or key fetch while the object is valid. Without the
    key nothing changes.
  - CLI: the `--ohttp-config` values `pq_floor` (`pq1` only with the version 2 envelope),
    `signing_pubkey_v2_ed25519`, `signing_pubkey_pq`, their `_next` successors,
    `min_signing_generation`, `envelope_v2_state` and `relay_weights_pubkey_pq` (version 2 relay
    weights, state next to `envelope_v2_state`; a key that cannot be used is reported and left
    out); `--ohttp-seal-stats`.

- `tls::install_default_crypto_provider()` installs Slipstream's rustls provider (aws-lc-rs,
  X25519MLKEM768 offered first) as the process-wide default unless a default is installed
  already, and returns `tls::ProcessDefault`: `Slipstream`, or `Other { post_quantum }` for a
  provider installed earlier, which stays in place. Every call returns the same answer; the
  outcome is logged once.

### Changed

- Slipstream now fetches post-quantum transparent history from servers that advertise support
  (lightwallet-protocol `pqTransparentSupport`) and skips (counted) otherwise. librustzcash
  requests that history only from NU8 activation to the chain tip, and none on a network without
  an NU8 height (zcash/librustzcash#3735), so Slipstream neither completes history before NU8
  locally nor skips the history of a custom network (`SlipstreamNetwork::Custom`), whose NU8
  height it does not know: no such request reaches it. A sync pass asks its server for the
  support at most once. The public `enhance::run_enhancement` asks the support
  over the client it is given, and `enhance::run_enhancement_isolated` over that client with Tor
  off and over an isolated Tor connection of its own with Tor on, so that with Tor on nothing goes
  over the client. A post-quantum history request runs to the chain tip, so each fetch asks for its
  first 121 blocks at most, and records that window; the wallet's next request, in the next round
  or pass, continues where the window ended. A post-quantum history reply to a window of more
  than one block that holds more than 12,100 transactions is dropped as soon as the transaction
  past that count arrives, and the first half of the window is asked for instead, again and again until a reply fits. That reply is
  stored and the wallet records the half it covers, so a busy receiver's history advances one
  piece at a time. A window of one block has no transaction count limit. A post-quantum history
  reply fails the enhancement run with `SlipstreamError::MisbehavingServer`, and nothing of it is
  stored, when it holds a transaction larger than 2,000,000 bytes (the consensus maximum block
  size) or more bytes of transactions in all than its blocks can hold (2,000,000 per block, so
  242,000,000 for the 121 blocks of a full window), where each transaction counts for at least 20
  bytes, so a reply to a one-block window is cut off at 100,000 transactions. It fails as soon as
  the transaction past the limit arrives. One sync pass serves up to 500 rounds of post-quantum
  history (about 60,500 blocks) and continues on the next pass.
- Slipstream now refreshes the unspent coins of the post-quantum receivers the wallet watches,
  on servers that support them, as `zcash_client_backend`'s own sync does, except that it never
  asks for coins mined below NU8 activation and asks nothing on a network where NU8 does not
  activate. The server's support is read from the standard `LightdInfo` field
  `pq_transparent_support`, which `zcash_client_backend` now decodes, and a server that does not
  implement `GetLightdInfo` (gRPC status `Unimplemented`) reads as not supporting it; any other
  failed `GetLightdInfo` request fails the call as a transport error. A sync pass asks it at most
  once and its refresh and enhancement share the answer. When the coins stored make the wallet
  watch more receivers, the refresh asks about those in one more round, up to 32 rounds per
  account. `transparent::refresh_utxos` takes the sync pass's `enhance::PqSupportAnswer` and the
  server's `config::Endpoint` after `progress`. A post-quantum answer holding a coin mined below
  the requested height, a coin with a legacy script, post-quantum data of a format other than 0,
  a legacy coin, a coin of a receiver that was not requested, an address other than the
  receiver's lookup address, or a coin with a field out of range (a transaction id, output index,
  value, height, scheme or commitment that cannot be read, `UtxoRefreshFault::MalformedCoin`)
  fails the refresh with the new `SlipstreamError::UtxoRefresh(UtxoRefreshFault)`, and nothing of
  that answer is stored; a refresh that needs a 33rd round fails with
  `UtxoRefreshFault::WatchWindowKeptGrowing`.
  `TransparentStats::pq_coins()` counts the post-quantum coins among `utxos`; its field is
  private, so `TransparentStats` can no longer be built with a struct literal outside the crate.
- `scan::scan_chunks` and `scheduler::run_to_completion` take the sync pass's
  `enhance::PqSupportAnswer`, after `skipped_keys`.
- The wallet facades answer the two new wallet-trait methods for post-quantum spending
  (`get_pq_receiver_for_index` and `register_pq_spending_key`): the sparse facade forwards both to
  the wallet database, and the write-behind facade refuses both, as it does the other calls a scan
  never makes.
- **Breaking (host action):** Slipstream's TLS moves from the ring to the
  aws-lc-rs provider of rustls, and `zcash_client_backend`'s Tor support keeps ring compiled
  in. With both providers in the graph, rustls no longer picks a process-wide default by
  itself, and every `rustls::ClientConfig::builder()` in the host process panics until one is
  installed; Arti and `zcash_client_backend`'s Tor HTTP client take that path. Hosts call
  `tls::install_default_crypto_provider()` once at start-up, before any other TLS use (the
  Swift and Android SDKs in their library-load init), or install a provider of their own.
  Slipstream also calls it when a session starts and first thing in `TorConn::bootstrap`; a
  Tor client handed to `TorConn::from_client` must be created after a default is installed.
  The build compiles aws-lc-sys from C: a C compiler for the target, no CMake or NASM; iOS
  builds must set `IPHONEOS_DEPLOYMENT_TARGET`. aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0 are
  pinned exactly; this is the non-FIPS build.
- The OHTTP client (relay requests, key configuration fetches, DNS-over-HTTPS) and lightwalletd
  gRPC over TLS (direct and over Tor) offer the hybrid post-quantum key exchange X25519MLKEM768,
  whatever the process-wide default provider is: they pass Slipstream's provider explicitly, and
  gRPC TLS now runs in Slipstream's connector instead of tonic's `ClientTlsConfig`. TLS 1.3
  handshakes offer X25519MLKEM768 first with an X25519 share alongside, so a server without it
  completes in one round trip on X25519; TLS 1.2 is unchanged. Trust anchors, hostname checks
  and the verification policy are unchanged; the cryptographic backend under them changes. The
  post-quantum key exchange protects the TLS connection only: the OHTTP (HPKE) encapsulation
  and certificate signatures stay classical. Arti's TLS to Tor relays uses the process-wide
  default, so it offers X25519MLKEM768 only when Slipstream's provider is the default, which
  also changes that ClientHello.
- `zodl-ohttp-client` is updated to 2.7.0 (with the features `unstable-anti-rollback` and
  `unstable-relay-weights-v2`): the hybrid suite, the version 2 envelope (policy versions 1 and 2)
  and version 2 relay weights.
- Direct TLS gRPC connects with hyper-util's `HttpConnector`, as tonic's own connector did: the
  addresses of a host are tried with IPv6 and IPv4 raced (happy eyeballs), so a host whose IPv6
  address does not answer is reached over IPv4.
- Builds against the librustzcash crates published on crates.io: `zcash_client_backend 0.26.0` and
  `zcash_client_sqlite 0.24.0`, with the point releases of the lower crates they bring
  (`zcash_keys 0.18.1`, `zcash_primitives 0.32.1`, `zcash_protocol 0.12.1`,
  `zcash_transparent 0.13.1`, `zcash_address 0.15.1`), `pczt 0.11.0`, `zip321 0.11` and
  `zcash_pool_migration 0.3.0`. The generation brings the spendability redesign, the NU8 wallet
  rules, the post-quantum P2SH receivers (ZIP 273), the NU8 Sapling rules (ZIP 219) and Arti 0.44,
  together with the released `orchard 0.17.0`, `sapling-crypto 0.10.0` and `zcash_script 0.7.1`.
  The sparse persistence lane follows upstream's `put_blocks` checkpoint planning and anchor
  retention, so it writes the note commitment tree checkpoints that upstream's `put_blocks` writes.
- The sparse persistence facade forwards the transaction expiry that
  `reserve_next_n_ephemeral_addresses` now takes (ZIP 333 address windows; zcash/librustzcash#3578),
  so librustzcash releases an ephemeral address reservation whose transaction expired unmined.
- The sparse persistence facade forwards `pq_p2sh_receiver_request` and `store_pq_p2sh_receivers`,
  which librustzcash now requires of `WalletRead` and `WalletWrite` (ZIP 333 post-quantum receivers;
  zcash/librustzcash#3586), to the wallet db. The write-behind facade refuses both, as it does the
  other operations that reach the wallet db outside a scan.
- The sparse persistence facade forwards `get_pq_spending_key_origins`, which librustzcash now
  requires of `WalletRead`, to the wallet db; the write-behind facade refuses it.
- The sparse persistence facade forwards the `SpendPurpose` that `get_received_outputs` now
  takes (received-output confirmations per spend purpose; zcash/librustzcash#3744) to the wallet
  db; the write-behind facade still refuses the call.
- The persistence facades follow librustzcash's `TransparentReceiver`, which replaces the plain
  transparent address in the wallet APIs (`get_transparent_receivers`,
  `get_transparent_receiver_accounts`, `get_transparent_address_metadata`, `schedule_next_check`,
  `mark_transparent_addresses_exposed`) and carries post-quantum P2SH receivers as well.
  `refresh_utxos` asks lightwalletd for the UTXOs of the P2PKH and P2SH receivers only;
  upstream's `sync` now also asks for those of the post-quantum receivers. Enhancement serves a
  post-quantum receiver's history requests as described above.
- UTXOs that `refresh_utxos` stores through `put_received_transparent_utxo` are now queued by
  librustzcash for enhancement and spend detection (zcash/librustzcash#3227). Upgrading an existing
  wallet database runs a one-time backfill of that queue.
- Queued `ScanPriority::Anchor` work (#2333: the unscanned part of the chain-tip pruning window)
  counts as pending tip work. At the start of a pass, `Progress::spendable()` is not set while an
  `Anchor` range is queued. It is set when an `Anchor` range finishes scanning, as for `ChainTip`.
- A block-hash mismatch between a scanned batch and the blocks the wallet holds is now a
  continuity error, and so is a note commitment tree conflict while a batch is persisted. Before,
  both were `SlipstreamError::Wallet`. `scheduler::run_to_completion` recovers from it as from a
  reorg: it truncates to 10 blocks below the error height and rescans. After five back-to-back
  recoveries it returns `SlipstreamError::ScanContinuity`.
- `EngineConfig::anchor_retention` set to `None` (the default) now applies the wallet's own
  anchor-retention policy (`WalletDb::anchor_retention`), as upstream's `put_blocks` does. Before,
  `None` turned retention off.
- **Breaking:** `census::BenchSummary` drops `persist_frontier_s` and `persist_ensure_s`, and
  `persist::lane_stats::Totals` drops `frontier_ms` and `ensure_ms`. The lane no longer has those
  stages.

## [0.8.0] - 2026-12-04

### Added

- `SlipstreamError::WalletBusy(error::WalletBusy)`: a wallet database operation failed because
  another connection to the same database held SQLite's lock (`SQLITE_BUSY`, extended codes such
  as `SQLITE_BUSY_SNAPSHOT` included, or `SQLITE_LOCKED`). It is told from the typed `rusqlite`
  error, never from message text, and displays exactly as `SlipstreamError::Wallet` does
  (`wallet db: <operation>: database is locked`). `error::WalletBusy::lock()` returns which lock
  it was, as `error::SqliteLock` (`Busy` or `Locked`, the primary result code).
  `SlipstreamError::wallet(context, &err)` builds `WalletBusy` or `Wallet` from a typed wallet
  error. `is_transient()` and `counts_as_unreachable()` are unchanged: a busy wallet is neither a
  transport failure nor a sign the server is unreachable.
- `events::Progress::note_tx_set_signature` folds a tx-set signature into `tx_set_version`:
  it bumps the version when the signature differs from the last one noted on the handle.

### Changed

- **Breaking:** `wallet_session::WalletSession::tx_set_signature` returns
  `(u64, u64, u64, u64)` (was `(u64, u64)`): the transaction count and the unreconciled
  count are followed by the count of mined transactions and the sum of their mined heights.
- `zodl-ohttp-client` is updated to 2.6.0 (relay weights from 2.5.0; 2.6.0 refuses a relay weights
  key of the other network as `ConfigError::RelayWeightsKeyShared`, naming `relay_weights_pubkey`;
  no breaking change). A caller whose
  `OhttpConfig` carries a relay weights key (`OhttpConfig::with_relay_weights_key`) gets the
  signed relay weights block of the gateway's key-configuration envelope applied: envelopes are
  checked with `verify_signed_config(&networks, ...)`, so a valid block is taken, and every relay
  draw follows its weights while it is valid. Without a key nothing changes. `RelayWeights`,
  `RelayWeightsKeyError` and `RelayWeightsStatus` are re-exported from `ohttp`. The CLI's
  `--ohttp-config` file takes an optional `relay_weights_pubkey` per network.
- `zodl-ohttp-client` is updated to 2.4.0 (see its changelog, sections "2.2.0" to "2.4.0",
  among them the one probe at a time after a relay's hold ends). A network's
  relay URL may now be a relay list (`https://relay-a.example/relay,https://relay-b.example/relay`),
  and the OHTTP transport uses it:
  - `ohttp::relay_for` and the caches, client identities and health routes stay on the first
    relay listed, always the same. The signed key configuration is fetched through it first,
    then through the other relays in list order (each but the last bounded to 10 s, 20 s over
    Tor), then from DNS.
  - Each relay POST goes to a relay drawn for it (`OhttpNetworks::choose_relay_for_where`, which
    returns the relay with its `RelayProbe`; a request that moves before anything was sent
    takes the selector's new choice and its probe), and its outcome is reported to the crate's
    `RelaySelector`: a transport failure, a failing outer
    status or an answer that does not open holds that relay out of the next draws; a sealed
    answer that opened ends its hold.
  - A request moves to another relay of the list only when nothing of it was sent (the relay
    cannot be reached, or its `Retry-After` pause runs), at most once, sealed afresh. It is
    never sent again after an outer status or after a failure once it may have been sent.
  - The relay of each POST is drawn among the relays this client may send to
    (`choose_relay_for_where`, the criterion being the client's own pause of each relay, kept
    apart over Tor and outside it): a relay paused for this client is never drawn and never
    takes the probe after its hold. When no relay can take the request now, it fails locally,
    nothing sent. The `RelayProbe` each choice gives goes with that request to its report (the
    `*_of_probe` forms and `note_answered_of`), so that a late report never ends a newer
    probe; a request that moves before anything was sent takes the probe of its new choice.
  - An outer `400`, `409`, `413`, `415`, `422` or `426` through a relay of a list is reported as
    answered (it ends that relay's probe, neither a success nor a failure); the request is still
    refused and never sent again.
  - With a relay list, a `429` answered to a key-configuration fetch pauses that relay but does
    not settle the request's transport health while another key source remains: the outcome
    published is the request's own (a success through another relay, or the rate limit once
    every source has refused).
  - With one relay, nothing changes but the next point.
- An outer `400`/`422` is no longer answered by fetching the key configuration and sending the
  request again: the kept key configuration is dropped, the request fails, and the next request
  fetches the configuration afresh. An outer status, which anything between the client and the
  gateway can write, does not prove that the request did not run, and a `WRITE` must not run
  twice. After a key rotation, the requests already sealed to the old key fail once.
- OHTTP errors and log lines no longer repeat text written by the relay. The error of a
  non-success outer status shows the size of the answer's body (`relay/gateway HTTP 503
  Service Unavailable: <120 bytes>`, nothing after the colon for no body) where it quoted its
  first 160 characters, and the outer `Content-Type` is no longer logged. A caller that
  matched on the quoted text must match on the status.
- The body of a non-success outer answer is read for at most 5 s in all (it was 30 s of silence
  per frame), so that a body that stalls does not delay what the status triggers: the key drop
  after a `400`/`422` and the report of a failing relay.
- With a relay list, the rate limit the transport health reports is the pause of the relay
  that answered `429` or whose pause stopped the request, and the shortest pause when every
  relay is paused (it was always the first relay's).

### Fixed

- A sync pass no longer fails as soon as the host writes to the wallet database from its own
  connection while the pass writes (Linear MOB-1874). Upstream opens DEFERRED transactions that
  read before they write, so a host commit between the two failed the pass at once with
  `SQLITE_BUSY_SNAPSHOT`, which `busy_timeout` does not wait on; the first pass after a start
  then surfaced `SyncState::Error(1)` and revived only after 15 s. Such a pass is now run again
  on the bounded retry ladder a transport failure gets (5 s, then 15 s, three attempts in all)
  for the initial pass, its revivals and every follow catch-up pass. Once those attempts are
  spent, it is handled as before. The state stays `Syncing` through those retries: a busy
  wallet fails before the chain tip refresh while the server is reachable, so it is never
  reported `Idle` (Disconnected), which stays for transport failures.
- `tx_set_version` now moves when a stored transaction is mined, or un-mined by a reorg or
  truncate. Before, scanning the block that mines the wallet's own stored send only set the
  mined height on the existing row, the version stayed put, and a host that re-reads
  transactions only when the version moves kept the row unmined and showed it as expired
  once the tip passed its expiry height. The last signature published is kept for the life
  of the handle and checked at the start of every sync attempt as well as at each range
  boundary, so a change committed by an attempt that ended early (a scan or fetch error, a
  failover, a failed pass, a host or wallet-change stop) is published by the next one.
- A session that cannot reach the server reports `SyncState::Idle` (hosts show
  Disconnected) instead of `Syncing` or `Done` (MOB-2182):
  - Each Tor bootstrap attempt, and each re-bootstrap before a Tor connect, is cut
    after 60 seconds with a transient `Transport` error. The session's bootstrap
    loop reports `Idle` while it retries and `Syncing` once Tor is up; it still never
    falls back to a direct connection.
  - The initial pass reports `Idle` from the first transient failure of an attempt
    that never refreshed the chain tip, and `Syncing` again once an attempt refreshes
    it. An attempt that reached the server keeps `Syncing` through its retry.
  - The follow phase reports `Idle` from two outstanding tip-probe or catch-up
    transport failures until the wallet is back at the server tip; `Error(3)` at five
    is unchanged. While `Idle`, the mempool session is skipped so recovery shows
    within one poll.
  - A started session reports `Syncing` at once, so a restart after a host stop does
    not show the previous `Idle`. `SessionReporter::state()` reads the state. The
    `SyncState` values and the FFI are unchanged.

## [0.7.1] - 2026-12-15

### Changed

- The librustzcash pins in the workspace `[patch.crates-io]` block move to revision `39f34953b88c54302d71ee3a1aae5140a28f3bdd`, which adds the NU8 network upgrade and the ZIP 219 Sapling pool deposit check to the previous revision, so this crate builds against the same librustzcash as the SDK. No release.

## [0.7.0] - 2026-11-26

### Added

- `ohttp::ThirdPartyHostLists`: the third-party hosts each configured gateway carries, as the
  gateway publishes them. It holds one `zodl-ohttp-client` 2.1.0 `ThirdPartyHosts` per configured
  network, each starting from the list the caller compiles in. `hosts(network)` is the list to
  ask (`carried_authority`, `filter_servers`, `report_unknown_authority`, and `begin_refresh` /
  `finish_refresh` / `fail_refresh` for a caller with a transport of its own).
  `refresh(network, dialer)` runs one due refresh over this crate's OHTTP client, through that
  network's relay and gateway, within `ohttp::HOST_LIST_REFRESH_TIMEOUT` (30 s). Nothing
  refreshes by itself, a failed refresh keeps the list held, and a host that is not carried is
  never reached another way. The crate's host-list types are re-exported from `ohttp`.

### Changed

- Migrated to `arti-client 0.44` and `tor-rtcompat 0.44`, and to `zcash_client_backend 0.25.0`
  built on the same Arti. The Arti types in the public API (the client inside `TorConn`, and
  the Tor transport variant in `ohttp`) are now the 0.44 types, so a caller that builds or
  passes them must depend on `arti-client 0.44` too.
- **Behaviour change:** `FfiSlipstreamSnapshot::progress_permille` (and `derive_snapshot`)
  report a catch-up's own progress. When the wallet is not recovering and more than 100 blocks
  are queued, the value starts at 0 and climbs to 1000 over the catch-up, where it used to stay
  at the session floor (1000 for a wallet that was synced when it was last closed). It does not
  regress within one catch-up and continues across passes on the same handle (a resume that
  finds more than 100 new blocks since the stopped pass began starts a new one), but it is no
  longer monotonic for the whole life of the handle: a synced wallet reads 1000 after `open()`
  and drops once the first scheduling round learns the gap. A restore, an import, a catch-up
  of 100 blocks or fewer and `Done` report what they did before. Hosts that assumed the value
  never drops must be updated; see HOSTING.md §5.1.
- MSRV is now 1.91.
- **Breaking:** `zodl-ohttp-client` is updated to 2.1.0 (see its changelog, sections "2.0.0"
  to "2.1.0"). The re-exported `ohttp::{OhttpConfig, OhttpConfigParams, OhttpNetworks,
  ConfigError, ConfigField}` are now the 2.0 types, so `EngineConfig::new` and the other
  functions that take an `OhttpNetworks` need a configuration built with `zodl-ohttp-client`
  2.1.0 or later (or through these re-exports). Callers that build the configuration with
  `zodl-ohttp-client` 1.x must move to 2.1.0 or later with this release.
- OHTTP configurations are checked more strictly by `OhttpConfig::new` and
  `OhttpNetworks::new`. Refused: a relay URL on either network's gateway host; a relay URL
  with non-ASCII text, an encoded `/` or `\`, an empty path segment or a malformed
  percent-escape; and two networks sharing one relay under different spellings (relay URLs
  are compared by canonical host, port and path, the path ignoring ASCII case). A gateway
  host written as a numeric IPv4 alias (`0xc0000201`) is read as the address it names, and a
  relay on an IPv6 literal embedding an IPv4 address (IPv4-mapped, IPv4-compatible or NAT64
  `64:ff9b::/96`) as on that address: a relay on a gateway's address in any of these
  spellings is refused, and so are two networks whose gateway hosts, or whose relays, are
  spellings of one address. Such a gateway host is still accepted on its own. Requests go to
  the canonical form of the relay URL (`OhttpConfig::relay_url()`: one trailing `/` removed,
  host in lower case, no `:443`, dot segments resolved).
- Every request to an OHTTP relay (the encapsulated post and the key-configuration fetch)
  and every DNS-over-HTTPS key fetch also sends `Accept-Language: en`, the set of fixed
  headers all Zodl clients send. Encapsulated request headers are unchanged.
- Key-configuration errors (from the signed envelope and the DNS-over-HTTPS answer) no longer
  quote what the relay or resolver sent: a network mismatch reads `signed for another network,
  not <expected network>`, without the envelope's network or key id. Callers that match on
  these messages must be updated.

### Fixed

- Tor connections no longer fail outright while the Tor consensus omits its
  `bandwidth-weights` line. With Arti 0.43 every guard then had zero weight and no circuit
  could be built; Arti 0.44 picks guards at random in that case.

## [0.6.0] - 2026-11-13

### Fixed

- Every request to an OHTTP relay (the encapsulated post and the key-configuration
  fetch) sends `User-Agent: zodl-ohttp/1`, the value all Zodl clients send, instead of
  `zodl-slipstream-ohttp/0.1`. The relays see the client address, so a client-specific
  `User-Agent` let them tell the users of one Zodl client from another. DNS-over-HTTPS
  key fetches carry the same value. Encapsulated request headers and public interfaces
  are unchanged.

## [0.5.0] - 2026-11-10

### Fixed

- Direct OHTTP dialing races IPv6 and IPv4 candidates with at most two concurrent
  connections and one 15-second DNS-and-connect budget. Cancellation and successful
  connection selection drop losing attempts; Tor routing is unchanged. Its connection
  failures report only the error kind (for example `connection failed: connection
  refused`), never host or address text.

- Fresh OHTTP TLS connections always perform full handshakes, preventing session
  resumption from linking rotated connections or isolated Tor circuits. Certificate
  and hostname verification remain enabled.

- OHTTP bridge outcomes retain policy, rate-limit and size classifications for bare
  gRPC clients and streams consumed after call scopes end. Connection-owned typed
  provenance prevents remote metadata or replayed error text from supplying these
  classifications, without a secret-bearing wire header.

- Follow-loop endpoint-unreachable escalation counts only transport failures. Local
  configuration, wallet, scan and stop errors, wire-collapse failover, and HTTP
  policy, rate-limit and size outcomes do not trigger server switching.

- OHTTP DNS fallback rate limits stay local to the responding resolver, allowing the
  next resolver to recover without pausing relay traffic or replacing relay health.

- OHTTP gRPC and extension requests ASCII-lowercase their encoded BHTTP authority.
  Authority ports, paths, query strings, bodies and existing header policies are
  preserved. Stored configuration spelling and public interfaces are unchanged.

- OHTTP decoding rejects individual plaintext response chunks above 64 KiB and authenticated
  empty non-final chunks. Gateways must use chunks of at most 64 KiB; larger total responses
  remain supported when split into valid chunks. Public function signatures are unchanged.
- Bounded Tor startup waits for traffic readiness before publishing a fresh
  connection, within the original admission/bootstrap/retry deadline. Legacy
  unbounded startup behavior is unchanged. No caller changes are needed.
- `transport_health::HealthSnapshot` preserves newer-start ordinary route success
  beside diagnostic evidence, even when an older request finishes later. Original
  failure ordering and request metadata remain intact. No caller changes are needed.
- Unsupported OHTTP success-status rejections retain their typed health outcome
  when the response body idles or fails to read, while accepted responses with
  failed bodies still report transport unavailability. Public errors, body limits
  and timeout/retry behavior remain unchanged.
- Known OHTTP policy, configuration, size and rate-limit outcomes survive an
  error body that outlasts a caller deadline. Native handlers and their exact
  deadline owners share one request's evidence; concurrent calls remain independent.

### Added
- `grpc::LwdTransport`, the service behind `LwdClient`. It strips OHTTP outcome markers on every
  channel and attaches typed policy, rate-limit and size outcomes only for Slipstream's local
  OHTTP bridge.
- Opt-in `run_session_with_tor_startup` retains typed, generation-scoped Tor
  readiness and failure status. A host-supplied monotonic deadline bounds pass
  admission, bootstrap and retry backoff together; cancellation or dropping an
  unfinished session interrupts startup without entering the request loop or
  falling back to direct. Existing session callers retain their retry policy.
- Native OHTTP traffic now publishes typed health evidence before sync retry
  backoff, including key-configuration fallback, authenticated backend responses,
  streamed body failures and cancellation. Route success remains separate from
  backend failure. Rate-limit evidence retains the relay's actual pause deadline;
  policy, configuration, crypto and size rejections do not imply a relay outage.
  Exact endpoint and Tor scopes also report unary, block-stream and Tor setup
  deadlines at their owning boundaries, without changing request replay or retry
  policy. Cached warm-up alone supplies no usable-network evidence.
- `transport_health` provides retained, typed OHTTP request observations and
  coalesced subscriptions. Success and failure evidence keep their original
  monotonic times, late subscribers receive bounded historical replay, and
  closing a subscription fences callbacks and late request completions from
  its replacement. Notification consumers cannot block transport reporting.
- `ohttp` module: an OHTTP (RFC 9458) connector for lightwalletd gateways. An
  endpoint whose host has a relay (`ohttp::relay_for`) is never dialled
  directly: every RPC is sealed to the gateway's signed key configuration and
  posted to the relay, over Chunked OHTTP (draft-ietf-ohai-chunked-ohttp-08,
  `message/ohttp-chunked-req` / `message/ohttp-chunked-res`), so the gateway
  can stream `GetBlockRange` responses as blocks arrive. The protocol core is
  the shared `zodl-ohttp-client` crate.
- `ohttp::http_round_trip` and `ohttp::http_round_trip_with_dispatch` send a
  plain HTTP request to a service behind the gateway through the relay, with
  `ohttp::Dialer` choosing a direct or Tor leg to the relay.
  `http_round_trip_with_dispatch` takes a `max_response_bytes` ceiling and stops
  reading an answer past it (`ohttp::HttpRoundTripError::ResponseTooLarge`). Its
  hook runs right before the sealed request is written to the relay connection,
  so a relay pause, an unreachable relay and a connection that is not ready
  leave it uncalled.
- `ohttp::HttpRoundTripError`, the error of
  `ohttp::http_round_trip_with_dispatch`: `ResponseTooLarge` when the answer is
  past the ceiling, `Failed` for any other failure.
- `ohttp::set_default_client_trace_prefix` sets an optional
  `X-Client-Trace-Id` prefix for end-to-end debug tracing. Gating it to debug
  builds is the caller's job.
- `connector::TorConn::from_client`, `TorConn::client`,
  `TorConn::connect_isolated` and `connector::bulk_chunk_blocks`.
- `SlipstreamError::EndpointUnreachable` is declared but not constructed by the
  engine. The follow loop reports unreachable endpoints directly through
  `SyncState::Error(3)` and event tag 4/value 3.
- `SlipstreamError::{RateLimited, RequestTooLarge}` and
  `SlipstreamError::counts_as_unreachable`: an OHTTP relay rate limit (outer
  429, or a request held back while its `Retry-After` pause runs; transient),
  an oversized request (outer 413, or a sealed request over 10 MiB, which is
  not sent) and an inner 403 (`PolicyDenied`) never count towards
  `EndpointUnreachable`.
- `enhance::run_enhancement_isolated`: with Tor on, each `GetTransaction` and
  `GetTaddressTxids` of the enhancement step opens its own isolated circuit;
  `GetAddressUtxos` does too.

### Changed
- **Breaking:** OHTTP configuration is supplied at run time instead of build time, using
  `zodl-ohttp-client` 1.0 from crates.io. Nothing is read from the build environment any more,
  and no endpoint or signing-key default is bundled. `EngineConfig::new` takes an
  `ohttp: OhttpNetworks` argument. These take the configuration as their first argument
  (`&OhttpNetworks`, or `Arc<OhttpNetworks>` where the call keeps it):
  `grpc::{connect, connect_dedicated}`,
  `connector::{connect_via, connect_direct_with_retry, connect_direct_dedicated_with_retry,
  bulk_chunk_blocks, Connector::direct, Connector::with_tor}`,
  `fetch::run_fetch`, `probe::probe_endpoints`, `OhttpConnector::{new, dedicated, with_dialer}`,
  `relay_for`, `http_round_trip`, `http_round_trip_with_dispatch` and
  `anchor::restore_anchor`. `TorConn::connect_isolated` takes it as a parameter, and
  `enhance::run_enhancement_isolated` takes it inside its Tor isolation argument.
  `OhttpConnector::{new, dedicated, with_dialer}` no longer take a `relay_url`: the relay
  comes from the configuration. `relay_for` returns a reference into the configuration
  instead of a `&'static str`. `OhttpConfig`, `OhttpConfigParams`, `OhttpNetworks`,
  `ConfigError` and `ConfigField` are re-exported from `zodl_slipstream::ohttp`. Each
  network has all four values (gateway host, relay URL, keys DNS name, signing key) or
  none, and mainnet and testnet share no value ignoring ASCII case. Gateway identity
  comes from the exact configured DNS host, ignoring letter case. The CLI gains
  `--ohttp-config <file>`.
- OHTTP requests are padded to fixed size buckets by `zodl-ohttp-client` 1.0. A
  `SendTransaction` is padded to 16 KiB, or to 32 KiB and then multiples of 32 KiB when larger.
  Every other request is padded to the next multiple of 4 KiB. The relay and the network see a few
  request sizes only. No API change.
- **Breaking:** `LwdClient` is now `CompactTxStreamerClient<LwdTransport>` instead of
  `CompactTxStreamerClient<Channel>`, so the next release after 0.4.0 needs a minor version
  bump. Connector functions still return `LwdClient`. Manual remote clients use
  `LwdClient::new(channel.into())`, explicit `CompactTxStreamerClient<Channel>` annotations for
  connector results become `LwdClient`, and the old alias's generated `::connect` becomes
  `grpc::connect`. Converting a raw `Channel` always treats it as remote; typed OHTTP outcomes
  require a Slipstream connector-produced client.
- Ordinary stop (backgrounding or shutdown) requests the next block boundary
  before aborting the session. An abort alone cannot interrupt synchronous scanning
  and can leave already-fetched chunks scanning for minutes. Earlier commits remain;
  the interrupted scan call and any write-behind unit not yet submitted are discarded
  and rescanned on resume. Stop is not instantaneous: current computation, queued
  trial decryption and in-flight writes can still take time. Hosts must check the
  stop report before changing the wallet.
- Adaptive fetch boost is on by default: byte-sized plan chunks, fresh connections
  for slow head streams while the scanner waits, and two extra block streams for
  OHTTP gateways when the device memory budget is not derated. Extra streams are
  withdrawn if they do not improve throughput; the ahead-memory budget is unchanged.
- Write-behind persistence groups scan calls into a commit at 20,000 blocks or
  100,000 note commitments. Limits are checked after adding a scan call, so a unit
  can exceed a limit by one call. Larger units amortize transaction and tree costs;
  an unsubmitted unit must be rescanned after a stop or error.
- Engine wallet connections checkpoint the WAL at 10,000 pages and retain at most
  64 MiB after a checkpoint resets the journal. Scan writers use a page-cache bound
  of 64 MiB per connection on desktop/server and 32 MiB on iOS/Android. These settings
  reduce repeated page writes without changing transaction atomicity or durability.
- Dense scan merge combines already-queued chunks of at least 16,000 commitments
  into scan calls up to a 210,000-commitment target, derated to 105,000 below 3 GiB
  physical memory. Fewer scan barriers improve throughput without increasing the
  queue's byte budget. Progress updates follow completed scan calls, so merged calls
  produce less frequent updates; write-behind completion records work after its
  database transaction commits.
- OHTTP relay pauses and key-fetch rate limits remain typed during Tor
  connection warm-up. They return to caller backoff without spending fresh
  circuit retries or falsely marking the endpoint unreachable.
- `ohttp::http_round_trip` and `ohttp::http_round_trip_with_dispatch` take the
  wallet's network (`ohttp::NetworkType`, re-exported from `zcash_protocol`)
  as their second argument and refuse a gateway that serves another network
  before anything is sent.
- `EngineConfig::validate` refuses an OHTTP gateway (endpoint or alternate)
  that serves a network other than the wallet's; the signed key configuration
  is checked against the network of the gateway's exact host name.
- OHTTP: an outer 429's `Retry-After` holds every request through that relay
  until it has run (no sleep inside the call), a 429 without one for 30 s; an
  outer answer that is not a success (a relay or gateway error page) is read
  within a fixed 64 KiB guard and keeps its status whatever ceiling the caller
  set for the answer; an outer 413 and a local size
  refusal are `RESOURCE_EXHAUSTED`; a response that ends before its final chunk
  is `UNAVAILABLE`; an inner status other than 200 or a non-gRPC content type
  is `INTERNAL`; the gRPC status is delivered only once the final chunk has
  opened; the verified key configuration is shared by every connection to the
  same gateway and relay until its `not_after`; `http_round_trip` is bounded
  (100 s overall, 30 s idle body read, 15 s direct dial); a pooled relay
  connection is replaced after 10 minutes with Tor off; a `GetBlockRange` the
  gateway refuses with `INVALID_ARGUMENT` is split into smaller windows.
- `connector::TorConn::bootstrap` takes the client trace prefix as a third
  argument, and `TorConn` wraps an `Arc<arti_client::TorClient>` (same
  `arti-data` / `arti-cache` directory layout as
  `zcash_client_backend::tor::Client`).
- `fetch::run_fetch` takes the session's `Option<TorConn>` as its second
  argument.
- With Tor on, bulk block fetch uses a circuit per connection for every host,
  including the relay leg for an OHTTP gateway. Separate worker circuits avoid
  sharing one circuit's throughput window; bulk never bypasses Tor.
- The follow loop surfaces `SyncState::Error(3)` (event tag 4, value 3) after
  5 transport failures across its tip-probe and catch-up counters, each reset by
  its corresponding successful probe or pass, so a host can switch servers.
  Follow-phase failures previously never surfaced an error.
- Tor transport dependencies use the 0.43 family required by the released NU7 backend.
- OHTTP channels and split block-range attempts contribute to per-pass network counts;
  adaptive prefetch retains a single initial connection for a one-block follow range.

## [0.4.1] - 2026-10-27

### Fixed
- Allow compatible patch releases of librustzcash dependencies.

## [0.4.0] - 2026-10-27

### Added
- `wallet_session::WalletSession::truncate_to_height`: upstream's
  `WalletWrite::truncate_to_height` and the removal of the graft-buffer rows of the blocks
  it removed, in one transaction (`WalletDb::transactionally_with_extension`). It returns
  the height the wallet was truncated to. The scheduler's reorg recovery calls it.
- `grpc::net_stats`: process-wide counts of the lightwalletd channels the engine opens,
  direct and over Tor, and of the RPCs it issues, by kind (`net_stats::totals`,
  `net_stats::Totals::delta_since`).
- `fetch::FetchPlan::worker_count`: the number of workers a fetch of the plan starts.
- `connector::LazyConnection`: a lightwalletd connection opened on first use.
- `grpc::SubtreeRootStart` and `grpc::get_subtree_roots_from`, which request each pool's
  subtree roots from a given index, and `wallet_session::WalletSession::next_subtree_root_start`
  and `WalletSession::put_subtree_roots_at`, which pick those indices for a wallet and store
  the roots at them.
- `wallet_session::WalletSession::has_historic_scan_ranges`, which reports whether the scan
  queue holds a `Historic` range: a restore under way, or the rescan an account import queues.
- `mempool::MEMPOOL_SESSION_IDLE_NU7` and `mempool::mempool_session_idle`, which pick a
  mempool session's idle bound from the network upgrade active at the block after the tip.
- `persist::SparseFacade` and `persist::WriteBehindFacade` implement
  `WalletWrite::set_account_name`, the method `zcash_client_backend` adds to the trait.
  The sparse facade forwards it to the wallet db; the write-behind facade, which holds no
  connection, refuses it like every other write outside `put_blocks`.

### Changed
- Migrated to `zcash_address 0.14.0`, `zcash_client_backend 0.25.0`,
  `zcash_client_sqlite 0.23.0`, `zcash_keys 0.17.0`, `zcash_primitives 0.31.0`,
  `zcash_protocol 0.11.0`, and `zcash_transparent 0.11.0`.
- `EngineConfig::anchor_retention` holds upstream's `AnchorRetention`, whose constructors,
  `AnchorRetention::new` and `AnchorRetention::union`, now take a
  `zcash_protocol::zip318::BlockSpacing` as their second argument. A host that sets the
  field passes `BlockSpacing::for_network(&network)`, with the network the wallet runs on.
  The interval counts reference blocks, so from NU7 activation it spans three times as many
  blocks.
- The `anchor_grid` field of the `sparse put_blocks` log line is now
  `anchor_grid_reference_blocks`. It counts ZIP 318 reference blocks, which from NU7 activation
  span three blocks each.
- `engine::SyncOutcome` has a new field, `net`: the pass's channel and RPC counts.
  `report::log_pass_summary` logs them as a `pass network split` line.
- A block fetch starts one worker per plan chunk, up to `EngineConfig::fetch_streams`,
  instead of always `fetch_streams`. A range of one chunk, such as the new block of a
  follow pass, opens one block-download connection instead of four.
- `scan::scan_chunks` no longer takes a `client`. Its interleaved enhancement opens a
  connection at its first request that needs the server, so a range that runs no
  interleave — such as the single block of a follow pass — opens no connection for it
  (with Tor on, no isolated circuit). A failed connect there is now non-fatal, like the
  rest of the interleaved enhancement; before, it failed the range before the scan
  started.
- The per-range enhancement opens its connection only at the first transaction data
  request that needs the server; before, it connected after every range. Requests
  skipped without asking the server — among them the ephemeral-address checks every
  account with a transparent receiver is due — open none, so a range with nothing to
  fetch, such as the block of a follow pass on a quiet wallet, opens no connection for
  its enhancement (with Tor on, no isolated circuit).
- `chunk::BoundaryFetcher` returns `Option<BoundaryHandle>`: a fetcher may decline a
  boundary, and that chunk then carries no fetch.
- `scan::scan_chunks` takes the range's last height, `range_end`, after `range_start`,
  and returns an error for a chunk that runs past it.
- With `EngineConfig::local_treestate` off (the default), a range no longer fetches the
  tree state at its last block, which the scan never reads: one `GetTreeState` and one
  connection fewer per range, so a follow pass fetches one tree state instead of two.
  With `local_treestate` on, that boundary is still fetched, since it may be audited.
- A sync pass with no `Historic` scan work, such as a follow pass, requests each pool's
  subtree roots from the wallet's second-to-last stored shard instead of from index 0, so it
  downloads a few roots rather than every root of every pool. It still downloads every root
  of a pool whose stored shards are not a complete range from index 0 — nothing stored, or a
  pool seeded only near the tip — which keeps Ironwood's shard indices a complete range (see
  0.3.0, Fixed). A pass with `Historic` scan work, a restore under way or an account
  imported below the tip, downloads every root of every pool, as before, so that its scan
  finds the stored root of every shard it can graft.
- From NU7 activation, the follow loop's mempool session reconnects after 40 s without a
  message instead of 60 s; before NU7 it stays 60 s. Both stay above the 30 s stream stall
  timeout, and 40 s is below the Tor client's default 60 s response-header timeout.
- The follow loop no longer gives up on mempool monitoring for the rest of a session after
  five consecutive failed mempool sessions. It turns monitoring off, tries again no sooner
  than 60 s later, doubles the wait after each failed retry up to 10 minutes, and turns it
  back on with the first session that ends without error. Tip polling continues throughout.
- `CustomActivations` has two new fields, `nu6_3` (Ironwood) and `nu7`, reported as a custom
  chain's NU6.3 and NU7 activation heights. `CustomActivations::all_from_genesis` sets
  `nu6_3` to 1 and leaves `nu7` unset. Code that builds a `CustomActivations` with a struct
  literal must set the new fields. A schedule that used `nu6_2` as a stand-in for NU6.3 now
  sets `nu6_3` instead: the CLI's `--custom-heights genesis,nu6_2=5000` becomes
  `--custom-heights genesis,nu6_3=5000`. The old form now activates NU6.3 from height 1,
  before the stand-in NU6.2 height of 5000.
- On mainnet, the behaviours these entries describe from NU7 activation, such as the mempool
  session's 40 s idle bound, apply from height 3,543,405, the activation height
  `zcash_protocol 0.11.0` sets.
- `engine::ENGINE_BUILD` is `2026-10-22.v0.18-restore-anchor-height-bound`.

### Fixed
- With graft on (`EngineConfig::graft_subtree`, the default), a Historic range resumed
  whatever the graft buffer held for its first shard, and a build lays rows out from the
  first row's position. Rows that did not end right before the range's start, as after an
  account import whose rescan starts inside an interrupted range's shard, put every later
  leaf of the commitment tree at the wrong position. A range now resumes only the run of
  rows that ends right before its start, on its own `from_state` frontier's leaf, and only
  when the commitment tree takes that run. The frontier's leaf vouches for the run's last
  row alone: a run with an earlier row that is not the chain's can conflict with the tree
  when it is built, and a range that resumed it would fail on every pass. So the seed
  first inserts the run into a copy of its shard as the wallet holds it, with the range's
  frontier inserted; nothing is written. A run that ends there on another leaf, such as
  another chain's rows a reorg's truncation can leave, or that the tree refuses, is not
  continued, and the range builds what it scans in that shard instead of buffering it next
  to the run, so neither the range's remainder nor the next pass's sweep takes the run up
  with the range's own rows. The next pass's sweep queues the run's blocks for a rescan
  and then deletes it (below), or keeps it, with a warning, when the wallet's block
  metadata cannot place its blocks; no seed resumes it. The resumed run is no longer
  deleted when the wallet already holds content for the shard (after a second committed
  unit of the interrupted range), which lost its leaves and anchors. A range also no
  longer deletes the rest of the shard's rows, rows of blocks that may stay scanned: its
  seed deletes only the rows at the positions it scans again, and a build or graft only
  the rows it built, so the others wait for the next pass's sweep (below).
- The range-end graft build, and every other build of buffered rows, inserted the rows
  without first registering their durable anchors as retained. With the wallet at its
  100-checkpoint budget (the ChainTip range's window), the build evicted the anchors it
  had just added, and the anchors it kept were never recorded as retained. Buffered rows
  also kept every per-block checkpoint when they were scanned deep below the chain tip,
  so a later build created checkpoints that graft off never creates. Graft on now leaves
  the same checkpoints and retained anchors as graft off.
- A pass stopped or aborted after a Historic range's last commit, such as a host abort
  that lands in the range's final drain, skipped the range-end build: the range's last
  shard stayed only in the graft buffer, so its leaves, checkpoints and durable anchors
  never reached the tree, and a later range that seeded in that shard deleted them. Each
  pass now starts with a sweep of the buffer for the runs no pending range will resume. A
  run is built when data the wallet already holds checks where it ends (the tree's leaf at
  its last position, or the stored server root of the shard it completes); any other run
  is deleted and its blocks are queued for a rescan. A wallet whose stranded rows are
  still buffered heals on its next pass. This change neither detects nor repairs what an
  earlier version already did: rows it deleted (their checkpoints and durable anchors are
  missing), or leaves it built at the wrong positions. A buffered row that will not decode
  no longer fails every pass: for each run of its shard, the sweep queues a rescan of the
  blocks holding it, by position, and then deletes it; a run the wallet's block metadata
  cannot place keeps its rows, with a warning. A range that still meets such a row seeds
  without the shard's rows and builds what it scans in that shard, with a warning. Only a
  row that will not decode counts: any other error reading the buffer (a busy database,
  an I/O error) fails the range for the pass, as before, and the sweep leaves that
  shard's rows as they are. Any other run the sweep cannot read, build or rescan gets a
  warning and keeps its rows; a sweep that fails only warns, and the pass goes on. A run
  whose end checks but whose build the tree refuses is deleted once its blocks are queued
  for a rescan, as any other.
- A reorg recovery's truncation and an account import's rewind left the graft-buffer rows
  of the blocks they queue again, though after a reorg those may be another chain's
  commitments. The truncation (`WalletSession::truncate_to_height`) and the engine's own
  account import (`WalletSession::import_account`) now drop every buffered row at or
  above their rewind point. The truncation drops them in upstream's own truncation
  transaction, so a crash or an error never leaves the wallet truncated with those rows
  still buffered; a pool whose tree size the highest remaining block does not record
  keeps its rows, with a warning. For an account a host imports into the wallet database
  itself, the first range to seed in the shard resumes only the run that ends right
  before its start, as above.
- A custom chain (`SlipstreamNetwork::Custom`) now activates NU6.3 (Ironwood) at its
  `CustomActivations::nu6_3` height. Before, it never activated NU6.3, whatever heights
  were given. So a custom chain built from `CustomActivations::all_from_genesis`, or from the
  CLI's `genesis` shorthand, now activates NU6.3 from height 1. This is deliberate and affects
  custom chains only; the stock main and test networks are unchanged. A custom-chain wallet
  database created before this change should be re-created, for example in a fresh wallet
  directory: `zcash_client_sqlite`'s Ironwood migration bakes the network's NU6.3 height into
  the `v_ironwood_shard_scan_ranges` view when it runs (as `NULL` when unset) and requeues
  already-scanned NU6.3-era blocks only in that step, which ran for these databases with no
  NU6.3 height.
- `anchor::restore_anchor` treats a server that reports a chain tip or tree-state height
  above `i32::MAX` as unreachable: a restore gets the offline `recover_until` fallback,
  `max(fallback_checkpoint, birthday + 1)`, and a new wallet gets no anchor. It used to
  return such a height as reported, which a host that bounds server heights at `i32::MAX`
  cannot use, leaving a restore without a `recover_until`, so that it looked like a new
  wallet.
- `anchor::restore_anchor` now rejects a new-wallet tree state whose height differs from the
  requested reorg-safe height, falling back to no anchor rather than returning a mismatched
  state.

## [0.4.0-pre.2] - 2026-10-20

### Added
- `events::Progress::request_stop_for_wallet_change` and `Progress::stop_requested`. A
  host calls the first right before it changes the wallet (adding or removing an account,
  a rewind, a wipe), and the running session's scan ends at its next block instead of
  after the whole chunk. `Progress::begin_session` re-arms the stop, so a request never
  stops a later session.
- `block_source::StoppedForWalletChange` and `block_source::MemBlockSource::with_stop`,
  which make the in-memory block source refuse its next block once a stop is requested.
  The check is two relaxed atomic loads per block.
- `SlipstreamError::StoppedForWalletChange` and
  `SlipstreamError::is_stop_for_wallet_change`.
- `ffi_handle::StopReport`, `ffi_handle::SlipstreamHandle::{stop, stop_for_wallet_change,
  quiesce_before_start}`, `ffi_handle::{settle_passes, drain_wallet_writers}` and the
  `SlipstreamHandle::unfinished_passes` field: the bounded stop that proves the wallet
  file quiescent, which every host wrapper used to keep its own copy of. Its report says
  whether each wait finished and how long it took. A pass that outlives a stop's budget
  stays on record, so a later stop still answers for it.
- `ffi_handle::FfiSlipstreamStopReport`, the by-value C form of `StopReport` that the C
  ABI's two stop functions return: `settled` and `drained` as 1 or 0, `settle_ms` and
  `drain_ms` in milliseconds (`From<StopReport>`). The report return and
  `zcashlc_slipstream_stop_for_wallet_change` are the C ABI wrappers adopt with this
  release (today's wrappers return `bool` from `zcashlc_slipstream_stop`), and a wrapper's
  cbindgen re-declaration of the struct must keep its field order.

### Changed
- `block_source::MemBlockSource`'s `BlockSource::Error` is `StoppedForWalletChange` (was
  `Infallible`). A source built without `with_stop` never returns it.
- `session::run_session` returns when the host stops it for a wallet change, leaving
  `SyncState::Idle` and pushing no error event. It still never returns otherwise.
- Each `Progress::request_stop_for_wallet_change` owes, process-wide, a wait for the trial
  decryption the stopped scan leaves queued on rayon's global pool: the next scan in the
  process, on any handle (one reopened on the same wallet too), waits right before its
  first scan call until rayon has taken that backlog, so a stop that follows quickly is
  seen at the next block instead of after it. The wait overlaps the Tor bootstrap and the
  fetch of the first chunk, and one cut short by an abort leaves it owed.
- `ffi_handle::SlipstreamHandle` has a new public field, `unfinished_passes`: code that
  builds the handle with a struct literal must set it (to `Vec::new()`).
- `engine::ENGINE_BUILD` is `2026-10-20.v0.15-stop-for-wallet-change`.

## [0.4.0-pre.1] - 2026-10-06

### Changed
- Migrated to `zcash_address 0.14.0-pre.1`, `zcash_client_backend 0.25.0-pre.1`,
  `zcash_client_sqlite 0.23.0-pre.1`, `zcash_keys 0.17.0-pre.1`,
  `zcash_primitives 0.31.0-pre.1`, and `zcash_transparent 0.11.0-pre.1`.
- Unified addresses and unified full viewing keys are encoded at ZIP 316
  Revision 0 when Revision 0 can represent them: an address as `u…` and a UFVK
  as `uview…`; on testnet, as `utest…` and `uviewtest…`. An address whose only
  receiver is transparent, and a key or address carrying expiry metadata, are
  still encoded at Revision 2. Encodings stored by a host may differ from those
  this crate now produces; both revisions decode.
- `engine::ENGINE_BUILD` is `2026-10-06.v0.14-pre-1-crates`.

## [0.4.0-pre.0] - 2026-10-05

### Added
- `persist::SparseFacade` and `persist::WriteBehindFacade` implement
  `WalletWrite::queue_rescan`, which `zcash_client_backend` 0.25 adds.

### Changed
- Migrated to `incrementalmerkletree 0.9`, `orchard 0.16`, `rand 0.10`,
  `sapling-crypto 0.9`, `shardtree 0.8`, `zcash_address 0.14.0-pre.0`,
  `zcash_client_backend 0.25.0-pre.0`, `zcash_client_sqlite 0.23.0-pre.0`,
  `zcash_keys 0.17.0-pre.0`, `zcash_primitives 0.31.0-pre.0`,
  `zcash_protocol 0.11.0-pre.0`, `zcash_transparent 0.11.0-pre.0`, and
  `zip32 0.3`.
- The `gpu` feature requires `zodl-slipstream-gpuhash` 0.1.2, which is built on
  the same curve generation.
- Unified addresses and unified full viewing keys are encoded as ZIP 316
  Revision 2: an address as `zu…` when it has no transparent receiver and as
  `tu…` when it has one (its receivers come from the host's
  `UnifiedAddressRequest`), and a UFVK as `uvf…`; on testnet, as `zutest…`,
  `tutest…` and `uvftest…`. Encodings stored by a host differ from those this
  crate now produces.
- `engine::ENGINE_BUILD` is `2026-10-05.v0.13-nu7-pre-release-crates`.

## [0.3.0] - 2026-10-01

### Added
- `events`: `DownloadFailure`, `DOWNLOAD_FAILURE_STALL_STREAK`, `DOWNLOAD_FAILURE_RUN_GAP_SECS`,
  and the `Progress` methods `note_download_gave_up`, `note_blocks_released`,
  `note_pass_completed`, `begin_session`, `note_attempt_failed`, `download_failures`,
  `download_failure_secs` and `stall_secs`. They track, per block, a block download that keeps
  giving up, and derive from it the stall fact the snapshot reports as `stalled_seconds`.
- `grpc::SubtreeRoots::ironwood`, the server's Ironwood subtree roots, alongside `sapling` and
  `orchard`.
- `events`: the `Progress` methods `pass_start_permille`, `set_pass_start_permille`,
  `set_pass_start_permille_if_unset`, `scope_expanded`, `set_pass_baseline`, `pass_base_fetched`
  and `pass_base_scanned`. They record where a pass started, and the blocks it had fetched and
  scanned when the current suggest round began, which `progress_permille` measures from.

### Changed
- `stalled_seconds` (and `Progress::last_progress_unix`) now also move whenever data arrives from
  the server during a pass — every streamed block and every metadata message (a subtree root, an
  address-history transaction, a UTXO), direct or over Tor — not only when a counter moves. A slow
  but working pass no longer reads as stalled, so hosts that restart stalled passes stop
  restarting healthy ones.
- Completing a write-behind persist unit and building the range-end tree now also count as
  forward progress for `stalled_seconds`, so a long local-only tail (a slow device finishing a
  range) no longer reads as stalled.
- `stalled_seconds` also counts a block download that keeps failing at the same block: once the
  download has given up twice at one block, with no more than ten minutes between give-ups, it
  reports the time since the first of them whenever that is longer, for as long as that block's
  latest give-up is at most ten minutes old. The count ends when a later download hands that
  block to the scanner, a pass completes, a new session starts, or a sync attempt — a pass, or
  the tip check between passes — fails without its download giving up, for example with no
  network. Give-ups are tracked per block, so failures at other blocks neither extend nor hide a
  run. A server that cannot deliver a block range therefore still reads as stalled even though
  every failed pass is retried, while a device that goes offline does not. A server whose passes
  only sometimes reach the download is reported later, or not at all, since each pass that fails
  before its download ends the count. A fetch that failed after delivering every block does not
  count.
- `grpc::get_subtree_roots`, `grpc::get_taddress_txids`, `grpc::get_address_utxos` and
  `transparent::refresh_utxos` take a new `progress: Option<&Progress>` argument, stamped for
  every message received.
- `grpc::SubtreeRoots` is `#[non_exhaustive]`, so a field for a future pool is not a breaking
  change.
- `progress_permille` climbs through a pass instead of holding at the session floor until the
  pass is nearly scanned. It maps the pass's downloaded and scanned blocks, at half weight each,
  into the gap between the position the pass started from and done. A scan-scope expansion (an
  import with an older birthday) re-bases it, a continuity repair counts only the blocks below
  its rewind height, and the wallet birthday is read again every suggest round. The session
  floor and `Done` reading 1000 are unchanged.
- `engine::ENGINE_BUILD` is `2026-09-24.v0.12-download-failure-stall`.

### Fixed
- A fetch whose plan chunk exhausts its retry budget now fails the pass immediately, so the
  pass-level retry takes over (or, when wire failover is armed, the engine fails over to an
  alternate endpoint at once). Previously the other workers kept running and could wait behind
  the missing chunk indefinitely, leaving the pass in `Syncing` with no progress.
- A slow block stream no longer fails its attempt and re-downloads its sub-chunk when
  `chunk_timeout` elapses: the blocks received so far are handed on as a shorter sub-chunk and
  the stream continues. When a stream errors, goes silent, or ends early, the blocks it already
  delivered are handed on before the attempt is retried, so the retry resumes after them instead
  of downloading them again.
- Ironwood subtree roots are fetched from the server every pass and grafted like Sapling's and
  Orchard's, so Ironwood's shard indices stay a complete range. Previously they were only
  seeded locally: when one account's Ironwood tree was seeded near the tip before another
  account's older-birthday scan crossed Ironwood activation, the scan failed with
  `SubtreeDiscontinuity` and the sync retried forever.

## [0.2.0] - 2026-08-19

### Changed
- Updated to `zcash_client_backend-0.24`, `zcash_client_sqlite-0.22` final releases.
  The 0.1.x release series was published against release candidate versions of these
  crates.

## [0.1.1] - 2026-08-07

Initial public release of the `zodl-slipstream` crate. This crate provides an
optimized syncing engine for Zcash wallets. It is licensed under the GNU Affero
General Public License, version 3 only (AGPL-3.0-only). Commercial licensing is
available from Znewco, Inc. - see COMMERCIAL-LICENSE.md for details.

## [0.1.0] - 2026-08-07 [YANKED]

Published without the `LICENSE`, `COMMERCIAL-LICENSE.md`, and
`LICENSE-EXCEPTIONS.md` files that this crate's source headers reference.
Superseded by 0.1.1.
