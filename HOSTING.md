# Hosting Slipstream — the crate consumer's guide

This document is for someone building **their own wallet SDK** — in Rust, Kotlin, Python,
Go, C#, anything with a C FFI — who wants Slipstream to do the syncing. It answers one
question end to end: **what do I call so that a standard Zcash wallet database
(`data.db`) fills with this wallet's data — and how do I read the results correctly.**

(If you are building an iOS/macOS app on the Swift SDK, you want the higher-level
integration guide in the SDK repo instead. This
document is one level below that: the contract that guide is built on.)

---

## 1. The mental model

Slipstream is the **read side** of a Zcash light wallet, packaged as an engine:

```mermaid
flowchart LR
    LWD["lightwalletd<br/><i>gRPC · optional Tor</i>"]

    subgraph ENGINE["Slipstream engine"]
        direction TB
        PIPE["fetch ∥ scan ∥ persist ∥ enhance"]
        LOOP["tip following · mempool watch<br/>transparent refresh · reorg recovery"]
        PIPE ~~~ LOOP
    end

    DB[("data.db<br/><i>standard zcash_client_sqlite schema<br/>+ 2 read views</i>")]

    subgraph HOST["YOUR SDK — any language"]
        H["keys · spends · broadcasting · UI"]
    end

    LWD -- "blocks · tree states · txs" --> ENGINE
    ENGINE -- "writes" --> DB
    HOST -- "open · start · stop" --> ENGINE
    ENGINE -- "snapshot + events (polled)" --> HOST
    DB -- "SQL reads" --> HOST
```

- **The engine owns:** transport (concurrent block streams; isolated Tor circuits for the
  privacy-relevant calls), scanning (trial decryption, note commitment trees), persistence
  (the standard `zcash_client_sqlite` schema — migrations run automatically), transaction
  enhancement (full tx data + memos), 0-conf mempool detection, transparent UTXO refresh,
  chain-tip following, reorg recovery, retry policy for transient network failure, and
  **wallet provisioning facts** (`restore_anchor`).
- **The host owns:** keys (seeds, derivation, signing — they **never** enter the engine;
  sync runs on viewing capability), building/broadcasting spends, and the UI. The spend
  side of your SDK is the standard librustzcash flow (`zcash_client_backend` proposal →
  create → submit against a lightwalletd) — it operates on the **same `data.db`** the
  engine fills, so the two sides compose with no glue.
- **The interface is deliberately poll-based** — a snapshot struct you read on a timer,
  a bounded event ring you drain, and SQL you query. No callbacks cross the boundary
  (callbacks across FFI are a reentrancy/threading trap in every binding language).

The engine's guiding contract, which everything below elaborates:
**the numbers the engine exports are already correct at every phase — render them; never
re-derive them.** (Progress, the recovery flag, balances, tip-freshness: each exists
because some host once computed its own version and shipped a bug.)

## 2. Two ways in

- **§3 — Rust host:** depend on `zodl-slipstream` and drive `run_session` directly.
  ~100 lines. The `slipstream watch` CLI in this repo is the complete reference.
- **§4 — Any-language host over the C ABI:** call the `zcashlc_slipstream_*` functions.
  Today those live in `libzcashlc` (the Zcash Swift SDK's Rust library, which links
  `zodl-slipstream`); they are self-contained (~600 lines over `zodl-slipstream`'s
  `ffi_handle` module) and lift directly into your own cdylib if you don't want the rest
  of `libzcashlc`. Everything in §5–§9 (snapshot, events, SQL, provisioning, rules)
  applies identically to both.

## 3. Rust host — `zodl-slipstream` directly

### 3.1 Prerequisites

```toml
[dependencies]
zodl-slipstream = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "sync", "time"] }
```

You need: a filesystem path for `data.db` (the engine creates the file and runs schema
migrations itself — you do NOT need to initialize anything), a lightwalletd endpoint, and
**an account in the wallet** — one of:

- **Hand the engine a UFVK** (view-only import): pass `account: Some((ufvk_string,
  birthday_height))` in the session config. On the first pass the engine imports it
  (keyless — this is the only account-creation path the engine offers, and it no-ops if
  any account already exists). Derive the UFVK from the seed in YOUR code
  (`zcash_keys`) — the seed stays with you.
- **Or create the account yourself** with `zcash_client_sqlite` (seed-based
  `create_account`, or `import_account_ufvk` with a `recover_until` height for proper
  restore semantics — see §8) before starting the engine, and pass `account: None`.

### 3.2 The session

```rust
use std::sync::{Arc, Mutex};
use zodl_slipstream::{
    EngineConfig, Endpoint, Network, Progress, SessionConfig, SessionReporter,
    ffi_handle::{self, SyncState, FfiSlipstreamEvent, derive_snapshot, spawn_supervised},
    ohttp::{OhttpConfig, OhttpConfigParams, OhttpNetworks},
    session::run_session,
};

// OHTTP is configured per network. A network has all four values or none; this builds a
// mainnet-only configuration (use your own deployment's values, these are examples).
let mainnet = OhttpConfig::new(OhttpConfigParams {
    gateway_host: "ohttp-gateway.example",
    relay_url: "https://relay-mainnet.example/relay",
    keys_dns_name: "mainnet.ohttp-keys.example",
    signing_pubkey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
})?;
let ohttp = OhttpNetworks::new(Some(mainnet), None)?; // (mainnet, testnet)
// A server host that is not the gateway of a configured network (here: any host on
// testnet, which has no configuration) is dialled as a plain server, not over OHTTP.

let config = SessionConfig {
    engine: EngineConfig::new(
        Network::MainNetwork,
        "/path/to/data.db".into(),
        Endpoint { host: "zec.rocks".into(), port: 443, tls: true },
        ohttp, // or OhttpNetworks::default() for OHTTP off
    ),
    // .scaled_for_device_memory(total_bytes)  // derates budgets on <3 GiB devices
    account: Some((ufvk_string, 2_400_000)),   // or None if you created the account
    tor: None,                                 // or Some(TorSessionConfig { dir, dangerously_trust_everyone })
};

// The reporter is the shared surface the engine writes and you poll:
let reporter = SessionReporter {
    progress: Arc::new(Progress::default()),
    state: Arc::new(Mutex::new(SyncState::Idle)),
    events: Arc::new(Mutex::new(Vec::new())),
};

// One pass-lock per wallet DB — serializes overlapping passes across restarts.
let pass_lock = Arc::new(tokio::sync::Mutex::new(()));

// OPTIONAL but recommended: seed the snapshot from persisted wallet state BEFORE the
// first pass, so a relaunched half-done restore reports its true position and recovery
// flag from the very first poll ("truthful from open" — see §5).
if let Ok(session) = zodl_slipstream::wallet_session::WalletSession::open(
    Network::MainNetwork, std::path::Path::new("/path/to/data.db"))
{
    let _ = zodl_slipstream::scheduler::seed_progress_from_wallet(&reporter.progress, &session);
}

// Spawn under the supervisor: a panicking pass becomes SyncState::Error + a tag-4 event,
// never a silent hang. Keep the AbortHandle — aborting it IS "stop".
let abort = spawn_supervised(
    &runtime,
    run_session(config, reporter.clone(), pass_lock.clone()),
    reporter.state.clone(),
    reporter.events.clone(),
);
```

`run_session` is the whole lifecycle: (optional Tor bootstrap →) initial sync pass with
transient-failure retries → then it **stays live**, following the chain tip (jittered
10–30 s probes) and watching the mempool, until you `abort()` it. You never re-poke it.
While it cannot reach the server it reports `Idle` (show Disconnected): during Tor bootstrap
retries (each attempt is cut at 60 s), from the first transient initial-pass failure of an
attempt that never reached the server until an attempt refreshes the chain tip again, and in
the follow phase from two outstanding tip-probe or catch-up transport failures (the count that
raises `Error(3)` at five) until the wallet is back at the server tip. A follow-phase outage
shows after about 2.5–3 min when connects fail fast, 3.5–4 min over Tor, and up to about 7 min when direct connects are blackholed;
recovery shows `Done` within one 10–30 s poll. `Idle` mid-session is not a stopped session —
do not restart on it.

It returns by itself in one case only: you stopped it for a wallet change. An abort alone
cannot reach a scan call until the call returns, by default after its whole chunk, so right
before you add or remove an account, rewind or wipe, call
`reporter.progress.request_stop_for_wallet_change()` and then abort. The scan ends at its
next block, without writing anything for the scan call it interrupted (earlier sub-batches
of a chunk stay committed). Only the abort ends the session promptly, at its next
`.await`. Without one, it returns at the next block it scans, which between ranges or
passes (the mempool session, the tip-probe sleep) can be much later, in follow mode after
the next mined block, and until then it can still write to the wallet. Either way it ends
`Idle` (it sets that itself when it returns; after an abort you set it, as with any
stop). The next scan anywhere in the process, whichever reporter or handle it runs under
(a handle you reopen on the same wallet too), first waits until rayon has taken the trial
decryption the stopped scan left queued on its global pool, so a stop that follows
quickly is again seen at the next block. The next session scans the interrupted blocks
again.
Before you write, prove the wallet file idle: wait for the aborted task and the engine's
writers with `ffi_handle::settle_passes` and `ffi_handle::drain_wallet_writers`, or keep an
`ffi_handle::SlipstreamHandle` and call its `stop_for_wallet_change`, which does all of it
(§9).

Ordinary stop for backgrounding or shutdown (`SlipstreamHandle::stop`) makes the same
next-block request before aborting. This keeps an abort from scanning already-fetched
chunks for minutes before it can reach an `.await`. The tradeoff is a rescan on resume:
earlier commits remain, but the interrupted scan call and any write-behind unit not yet
submitted are discarded. It is not instantaneous: the current block's computation,
queued trial decryption and in-flight database writes may still take time. Inspect the
stop report; a next-block request alone does not prove the wallet file is quiet.

### 3.2.1 Post-quantum OHTTP

The hybrid suite and its prepared sender contexts need nothing from the host: they apply as
soon as a key document offers the hybrid configuration. The version 2 envelope and version 2
relay weights are off until the host turns them on.

- **The hybrid suite** (MLKEM1024-P384, HPKE KEM `0x0051`) is used whenever the gateway's key
  document offers it, else the classic suite, exactly as before. The version 1 envelope lists the
  classic configuration only, so in practice the hybrid suite arrives with the version 2 envelope.
  `OhttpConfig::with_pq_floor(PqFloor::Pq1)` refuses every document without a hybrid
  configuration: OHTTP is then unavailable for the network, never classic and never direct (set
  `pq1` only together with the version 2 envelope; the CLI refuses it otherwise). Every attempt
  of one request (the freshness retry included) is sealed under the suite of its first sealing
  or not at all.
- **Prepared sender contexts.** For the hybrid suite Slipstream keeps a pool of 16 prepared HPKE
  sender contexts per gateway key (`ohttp::sender_pool`), so that a request seals with AEAD alone.
  It is filled when a key is loaded and refilled after requests use it, never on a timer: an idle
  app prepares nothing. Filling runs on low-priority background threads: one less than the
  device's cores, at least one, at most 2 on a device of up to 4 cores and at most 4 on a larger
  one, and never more than the contexts missing. Contexts are single use, taken oldest first,
  dropped unused once 5 minutes old by the monotonic or by the wall clock (checked when the pool
  is next used: there is no timer), discarded at once with their fill threads stopped when the
  key changes (to a classic key too) or is refused, zeroized when dropped and never persisted (16
  contexts are about 40 KB). An empty pool means the request seals inline.
  - **Call `ohttp::sender_pool::clear()` when the app goes to the background**, and before the
    process memory can be copied (a `fork` without `exec`, a snapshot or restored state of the
    process): two copies of a context would seal two requests under one key and nonce. It empties
    every pool and stops its fill threads; nothing is prepared again until the next key load or
    request.
- **The version 2 envelope** (Ed25519 + SLH-DSA-SHA2-256s, with persistent anti-rollback state).
  Slipstream has no storage of its own, so the host provides the state, one storage per network:

```rust
use zodl_slipstream::ohttp::envelope_v2::{
    self, EnvelopeV2Settings, FileRollbackStorage, Network, PqFloor,
};

// From the app's release (its compiled configuration), never from the network. Errors name the
// field (`signing_pubkey_v2_ed25519`, ..., `min_signing_generation`), never a value.
let settings = EnvelopeV2Settings::new(
    (signing_pubkey_v2_ed25519, signing_pubkey_pq),   // "ed25519:<g>:<hex>", "slh-dsa-sha2-256s:<g>:<hex>"
    successor_pair,                                   // Option<(&str, &str)>, the next generation
    PqFloor::Pq1,                                     // the release's floor
    min_signing_generation,                           // the release's revocation floor, 0 if none
)?;

// One file per network in app-private storage (below); a compare-and-swap of an opaque blob.
let storage = Box::new(FileRollbackStorage::new(state_dir.join("ohttp-anti-rollback-mainnet.bin")));
envelope_v2::install(Network::Mainnet, settings, storage)?;
```

  Call `install` once at startup, after building the `OhttpNetworks` and before the first sync
  or request of the network: an OHTTP client reads the installation of its network when it is
  created. A host that verifies envelopes itself as well (an SDK with its own OHTTP calls) passes
  its own verifier of the network with `envelope_v2::install_verifier` instead (with the floors
  the verifier's anti-rollback state was built with; others are refused), so that the
  process has one verifier per network (one SLH-DSA budget, one in-memory state). From then on
  every OHTTP client of that network reads only `/ohttp-configs/signed/v2` through the relays
  and, as the last resort, the version 2 DNS manifest and parts; never the version 1 envelope or
  record. An envelope is used only after both signatures verify and its anti-rollback state is
  persisted (on a blocking thread, off the runtime's workers). An envelope older than the stored
  state is refused and the next source is asked. A storage that fails or a state that cannot be
  read makes the key fetch fail with `SlipstreamError::OhttpState`: OHTTP is unavailable for the
  network (fail closed, no source is tried further) until the host repairs it: a failing storage
  by fixing the storage, an unreadable state only by removing the network's state file on purpose
  (the release's compiled floors then apply alone until the next envelope is accepted). Two
  writers of one file (the host and Slipstream) are serialized by the file's lock and its
  compare-and-swap: a writer that loses the race reads the new state and decides again, it does
  not fail the fetch. `FileRollbackStorage` (Unix) keeps the state in one file of your data
  directory, next to a `.lock` and, while writing, a `.tmp` file. Never share one storage
  between networks.

  **Where to keep the state (decided for the Zodl SDKs):** a file per network, in app-private
  storage that no cloud or device backup copies (a restored backup would bring an old state back).
  Android: under `Context.getNoBackupFilesDir()`. iOS: under Application Support, with
  `NSURLIsExcludedFromBackupKey` set and file protection
  `completeUntilFirstUserAuthentication`, so that a background sync can read it while the device
  is locked. Never in the Keychain or any synced store: their sync and restore semantics bring
  states back, and they offer no compare-and-swap.

- **Version 2 relay weights** (Ed25519 + ML-DSA-87, per-relay exclusion). A policy version 2
  envelope carries a version 2 relay weights object, covered by its signatures and checked on its
  own. To take it, the host sets the network's post-quantum relay weights key on the network's
  `OhttpConfig` (with the Ed25519 relay weights key) and loads the network's relay weights state
  once at startup, before the first request:

```rust
use std::sync::Arc;
use zodl_slipstream::ohttp::envelope_v2::{
    FileRelayWeightsStorage, parse_relay_weights_pq_key, relay_weights_storage_path,
};

// "ml-dsa-87:<g>:<hex>" from the app's release; `None` for an empty value.
if let Some((generation, key)) = parse_relay_weights_pq_key(relay_weights_pubkey_pq)? {
    config = config.with_relay_weights_pq_key(generation, &key)?; // after with_relay_weights_key
}
// ...build the OhttpNetworks with it, then, for that network:
let path = relay_weights_storage_path(&state_dir, Network::Mainnet);
match FileRelayWeightsStorage::open(path) {
    Ok(storage) => { config.load_relay_weights_v2(Network::Mainnet, Arc::new(storage))?; }
    Err(_) => { /* report it: the object then works from memory, never a lockout */ }
}
```

  Every version 2 envelope Slipstream accepts then hands its object to that configuration: an
  object that checks out (both signatures, network, key generation, relay list, valid now, above
  the stored rollback floor) sets the relays' shares, and a relay it excludes gets no request,
  no probe and no key fetch while the object is valid; when it expires, the configuration's own
  shares apply again. A refused object changes nothing, and never the envelope's key. With the
  post-quantum key set, relay weights blocks of version 1 envelopes are never taken. The state
  (the newest object and the rollback floor) lives in `ohttp-relay-weights-v2-<network>.bin` of
  the same directory as the anti-rollback state, one writer per file (`FileRelayWeightsStorage`
  locks it: open it once per process); a storage that cannot be read or written is reported
  (`set_relay_weights_v2_observer`, `relay_weights_v2_counters`) and the object then applies
  from memory: never a lockout. The state is per process and per configuration (key pair,
  generation and relay list): a host and Slipstream that share the configuration share it. A
  host without the key keeps the relay weights of today. Not done here: asking a further source
  for a newer object when the newest is about to expire (the object is refreshed with every key
  fetch).

- **Measuring a sync burst.** `ohttp::sender_pool::seal_stats()` returns counters and durations
  only (sealings per suite, pool hits and misses, a sealing latency histogram, burst sizes:
  sealings no more than 1 s apart); `reset_seal_stats()` starts afresh. No request, host, key or
  transaction data is kept. The CLI prints them with `--ohttp-seal-stats`. With the feature
  `client-trace` (debug builds of the SDKs only) `seal_stats_json()` gives them as one JSON object
  for a debug FFI call; release builds have no such call.

### 3.3 The poll loop (this is your entire integration)

```rust
loop {
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    let state = *reporter.state.lock().unwrap();
    let snap  = derive_snapshot(&reporter.progress, state);   // cheap; call every tick

    let drained: Vec<FfiSlipstreamEvent> =
        { let mut ring = reporter.events.lock().unwrap(); std::mem::take(&mut *ring) };

    render_progress(snap.progress_permille, snap.is_recovering, snap.state);

    // The one transaction rule (§5.4): the set changed → re-query and publish.
    if snap.tx_set_version != last_version || recovering_flag_flipped {
        last_version = snap.tx_set_version;
        publish(read_visible_transactions(&db_path, snap.is_recovering == 1));  // §7
    }
}
```

Stopping: `abort.abort()` (the state stays whatever you set it to — set `Idle` yourself).
Restarting after an error or a foreground event: spawn `run_session` again with the same
reporter and pass-lock — the scan position is durable in `data.db`; nothing restarts from
scratch. To **watch and re-render only**, this loop is the whole host — the CLI's `watch`
command (`cli/src/main.rs`) is exactly this in ~200 lines and renders balances and
transactions with **zero wallet math of its own**; treat it as executable documentation.

## 4. Any-language host — the C ABI

Ten functions. `SlipstreamHandle` is opaque; snapshot and stop report are returned **by value**.

| Function | What it does |
|---|---|
| `zcashlc_slipstream_open(db_path, path_len, host, host_len, port, use_tls, network_id, total_memory_bytes) → *Handle` | Allocates the handle (its own tokio runtime + atomics + event ring), runs DB schema migrations, installs the read views, and **seeds the snapshot from persisted wallet state** (truthful from open, §5). `network_id`: 1 = mainnet, 0 = testnet. `total_memory_bytes`: pass physical RAM or 0. Null on failure. |
| `zcashlc_slipstream_start(handle, ufvk, ufvk_len, birthday, tor_dir, tor_dir_len) → bool` | Spawns the session (initial pass → follow + mempool). `ufvk` null/0 = keyless (account already exists); non-null = view-only import on first pass. `tor_dir` non-empty = engine-owned Tor for all lightwalletd traffic, including bulk downloads (a circuit per connection). Metadata uses its purpose's isolated, default or shared circuit. OHTTP gateways remain OHTTP-encapsulated, with the relay leg through Tor when enabled. Call again after `stop` to restart (aborts any in-flight pass first, safely). |
| `zcashlc_slipstream_stop(handle) → FfiSlipstreamStopReport` | Cancels the sync task, then waits (≤ 10 s each) for the aborted pass and for the engine's background wallet commit to finish. The `FfiSlipstreamStopReport` says whether each wait finished (`settled`, `drained`: `uint8_t`, 1 = finished) and how long it took (`settle_ms`, `drain_ms`: `uint64_t` milliseconds); the wallet file is proved quiet only when both finished. Before the abort it asks the scan to end at its next block, as `stop_for_wallet_change` does: an abort alone cannot reach a scan call until it returns, and on a slow link a scan fed by already-fetched chunks can run for minutes. Handle stays usable (snapshot/drain still work). |
| `zcashlc_slipstream_stop_for_wallet_change(handle) → FfiSlipstreamStopReport` | The stop to use right before you change the wallet (add or remove an account, rewind, wipe, or reopen a handle on the same wallet): it asks the scan to end at its next block and stops exactly like `stop` (which asks the same) and returns the same `FfiSlipstreamStopReport` (`settled`, `drained`, `settle_ms`, `drain_ms`). Refuse the change unless both waits finished, `settled` and `drained` both 1 (§9). |
| `zcashlc_slipstream_snapshot(handle) → FfiSlipstreamSnapshot` | The poll read (§5). By value, cheap, call every tick. |
| `zcashlc_slipstream_drain_events(handle, buf, buf_len) → usize` | Atomically drains up to `buf_len` events (§6) into your buffer. Drain every tick (even if you ignore the contents) so the 64-slot ring never warns. |
| `zcashlc_slipstream_wallet_summary(handle, confirmations_policy) → *FfiWalletSummary` | **Phase-resolving balances** (§7.2): recovery-safe values while restoring, upstream summary otherwise. Internally cost-rationed — safe to call every tick. Free with `zcashlc_free_wallet_summary`. |
| `zcashlc_slipstream_notify_tx_change(handle) → bool` | Host poke after YOU stored a transaction (post-broadcast): bumps `tx_set_version` (+ a tag-5 event) so your own poll loop picks it up uniformly. |
| `zcashlc_slipstream_restore_anchor(host, host_len, port, tls, network_id, intent, birthday, fallback_checkpoint_height, tor_dir, tor_dir_len) → *FfiRestoreAnchor` | Handle-less wallet-provisioning facts (§8). Free with `zcashlc_slipstream_free_restore_anchor`. |
| `zcashlc_slipstream_free(handle)` | Drops the handle (cancels everything, drops the runtime). |

The stop report and `zcashlc_slipstream_stop_for_wallet_change` are the C ABI wrappers
adopt with this release: today's wrappers still return `bool` from
`zcashlc_slipstream_stop` and have no `zcashlc_slipstream_stop_for_wallet_change`. A
wrapper re-declares `FfiSlipstreamStopReport` for cbindgen, as it does the snapshot, and
the re-declaration must keep the engine's field order (`settled`, `drained`, `settle_ms`,
`drain_ms`): a `#[repr(C)]` struct is laid out in the order its fields are declared.

Threading rules: **never pass one handle to two FFI calls concurrently** (serialize on
your side — an actor, a mutex, a single dispatch queue). All calls are synchronous;
`open` does milliseconds of DB work, `wallet_summary`'s first call walks the wallet
(one-time), `restore_anchor` blocks for one network round-trip (hop it off your UI
thread).

## 5. The snapshot — field by field

```c
typedef struct {
    uint64_t chain_tip;          // tip as known to the wallet (persisted tip from open; live once syncing)
    uint64_t fetched_blocks;     // per-pass counters …
    uint64_t scanned_blocks;
    uint64_t enhanced_txs;       // monotonic per handle
    uint64_t current_range_end;
    uint8_t  state;              // 0 idle · 1 syncing · 2 error · 3 done(following)
    uint64_t pass_total_blocks;
    uint8_t  spendable_hint;     // 1 once the recent (chain-tip) range has scanned — "spend before sync"
    uint64_t ranges_completed;   // monotonic per handle
    uint8_t  is_recovering;      // §5.2
    uint16_t progress_permille;  // §5.1 — THE progress value, 0..=1000
    uint32_t stalled_seconds;    // §5.3
    uint8_t  tip_fresh;          // §5.5
    uint64_t tx_set_version;     // §5.4 — THE transaction signal
} FfiSlipstreamSnapshot;
```

**The snapshot is truthful from `open()`** — hosts must not compensate. Before the first
network byte, `is_recovering`, `progress_permille`, `chain_tip` and `spendable_hint` are
seeded from the persisted wallet, so a relaunch mid-restore reports "restoring, at 34%"
on your very first poll. Do not build warm-up caches, "hold last known value" layers, or
first-N-seconds special cases; they solve a problem that no longer exists and re-create
ones that were already fixed.

### 5.1 `progress_permille` — render it, never derive it
0..=1000. It reports how far the engine is through what it is doing now.

- **Restore, import, rewind below the recovery height** (`is_recovering` = 1): the wallet's
  position in its whole history. An interrupted restore **resumes at its true position**;
  when the scan scope *expands* (an account with an older birthday is imported, a rewind
  re-grows the queue) the floor **re-baselines itself** so the re-scan reads as a genuine
  climb.
  This case relies on the wallet's accounts carrying a recovery height (`recover_until`); for
  an account created without one, a restore or an import's backfill reads as a catch-up.
- **Catch-up** (`is_recovering` = 0, and more than 100 blocks queued, when a pass's first
  scheduling round or `open()` looks at the queue; that includes a rewind above the recovery
  height): the catch-up's own progress. It starts at 0 and climbs to 1000 as the queued work is
  fetched and scanned, also once fewer than 100 blocks are left. It **never regresses within
  one catch-up**, and it continues across stop and start on the same handle. A new handle
  starts again from 0 for the work that is left, and so does a resume that finds more than 100
  new blocks since the stopped pass began (about two hours, that pass's own running time
  included).
- **A shorter catch-up** (100 blocks or fewer, which includes the pass for every new block)
  keeps reading ~1000, so there is no 0% flash.

Two things a host must expect. After `open()` a wallet that was synced when it was last
closed reads 1000 until the first scheduling round of the pass learns the gap, and then
drops to the catch-up's low reading. And the value is not monotonic from one catch-up to the
next. Every height-ratio formula a host invents is wrong in at least one of these cases —
that is why this field exists. `state == 3` forces 1000.

### 5.2 `is_recovering` — the restore flag
1 while queued scan work remains below the account's `recover_until` height (a restore or
new-account backfill — the window in which naive balance/history reads are misleading).
Derived from the database (survives kills; correct from open), recomputed every scheduler
round, and **force-released on terminal states** — a dead pass can never wedge your
"Restoring…" UI. Use it to label the phase and to key the visibility rule in §7.1. Never
persist your own restoring flag.

### 5.3 `stalled_seconds`
Seconds the engine has gone without forward progress, while `state == 1`; 0 otherwise. It
is the longer of two spans. The first runs from the last forward progress: any counter
moving, the start of a pass, data arriving from the server during the pass (every streamed
block and every metadata message, direct or over Tor), or a unit of local work completing
(a persisted chunk, the range-end tree build). So a pass whose data keeps arriving is not
reported by the first span. When a fetch worker gives up with blocks still undelivered,
the engine notes the lowest block it had not yet handed to the scanner. The pass then
fails and is retried — or, when wire failover is armed, fails over to another endpoint
instead; either way, the give-up counts. Once the download has given up twice at that same
block, with no more than ten minutes between give-ups, the second span runs from the first
of them, whatever the retried passes do meanwhile, for as long as that block's latest
give-up is at most ten minutes old. It ends when a later download hands that block to the
scanner, a pass completes, a new session starts, or a sync attempt fails without its
download giving up — for example a pass that fails before its download starts, or a failed
tip check between passes, as happens with no network. A server that cannot deliver a block
range is therefore reported as stalled, instead of being retried out of the host's sight,
while a device that loses its network is not: its failing attempts end the span. The same
rule means a server whose passes only sometimes reach the download (one that also fails
some of its metadata calls, say) is reported later, or not at all: each pass that fails
before its download ends the count. A fetch that failed after delivering every block never
starts one. The engine supplies the fact; the host owns the policy (the Swift SDK restarts
a pass that stays stalled for 120 s, at most three times per engine handle, and reports
each restart and the final give-up).

### 5.4 `tx_set_version` — the one transaction rule
A monotonic counter that bumps **exactly when the stored transaction set changes**: a
transaction scanned/enhanced, a pending one mined or expired, a mempool 0-conf hit, a
restore linkage resolving, or your own `notify_tx_change` poke after a broadcast.

> **Host rule (the whole thing):**
> `snapshot.tx_set_version != last_seen  OR  my recovery filter flipped scope`
> `→ re-query transactions (§7.1) and publish to the UI; remember both.`

It is snapshot-carried and cumulative, so it cannot be "lost" the way queue events can —
do not build counter-watching or event-sniffing heuristics on top. (The second clause is
yours because the *visibility filter* in §7.1 is host policy: when `is_recovering` flips,
the visible list changes with no engine write.)

### 5.5 `tip_fresh` — the spendable-display mask
1 once the **current run** has refreshed the wallet's chain tip (or completed a pass);
survives stop→start hops shorter than 120 s. While 0, "spendable" would be a claim about
a chain state this session hasn't verified — display those funds as *pending
spendability* instead (shift spendable → pending in your balance rendering; never applied
while `is_recovering` = 1, where balances are recovery-safe by construction, §7.2).

## 6. The event ring

`drain_events` yields `{ tag: u8, value: u64 }`:

| tag | Meaning | value |
|---|---|---|
| 1 | SyncStarted | 0 |
| 2 | SyncProgress (pacing) | scanned blocks |
| 3 | SyncDone (one pass finished) | transactions stored |
| 4 | SyncError | 1 = pass failed (after internal transient retries) · 2 = task panicked (supervisor-converted) · 3 = endpoint unreachable (five combined probe/catch-up transport failures; each counter resets on its own operation's success) |
| 5 | FoundTransactions | 0 |

The ring holds 64 events; on overflow it evicts the oldest *droppable* (tags 1–2) first —
done/error/found survive. Treat events as **doorbells, not payloads**: state and progress
come from the snapshot, data comes from SQL. A minimal host can ignore every tag and run
purely on the snapshot (`state == 2` covers errors; `tx_set_version` covers tag 5) — but
must still drain the ring each tick.

## 7. Reading the results — the SQL surface

After (and during) sync, `data.db` is a **standard `zcash_client_sqlite` wallet
database** — accounts, transactions, notes, UTXOs, scan queue. Read it with the
`zcash_client_sqlite`/`zcash_client_backend` APIs from Rust, or with plain SQL from any
language (the schema ships stable views like `v_transactions`). Slipstream adds two
**versioned, read-only views** and two documented host rules:

### 7.1 Transaction visibility — `slipstream_v_tx_reconciled`
`(txid, reconciled)` per wallet transaction. `reconciled = 0` means the transaction has an
observed shielded spend whose source note hasn't been scanned yet — exactly the
restore-window case where a self-send's change reads as a phantom "+received". The rule:

> **visible = reconciled OR NOT is_recovering**

During recovery, hold back the unreconciled rows (each reveals itself the moment its
history links — genuine receives appear immediately, mid-restore). Outside recovery show
everything: on a synced wallet a flagged row is real money and hiding it is the
"vanishing transaction" bug.

### 7.2 Balances — never over-show
Naive balance math **over-counts during a restore** (a received note is counted before
the spend that consumed it is scanned). Two equivalent ways to get phase-correct values:

- **C ABI:** call `zcashlc_slipstream_wallet_summary` — it resolves the phase internally
  (recovery-safe values while `is_recovering`, the upstream summary otherwise) and
  rations its own cost. Then apply the §5.5 display mask.
- **Rust / raw SQL:** while `is_recovering`,
  `SELECT account_uuid, balance_zat FROM slipstream_v_recovery_balance` — the sum of
  *fully-reconciled* transaction deltas: climbs monotonically to the true total, can
  momentarily under-show, **never over-shows**. Otherwise use the standard
  `WalletDb::get_wallet_summary`.

Never sum notes/transactions yourself for a headline balance, and never serve a cached
balance across the restore phase.

### 7.3 Concurrency with the engine
The database runs in WAL mode (the engine sets it): your readers run concurrently with
the sync writer. Set `busy_timeout` (≥5 s) on every connection you open; keep your
connections read-only.

## 8. Provisioning — `restore_anchor`

Creating or restoring a wallet needs two chain facts *before* the first pass; the engine
owns the policy so every host provisions identically (`intent`: 1 = restore, 0 = new):

- **Restore(birthday):** returns `height` = the current chain tip, to store as the
  account's `recover_until`. This is what makes the `[birthday…tip]` backfill register as
  a *recovery* (§5.2, §7). **Offline fallback built in:** an unreachable server yields
  `max(your bundled checkpoint height, birthday + 1)` — a restore must never be
  provisioned with a NULL `recover_until` (it would silently masquerade as a new wallet
  and disable every recovery guarantee).
- **New:** returns a reorg-safe recent tree state (`tip − 100`, floored at Sapling
  activation) as `{height, treestate protobuf bytes}` to create the account from; offline
  ⇒ height 0/no treestate, keep your bundled checkpoint.

A server that reports a tip or tree-state height above `i32::MAX` counts as unreachable,
so the returned `height` never exceeds `i32::MAX` unless your own inputs do.

Pass the same `tor_dir` you give `start` when your user enabled Tor — these fetches are
identifying (they reveal birthday interest). A requested-but-failed Tor bootstrap
resolves **offline**, never via a silent direct connection. Rust hosts call
`zodl_slipstream::anchor::restore_anchor` / `offline_anchor` directly.

Feed the result into account creation (your `zcash_client_sqlite` calls, or
`ufvk`+birthday at `start`). Keys still never cross.

## 9. Host responsibilities — the contract in one list

**You must:**
- **(Breaking in the release after 0.8.0)** Call `zodl_slipstream::tls::install_default_crypto_provider()`
  once at start-up (library-load init), before any other TLS use in the process, or install a
  rustls provider of your own. Two rustls providers are compiled in, so rustls picks no default
  by itself, and `ClientConfig::builder()` (Arti, `zcash_client_backend`'s Tor HTTP client)
  panics without one. Create any Tor client you hand to `TorConn::from_client` after that call.
  Slipstream's OHTTP and lightwalletd TLS offer the post-quantum key exchange whichever
  provider wins; Arti's TLS to Tor relays does only when Slipstream's provider is the default
  (`zcash_client_backend::tor::Client::create` installs ring if it runs first). The returned
  `ProcessDefault` tells which provider won.
- **(Breaking in the next release)** Configure only OHTTP relays that accept TLS 1.3 with
  the hybrid post-quantum key exchange X25519MLKEM768. Slipstream's TLS to a relay (requests and
  key configuration fetches) offers that group alone, with no classical fallback and no setting
  to allow one: a relay that refuses it gets no request (with a relay list, the request moves
  to another relay). To check a relay, complete a TLS 1.3 handshake offering that group alone,
  for example `openssl s_client -connect <relay host>:443 -servername <relay host> -tls1_3
  -groups X25519MLKEM768` (OpenSSL 3.5 or later), which must connect on X25519MLKEM768. The
  DNS-over-HTTPS fallback and lightwalletd TLS keep the classical fallback.
- Poll snapshot + drain events on a steady tick (1–2 s) while the UI is visible.
- Serialize all calls on one handle; `stop()` on background, `start()` on foreground
  (position is durable — restarts are cheap and resume).
- Right before you change the wallet (add or remove an account, rewind, wipe, or reopen a
  handle on the same wallet), stop with `stop_for_wallet_change`, refuse the change unless
  both of its waits finished, and start again afterwards. A plain `stop` also ends the scan
  at its next block, but only `stop_for_wallet_change` marks the stop as one for a wallet
  change in the engine's log (`for_wallet_change`).
- With Tor on, take a broadcast guard before you broadcast a transaction (a migration
  transfer or any other) and keep it until the broadcast has returned:
  `Progress::broadcast_guard()` / `SlipstreamHandle::broadcast_guard()` (async), or
  `SlipstreamHandle::broadcast_guard_waiter()` then `BroadcastGuardWaiter::wait()` on a host
  thread (C/JNI wrappers: only the first call needs the handle, so the wait and the release
  stay out of your handle-call queue). It waits for the deferred fetch of the wallet's own
  transactions to stop and holds new ones back until shortly after the last guard is dropped,
  so the server cannot link the broadcast to them by timing. Check the sync state after the
  guard is ready, not before. With Tor off it is ready at once.
- Apply the two documented rules verbatim: visibility (§7.1) and the tx re-query rule
  (§5.4); use `busy_timeout` on your DB connections (§7.3).
- Treat `state == 2` as "offer retry" (call `start` again). Transient network trouble
  never reaches you — it's retried inside.
- Keep seeds/spending keys on your side of the boundary, always.
- Satisfy the AGPL for whatever you build on the engine, or hold a commercial license
  (§11) — settle this before you ship, especially for App Store distribution.

**You must never:**
- Compute progress from heights, smooth/clamp the reported progress, or add warm-up
  holds (§5, §5.1).
- Re-derive balances from notes/transactions or cache one across a restore (§7.2).
- Persist your own "is restoring" flag (§5.2) or invent an init-mode enum (§8 derives it).
- Build event-loss heuristics — the version counter is the loss-proof signal (§5.4).
- Fall back to a direct connection when the user asked for Tor (§8; the engine won't
  either).
- Persist, copy or share a prepared OHTTP sender context, or let the process be forked or
  snapshotted without calling `ohttp::sender_pool::clear()` first; call it when the app goes to
  the background too (§3.2.1).
- Share one anti-rollback storage between networks, or take the post-quantum keys, floor or
  minimum signing generation from anywhere but the app's release (§3.2.1).

## 10. What Slipstream deliberately does NOT do

Key management and derivation, transaction construction/signing/broadcasting, fee/UX
policy, exchange rates. For a full wallet SDK you add those with standard published
crates (`zcash_keys`, `zcash_client_backend`, a lightwalletd submit call) — all of them
operate on the same `data.db` slipstream maintains. The division is strict by design:
the engine can be audited, fuzzed and swapped as a pure sync component, and your SDK
keeps custody exactly where it already is.

## 11. Licensing — the other host responsibility

Slipstream is licensed under the **GNU Affero General Public License, version 3 only**
(`AGPL-3.0-only`). See `LICENSE`, shipped in the crate.

Hosting Slipstream is not mere aggregation: an SDK that links the engine and calls the
API in this document is a work based on Slipstream, and the AGPL governs the whole of
it. Concretely, if you convey your SDK or an application built on it to anyone:

- The **complete corresponding source** of that work must be offered to every recipient
  under the AGPL — including, per section 13, users who interact with it only over a
  network and never receive a copy.
- Keeping your source private, or licensing your SDK under other terms, is not
  available under the AGPL. This is a condition on conveying, not on use: private
  in-house deployment and modification carry no publication obligation.

**Apple App Store and equivalent channels.** App Store terms are widely held to be
incompatible with the AGPL's conditions. No section 7 additional permission is granted
to AGPL licensees for such channels — see `LICENSE-EXCEPTIONS.md` §2. Official Zodl
builds distributed there are released by Znewco under separate terms as copyright
holder; that permission does not extend to you. **If your SDK is destined for the App
Store, the AGPL is not a viable path** — resolve licensing before you build against
this document, not after.

**Commercial licensing.** If any of the above does not fit your project, Slipstream is
dual-licensed and commercial terms are available from Znewco, Inc. — see
`COMMERCIAL-LICENSE.md`. Use under the AGPL requires no registration, notification, or
fee.

Nothing here modifies the AGPL or grants any permission beyond it; `LICENSE` and
`LICENSE-EXCEPTIONS.md` govern. The dependency crates named in §10 (`zcash_keys`,
`zcash_client_backend`, and the rest of the librustzcash family) are separately licensed
under MIT/Apache-2.0 by their own copyright holders and are not affected by this section.

---

*Companions: `README.md` (what/why + versioning map) · `REVIEWING.md` (module map for
protocol engineers) · `cli/src/main.rs` `watch` (the reference host: everything in this
document, running, in ~200 lines).*
