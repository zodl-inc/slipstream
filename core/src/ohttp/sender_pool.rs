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

//! Prepared HPKE sender contexts for the hybrid suite, and the sealing statistics.
//!
//! Nearly all of a hybrid (MLKEM1024-P384) sealing is the KEM encapsulation and the key schedule,
//! which do not depend on the request. This module keeps a small per-process pool of those
//! request-independent halves ([`PreparedChunkedRequest`]) for each gateway, filled on background
//! threads of low priority, so that a request during a sync burst seals with AEAD alone.
//!
//! - **Per gateway key.** A pool holds contexts of one key configuration (suite, key id and
//!   public key). A new key configuration for the gateway (a classic one included) discards
//!   every context of the old one and stops its fill threads; so does `discard` (the key refused
//!   by the gateway) and [`clear`] (the host's call). Nothing is prepared again until the next
//!   key load or sealing. A sealing with another key configuration than the pool's (a second
//!   client of the gateway that still holds the key of before, during a rotation) leaves the
//!   pool alone and seals inline while the pool's key is in use (it gave a context within
//!   [`POOL_TAKEOVER_IDLE`], the lifetime of a context), so two keys in use at once never discard
//!   each other's contexts in turn; a pool whose key is no longer used is taken over by the key
//!   that seals.
//! - **Filled on use only.** A pool is filled up to [`POOL_TARGET`] when a key is loaded and
//!   again after a request is sealed, never on a timer: an idle app prepares nothing.
//! - **Single use, never persisted.** A context seals one request and is consumed by it. One
//!   older than [`CONTEXT_TTL`] by the monotonic clock or by the wall clock (which keeps counting
//!   while the device sleeps) is dropped unused, when the pool is next used (there is no timer).
//!   Contexts live in memory only and
//!   zeroize their secrets when dropped. A host must call [`clear`] before the process memory
//!   can be copied (a `fork` without `exec`, a snapshot of the process): two copies of a context
//!   would seal two requests under one key and nonce.
//! - **Checked.** A pooled context seals only through [`PreparedChunkedRequest::seal_for`], under
//!   the key configuration, post-quantum floor and suite pin current at that moment. When the
//!   pool is empty or its context is refused, the request is sealed inline with the checked
//!   sealing ([`encapsulate_chunked_request_checked`]), never unchecked.
//! - **Hybrid only.** The classic suite costs a fraction of a millisecond inline; it is never
//!   pooled.
//!
//! [`seal_stats`] counts sealings for the measurement of a sync burst (seals per burst, pool hit
//! rate, sealing latency). It holds counters and durations only: no request, host, key or
//! transaction data.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use zodl_ohttp_client::{
    ChunkedResponseOpener, Error, PqFloor, PreparedChunkedRequest, Suite, SuiteKeyConfig, SuitePin,
    encapsulate_chunked_request_checked, prepare_chunked_request_for,
};

/// The contexts a pool fills up to, per gateway.
pub const POOL_TARGET: usize = 16;
/// A context older than this is dropped instead of used (and not replaced until a request
/// needs the pool again).
pub const CONTEXT_TTL: Duration = Duration::from_secs(5 * 60);
/// The most background threads that fill one pool at a time on a device of more than
/// [`SMALL_DEVICE_CORES`] cores (also at most one less than its cores).
pub const MAX_FILL_THREADS: usize = 4;
/// The most fill threads on a device of at most [`SMALL_DEVICE_CORES`] cores.
pub const MAX_FILL_THREADS_SMALL_DEVICE: usize = 2;
/// Devices with at most this many cores fill with [`MAX_FILL_THREADS_SMALL_DEVICE`] threads.
pub const SMALL_DEVICE_CORES: usize = 4;
/// A sealing with another key than the pool's takes the pool over once the pool gave no context
/// for this long (its key is no longer in use); until then it seals inline. The lifetime of a
/// context: a pool idle that long holds nothing a request could still use, so a takeover wastes
/// no prepared context, and two keys that each seal now and then never take the pool from each
/// other in turn.
pub const POOL_TAKEOVER_IDLE: Duration = CONTEXT_TTL;
/// Sealings closer together than this count as one burst ([`SealStats`]).
pub const BURST_GAP: Duration = Duration::from_secs(1);

/// A prepared context and the wall-clock time it was prepared at.
struct Pooled {
    context: PreparedChunkedRequest,
    prepared_at: SystemTime,
}

impl Pooled {
    /// Whether the context is past [`CONTEXT_TTL`] by either clock: the monotonic one
    /// ([`PreparedChunkedRequest::age`]) or the wall clock, which keeps counting while the
    /// device sleeps. A wall clock that moved back before the preparation counts as expired.
    fn expired(&self, now: SystemTime) -> bool {
        expired(
            self.context.age(),
            now.duration_since(self.prepared_at).ok(),
        )
    }
}

/// [`Pooled::expired`] of its two ages (`None`: the wall clock reads before the preparation).
fn expired(monotonic: Duration, wall: Option<Duration>) -> bool {
    monotonic > CONTEXT_TTL || wall.is_none_or(|wall| wall > CONTEXT_TTL)
}

/// The pool of one gateway.
struct Slot {
    /// The key configuration its contexts are for.
    config: SuiteKeyConfig,
    /// Oldest first.
    contexts: Vec<Pooled>,
    /// Contexts being prepared by the fill threads right now.
    preparing: usize,
    /// Fill threads running for this pool.
    fillers: usize,
    /// When the pool last gave a context to a request (or was created): a pool that gave none
    /// for [`POOL_TAKEOVER_IDLE`] is no longer in use by its key.
    last_hit: Instant,
    /// This pool's own number: a fill thread works for the pool it was started for and stops
    /// as soon as that pool is gone (discarded, cleared, or replaced for another key).
    epoch: u64,
}

#[derive(Default)]
struct Pools {
    slots: HashMap<String, Slot>,
    next_epoch: u64,
}

impl Pools {
    fn epoch(&mut self) -> u64 {
        self.next_epoch += 1;
        self.next_epoch
    }
}

static POOLS: OnceLock<Mutex<Pools>> = OnceLock::new();

fn pools() -> MutexGuard<'static, Pools> {
    POOLS
        .get_or_init(|| Mutex::new(Pools::default()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn host_key(gateway_host: &str) -> String {
    gateway_host.to_ascii_lowercase()
}

fn pooled(config: &SuiteKeyConfig) -> bool {
    config.suite() == Suite::MlKem1024P384HkdfSha384Aes256Gcm
}

/// The gateway's pool for `config`, created or replaced (a pool of another key configuration is
/// discarded with its fill threads), and filled up to [`POOL_TARGET`] in the background. Called
/// only when a key is loaded and after a request was sealed: a pool nobody uses is never filled
/// again, and expired contexts are dropped here, at [`take`] and at [`pooled_contexts`], not
/// replaced until a request needs the pool. For a key configuration of the classic suite the
/// gateway's pool is discarded (a change from the hybrid key to a classic one leaves nothing).
pub(crate) fn prepare(gateway_host: &str, config: &SuiteKeyConfig) {
    let host = host_key(gateway_host);
    if !pooled(config) {
        discard(&host);
        return;
    }
    fill_up(gateway_host, config, true);
}

/// [`prepare`] after a sealing: fills the gateway's pool for `config` again, or creates it when
/// the gateway has none. A pool of another key configuration is left as it is while that key is
/// in use (the key loaded last owns the pool; this request's key is an older one still in
/// use), and taken over once it gave no context for [`POOL_TAKEOVER_IDLE`].
fn refill(gateway_host: &str, config: &SuiteKeyConfig) {
    if pooled(config) {
        fill_up(gateway_host, config, false);
    }
}

/// Fills the gateway's pool for the pooled `config` up to [`POOL_TARGET`] in the background. A
/// pool of another key configuration is discarded with `replace`, else left alone.
fn fill_up(gateway_host: &str, config: &SuiteKeyConfig, replace: bool) {
    let host = host_key(gateway_host);
    let mut pools = pools();
    if pools
        .slots
        .get(&host)
        .is_some_and(|slot| slot.config != *config)
    {
        // After a sealing: a pool of another key stays while that key is in use. One that gave
        // no context for a while is taken over (a client that got its key from another client
        // of the gateway never loads it, so it would otherwise seal inline for good).
        if !replace
            && pools
                .slots
                .get(&host)
                .is_some_and(|slot| slot.last_hit.elapsed() < POOL_TAKEOVER_IDLE)
        {
            return;
        }
        pools.slots.remove(&host);
    }
    let fresh = pools.epoch();
    let slot = pools.slots.entry(host.clone()).or_insert_with(|| Slot {
        config: config.clone(),
        contexts: Vec::new(),
        preparing: 0,
        fillers: 0,
        last_hit: Instant::now(),
        epoch: fresh,
    });
    let now = SystemTime::now();
    slot.contexts.retain(|c| !c.expired(now));
    let missing = POOL_TARGET.saturating_sub(slot.contexts.len() + slot.preparing);
    if missing == 0 || slot.fillers > 0 {
        return;
    }
    let threads = fill_threads().min(missing);
    slot.fillers = threads;
    let epoch = slot.epoch;
    drop(pools);
    for _ in 0..threads {
        let host = host.clone();
        let spawned = std::thread::Builder::new()
            .name("ohttp-ctx-fill".into())
            .spawn(move || fill(&host, epoch));
        if spawned.is_err() {
            // No thread: the requests seal inline. The filler count drops so that a later
            // request tries again.
            if let Some(slot) = self::pools()
                .slots
                .get_mut(&host_key(gateway_host))
                .filter(|slot| slot.epoch == epoch)
            {
                slot.fillers = slot.fillers.saturating_sub(1);
            }
        }
    }
}

/// How many threads fill a pool: one less than the cores, at least one, at most
/// [`MAX_FILL_THREADS_SMALL_DEVICE`] on a device of at most [`SMALL_DEVICE_CORES`] cores and
/// [`MAX_FILL_THREADS`] on a larger one (a single-core device fills with one thread). Never more
/// than the contexts missing.
fn fill_threads() -> usize {
    fill_threads_for(std::thread::available_parallelism().map_or(1, |n| n.get()))
}

fn fill_threads_for(cores: usize) -> usize {
    let max = if cores <= SMALL_DEVICE_CORES {
        MAX_FILL_THREADS_SMALL_DEVICE
    } else {
        MAX_FILL_THREADS
    };
    cores.saturating_sub(1).clamp(1, max)
}

/// One fill thread of the pool `epoch` of `host`: prepares contexts until the pool holds
/// [`POOL_TARGET`] (counting the ones other threads are preparing), the pool is gone (discarded,
/// cleared or replaced: a context prepared meanwhile is dropped), or a preparation fails.
fn fill(host: &str, epoch: u64) {
    lower_thread_priority();
    loop {
        let config = {
            let mut pools = pools();
            let Some(slot) = pools.slots.get_mut(host).filter(|slot| slot.epoch == epoch) else {
                return;
            };
            if slot.contexts.len() + slot.preparing >= POOL_TARGET {
                slot.fillers = slot.fillers.saturating_sub(1);
                return;
            }
            slot.preparing += 1;
            slot.config.clone()
        };
        let prepared = prepare_chunked_request_for(&config);
        let mut pools = pools();
        let Some(slot) = pools.slots.get_mut(host).filter(|slot| slot.epoch == epoch) else {
            // The pool is gone: the context is dropped (and zeroized).
            return;
        };
        slot.preparing = slot.preparing.saturating_sub(1);
        match prepared {
            Ok(context) if context.is_for(&slot.config) => slot.contexts.push(Pooled {
                context,
                prepared_at: SystemTime::now(),
            }),
            Ok(_) => {}
            Err(_) => {
                slot.fillers = slot.fillers.saturating_sub(1);
                return;
            }
        }
    }
}

/// Fill threads run at low priority, so that they never compete with the sync itself.
fn lower_thread_priority() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: plain system calls on the calling thread; no memory is passed.
    unsafe {
        // Lossless: a thread id is a positive `pid_t`, which fits `id_t`.
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        let _ = libc::setpriority(libc::PRIO_PROCESS, tid, 10);
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    // SAFETY: sets the quality of service of the calling thread only.
    unsafe {
        let _ = libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0);
    }
}

/// The oldest context for `config` in the gateway's pool that has not expired. Expired ones are
/// dropped on the way; a pool of another key configuration gives nothing and stays as it is.
fn take(gateway_host: &str, config: &SuiteKeyConfig) -> Option<PreparedChunkedRequest> {
    let host = host_key(gateway_host);
    let mut pools = pools();
    let slot = pools.slots.get_mut(&host)?;
    if slot.config != *config {
        return None;
    }
    let now = SystemTime::now();
    while !slot.contexts.is_empty() {
        let pooled = slot.contexts.remove(0);
        if !pooled.expired(now) && pooled.context.is_for(config) {
            slot.last_hit = Instant::now();
            return Some(pooled.context);
        }
    }
    None
}

/// Discards the gateway's pool (its key configuration was refused or replaced): its contexts
/// are dropped, its fill threads stop, and nothing is prepared again until the next
/// [`prepare`] for the gateway.
pub(crate) fn discard(gateway_host: &str) {
    pools().slots.remove(&host_key(gateway_host));
}

/// [`discard`] only when the gateway's pool is for `config`: a pool of another key
/// configuration (a newer key loaded meanwhile) stays as it is.
pub(crate) fn discard_if(gateway_host: &str, config: &SuiteKeyConfig) {
    let host = host_key(gateway_host);
    let mut pools = pools();
    if pools
        .slots
        .get(&host)
        .is_some_and(|slot| slot.config == *config)
    {
        pools.slots.remove(&host);
    }
}

/// Discards every prepared context of the process and stops every fill thread: nothing is
/// prepared again until a key is loaded or a request is sealed. A host calls it before the
/// process memory can be copied (a `fork` without `exec`, a snapshot or restored state of the
/// process), and may call it whenever it wants the memory back (the app going to the
/// background). A context being prepared at the moment of the call is dropped when it is done,
/// never pooled.
pub fn clear() {
    pools().slots.clear();
}

/// How many usable prepared contexts the gateway's pool holds now (for diagnostics and tests);
/// expired ones are dropped first.
pub fn pooled_contexts(gateway_host: &str) -> usize {
    let mut pools = pools();
    let Some(slot) = pools.slots.get_mut(&host_key(gateway_host)) else {
        return 0;
    };
    let now = SystemTime::now();
    slot.contexts.retain(|c| !c.expired(now));
    slot.contexts.len()
}

/// Seals the encoded request `encoded` for `config` under `floor` and the request's `pin`: with
/// a pooled context when the gateway's pool has one that the checked sealing accepts, else inline
/// with the checked sealing. Records the sealing in [`seal_stats`] and keeps the pool filled.
pub(crate) fn seal(
    gateway_host: &str,
    config: &SuiteKeyConfig,
    floor: PqFloor,
    pin: &mut SuitePin,
    encoded: &[u8],
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    let started = Instant::now();
    let mut path = SealPath::Inline;
    let mut result = None;
    if pooled(config) {
        path = SealPath::PoolMiss;
        if let Some(context) = take(gateway_host, config) {
            // A refused context is consumed and dropped; the request then seals inline under
            // the same checks.
            if let Ok(sealed) = context.seal_for(config, floor, pin, encoded) {
                path = SealPath::PoolHit;
                result = Some(sealed);
            }
        }
    }
    let sealed = match result {
        Some(sealed) => sealed,
        None => encapsulate_chunked_request_checked(config, floor, pin, encoded)?,
    };
    record(config.suite(), path, started.elapsed());
    refill(gateway_host, config);
    Ok(sealed)
}

/// How one request was sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SealPath {
    /// A suite that is not pooled, sealed inline.
    Inline,
    /// A pooled suite with a context from the pool.
    PoolHit,
    /// A pooled suite whose pool had no usable context: sealed inline.
    PoolMiss,
}

/// The upper bounds (exclusive), in microseconds, of the buckets of [`SealStats::latency_us`];
/// the last bucket counts everything at or above the last bound.
pub const LATENCY_BUCKETS_US: [u64; 10] = [
    100, 250, 500, 1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000,
];
/// The upper bounds (inclusive) of the buckets of [`SealStats::burst_sizes`]; the last bucket
/// counts every longer burst.
pub const BURST_BUCKETS: [u64; 8] = [1, 4, 8, 16, 32, 64, 128, 256];

/// Sealing statistics of the process since it started or since [`reset_seal_stats`]: counters
/// and durations only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealStats {
    /// Requests sealed under the classic suite.
    pub classic_seals: u64,
    /// Requests sealed under the hybrid suite.
    pub hybrid_seals: u64,
    /// Hybrid sealings that used a pooled context.
    pub pool_hits: u64,
    /// Hybrid sealings that found no usable pooled context and sealed inline.
    pub pool_misses: u64,
    /// Sealing time of every request (encoding excluded), in the buckets of
    /// [`LATENCY_BUCKETS_US`] plus one for the rest: `LATENCY_BUCKETS_US.len() + 1` counts.
    pub latency_us: Vec<u64>,
    /// The same for hybrid sealings with a pooled context.
    pub pooled_latency_us: Vec<u64>,
    /// The same for hybrid sealings without one.
    pub inline_hybrid_latency_us: Vec<u64>,
    /// The longest sealing, in microseconds.
    pub max_latency_us: u64,
    /// Finished bursts (sealings no more than [`BURST_GAP`] apart) by their number of sealings,
    /// in the buckets of [`BURST_BUCKETS`] plus one for longer ones.
    pub burst_sizes: Vec<u64>,
    /// The most sealings of one burst, the current one included.
    pub max_burst: u64,
    /// The sealings of the current burst so far.
    pub current_burst: u64,
    /// The pool misses of the current burst so far.
    pub current_burst_misses: u64,
}

impl SealStats {
    fn empty() -> Self {
        Self {
            latency_us: vec![0; LATENCY_BUCKETS_US.len() + 1],
            pooled_latency_us: vec![0; LATENCY_BUCKETS_US.len() + 1],
            inline_hybrid_latency_us: vec![0; LATENCY_BUCKETS_US.len() + 1],
            burst_sizes: vec![0; BURST_BUCKETS.len() + 1],
            ..Self::default()
        }
    }

    /// The share of hybrid sealings that used a pooled context, `None` before the first one.
    pub fn pool_hit_rate(&self) -> Option<f64> {
        let total = self.pool_hits + self.pool_misses;
        // A ratio for display: counts above 2^53 would round, which no process reaches.
        (total > 0).then_some(self.pool_hits as f64 / total as f64)
    }
}

impl std::fmt::Display for SealStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seals classic={} hybrid={} pool_hits={} pool_misses={} hit_rate={} max_latency_us={} \
             max_burst={} latency_us{:?}={:?} pooled{:?} inline_hybrid{:?} bursts{:?}={:?}",
            self.classic_seals,
            self.hybrid_seals,
            self.pool_hits,
            self.pool_misses,
            self.pool_hit_rate()
                .map_or_else(|| "-".to_owned(), |r| format!("{r:.3}")),
            self.max_latency_us,
            self.max_burst,
            LATENCY_BUCKETS_US,
            self.latency_us,
            self.pooled_latency_us,
            self.inline_hybrid_latency_us,
            BURST_BUCKETS,
            self.burst_sizes,
        )
    }
}

struct StatsState {
    stats: SealStats,
    last_seal: Option<Instant>,
}

static STATS: OnceLock<Mutex<StatsState>> = OnceLock::new();

fn stats() -> MutexGuard<'static, StatsState> {
    STATS
        .get_or_init(|| {
            Mutex::new(StatsState {
                stats: SealStats::empty(),
                last_seal: None,
            })
        })
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn latency_bucket(us: u64) -> usize {
    LATENCY_BUCKETS_US
        .iter()
        .position(|&bound| us < bound)
        .unwrap_or(LATENCY_BUCKETS_US.len())
}

fn burst_bucket(size: u64) -> usize {
    BURST_BUCKETS
        .iter()
        .position(|&bound| size <= bound)
        .unwrap_or(BURST_BUCKETS.len())
}

fn record(suite: Suite, path: SealPath, elapsed: Duration) {
    record_at(suite, path, elapsed, Instant::now());
}

fn record_at(suite: Suite, path: SealPath, elapsed: Duration, now: Instant) {
    let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
    let bucket = latency_bucket(us);
    let mut state = stats();
    let new_burst = state
        .last_seal
        .is_none_or(|last| now.saturating_duration_since(last) > BURST_GAP);
    state.last_seal = Some(now);
    let s = &mut state.stats;
    if new_burst && s.current_burst > 0 {
        s.burst_sizes[burst_bucket(s.current_burst)] += 1;
        s.current_burst = 0;
        s.current_burst_misses = 0;
    }
    s.current_burst += 1;
    s.max_burst = s.max_burst.max(s.current_burst);
    match suite {
        Suite::MlKem1024P384HkdfSha384Aes256Gcm => s.hybrid_seals += 1,
        _ => s.classic_seals += 1,
    }
    s.latency_us[bucket] += 1;
    match path {
        SealPath::PoolHit => {
            s.pool_hits += 1;
            s.pooled_latency_us[bucket] += 1;
        }
        SealPath::PoolMiss => {
            s.pool_misses += 1;
            s.current_burst_misses += 1;
            s.inline_hybrid_latency_us[bucket] += 1;
        }
        SealPath::Inline => {}
    }
    s.max_latency_us = s.max_latency_us.max(us);
}

/// The sealing statistics of the process (see [`SealStats`]).
pub fn seal_stats() -> SealStats {
    stats().stats.clone()
}

/// [`seal_stats`] as one JSON object, for an SDK's debug FFI (the on-device measurement of a
/// sync burst): the fields of [`SealStats`] by name, plus `pool_hit_rate` (null before the
/// first hybrid sealing) and the bucket bounds `latency_buckets_us` and `burst_buckets`. Only
/// with the feature `client-trace`, which the SDKs enable in debug builds only: release builds
/// carry no such call.
#[cfg(feature = "client-trace")]
pub fn seal_stats_json() -> String {
    let s = seal_stats();
    let list = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
    format!(
        "{{\"classic_seals\":{},\"hybrid_seals\":{},\"pool_hits\":{},\"pool_misses\":{},\
         \"pool_hit_rate\":{},\"max_latency_us\":{},\"max_burst\":{},\"current_burst\":{},\
         \"current_burst_misses\":{},\"latency_buckets_us\":[{}],\"latency_us\":[{}],\
         \"pooled_latency_us\":[{}],\"inline_hybrid_latency_us\":[{}],\"burst_buckets\":[{}],\
         \"burst_sizes\":[{}]}}",
        s.classic_seals,
        s.hybrid_seals,
        s.pool_hits,
        s.pool_misses,
        s.pool_hit_rate()
            .map_or_else(|| "null".to_owned(), |r| format!("{r:.4}")),
        s.max_latency_us,
        s.max_burst,
        s.current_burst,
        s.current_burst_misses,
        list(&LATENCY_BUCKETS_US),
        list(&s.latency_us),
        list(&s.pooled_latency_us),
        list(&s.inline_hybrid_latency_us),
        list(&BURST_BUCKETS),
        list(&s.burst_sizes),
    )
}

/// Starts the sealing statistics afresh (a measurement run calls it before the sync it measures).
pub fn reset_seal_stats() {
    let mut state = stats();
    state.stats = SealStats::empty();
    state.last_seal = None;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Serializes the tests that look at pool contents: [`clear`] empties every pool of the
    /// process.
    static POOL_TESTS: Mutex<()> = Mutex::new(());

    fn serialized() -> MutexGuard<'static, ()> {
        POOL_TESTS.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A context for `config` in `host`'s pool, prepared `wall_age` ago by the wall clock.
    fn insert_aged(host: &str, config: &SuiteKeyConfig, wall_age: Duration) {
        let context = prepare_chunked_request_for(config).expect("prepared");
        let mut pools = pools();
        let fresh = pools.epoch();
        let slot = pools.slots.entry(host_key(host)).or_insert_with(|| Slot {
            config: config.clone(),
            contexts: Vec::new(),
            preparing: 0,
            fillers: 0,
            last_hit: Instant::now(),
            epoch: fresh,
        });
        slot.contexts.push(Pooled {
            context,
            prepared_at: SystemTime::now() - wall_age,
        });
    }

    /// A hybrid (MLKEM1024-P384) public key: `pkRm` of the first known-answer vector of the
    /// client crate's hybrid suite (a public test vector).
    pub(crate) fn hybrid_public_key() -> Vec<u8> {
        hex::decode(include_str!("testdata/hybrid-pkrm.hex").trim()).expect("hex")
    }

    /// A key document with one hybrid configuration (`key_id`, HKDF-SHA384, AES-256-GCM).
    pub(crate) fn hybrid_document(key_id: u8, public_key: &[u8]) -> Vec<u8> {
        let mut config = vec![key_id];
        config.extend_from_slice(&0x0051u16.to_be_bytes());
        config.extend_from_slice(public_key);
        config.extend_from_slice(&4u16.to_be_bytes());
        config.extend_from_slice(&0x0002u16.to_be_bytes());
        config.extend_from_slice(&0x0002u16.to_be_bytes());
        let mut document = (config.len() as u16).to_be_bytes().to_vec();
        document.extend_from_slice(&config);
        document
    }

    pub(crate) fn hybrid_config(key_id: u8) -> SuiteKeyConfig {
        SuiteKeyConfig::select(
            &hybrid_document(key_id, &hybrid_public_key()),
            PqFloor::None,
        )
        .expect("hybrid key configuration")
    }

    /// A classic (X25519) key configuration.
    fn classic_config() -> SuiteKeyConfig {
        let mut document = vec![0u8, 41, 1, 0, 0x20];
        let mut base_point = [0u8; 32];
        base_point[0] = 9;
        document.extend_from_slice(&base_point);
        document.extend_from_slice(&[0, 4, 0, 1, 0, 1]);
        SuiteKeyConfig::select(&document, PqFloor::None).expect("classic")
    }

    /// Waits (bounded) until `host`'s pool holds `n` contexts.
    fn wait_for(host: &str, n: usize) -> bool {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if pooled_contexts(host) >= n {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn pool_fills_to_target_and_seals_from_it() {
        let _serialized = serialized();
        let host = "pool-fill.test";
        let config = hybrid_config(7);
        prepare(host, &config);
        assert!(
            wait_for(host, POOL_TARGET),
            "the pool fills in the background"
        );
        // Never above the target, whatever the number of threads.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(pooled_contexts(host), POOL_TARGET);

        let mut pin = SuitePin::new();
        let (sealed, _opener) =
            seal(host, &config, PqFloor::Pq1, &mut pin, b"request").expect("sealed");
        assert!(!sealed.is_empty());
        assert_eq!(pin.suite(), Some(Suite::MlKem1024P384HkdfSha384Aes256Gcm));
        discard(host);
        assert_eq!(pooled_contexts(host), 0);
    }

    /// `clear` while the fill threads run: the pool is empty at once and stays empty (no thread
    /// adds to it again), until the next `prepare`.
    #[test]
    fn clear_stops_the_fill_threads_until_the_next_prepare() {
        let _serialized = serialized();
        let host = "pool-clear.test";
        let config = hybrid_config(11);
        prepare(host, &config);
        assert!(wait_for(host, 1), "filling");
        clear();
        assert_eq!(pooled_contexts(host), 0);
        // Long enough for running fill threads to finish several preparations.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(pooled_contexts(host), 0, "no refill after clear");
        prepare(host, &config);
        assert!(wait_for(host, 1), "fills again after a prepare");
        discard(host);
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(pooled_contexts(host), 0, "no refill after discard");
    }

    /// A classic key after the hybrid one discards the hybrid contexts at once.
    #[test]
    fn a_classic_key_discards_the_hybrid_pool() {
        let _serialized = serialized();
        let host = "pool-to-classic.test";
        prepare(host, &hybrid_config(12));
        assert!(wait_for(host, 1));
        prepare(host, &classic_config());
        assert_eq!(pooled_contexts(host), 0);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(pooled_contexts(host), 0);
    }

    /// A context past the TTL by either clock is dropped, never used.
    #[test]
    fn contexts_expire_by_either_clock() {
        let _serialized = serialized();
        let ttl = CONTEXT_TTL;
        let second = Duration::from_secs(1);
        assert!(!expired(Duration::ZERO, Some(Duration::ZERO)));
        assert!(expired(ttl + second, Some(Duration::ZERO)), "monotonic");
        assert!(
            expired(Duration::ZERO, Some(ttl + second)),
            "wall clock (device sleep)"
        );
        assert!(expired(Duration::ZERO, None), "wall clock moved back");
        let host = "pool-ttl.test";
        let config = hybrid_config(13);
        insert_aged(host, &config, ttl + second);
        assert!(
            take(host, &config).is_none(),
            "a wall-expired context is dropped"
        );
        insert_aged(host, &config, ttl + second);
        assert_eq!(pooled_contexts(host), 0, "and not counted");
        insert_aged(host, &config, Duration::ZERO);
        assert!(take(host, &config).is_some());
        discard(host);
    }

    /// The oldest context is taken first, so that none ages out while newer ones are used.
    #[test]
    fn the_oldest_context_is_taken_first() {
        let _serialized = serialized();
        let host = "pool-order.test";
        let config = hybrid_config(14);
        insert_aged(host, &config, Duration::from_secs(60));
        insert_aged(host, &config, Duration::ZERO);
        let first_age = {
            let pools = pools();
            pools.slots[&host_key(host)].contexts[0].prepared_at
        };
        let taken = take(host, &config).expect("one");
        drop(taken);
        let left = pools().slots[&host_key(host)].contexts[0].prepared_at;
        assert!(left > first_age, "the older one went first");
        discard(host);
    }

    #[test]
    fn a_new_key_configuration_discards_the_old_contexts() {
        let _serialized = serialized();
        let host = "pool-rotate.test";
        let old = hybrid_config(1);
        prepare(host, &old);
        assert!(wait_for(host, 1));
        let new = hybrid_config(2);
        // Taking for another key configuration gives nothing; loading it discards the pool.
        assert!(take(host, &new).is_none());
        assert!(pooled_contexts(host) > 0);
        prepare(host, &new);
        assert!(take(host, &old).is_none());
        assert!(wait_for(host, 1));
        let context = take(host, &new).expect("a context of the new key");
        assert!(context.is_for(&new));
        assert!(!context.is_for(&old));
        discard(host);
    }

    /// Two clients of one gateway with different keys (a rotation): the requests of the one
    /// whose key is not the pool's seal inline and leave the pool of the key loaded last alone.
    #[test]
    fn two_keys_in_use_at_once_do_not_discard_each_others_contexts() {
        let _serialized = serialized();
        let host = "pool-two-keys.test";
        let (older, newer) = (hybrid_config(3), hybrid_config(4));
        prepare(host, &older);
        prepare(host, &newer);
        assert!(wait_for(host, POOL_TARGET));
        let encoded = b"request";
        for _ in 0..3 {
            let mut pin = SuitePin::new();
            seal(host, &older, PqFloor::Pq1, &mut pin, encoded).expect("sealed inline");
            // Still the newer key's pool, untouched.
            assert_eq!(pooled_contexts(host), POOL_TARGET);
            assert!(take(host, &older).is_none());
        }
        let context = take(host, &newer).expect("a context of the newer key");
        assert!(context.is_for(&newer));
        // A pool that gave no context for the lifetime of a context is no longer in use: the
        // sealing key takes it. (Not checked on a machine whose monotonic clock is younger.)
        let Some(long_ago) =
            Instant::now().checked_sub(POOL_TAKEOVER_IDLE + Duration::from_secs(1))
        else {
            discard(host);
            return;
        };
        // Just short of it, the pool still belongs to its key.
        if let Some(slot) = pools().slots.get_mut(host) {
            slot.last_hit = long_ago + Duration::from_secs(30);
        }
        let mut pin = SuitePin::new();
        seal(host, &older, PqFloor::Pq1, &mut pin, encoded).expect("sealed inline");
        assert!(take(host, &older).is_none());
        if let Some(slot) = pools().slots.get_mut(host) {
            slot.last_hit = long_ago;
        }
        let mut pin = SuitePin::new();
        seal(host, &older, PqFloor::Pq1, &mut pin, encoded).expect("sealed inline");
        assert!(wait_for(host, 1));
        assert!(take(host, &older).is_some());
        assert!(take(host, &newer).is_none());
        // Without a pool the sealing key gets one.
        discard(host);
        let mut pin = SuitePin::new();
        seal(host, &older, PqFloor::Pq1, &mut pin, encoded).expect("sealed inline");
        assert!(wait_for(host, 1));
        assert!(take(host, &older).is_some());
        discard(host);
    }

    /// A refused key discards its own pool only: the pool of a newer key stays.
    #[test]
    fn a_refused_key_discards_only_its_own_pool() {
        let _serialized = serialized();
        let host = "pool-refused.test";
        let (refused, newer) = (hybrid_config(5), hybrid_config(6));
        prepare(host, &newer);
        assert!(wait_for(host, 1));
        discard_if(host, &refused);
        assert!(pooled_contexts(host) > 0);
        discard_if(host, &newer);
        assert_eq!(pooled_contexts(host), 0);
        assert!(take(host, &newer).is_none());
    }

    #[test]
    fn a_pooled_context_never_seals_across_a_pin() {
        let _serialized = serialized();
        let host = "pool-pin.test";
        let config = hybrid_config(3);
        prepare(host, &config);
        assert!(wait_for(host, 1));
        // A request pinned to the classic suite by an earlier attempt is never sealed hybrid:
        // the pooled context is refused (and consumed), and so is the inline sealing.
        let mut pin = SuitePin::from_suite(Some(Suite::X25519HkdfSha256Aes128Gcm));
        let before = pooled_contexts(host);
        assert!(seal(host, &config, PqFloor::None, &mut pin, b"request").is_err());
        assert!(pooled_contexts(host) <= before);
        assert_eq!(pin.suite(), Some(Suite::X25519HkdfSha256Aes128Gcm));
        discard(host);
    }

    #[test]
    fn the_classic_suite_is_never_pooled() {
        let _serialized = serialized();
        let host = "pool-classic.test";
        let config = classic_config();
        prepare(host, &config);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(pooled_contexts(host), 0);
        let mut pin = SuitePin::new();
        seal(host, &config, PqFloor::None, &mut pin, b"request").expect("inline");
        assert_eq!(pooled_contexts(host), 0);
    }

    #[cfg(feature = "client-trace")]
    #[test]
    fn seal_stats_json_is_one_object_of_numbers() {
        let json = seal_stats_json();
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert!(value["hybrid_seals"].is_u64());
        assert_eq!(
            value["latency_buckets_us"].as_array().map(Vec::len),
            Some(LATENCY_BUCKETS_US.len())
        );
        assert_eq!(
            value["latency_us"].as_array().map(Vec::len),
            Some(LATENCY_BUCKETS_US.len() + 1)
        );
    }

    #[test]
    fn fill_threads_follow_the_device_size() {
        assert_eq!(fill_threads_for(1), 1);
        assert_eq!(fill_threads_for(2), 1);
        assert_eq!(fill_threads_for(3), 2);
        assert_eq!(fill_threads_for(4), 2);
        assert_eq!(fill_threads_for(6), 4);
        assert_eq!(fill_threads_for(8), 4);
        assert_eq!(fill_threads_for(64), 4);
    }

    #[test]
    fn stats_count_bursts_hits_and_latency() {
        // `record_at` with explicit instants: no other test's sealings are timed this way, but
        // they share the counters, so only the burst bookkeeping is checked exactly.
        let t0 = Instant::now();
        let hybrid = Suite::MlKem1024P384HkdfSha384Aes256Gcm;
        let before = seal_stats();
        record_at(hybrid, SealPath::PoolHit, Duration::from_micros(50), t0);
        record_at(hybrid, SealPath::PoolMiss, Duration::from_micros(3_000), t0);
        let after = seal_stats();
        assert!(after.pool_hits > before.pool_hits);
        assert!(after.pool_misses > before.pool_misses);
        assert!(after.max_latency_us >= 3_000);
        assert_eq!(latency_bucket(50), 0);
        assert_eq!(latency_bucket(3_000), 5);
        assert_eq!(latency_bucket(1_000_000), LATENCY_BUCKETS_US.len());
        assert_eq!(burst_bucket(1), 0);
        assert_eq!(burst_bucket(5), 2);
        assert_eq!(burst_bucket(10_000), BURST_BUCKETS.len());
        let stats = SealStats {
            pool_hits: 3,
            pool_misses: 1,
            ..SealStats::empty()
        };
        assert_eq!(stats.pool_hit_rate(), Some(0.75));
        assert_eq!(SealStats::empty().pool_hit_rate(), None);
        let shown = stats.to_string();
        assert!(shown.contains("hit_rate=0.750"));
    }
}
