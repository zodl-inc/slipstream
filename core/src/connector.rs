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

//! Lightwalletd connection factory honoring the old SDK's per-call Tor policy.
//!
//! Mirrors the old SDK's `ServiceMode`: the **bulk** block fetch is ALWAYS direct (the old
//! SDK's `blockStream` uses `.direct` — public range data, too high-volume for Tor; per-user
//! exposure (IP + birthday) is identical with or without Tor). Wallet-**identifying** metadata
//! (treestate, latest-block, lightd info) goes over **isolated Tor circuits** when Tor is on.
//!
//! Tor is transport-only — the bytes written to the wallet DB are identical either way, so the
//! golden + darkside oracles are unaffected.
//!
//! Runtime model (T-Tor.0, GO): the engine OWNS its arti [`TorConn`], bootstrapped on the
//! engine's own tokio runtime (`Client::create` binds to `PreferredRuntime::current()`), so no
//! `block_on` and no cross-runtime polling — see `tests/tor_runtime_spike.rs`.

use std::path::Path;

use tonic::transport::Uri;
use zcash_client_backend::tor::Client as TorClient;

use crate::{
    config::Endpoint,
    error::SlipstreamError,
    grpc::{self, LwdClient},
};

/// Why a lightwalletd connection is being opened — selects direct vs Tor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnPurpose {
    /// Bulk compact-block download. ALWAYS direct, even with Tor on (mirrors `blockStream(.direct)`).
    BulkFetch,
    /// Wallet-identifying metadata (treestate, latest-block, tip). Isolated Tor (`.uniqueTor`).
    MetadataUnique,
    /// Server validation / lightd info. Default Tor circuit (`.defaultTor`).
    MetadataDefault,
}

/// Which Tor circuit a purpose uses, or `None` for direct. This is the single source of the
/// per-call policy (mirrors the old SDK's `ServiceMode` mapping); [`Connector::connect`] uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TorMode {
    Isolated,
    Default,
}

fn tor_mode(purpose: ConnPurpose) -> Option<TorMode> {
    match purpose {
        ConnPurpose::BulkFetch => None, // always direct
        ConnPurpose::MetadataUnique => Some(TorMode::Isolated),
        ConnPurpose::MetadataDefault => Some(TorMode::Default),
    }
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
/// returned after all attempts is still `Transport` (transient) — every higher resilience layer
/// (scan treestate retry, the per-range enhancement's non-fatal defer, the initial-pass
/// never-Error retry loop) still stacks on top. 3 attempts ⇒ ≤45s worst case vs the old single
/// ~58s-then-fail, and ~0 overhead in the healthy case (attempt 1 connects fast).
const TOR_CONNECT_ATTEMPTS: u32 = 3;

/// Deadline for one Tor bootstrap attempt. librustzcash's Tor timeouts only cover connections
/// made AFTER bootstrap; arti's directory bootstrap itself retries (128 attempts, growing jittered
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
pub(crate) const TOR_BOOTSTRAP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Runs `fut` with a `deadline`; an overrun is a transient [`SlipstreamError::Transport`] naming
/// `what`, and the future is dropped.
pub(crate) async fn with_deadline<T>(
    deadline: std::time::Duration,
    what: &str,
    fut: impl std::future::Future<Output = Result<T, SlipstreamError>>,
) -> Result<T, SlipstreamError> {
    tokio::time::timeout(deadline, fut)
        .await
        .unwrap_or_else(|_| {
            Err(SlipstreamError::Transport(format!(
                "{what}: exceeded {}s",
                deadline.as_secs()
            )))
        })
}

/// A bootstrapped arti Tor client, owned by the engine and driven on its own runtime.
#[derive(Clone)]
pub struct TorConn {
    client: TorClient,
}

impl TorConn {
    /// Bootstrap a Tor client on the CURRENT (engine's) runtime, from `tor_dir`.
    /// Performs the one-time Tor bootstrap, bounded by `TOR_BOOTSTRAP_TIMEOUT`; call once at
    /// sync start when Tor is enabled.
    pub async fn bootstrap(
        tor_dir: &Path,
        dangerously_trust_everyone: bool,
    ) -> Result<Self, SlipstreamError> {
        let create = async {
            TorClient::create(tor_dir, |permissions| {
                if dangerously_trust_everyone {
                    permissions.dangerously_trust_everyone();
                }
            })
            .await
            .map_err(|e| SlipstreamError::Transport(format!("tor bootstrap: {e}")))
        };
        let client = with_deadline(TOR_BOOTSTRAP_TIMEOUT, "tor bootstrap", create).await?;
        Ok(Self { client })
    }

    async fn connect(
        &self,
        mode: TorMode,
        endpoint: &Endpoint,
    ) -> Result<LwdClient, SlipstreamError> {
        let uri: Uri = endpoint
            .uri()
            .parse()
            .map_err(|e| SlipstreamError::Config(format!("bad endpoint uri for tor: {e}")))?;

        // Bounded circuit build + retry on a FRESH circuit (see TOR_CONNECT_* docs). A stuck
        // circuit is cut at TOR_CONNECT_TIMEOUT and the next attempt draws a new isolated circuit,
        // instead of blocking on arti's long internal timeout. The healthy case connects on
        // attempt 1 with no added latency.
        let mut last_err: Option<String> = None;
        for attempt in 1..=TOR_CONNECT_ATTEMPTS {
            // `.uniqueTor` = a fresh isolated circuit EACH attempt (so a retry escapes a stuck
            // circuit); `.defaultTor` = the default circuit.
            let client = match mode {
                TorMode::Isolated => self.client.isolated_client(),
                TorMode::Default => self.client.clone(),
            };
            match tokio::time::timeout(
                TOR_CONNECT_TIMEOUT,
                client.connect_to_lightwalletd(uri.clone(), false),
            )
            .await
            {
                Ok(Ok(c)) => return Ok(c),
                Ok(Err(e)) => {
                    tracing::warn!(attempt, err = %e, "tor connect failed — retrying on a fresh circuit");
                    last_err = Some(format!("tor connect: {e}"));
                }
                Err(_elapsed) => {
                    tracing::warn!(
                        attempt,
                        timeout_secs = TOR_CONNECT_TIMEOUT.as_secs(),
                        "tor circuit build timed out — retrying on a fresh circuit"
                    );
                    last_err = Some(format!(
                        "tor connect: circuit build exceeded {}s",
                        TOR_CONNECT_TIMEOUT.as_secs()
                    ));
                }
            }
        }
        // Still transient — callers retry/defer (the build never silently de-anonymises to direct).
        Err(SlipstreamError::Transport(last_err.unwrap_or_else(|| {
            "tor connect: failed to obtain a circuit".to_string()
        })))
    }
}

/// Builds lightwalletd clients honoring the per-call Tor policy.
#[derive(Clone)]
pub struct Connector {
    endpoint: Endpoint,
    tor: Option<TorConn>,
}

impl Connector {
    /// Tor-off: every purpose dials directly.
    pub fn direct(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            tor: None,
        }
    }

    /// Tor-on: metadata over Tor, bulk still direct.
    pub fn with_tor(endpoint: Endpoint, tor: TorConn) -> Self {
        Self {
            endpoint,
            tor: Some(tor),
        }
    }

    /// Open a lightwalletd client for `purpose`.
    pub async fn connect(&self, purpose: ConnPurpose) -> Result<LwdClient, SlipstreamError> {
        connect_via(&self.endpoint, self.tor.as_ref(), purpose).await
    }
}

/// Free-function form of [`Connector::connect`] for call sites that already thread `endpoint`
/// (from `EngineConfig`) and an optional Tor handle separately — avoids restructuring the run
/// path around the bundled [`Connector`]. Same per-call policy: bulk → direct; metadata → Tor
/// when `tor` is `Some`. The bulk path (`tor_mode == None`) stays on the plain direct client even
/// with Tor on, mirroring the old SDK's `blockStream(.direct)`.
pub async fn connect_via(
    endpoint: &Endpoint,
    tor: Option<&TorConn>,
    purpose: ConnPurpose,
) -> Result<LwdClient, SlipstreamError> {
    match (tor, tor_mode(purpose)) {
        (Some(t), Some(mode)) => t.connect(mode, endpoint).await,
        _ => connect_direct_with_retry(endpoint).await,
    }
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
pub async fn connect_direct_with_retry(endpoint: &Endpoint) -> Result<LwdClient, SlipstreamError> {
    retry_transient(
        || grpc::connect(endpoint),
        DIRECT_CONNECT_ATTEMPTS,
        direct_connect_backoff,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_is_always_direct() {
        // Even when Tor is on, bulk fetch carries no Tor circuit (mirrors blockStream(.direct)).
        assert_eq!(tor_mode(ConnPurpose::BulkFetch), None);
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
    /// network within a couple of minutes, and is longer than a single circuit connect.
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
        let err = with_deadline(
            TOR_BOOTSTRAP_TIMEOUT,
            "tor bootstrap",
            std::future::pending::<Result<(), SlipstreamError>>(),
        )
        .await
        .expect_err("a stuck bootstrap must time out");
        assert_eq!(started.elapsed(), TOR_BOOTSTRAP_TIMEOUT);
        assert!(matches!(err, SlipstreamError::Transport(_)), "got: {err}");
        assert!(err.is_transient());
    }

    #[tokio::test(start_paused = true)]
    async fn with_deadline_passes_through_a_result_in_time() {
        let ok = with_deadline(TOR_BOOTSTRAP_TIMEOUT, "tor bootstrap", async { Ok(7u8) }).await;
        assert_eq!(ok.expect("in time"), 7);
        let err = with_deadline(TOR_BOOTSTRAP_TIMEOUT, "tor bootstrap", async {
            Err::<u8, _>(SlipstreamError::Config("bad dir".into()))
        })
        .await
        .expect_err("an inner error passes through");
        assert!(matches!(err, SlipstreamError::Config(_)));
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
}
