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

//! One third-party host list per configured network.
//!
//! A host that is not carried by the list of its network is refused: it is never reached by
//! another route (not directly, not through another network's list).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use zodl_ohttp_client::{
    HostListRefresh, MAX_THIRD_PARTY_HOSTS_BYTES, Network, NoHostList, OhttpNetworks,
    RefreshOutcome, Request, Response, ThirdPartyHosts,
};

use super::{Dialer, HttpRoundTripError, NetworkType, http_round_trip_with_dispatch};

/// The longest one refresh exchange may take. Well under the library's five-minute abandonment
/// bound.
pub const HOST_LIST_REFRESH_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a refresh exchange produced no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExchangeFailure {
    /// The answer went past the size ceiling.
    TooLarge,
    /// Any other failure, or a give-up.
    Other,
}

/// Fails a begun refresh when dropped while it is still held, so a refresh that is dropped
/// mid-exchange frees its list at once and counts as a failure.
struct FailOnDrop<'a> {
    hosts: &'a ThirdPartyHosts,
    refresh: Option<HostListRefresh>,
}

impl Drop for FailOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(refresh) = self.refresh.take() {
            let _ = self.hosts.fail_refresh(refresh, None);
        }
    }
}

/// `https://<authority><path>` and the headers of `request`, as `http_round_trip_with_dispatch`
/// takes them.
fn round_trip_parts(request: &Request) -> (String, Vec<(String, String)>) {
    (
        format!("https://{}{}", request.authority, request.path),
        request.headers.clone(),
    )
}

/// The third-party host lists of the configured networks: one [`ThirdPartyHosts`] for each
/// network that has an OHTTP configuration, each built from the same bootstrap list and kept
/// apart from the others. A host that a network's list does not carry is refused and is never
/// reached another way.
///
/// The type holds no host name of its own, so its `Debug` output shows none.
#[derive(Debug)]
pub struct ThirdPartyHostLists {
    networks: Arc<OhttpNetworks>,
    mainnet: Option<ThirdPartyHosts>,
    testnet: Option<ThirdPartyHosts>,
}

/// The shared crate's network for a chain network, or `None` for one that has no OHTTP.
fn ohttp_network(network: NetworkType) -> Option<Network> {
    match network {
        NetworkType::Main => Some(Network::Mainnet),
        NetworkType::Test => Some(Network::Testnet),
        NetworkType::Regtest => None,
    }
}

impl ThirdPartyHostLists {
    /// Builds a list from `bootstrap` for each network that `networks` configures. A host that
    /// is not carried by a list is refused and never reached another way.
    pub fn new<S: AsRef<str>>(networks: Arc<OhttpNetworks>, bootstrap: &[S]) -> Self {
        let build = |network: Network| {
            networks
                .get(network)
                .map(|_| ThirdPartyHosts::new(bootstrap))
        };
        let mainnet = build(Network::Mainnet);
        let testnet = build(Network::Testnet);
        Self {
            networks,
            mainnet,
            testnet,
        }
    }

    /// The OHTTP configuration these lists were built for. A host that is not carried is
    /// refused and never reached another way.
    pub fn networks(&self) -> &Arc<OhttpNetworks> {
        &self.networks
    }

    /// The list of `network`, or `None` when the network has no OHTTP configuration. A host
    /// that the list does not carry is refused and never reached another way.
    pub fn hosts(&self, network: NetworkType) -> Option<&ThirdPartyHosts> {
        match ohttp_network(network)? {
            Network::Mainnet => self.mainnet.as_ref(),
            Network::Testnet => self.testnet.as_ref(),
        }
    }

    /// The gateway host of `network`, or `None` when the network has no OHTTP configuration.
    /// The gateway is reached through its OHTTP configuration; it is not part of the list, and
    /// a host that is not carried is refused and never reached another way.
    pub fn gateway_host(&self, network: NetworkType) -> Option<&str> {
        self.networks
            .get(ohttp_network(network)?)
            .map(|config| config.gateway_host())
    }

    /// Runs one refresh of the list of `network` when one is due. Nothing calls this by
    /// itself: the caller decides when. The request goes through the relay and gateway of
    /// `network`'s OHTTP configuration, over `dialer`, and is given up after
    /// [`HOST_LIST_REFRESH_TIMEOUT`]. A failure keeps the list held.
    pub async fn refresh(&self, network: NetworkType, dialer: Dialer) -> RefreshOutcome {
        let Some(gateway_host) = self.gateway_host(network).map(str::to_owned) else {
            return RefreshOutcome::NotDue;
        };
        let networks = Arc::clone(&self.networks);
        self.refresh_with(network, move |request| async move {
            let (url, headers) = round_trip_parts(&request);
            let exchange = http_round_trip_with_dispatch(
                &networks,
                &gateway_host,
                network,
                dialer,
                &request.method,
                &url,
                &headers,
                &request.body,
                MAX_THIRD_PARTY_HOSTS_BYTES,
                || {},
            );
            match tokio::time::timeout(HOST_LIST_REFRESH_TIMEOUT, exchange).await {
                Ok(Ok((status, headers, body))) => Ok(Response {
                    status,
                    headers,
                    body,
                }),
                Ok(Err(HttpRoundTripError::ResponseTooLarge(_))) => Err(ExchangeFailure::TooLarge),
                Ok(Err(HttpRoundTripError::Failed(_))) | Err(_) => Err(ExchangeFailure::Other),
            }
        })
        .await
    }

    /// Refreshes the list of `network` through `exchange`, which sends the inner request and
    /// returns the gateway's answer. Nothing is held across the `await`; if the returned future
    /// is dropped mid-exchange, the refresh fails at once.
    async fn refresh_with<F, Fut>(&self, network: NetworkType, exchange: F) -> RefreshOutcome
    where
        F: FnOnce(Request) -> Fut,
        Fut: Future<Output = Result<Response, ExchangeFailure>>,
    {
        let (Some(hosts), Some(gateway_host)) = (self.hosts(network), self.gateway_host(network))
        else {
            return RefreshOutcome::NotDue;
        };
        let Some(refresh) = hosts.begin_refresh() else {
            return if hosts.is_refreshing() {
                RefreshOutcome::Running
            } else {
                RefreshOutcome::NotDue
            };
        };
        let request = refresh.request(gateway_host);
        let mut guard = FailOnDrop {
            hosts,
            refresh: Some(refresh),
        };
        let answer = exchange(request).await;
        let Some(refresh) = guard.refresh.take() else {
            return RefreshOutcome::Superseded;
        };
        match answer {
            Ok(response) => hosts.finish_refresh(refresh, Some(&response)),
            Err(ExchangeFailure::TooLarge) => {
                hosts.fail_refresh(refresh, Some(NoHostList::TooLarge))
            }
            Err(ExchangeFailure::Other) => hosts.fail_refresh(refresh, None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::ohttp::tests::{
        example_networks, example_testnet_with_another_signer, mainnet_gateway, testnet_gateway,
    };

    #[test]
    fn each_configured_network_gets_its_own_list_from_the_bootstrap() {
        let lists = ThirdPartyHostLists::new(
            Arc::new(example_networks()),
            &["Vote.Example.org", "https://not-a-host/"],
        );
        for network in [NetworkType::Main, NetworkType::Test] {
            let hosts = lists.hosts(network).expect("configured");
            assert_eq!(hosts.bootstrap_len(), 1);
            assert_eq!(
                hosts.carried_authority("VOTE.example.ORG").as_deref(),
                Some("vote.example.org")
            );
            assert!(!hosts.is_carried("evil.vote.example.org"));
        }
        assert!(lists.hosts(NetworkType::Regtest).is_none());
        assert!(lists.gateway_host(NetworkType::Regtest).is_none());
        assert_eq!(
            lists.gateway_host(NetworkType::Main),
            Some(mainnet_gateway())
        );
        assert_eq!(
            lists.gateway_host(NetworkType::Test),
            Some(testnet_gateway())
        );
        assert!(!std::ptr::eq(
            lists.hosts(NetworkType::Main).expect("mainnet"),
            lists.hosts(NetworkType::Test).expect("testnet"),
        ));
    }

    #[test]
    fn a_network_without_ohttp_has_no_list() {
        let lists = ThirdPartyHostLists::new(
            Arc::new(example_testnet_with_another_signer()),
            &["vote.example.org"],
        );
        assert!(lists.hosts(NetworkType::Main).is_none());
        assert!(lists.gateway_host(NetworkType::Main).is_none());
        assert!(lists.hosts(NetworkType::Test).is_some());
    }

    #[test]
    fn the_lists_keep_their_configuration_and_show_no_name() {
        let networks = Arc::new(example_networks());
        let lists = ThirdPartyHostLists::new(Arc::clone(&networks), &["vote.example.org"]);
        assert!(Arc::ptr_eq(lists.networks(), &networks));
        let shown = format!("{lists:?}");
        assert!(!shown.contains("vote.example.org"));
        assert!(!shown.contains(mainnet_gateway()));
    }

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use zodl_ohttp_client::{NoHostList, RefreshOutcome, Request, Response};

    fn lists() -> ThirdPartyHostLists {
        ThirdPartyHostLists::new(Arc::new(example_networks()), &["bootstrap.example.org"])
    }

    fn list_body(hosts: &[&str]) -> Vec<u8> {
        let entries: Vec<String> = hosts
            .iter()
            .map(|host| format!(r#"{{"host":"{host}","routes":["* /*"]}}"#))
            .collect();
        format!(
            r#"{{"version":1,"revision":"r1","scope":"all","max_age_secs":300,"hosts":[{}]}}"#,
            entries.join(",")
        )
        .into_bytes()
    }

    type Answer = Result<Response, ExchangeFailure>;

    fn answer(status: u16, body: Vec<u8>) -> Answer {
        Ok(Response {
            status,
            headers: Vec::new(),
            body,
        })
    }

    /// An exchange that counts its calls and answers `result`.
    fn counting(
        calls: &Arc<AtomicUsize>,
        result: Answer,
    ) -> impl FnOnce(Request) -> std::future::Ready<Answer> {
        let calls = Arc::clone(calls);
        move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(result)
        }
    }

    #[tokio::test]
    async fn a_refresh_asks_its_own_gateway_and_installs_the_list() {
        let lists = lists();
        let outcome = lists
            .refresh_with(NetworkType::Test, |request| {
                assert_eq!(request.method, "GET");
                assert_eq!(request.authority, testnet_gateway());
                assert_eq!(request.path, "/ohttp-gateway/v1/third-party-hosts");
                assert!(request.headers.is_empty());
                assert!(request.body.is_empty());
                std::future::ready(answer(200, list_body(&["vote.example.org"])))
            })
            .await;
        assert_eq!(outcome, RefreshOutcome::Updated);
        let testnet = lists.hosts(NetworkType::Test).expect("testnet");
        assert!(testnet.is_carried("vote.example.org"));
        assert!(!testnet.is_carried("bootstrap.example.org"));
        let mainnet = lists.hosts(NetworkType::Main).expect("mainnet");
        assert!(mainnet.held().is_none());
        assert!(mainnet.is_carried("bootstrap.example.org"));
    }

    #[tokio::test]
    async fn a_held_list_is_revalidated_and_not_modified() {
        let lists = lists();
        let first = |_| std::future::ready(answer(200, list_body(&["vote.example.org"])));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, first).await,
            RefreshOutcome::Updated
        );
        let testnet = lists.hosts(NetworkType::Test).expect("testnet");
        assert!(testnet.report_unknown_authority("vote.example.org"));
        let revalidate = |request: Request| {
            assert_eq!(
                request.headers,
                vec![("if-none-match".to_string(), "\"r1\"".to_string())]
            );
            std::future::ready(answer(304, Vec::new()))
        };
        assert_eq!(
            lists.refresh_with(NetworkType::Test, revalidate).await,
            RefreshOutcome::NotModified
        );
        assert!(testnet.is_carried("vote.example.org"));
    }

    /// The SDK route awaits `refresh` inside a `Send` future, so the lists have to be shareable
    /// and the future of `refresh` has to stay `Send`.
    #[test]
    fn the_lists_are_send_and_sync_and_the_refresh_future_is_send() {
        fn assert_send_sync<T: Send + Sync>() {}
        fn assert_send<T: Send>(_: &T) {}

        assert_send_sync::<ThirdPartyHostLists>();
        let lists = lists();
        let fut = lists.refresh(NetworkType::Test, Dialer::Direct);
        assert_send(&fut);
    }

    #[tokio::test]
    async fn a_fresh_list_is_not_fetched_again() {
        let lists = lists();
        let calls = Arc::new(AtomicUsize::new(0));
        let first = counting(&calls, answer(200, list_body(&["vote.example.org"])));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, first).await,
            RefreshOutcome::Updated
        );
        let second = counting(&calls, answer(200, list_body(&[])));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, second).await,
            RefreshOutcome::NotDue
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_exchange_keeps_the_list_and_backs_off() {
        let lists = lists();
        let calls = Arc::new(AtomicUsize::new(0));
        let failed = counting(&calls, Err(ExchangeFailure::Other));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, failed).await,
            RefreshOutcome::Kept(None)
        );
        assert!(
            lists
                .hosts(NetworkType::Test)
                .expect("testnet")
                .is_carried("bootstrap.example.org")
        );
        let again = counting(&calls, answer(200, list_body(&[])));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, again).await,
            RefreshOutcome::NotDue
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_answer_past_the_ceiling_is_no_list() {
        let lists = lists();
        let calls = Arc::new(AtomicUsize::new(0));
        let too_large = counting(&calls, Err(ExchangeFailure::TooLarge));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, too_large).await,
            RefreshOutcome::Kept(Some(NoHostList::TooLarge))
        );
    }

    #[tokio::test]
    async fn a_gateway_that_publishes_no_list_keeps_the_bootstrap() {
        let lists = lists();
        let calls = Arc::new(AtomicUsize::new(0));
        let not_found = counting(&calls, answer(404, Vec::new()));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, not_found).await,
            RefreshOutcome::Kept(Some(NoHostList::Status(404)))
        );
        assert!(
            lists
                .hosts(NetworkType::Test)
                .expect("testnet")
                .is_carried("bootstrap.example.org")
        );
    }

    #[tokio::test]
    async fn a_network_without_ohttp_never_refreshes() {
        let lists = ThirdPartyHostLists::new(
            Arc::new(example_testnet_with_another_signer()),
            &["bootstrap.example.org"],
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let never = counting(&calls, answer(200, list_body(&[])));
        assert_eq!(
            lists.refresh_with(NetworkType::Main, never).await,
            RefreshOutcome::NotDue
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn while_one_refresh_runs_another_reports_running() {
        let lists = lists();
        let hosts = lists.hosts(NetworkType::Test).expect("testnet");
        let running = hosts.begin_refresh().expect("due");
        let calls = Arc::new(AtomicUsize::new(0));
        let second = counting(&calls, answer(200, list_body(&[])));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, second).await,
            RefreshOutcome::Running
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let _ = hosts.fail_refresh(running, None);
    }

    #[tokio::test]
    async fn a_refresh_dropped_mid_exchange_fails_at_once() {
        let lists = lists();
        let stalled = lists.refresh_with(NetworkType::Test, |_| std::future::pending::<Answer>());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), stalled)
                .await
                .is_err()
        );
        let hosts = lists.hosts(NetworkType::Test).expect("testnet");
        assert!(!hosts.is_refreshing());
        // The drop counted as a failure: the backoff holds the next refresh back.
        let calls = Arc::new(AtomicUsize::new(0));
        let next = counting(&calls, answer(200, list_body(&[])));
        assert_eq!(
            lists.refresh_with(NetworkType::Test, next).await,
            RefreshOutcome::NotDue
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_round_trip_takes_the_request_as_a_url_and_its_headers() {
        let request = zodl_ohttp_client::third_party_hosts_request("gw.example", Some("r1"));
        let (url, headers) = round_trip_parts(&request);
        assert_eq!(url, "https://gw.example/ohttp-gateway/v1/third-party-hosts");
        assert_eq!(
            headers,
            vec![("if-none-match".to_string(), "\"r1\"".to_string())]
        );
    }

    #[test]
    fn the_refresh_timeout_stays_far_below_the_abandonment_bound() {
        assert_eq!(HOST_LIST_REFRESH_TIMEOUT, Duration::from_secs(30));
        assert!(HOST_LIST_REFRESH_TIMEOUT * 4 < zodl_ohttp_client::REFRESH_ABANDONED_AFTER);
    }
}
