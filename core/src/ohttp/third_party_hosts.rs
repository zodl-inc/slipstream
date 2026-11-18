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

use std::sync::Arc;

use zodl_ohttp_client::{Network, OhttpNetworks, ThirdPartyHosts};

use super::NetworkType;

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
}
