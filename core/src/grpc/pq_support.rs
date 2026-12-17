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

//! The server's post-quantum transparent support, read from its `GetLightdInfo` reply.

use tonic::Code;
use zcash_client_backend::proto::service::{Empty, LightdInfo};

use super::{LwdClient, status_err, unary_outcome, with_rpc_client};
use crate::error::SlipstreamError;

/// Whether a light wallet server serves post-quantum transparent coins and history: address RPCs
/// that accept post-quantum lookup addresses (lightwallet-protocol v0.7.0
/// `pqTransparentSupport`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PqTransparentSupport {
    /// The server advertises the support.
    Supported,
    /// The server does not advertise it, or predates the field.
    Unsupported,
}

impl From<&LightdInfo> for PqTransparentSupport {
    /// The support `info` advertises in its field 19, `pqTransparentSupport`. An older server's
    /// reply has no field 19 and decodes as `false`.
    fn from(info: &LightdInfo) -> Self {
        if info.pq_transparent_support {
            Self::Supported
        } else {
            Self::Unsupported
        }
    }
}

/// Asks the server behind `client` for its post-quantum transparent support: its `GetLightdInfo`
/// reply, sent as [`super::get_lightd_info`] sends it (over a fresh pipe through the OHTTP
/// factory in scope, else over `client`). A server that does not implement `GetLightdInfo`
/// answers [`PqTransparentSupport::Unsupported`], as `zcash_client_backend`'s `sync::run`
/// reads it; every other failed request is an error.
pub(crate) async fn pq_transparent_support(
    client: &mut LwdClient,
) -> Result<PqTransparentSupport, SlipstreamError> {
    const CONTEXT: &str = "get_lightd_info";
    with_rpc_client(client, async |client| {
        match unary_outcome(CONTEXT, client.get_lightd_info(Empty {})).await? {
            Ok(reply) => Ok(PqTransparentSupport::from(&reply.into_inner())),
            Err(status) if status.code() == Code::Unimplemented => {
                Ok(PqTransparentSupport::Unsupported)
            }
            Err(status) => Err(status_err(CONTEXT, status)),
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use zcash_client_backend::proto::service::LightdInfo;

    use super::PqTransparentSupport;
    use crate::{
        error::SlipstreamError,
        grpc::{
            LwdClient, TrackedConnection,
            transport::tests::{GET_LIGHTD_INFO, fixture_transport, grpc_reply, grpc_status_reply},
        },
    };

    /// Field 19 (`pqTransparentSupport`, a varint) set to true, as a v0.7.0 server encodes it.
    /// Protobuf merges concatenated encodings of one message, so these bytes after the encoded
    /// v0.5.0 fields make one encoded v0.7.0 `LightdInfo`.
    const FIELD_19_TRUE: [u8; 3] = [0x98, 0x01, 0x01];

    /// Every field lightwallet-protocol v0.5.0 knows, set as a mainnet server would report them.
    fn v05_fields(protocol_version: &str) -> LightdInfo {
        LightdInfo {
            version: "v0.4.18".into(),
            vendor: "ECC LightWalletD".into(),
            taddr_support: true,
            chain_name: "main".into(),
            sapling_activation_height: 419_200,
            consensus_branch_id: "c2d6d0b4".into(),
            block_height: 3_100_000,
            git_commit: "0123456789abcdef".into(),
            branch: "main".into(),
            build_date: "2026-12-01".into(),
            build_user: "builder".into(),
            estimated_height: 3_100_000,
            zcashd_build: "v6.10.0".into(),
            zcashd_subversion: "/Zebra:3.0.0/".into(),
            donation_address: String::new(),
            upgrade_name: "NU8".into(),
            upgrade_height: 3_200_000,
            lightwallet_protocol_version: protocol_version.into(),
            ..LightdInfo::default()
        }
    }

    /// A v0.7.0 server's encoded `LightdInfo` that advertises the support.
    fn v07_supporting() -> Vec<u8> {
        let mut encoded = v05_fields("v0.7.0").encode_to_vec();
        encoded.extend_from_slice(&FIELD_19_TRUE);
        encoded
    }

    fn support_of(encoded: &[u8]) -> PqTransparentSupport {
        PqTransparentSupport::from(&LightdInfo::decode(encoded).expect("decodes"))
    }

    /// An older server's reply has no field 19.
    #[test]
    fn pq_flag_absent_decodes_as_unsupported() {
        let encoded = v05_fields("v0.5.0").encode_to_vec();
        assert_eq!(support_of(&encoded), PqTransparentSupport::Unsupported);
    }

    /// The flag is field 19 of the `LightdInfo` that the generated client decodes: a reply that
    /// carries it set reads as `Supported`, asked with `GetLightdInfo`.
    #[tokio::test]
    async fn pq_support_flag_read_from_lightd_info() {
        assert_eq!(
            support_of(&v07_supporting()),
            PqTransparentSupport::Supported
        );

        let (transport, seen) = fixture_transport(grpc_reply(&[v07_supporting()]), false).await;
        let support = super::pq_transparent_support(&mut LwdClient::new(transport))
            .await
            .expect("answers");
        assert_eq!(support, PqTransparentSupport::Supported);
        assert_eq!(
            seen.lock().expect("not poisoned").as_deref(),
            Some(GET_LIGHTD_INFO)
        );
    }

    /// A tracked connection asks over its own client, in its scope.
    #[tokio::test]
    async fn a_tracked_connection_reads_the_flag() {
        let (transport, seen) = fixture_transport(grpc_reply(&[v07_supporting()]), false).await;
        let connection = TrackedConnection::plain(transport);
        assert_eq!(
            connection.pq_transparent_support().await.expect("answers"),
            PqTransparentSupport::Supported
        );
        assert_eq!(
            seen.lock().expect("not poisoned").as_deref(),
            Some(GET_LIGHTD_INFO)
        );
    }

    /// A server that does not implement `GetLightdInfo` serves no post-quantum coins, as
    /// `zcash_client_backend`'s sync reads it.
    #[tokio::test]
    async fn an_unimplemented_lightd_info_reads_as_unsupported() {
        let (transport, seen) = fixture_transport(grpc_status_reply("12"), false).await;
        let support = super::pq_transparent_support(&mut LwdClient::new(transport))
            .await
            .expect("the refusal reads as an answer");
        assert_eq!(support, PqTransparentSupport::Unsupported);
        assert_eq!(
            seen.lock().expect("not poisoned").as_deref(),
            Some(GET_LIGHTD_INFO)
        );
    }

    /// Any other refusal still fails the request, as a transport error.
    #[tokio::test]
    async fn another_failed_lightd_info_is_still_an_error() {
        // 14 is unavailable, 13 internal.
        for status in ["14", "13"] {
            let (transport, _) = fixture_transport(grpc_status_reply(status), false).await;
            let error = super::pq_transparent_support(&mut LwdClient::new(transport))
                .await
                .expect_err("the refusal fails the request");
            assert!(
                matches!(error, SlipstreamError::Transport(_)),
                "{status}: {error:?}"
            );
        }
    }
}
