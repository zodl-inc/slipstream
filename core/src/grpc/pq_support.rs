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
//!
//! `zcash_client_backend` binds lightwallet-protocol v0.5.0, whose `LightdInfo` has no
//! `pqTransparentSupport` field and drops it on decode. This module sends the same
//! `GetLightdInfo` call over the connection's transport and decodes the reply with a binding of
//! that one v0.7.0 field.

use http::uri::PathAndQuery;
use tonic::{GrpcMethod, Status, client::Grpc};
use tonic_prost::ProstCodec;
use zcash_client_backend::proto::service::Empty;

use super::{
    LwdTransport, RpcTransport, bridge_transport, current_factory, unary_health_request,
    with_owner_health, with_unary_timeout,
};
use crate::error::SlipstreamError;

/// The gRPC service that serves `GetLightdInfo`.
const SERVICE: &str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";

/// The `GetLightdInfo` method name.
const GET_LIGHTD_INFO: &str = "GetLightdInfo";

/// The request path of `GetLightdInfo`, as the generated client sends it.
const GET_LIGHTD_INFO_PATH: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo";

/// Error context of the query, in transport and timeout errors.
const CONTEXT: &str = "get_lightd_info (post-quantum transparent support)";

/// Whether a light wallet server serves post-quantum transparent history: address RPCs that
/// accept post-quantum lookup addresses (lightwallet-protocol v0.7.0 `pqTransparentSupport`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PqTransparentSupport {
    /// The server advertises the support.
    Supported,
    /// The server does not advertise it, or predates the field, or it could not be asked.
    Unsupported,
}

/// lightwallet-protocol v0.7.0 `LightdInfo`, reduced to field 19, `pqTransparentSupport`.
/// Decoding skips every other field, and an older server's reply, which has no field 19,
/// decodes as `false`.
#[derive(Clone, PartialEq, prost::Message)]
struct PqLightdInfo {
    #[prost(bool, tag = "19")]
    pq_transparent_support: bool,
}

impl From<PqLightdInfo> for PqTransparentSupport {
    fn from(info: PqLightdInfo) -> Self {
        if info.pq_transparent_support {
            Self::Supported
        } else {
            Self::Unsupported
        }
    }
}

/// Asks the server for its post-quantum transparent support, in the connection's scope (see
/// [`super::TrackedConnection::pq_transparent_support`]).
///
/// The query goes over a fresh pipe through the OHTTP factory in scope, with the same request
/// health handling as every other RPC; without a factory, over `plain`, the connection's own
/// transport. With neither there is nothing to send it over, and the server counts as
/// unsupported.
pub(super) async fn read(
    plain: Option<LwdTransport>,
) -> Result<PqTransparentSupport, SlipstreamError> {
    let request = match (current_factory(), plain) {
        (Some(factory), _) => Box::pin(bridge_transport(factory)).await?,
        (None, Some(transport)) => RpcTransport {
            transport,
            health: unary_health_request(),
        },
        (None, None) => {
            tracing::debug!(
                "the server's post-quantum transparent support cannot be read over this \
                 connection (no transport of its own, no OHTTP factory in scope); \
                 counting it as unsupported"
            );
            return Ok(PqTransparentSupport::Unsupported);
        }
    };
    let info =
        with_owner_health(request.health, Box::pin(get_lightd_info(request.transport))).await?;
    Ok(PqTransparentSupport::from(info))
}

/// `GetLightdInfo` over `transport`, decoded with [`PqLightdInfo`], under the same unary
/// deadline and status mapping as [`super::get_lightd_info`].
async fn get_lightd_info(transport: LwdTransport) -> Result<PqLightdInfo, SlipstreamError> {
    let mut grpc = Grpc::new(transport);
    with_unary_timeout(CONTEXT, async {
        grpc.ready()
            .await
            .map_err(|error| Status::unknown(format!("Service was not ready: {error}")))?;
        let mut request = tonic::Request::new(Empty {});
        request
            .extensions_mut()
            .insert(GrpcMethod::new(SERVICE, GET_LIGHTD_INFO));
        grpc.unary(
            request,
            PathAndQuery::from_static(GET_LIGHTD_INFO_PATH),
            ProstCodec::<Empty, PqLightdInfo>::default(),
        )
        .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Response};
    use http_body::Frame;
    use http_body_util::StreamBody;
    use prost::Message;
    use tonic::body::Body;
    use zcash_client_backend::proto::service::LightdInfo;

    use super::{PqLightdInfo, PqTransparentSupport};
    use crate::grpc::{TrackedConnection, transport::tests::fixture_transport};

    /// The two fields lightwallet-protocol v0.7.0 adds to `LightdInfo` after the v0.5.0 ones.
    #[derive(Clone, PartialEq, prost::Message)]
    struct V07Additions {
        #[prost(bool, tag = "19")]
        pq_transparent_support: bool,
        #[prost(bool, tag = "20")]
        pq_compact_support: bool,
    }

    /// Every field the v0.5.0 binding knows, set as a mainnet server would report them.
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

    /// A v0.7.0 server's `LightdInfo`: all twenty fields, `pqTransparentSupport` as given.
    /// Protobuf merges concatenated encodings of one message, so the v0.5.0 fields followed by
    /// the v0.7.0 additions are one encoded v0.7.0 `LightdInfo`.
    fn v07_lightd_info(pq_transparent_support: bool) -> Vec<u8> {
        let mut encoded = v05_fields("v0.7.0").encode_to_vec();
        V07Additions {
            pq_transparent_support,
            pq_compact_support: true,
        }
        .encode(&mut encoded)
        .expect("a Vec grows to fit");
        encoded
    }

    fn support_of(encoded: &[u8]) -> PqTransparentSupport {
        PqTransparentSupport::from(PqLightdInfo::decode(encoded).expect("decodes"))
    }

    #[test]
    fn pq_flag_true_decodes_as_supported() {
        assert_eq!(
            support_of(&v07_lightd_info(true)),
            PqTransparentSupport::Supported
        );
    }

    /// An older server's reply has no field 19.
    #[test]
    fn pq_flag_absent_decodes_as_unsupported() {
        let encoded = v05_fields("v0.5.0").encode_to_vec();
        assert_eq!(support_of(&encoded), PqTransparentSupport::Unsupported);
    }

    /// A connection built from a bare client, outside any OHTTP scope, has nothing to send the
    /// query over: it answers `Unsupported` without dialling. The lazy channel would fail to
    /// resolve its `.invalid` host if anything dialled it.
    #[cfg(feature = "zcash_client_sqlite")]
    #[tokio::test]
    async fn a_connection_without_transport_or_factory_reads_unsupported_offline() {
        let client = crate::grpc::LwdClient::new(
            tonic::transport::Endpoint::from_static("http://pq-support.invalid")
                .connect_lazy()
                .into(),
        );
        let connection = TrackedConnection::in_context(client);
        assert_eq!(
            connection
                .pq_transparent_support()
                .await
                .expect("no network error"),
            PqTransparentSupport::Unsupported
        );
    }

    /// A unary gRPC reply carrying `message`.
    fn unary_reply(message: &[u8]) -> Response<Body> {
        let length = u32::try_from(message.len()).expect("a small message");
        let mut data = vec![0u8];
        data.extend_from_slice(&length.to_be_bytes());
        data.extend_from_slice(message);
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        let frames = futures_util::stream::iter([
            Ok::<_, Infallible>(Frame::data(Bytes::from(data))),
            Ok(Frame::trailers(trailers)),
        ]);
        let mut response = Response::new(Body::new(StreamBody::new(frames)));
        response
            .headers_mut()
            .insert("content-type", HeaderValue::from_static("application/grpc"));
        response
    }

    /// A direct connection sends `GetLightdInfo` over its own transport and reads field 19 of
    /// the reply.
    #[tokio::test]
    async fn a_plain_connection_reads_the_flag_over_its_transport() {
        let (transport, seen) = fixture_transport(unary_reply(&v07_lightd_info(true)), false).await;
        let connection = TrackedConnection::plain(transport);
        assert_eq!(
            connection.pq_transparent_support().await.expect("answers"),
            PqTransparentSupport::Supported
        );
        assert_eq!(
            seen.lock().expect("not poisoned").as_deref(),
            Some("/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo")
        );
    }
}
