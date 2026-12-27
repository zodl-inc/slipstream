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

//! The TLS crypto provider of the connections Slipstream opens.
//!
//! Slipstream builds its TLS clients on the aws-lc-rs provider of rustls with
//! `prefer-post-quantum` (non-FIPS build): TLS 1.3 handshakes offer the hybrid post-quantum key
//! exchange X25519MLKEM768 first, with an X25519 share alongside, so a server without the hybrid
//! group still completes in one round trip on X25519. TLS 1.2 servers get a classical key
//! exchange as before. The OHTTP client and the lightwalletd gRPC connections (`GrpcConnector`)
//! pass the provider explicitly, so they offer X25519MLKEM768 whatever the process-wide default
//! is. The OHTTP client's connections to its relays (relay requests and key configuration
//! fetches) go further: TLS 1.3 with X25519MLKEM768 as the only key exchange group
//! (`relay_crypto_provider`), so a relay that does not negotiate it is refused. Its
//! DNS-over-HTTPS queries keep the classical fallback.
//!
//! Arti (its TLS to Tor relays) builds its TLS configuration from the process-wide default
//! provider, and so does `zcash_client_backend`'s Tor HTTP client. Rustls picks that default by
//! itself only while exactly one provider is compiled in; Tor support in `zcash_client_backend`
//! enables ring as well, so with both compiled in, `rustls::ClientConfig::builder()` panics until
//! a default is installed. See [`install_default_crypto_provider`].

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, NamedGroup, RootCertStore, crypto::CryptoProvider, pki_types::ServerName,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tonic::transport::{Channel, Endpoint as TonicEndpoint, Uri};
use tower_service::Service;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The provider Slipstream's own TLS clients are built with: aws-lc-rs, key exchange groups
/// X25519MLKEM768 first.
pub(crate) fn crypto_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// The provider of the OHTTP relay connections: [`crypto_provider`] with the hybrid post-quantum
/// key exchange X25519MLKEM768 as its only key exchange group ([`relay_provider_from`]). Its
/// cipher suites, signature verification algorithms and the rest are those of
/// [`crypto_provider`]. A relay connection built on it (TLS 1.3 only, [`RELAY_TLS_VERSIONS`]) has
/// no classical fallback: a server that does not offer X25519MLKEM768 fails the handshake. Every
/// other connection keeps [`crypto_provider`], with its classical groups.
///
/// An error when this build's provider has no X25519MLKEM768 (a FIPS build of rustls, for one,
/// leaves it out): the relay connections then fail with that error, never on a classical group.
pub(crate) fn relay_crypto_provider() -> Result<CryptoProvider, String> {
    relay_provider_from(crypto_provider())
}

/// `provider` with X25519MLKEM768 as its only key exchange group, or an error when it does not
/// offer X25519MLKEM768.
pub(crate) fn relay_provider_from(provider: CryptoProvider) -> Result<CryptoProvider, String> {
    let kx_groups: Vec<_> = provider
        .kx_groups
        .iter()
        .copied()
        .filter(|group| group.name() == NamedGroup::X25519MLKEM768)
        .collect();
    if kx_groups.is_empty() {
        return Err(
            "relay TLS requires the key exchange X25519MLKEM768, not available in this build"
                .to_string(),
        );
    }
    Ok(CryptoProvider {
        kx_groups,
        ..provider
    })
}

/// The protocol versions of the OHTTP relay connections: TLS 1.3 only (the hybrid key exchange
/// is a TLS 1.3 group).
pub(crate) static RELAY_TLS_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13];

/// Whether `provider` offers the hybrid post-quantum key exchange X25519MLKEM768.
fn offers_post_quantum(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .iter()
        .any(|group| group.name() == NamedGroup::X25519MLKEM768)
}

/// The process-wide default rustls provider after [`install_default_crypto_provider`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessDefault {
    /// Slipstream's provider (aws-lc-rs, X25519MLKEM768 offered first).
    Slipstream,
    /// A provider installed before Slipstream's, by the host or another library. It stays in
    /// place; `post_quantum` tells whether it offers X25519MLKEM768. Arti then uses it.
    Other {
        /// The provider offers X25519MLKEM768.
        post_quantum: bool,
    },
}

/// Installs Slipstream's provider as the process-wide default rustls provider unless one is
/// installed already, and tells which provider is the default now.
///
/// Idempotent and safe to call from any thread: the first call decides, a provider installed
/// earlier (by the host or by another library) stays in place, and every call returns the same
/// answer. The outcome is logged once.
///
/// **Hosts call this once at start-up, before any other TLS use in the process** (or install a
/// rustls provider of their own). Without an installed default, `rustls::ClientConfig::builder()`
/// panics, and Arti and `zcash_client_backend`'s Tor HTTP client take that path.
/// `zcash_client_backend::tor::Client::create` installs ring when nothing is installed yet; Arti
/// then stays on a classical key exchange. Slipstream also calls this when a session starts and
/// first thing in [`crate::connector::TorConn::bootstrap`].
pub fn install_default_crypto_provider() -> ProcessDefault {
    static OUTCOME: OnceLock<ProcessDefault> = OnceLock::new();
    *OUTCOME.get_or_init(|| {
        // An error means another thread or library installed a provider first; it stays.
        let outcome = if CryptoProvider::get_default().is_none()
            && crypto_provider().install_default().is_ok()
        {
            ProcessDefault::Slipstream
        } else {
            ProcessDefault::Other {
                post_quantum: CryptoProvider::get_default().is_some_and(|p| offers_post_quantum(p)),
            }
        };
        match outcome {
            ProcessDefault::Slipstream => tracing::info!(
                post_quantum = true,
                "rustls process-wide default provider: Slipstream's (aws-lc-rs)"
            ),
            ProcessDefault::Other { post_quantum } => tracing::info!(
                post_quantum,
                "rustls process-wide default provider: installed before Slipstream's, kept"
            ),
        }
        outcome
    })
}

/// The webpki roots, the trust anchors of lightwalletd gRPC TLS (tonic's `with_webpki_roots`).
pub(crate) fn webpki_root_store() -> Arc<RootCertStore> {
    Arc::new(RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ))
}

/// The rustls configuration of a lightwalletd gRPC TLS connection: what tonic's
/// `ClientTlsConfig::new().with_webpki_roots()` builds (the same trust anchors, normal certificate
/// and hostname verification, safe default protocol versions, ALPN h2), on Slipstream's provider
/// instead of the process-wide default.
pub(crate) fn grpc_client_config(roots: Arc<RootCertStore>) -> Result<ClientConfig, String> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// A byte stream a gRPC channel runs over.
pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// `tower::Service<Uri>` that opens the transport with `inner` and, for a TLS endpoint, runs TLS
/// over it with [`grpc_client_config`]. Tonic gets an `http://` endpoint URI so it adds no TLS of
/// its own, and the endpoint's origin carries the `https` scheme the requests are sent with.
#[derive(Clone)]
pub(crate) struct GrpcConnector<C> {
    inner: C,
    tls: Option<(tokio_rustls::TlsConnector, ServerName<'static>)>,
}

impl<C> GrpcConnector<C> {
    /// No TLS: the transport `inner` opens is used as it is.
    pub(crate) fn plain(inner: C) -> Self {
        Self { inner, tls: None }
    }

    /// TLS to `host` (the certificate must be valid for it) with `config`.
    pub(crate) fn tls(inner: C, host: &str, config: ClientConfig) -> Result<Self, String> {
        let name =
            ServerName::try_from(host.to_string()).map_err(|e| format!("tls server name: {e}"))?;
        Ok(Self {
            inner,
            tls: Some((tokio_rustls::TlsConnector::from(Arc::new(config)), name)),
        })
    }
}

impl<C, T> Service<Uri> for GrpcConnector<C>
where
    C: Service<Uri, Response = T>,
    C::Error: Into<BoxError>,
    C::Future: Send + 'static,
    T: Io + 'static,
{
    type Response = TokioIo<Box<dyn Io>>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connect = self.inner.call(uri);
        let tls = self.tls.clone();
        Box::pin(async move {
            let io = connect.await.map_err(Into::into)?;
            let Some((connector, name)) = tls else {
                return Ok(TokioIo::new(Box::new(io) as Box<dyn Io>));
            };
            let stream = connector.connect(name, io).await?;
            let connection = stream.get_ref().1;
            // As tonic does: gRPC needs HTTP/2, so ALPN must have negotiated it.
            if connection.alpn_protocol() != Some(b"h2") {
                return Err("HTTP/2 was not negotiated".into());
            }
            tracing::debug!(
                key_exchange = ?connection.negotiated_key_exchange_group().map(|g| g.name()),
                "gRPC TLS established"
            );
            Ok(TokioIo::new(Box::new(stream) as Box<dyn Io>))
        })
    }
}

/// `tower::Service<Uri>` that opens a TCP connection to the URI's host and port with hyper-util's
/// `HttpConnector`, the connector tonic itself uses: every resolved address is tried, IPv6 and
/// IPv4 raced with a 300 ms head start for the first family (happy eyeballs), so a host whose
/// IPv6 address does not answer is still reached over IPv4; the connect timeout is split over
/// the resolved addresses, so that one address that does not answer leaves time for the next;
/// no delay on the socket. All of it as tonic sets its own connector.
#[derive(Clone, Debug)]
pub(crate) struct TcpConnector(hyper_util::client::legacy::connect::HttpConnector);

impl TcpConnector {
    /// The connector whose attempts share `connect_timeout` (each resolved address gets its part).
    pub(crate) fn new(connect_timeout: Duration) -> Self {
        let mut inner = hyper_util::client::legacy::connect::HttpConnector::new();
        tcp_settings(&mut inner, connect_timeout);
        Self(inner)
    }
}

/// The settings of [`TcpConnector`], on a connector of any resolver (the tests give their own).
fn tcp_settings<R>(
    inner: &mut hyper_util::client::legacy::connect::HttpConnector<R>,
    connect_timeout: Duration,
) {
    inner.set_connect_timeout(Some(connect_timeout));
    // The URI is `http://` (TLS is added above it), but the check is not this connector's.
    inner.enforce_http(false);
    inner.set_nodelay(true);
    inner.set_happy_eyeballs_timeout(Some(Duration::from_millis(300)));
}

impl Service<Uri> for TcpConnector {
    type Response = tokio::net::TcpStream;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connect = self.0.call(uri);
        Box::pin(async move { Ok(connect.await?.into_inner()) })
    }
}

/// The tonic endpoint of a TLS lightwalletd `endpoint` for [`GrpcConnector`]: an `http://` URI,
/// so tonic adds no TLS of its own, with the `https://` origin the requests carry.
pub(crate) fn tls_endpoint(endpoint: &crate::config::Endpoint) -> Result<TonicEndpoint, String> {
    let origin: Uri = endpoint
        .uri()
        .parse()
        .map_err(|e| format!("endpoint uri: {e}"))?;
    let transport = format!("http://{}:{}", endpoint.host, endpoint.port);
    Ok(TonicEndpoint::from_shared(transport)
        .map_err(|e| format!("endpoint uri: {e}"))?
        .origin(origin))
}

/// Opens a gRPC channel to the TLS lightwalletd `endpoint` directly (no Tor), trusting `roots`.
pub(crate) async fn connect_tls_channel(
    endpoint: &crate::config::Endpoint,
    roots: Arc<RootCertStore>,
    connect_timeout: Duration,
) -> Result<Channel, String> {
    let connector = GrpcConnector::tls(
        TcpConnector::new(connect_timeout),
        &endpoint.host,
        grpc_client_config(roots)?,
    )?;
    tls_endpoint(endpoint)?
        .connect_timeout(connect_timeout)
        .connect_with_connector(connector)
        .await
        .map_err(|e| {
            let source = std::error::Error::source(&e)
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            format!("{e}{source}")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ohttp::tests::{fixture_ca_roots, loopback_tls_acceptor_with};
    use rustls::HandshakeKind;
    use std::sync::Mutex;

    /// The direct TCP connector tries the addresses of a name in turn (IPv6 and IPv4 raced):
    /// a listener on the IPv4 loopback only is reached through `localhost`, whatever that
    /// resolves to first.
    #[tokio::test]
    async fn the_tcp_connector_reaches_an_ipv4_only_listener_by_name() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let uri: Uri = format!("http://localhost:{port}").parse().unwrap();
        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            TcpConnector::new(Duration::from_secs(5)).call(uri),
        )
        .await
        .expect("connected in time")
        .expect("connected");
        assert!(stream.nodelay().unwrap());
    }

    /// A name that resolves to the addresses it was built with, in their order.
    #[derive(Clone)]
    struct FixedAddresses(Vec<std::net::SocketAddr>);

    impl Service<hyper_util::client::legacy::connect::dns::Name> for FixedAddresses {
        type Response = std::vec::IntoIter<std::net::SocketAddr>;
        type Error = std::io::Error;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
            std::future::ready(Ok(self.0.clone().into_iter()))
        }
    }

    /// The connect timeout is shared by the addresses of a name: a first address that does not
    /// answer (192.0.2.1, of the range reserved for documentation, which no host has) uses up
    /// its part only, and the listener at the second address is reached within the whole.
    /// Without the timeout the first address would be waited on for as long as the system
    /// keeps trying.
    #[tokio::test]
    async fn an_address_that_does_not_answer_leaves_time_for_the_next_one() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let silent = std::net::SocketAddr::from(([192, 0, 2, 1], port));
        let reachable = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let mut connector = hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(
            FixedAddresses(vec![silent, reachable]),
        );
        let connect_timeout = Duration::from_secs(2);
        tcp_settings(&mut connector, connect_timeout);
        let uri: Uri = format!("http://two-addresses.invalid:{port}")
            .parse()
            .unwrap();
        let started = std::time::Instant::now();
        let stream = tokio::time::timeout(Duration::from_secs(10), connector.call(uri))
            .await
            .expect("connected in time")
            .expect("connected through the second address");
        assert_eq!(stream.inner().peer_addr().unwrap(), reachable);
        // The first address had at most its part of the timeout (half, with two addresses).
        assert!(started.elapsed() < connect_timeout + Duration::from_secs(1));
    }

    #[test]
    fn provider_offers_post_quantum_hybrid_first() {
        let groups: Vec<NamedGroup> = crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
    }

    /// The relay provider offers X25519MLKEM768 and nothing else, on TLS 1.3 only, with the
    /// cipher suites of Slipstream's provider.
    #[test]
    fn relay_provider_offers_only_the_hybrid_group() {
        let relay = relay_crypto_provider().expect("this build offers X25519MLKEM768");
        let groups: Vec<NamedGroup> = relay.kx_groups.iter().map(|group| group.name()).collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
        let suites = |provider: &CryptoProvider| -> Vec<rustls::CipherSuite> {
            provider
                .cipher_suites
                .iter()
                .map(|suite| suite.suite())
                .collect()
        };
        assert_eq!(suites(&relay), suites(&crypto_provider()));
        assert_eq!(
            RELAY_TLS_VERSIONS
                .iter()
                .map(|version| version.version)
                .collect::<Vec<_>>(),
            [rustls::ProtocolVersion::TLSv1_3]
        );
    }

    /// A provider without X25519MLKEM768 (ring's, or aws-lc-rs's classical groups alone, as a
    /// build without the hybrid group would have) gives no relay provider, with an error that
    /// names the missing group, instead of an empty group list.
    #[test]
    #[allow(clippy::disallowed_methods)] // ring's provider is the case
    fn relay_provider_needs_the_hybrid_group() {
        let classical = CryptoProvider {
            kx_groups: vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            ],
            ..crypto_provider()
        };
        for provider in [classical, rustls::crypto::ring::default_provider()] {
            let error = relay_provider_from(provider).err().expect("refused");
            assert!(error.contains("X25519MLKEM768"), "{error}");
            assert!(error.contains("not available in this build"), "{error}");
        }
    }

    /// The lightwalletd gRPC configuration (direct, and inside Tor streams) keeps the hybrid group
    /// first with the classical fallback: only the OHTTP relay connections are hybrid-only.
    #[test]
    fn grpc_config_keeps_the_classical_fallback() {
        let config = grpc_client_config(webpki_root_store()).expect("gRPC config");
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
        assert!(groups.len() > 1, "{groups:?}");
    }

    /// What the loopback gRPC server saw: the negotiated key exchange and handshake kind, and
    /// the scheme, authority and path of each request.
    #[derive(Debug, Default)]
    struct Seen {
        key_exchange: Option<NamedGroup>,
        handshake: Option<HandshakeKind>,
        requests: Vec<(Option<String>, Option<String>, String)>,
    }

    /// A one-connection TLS HTTP/2 server on loopback (fixture certificate for `localhost`) that
    /// answers every gRPC call with `UNIMPLEMENTED`.
    async fn loopback_grpc_server(
        provider: CryptoProvider,
    ) -> (u16, Arc<Mutex<Seen>>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind gRPC");
        let port = listener.local_addr().expect("gRPC address").port();
        let acceptor = loopback_tls_acceptor_with(&rustls::version::TLS13, provider);
        let seen = Arc::new(Mutex::new(Seen::default()));
        let record = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            {
                let mut seen = record.lock().unwrap();
                seen.key_exchange = tls
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name());
                seen.handshake = tls.get_ref().1.handshake_kind();
            }
            let service =
                hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    record.lock().unwrap().requests.push((
                        request.uri().scheme_str().map(str::to_string),
                        request.uri().authority().map(|a| a.to_string()),
                        request.uri().path().to_string(),
                    ));
                    async {
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "12")
                                .body(http_body_util::Empty::<bytes::Bytes>::new())
                                .expect("gRPC response"),
                        )
                    }
                });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
        (port, seen, server)
    }

    fn loopback_endpoint(host: &str, port: u16) -> crate::config::Endpoint {
        crate::config::Endpoint {
            host: host.to_string(),
            port,
            tls: true,
        }
    }

    /// One `GetLightdInfo` over a direct TLS gRPC channel to the loopback server; returns its
    /// status code.
    async fn lightd_info_status(channel: Channel) -> tonic::Code {
        let mut client = zcash_client_backend::proto::service::compact_tx_streamer_client::CompactTxStreamerClient::new(channel);
        client
            .get_lightd_info(zcash_client_backend::proto::service::Empty {})
            .await
            .expect_err("the loopback server answers UNIMPLEMENTED")
            .code()
    }

    /// Direct lightwalletd gRPC TLS offers X25519MLKEM768 on Slipstream's provider and sends the
    /// requests with the `https` scheme and the endpoint's authority.
    async fn assert_grpc_negotiates_post_quantum() {
        let (port, seen, server) = loopback_grpc_server(crypto_provider()).await;
        let endpoint = loopback_endpoint("localhost", port);
        let channel = connect_tls_channel(&endpoint, fixture_ca_roots(), Duration::from_secs(5))
            .await
            .expect("gRPC TLS channel");
        assert_eq!(
            lightd_info_status(channel).await,
            tonic::Code::Unimplemented
        );
        server.abort();
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.key_exchange,
            Some(NamedGroup::X25519MLKEM768),
            "{seen:?}"
        );
        assert_eq!(seen.handshake, Some(HandshakeKind::Full), "{seen:?}");
        assert_eq!(
            seen.requests,
            [(
                Some("https".to_string()),
                Some(format!("localhost:{port}")),
                "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo".to_string()
            )],
        );
    }

    #[tokio::test]
    async fn grpc_tls_negotiates_post_quantum() {
        assert_grpc_negotiates_post_quantum().await;
    }

    /// gRPC TLS keeps certificate and hostname verification: the webpki roots do not trust the
    /// fixture CA, and the fixture certificate is not valid for the loopback IP.
    #[tokio::test]
    async fn grpc_tls_rejects_untrusted_certificates_and_wrong_hostnames() {
        for (host, roots) in [
            ("localhost", webpki_root_store()),
            ("127.0.0.1", fixture_ca_roots()),
        ] {
            let (port, seen, server) = loopback_grpc_server(crypto_provider()).await;
            let result = connect_tls_channel(
                &loopback_endpoint(host, port),
                roots,
                Duration::from_secs(5),
            )
            .await;
            assert!(result.is_err(), "{host}: the channel must not connect");
            server.await.expect("gRPC server");
            assert!(seen.lock().unwrap().requests.is_empty(), "{host}");
        }
    }

    /// The process-wide default scenarios, each in a process of its own (the default cannot be
    /// uninstalled, so the tests of one process cannot set up an empty or ring-first default).
    const SCENARIO: &str = "SLIPSTREAM_TLS_DEFAULT_SCENARIO";

    #[test]
    fn default_provider_scenarios_in_fresh_processes() {
        for scenario in ["empty", "ring-first", "slipstream-first"] {
            let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "--exact",
                    "tls::tests::default_provider_scenario",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(SCENARIO, scenario)
                .output()
                .expect("run scenario");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{scenario}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// One scenario of [`default_provider_scenarios_in_fresh_processes`]; does nothing unless
    /// that test runs it.
    #[test]
    fn default_provider_scenario() {
        let Ok(scenario) = std::env::var(SCENARIO) else {
            return;
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            match scenario.as_str() {
                "empty" => empty_default().await,
                "ring-first" => ring_first().await,
                "slipstream-first" => slipstream_first(),
                other => panic!("unknown scenario {other}"),
            }
        });
    }

    /// An unbootstrapped Tor client on the current runtime, in a fresh state directory. Arti
    /// builds its TLS configuration from the process-wide default here.
    fn arti_client() -> Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>> {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut builder = arti_client::config::TorClientConfigBuilder::from_directories(
            directory.path().join("state"),
            directory.path().join("cache"),
        );
        builder.storage().permissions().dangerously_trust_everyone();
        arti_client::TorClient::with_runtime(
            tor_rtcompat::PreferredRuntime::current().expect("runtime"),
        )
        .config(builder.build().expect("Tor config"))
        .bootstrap_behavior(arti_client::BootstrapBehavior::Manual)
        .create_unbootstrapped()
        .expect("unbootstrapped Tor client")
    }

    /// Nothing installed: direct gRPC TLS needs no default; the Tor bootstrap installs
    /// Slipstream's before Arti builds its runtime, so Arti then works.
    async fn empty_default() {
        assert!(CryptoProvider::get_default().is_none());
        assert_grpc_negotiates_post_quantum().await;
        assert!(
            CryptoProvider::get_default().is_none(),
            "gRPC TLS must not depend on the default"
        );
        let missing = tempfile::tempdir().expect("tempdir").path().join("missing");
        let bootstrap = crate::connector::TorConn::bootstrap(&missing, true, None).await;
        assert!(
            matches!(bootstrap, Err(crate::SlipstreamError::Config(_))),
            "{:?}",
            bootstrap.err()
        );
        let installed = CryptoProvider::get_default().expect("installed by the bootstrap");
        assert!(offers_post_quantum(installed));
        assert_eq!(
            install_default_crypto_provider(),
            ProcessDefault::Slipstream
        );
        arti_client();
    }

    /// ring installed first: it stays the default and Arti uses it, while OHTTP TLS (to a relay
    /// and to a DNS-over-HTTPS resolver) and gRPC TLS still negotiate X25519MLKEM768.
    #[allow(clippy::disallowed_methods)] // the scenario is a ring default
    async fn ring_first() {
        rustls::crypto::ring::default_provider()
            .install_default()
            .expect("first install");
        assert_eq!(
            install_default_crypto_provider(),
            ProcessDefault::Other {
                post_quantum: false
            }
        );
        let default = CryptoProvider::get_default().expect("ring default");
        assert!(!offers_post_quantum(default));
        crate::ohttp::tests::assert_ohttp_tls_negotiates(
            crate::ohttp::HttpsPeer::Relay,
            NamedGroup::X25519MLKEM768,
        )
        .await;
        crate::ohttp::tests::assert_ohttp_tls_negotiates(
            crate::ohttp::HttpsPeer::DnsResolver,
            NamedGroup::X25519MLKEM768,
        )
        .await;
        assert_grpc_negotiates_post_quantum().await;
        arti_client();
        assert!(!offers_post_quantum(
            CryptoProvider::get_default().expect("ring default")
        ));
    }

    /// Slipstream's installed first: concurrent and repeated calls keep it and agree; a later
    /// install is refused.
    #[allow(clippy::disallowed_methods)] // the later install is ring's
    fn slipstream_first() {
        let outcomes: Vec<ProcessDefault> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..16)
                .map(|_| scope.spawn(install_default_crypto_provider))
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().expect("install thread"))
                .collect()
        });
        assert!(
            outcomes.iter().all(|o| *o == ProcessDefault::Slipstream),
            "{outcomes:?}"
        );
        assert!(
            rustls::crypto::ring::default_provider()
                .install_default()
                .is_err()
        );
        assert_eq!(
            install_default_crypto_provider(),
            ProcessDefault::Slipstream
        );
        assert!(offers_post_quantum(
            CryptoProvider::get_default().expect("Slipstream's default")
        ));
    }
}
