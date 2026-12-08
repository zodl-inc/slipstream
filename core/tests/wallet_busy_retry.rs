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

//! A pass that loses the wallet's write lock to another connection is run again and completes,
//! with no error state (Linear MOB-1874). Hermetic: an in-process stand-in lightwalletd on a
//! loopback port serves a four-block synthetic chain, no network.
//!
//! The field failure: a host wrote to the wallet database from its own connection (the multisig
//! store right after an account import) while a pass wrote too. Upstream opens DEFERRED
//! transactions that read before they write, so when the host commits between that read and
//! that write, SQLite in WAL mode fails the pass's write at once with `SQLITE_BUSY_SNAPSHOT`
//! ("database is locked"), which `busy_timeout` never waits on. The pass ended in
//! `SlipstreamError::Wallet`, the session surfaced `Error(1)` and revived only after 15 s.
//!
//! Here the stand-in server plays the host: on the pass's first `GetLatestBlock` it takes the
//! write lock from a second connection, writes a row, answers, and commits a moment later. The
//! pass's next write, `update_chain_tip`, has read in its DEFERRED transaction by then, waits
//! on the lock, and fails with `SQLITE_BUSY_SNAPSHOT` once the host commits. The session must
//! log a transient retry for that busy wallet, run the pass again, and reach `Done` without an
//! `Error` state or a tag-4 event.

// The session future is deep: computing its layout here needs more than the default limit,
// as in the crate itself.
#![recursion_limit = "256"]

use std::convert::Infallible;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tonic::{
    body::Body,
    codegen::{BoxFuture, Service, http},
    server::{Grpc, NamedService, ServerStreamingService, UnaryService},
    transport::{Server, server::TcpIncoming},
};
use tonic_prost::ProstCodec;
use zcash_client_backend::proto::compact_formats::{
    ChainMetadata, CompactBlock, CompactSaplingOutput, CompactTx,
};
use zcash_client_backend::proto::service::{
    BlockId, BlockRange, ChainSpec, GetAddressUtxosArg, GetAddressUtxosReply, GetSubtreeRootsArg,
    RawTransaction, SubtreeRoot, TransparentAddressBlockFilter, TreeState,
};

use zodl_slipstream::ffi_handle::{FfiSlipstreamEvent, SyncState};
use zodl_slipstream::ohttp::OhttpNetworks;
use zodl_slipstream::wallet_session::WalletSession;
use zodl_slipstream::{
    Endpoint, EngineConfig, Network, Progress, SessionConfig, SessionReporter,
    UnifiedFullViewingKey, run_session,
};

/// See stress_sparse_join.rs for provenance (canonical darkside test seed UFVK).
const TEST_UFVK: &str = concat!(
    "uview17fme6ux853km45g9ep07djpfzeydxxgm22xpmr7arzxyutlusalgpqlx7suga4ahzywfuwz4jclm00u7g8u65qvvdt45kttnfunvschssg3h3g06txs9ja32vx3xa8dej3unnat",
    "gzjvd0vumk37t8es3ludldrtse3q6226ws7eq4q0ywz78nudwpepgdn7jmxz8yvp7k6gxkeynkam0f8aqf9qpeaej55zhkw39x7epayhndul0j4xjttdxxlnwcd09nr8svyx8j0zng0w6",
    "scx3m5unpkaqxcm3hslhlfg4caz7r8d4xy9wm7klkg79w7j0uyzec5s3yje20eg946r6rmkf532nfydu26s8q9ua7mwxw2j2ag7hfcuu652gw6uta03vlm05zju3a9rwc4h367kqzfqrc",
    "z35pdwdk2a7yqnk850un3ujxcvve45ueajgvtr6dj4ufszgqwdy0aedgmkalx2p7qed2suarwkr35dl0c8dnqp3"
);

/// The account's birthday; the synthetic chain is `SYNTH_START..SYNTH_START + BLOCKS`
/// (mainnet heights after Sapling, before NU5).
const SYNTH_START: u64 = 1_500_000;
const BLOCKS: u64 = 4;
const OUTS_PER_BLOCK: u32 = 3;
const TIP: u64 = SYNTH_START + BLOCKS - 1;

/// How long the host holds the write lock: long enough for the pass to read in its DEFERRED
/// transaction and start waiting on the lock, far below the pass connection's 15 s
/// `busy_timeout`, so only a stale snapshot can fail the pass.
const HOST_HOLD: Duration = Duration::from_millis(1500);

fn h32(tag: u8, n: u64) -> Vec<u8> {
    let mut v = vec![0u8; 32];
    v[0] = tag;
    v[1..9].copy_from_slice(&n.to_le_bytes());
    v
}

fn cmu(n: u64) -> Vec<u8> {
    let mut v = vec![0u8; 32];
    v[..8].copy_from_slice(&n.to_le_bytes());
    v
}

/// Blocks `start..=end` of a linked chain whose Sapling tree starts empty at `SYNTH_START - 1`,
/// none of them the wallet's.
fn synth_blocks(start: u64, end: u64) -> Vec<CompactBlock> {
    (start..=end)
        .map(|height| {
            let i = height - SYNTH_START;
            let first = i * u64::from(OUTS_PER_BLOCK) + 1;
            let outputs = (first..first + u64::from(OUTS_PER_BLOCK))
                .map(|n| CompactSaplingOutput {
                    cmu: cmu(n),
                    ephemeral_key: h32(0xEE, n),
                    ciphertext: vec![0xC7; 52],
                })
                .collect();
            CompactBlock {
                height,
                hash: h32(0xBB, height),
                prev_hash: if i == 0 {
                    vec![0u8; 32]
                } else {
                    h32(0xBB, height - 1)
                },
                time: height as u32,
                header: vec![],
                vtx: vec![CompactTx {
                    index: 0,
                    txid: h32(0x77, height),
                    outputs,
                    ..Default::default()
                }],
                chain_metadata: Some(ChainMetadata {
                    sapling_commitment_tree_size: (i as u32 + 1) * OUTS_PER_BLOCK,
                    orchard_commitment_tree_size: 0,
                    ironwood_commitment_tree_size: 0,
                }),
            }
        })
        .collect()
}

/// The tree state the chain starts from: empty frontiers at `SYNTH_START - 1`.
fn birthday() -> TreeState {
    TreeState {
        network: "main".into(),
        height: SYNTH_START - 1,
        hash: "0".repeat(64),
        time: 1,
        ..Default::default()
    }
}

/// The host's write: a row in a table of its own, as the multisig store writes, from its own
/// connection. Takes the write lock (`BEGIN IMMEDIATE`), writes, and returns once it holds the
/// lock; commits after [`HOST_HOLD`] on its own thread.
fn host_write_holding_the_lock(db: &Path) -> std::thread::JoinHandle<()> {
    let db = db.to_path_buf();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&db).expect("host connection");
        conn.busy_timeout(Duration::from_secs(15))
            .expect("host busy_timeout");
        conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO host_store (v) VALUES (1);")
            .expect("host takes the write lock");
        locked_tx.send(()).expect("signal");
        std::thread::sleep(HOST_HOLD);
        conn.execute_batch("COMMIT").expect("host commits");
    });
    locked_rx.recv().expect("host holds the lock");
    holder
}

/// The stand-in lightwalletd. `GetLatestBlock` reports [`TIP`] and, the first time, makes the
/// host write ([`host_write_holding_the_lock`]) before it answers. Every other RPC a pass makes
/// answers from the synthetic chain or with nothing.
#[derive(Clone)]
struct FakeLightwalletd {
    db: PathBuf,
    latest_block_calls: Arc<AtomicU32>,
    host: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

const SERVICE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/";

impl NamedService for FakeLightwalletd {
    const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
}

impl Service<http::Request<Body>> for FakeLightwalletd {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let path = request.uri().path().to_owned();
            let rpc = path.strip_prefix(SERVICE).unwrap_or(&path);
            Ok(match rpc {
                "GetLatestBlock" => {
                    if this.latest_block_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        let db = this.db.clone();
                        let holder =
                            tokio::task::spawn_blocking(move || host_write_holding_the_lock(&db))
                                .await
                                .expect("host write");
                        *this.host.lock().unwrap() = Some(holder);
                    }
                    unary(request, |_: ChainSpec| BlockId {
                        height: TIP,
                        hash: h32(0xBB, TIP),
                    })
                    .await
                }
                "GetTreeState" => {
                    unary(request, |at: BlockId| {
                        assert_eq!(
                            at.height,
                            SYNTH_START - 1,
                            "the pass only needs the tree state its range starts from"
                        );
                        birthday()
                    })
                    .await
                }
                "GetBlockRange" => {
                    streaming(request, |range: BlockRange| {
                        let start = range.start.map_or(SYNTH_START, |b| b.height);
                        let end = range.end.map_or(TIP, |b| b.height);
                        synth_blocks(start.max(SYNTH_START), end.min(TIP))
                    })
                    .await
                }
                "GetSubtreeRoots" => {
                    streaming(request, |_: GetSubtreeRootsArg| Vec::<SubtreeRoot>::new()).await
                }
                "GetAddressUtxosStream" => {
                    streaming(request, |_: GetAddressUtxosArg| {
                        Vec::<GetAddressUtxosReply>::new()
                    })
                    .await
                }
                "GetTaddressTxids" | "GetTaddressTransactions" => {
                    streaming(request, |_: TransparentAddressBlockFilter| {
                        Vec::<RawTransaction>::new()
                    })
                    .await
                }
                other => tonic::Status::unimplemented(format!("{other} not faked")).into_http(),
            })
        })
    }
}

/// Answer the unary RPC `request` with `reply` to its message.
async fn unary<Req, Resp>(
    request: http::Request<Body>,
    reply: impl Fn(Req) -> Resp,
) -> http::Response<Body>
where
    Req: prost::Message + Default + Send + 'static,
    Resp: prost::Message + Send + 'static,
{
    struct Reply<F>(F);

    impl<Req, Resp, F: Fn(Req) -> Resp> UnaryService<Req> for Reply<F> {
        type Response = Resp;
        type Future = std::future::Ready<Result<tonic::Response<Resp>, tonic::Status>>;

        fn call(&mut self, request: tonic::Request<Req>) -> Self::Future {
            std::future::ready(Ok(tonic::Response::new((self.0)(request.into_inner()))))
        }
    }

    Grpc::new(ProstCodec::<Resp, Req>::default())
        .unary(Reply(reply), request)
        .await
}

/// Answer the server-streaming RPC `request` with the messages `reply` gives for its argument.
async fn streaming<Req, Resp>(
    request: http::Request<Body>,
    reply: impl Fn(Req) -> Vec<Resp>,
) -> http::Response<Body>
where
    Req: prost::Message + Default + Send + 'static,
    Resp: prost::Message + Send + 'static,
{
    struct Reply<F>(F);

    impl<Req, Resp: Send + 'static, F: Fn(Req) -> Vec<Resp>> ServerStreamingService<Req> for Reply<F> {
        type Response = Resp;
        type ResponseStream =
            futures_util::stream::Iter<std::vec::IntoIter<Result<Resp, tonic::Status>>>;
        type Future =
            std::future::Ready<Result<tonic::Response<Self::ResponseStream>, tonic::Status>>;

        fn call(&mut self, request: tonic::Request<Req>) -> Self::Future {
            let items = (self.0)(request.into_inner()).into_iter().map(Ok);
            std::future::ready(Ok(tonic::Response::new(futures_util::stream::iter(
                items.collect::<Vec<_>>(),
            ))))
        }
    }

    Grpc::new(ProstCodec::<Resp, Req>::default())
        .server_streaming(Reply(reply), request)
        .await
}

/// The engine's log lines, kept to read back what the session decided.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// A pass's future is deep: an unoptimized build overflows the default 2 MiB worker stack.
#[test]
fn a_pass_that_loses_the_wallet_lock_is_retried_and_completes_without_error() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(32 << 20)
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(lose_the_wallet_lock_during_a_pass());
}

async fn lose_the_wallet_lock_during_a_pass() {
    let logs = Logs::default();
    let sink = logs.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || sink.clone())
        .init();

    // A wallet a host provisioned: the account imported at its birthday, and the host's own
    // table next to the wallet's.
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("data.db");
    {
        let mut session = WalletSession::open(Network::MainNetwork, &db).expect("open wallet");
        let ufvk =
            UnifiedFullViewingKey::decode(&Network::MainNetwork, TEST_UFVK).expect("ufvk decode");
        session
            .import_account(&ufvk, birthday())
            .expect("import_account");
    }
    rusqlite::Connection::open(&db)
        .expect("host connection")
        .execute_batch("CREATE TABLE host_store (v INTEGER)")
        .expect("host table");

    let server = FakeLightwalletd {
        db: db.clone(),
        latest_block_calls: Arc::new(AtomicU32::new(0)),
        host: Arc::new(Mutex::new(None)),
    };
    let incoming = TcpIncoming::bind(([127, 0, 0, 1], 0).into()).expect("bind loopback");
    let port = incoming.local_addr().expect("bound address").port();
    let serving = tokio::spawn(
        Server::builder()
            .add_service(server.clone())
            .serve_with_incoming(incoming),
    );

    let engine = EngineConfig::new(
        Network::MainNetwork,
        db.clone(),
        Endpoint {
            host: "127.0.0.1".into(),
            port,
            tls: false,
        },
        OhttpNetworks::default(),
    );
    let reporter = SessionReporter {
        progress: Arc::new(Progress::default()),
        state: Arc::new(Mutex::new(SyncState::Idle)),
        events: Arc::new(Mutex::new(Vec::<FfiSlipstreamEvent>::new())),
    };
    let session = tokio::spawn(run_session(
        SessionConfig {
            engine,
            accounts: Vec::new(),
            tor: None,
        },
        reporter.clone(),
        Arc::new(tokio::sync::Mutex::new(())),
    ));

    // Watch every state the host would poll until the initial pass is done.
    let started = Instant::now();
    let mut seen = Vec::new();
    loop {
        let state = *reporter.state.lock().unwrap();
        if seen.last() != Some(&state) {
            seen.push(state);
        }
        if state == SyncState::Done {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "no Done within 60 s; states {seen:?}\n{}",
            logs.text()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let latest_block_calls = server.latest_block_calls.load(Ordering::SeqCst);
    session.abort();
    serving.abort();
    if let Some(holder) = server.host.lock().unwrap().take() {
        holder.join().expect("host thread");
    }
    let logs = logs.text();

    // The host's write landed: it was never the one to give way.
    let host_rows: i64 = rusqlite::Connection::open(&db)
        .expect("read back")
        .query_row("SELECT COUNT(*) FROM host_store", [], |row| row.get(0))
        .expect("host rows");
    assert_eq!(host_rows, 1);

    // The pass lost the lock, and the session retried it as a busy wallet ...
    let retry = logs
        .lines()
        .find(|line| line.contains("slipstream sync failed (transient) — retrying pass"))
        .unwrap_or_else(|| panic!("no pass retry logged; states {seen:?}\n{logs}"));
    assert!(
        retry.contains("update_chain_tip") && retry.contains("database is locked"),
        "the retried failure is the busy wallet: {retry}"
    );
    assert!(retry.contains("attempt=1"), "{retry}");
    assert_eq!(
        latest_block_calls, 2,
        "exactly one more pass ran; states {seen:?}\n{logs}"
    );

    // ... and the session never surfaced an error.
    assert!(
        !seen.iter().any(|s| matches!(s, SyncState::Error(_))),
        "states {seen:?}"
    );
    assert!(!logs.contains("slipstream sync failed\""), "{logs}");
    let events = reporter.events.lock().unwrap();
    assert!(
        !events.iter().any(|e| e.tag == 4),
        "no SyncError event: {events:?}"
    );
    assert!(events.iter().any(|e| e.tag == 3), "SyncDone: {events:?}");
}
