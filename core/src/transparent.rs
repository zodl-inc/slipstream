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

//! Transparent UTXO refresh: port of `zcash_client_backend::sync::refresh_utxos` (registry
//! `zcash_client_backend-0.26.0/src/sync.rs`, `refresh_utxos` at lines 507-561 for the
//! per-account function, with the per-account driver loop in `running` at lines 132-138).
//!
//! Adaptations vs upstream:
//! - Error type: upstream `Error::MisbehavingServer` → `SlipstreamError::MisbehavingServer` for
//!   the legacy coins; the post-quantum answers' faults are not `MisbehavingServer` but
//!   `SlipstreamError::UtxoRefresh` with the [`UtxoRefreshFault`] that names the broken rule.
//!   Upstream `Error::Wallet(...)` → `SlipstreamError::Wallet(format!(...))`.
//! - gRPC: upstream calls `client.get_address_utxos_stream(request)` directly; we call
//!   `grpc::get_address_utxos(client, addresses, start_height, progress)` which wraps the same
//!   streaming call (T3.1 wrapper from grpc.rs).
//! - Network/params: upstream takes a generic `params: &P`; we use `session.network`
//!   (the same `Network` type from `zcash_protocol::consensus`).
//! - The driver loop (`running` upstream) is inlined into `refresh_utxos` here because
//!   our function owns the entire per-account pass including get_account_ids.
//! - `put_received_transparent_utxo` returns a `UtxoRef` on success (not `()`); we
//!   map it to `()` via `.map(|_| ())` as upstream's `refresh_utxos` does.
//!
//! The refresh of post-quantum (PQ) receivers follows `zcash_client_backend` 0.26.0
//! (`sync.rs` `refresh_utxo_queries` at line 563 and `decode_utxo` at line 598), whose functions
//! are private, with one difference: it never asks for coins below NU8 activation, and asks nothing on a network where
//! NU8 does not activate, as no PQ coin exists there.

use std::collections::HashSet;

use tracing::{debug, info};
use transparent::{
    address::Script,
    bundle::{OutPoint, TxOut, pq},
};
use zcash_client_backend::{
    data_api::{WalletRead, WalletWrite},
    proto::service::GetAddressUtxosReply,
    wallet::WalletTransparentOutput,
};
use zcash_keys::{
    address::{Address, TransparentReceiver},
    encoding::AddressCodec as _,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    value::Zatoshis,
};
use zcash_script::script;

use crate::{
    config::Endpoint,
    enhance::PqSupportAnswer,
    error::{SlipstreamError, UtxoRefreshFault},
    events::Progress,
    grpc::{self, LwdClient, PqTransparentSupport},
    wallet_session::{Db, WalletSession},
};

/// The most rounds of post-quantum queries that the refresh of one account sends.
///
/// Each round after the first asks about the receivers that the coins stored in the round before
/// made the wallet watch. The wallet watches only receivers the host has stored, up to the end
/// of the watch window, and each round must add a stored receiver not yet asked about, so a
/// refresh normally needs one or two rounds and a server alone cannot keep the loop going. The
/// limit bounds the rounds when the host has stored receivers far beyond the window: past it the
/// refresh fails with [`UtxoRefreshFault::WatchWindowKeptGrowing`], every earlier round is
/// stored, and the next pass continues.
const PQ_REFRESH_MAX_ROUNDS: u32 = 32;

/// Counters from one `refresh_utxos` call.
#[derive(Debug, Default, Clone)]
pub struct TransparentStats {
    /// Number of accounts queried for transparent UTXOs.
    pub accounts: u64,
    /// Number of UTXO records stored via `put_received_transparent_utxo`, post-quantum coins
    /// included.
    pub utxos: u64,
    /// How many of `utxos` are post-quantum coins.
    pq_coins: u64,
}

impl TransparentStats {
    /// The number of post-quantum coins stored, which [`Self::utxos`] includes.
    pub fn pq_coins(&self) -> u64 {
        self.pq_coins
    }
}

/// Why the refresh asks the server for no more post-quantum coins of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PqRefreshSkip {
    /// NU8 does not activate on the network, so no post-quantum coin exists.
    NoNu8,
    /// The account watches no post-quantum receiver that this refresh has not asked about yet.
    NoNewReceiver,
    /// The server does not serve post-quantum coins.
    ServerUnsupported,
}

/// One round's query for post-quantum coins: the receivers, and the height from which their
/// coins are asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PqQuery {
    start: BlockHeight,
    receivers: HashSet<TransparentReceiver>,
}

impl PqQuery {
    /// The first height a requested coin may be mined at.
    fn start(&self) -> BlockHeight {
        self.start
    }

    /// The post-quantum receivers whose coins are requested.
    fn receivers(&self) -> &HashSet<TransparentReceiver> {
        &self.receivers
    }
}

/// What the refresh does next for an account's post-quantum receivers.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PqRefresh {
    /// Ask nothing more, for this reason.
    Skip(PqRefreshSkip),
    /// The decision needs the server's post-quantum support, which nothing has asked yet: ask
    /// it, then decide again.
    AskSupport,
    /// Ask for these coins.
    Query(PqQuery),
}

/// What the refresh of one account's post-quantum receivers does next, for an account born at
/// `birthday` on a network where NU8 activates at `nu8` (`None` where it does not), against a
/// server whose support is `support` (`None` until asked), with `watched` the receivers the
/// wallet watches for the account and `queried` those this refresh has already asked about.
///
/// It queries the watched post-quantum receivers not queried yet, from the later of the birthday
/// and NU8 activation: no post-quantum coin exists below NU8, so a network without it is asked
/// nothing. The server's support is needed only once there is something to query.
fn pq_refresh(
    birthday: BlockHeight,
    nu8: Option<BlockHeight>,
    support: Option<PqTransparentSupport>,
    watched: &[TransparentReceiver],
    queried: &HashSet<TransparentReceiver>,
) -> PqRefresh {
    let Some(nu8) = nu8 else {
        return PqRefresh::Skip(PqRefreshSkip::NoNu8);
    };
    let receivers: HashSet<TransparentReceiver> = watched
        .iter()
        .filter(|receiver| !receiver.is_legacy() && !queried.contains(receiver))
        .copied()
        .collect();
    if receivers.is_empty() {
        return PqRefresh::Skip(PqRefreshSkip::NoNewReceiver);
    }
    match support {
        None => PqRefresh::AskSupport,
        Some(PqTransparentSupport::Unsupported) => {
            PqRefresh::Skip(PqRefreshSkip::ServerUnsupported)
        }
        Some(PqTransparentSupport::Supported) => PqRefresh::Query(PqQuery {
            start: birthday.max(nu8),
            receivers,
        }),
    }
}

/// The wallet output that `reply` reports, if it is a post-quantum coin that answers `query`
/// for `account`, built as `zcash_client_backend` 0.26.0 `sync::decode_utxo` builds it.
///
/// The coin must be mined at or above the query's start, carry post-quantum output data of
/// format 0 and no legacy script, pay one of the query's receivers, and name that receiver's
/// lookup address.
fn decode_pq_coin<AccountId>(
    network: &impl Parameters,
    account: AccountId,
    query: &PqQuery,
    reply: GetAddressUtxosReply,
) -> Result<WalletTransparentOutput<AccountId>, UtxoRefreshFault> {
    let height =
        BlockHeight::try_from(reply.height).map_err(|_| UtxoRefreshFault::MalformedCoin)?;
    if height < query.start() {
        return Err(UtxoRefreshFault::BelowStartHeight);
    }
    let outpoint = OutPoint::new(
        reply
            .txid
            .try_into()
            .map_err(|_| UtxoRefreshFault::MalformedCoin)?,
        reply
            .index
            .try_into()
            .map_err(|_| UtxoRefreshFault::MalformedCoin)?,
    );
    let value = Zatoshis::from_nonnegative_i64(reply.value_zat)
        .map_err(|_| UtxoRefreshFault::MalformedCoin)?;
    let data = reply.pq.ok_or(UtxoRefreshFault::LegacyCoin)?;
    if !reply.script.is_empty() {
        return Err(UtxoRefreshFault::PqCoinWithScript);
    }
    if data.format != u32::from(pq::Format::V0.to_byte()) {
        return Err(UtxoRefreshFault::UnknownPqFormat);
    }
    let scheme = pq::Scheme::from_byte(
        data.scheme
            .try_into()
            .map_err(|_| UtxoRefreshFault::MalformedCoin)?,
    );
    let commitment = pq::Commitment::from_bytes(
        data.commitment
            .try_into()
            .map_err(|_| UtxoRefreshFault::MalformedCoin)?,
    );
    let output = WalletTransparentOutput::from_pq_coin(
        outpoint,
        pq::Output::new(value, scheme, commitment),
        Some(height),
        Some(account),
        None,
        None,
    );
    let recipient = output.recipient();
    if !query.receivers().contains(&recipient) {
        return Err(UtxoRefreshFault::UnrequestedRecipient);
    }
    if reply.address != Address::from(recipient).encode(network) {
        return Err(UtxoRefreshFault::AddressMismatch);
    }
    Ok(output)
}

/// Refresh transparent UTXOs for all accounts in the wallet.
///
/// Mirrors `zcash_client_backend::sync::refresh_utxos` and the per-account driver loop in its
/// `running` (0.26.0 `sync.rs`). Must run BEFORE the shielded scan loop, as upstream orders it:
/// upstream's comment in `running` says it does this "to ensure that we discover any UTXOs
/// between the old fully-scanned height and the current chain tip".
///
/// Per account:
/// 1. `db.utxo_query_height(account_id)` — start height of the legacy request.
/// 2. `db.get_transparent_receivers(account_id, true, true)` — address set.
/// 3. `grpc::get_address_utxos` — fetch UTXOs from lightwalletd.
/// 4. For each reply: `WalletTransparentOutput::from_parts(OutPoint::new(...), TxOut::new(...), Some(height))`
///    then `db.put_received_transparent_utxo(&output)`.
/// 5. The coins of the post-quantum receivers the account watches, from the later of its
///    birthday and NU8 activation, on a server that serves them; with each answer that makes
///    the wallet watch more receivers, those in one more round.
///
/// `progress` is stamped for every UTXO received and again after each account's answer (an
/// account with no UTXOs answers with an empty stream), so a wallet with many accounts on a
/// slow link does not read as stalled while it refreshes.
///
/// `pq_support` holds the post-quantum transparent support of `server`, the server behind
/// `client`, once the sync pass has asked it; the refresh asks it only if the pass has not, and
/// records the answer there.
pub async fn refresh_utxos(
    session: &mut WalletSession,
    client: &mut LwdClient,
    progress: Option<&Progress>,
    pq_support: &mut PqSupportAnswer,
    server: &Endpoint,
) -> Result<TransparentStats, SlipstreamError> {
    refresh_with_support(session, client, progress, pq_support.for_server(server)).await
}

/// [`refresh_utxos`], with the server's post-quantum transparent support in `pq_support` once
/// asked.
async fn refresh_with_support(
    session: &mut WalletSession,
    client: &mut LwdClient,
    progress: Option<&Progress>,
    pq_support: &mut Option<PqTransparentSupport>,
) -> Result<TransparentStats, SlipstreamError> {
    let mut stats = TransparentStats::default();

    // Collect account ids up front to avoid holding a borrow on `session.db_mut()`
    // while driving the async loop below.
    let account_ids = session
        .db_mut()
        .get_account_ids()
        .map_err(|e| SlipstreamError::wallet("get_account_ids", &e))?;

    // Per-account driver loop — mirrors the one in upstream's `running`.
    for account_id in account_ids {
        refresh_legacy_utxos(session, client, progress, account_id, &mut stats).await?;
        refresh_pq_coins(
            session, client, progress, account_id, pq_support, &mut stats,
        )
        .await?;
        stats.accounts += 1;
    }

    info!(
        accounts = stats.accounts,
        utxos = stats.utxos,
        pq_coins = stats.pq_coins,
        "transparent UTXO refresh done"
    );
    Ok(stats)
}

/// Refreshes the unspent coins of the P2PKH and P2SH receivers of `account_id` and stores them,
/// counting them in `stats`.
async fn refresh_legacy_utxos(
    session: &mut WalletSession,
    client: &mut LwdClient,
    progress: Option<&Progress>,
    account_id: <Db as WalletRead>::AccountId,
    stats: &mut TransparentStats,
) -> Result<(), SlipstreamError> {
    // Start height from utxo_query_height, as upstream's `refresh_utxos` reads it.
    let start_height = session
        .db_mut()
        .utxo_query_height(account_id)
        .map_err(|e| SlipstreamError::wallet("utxo_query_height", &e))?;

    info!(?account_id, %start_height, "refreshing UTXOs");

    // Collect transparent receiver addresses, as upstream's `refresh_utxo_queries` does.
    // get_transparent_receivers(account_id, include_change=true, include_standalone=true)
    // exactly as upstream. Only the P2PKH/P2SH receivers are refreshed here; the
    // post-quantum P2SH receivers it also returns are refreshed by `refresh_pq_coins`, by their
    // lookup address.
    let addresses: Vec<String> = session
        .db_mut()
        .get_transparent_receivers(account_id, true, true)
        .map_err(|e| SlipstreamError::wallet("get_transparent_receivers", &e))?
        .into_keys()
        .filter_map(|receiver| receiver.legacy().map(|addr| addr.encode(&session.network)))
        .collect();

    // Skip if no transparent receivers (upstream's `refresh_utxo_queries` sends no request then).
    if addresses.is_empty() {
        info!(
            ?account_id,
            "no transparent receivers — skipping UTXO refresh"
        );
        return Ok(());
    }

    // Fetch all UTXOs for these addresses from start_height.
    // start_height.into() converts BlockHeight → u64, as in upstream's request.
    let replies = grpc::get_address_utxos(client, addresses, start_height.into(), progress).await?;
    // Liveness: each account's answer is progress, even one with no UTXOs (its stream ends
    // without a message, so the per-message stamps cannot cover it).
    if let Some(p) = progress {
        p.touch();
    }

    // Construct a WalletTransparentOutput from each reply and store it (upstream's `decode_utxo`
    // and `put_received_transparent_utxo`).
    for reply in replies {
        // OutPoint::new(txid_bytes, index).
        let outpoint = OutPoint::new(
            reply
                .txid
                .as_slice()
                .try_into()
                .map_err(|_| SlipstreamError::MisbehavingServer)?,
            reply
                .index
                .try_into()
                .map_err(|_| SlipstreamError::MisbehavingServer)?,
        );

        // TxOut::new(Zatoshis, Script).
        let txout = TxOut::new(
            Zatoshis::from_nonnegative_i64(reply.value_zat)
                .map_err(|_| SlipstreamError::MisbehavingServer)?,
            Script(script::Code(reply.script)),
        );

        // mined_height from reply.height.
        let mined_height = Some(
            BlockHeight::try_from(reply.height).map_err(|_| SlipstreamError::MisbehavingServer)?,
        );

        // from_parts returns None if recipient address is unknown.
        // [IW-1 SPIKE] the ironwood-era API adds optional recipient/funding
        // attribution params — `None` defers to the store's own address→account
        // resolution (the pre-existing behavior of this ingest path). Upstream 0.26.0's
        // `decode_utxo` passes the account and recipient and checks the start height and the
        // address; this legacy path keeps its earlier, looser decoding.
        let output =
            WalletTransparentOutput::from_parts(outpoint, txout, mined_height, None, None, None)
                .ok_or(SlipstreamError::MisbehavingServer)?;

        // Put and map UtxoRef → ().
        session
            .db_mut()
            .put_received_transparent_utxo(&output)
            .map(|_| ())
            .map_err(|e| SlipstreamError::wallet("put_received_transparent_utxo", &e))?;

        stats.utxos += 1;
    }
    Ok(())
}

/// Refreshes the unspent coins of the post-quantum receivers that `account_id` watches, round by
/// round as [`pq_refresh`] decides, and stores them, counting them in `stats`. A round's answer
/// is decoded whole ([`decode_pq_coin`]) before any of it is stored, so a rejected answer stores
/// nothing.
///
/// The server's support is asked over `client` only when the decision needs it and `pq_support`
/// holds no answer yet; the answer is recorded there. Past [`PQ_REFRESH_MAX_ROUNDS`] rounds the
/// refresh fails with [`UtxoRefreshFault::WatchWindowKeptGrowing`].
async fn refresh_pq_coins(
    session: &mut WalletSession,
    client: &mut LwdClient,
    progress: Option<&Progress>,
    account_id: <Db as WalletRead>::AccountId,
    pq_support: &mut Option<PqTransparentSupport>,
    stats: &mut TransparentStats,
) -> Result<(), SlipstreamError> {
    let network = session.network;
    let nu8 = network.activation_height(NetworkUpgrade::Nu8);
    let birthday = session
        .db_mut()
        .get_account_birthday(account_id)
        .map_err(|e| SlipstreamError::wallet("get_account_birthday", &e))?;
    let mut queried = HashSet::new();
    let mut rounds: u32 = 0;
    loop {
        let watched: Vec<TransparentReceiver> = session
            .db_mut()
            .get_transparent_receivers(account_id, true, true)
            .map_err(|e| SlipstreamError::wallet("get_transparent_receivers", &e))?
            .into_keys()
            .collect();
        let query = match pq_refresh(birthday, nu8, *pq_support, &watched, &queried) {
            PqRefresh::Skip(reason) => {
                debug!(
                    ?account_id,
                    ?reason,
                    rounds,
                    "post-quantum coin refresh done"
                );
                return Ok(());
            }
            PqRefresh::AskSupport => {
                let support = grpc::pq_transparent_support(client).await?;
                debug!(?support, "server's post-quantum transparent support");
                *pq_support = Some(support);
                continue;
            }
            PqRefresh::Query(query) => query,
        };
        if rounds == PQ_REFRESH_MAX_ROUNDS {
            return Err(SlipstreamError::UtxoRefresh(
                UtxoRefreshFault::WatchWindowKeptGrowing,
            ));
        }
        rounds += 1;

        info!(
            ?account_id,
            start = %query.start(),
            receivers = query.receivers().len(),
            "refreshing post-quantum coins"
        );
        let addresses = query
            .receivers()
            .iter()
            .map(|receiver| Address::from(*receiver).encode(&network))
            .collect();
        let replies =
            grpc::get_address_utxos(client, addresses, query.start().into(), progress).await?;
        if let Some(p) = progress {
            p.touch();
        }
        let outputs = replies
            .into_iter()
            .map(|reply| decode_pq_coin(&network, account_id, &query, reply))
            .collect::<Result<Vec<_>, _>>()
            .map_err(SlipstreamError::UtxoRefresh)?;
        for output in &outputs {
            session
                .db_mut()
                .put_received_transparent_utxo(output)
                .map_err(|e| SlipstreamError::wallet("put_received_transparent_utxo", &e))?;
            stats.utxos += 1;
            stats.pq_coins += 1;
        }
        queried.extend(query.receivers().iter().copied());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use prost::Message as _;
    use zcash_address::unified::{PqP2shReceiver, PqScheme};
    use zcash_client_backend::proto::service::{
        GetAddressUtxosArg, GetAddressUtxosReply, PqOutputData, TreeState,
    };
    use zcash_keys::{address::Address, keys::transparent::pq::PqKeyIndex};
    use zcash_protocol::consensus::{NetworkType, NetworkUpgrade, Parameters};

    use super::*;
    use crate::{
        error::UtxoRefreshFault,
        grpc::{GET_LIGHTD_INFO, fixture_transport_requests, grpc_reply, lightd_info},
        network::{CustomActivations, SlipstreamNetwork},
    };

    /// The path of the `GetAddressUtxosStream` request.
    const GET_ADDRESS_UTXOS: &str =
        "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetAddressUtxosStream";

    /// The server the test refreshes run against, as the sync pass's support answer names it.
    fn server() -> Endpoint {
        Endpoint {
            host: "lightwalletd.invalid".into(),
            port: 9067,
            tls: true,
        }
    }

    /// The network of the test wallets, unless a test names another.
    const MAIN: SlipstreamNetwork = SlipstreamNetwork::MAIN;

    #[test]
    fn transparent_stats_default_is_zero() {
        let s = TransparentStats::default();
        assert_eq!(s.accounts, 0);
        assert_eq!(s.utxos, 0);
        assert_eq!(s.pq_coins(), 0);
    }

    /// NU8's activation height on mainnet.
    fn mainnet_nu8() -> BlockHeight {
        MAIN.activation_height(NetworkUpgrade::Nu8)
            .expect("mainnet has an NU8 height")
    }

    /// A network that never activates NU8: every earlier upgrade from genesis.
    fn network_without_nu8() -> SlipstreamNetwork {
        SlipstreamNetwork::Custom {
            constants: NetworkType::Main,
            heights: CustomActivations::all_from_genesis(),
        }
    }

    /// The post-quantum P2SH receiver whose Bonsai commitment is `byte` repeated.
    fn receiver(byte: u8) -> PqP2shReceiver {
        PqP2shReceiver::from_parts(PqScheme::BONSAI, [byte; 32])
    }

    /// A wallet in `dir`, on `network`, with one account born at `birthday`, its chain tip at
    /// `tip`, and `receivers` stored as the account's post-quantum receivers from key index 0.
    fn wallet(
        dir: &tempfile::TempDir,
        network: SlipstreamNetwork,
        birthday: BlockHeight,
        tip: BlockHeight,
        receivers: &[PqP2shReceiver],
    ) -> WalletSession {
        let mut session = WalletSession::open(network, &dir.path().join("data.db")).expect("open");
        let ufvk = zcash_keys::keys::UnifiedFullViewingKey::decode(
            &session.network,
            crate::wallet_session::TEST_UFVK,
        )
        .expect("decode TEST_UFVK");
        let birthday_state = TreeState {
            network: "main".into(),
            // The birthday is the block after the tree state's.
            height: u64::from(birthday) - 1,
            hash: "0".repeat(64),
            time: 1,
            ..Default::default()
        };
        session
            .import_account(&ufvk, birthday_state)
            .expect("import");
        session.update_chain_tip(u64::from(tip)).expect("chain tip");
        let account = account(&mut session);
        session
            .db_mut()
            .store_pq_p2sh_receivers(account, PqKeyIndex::ZERO, receivers)
            .expect("provision the receivers");
        session
    }

    /// The wallet's one account.
    fn account(session: &mut WalletSession) -> zcash_client_sqlite::AccountUuid {
        *session
            .db_mut()
            .get_account_ids()
            .expect("accounts")
            .first()
            .expect("the imported account")
    }

    /// The post-quantum receivers the wallet watches.
    fn watched_pq(session: &mut WalletSession) -> HashSet<PqP2shReceiver> {
        let account = account(session);
        session
            .db_mut()
            .get_transparent_receivers(account, true, true)
            .expect("receivers")
            .into_keys()
            .filter_map(|receiver| receiver.pq_p2sh().copied())
            .collect()
    }

    /// The lookup address of `receiver` on mainnet, as a request names it.
    fn lookup(receiver: PqP2shReceiver) -> String {
        Address::from(TransparentReceiver::PqP2sh(receiver)).encode(&MAIN)
    }

    /// A post-quantum coin of 10,000 zatoshis paid to the receiver of `commitment`
    /// ([`receiver`]), output 0 of the transaction whose id is `txid` repeated, mined at
    /// `height`, as a server reports it.
    fn pq_coin(commitment: u8, txid: u8, height: BlockHeight) -> GetAddressUtxosReply {
        GetAddressUtxosReply {
            address: lookup(receiver(commitment)),
            txid: vec![txid; 32],
            index: 0,
            script: vec![],
            value_zat: 10_000,
            height: u64::from(height),
            pq: Some(PqOutputData {
                format: 0,
                scheme: 1,
                commitment: vec![commitment; 32],
            }),
        }
    }

    /// A `GetAddressUtxos` reply carrying `coins`.
    fn coins(coins: &[GetAddressUtxosReply]) -> http::Response<tonic::body::Body> {
        let messages: Vec<Vec<u8>> = coins.iter().map(|coin| coin.encode_to_vec()).collect();
        grpc_reply(&messages)
    }

    /// What one refresh did.
    struct Refreshed {
        /// The refresh's outcome.
        outcome: Result<TransparentStats, SlipstreamError>,
        /// The paths of the requests the server answered, in order.
        paths: Vec<String>,
        /// The arguments of the `GetAddressUtxos` requests, in order.
        utxo_requests: Vec<GetAddressUtxosArg>,
        /// The server's post-quantum support as the sync pass's answer holds it afterwards, for
        /// the pass's enhancement to reuse.
        support: Option<PqTransparentSupport>,
    }

    /// Refreshes `session` against a server that answers with `replies` in turn, with the
    /// server's post-quantum support `support` as the sync pass knows it.
    async fn refresh(
        session: &mut WalletSession,
        replies: Vec<http::Response<tonic::body::Body>>,
        support: Option<PqTransparentSupport>,
    ) -> Refreshed {
        let (transport, seen, bodies) = fixture_transport_requests(replies, false).await;
        let mut answer = PqSupportAnswer::default();
        *answer.for_server(&server()) = support;
        let outcome = refresh_utxos(
            session,
            &mut LwdClient::new(transport),
            None,
            &mut answer,
            &server(),
        )
        .await;
        let paths = seen.lock().expect("the fixture's record").clone();
        let bodies = bodies.lock().expect("the fixture's record").clone();
        let utxo_requests = paths
            .iter()
            .zip(bodies)
            .filter(|(path, _)| path.as_str() == GET_ADDRESS_UTXOS)
            .map(|(_, body)| GetAddressUtxosArg::decode(&body[..]).expect("an argument"))
            .collect();
        Refreshed {
            outcome,
            paths,
            utxo_requests,
            support: *answer.for_server(&server()),
        }
    }

    // ── The decision ─────────────────────────────────────────────────────────

    #[test]
    fn pq_refresh_asks_support_only_with_receivers_to_query() {
        let nu8 = mainnet_nu8();
        let watched = [TransparentReceiver::PqP2sh(receiver(3))];
        let none = HashSet::new();
        assert_eq!(
            pq_refresh(nu8, None, None, &watched, &none),
            PqRefresh::Skip(PqRefreshSkip::NoNu8)
        );
        assert_eq!(
            pq_refresh(nu8, Some(nu8), None, &[], &none),
            PqRefresh::Skip(PqRefreshSkip::NoNewReceiver)
        );
        assert_eq!(
            pq_refresh(nu8, Some(nu8), None, &watched, &none),
            PqRefresh::AskSupport
        );
        assert_eq!(
            pq_refresh(
                nu8,
                Some(nu8),
                Some(PqTransparentSupport::Unsupported),
                &watched,
                &none
            ),
            PqRefresh::Skip(PqRefreshSkip::ServerUnsupported)
        );
    }

    #[test]
    fn pq_refresh_queries_only_new_post_quantum_receivers_from_the_later_of_birthday_and_nu8() {
        let nu8 = mainnet_nu8();
        let (old, new) = (
            TransparentReceiver::PqP2sh(receiver(3)),
            TransparentReceiver::PqP2sh(receiver(4)),
        );
        let legacy = TransparentReceiver::Legacy(
            transparent::address::TransparentAddress::PublicKeyHash([7; 20]),
        );
        let watched = [legacy, old, new];
        let queried = HashSet::from([old]);
        let supported = Some(PqTransparentSupport::Supported);
        for (birthday, start) in [(nu8 - 1_000, nu8), (nu8 + 50, nu8 + 50)] {
            assert_eq!(
                pq_refresh(birthday, Some(nu8), supported, &watched, &queried),
                PqRefresh::Query(PqQuery {
                    start,
                    receivers: HashSet::from([new]),
                })
            );
        }
        assert_eq!(
            pq_refresh(
                nu8,
                Some(nu8),
                supported,
                &watched,
                &HashSet::from([old, new])
            ),
            PqRefresh::Skip(PqRefreshSkip::NoNewReceiver)
        );
    }

    // ── The refresh against a server ─────────────────────────────────────────

    /// A server without post-quantum support gets only the legacy request.
    #[tokio::test]
    async fn pq_refresh_skipped_when_server_lacks_support() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = wallet(&dir, MAIN, nu8 - 1_000, nu8 + 100, &[receiver(3)]);

        let refreshed = refresh(&mut session, vec![coins(&[]), lightd_info(false)], None).await;

        let stats = refreshed.outcome.expect("the refresh succeeds");
        assert_eq!(refreshed.paths, [GET_ADDRESS_UTXOS, GET_LIGHTD_INFO]);
        let [legacy] = &refreshed.utxo_requests[..] else {
            panic!("one GetAddressUtxos request");
        };
        assert!(
            !legacy.addresses.contains(&lookup(receiver(3))),
            "the legacy request names no post-quantum receiver"
        );
        assert_eq!(stats.pq_coins(), 0);
        assert_eq!(
            refreshed.support,
            Some(PqTransparentSupport::Unsupported),
            "the answer is recorded for the pass's enhancement"
        );
    }

    /// An account born before NU8 asks for its post-quantum coins from NU8, after asking the
    /// server for its support.
    #[tokio::test]
    async fn pq_refresh_starts_at_nu8_for_account_born_before_nu8() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = wallet(&dir, MAIN, nu8 - 1_000, nu8 + 100, &[receiver(3)]);

        let refreshed = refresh(
            &mut session,
            vec![coins(&[]), lightd_info(true), coins(&[])],
            None,
        )
        .await;

        refreshed.outcome.expect("the refresh succeeds");
        assert_eq!(
            refreshed.paths,
            [GET_ADDRESS_UTXOS, GET_LIGHTD_INFO, GET_ADDRESS_UTXOS]
        );
        let [_, pq] = &refreshed.utxo_requests[..] else {
            panic!("a legacy and a post-quantum request");
        };
        assert_eq!(pq.addresses, [lookup(receiver(3))]);
        assert_eq!(pq.start_height, u64::from(nu8));
        assert_eq!(
            refreshed.support,
            Some(PqTransparentSupport::Supported),
            "the answer is recorded for the pass's enhancement"
        );
    }

    /// An account born after NU8 asks for its post-quantum coins from its birthday; a support
    /// answer the sync pass already holds is not asked again.
    #[tokio::test]
    async fn pq_refresh_starts_at_birthday_for_account_born_after_nu8() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let birthday = nu8 + 50;
        let mut session = wallet(&dir, MAIN, birthday, nu8 + 100, &[receiver(3)]);

        let refreshed = refresh(
            &mut session,
            vec![coins(&[]), coins(&[])],
            Some(PqTransparentSupport::Supported),
        )
        .await;

        refreshed.outcome.expect("the refresh succeeds");
        assert_eq!(refreshed.paths, [GET_ADDRESS_UTXOS, GET_ADDRESS_UTXOS]);
        let [_, pq] = &refreshed.utxo_requests[..] else {
            panic!("a legacy and a post-quantum request");
        };
        assert_eq!(pq.addresses, [lookup(receiver(3))]);
        assert_eq!(pq.start_height, u64::from(birthday));
    }

    /// On a network without NU8 no post-quantum coin exists: the refresh neither asks the server
    /// for its support nor for post-quantum coins.
    #[tokio::test]
    async fn pq_refresh_skipped_without_nu8() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = wallet(
            &dir,
            network_without_nu8(),
            BlockHeight::from_u32(1_000),
            BlockHeight::from_u32(1_100),
            &[receiver(3)],
        );

        let refreshed = refresh(&mut session, vec![coins(&[])], None).await;

        refreshed.outcome.expect("the refresh succeeds");
        assert_eq!(refreshed.paths, [GET_ADDRESS_UTXOS]);
        assert_eq!(refreshed.support, None, "the server was not asked");
    }

    /// Storing a coin of a watched receiver makes the wallet watch the next provisioned one: the
    /// refresh asks about that receiver in one more round, and stops when no new receiver
    /// appears.
    #[tokio::test]
    async fn pq_refresh_queries_receivers_added_by_storing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let birthday = nu8 + 10;
        let mut session = wallet(&dir, MAIN, birthday, nu8 + 100, &[receiver(3), receiver(4)]);
        assert_eq!(watched_pq(&mut session), HashSet::from([receiver(3)]));

        let refreshed = refresh(
            &mut session,
            vec![coins(&[]), coins(&[pq_coin(3, 1, nu8 + 20)]), coins(&[])],
            Some(PqTransparentSupport::Supported),
        )
        .await;

        let stats = refreshed.outcome.expect("the refresh succeeds");
        assert_eq!(stats.pq_coins(), 1);
        assert_eq!(stats.utxos, 1);
        let [_, first, second] = &refreshed.utxo_requests[..] else {
            panic!("a legacy request and two post-quantum rounds");
        };
        assert_eq!(first.addresses, [lookup(receiver(3))]);
        assert_eq!(second.addresses, [lookup(receiver(4))]);
        assert_eq!(second.start_height, u64::from(birthday));
        assert_eq!(
            watched_pq(&mut session),
            HashSet::from([receiver(3), receiver(4)])
        );
    }

    /// A server whose every answer makes the wallet watch another receiver is asked
    /// [`PQ_REFRESH_MAX_ROUNDS`] rounds, and then the refresh fails.
    #[tokio::test]
    async fn pq_refresh_stops_at_its_round_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let rounds = u8::try_from(PQ_REFRESH_MAX_ROUNDS).expect("a small limit");
        let receivers: Vec<PqP2shReceiver> = (1..=rounds + 1).map(receiver).collect();
        let mut session = wallet(&dir, MAIN, nu8 + 10, nu8 + 100, &receivers);

        let mut replies = vec![coins(&[])];
        replies.extend(
            (1..=rounds).map(|commitment| coins(&[pq_coin(commitment, commitment, nu8 + 20)])),
        );
        let refreshed = refresh(&mut session, replies, Some(PqTransparentSupport::Supported)).await;

        assert!(
            matches!(
                refreshed.outcome,
                Err(SlipstreamError::UtxoRefresh(
                    UtxoRefreshFault::WatchWindowKeptGrowing
                ))
            ),
            "{:?}",
            refreshed.outcome
        );
        assert_eq!(refreshed.utxo_requests.len(), usize::from(rounds) + 1);
    }

    /// Refreshes a wallet that watches the receiver of commitment 3 and has the one of 4
    /// provisioned, against a server whose post-quantum answer is a valid coin of 3 followed by
    /// `bad`, and returns the error. Asserts that nothing of the answer was stored: the valid
    /// coin would have made the wallet watch 4.
    async fn rejection_of(bad: impl FnOnce(&mut GetAddressUtxosReply)) -> SlipstreamError {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = wallet(&dir, MAIN, nu8 + 10, nu8 + 100, &[receiver(3), receiver(4)]);
        let mut coin = pq_coin(3, 2, nu8 + 30);
        bad(&mut coin);

        let refreshed = refresh(
            &mut session,
            vec![coins(&[]), coins(&[pq_coin(3, 1, nu8 + 20), coin])],
            Some(PqTransparentSupport::Supported),
        )
        .await;

        assert_eq!(
            watched_pq(&mut session),
            HashSet::from([receiver(3)]),
            "nothing of the answer is stored"
        );
        refreshed.outcome.expect_err("the answer is rejected")
    }

    /// The fault of a rejected answer.
    fn fault_of(error: SlipstreamError) -> UtxoRefreshFault {
        match error {
            SlipstreamError::UtxoRefresh(fault) => fault,
            other => panic!("not a refresh fault: {other:?}"),
        }
    }

    #[tokio::test]
    async fn pq_reply_with_script_is_rejected() {
        let error = rejection_of(|coin| coin.script = vec![0x51]).await;
        assert_eq!(fault_of(error), UtxoRefreshFault::PqCoinWithScript);
    }

    #[tokio::test]
    async fn pq_reply_with_unknown_format_is_rejected() {
        let error = rejection_of(|coin| {
            if let Some(pq) = coin.pq.as_mut() {
                pq.format = 1;
            }
        })
        .await;
        assert_eq!(fault_of(error), UtxoRefreshFault::UnknownPqFormat);
    }

    /// A coin of the wallet's own receiver 4, which the request did not name.
    #[tokio::test]
    async fn pq_reply_for_unrequested_receiver_is_rejected() {
        let nu8 = mainnet_nu8();
        let error = rejection_of(|coin| *coin = pq_coin(4, 2, nu8 + 30)).await;
        assert_eq!(fault_of(error), UtxoRefreshFault::UnrequestedRecipient);
    }

    /// The request started at the birthday, one block above this coin.
    #[tokio::test]
    async fn pq_reply_below_start_height_is_rejected() {
        let nu8 = mainnet_nu8();
        let error = rejection_of(|coin| coin.height = u64::from(nu8 + 9)).await;
        assert_eq!(fault_of(error), UtxoRefreshFault::BelowStartHeight);
    }

    #[tokio::test]
    async fn pq_reply_naming_another_address_is_rejected() {
        let error = rejection_of(|coin| coin.address = lookup(receiver(4))).await;
        assert_eq!(fault_of(error), UtxoRefreshFault::AddressMismatch);
    }

    #[tokio::test]
    async fn legacy_coin_in_a_pq_reply_is_rejected() {
        let error = rejection_of(|coin| coin.pq = None).await;
        assert_eq!(fault_of(error), UtxoRefreshFault::LegacyCoin);
    }

    /// A coin whose transaction id is 31 bytes long cannot be read.
    #[tokio::test]
    async fn pq_reply_with_malformed_txid_is_rejected() {
        let error = rejection_of(|coin| coin.txid = vec![2; 31]).await;
        assert_eq!(fault_of(error), UtxoRefreshFault::MalformedCoin);
    }

    /// A wallet of two accounts shares one support answer: the server is asked for its support
    /// once, by the first account's refresh, and the second account's refresh reuses it and
    /// queries its own post-quantum receivers.
    #[tokio::test]
    async fn accounts_share_one_support_answer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nu8 = mainnet_nu8();
        let mut session = wallet(&dir, MAIN, nu8 + 10, nu8 + 100, &[receiver(3)]);
        let first = account(&mut session);
        let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
            &zcash_protocol::consensus::MAIN_NETWORK,
            &[9u8; 32],
            zip32::AccountId::ZERO,
        )
        .expect("a spending key");
        let birthday = TreeState {
            network: "main".into(),
            height: u64::from(nu8 + 9),
            hash: "0".repeat(64),
            time: 1,
            ..Default::default()
        };
        session
            .import_account(&usk.to_unified_full_viewing_key(), birthday)
            .expect("import the second account");
        let second = session
            .db_mut()
            .get_account_ids()
            .expect("accounts")
            .into_iter()
            .find(|id| *id != first)
            .expect("two accounts");
        session
            .db_mut()
            .store_pq_p2sh_receivers(second, PqKeyIndex::ZERO, &[receiver(4)])
            .expect("provision the second account's receivers");
        let second_receivers: HashSet<PqP2shReceiver> = session
            .db_mut()
            .get_transparent_receivers(second, true, true)
            .expect("receivers")
            .into_keys()
            .filter_map(|receiver| receiver.pq_p2sh().copied())
            .collect();
        assert!(
            !second_receivers.is_empty(),
            "the second account watches post-quantum receivers"
        );

        // Replies are spare: each account's legacy request, the one support request, and each
        // account's post-quantum request take the next reply, and the rest go unused.
        let refreshed = refresh(
            &mut session,
            vec![
                coins(&[]),
                lightd_info(true),
                coins(&[]),
                coins(&[]),
                coins(&[]),
                coins(&[]),
            ],
            None,
        )
        .await;

        let stats = refreshed.outcome.expect("the refresh succeeds");
        assert_eq!(stats.accounts, 2);
        let asked = refreshed
            .paths
            .iter()
            .filter(|path| path.as_str() == GET_LIGHTD_INFO)
            .count();
        assert_eq!(asked, 1, "the support is asked once: {:?}", refreshed.paths);
        assert_eq!(refreshed.support, Some(PqTransparentSupport::Supported));
        let queried: HashSet<&String> = refreshed
            .utxo_requests
            .iter()
            .flat_map(|request| &request.addresses)
            .collect();
        for receiver in second_receivers.iter().copied().chain([receiver(3)]) {
            assert!(
                queried.contains(&lookup(receiver)),
                "a watched post-quantum receiver is queried"
            );
        }
    }
}
