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

//! Crate-wide error type. One variant per subsystem; transport/wallet details
//! become structured payloads as those subsystems land (P1/P2).

/// Crate-wide error returned by every Slipstream subsystem.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SlipstreamError {
    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("transport: {0}")]
    Transport(String),

    #[error("chain discontinuity at height {at}: {detail}")]
    Discontinuity { at: u32, detail: String },

    #[error("wallet db: {0}")]
    Wallet(String),

    /// A wallet database operation failed because another connection to the same database held
    /// SQLite's lock (`SQLITE_BUSY`, extended codes such as `SQLITE_BUSY_SNAPSHOT` included, or
    /// `SQLITE_LOCKED`). Built by [`Self::wallet`] from the typed SQLite error, never from
    /// message text; displayed exactly as [`Self::Wallet`] is.
    ///
    /// Nothing is wrong with the wallet: the host (an account's FROST store, the app) wrote to
    /// the database while the pass did, and the same pass succeeds when run again. Upstream
    /// `WalletDb::transactionally` and `put_*_subtree_roots` open DEFERRED transactions that read
    /// before they write; when another connection commits between the two, SQLite in WAL mode
    /// fails the write at once with `SQLITE_BUSY_SNAPSHOT`, which `busy_timeout` never waits
    /// on.
    ///
    /// Not transient in the sense of [`Self::is_transient`] (that one is the transport's), and
    /// never counted as unreachable ([`Self::counts_as_unreachable`]): the server is fine. The
    /// session's pass retry ladder runs the pass again, with the same bounded attempts and
    /// back-off as a transport failure, and keeps reporting `Syncing` meanwhile; once those
    /// attempts are spent the error is handled as any other wallet error is (an initial pass
    /// surfaces `Error(1)` and revives).
    #[error("wallet db: {0}")]
    WalletBusy(WalletBusy),

    #[error("misbehaving server (invalid or out-of-range data in response)")]
    MisbehavingServer,

    /// The server's answers to the refresh of unspent post-quantum coins (`GetAddressUtxos` for
    /// post-quantum lookup addresses) broke the request they answered, in the way
    /// [`UtxoRefreshFault`] names, or the host has stored more receivers beyond the watch window
    /// than the round limit allows. Nothing of an offending answer is stored. Like
    /// [`Self::MisbehavingServer`], not transient and never counted as unreachable.
    #[error("unspent coin refresh failed: {0}")]
    UtxoRefresh(UtxoRefreshFault),

    /// The OHTTP gateway refused this operation by policy (an inner 403). Not a sign that the
    /// server is unreachable: not retried, and never counted towards `EndpointUnreachable`.
    #[error("policy denied: {0}")]
    PolicyDenied(String),

    /// The network's version 2 OHTTP anti-rollback state could not be read or written: the
    /// stored state is unreadable (damaged, truncated, of an unknown format) or its storage
    /// fails. No key-configuration envelope of the network is used until the host repairs it:
    /// for an unreadable state, by removing the network's state file on purpose (the release's
    /// compiled floors then apply alone until the next envelope is accepted), for a failing
    /// storage by fixing the storage. Not transient, never counted as unreachable.
    #[error("OHTTP version 2 state: {0}")]
    OhttpState(String),

    /// The OHTTP relay asked for a pause (an outer 429), or a request was held back while that
    /// pause runs. A back-off signal: retried with the normal back-off, but never counted
    /// towards `EndpointUnreachable` nor a reason to switch servers.
    #[error("rate limited: {0}")]
    RateLimited(String),

    /// The request is larger than the OHTTP relay and gateway accept (an outer 413, or a sealed
    /// request over 10 MiB that was not sent). Not retried.
    #[error("request too large: {0}")]
    RequestTooLarge(String),

    /// A channel inside the engine closed under a sender: the fetch side's chunk queue lost its
    /// scanner (`chunk.rs`), typically because the scan already ended with an error of its own,
    /// which takes precedence (`scheduler.rs`). Engine lifecycle, not a request from the host:
    /// NOT the stop a host asks for before changing the wallet, which is
    /// [`Self::StoppedForWalletChange`] and the only one the session ends quietly on.
    #[error("engine is stopped")]
    Stopped,

    /// The host asked the running session to stop because it is about to change the wallet
    /// (adding or removing an account, a rewind, a wipe; see
    /// [`crate::events::Progress::request_stop_for_wallet_change`]), and the scan stopped at its
    /// next block. Raised from the session's block source
    /// ([`crate::block_source::StoppedForWalletChange`]).
    ///
    /// It is not a failure. The session ends quietly: `run_session` sets `SyncState::Idle` and
    /// returns, with no `Error` state, no tag-4 event, no revival and no retry
    /// ([`Self::is_stop_for_wallet_change`] is what the session checks). The scan call it
    /// interrupted wrote nothing, because upstream `scan_cached_blocks` writes only in its final
    /// `put_blocks` (earlier units stay committed; on the write-behind path the scanned blocks of
    /// a unit still below its commit limits are dropped with it), so the next pass scans those
    /// blocks again.
    ///
    /// Not to be confused with [`Self::Stopped`], an engine channel that closed.
    #[error("sync stopped for a wallet change")]
    StoppedForWalletChange,

    /// Scan detected a chain continuity break (reorg) at the given height.
    /// The scheduler's recovery arm truncates the wallet DB and re-suggests ranges.
    /// Mirrors upstream sync.rs:404 `Err(ChainError::Scan(err)) if err.is_continuity_error()`
    /// (zcash_client_backend-0.22.0/src/sync.rs:404).
    #[error("scan continuity break at height {at}")]
    ScanContinuity { at: u32 },

    /// [v0.7 P2] The wire-collapse detector fired: the CURRENT endpoint's
    /// throughput fell below the failover floor for a sustained window (or
    /// the reorder stage starved with zero arrivals) while the scan side was
    /// keeping up — i.e. the server's doing, not backpressure. The engine's
    /// failover loop catches this (only ever raised when alternates are
    /// configured), cools the endpoint down, re-probes, and resumes from the
    /// wallet DB. `measured_mbps` is the offending window's rate (0.0 for a
    /// full stall).
    #[error("wire collapse: {measured_mbps:.2} MB/s sustained (floor {floor_mbps:.2})")]
    WireCollapse { measured_mbps: f64, floor_mbps: f64 },

    /// Declared for endpoint-unreachable reporting, but not constructed by the engine.
    /// The follow-tip loop instead emits `SyncState::Error(3)` and a tag-4/value=3 event
    /// directly after its transport-failure threshold. Each counter resets on its
    /// corresponding successful probe or pass; the initial sync does not use that threshold.
    #[error("endpoint unreachable after {attempts} consecutive failures; last: {last}")]
    EndpointUnreachable { attempts: u32, last: String },
}

impl SlipstreamError {
    /// A wallet database error: `context: err`, as [`Self::WalletBusy`] when `err` is, or wraps,
    /// SQLite's busy or locked error (its result code, never its text), otherwise as
    /// [`Self::Wallet`].
    ///
    /// Use it wherever a typed error from the wallet database (`rusqlite::Error`,
    /// `SqliteClientError`, the commitment-tree errors, or an upstream error wrapping one of them)
    /// becomes a `SlipstreamError`, so that a lock held by another connection is told apart from
    /// a real wallet failure.
    pub fn wallet(
        context: impl std::fmt::Display,
        err: &(dyn std::error::Error + 'static),
    ) -> Self {
        Self::wallet_message(format!("{context}: {err}"), err)
    }

    /// [`Self::wallet`] with a message of the caller's own, the classification still taken from
    /// the typed `cause`.
    pub(crate) fn wallet_message(
        message: String,
        cause: &(dyn std::error::Error + 'static),
    ) -> Self {
        match sqlite_busy(cause) {
            Some(lock) => SlipstreamError::WalletBusy(WalletBusy::new(lock, message)),
            None => SlipstreamError::Wallet(message),
        }
    }

    /// Returns `true` for errors that reflect a transient transport-layer failure
    /// (timeout, connect failure, stream stall) where retrying — ideally with a
    /// fresh connection — may succeed.
    ///
    /// Classification table (T6.8-H2):
    /// - `Transport`       → **true**  (timeout / connect / stream stall — retry after reconnect)
    /// - `Config`          → false     (bad config; no amount of retrying fixes this)
    /// - `Wallet`          → false     (DB / scan logic error; retry would hit the same error)
    /// - `WalletBusy`      → false     (not the transport's; the session's pass ladder still
    ///   retries it, see [`Self::WalletBusy`])
    /// - `ScanContinuity`  → false     (internally handled by the reorg recovery arm)
    /// - `Discontinuity`   → false     (fetch continuity bug; retry would loop)
    /// - `MisbehavingServer` → false   (bad proto / decode error; not a transport transient)
    /// - `UtxoRefresh`     → false     (the server's coins broke the refresh's request)
    /// - `PolicyDenied`    → false     (server policy refusal; not a transport issue)
    /// - `RateLimited`     → **true**  (back off and retry; not counted as unreachable)
    /// - `RequestTooLarge` → false     (the same request is refused again)
    /// - `Stopped`         → false     (engine lifecycle; not retryable)
    /// - `StoppedForWalletChange` → false (the host asked for it; a retry would scan the wallet
    ///   the host is about to change — the session ends quietly instead, see
    ///   [`Self::is_stop_for_wallet_change`])
    /// - `WireCollapse`    → false     (handled by the v0.7 failover loop — the generic
    ///   transient-reconnect path would dial the SAME collapsed server again)
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            SlipstreamError::Transport(_) | SlipstreamError::RateLimited(_)
        )
    }

    /// Only transport failures indicate that the server could not be reached and count towards
    /// `EndpointUnreachable` (and so towards a server switch). Local configuration, wallet, scan
    /// and stop errors, wire-collapse failover, and HTTP policy/rate/size outcomes do not.
    pub fn counts_as_unreachable(&self) -> bool {
        matches!(self, SlipstreamError::Transport(_))
    }

    /// Returns `true` only for [`SlipstreamError::StoppedForWalletChange`]: the host asked the
    /// running session to stop because it is about to change the wallet.
    ///
    /// The session checks this before anything else it does with a failed pass. The retry loop
    /// returns the stop at once (no retry, and not counted as a failed attempt), and the initial
    /// pass and every follow catch-up pass end the session quietly on it, ahead of the transient
    /// and non-transient handling that would otherwise back off, surface `Error` or revive.
    ///
    /// [`SlipstreamError::Stopped`], a closed engine channel, is a different thing: `false` here,
    /// like every other variant, so it keeps its existing handling.
    pub fn is_stop_for_wallet_change(&self) -> bool {
        matches!(self, SlipstreamError::StoppedForWalletChange)
    }
}

/// How a server's answers to the refresh of unspent post-quantum coins broke the request: the
/// payload of [`SlipstreamError::UtxoRefresh`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum UtxoRefreshFault {
    /// A coin was mined below the height the request asked for coins from.
    #[error("a coin mined below the requested start height")]
    BelowStartHeight,
    /// A post-quantum coin came with a legacy `scriptPubKey`, which a post-quantum output never
    /// has.
    #[error("a post-quantum coin with a legacy script")]
    PqCoinWithScript,
    /// A post-quantum coin of an output format other than format 0, the only one defined.
    #[error("a post-quantum coin of an unknown output format")]
    UnknownPqFormat,
    /// A legacy coin, one without post-quantum output data, answered a request for post-quantum
    /// receivers only.
    #[error("a legacy coin in answer to a post-quantum request")]
    LegacyCoin,
    /// A coin pays a receiver the request did not name.
    #[error("a coin paid to a receiver that was not requested")]
    UnrequestedRecipient,
    /// A coin's address is not the lookup address of the receiver the coin pays.
    #[error("a coin whose address is not its receiver's lookup address")]
    AddressMismatch,
    /// A coin's transaction id, output index, value, height, scheme or commitment is out of
    /// range.
    #[error("a coin with an out-of-range field")]
    MalformedCoin,
    /// The coins of each answer made the wallet watch post-quantum receivers it had not asked
    /// about yet, for more rounds than the refresh of one account sends: the host has stored
    /// receivers far beyond the watch window. Everything of the earlier rounds is stored.
    #[error("the watched post-quantum receivers kept growing past the round limit")]
    WatchWindowKeptGrowing,
}

/// Which of SQLite's lock errors a wallet database operation failed with: its primary result
/// code, read from the typed `rusqlite::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliteLock {
    /// `SQLITE_BUSY`, with every extended code (`SQLITE_BUSY_SNAPSHOT`, `SQLITE_BUSY_RECOVERY`,
    /// `SQLITE_BUSY_TIMEOUT`): another connection held the lock, or committed after this
    /// connection's read snapshot. The field case is `SQLITE_BUSY_SNAPSHOT`.
    Busy,
    /// `SQLITE_LOCKED`, with its extended codes (`SQLITE_LOCKED_SHAREDCACHE`): a lock conflict
    /// inside the same connection or its shared cache.
    Locked,
}

/// The payload of [`SlipstreamError::WalletBusy`]: which lock the wallet database operation lost
/// ([`Self::lock`]), and the message it displays as, `<operation>: <SQLite's error>` — the text
/// a [`SlipstreamError::Wallet`] would have carried.
#[derive(Debug)]
pub struct WalletBusy {
    lock: SqliteLock,
    message: String,
}

impl WalletBusy {
    pub(crate) fn new(lock: SqliteLock, message: String) -> Self {
        Self { lock, message }
    }

    /// Which SQLite lock error the operation failed with.
    pub fn lock(&self) -> SqliteLock {
        self.lock
    }
}

impl std::fmt::Display for WalletBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Which SQLite lock error `err`, or an error it wraps, is, if any: primary result code
/// `SQLITE_BUSY` (with every extended code, `SQLITE_BUSY_SNAPSHOT` and `SQLITE_BUSY_RECOVERY`
/// included) or `SQLITE_LOCKED`, read from the typed `rusqlite::Error`.
///
/// Walks `err`'s [`std::error::Error::source`] chain. `SqliteClientError` does not report its
/// commitment-tree variants as a source, so those are opened here; the `ShardTreeError` and
/// commitment-tree errors inside them do report theirs.
#[cfg(feature = "zcash_client_sqlite")]
pub(crate) fn sqlite_busy(err: &(dyn std::error::Error + 'static)) -> Option<SqliteLock> {
    use rusqlite::ErrorCode;
    use zcash_client_sqlite::error::SqliteClientError;

    let mut next = Some(err);
    while let Some(e) = next {
        if let Some(e) = e.downcast_ref::<rusqlite::Error>() {
            return match e.sqlite_error_code() {
                Some(ErrorCode::DatabaseBusy) => Some(SqliteLock::Busy),
                Some(ErrorCode::DatabaseLocked) => Some(SqliteLock::Locked),
                _ => None,
            };
        }
        if let Some(
            SqliteClientError::CommitmentTree(tree)
            | SqliteClientError::PutBlocksCommitmentTree { error: tree, .. }
            | SqliteClientError::TruncateCommitmentTree { error: tree, .. },
        ) = e.downcast_ref::<SqliteClientError>()
        {
            return sqlite_busy(tree);
        }
        next = e.source();
    }
    None
}

/// Without the SQLite backend there is no SQLite error to find.
#[cfg(not(feature = "zcash_client_sqlite"))]
pub(crate) fn sqlite_busy(_err: &(dyn std::error::Error + 'static)) -> Option<SqliteLock> {
    None
}

#[cfg(test)]
mod tests {
    use super::{SlipstreamError, SqliteLock, UtxoRefreshFault, WalletBusy};

    /// The lock a `WalletBusy` carries, `None` for any other variant.
    fn lock_of(error: &SlipstreamError) -> Option<SqliteLock> {
        match error {
            SlipstreamError::WalletBusy(busy) => Some(busy.lock()),
            _ => None,
        }
    }

    #[test]
    fn discontinuity_displays_height_and_detail() {
        let e = SlipstreamError::Discontinuity {
            at: 1_650_000,
            detail: "prev-hash mismatch".into(),
        };
        assert_eq!(
            e.to_string(),
            "chain discontinuity at height 1650000: prev-hash mismatch"
        );
    }

    #[test]
    fn scan_continuity_displays_height() {
        let e = SlipstreamError::ScanContinuity { at: 663_195 };
        assert_eq!(e.to_string(), "scan continuity break at height 663195");
    }

    // ── T6.8-H2: is_transient exhaustive classification ──────────────────────────

    #[test]
    fn transport_is_transient() {
        assert!(SlipstreamError::Transport("timeout".into()).is_transient());
        assert!(SlipstreamError::Transport("connect refused".into()).is_transient());
        assert!(
            SlipstreamError::Transport("stream idle timeout (30s without a message)".into())
                .is_transient()
        );
    }

    #[test]
    fn config_is_not_transient() {
        assert!(!SlipstreamError::Config("bad birthday".into()).is_transient());
    }

    #[test]
    fn wallet_is_not_transient() {
        assert!(!SlipstreamError::Wallet("scan_cached_blocks: ...".into()).is_transient());
    }

    // ── a busy wallet database ───────────────────────────────────────────────

    /// A busy wallet is not the transport's: not transient (so the per-request transport retries
    /// and the endless initial-pass retry never see it) and never counted towards
    /// `EndpointUnreachable`. The session's pass ladder retries it (`session::should_retry`).
    #[test]
    fn wallet_busy_is_neither_transient_nor_unreachable() {
        let busy = SlipstreamError::WalletBusy(WalletBusy::new(
            SqliteLock::Busy,
            "put_sapling_subtree_roots: database is locked".into(),
        ));
        assert_eq!(lock_of(&busy), Some(SqliteLock::Busy));
        assert!(!busy.is_transient());
        assert!(!busy.counts_as_unreachable());
        assert!(!busy.is_stop_for_wallet_change());
        // Hosts and logs read it exactly as the `Wallet` error it used to be.
        assert_eq!(
            busy.to_string(),
            "wallet db: put_sapling_subtree_roots: database is locked"
        );

        let wallet =
            SlipstreamError::Wallet("put_sapling_subtree_roots: database is locked".into());
        assert_eq!(
            lock_of(&wallet),
            None,
            "a plain Wallet error is never reclassified by text"
        );
    }

    #[cfg(feature = "zcash_client_sqlite")]
    mod sqlite {
        use super::{SlipstreamError, SqliteLock, lock_of};
        use rusqlite::{Connection, ffi};
        use shardtree::error::ShardTreeError;
        use zcash_client_sqlite::error::SqliteClientError;
        use zcash_client_sqlite::wallet::commitment_tree;

        fn failure(code: i32) -> rusqlite::Error {
            rusqlite::Error::SqliteFailure(ffi::Error::new(code), None)
        }

        /// Every busy or locked result code, extended codes included, is `WalletBusy` carrying
        /// its primary code's lock, through each wrapper the wallet library puts around it; any
        /// other code is `Wallet`.
        #[test]
        fn busy_and_locked_codes_are_wallet_busy_through_every_wrapper() {
            for (code, lock) in [
                (ffi::SQLITE_BUSY, SqliteLock::Busy),
                (ffi::SQLITE_BUSY_SNAPSHOT, SqliteLock::Busy),
                (ffi::SQLITE_BUSY_RECOVERY, SqliteLock::Busy),
                (ffi::SQLITE_BUSY_TIMEOUT, SqliteLock::Busy),
                (ffi::SQLITE_LOCKED, SqliteLock::Locked),
                (ffi::SQLITE_LOCKED_SHAREDCACHE, SqliteLock::Locked),
            ] {
                let bare = SlipstreamError::wallet("op", &failure(code));
                assert_eq!(lock_of(&bare), Some(lock), "rusqlite {code}: {bare:?}");

                let client = SqliteClientError::DbError(failure(code));
                let wrapped = SlipstreamError::wallet("op", &client);
                assert_eq!(
                    lock_of(&wrapped),
                    Some(lock),
                    "SqliteClientError {code}: {wrapped:?}"
                );

                // `put_*_subtree_roots` and the commitment-tree writes report it this way.
                let tree: ShardTreeError<commitment_tree::Error> =
                    ShardTreeError::Storage(commitment_tree::Error::Query(failure(code)));
                let roots = SlipstreamError::wallet("put_sapling_subtree_roots", &tree);
                assert_eq!(
                    lock_of(&roots),
                    Some(lock),
                    "ShardTreeError {code}: {roots:?}"
                );

                // `SqliteClientError` does not report this one as its source.
                let client_tree = SqliteClientError::CommitmentTree(ShardTreeError::Storage(
                    commitment_tree::Error::Query(failure(code)),
                ));
                let nested = SlipstreamError::wallet("op", &client_tree);
                assert_eq!(
                    lock_of(&nested),
                    Some(lock),
                    "CommitmentTree {code}: {nested:?}"
                );
            }

            for code in [
                ffi::SQLITE_CONSTRAINT,
                ffi::SQLITE_CORRUPT,
                ffi::SQLITE_FULL,
                ffi::SQLITE_IOERR,
            ] {
                let error =
                    SlipstreamError::wallet("op", &SqliteClientError::DbError(failure(code)));
                assert!(
                    matches!(error, SlipstreamError::Wallet(_)),
                    "code {code}: {error:?}"
                );
            }
        }

        /// The text alone never makes an error busy: the classification reads the result code.
        #[test]
        fn lock_text_without_the_code_is_not_wallet_busy() {
            let corrupted = SqliteClientError::CorruptedData("database is locked".into());
            let error = SlipstreamError::wallet("op", &corrupted);
            assert!(matches!(error, SlipstreamError::Wallet(_)), "{error:?}");
        }

        /// The field failure, made for real: a DEFERRED transaction reads, another connection
        /// commits a write, and the first one's write then fails at once with
        /// `SQLITE_BUSY_SNAPSHOT` ("database is locked") although it waits up to 15 s for a lock.
        #[test]
        fn a_real_busy_snapshot_is_wallet_busy() {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("data.db");
            let ours = Connection::open(&path).expect("open");
            ours.pragma_update(None, "journal_mode", "wal")
                .expect("wal");
            ours.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (0);")
                .expect("schema");
            ours.busy_timeout(std::time::Duration::from_secs(15))
                .expect("busy_timeout");
            let host = Connection::open(&path).expect("open host");

            ours.execute_batch("BEGIN DEFERRED").expect("begin");
            let _: i64 = ours
                .query_row("SELECT x FROM t", [], |row| row.get(0))
                .expect("read");
            host.execute("UPDATE t SET x = 1", []).expect("host write");
            let started = std::time::Instant::now();
            let failed = ours
                .execute("UPDATE t SET x = 2", [])
                .expect_err("the stale snapshot cannot write");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "BUSY_SNAPSHOT is not waited on"
            );
            assert_eq!(
                failed.sqlite_error().map(|e| e.extended_code),
                Some(ffi::SQLITE_BUSY_SNAPSHOT)
            );
            let error = SlipstreamError::wallet("put_sapling_subtree_roots", &failed);
            assert_eq!(lock_of(&error), Some(SqliteLock::Busy), "{error:?}");
            assert_eq!(
                error.to_string(),
                "wallet db: put_sapling_subtree_roots: database is locked"
            );
        }
    }

    #[test]
    fn scan_continuity_is_not_transient() {
        assert!(!SlipstreamError::ScanContinuity { at: 663_195 }.is_transient());
    }

    #[test]
    fn discontinuity_is_not_transient() {
        assert!(
            !SlipstreamError::Discontinuity {
                at: 1_000_000,
                detail: "prev-hash mismatch".into()
            }
            .is_transient()
        );
    }

    #[test]
    fn misbehaving_server_is_not_transient() {
        assert!(!SlipstreamError::MisbehavingServer.is_transient());
    }

    #[test]
    fn utxo_refresh_fault_is_not_transient() {
        let fault = SlipstreamError::UtxoRefresh(UtxoRefreshFault::BelowStartHeight);
        assert!(!fault.is_transient());
        assert_eq!(
            fault.to_string(),
            "unspent coin refresh failed: a coin mined below the requested start \
             height"
        );
    }

    #[test]
    fn stopped_is_not_transient() {
        assert!(!SlipstreamError::Stopped.is_transient());
    }

    #[test]
    fn only_transport_errors_count_as_unreachable() {
        let cases = [
            (SlipstreamError::Transport("offline".into()), true),
            (SlipstreamError::Config("invalid".into()), false),
            (
                SlipstreamError::Discontinuity {
                    at: 1,
                    detail: "prev-hash mismatch".into(),
                },
                false,
            ),
            (SlipstreamError::Wallet("local".into()), false),
            (
                SlipstreamError::WalletBusy(WalletBusy::new(
                    SqliteLock::Busy,
                    "database is locked".into(),
                )),
                false,
            ),
            (SlipstreamError::MisbehavingServer, false),
            (
                SlipstreamError::UtxoRefresh(UtxoRefreshFault::UnrequestedRecipient),
                false,
            ),
            (SlipstreamError::PolicyDenied("inner 403".into()), false),
            (SlipstreamError::RateLimited("outer 429".into()), false),
            (SlipstreamError::RequestTooLarge("outer 413".into()), false),
            (SlipstreamError::Stopped, false),
            (SlipstreamError::StoppedForWalletChange, false),
            (SlipstreamError::ScanContinuity { at: 1 }, false),
            (
                SlipstreamError::WireCollapse {
                    measured_mbps: 0.0,
                    floor_mbps: 1.0,
                },
                false,
            ),
            (
                SlipstreamError::EndpointUnreachable {
                    attempts: 5,
                    last: "offline".into(),
                },
                false,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.counts_as_unreachable(), expected, "{error:?}");
        }
    }

    #[test]
    fn ohttp_outcomes_are_not_unreachable() {
        let rate = SlipstreamError::RateLimited("relay/gateway HTTP 429".into());
        assert!(rate.is_transient());
        assert!(!rate.counts_as_unreachable());
        let denied = SlipstreamError::PolicyDenied("inner 403".into());
        assert!(!denied.is_transient());
        assert!(!denied.counts_as_unreachable());
        let big = SlipstreamError::RequestTooLarge("413".into());
        assert!(!big.is_transient());
        assert!(!big.counts_as_unreachable());
        assert!(SlipstreamError::Transport("timeout".into()).counts_as_unreachable());
    }

    // ── stop for a wallet change ─────────────────────────────────────────────

    #[test]
    fn stopped_for_wallet_change_displays_its_cause() {
        assert_eq!(
            SlipstreamError::StoppedForWalletChange.to_string(),
            "sync stopped for a wallet change"
        );
    }

    /// A retry would scan the wallet the host is about to change: the stop is never transient.
    #[test]
    fn stopped_for_wallet_change_is_not_transient() {
        assert!(!SlipstreamError::StoppedForWalletChange.is_transient());
    }

    /// Only the host's wallet-change stop ends a session quietly. Every other error keeps its own
    /// handling, and the closed-channel `Stopped` in particular is a different thing.
    #[test]
    fn only_the_wallet_change_stop_is_a_stop_for_wallet_change() {
        assert!(SlipstreamError::StoppedForWalletChange.is_stop_for_wallet_change());
        assert!(
            !SlipstreamError::Stopped.is_stop_for_wallet_change(),
            "a closed chunk channel is not a stop the host asked for"
        );
        for other in [
            SlipstreamError::Config("bad birthday".into()),
            SlipstreamError::Transport("timeout".into()),
            SlipstreamError::Discontinuity {
                at: 1_000_000,
                detail: "prev-hash mismatch".into(),
            },
            SlipstreamError::Wallet("scan_cached_blocks: ...".into()),
            SlipstreamError::MisbehavingServer,
            SlipstreamError::ScanContinuity { at: 663_195 },
            SlipstreamError::WireCollapse {
                measured_mbps: 0.0,
                floor_mbps: 1.0,
            },
        ] {
            assert!(!other.is_stop_for_wallet_change(), "{other}");
        }
    }
}
