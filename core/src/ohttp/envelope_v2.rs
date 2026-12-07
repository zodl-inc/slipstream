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

//! The version 2 key-configuration envelope, per network, as the host turns it on.
//!
//! **Off by default.** Until the host calls [`install`] for a network, Slipstream reads that
//! network's version 1 envelope exactly as before. Once installed, every OHTTP client of the
//! network created afterwards reads the version 2 envelope only (`/ohttp-configs/signed/v2`
//! through the relays, then the version 2 DNS manifest and parts), never the version 1 envelope
//! or record, and accepts one only when both signatures (Ed25519 and SLH-DSA-SHA2-256s) verify
//! with the configured key pair of its signing generation and the network's anti-rollback state
//! accepts it.
//!
//! **Storage is the host's.** Slipstream keeps no state of its own: the anti-rollback state of a
//! network (its signing and key-set generations, revocation floor, signed post-quantum floor and
//! time floor) lives in the [`RollbackStorage`] the host passes in, a durable compare-and-swap of
//! an opaque blob in app-private storage, one per network, that survives restarts and updates
//! of the app. The state is persisted before a key configuration from an envelope is used. A
//! storage that fails makes the envelope fail (OHTTP unavailable for the network, never a fall
//! back to version 1). [`FileRollbackStorage`] is a ready implementation for a host with a data
//! directory (Unix).
//!
//! The keys, the post-quantum floor and the minimum signing generation come from the app's
//! release (its compiled configuration), never from the network.

use std::sync::Arc;
#[cfg(not(test))]
use std::sync::{Mutex, MutexGuard, OnceLock};

/// The pieces of the client crate a host needs to provide the state and the settings.
#[cfg(unix)]
pub use zodl_ohttp_client::FileRollbackStorage;
/// The network a version 2 installation is for.
pub use zodl_ohttp_client::Network;
use zodl_ohttp_client::{AntiRollback, EnvelopeV2Verifier};
pub use zodl_ohttp_client::{
    CasOutcome, CompiledFloors, EnvelopeV2Keys, PqFloor, RollbackStorage, StorageError,
    rollback_blob_version,
};

/// The algorithm tag of a relay weights ML-DSA-87 key ([`EnvelopeV2Settings::relay_weights_pq_key`]).
pub const RELAY_WEIGHTS_PQ_KEY_ALG: &str = "ml-dsa-87";
/// The length of an ML-DSA-87 public key, in bytes.
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;

/// A network's version 2 settings, from the app's release: the envelope key pairs (current and
/// optionally the successor), the release's post-quantum floor and minimum signing generation.
/// `Debug` shows the generations only.
#[derive(Clone, Debug)]
pub struct EnvelopeV2Settings {
    keys: EnvelopeV2Keys,
    floors: CompiledFloors,
    relay_weights_pq_key: Option<String>,
}

/// Why settings were refused: names the field and the rule, never a value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("OHTTP version 2 settings: {0}")]
pub struct SettingsError(pub String);

impl EnvelopeV2Settings {
    /// The settings of one network.
    ///
    /// - `current`: the current key pair, `(ed25519:<generation>:<64 hex>,
    ///   slh-dsa-sha2-256s:<generation>:<128 hex>)`, both of the same signing generation.
    /// - `successor`: the next pair in the same form (another generation), or `None`.
    /// - `pq_floor`: the release's floor (`PqFloor::Pq1`: only the hybrid suite).
    /// - `min_signing_generation`: the release's revocation floor (0 when it has none).
    pub fn new(
        current: (&str, &str),
        successor: Option<(&str, &str)>,
        pq_floor: PqFloor,
        min_signing_generation: u64,
    ) -> Result<Self, SettingsError> {
        let mut pairs = vec![current];
        pairs.extend(successor);
        let keys = EnvelopeV2Keys::new(&pairs).map_err(|e| SettingsError(e.to_string()))?;
        Ok(Self {
            keys,
            floors: CompiledFloors::new(pq_floor, min_signing_generation),
            relay_weights_pq_key: None,
        })
    }

    /// The network's relay weights ML-DSA-87 key, `ml-dsa-87:<generation>:<5184 hex>`; an empty
    /// value means none. Its form is checked and it is kept with the settings; it is not used
    /// yet (a version 2 envelope that carries a version 2 relay weights object is accepted, the
    /// object is not read, and the relays keep the shares they have).
    pub fn with_relay_weights_pq_key(mut self, key: &str) -> Result<Self, SettingsError> {
        if key.is_empty() {
            self.relay_weights_pq_key = None;
            return Ok(self);
        }
        check_tagged_key(
            key,
            RELAY_WEIGHTS_PQ_KEY_ALG,
            ML_DSA_87_PUBLIC_KEY_BYTES,
            "relay_weights_pubkey_pq",
        )?;
        self.relay_weights_pq_key = Some(key.to_ascii_lowercase());
        Ok(self)
    }

    /// The configured signing generations, current first.
    pub fn generations(&self) -> Vec<u64> {
        self.keys.generations()
    }

    /// The release's floors.
    pub fn floors(&self) -> CompiledFloors {
        self.floors
    }

    /// The relay weights ML-DSA-87 key, if one is set.
    pub fn relay_weights_pq_key(&self) -> Option<&str> {
        self.relay_weights_pq_key.as_deref()
    }
}

/// Checks the form `<alg>:<decimal generation>:<hex of len bytes>`.
fn check_tagged_key(text: &str, alg: &str, len: usize, field: &str) -> Result<(), SettingsError> {
    let refused = |rule: &str| SettingsError(format!("{field}: {rule}"));
    let mut parts = text.splitn(3, ':');
    let (Some(a), Some(g), Some(hex_key)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(refused("must be <alg>:<generation>:<hex>"));
    };
    if a != alg {
        return Err(refused("names another algorithm"));
    }
    if g.is_empty()
        || g.len() > 20
        || !g.bytes().all(|b| b.is_ascii_digit())
        || (g.len() > 1 && g.starts_with('0'))
        || g.parse::<u64>().is_err()
    {
        return Err(refused("must carry a decimal generation"));
    }
    if hex_key.len() != 2 * len || !hex_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refused("must be the key in hex of its algorithm's length"));
    }
    Ok(())
}

/// What [`install`] set up for a network: the verifier shared by every client of the network (one
/// SLH-DSA budget, one state), and the installation's generation, which keys the caches.
pub(crate) struct Installation {
    pub(crate) verifier: Arc<EnvelopeV2Verifier>,
    pub(crate) generation: u64,
    pub(crate) floors: CompiledFloors,
}

#[derive(Default)]
struct Installed {
    mainnet: Option<Arc<Installation>>,
    testnet: Option<Arc<Installation>>,
    generation: u64,
}

impl Installed {
    fn slot(&mut self, network: Network) -> &mut Option<Arc<Installation>> {
        match network {
            Network::Mainnet => &mut self.mainnet,
            Network::Testnet => &mut self.testnet,
        }
    }
}

#[cfg(not(test))]
static INSTALLED: OnceLock<Mutex<Installed>> = OnceLock::new();

/// Runs `f` on the installations of the process. In the unit tests each test thread has its own,
/// so that a test that turns version 2 on changes no other test.
fn with_installed<R>(f: impl FnOnce(&mut Installed) -> R) -> R {
    #[cfg(not(test))]
    {
        let mut guard: MutexGuard<'static, Installed> = INSTALLED
            .get_or_init(|| Mutex::new(Installed::default()))
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }
    #[cfg(test)]
    {
        thread_local! {
            static INSTALLED: std::cell::RefCell<Installed> =
                std::cell::RefCell::new(Installed::default());
        }
        INSTALLED.with(|installed| f(&mut installed.borrow_mut()))
    }
}

/// Turns the version 2 envelope on for `network`, with `settings` from the app's release and the
/// network's anti-rollback `storage`, replacing an earlier installation for the network. OHTTP
/// clients created afterwards read version 2 only; requests already running finish under what
/// they started with. Call it once at startup, after the OHTTP configuration and before the first
/// sync or request of the network.
pub fn install(
    network: Network,
    settings: EnvelopeV2Settings,
    storage: Box<dyn RollbackStorage>,
) -> Result<(), SettingsError> {
    let rollback = Arc::new(AntiRollback::new(network, settings.floors, storage));
    let verifier = EnvelopeV2Verifier::new(network, settings.keys, rollback)
        .map_err(|e| SettingsError(e.to_string()))?;
    with_installed(|all| {
        all.generation += 1;
        let generation = all.generation;
        *all.slot(network) = Some(Arc::new(Installation {
            verifier: Arc::new(verifier),
            generation,
            floors: settings.floors,
        }));
    });
    Ok(())
}

/// Turns the version 2 envelope off for `network` again (clients created afterwards read
/// version 1). The anti-rollback state stays in the host's storage.
pub fn uninstall(network: Network) {
    with_installed(|all| {
        all.generation += 1;
        *all.slot(network) = None;
    });
}

/// Whether the version 2 envelope is on for `network`.
pub fn is_installed(network: Network) -> bool {
    with_installed(|all| all.slot(network).is_some())
}

/// The installation of `network`, if any.
pub(crate) fn installation(network: Network) -> Option<Arc<Installation>> {
    with_installed(|all| all.slot(network).clone())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A [`RollbackStorage`] in memory.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct MemoryStorage(pub(crate) Arc<Mutex<Option<Vec<u8>>>>);

    impl RollbackStorage for MemoryStorage {
        fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(self.0.lock().unwrap().clone())
        }

        fn compare_and_swap(
            &self,
            expected_version: u64,
            blob: &[u8],
        ) -> Result<CasOutcome, StorageError> {
            let mut stored = self.0.lock().unwrap();
            if stored.as_deref().map_or(0, rollback_blob_version) != expected_version {
                return Ok(CasOutcome::Conflict);
            }
            *stored = Some(blob.to_vec());
            Ok(CasOutcome::Written)
        }

        fn confirm(&self, expected_version: u64) -> Result<CasOutcome, StorageError> {
            let stored = self.0.lock().unwrap();
            Ok(
                if stored.as_deref().map_or(0, rollback_blob_version) == expected_version {
                    CasOutcome::Written
                } else {
                    CasOutcome::Conflict
                },
            )
        }
    }

    /// The configured form of the Ed25519 public key of `[seed; 32]` (generation `g`).
    pub(crate) fn ed25519_key(seed: u8, g: u64) -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        format!("ed25519:{g}:{}", hex::encode(key.to_bytes()))
    }

    /// A syntactically valid SLH-DSA-SHA2-256s public key (`PK.seed || PK.root`; any 64 bytes
    /// parse) of generation `g`.
    pub(crate) fn slh_dsa_key(byte: u8, g: u64) -> String {
        format!("slh-dsa-sha2-256s:{g}:{}", hex::encode([byte; 64]))
    }

    #[test]
    fn settings_check_the_key_pairs_and_name_no_value() {
        let (ed1, slh1) = (ed25519_key(1, 1), slh_dsa_key(2, 1));
        let (ed2, slh2) = (ed25519_key(3, 2), slh_dsa_key(4, 2));
        let settings = EnvelopeV2Settings::new((&ed1, &slh1), Some((&ed2, &slh2)), PqFloor::Pq1, 1)
            .expect("current and successor");
        assert_eq!(settings.generations(), vec![1, 2]);
        assert_eq!(settings.floors().pq_floor, PqFloor::Pq1);
        let shown = format!("{settings:?}");
        assert!(!shown.contains(&ed1[10..]), "Debug shows no key");

        // Mixed generations within a pair, a wrong algorithm tag, the same generation twice.
        assert!(EnvelopeV2Settings::new((&ed1, &slh2), None, PqFloor::None, 0).is_err());
        assert!(EnvelopeV2Settings::new((&slh1, &ed1), None, PqFloor::None, 0).is_err());
        assert!(
            EnvelopeV2Settings::new((&ed1, &slh1), Some((&ed1, &slh1)), PqFloor::None, 0).is_err()
        );
        let err =
            EnvelopeV2Settings::new(("ed25519:1:zz", &slh1), None, PqFloor::None, 0).unwrap_err();
        assert!(!err.to_string().contains("zz"));
    }

    #[test]
    fn relay_weights_pq_key_form_is_checked() {
        let (ed1, slh1) = (ed25519_key(1, 1), slh_dsa_key(2, 1));
        let base = EnvelopeV2Settings::new((&ed1, &slh1), None, PqFloor::None, 0).unwrap();
        let good = format!("ml-dsa-87:1:{}", "ab".repeat(ML_DSA_87_PUBLIC_KEY_BYTES));
        let set = base.clone().with_relay_weights_pq_key(&good).unwrap();
        assert_eq!(set.relay_weights_pq_key(), Some(good.as_str()));
        assert!(
            base.clone()
                .with_relay_weights_pq_key("")
                .unwrap()
                .relay_weights_pq_key()
                .is_none()
        );
        for bad in [
            format!("ml-dsa-65:1:{}", "ab".repeat(ML_DSA_87_PUBLIC_KEY_BYTES)),
            format!("ml-dsa-87:01:{}", "ab".repeat(ML_DSA_87_PUBLIC_KEY_BYTES)),
            format!(
                "ml-dsa-87:1:{}",
                "ab".repeat(ML_DSA_87_PUBLIC_KEY_BYTES - 1)
            ),
            format!("ml-dsa-87:1:{}", "zz".repeat(ML_DSA_87_PUBLIC_KEY_BYTES)),
            "ml-dsa-87".to_owned(),
        ] {
            let err = base.clone().with_relay_weights_pq_key(&bad).unwrap_err();
            assert!(err.to_string().contains("relay_weights_pubkey_pq"));
        }
    }

    #[test]
    fn install_and_uninstall_bump_the_generation() {
        let (ed1, slh1) = (ed25519_key(5, 1), slh_dsa_key(6, 1));
        let settings = EnvelopeV2Settings::new((&ed1, &slh1), None, PqFloor::Pq1, 0).unwrap();
        install(
            Network::Testnet,
            settings.clone(),
            Box::new(MemoryStorage::default()),
        )
        .unwrap();
        let first = installation(Network::Testnet)
            .expect("installed")
            .generation;
        install(
            Network::Testnet,
            settings,
            Box::new(MemoryStorage::default()),
        )
        .unwrap();
        let second = installation(Network::Testnet)
            .expect("installed")
            .generation;
        assert!(second > first);
        uninstall(Network::Testnet);
        assert!(!is_installed(Network::Testnet));
    }
}
