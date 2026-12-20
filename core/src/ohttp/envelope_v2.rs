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

use zodl_ohttp_client::AntiRollback;
/// The network a version 2 installation is for.
pub use zodl_ohttp_client::Network;
pub use zodl_ohttp_client::{
    CasOutcome, CompiledFloors, EnvelopeV2Keys, EnvelopeV2Verifier, PqFloor, RelayWeightsStorage,
    RelayWeightsV2Counters, RelayWeightsV2Event, RelayWeightsV2Loaded, RollbackStorage,
    StorageError, relay_weights_v2_counters, rollback_blob_version, set_relay_weights_v2_observer,
};
/// The pieces of the client crate a host needs to provide the state and the settings.
#[cfg(unix)]
pub use zodl_ohttp_client::{FileRelayWeightsStorage, FileRollbackStorage};

/// The algorithm tag of a relay weights ML-DSA-87 key ([`parse_relay_weights_pq_key`]).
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
}

/// Why settings were refused: names the field and the rule, never a value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("OHTTP version 2 settings: {0}")]
pub struct SettingsError(pub String);

impl EnvelopeV2Settings {
    /// The settings of one network, with the field names of the app configuration.
    ///
    /// - `current`: the current key pair, `(ed25519:<generation>:<64 hex>,
    ///   slh-dsa-sha2-256s:<generation>:<128 hex>)` (`signing_pubkey_v2_ed25519`,
    ///   `signing_pubkey_pq`), both of the same signing generation.
    /// - `successor`: the next pair in the same form (`signing_pubkey_v2_ed25519_next`,
    ///   `signing_pubkey_pq_next`), of another generation, or `None`.
    /// - `pq_floor`: the release's floor (`PqFloor::Pq1`: only the hybrid suite).
    /// - `min_signing_generation`: the release's revocation floor (0 when it has none), at most
    ///   the highest configured signing generation (a higher one would refuse every envelope).
    ///
    /// Keys are read trimmed, in either letter case. A refusal names the field and the rule.
    pub fn new(
        current: (&str, &str),
        successor: Option<(&str, &str)>,
        pq_floor: PqFloor,
        min_signing_generation: u64,
    ) -> Result<Self, SettingsError> {
        let pair = |(ed, slh): (&str, &str), names: (&str, &str)| {
            let ed = ed.trim().to_ascii_lowercase();
            let slh = slh.trim().to_ascii_lowercase();
            let g_ed = check_tagged_key(&ed, "ed25519", 32, names.0)?;
            let g_slh = check_tagged_key(&slh, "slh-dsa-sha2-256s", 64, names.1)?;
            if g_ed != g_slh {
                return Err(SettingsError(format!(
                    "{}, {}: must be of the same signing generation",
                    names.0, names.1
                )));
            }
            Ok::<_, SettingsError>((ed, slh, g_ed))
        };
        let current = pair(current, ("signing_pubkey_v2_ed25519", "signing_pubkey_pq"))?;
        let successor = successor
            .map(|p| {
                pair(
                    p,
                    ("signing_pubkey_v2_ed25519_next", "signing_pubkey_pq_next"),
                )
            })
            .transpose()?;
        if successor.as_ref().is_some_and(|next| next.2 == current.2) {
            return Err(SettingsError(
                "signing_pubkey_v2_ed25519_next: must be of another signing generation than the current pair"
                    .to_owned(),
            ));
        }
        let highest = successor
            .as_ref()
            .map_or(current.2, |next| next.2.max(current.2));
        if min_signing_generation > highest {
            return Err(SettingsError(
                "min_signing_generation: must not be above the highest configured signing generation"
                    .to_owned(),
            ));
        }
        let mut pairs = vec![(current.0.as_str(), current.1.as_str())];
        if let Some(next) = &successor {
            pairs.push((next.0.as_str(), next.1.as_str()));
        }
        let keys = EnvelopeV2Keys::new(&pairs).map_err(|e| SettingsError(e.to_string()))?;
        Ok(Self {
            keys,
            floors: CompiledFloors::new(pq_floor, min_signing_generation),
        })
    }

    /// The configured signing generations, current first.
    pub fn generations(&self) -> Vec<u64> {
        self.keys.generations()
    }

    /// The release's floors.
    pub fn floors(&self) -> CompiledFloors {
        self.floors
    }
}

/// The network's relay weights ML-DSA-87 key of the app configuration
/// (`relay_weights_pubkey_pq`, `ml-dsa-87:<generation>:<5184 hex>`, trimmed, either case) as
/// the generation and the hex key that `OhttpConfig::with_relay_weights_pq_key` takes; `None`
/// for an empty value. A refusal names the field and the rule, never a value.
///
/// The key turns on version 2 relay weights for the network when the host sets it on the
/// network's `OhttpConfig` (with the Ed25519 relay weights key) and loads the network's state
/// ([`relay_weights_storage_path`]): every version 2 envelope Slipstream accepts then hands its
/// relay weights object to that configuration. A host that does not set it keeps the relay
/// weights of today.
pub fn parse_relay_weights_pq_key(text: &str) -> Result<Option<(u64, String)>, SettingsError> {
    let key = text.trim().to_ascii_lowercase();
    if key.is_empty() {
        return Ok(None);
    }
    let generation = check_tagged_key(
        &key,
        RELAY_WEIGHTS_PQ_KEY_ALG,
        ML_DSA_87_PUBLIC_KEY_BYTES,
        "relay_weights_pubkey_pq",
    )?;
    let hex_key = key.rsplit(':').next().unwrap_or_default().to_owned();
    Ok(Some((generation, hex_key)))
}

/// The file of `network`'s version 2 relay weights state in the host's app-private directory
/// `dir` (the one that also holds its anti-rollback state): one file per network, one writer
/// per file (`FileRelayWeightsStorage::open` locks it).
pub fn relay_weights_storage_path(dir: &std::path::Path, network: Network) -> std::path::PathBuf {
    dir.join(format!("ohttp-relay-weights-v2-{}.bin", network.as_str()))
}

/// Checks the form `<alg>:<decimal generation>:<hex of len bytes>` and returns the generation.
fn check_tagged_key(text: &str, alg: &str, len: usize, field: &str) -> Result<u64, SettingsError> {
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
    {
        return Err(refused("must carry a decimal generation"));
    }
    let Ok(generation) = g.parse::<u64>() else {
        return Err(refused("must carry a decimal generation"));
    };
    if hex_key.len() != 2 * len || !hex_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refused("must be the key in hex of its algorithm's length"));
    }
    Ok(generation)
}

/// What [`install`] set up for a network: the verifier shared by every client of the network (one
/// SLH-DSA budget, one state), and the installation's generation, which keys the caches.
pub(crate) struct Installation {
    pub(crate) verifier: Arc<EnvelopeV2Verifier>,
    pub(crate) generation: u64,
    pub(crate) floors: CompiledFloors,
    /// The anti-rollback state's last failure (an unreadable state, a storage that fails) and
    /// when it happened, until an envelope is accepted again. The verifications such failures
    /// use up are not given back, so the refusals that follow ("verification budget used up")
    /// within the budget's window are the state's failure too and are reported as such. The
    /// lock is held across an acceptance.
    pub(crate) state_failure: std::sync::Mutex<Option<(String, std::time::Instant)>>,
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
    install_verifier(network, Arc::new(verifier), settings.floors)
}

/// [`install`] with a verifier the host already has (its own `EnvelopeV2Verifier` of the
/// network, built over the network's anti-rollback state with the release's `floors`), so that
/// the host and Slipstream share one verifier per process: one SLH-DSA budget and one in-memory
/// state for the network. The verifier must be of `network`, and `floors` the ones its
/// anti-rollback state was built with (the verifier enforces those; others are refused, so that
/// a floor or a minimum generation passed here is never one nothing checks).
pub fn install_verifier(
    network: Network,
    verifier: Arc<EnvelopeV2Verifier>,
    floors: CompiledFloors,
) -> Result<(), SettingsError> {
    if verifier.network() != network {
        return Err(SettingsError(
            "verifier: must be of the network it is installed for".to_owned(),
        ));
    }
    if verifier.rollback().compiled() != floors {
        return Err(SettingsError(
            "floors: must be the ones the verifier's anti-rollback state was built with".to_owned(),
        ));
    }
    with_installed(|all| {
        all.generation += 1;
        let generation = all.generation;
        *all.slot(network) = Some(Arc::new(Installation {
            verifier,
            generation,
            floors,
            state_failure: std::sync::Mutex::new(None),
        }));
    });
    Ok(())
}

/// Turns the version 2 envelope off for `network` again (clients created afterwards read
/// version 1). For the tests only: a release that ships version 2 keys never goes back.
#[cfg(test)]
pub(crate) fn uninstall(network: Network) {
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
        assert_eq!(parse_relay_weights_pq_key("  ").unwrap(), None);
        let hex_key = "ab".repeat(ML_DSA_87_PUBLIC_KEY_BYTES);
        let (generation, key) =
            parse_relay_weights_pq_key(&format!(" ML-DSA-87:2:{} ", hex_key.to_uppercase()))
                .unwrap()
                .expect("a key");
        assert_eq!((generation, key), (2, hex_key.clone()));
        for bad in [
            format!("ml-dsa-65:1:{hex_key}"),
            format!("ml-dsa-87:01:{hex_key}"),
            format!(
                "ml-dsa-87:1:{}",
                "ab".repeat(ML_DSA_87_PUBLIC_KEY_BYTES - 1)
            ),
            format!("ml-dsa-87:1:{}", "zz".repeat(ML_DSA_87_PUBLIC_KEY_BYTES)),
            "ml-dsa-87".to_owned(),
        ] {
            let err = parse_relay_weights_pq_key(&bad).unwrap_err();
            assert!(err.to_string().contains("relay_weights_pubkey_pq"));
            assert!(!err.to_string().contains("abab"));
        }
        assert_eq!(
            relay_weights_storage_path(std::path::Path::new("/state"), Network::Mainnet),
            std::path::PathBuf::from("/state/ohttp-relay-weights-v2-mainnet.bin")
        );
    }

    #[test]
    fn settings_name_the_field_trim_and_bound_the_minimum_generation() {
        let (ed1, slh1) = (ed25519_key(1, 1), slh_dsa_key(2, 1));
        let (ed2, slh2) = (ed25519_key(3, 2), slh_dsa_key(4, 2));
        // Trimmed and in either case.
        let padded = format!("  {}\n", ed1.to_uppercase());
        assert!(EnvelopeV2Settings::new((&padded, &slh1), None, PqFloor::None, 1).is_ok());
        // The minimum signing generation is at most the highest configured one.
        assert!(
            EnvelopeV2Settings::new((&ed1, &slh1), Some((&ed2, &slh2)), PqFloor::None, 2).is_ok()
        );
        let err = EnvelopeV2Settings::new((&ed1, &slh1), None, PqFloor::None, 2).unwrap_err();
        assert!(err.to_string().contains("min_signing_generation"));
        // A malformed key names its field.
        let err =
            EnvelopeV2Settings::new(("ed25519:1:00", &slh1), None, PqFloor::None, 0).unwrap_err();
        assert!(err.to_string().contains("signing_pubkey_v2_ed25519"));
        let err = EnvelopeV2Settings::new((&ed1, "slh-dsa-sha2-256s:1:00"), None, PqFloor::None, 0)
            .unwrap_err();
        assert!(err.to_string().contains("signing_pubkey_pq"));
        let err = EnvelopeV2Settings::new((&ed1, &slh1), Some(("x", &slh2)), PqFloor::None, 0)
            .unwrap_err();
        assert!(err.to_string().contains("signing_pubkey_v2_ed25519_next"));
    }

    #[test]
    fn a_shared_verifier_must_be_of_its_network() {
        let (ed1, slh1) = (ed25519_key(7, 1), slh_dsa_key(8, 1));
        let settings = EnvelopeV2Settings::new((&ed1, &slh1), None, PqFloor::None, 0).unwrap();
        let rollback = Arc::new(AntiRollback::new(
            Network::Mainnet,
            settings.floors(),
            Box::new(MemoryStorage::default()),
        ));
        let verifier = Arc::new(
            EnvelopeV2Verifier::new(Network::Mainnet, settings.keys.clone(), rollback).unwrap(),
        );
        assert!(
            install_verifier(Network::Testnet, Arc::clone(&verifier), settings.floors()).is_err()
        );
        // Floors other than the ones the verifier enforces are refused.
        assert!(
            install_verifier(
                Network::Mainnet,
                Arc::clone(&verifier),
                CompiledFloors::new(PqFloor::Pq1, 0)
            )
            .is_err()
        );
        assert!(
            install_verifier(
                Network::Mainnet,
                Arc::clone(&verifier),
                CompiledFloors::new(PqFloor::None, 1)
            )
            .is_err()
        );
        assert!(installation(Network::Mainnet).is_none());
        install_verifier(Network::Mainnet, Arc::clone(&verifier), settings.floors()).unwrap();
        let installed = installation(Network::Mainnet).expect("installed");
        assert!(Arc::ptr_eq(&installed.verifier, &verifier));
        uninstall(Network::Mainnet);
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
