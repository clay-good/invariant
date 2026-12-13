//! Resolve `--key-store` / `--key` / `--key-id` into the key a command
//! signs with.

use std::path::Path;

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use invariant_core::keys::{open_key_store, KeyStore, SigningIdentity, TpmKeyStore};

/// Accepted `--key-store` values.
pub const KEY_STORES: &str = "file|os-keyring|tpm|yubihsm";

/// `--key-store` / `--key-id`, flattened into commands that sign.
#[derive(clap::Args, Debug, Clone)]
pub struct KeyStoreArgs {
    /// Where the signing key lives: `file|os-keyring|tpm|yubihsm`. Other
    /// than `file`, `--key` is the public key file (os-keyring), the sealed
    /// key file (tpm) or the device config (yubihsm).
    #[arg(long, value_name = "STORE", default_value = "file")]
    pub key_store: String,
    /// Key id, required with `--key-store yubihsm`.
    #[arg(long, value_name = "KID")]
    pub key_id: Option<String>,
}

impl Default for KeyStoreArgs {
    fn default() -> Self {
        Self {
            key_store: "file".into(),
            key_id: None,
        }
    }
}

impl KeyStoreArgs {
    /// Load the signer for `key`.
    pub fn load(&self, key: &Path) -> Result<Signer, String> {
        load_signer(&self.key_store, key, self.key_id.as_deref())
    }
}

/// A loaded signing key.
pub struct Signer {
    /// What to sign with.
    pub identity: SigningIdentity,
    /// Its public key.
    pub verifying_key: VerifyingKey,
    /// Its key id.
    pub kid: String,
    /// The raw key, only for the `file` store (forge mode self-signs
    /// authority chains with it).
    pub raw: Option<SigningKey>,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("kid", &self.kid)
            .field("backend", &self.identity.backend_name())
            .finish_non_exhaustive()
    }
}

fn store_err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Load the signing key for `store`:
///
/// - `file`: `key` is a secret key file.
/// - `os-keyring`: `key` is the public key file `keys generate --store
///   os-keyring` wrote; its kid selects the keyring entry and the public
///   keys must match.
/// - `tpm`: `key` is the TPM-sealed key file.
/// - `yubihsm`: `key` is the YubiHSM config file; `key_id` is required.
pub fn load_signer(store: &str, key: &Path, key_id: Option<&str>) -> Result<Signer, String> {
    match store {
        "file" => {
            let kf = crate::key_file::load_key_file(key)?;
            let (sk, vk, kid) = crate::key_file::load_signing_key(&kf)?;
            Ok(Signer {
                identity: SigningIdentity::from(sk.clone()),
                verifying_key: vk,
                kid,
                raw: Some(sk),
            })
        }
        "os-keyring" => {
            let kf = crate::key_file::load_key_file(key)?;
            let (expected, kid) = crate::key_file::load_verifying_key(&kf)?;
            let store = open_key_store("os-keyring", &kid, None).map_err(store_err)?;
            from_store(store, kid, Some(expected))
        }
        "tpm" => {
            let store = TpmKeyStore::open(key, None).map_err(store_err)?;
            let kid = store.kid().to_string();
            from_store(Box::new(store), kid, None)
        }
        "yubihsm" => {
            let kid = key_id.ok_or("--key-store yubihsm requires --key-id")?;
            let store = open_key_store("yubihsm", kid, Some(key)).map_err(store_err)?;
            from_store(store, kid.to_string(), None)
        }
        other => Err(format!(
            "unknown key store '{other}'; expected one of {KEY_STORES}"
        )),
    }
}

fn from_store(
    store: Box<dyn KeyStore>,
    kid: String,
    expected: Option<VerifyingKey>,
) -> Result<Signer, String> {
    let verifying_key = store.verifying_key().map_err(store_err)?;
    if let Some(expected) = expected {
        if expected != verifying_key {
            return Err(format!(
                "{} key {kid} does not match the public key file ({} vs {})",
                store.backend_name(),
                STANDARD.encode(verifying_key.as_bytes()),
                STANDARD.encode(expected.as_bytes())
            ));
        }
    }
    Ok(Signer {
        identity: SigningIdentity::from(store),
        verifying_key,
        kid,
        raw: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};

    fn write_key(dir: &Path, secret: bool) -> (std::path::PathBuf, SigningKey) {
        let sk = SigningKey::generate(&mut UnwrapErr(SysRng));
        let kf = crate::key_file::KeyFile {
            kid: "op".into(),
            public_key: STANDARD.encode(sk.verifying_key().as_bytes()),
            secret_key: secret.then(|| STANDARD.encode(sk.to_bytes())),
        };
        let path = dir.join(if secret { "k.json" } else { "k.pub.json" });
        crate::key_file::write_key_file(&path, &kf).unwrap();
        (path, sk)
    }

    #[test]
    fn file_store_loads_the_secret_key() {
        let dir = tempfile::tempdir().unwrap();
        let (path, sk) = write_key(dir.path(), true);
        let s = load_signer("file", &path, None).unwrap();
        assert_eq!(
            (s.kid.as_str(), s.verifying_key),
            ("op", sk.verifying_key())
        );
        assert!(s.raw.is_some());
        let sig = s.identity.sign(b"m").unwrap();
        sk.verifying_key().verify_strict(b"m", &sig).unwrap();
    }

    #[test]
    fn errors_name_the_problem() {
        let dir = tempfile::tempdir().unwrap();
        let (pub_path, _) = write_key(dir.path(), false);
        assert!(load_signer("file", &pub_path, None).is_err());
        assert!(load_signer("yubihsm", &pub_path, None)
            .unwrap_err()
            .contains("--key-id"));
        assert!(load_signer("quantum", &pub_path, None)
            .unwrap_err()
            .contains(KEY_STORES));
    }

    #[cfg(feature = "os-keyring")]
    #[test]
    fn os_keyring_signer_checks_the_public_key_file() {
        use invariant_core::keys::OsKeyringStore;
        let dir = tempfile::tempdir().unwrap();
        let (pub_path, sk) = write_key(dir.path(), false);
        let kf = crate::key_file::load_key_file(&pub_path).unwrap();
        let kid = format!("invariant-signer-test-{}", std::process::id());
        let kf = crate::key_file::KeyFile {
            kid: kid.clone(),
            ..kf
        };
        crate::key_file::write_key_file(&pub_path, &kf).unwrap();

        OsKeyringStore::store(&kid, &sk).unwrap();
        let result = std::panic::catch_unwind(|| {
            let s = load_signer("os-keyring", &pub_path, None).unwrap();
            assert!(s.raw.is_none());
            let sig = s.identity.sign(b"m").unwrap();
            sk.verifying_key().verify_strict(b"m", &sig).unwrap();
            // A keyring entry that does not match the public file is refused.
            let other = SigningKey::generate(&mut UnwrapErr(SysRng));
            OsKeyringStore::store(&kid, &other).unwrap();
            let err = load_signer("os-keyring", &pub_path, None).err().unwrap();
            assert!(err.contains("does not match"), "{err}");
        });
        OsKeyringStore::delete(&kid).unwrap();
        result.unwrap();
    }

    /// `intent`, `profile sign` and `serve` with a keyring key; one entry,
    /// cleaned up even on failure.
    #[cfg(feature = "os-keyring")]
    #[test]
    fn os_keyring_signs_intents_and_profiles_and_trust_plane_is_refused() {
        use crate::robotics::commands::{intent, profile_cmd, serve};
        use invariant_core::keys::OsKeyringStore;
        let dir = tempfile::tempdir().unwrap();
        let (pub_path, sk) = write_key(dir.path(), false);
        let kid = format!("invariant-cmds-test-{}", std::process::id());
        let kf = crate::key_file::load_key_file(&pub_path).unwrap();
        crate::key_file::write_key_file(
            &pub_path,
            &crate::key_file::KeyFile {
                kid: kid.clone(),
                ..kf
            },
        )
        .unwrap();
        let store = KeyStoreArgs {
            key_store: "os-keyring".into(),
            key_id: None,
        };

        OsKeyringStore::store(&kid, &sk).unwrap();
        let result = std::panic::catch_unwind(|| {
            // intent: a PCA signed in the keyring.
            let args = intent::IntentArgs {
                mode: intent::IntentMode::Direct(intent::DirectArgs {
                    ops: vec!["actuate:j1".into()],
                    principal: "op".into(),
                    key: pub_path.clone(),
                    key_store: store.clone(),
                    duration: None,
                }),
            };
            assert_eq!(intent::run(&args), 0);

            // profile sign, then verify against the public file.
            let profile = dir.path().join("p.json");
            let init = profile_cmd::ProfileArgs {
                action: profile_cmd::ProfileAction::Init {
                    name: "keyring".into(),
                    joints: 2,
                    output: profile.clone(),
                },
            };
            assert_eq!(profile_cmd::run(&init), 0);
            let sign = profile_cmd::ProfileArgs {
                action: profile_cmd::ProfileAction::Sign {
                    profile: profile.clone(),
                    key: pub_path.clone(),
                    key_store: store.clone(),
                },
            };
            assert_eq!(profile_cmd::run(&sign), 0);
            let verify = profile_cmd::ProfileArgs {
                action: profile_cmd::ProfileAction::VerifySignature {
                    profile: profile.clone(),
                    key: pub_path.clone(),
                },
            };
            assert_eq!(profile_cmd::run(&verify), 0);

            // serve --trust-plane needs a file key: refused before listening.
            let builtin = invariant_robotics::profiles::list_builtins()[0];
            let robot = dir.path().join("robot.json");
            std::fs::write(
                &robot,
                serde_json::to_string(
                    &invariant_robotics::profiles::load_builtin(builtin).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            let serve_args = serve::ServeArgs {
                profile: robot,
                key: pub_path.clone(),
                key_store: "os-keyring".into(),
                key_id: None,
                port: 8080,
                trust_plane: true,
                watchdog_timeout_ms: 0,
                auth_token: None,
                auth_token_file: None,
                safe_stop_path: dir.path().join("safe-stop.json"),
                threat_scoring: false,
                bridge: false,
                bridge_socket: None,
                monitors: false,
                audit_log: None,
                digital_twin: false,
                fail_on_audit_error: false,
                rate_limit: 0,
            };
            assert_eq!(serve::run(&serve_args), 2);
        });
        OsKeyringStore::delete(&kid).unwrap();
        result.unwrap();
    }

    /// Needs a TPM or swtpm: `TPM_AVAILABLE=1` and `TCTI`.
    #[cfg(feature = "tpm")]
    #[test]
    fn tpm_signer_signs_with_the_sealed_key() {
        if std::env::var("TPM_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("op.tpm.json");
        let sk = SigningKey::generate(&mut UnwrapErr(SysRng));
        TpmKeyStore::seal("tpm-op", &sk, &path, None).unwrap();
        let s = load_signer("tpm", &path, None).unwrap();
        assert_eq!(
            (s.kid.as_str(), s.verifying_key),
            ("tpm-op", sk.verifying_key())
        );
        assert!(s.raw.is_none());
        let sig = s.identity.sign(b"m").unwrap();
        sk.verifying_key().verify_strict(b"m", &sig).unwrap();
    }
}
