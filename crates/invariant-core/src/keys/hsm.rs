//! YubiHSM 2 key store (spec-v11 4.1), feature `yubihsm`.
//!
//! The Ed25519 key is generated on the device (e.g. with `yubihsm-shell`)
//! and never leaves it; signing is a device command. The host talks to
//! `yubihsm-connector` over HTTP.

use std::path::Path;

use ed25519_dalek::VerifyingKey;
use serde::Deserialize;

use super::{KeyStore, KeyStoreError};

/// Environment variable holding the authentication key password when the
/// config does not name another one.
pub const YUBIHSM_PASSWORD_ENV: &str = "INVARIANT_YUBIHSM_PASSWORD";

/// Where a [`YubiHsmKeyStore`] finds its device and key. Loaded from JSON:
///
/// ```json
/// { "connector_url": "http://127.0.0.1:12345",
///   "auth_key_id": 1, "key_id": 100,
///   "password_env": "INVARIANT_YUBIHSM_PASSWORD" }
/// ```
///
/// The password itself is never stored in the file.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct YubiHsmConfig {
    /// `http://host:port` of `yubihsm-connector`.
    pub connector_url: String,
    /// Object id of the authentication key.
    pub auth_key_id: u16,
    /// Object id of the Ed25519 signing key.
    pub key_id: u16,
    /// Environment variable holding the authentication key password
    /// (default [`YUBIHSM_PASSWORD_ENV`]).
    #[serde(default = "default_password_env")]
    pub password_env: String,
}

fn default_password_env() -> String {
    YUBIHSM_PASSWORD_ENV.to_string()
}

impl YubiHsmConfig {
    /// Read a config file.
    pub fn load(path: &Path) -> Result<Self, KeyStoreError> {
        let text = std::fs::read_to_string(path).map_err(|e| KeyStoreError::Unavailable {
            reason: format!("yubihsm: read config {}: {e}", path.display()),
        })?;
        serde_json::from_str(&text).map_err(|e| KeyStoreError::Unavailable {
            reason: format!("yubihsm: config {}: {e}", path.display()),
        })
    }
}

/// Ed25519 key store whose private key lives in a YubiHSM 2.
///
/// [`open`](Self::open) authenticates, reads the key's public half (which
/// must be Ed25519) and keeps the session. Every signature the device
/// returns is verified against that public key before it is handed out,
/// so a faulty device or connector fails closed.
pub struct YubiHsmKeyStore {
    kid: String,
    key_id: u16,
    vk: VerifyingKey,
    #[cfg(feature = "yubihsm")]
    client: yubihsm::Client,
}

impl std::fmt::Debug for YubiHsmKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YubiHsmKeyStore")
            .field("kid", &self.kid)
            .field("backend", &"yubihsm")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl YubiHsmKeyStore {
    /// Connect per `config` (password from its `password_env`) and load the
    /// key. [`KeyStoreError::Unavailable`] if the feature is off, the
    /// password variable is unset, or the device cannot be reached;
    /// [`KeyStoreError::KeyNotFound`] if `key_id` is not an Ed25519 key.
    pub fn open(kid: &str, config: &YubiHsmConfig) -> Result<Self, KeyStoreError> {
        #[cfg(feature = "yubihsm")]
        {
            let password =
                std::env::var(&config.password_env).map_err(|_| KeyStoreError::Unavailable {
                    reason: format!(
                        "yubihsm: password variable {} is not set",
                        config.password_env
                    ),
                })?;
            let url =
                crate::http::parse_http_url(&config.connector_url, "yubihsm").map_err(|e| {
                    KeyStoreError::Unavailable {
                        reason: match e {
                            crate::http::HttpError::Unsupported(m)
                            | crate::http::HttpError::Delivery(m) => m,
                        },
                    }
                })?;
            let connector = yubihsm::Connector::http(&yubihsm::connector::HttpConfig {
                addr: url.host,
                port: url.port,
                timeout_ms: 5_000,
            });
            let credentials =
                yubihsm::Credentials::from_password(config.auth_key_id, password.as_bytes());
            let client = yubihsm::Client::open(connector, credentials, true).map_err(|e| {
                KeyStoreError::Unavailable {
                    reason: format!("yubihsm: connect to {}: {e}", config.connector_url),
                }
            })?;
            Self::from_client(kid, client, config.key_id)
        }
        #[cfg(not(feature = "yubihsm"))]
        {
            let _ = config;
            Err(KeyStoreError::Unavailable {
                reason: format!(
                    "YubiHSM backend not built — rebuild with `--features yubihsm` (key {kid})"
                ),
            })
        }
    }

    /// Use an already authenticated client (any connector, including
    /// MockHSM) and the Ed25519 key `key_id` on it.
    #[cfg(feature = "yubihsm")]
    pub fn from_client(
        kid: &str,
        client: yubihsm::Client,
        key_id: u16,
    ) -> Result<Self, KeyStoreError> {
        let public = client
            .get_public_key(key_id)
            .map_err(|e| KeyStoreError::KeyNotFound {
                kid: format!("{kid} (yubihsm object {key_id}: {e})"),
            })?;
        if public.algorithm != yubihsm::asymmetric::Algorithm::Ed25519 {
            return Err(KeyStoreError::KeyNotFound {
                kid: format!(
                    "{kid} (yubihsm object {key_id} is {:?}, not Ed25519)",
                    public.algorithm
                ),
            });
        }
        let bytes: [u8; 32] =
            public
                .as_ref()
                .try_into()
                .map_err(|_| KeyStoreError::Unavailable {
                    reason: format!("yubihsm: object {key_id} public key is not 32 bytes"),
                })?;
        let vk = VerifyingKey::from_bytes(&bytes).map_err(|e| KeyStoreError::Unavailable {
            reason: format!("yubihsm: object {key_id} public key is invalid: {e}"),
        })?;
        Ok(Self {
            kid: kid.to_string(),
            key_id,
            vk,
            client,
        })
    }
}

impl KeyStore for YubiHsmKeyStore {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        #[cfg(feature = "yubihsm")]
        {
            let sig = self
                .client
                .sign_ed25519(self.key_id, payload.to_vec())
                .map_err(|e| KeyStoreError::SigningFailed {
                    reason: format!("yubihsm: sign with object {}: {e}", self.key_id),
                })?;
            let bytes = sig.to_bytes();
            let check = ed25519_dalek::Signature::from_bytes(&bytes);
            self.vk
                .verify_strict(payload, &check)
                .map_err(|_| KeyStoreError::SigningFailed {
                    reason: format!(
                        "yubihsm: object {} returned a signature that does not verify",
                        self.key_id
                    ),
                })?;
            Ok(bytes.to_vec())
        }
        #[cfg(not(feature = "yubihsm"))]
        {
            let _ = payload;
            Err(KeyStoreError::Unavailable {
                reason: "YubiHSM backend not built".into(),
            })
        }
    }

    fn verifying_key(&self) -> Result<VerifyingKey, KeyStoreError> {
        Ok(self.vk)
    }

    fn backend_name(&self) -> &str {
        "yubihsm"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_with_default_password_env_and_rejects_unknown_fields() {
        let cfg: YubiHsmConfig = serde_json::from_str(
            r#"{"connector_url":"http://127.0.0.1:12345","auth_key_id":1,"key_id":100}"#,
        )
        .unwrap();
        assert_eq!(cfg.password_env, YUBIHSM_PASSWORD_ENV);
        assert_eq!((cfg.auth_key_id, cfg.key_id), (1, 100));
        assert!(serde_json::from_str::<YubiHsmConfig>(
            r#"{"connector_url":"x","auth_key_id":1,"key_id":1,"password":"p"}"#
        )
        .is_err());
    }

    #[test]
    fn missing_config_file_is_unavailable() {
        let err = YubiHsmConfig::load(Path::new("/nonexistent/yubihsm.json")).unwrap_err();
        assert!(matches!(err, KeyStoreError::Unavailable { .. }));
    }

    #[cfg(not(feature = "yubihsm"))]
    #[test]
    fn without_feature_open_is_unavailable() {
        let cfg = YubiHsmConfig {
            connector_url: "http://127.0.0.1:12345".into(),
            auth_key_id: 1,
            key_id: 1,
            password_env: YUBIHSM_PASSWORD_ENV.into(),
        };
        let err = YubiHsmKeyStore::open("k", &cfg).unwrap_err();
        assert!(err.to_string().contains("--features yubihsm"), "{err}");
    }

    #[cfg(feature = "yubihsm-mockhsm")]
    mod mock {
        use super::super::*;
        use yubihsm::{asymmetric::Algorithm, object::Label, Capability, Domain};

        fn mock_client() -> yubihsm::Client {
            yubihsm::Client::open(
                yubihsm::Connector::mockhsm(),
                yubihsm::Credentials::default(),
                true,
            )
            .unwrap()
        }

        fn generate(client: &yubihsm::Client, id: u16, alg: Algorithm) {
            client
                .generate_asymmetric_key(
                    id,
                    Label::from("invariant-test"),
                    Domain::DOM1,
                    Capability::SIGN_EDDSA | Capability::SIGN_ECDSA,
                    alg,
                )
                .unwrap();
        }

        #[test]
        fn yubihsm_signs_on_device_and_signatures_verify() {
            let client = mock_client();
            generate(&client, 100, Algorithm::Ed25519);
            let store = YubiHsmKeyStore::from_client("hsm-kid", client, 100).unwrap();
            assert_eq!((store.kid(), store.backend_name()), ("hsm-kid", "yubihsm"));
            let vk = store.verifying_key().unwrap();
            let sig = store.sign(b"command payload").unwrap();
            let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
            vk.verify_strict(b"command payload", &sig).unwrap();
            assert!(vk.verify_strict(b"other payload", &sig).is_err());

            let boxed: Box<dyn KeyStore> = Box::new(store);
            assert_eq!(boxed.sign(b"x").unwrap().len(), 64);
        }

        #[test]
        fn yubihsm_signing_identity_signs_a_verifiable_audit_log() {
            let client = mock_client();
            generate(&client, 100, Algorithm::Ed25519);
            let store = YubiHsmKeyStore::from_client("hsm-kid", client, 100).unwrap();
            let vk = store.verifying_key().unwrap();
            let id = crate::keys::SigningIdentity::from(Box::new(store) as Box<dyn KeyStore>);
            assert_eq!(id.backend_name(), "yubihsm");
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("audit.jsonl");
            let mut logger = crate::audit::AuditLogger::<std::fs::File, String, String>::open_file(
                &path,
                id,
                "hsm-kid".into(),
            )
            .unwrap();
            logger.log(&"cmd-1".into(), &"ok".into()).unwrap();
            logger.log(&"cmd-2".into(), &"ok".into()).unwrap();
            drop(logger);
            let jsonl = std::fs::read_to_string(&path).unwrap();
            assert_eq!(
                crate::audit::verify_log::<String, String>(&jsonl, &vk).unwrap(),
                2
            );
        }

        #[test]
        fn yubihsm_signature_that_does_not_match_the_key_fails_closed() {
            let client = mock_client();
            generate(&client, 100, Algorithm::Ed25519);
            generate(&client, 101, Algorithm::Ed25519);
            let mut store = YubiHsmKeyStore::from_client("k", client, 100).unwrap();
            // The device now signs with a different key than the one read at open.
            store.key_id = 101;
            let err = store.sign(b"payload").unwrap_err();
            assert!(
                matches!(&err, KeyStoreError::SigningFailed { reason } if reason.contains("does not verify")),
                "{err}"
            );
        }

        #[test]
        fn yubihsm_missing_or_non_ed25519_key_is_not_found() {
            let client = mock_client();
            generate(&client, 7, Algorithm::EcP256);
            for id in [7, 8] {
                let err = YubiHsmKeyStore::from_client("k", client.clone(), id).unwrap_err();
                assert!(matches!(err, KeyStoreError::KeyNotFound { .. }), "{err}");
            }
        }

        #[test]
        fn yubihsm_unreachable_connector_is_unavailable() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let env = "INVARIANT_YUBIHSM_TEST_PASSWORD_UNREACHABLE";
            std::env::set_var(env, "password");
            let cfg = YubiHsmConfig {
                connector_url: format!("http://127.0.0.1:{port}"),
                auth_key_id: 1,
                key_id: 100,
                password_env: env.into(),
            };
            let err = YubiHsmKeyStore::open("k", &cfg).unwrap_err();
            assert!(matches!(err, KeyStoreError::Unavailable { .. }), "{err}");

            let unset = YubiHsmConfig {
                password_env: "INVARIANT_YUBIHSM_TEST_UNSET".into(),
                ..cfg
            };
            let err = YubiHsmKeyStore::open("k", &unset).unwrap_err();
            assert!(err.to_string().contains("is not set"), "{err}");
        }

        /// Real device through `yubihsm-connector`: set `YUBIHSM_AVAILABLE=1`
        /// and `INVARIANT_YUBIHSM_CONFIG` to a config file whose key is an
        /// on-device Ed25519 key, plus the password variable it names.
        #[test]
        fn yubihsm_hardware_round_trip() {
            if std::env::var("YUBIHSM_AVAILABLE").as_deref() != Ok("1") {
                return;
            }
            let path = std::env::var("INVARIANT_YUBIHSM_CONFIG")
                .expect("INVARIANT_YUBIHSM_CONFIG must name a config file");
            let store =
                crate::keys::open_key_store("yubihsm", "hw", Some(Path::new(&path))).unwrap();
            let sig = store.sign(b"hardware").unwrap();
            let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
            store
                .verifying_key()
                .unwrap()
                .verify_strict(b"hardware", &sig)
                .unwrap();
        }
    }
}
