//! TPM 2.0 key store (spec-v11 4.1), feature `tpm`.
//!
//! TPM 2.0 has no Ed25519, so the Ed25519 seed is *sealed* to the TPM: it
//! is stored as a keyed-hash object under the owner hierarchy's storage
//! primary key (fixedTPM + fixedParent), and only that TPM can unseal it.
//! The sealed blob is an ordinary file; copied to another machine it is
//! useless. Create and unseal run in a salted HMAC session with parameter
//! encryption, so the seed never crosses the TPM bus in the clear.
//!
//! [`TpmKeyStore::seal_with_pcrs`] also binds the seed to boot state: the
//! object can only be unsealed through a policy session in which the
//! selected SHA-256 PCRs hold the values they held at seal time
//! (`TPM2_PolicyPCR`). After a firmware, bootloader or Secure Boot change
//! the key will not unseal; re-seal it from a backup.
//!
//! Testing without hardware (needs `libtss2-dev`, `swtpm`):
//!
//! ```sh
//! mkdir -p /tmp/swtpm && swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm \
//!   --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
//!   --flags not-need-init,startup-clear &
//! TPM_AVAILABLE=1 TCTI=swtpm:host=127.0.0.1,port=2321 \
//!   cargo test -p invariant-protocol --features tpm --lib -- tpm
//! ```

use std::path::Path;

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::{KeyStore, KeyStoreError};

/// Sealed-key file format version.
const SEALED_FORMAT: &str = "invariant-tpm-sealed-ed25519/1";

/// What [`TpmKeyStore::seal`] writes: the TPM's public and private parts of
/// the sealed object plus the Ed25519 public key it must unseal to.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedKeyFile {
    /// Always `invariant-tpm-sealed-ed25519/1`.
    pub format: String,
    /// Key identifier.
    pub kid: String,
    /// Base64 Ed25519 public key.
    pub public_key: String,
    /// Base64 marshalled `TPM2B_PUBLIC` of the sealed object.
    pub tpm_public: String,
    /// Base64 `TPM2B_PRIVATE` of the sealed object (encrypted by the TPM).
    pub tpm_private: String,
    /// SHA-256 PCR indices the object is bound to (empty: no PCR policy).
    /// The policy digest itself is inside `tpm_public`, so editing this list
    /// cannot loosen it; it only tells `open` which PCRs to replay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pcrs: Vec<u8>,
}

/// Highest PCR index (PC Client TPMs have PCRs 0–23).
pub const MAX_PCR: u8 = 23;

/// Sort, dedupe and range-check a PCR list.
fn normalize_pcrs(pcrs: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
    let mut out = pcrs.to_vec();
    out.sort_unstable();
    out.dedup();
    if let Some(bad) = out.iter().find(|&&p| p > MAX_PCR) {
        return Err(unavailable(format!(
            "tpm: PCR {bad} is out of range (0..={MAX_PCR})"
        )));
    }
    Ok(out)
}

/// Parse a comma-separated PCR list such as `0,2,4,7`.
pub fn parse_pcr_list(text: &str) -> Result<Vec<u8>, KeyStoreError> {
    let pcrs = text
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u8>()
                .map_err(|_| unavailable(format!("tpm: `{s}` is not a PCR index")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    normalize_pcrs(&pcrs)
}

/// Ed25519 key store whose seed is sealed to a TPM 2.0.
///
/// [`open`](Self::open) unseals the seed and checks that it derives the
/// public key recorded in the sealed file (a mismatch fails closed), then
/// signs in process.
pub struct TpmKeyStore {
    kid: String,
    signing_key: SigningKey,
}

impl std::fmt::Debug for TpmKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmKeyStore")
            .field("kid", &self.kid)
            .field("backend", &"tpm")
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

fn unavailable(reason: impl Into<String>) -> KeyStoreError {
    KeyStoreError::Unavailable {
        reason: reason.into(),
    }
}

impl TpmKeyStore {
    /// Seal `key` to the TPM reached through `tcti` (e.g.
    /// `device:/dev/tpmrm0`, `swtpm:host=127.0.0.1,port=2321`; `None` reads
    /// the `TCTI` / `TPM2TOOLS_TCTI` environment variables) and write the
    /// sealed file to `path` with mode 0600. Fails if `path` exists.
    pub fn seal(
        kid: &str,
        key: &SigningKey,
        path: &Path,
        tcti: Option<&str>,
    ) -> Result<(), KeyStoreError> {
        Self::seal_with_pcrs(kid, key, path, tcti, &[])
    }

    /// [`seal`](Self::seal), and bind the object to the current values of
    /// the SHA-256 `pcrs` (e.g. `[0, 2, 4, 7]`: firmware, option ROMs,
    /// bootloader, Secure Boot state). An empty list is plain `seal`.
    pub fn seal_with_pcrs(
        kid: &str,
        key: &SigningKey,
        path: &Path,
        tcti: Option<&str>,
        pcrs: &[u8],
    ) -> Result<(), KeyStoreError> {
        let pcrs = normalize_pcrs(pcrs)?;
        let (tpm_public, tpm_private) = imp::seal(key.as_bytes(), tcti, &pcrs)?;
        let file = SealedKeyFile {
            format: SEALED_FORMAT.to_string(),
            kid: kid.to_string(),
            public_key: STANDARD.encode(key.verifying_key().as_bytes()),
            tpm_public: STANDARD.encode(tpm_public),
            tpm_private: STANDARD.encode(tpm_private),
            pcrs,
        };
        let json = serde_json::to_string_pretty(&file)
            .map_err(|e| unavailable(format!("tpm: encode sealed file: {e}")))?;
        write_new_private(path, json.as_bytes())
            .map_err(|e| unavailable(format!("tpm: write {}: {e}", path.display())))
    }

    /// Unseal the key in the sealed file at `path` (see
    /// [`seal`](Self::seal) for `tcti`).
    pub fn open(path: &Path, tcti: Option<&str>) -> Result<Self, KeyStoreError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| unavailable(format!("tpm: read {}: {e}", path.display())))?;
        let file: SealedKeyFile = serde_json::from_str(&text)
            .map_err(|e| unavailable(format!("tpm: sealed file {}: {e}", path.display())))?;
        if file.format != SEALED_FORMAT {
            return Err(unavailable(format!(
                "tpm: {} has format {:?}, expected {SEALED_FORMAT:?}",
                path.display(),
                file.format
            )));
        }
        let decode = |name: &str, v: &str| {
            STANDARD
                .decode(v)
                .map_err(|e| unavailable(format!("tpm: `{name}` is not base64: {e}")))
        };
        let expected: [u8; 32] = decode("public_key", &file.public_key)?
            .try_into()
            .map_err(|_| unavailable("tpm: `public_key` is not 32 bytes"))?;
        let seed = imp::unseal(
            &decode("tpm_public", &file.tpm_public)?,
            &decode("tpm_private", &file.tpm_private)?,
            tcti,
            &normalize_pcrs(&file.pcrs)?,
        )?;
        let seed: [u8; 32] = seed.as_slice().try_into().map_err(|_| {
            unavailable(format!(
                "tpm: unsealed {} bytes, expected a 32-byte seed",
                seed.len()
            ))
        })?;
        let signing_key = SigningKey::from_bytes(&seed);
        if signing_key.verifying_key().as_bytes() != &expected {
            return Err(unavailable(format!(
                "tpm: unsealed key does not match the public key in {}",
                path.display()
            )));
        }
        Ok(Self {
            kid: file.kid,
            signing_key,
        })
    }
}

/// Create `path` exclusively with owner-only permissions.
fn write_new_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

impl KeyStore for TpmKeyStore {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        use ed25519_dalek::Signer;
        Ok(self.signing_key.sign(payload).to_bytes().to_vec())
    }

    fn verifying_key(&self) -> Result<VerifyingKey, KeyStoreError> {
        Ok(self.signing_key.verifying_key())
    }

    fn backend_name(&self) -> &str {
        "tpm"
    }
}

#[cfg(feature = "tpm")]
mod imp {
    use super::{unavailable, KeyStoreError};
    use std::str::FromStr;
    use tss_esapi::{
        attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
        constants::SessionType,
        handles::{KeyHandle, SessionHandle},
        interface_types::{
            algorithm::{HashingAlgorithm, PublicAlgorithm},
            key_bits::RsaKeyBits,
            resource_handles::Hierarchy,
            session_handles::{AuthSession, PolicySession},
        },
        structures::{
            Digest, KeyedHashScheme, PcrSelectionList, PcrSelectionListBuilder, PcrSlot, Private,
            Public, PublicBuilder, PublicKeyedHashParameters, RsaExponent, SensitiveData,
            SymmetricDefinition, SymmetricDefinitionObject,
        },
        tcti_ldr::TctiNameConf,
        traits::{Marshall, UnMarshall},
        utils::create_restricted_decryption_rsa_public,
        Context,
    };

    fn err(what: &str) -> impl Fn(tss_esapi::Error) -> KeyStoreError + '_ {
        move |e| unavailable(format!("tpm: {what}: {e}"))
    }

    fn context(tcti: Option<&str>) -> Result<Context, KeyStoreError> {
        let conf = match tcti {
            Some(t) => TctiNameConf::from_str(t).map_err(err("TCTI"))?,
            None => TctiNameConf::from_environment_variable().map_err(err(
                "no TCTI given and TCTI / TPM2TOOLS_TCTI is not set or invalid",
            ))?,
        };
        Context::new(conf).map_err(err("open TPM context"))
    }

    /// The owner-hierarchy storage primary key, then a salted HMAC session
    /// bound to it with parameter encryption both ways. On error nothing is
    /// left loaded; on success the caller releases both with [`release`].
    fn primary_and_session(ctx: &mut Context) -> Result<KeyHandle, KeyStoreError> {
        let template = create_restricted_decryption_rsa_public(
            SymmetricDefinitionObject::AES_128_CFB,
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )
        .map_err(err("primary template"))?;
        let primary = ctx
            .execute_with_nullauth_session(|c| {
                c.create_primary(Hierarchy::Owner, template, None, None, None, None)
            })
            .map_err(err("create storage primary"))?
            .key_handle;
        if let Err(e) = start_session(ctx, primary) {
            let _ = ctx.flush_context(primary.into());
            return Err(e);
        }
        Ok(primary)
    }

    fn start_session(ctx: &mut Context, primary: KeyHandle) -> Result<(), KeyStoreError> {
        let session = ctx
            .start_auth_session(
                Some(primary),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(err("start session"))?
            .ok_or_else(|| unavailable("tpm: no session returned"))?;
        let (attrs, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .build();
        if let Err(e) = ctx.tr_sess_set_attributes(session, attrs, mask) {
            let _ = ctx.flush_context(SessionHandle::from(session).into());
            return Err(err("session attributes")(e));
        }
        ctx.set_sessions((Some(session), None, None));
        Ok(())
    }

    /// Flush the session and the primary. Without a resource manager (a bare
    /// swtpm, or `/dev/tpm0`) a leaked handle holds one of the TPM's few
    /// transient slots until reset.
    fn release(ctx: &mut Context, primary: KeyHandle) {
        let (session, _, _) = ctx.sessions();
        ctx.clear_sessions();
        if let Some(session) = session {
            let _ = ctx.flush_context(SessionHandle::from(session).into());
        }
        let _ = ctx.flush_context(primary.into());
    }

    fn pcr_selection(pcrs: &[u8]) -> Result<PcrSelectionList, KeyStoreError> {
        let slots = pcrs
            .iter()
            .map(|&p| {
                PcrSlot::try_from(1u32 << p)
                    .map_err(|_| unavailable(format!("tpm: PCR {p} not supported")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(err("PCR selection"))
    }

    /// A policy (or trial) session, salted by `primary`, after
    /// `TPM2_PolicyPCR` over `pcrs` with an empty digest, so the TPM uses
    /// the PCRs' current values. Flushed on error.
    fn pcr_policy_session(
        ctx: &mut Context,
        primary: KeyHandle,
        pcrs: &[u8],
        trial: bool,
    ) -> Result<AuthSession, KeyStoreError> {
        let session = ctx
            .start_auth_session(
                Some(primary),
                None,
                None,
                if trial {
                    SessionType::Trial
                } else {
                    SessionType::Policy
                },
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(err("start policy session"))?
            .ok_or_else(|| unavailable("tpm: no policy session returned"))?;
        let run = |ctx: &mut Context| -> Result<(), KeyStoreError> {
            let (attrs, mask) = SessionAttributesBuilder::new()
                .with_decrypt(true)
                .with_encrypt(true)
                .build();
            ctx.tr_sess_set_attributes(session, attrs, mask)
                .map_err(err("policy session attributes"))?;
            let policy = PolicySession::try_from(session).map_err(err("policy session"))?;
            ctx.policy_pcr(policy, Digest::default(), pcr_selection(pcrs)?)
                .map_err(err("PolicyPCR"))
        };
        if let Err(e) = run(ctx) {
            let _ = ctx.flush_context(SessionHandle::from(session).into());
            return Err(e);
        }
        Ok(session)
    }

    /// The policy digest for `pcrs` at their current values.
    fn pcr_policy_digest(
        ctx: &mut Context,
        primary: KeyHandle,
        pcrs: &[u8],
    ) -> Result<Digest, KeyStoreError> {
        let trial = pcr_policy_session(ctx, primary, pcrs, true)?;
        let digest = PolicySession::try_from(trial)
            .map_err(err("trial session"))
            .and_then(|p| ctx.policy_get_digest(p).map_err(err("policy digest")));
        let _ = ctx.flush_context(SessionHandle::from(trial).into());
        digest
    }

    /// Sealed-object template. With a policy, only a policy session can
    /// unseal it (userWithAuth clear); without, the empty auth value can.
    fn sealed_template(policy: Option<Digest>) -> Result<Public, KeyStoreError> {
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_no_da(true)
            .with_user_with_auth(policy.is_none())
            .build()
            .map_err(err("sealed object attributes"))?;
        let builder = match policy {
            Some(digest) => PublicBuilder::new().with_auth_policy(digest),
            None => PublicBuilder::new(),
        };
        builder
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Default::default())
            .build()
            .map_err(err("sealed object template"))
    }

    pub(super) fn seal(
        seed: &[u8],
        tcti: Option<&str>,
        pcrs: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), KeyStoreError> {
        let mut ctx = context(tcti)?;
        let primary = primary_and_session(&mut ctx)?;
        let created = (|| {
            let policy = if pcrs.is_empty() {
                None
            } else {
                Some(pcr_policy_digest(&mut ctx, primary, pcrs)?)
            };
            let data = SensitiveData::try_from(seed.to_vec()).map_err(err("seed"))?;
            ctx.create(
                primary,
                sealed_template(policy)?,
                None,
                Some(data),
                None,
                None,
            )
            .map_err(err("seal"))
        })();
        release(&mut ctx, primary);
        let created = created?;
        let public = created
            .out_public
            .marshall()
            .map_err(err("marshall public"))?;
        Ok((public, created.out_private.value().to_vec()))
    }

    pub(super) fn unseal(
        public: &[u8],
        private: &[u8],
        tcti: Option<&str>,
        pcrs: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        let public = Public::unmarshall(public).map_err(err("sealed public part"))?;
        let private = Private::try_from(private.to_vec()).map_err(err("sealed private part"))?;
        let mut ctx = context(tcti)?;
        let primary = primary_and_session(&mut ctx)?;
        let result = ctx
            .load(primary, private, public)
            .map_err(err("load sealed object (sealed to a different TPM?)"))
            .and_then(|object| {
                let out = if pcrs.is_empty() {
                    ctx.unseal(object.into()).map_err(err("unseal"))
                } else {
                    unseal_with_pcr_policy(&mut ctx, primary, object, pcrs)
                };
                let _ = ctx.flush_context(object.into());
                out
            });
        release(&mut ctx, primary);
        Ok(result?.value().to_vec())
    }

    /// Unseal through a PCR policy session; a PCR that changed since seal
    /// time fails `TPM2_Unseal` with a policy error.
    fn unseal_with_pcr_policy(
        ctx: &mut Context,
        primary: KeyHandle,
        object: KeyHandle,
        pcrs: &[u8],
    ) -> Result<SensitiveData, KeyStoreError> {
        let hmac = ctx.sessions();
        let policy = pcr_policy_session(ctx, primary, pcrs, false)?;
        ctx.set_sessions((Some(policy), None, None));
        let out = ctx.unseal(object.into()).map_err(|e| {
            unavailable(format!(
                "tpm: unseal: {e} (PCR policy over {pcrs:?} not satisfied: boot state changed?)"
            ))
        });
        ctx.set_sessions(hmac);
        let _ = ctx.flush_context(SessionHandle::from(policy).into());
        out
    }

    /// Test helper: extend SHA-256 `pcr` with `data`'s digest.
    #[cfg(test)]
    pub(super) fn extend_pcr(
        pcr: u8,
        data: &[u8],
        tcti: Option<&str>,
    ) -> Result<(), KeyStoreError> {
        use tss_esapi::{handles::PcrHandle, structures::DigestValues};
        let mut ctx = context(tcti)?;
        let mut values = DigestValues::new();
        let digest = {
            use sha2::Digest as _;
            sha2::Sha256::digest(data).to_vec()
        };
        values.set(
            HashingAlgorithm::Sha256,
            Digest::try_from(digest).map_err(err("digest"))?,
        );
        let handle = PcrHandle::try_from(u32::from(pcr)).map_err(err("PCR handle"))?;
        ctx.execute_with_nullauth_session(|c| c.pcr_extend(handle, values))
            .map_err(err("PCR extend"))
    }
}

#[cfg(not(feature = "tpm"))]
mod imp {
    use super::{unavailable, KeyStoreError};

    const NOT_BUILT: &str = "TPM 2.0 backend not built — rebuild with `--features tpm` \
                             (needs the tpm2-tss library)";

    pub(super) fn seal(
        _seed: &[u8],
        _tcti: Option<&str>,
        _pcrs: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), KeyStoreError> {
        Err(unavailable(NOT_BUILT))
    }

    pub(super) fn unseal(
        _public: &[u8],
        _private: &[u8],
        _tcti: Option<&str>,
        _pcrs: &[u8],
    ) -> Result<Vec<u8>, KeyStoreError> {
        Err(unavailable(NOT_BUILT))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};

    fn key() -> SigningKey {
        SigningKey::generate(&mut UnwrapErr(SysRng))
    }

    #[test]
    fn open_rejects_bad_sealed_files_before_touching_a_tpm() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.tpm.json");
        assert!(TpmKeyStore::open(&path, Some("device:/nonexistent")).is_err());

        let good = SealedKeyFile {
            format: SEALED_FORMAT.into(),
            kid: "k".into(),
            public_key: STANDARD.encode([0u8; 32]),
            tpm_public: STANDARD.encode(b"x"),
            tpm_private: STANDARD.encode(b"y"),
            pcrs: vec![],
        };
        for (bad, needle) in [
            (
                SealedKeyFile {
                    format: "other/1".into(),
                    ..good.clone()
                },
                "format",
            ),
            (
                SealedKeyFile {
                    public_key: "!!".into(),
                    ..good.clone()
                },
                "not base64",
            ),
            (
                SealedKeyFile {
                    public_key: STANDARD.encode([0u8; 31]),
                    ..good.clone()
                },
                "32 bytes",
            ),
        ] {
            std::fs::write(&path, serde_json::to_string(&bad).unwrap()).unwrap();
            let err = TpmKeyStore::open(&path, Some("device:/nonexistent")).unwrap_err();
            assert!(err.to_string().contains(needle), "{needle}: {err}");
        }
    }

    #[test]
    fn pcr_lists_parse_sort_and_range_check() {
        assert_eq!(parse_pcr_list("7, 0,4,7,2").unwrap(), vec![0, 2, 4, 7]);
        assert_eq!(parse_pcr_list("").unwrap(), Vec::<u8>::new());
        assert!(parse_pcr_list("24")
            .unwrap_err()
            .to_string()
            .contains("out of range"));
        assert!(parse_pcr_list("x")
            .unwrap_err()
            .to_string()
            .contains("not a PCR"));
        // Files from before PCR binding (no `pcrs` field) still parse.
        let old = r#"{"format":"invariant-tpm-sealed-ed25519/1","kid":"k","public_key":"","tpm_public":"","tpm_private":""}"#;
        assert!(serde_json::from_str::<SealedKeyFile>(old)
            .unwrap()
            .pcrs
            .is_empty());
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn without_feature_seal_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let err = TpmKeyStore::seal("k", &key(), &dir.path().join("k"), None).unwrap_err();
        assert!(err.to_string().contains("--features tpm"), "{err}");
    }

    /// Real TPM or `swtpm` (see the module docs): `TPM_AVAILABLE=1` plus
    /// `TCTI`; set `INVARIANT_TPM_OTHER_TCTI` to a second TPM to also check
    /// that a sealed file does not open there.
    #[cfg(feature = "tpm")]
    #[test]
    fn tpm_seal_unseal_sign_round_trip() {
        if std::env::var("TPM_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("op.tpm.json");
        let sk = key();
        TpmKeyStore::seal("op", &sk, &path, None).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        let seed_b64 = STANDARD.encode(sk.to_bytes());
        assert!(
            !text.contains(&seed_b64),
            "seed must not appear in the file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(
            TpmKeyStore::seal("op", &sk, &path, None).is_err(),
            "must not overwrite"
        );

        let store = crate::keys::open_key_store("tpm", "op", Some(&path)).unwrap();
        assert_eq!((store.kid(), store.backend_name()), ("op", "tpm"));
        assert_eq!(store.verifying_key().unwrap(), sk.verifying_key());
        let sig = store.sign(b"payload").unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&sig).unwrap();
        sk.verifying_key().verify_strict(b"payload", &sig).unwrap();

        // Another TPM (its own storage seed) cannot load the sealed object.
        if let Ok(other) = std::env::var("INVARIANT_TPM_OTHER_TCTI") {
            let err = TpmKeyStore::open(&path, Some(&other)).unwrap_err();
            assert!(err.to_string().contains("different TPM"), "{err}");
        }

        // A file whose recorded public key does not match the sealed seed
        // fails closed.
        let mut file: SealedKeyFile = serde_json::from_str(&text).unwrap();
        file.public_key = STANDARD.encode(key().verifying_key().as_bytes());
        let tampered = dir.path().join("tampered.json");
        std::fs::write(&tampered, serde_json::to_string(&file).unwrap()).unwrap();
        let err = TpmKeyStore::open(&tampered, None).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");

        // A corrupted private blob is refused by the TPM.
        let mut file: SealedKeyFile = serde_json::from_str(&text).unwrap();
        let mut private = STANDARD.decode(&file.tpm_private).unwrap();
        let last = private.len() - 1;
        private[last] ^= 0xff;
        file.tpm_private = STANDARD.encode(private);
        std::fs::write(&tampered, serde_json::to_string(&file).unwrap()).unwrap();
        assert!(TpmKeyStore::open(&tampered, None).is_err());
    }

    /// Needs a TPM or swtpm (`TPM_AVAILABLE=1`, `TCTI`). Uses PCR 23, which
    /// is application-defined and resettable, so no boot measurement is
    /// disturbed.
    #[cfg(feature = "tpm")]
    #[test]
    fn tpm_pcr_bound_key_stops_unsealing_after_the_pcr_changes() {
        if std::env::var("TPM_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("op.tpm.json");
        let sk = key();
        TpmKeyStore::seal_with_pcrs("op", &sk, &path, None, &[23, 23]).unwrap();
        let file: SealedKeyFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(file.pcrs, vec![23]);

        let store = TpmKeyStore::open(&path, None).unwrap();
        assert_eq!(store.verifying_key().unwrap(), sk.verifying_key());

        // Dropping the PCR list from the file cannot bypass the policy: the
        // object no longer accepts plain auth.
        let stripped = dir.path().join("stripped.json");
        let mut no_pcrs = file.clone();
        no_pcrs.pcrs.clear();
        std::fs::write(&stripped, serde_json::to_string(&no_pcrs).unwrap()).unwrap();
        assert!(TpmKeyStore::open(&stripped, None).is_err());

        // "Boot state" changes: the key no longer unseals.
        imp::extend_pcr(23, b"tampered boot", None).unwrap();
        let err = TpmKeyStore::open(&path, None).unwrap_err();
        assert!(err.to_string().contains("PCR policy"), "{err}");
    }
}
