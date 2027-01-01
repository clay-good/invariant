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
//! [`TpmKeyStore::seal_with_authority`] survives such updates instead: the
//! object's policy is `TPM2_PolicyAuthorize` by an offline ECDSA P-256
//! *policy authority*. Any PCR policy the authority has signed *for this
//! key* unlocks it, so after an update the operator signs the bytes from
//! [`TpmKeyStore::policy_to_sign`] (the PCR policy digest followed by the
//! key's `policyRef`, e.g. with `openssl dgst -sha256 -sign authority.pem`)
//! and appends the signature with [`TpmKeyStore::authorize_policy`]. The
//! per-key `policyRef` means one authority can serve many keys without a
//! signature for one opening another. The TPM verifies every signature
//! itself (`TPM2_VerifySignature`); the authority's secret never touches
//! this machine.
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
    /// Base64 uncompressed P-256 point (65 bytes) of the policy authority,
    /// when sealed with [`TpmKeyStore::seal_with_authority`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_authority: Option<String>,
    /// PCR policies the authority has signed; any one whose PCRs match
    /// the current boot state unseals the key. Newest last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorized_policies: Vec<AuthorizedPolicy>,
    /// Base64 `policyRef` the object's PolicyAuthorize commits to
    /// ([`policy_ref_for`] of the kid). Absent means empty, as in files
    /// sealed before per-key refs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_ref: Option<String>,
}

/// The `policyRef` binding authority signatures to one key:
/// `SHA-256("invariant/tpm-policy-ref/v1\0" || kid)`.
pub fn policy_ref_for(kid: &str) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(b"invariant/tpm-policy-ref/v1\0");
    h.update(kid.as_bytes());
    h.finalize().into()
}

/// One authority-signed PCR policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedPolicy {
    /// SHA-256 PCR indices the policy covers.
    pub pcrs: Vec<u8>,
    /// Base64 DER ECDSA P-256 signature over the policy digest followed by
    /// the file's `policyRef` ([`TpmKeyStore::policy_to_sign`]), hashed with
    /// SHA-256 as `openssl dgst -sha256 -sign` does.
    pub signature: String,
}

/// DER `SubjectPublicKeyInfo` prefix of an uncompressed P-256 key
/// (id-ecPublicKey, prime256v1, BIT STRING of 66 bytes).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Parse a P-256 public key (PEM `PUBLIC KEY` or DER SPKI, as
/// `openssl ec -pubout` writes) into its 65-byte uncompressed point.
pub fn parse_p256_public_key(bytes: &[u8]) -> Result<[u8; 65], KeyStoreError> {
    let der = match std::str::from_utf8(bytes) {
        Ok(text) if text.contains("-----BEGIN PUBLIC KEY-----") => {
            let body: String = text
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<Vec<_>>()
                .concat();
            STANDARD
                .decode(body.trim())
                .map_err(|e| unavailable(format!("tpm: policy authority PEM: {e}")))?
        }
        _ => bytes.to_vec(),
    };
    match der.strip_prefix(&P256_SPKI_PREFIX[..]) {
        Some(point) if point.len() == 65 && point[0] == 0x04 => {
            let mut out = [0u8; 65];
            out.copy_from_slice(point);
            Ok(out)
        }
        _ => Err(unavailable(
            "tpm: policy authority must be an uncompressed ECDSA P-256 public key \
             (SPKI, PEM or DER)",
        )),
    }
}

/// Parse a DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`) into
/// 32-byte big-endian `r` and `s`.
pub fn parse_p256_der_signature(der: &[u8]) -> Result<([u8; 32], [u8; 32]), KeyStoreError> {
    let bad = || unavailable("tpm: signature is not a DER ECDSA P-256 signature");
    let (&tag, rest) = der.split_first().ok_or_else(bad)?;
    let (&len, body) = rest.split_first().ok_or_else(bad)?;
    if tag != 0x30 || len as usize != body.len() || len >= 0x80 {
        return Err(bad());
    }
    let mut ints = [[0u8; 32]; 2];
    let mut cur = body;
    for out in &mut ints {
        let (&t, r) = cur.split_first().ok_or_else(bad)?;
        let (&l, r) = r.split_first().ok_or_else(bad)?;
        let l = l as usize;
        if t != 0x02 || l == 0 || l > r.len() {
            return Err(bad());
        }
        let (int, r) = r.split_at(l);
        if int[0] & 0x80 != 0 {
            return Err(bad()); // negative
        }
        let int = match int {
            [0, tail @ ..] if !tail.is_empty() && tail[0] & 0x80 != 0 => tail,
            [0, ..] if int.len() > 1 => return Err(bad()), // non-minimal
            _ => int,
        };
        if int.len() > 32 {
            return Err(bad());
        }
        out[32 - int.len()..].copy_from_slice(int);
        cur = r;
    }
    if !cur.is_empty() || ints.iter().any(|i| i.iter().all(|&b| b == 0)) {
        return Err(bad());
    }
    Ok((ints[0], ints[1]))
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
        let policy = if pcrs.is_empty() {
            imp::SealPolicy::None
        } else {
            imp::SealPolicy::Pcrs(&pcrs)
        };
        let (tpm_public, tpm_private) = imp::seal(key.as_bytes(), tcti, policy)?;
        let file = SealedKeyFile {
            format: SEALED_FORMAT.to_string(),
            kid: kid.to_string(),
            public_key: STANDARD.encode(key.verifying_key().as_bytes()),
            tpm_public: STANDARD.encode(tpm_public),
            tpm_private: STANDARD.encode(tpm_private),
            pcrs,
            policy_authority: None,
            authorized_policies: Vec::new(),
            policy_ref: None,
        };
        write_sealed(path, &file, false)
    }

    /// Seal `key` so that it unseals only under a PCR policy signed by the
    /// ECDSA P-256 `authority` (SPKI, PEM or DER). The new file holds no
    /// authorized policy yet: add one with [`authorize_policy`]
    /// (Self::authorize_policy) before [`open`](Self::open) can succeed.
    pub fn seal_with_authority(
        kid: &str,
        key: &SigningKey,
        path: &Path,
        tcti: Option<&str>,
        authority: &[u8],
    ) -> Result<(), KeyStoreError> {
        let point = parse_p256_public_key(authority)?;
        let policy_ref = policy_ref_for(kid);
        let (tpm_public, tpm_private) = imp::seal(
            key.as_bytes(),
            tcti,
            imp::SealPolicy::Authority(&point, &policy_ref),
        )?;
        let file = SealedKeyFile {
            format: SEALED_FORMAT.to_string(),
            kid: kid.to_string(),
            public_key: STANDARD.encode(key.verifying_key().as_bytes()),
            tpm_public: STANDARD.encode(tpm_public),
            tpm_private: STANDARD.encode(tpm_private),
            pcrs: Vec::new(),
            policy_authority: Some(STANDARD.encode(point)),
            authorized_policies: Vec::new(),
            policy_ref: Some(STANDARD.encode(policy_ref)),
        };
        write_sealed(path, &file, false)
    }

    /// The 32-byte `TPM2_PolicyPCR` digest over the current values of the
    /// SHA-256 `pcrs` on this TPM: what the policy authority signs.
    pub fn pcr_policy_digest(pcrs: &[u8], tcti: Option<&str>) -> Result<[u8; 32], KeyStoreError> {
        let pcrs = normalize_pcrs(pcrs)?;
        if pcrs.is_empty() {
            return Err(unavailable("tpm: a PCR policy needs at least one PCR"));
        }
        imp::pcr_policy_digest(&pcrs, tcti)
    }

    /// What the policy authority signs to authorize `pcrs` for the sealed
    /// key at `path`: the current [`pcr_policy_digest`](Self::pcr_policy_digest)
    /// followed by the file's `policyRef`.
    pub fn policy_to_sign(
        path: &Path,
        pcrs: &[u8],
        tcti: Option<&str>,
    ) -> Result<Vec<u8>, KeyStoreError> {
        let file = read_sealed(path)?;
        if file.policy_authority.is_none() {
            return Err(unavailable(format!(
                "tpm: {} was not sealed with a policy authority",
                path.display()
            )));
        }
        let policy_ref = decode_policy_ref(&file)?;
        let mut out = Self::pcr_policy_digest(pcrs, tcti)?.to_vec();
        out.extend_from_slice(&policy_ref);
        Ok(out)
    }

    /// Append an authority-signed PCR policy (DER ECDSA signature over the
    /// [`policy_to_sign`](Self::policy_to_sign) bytes for `pcrs`) to the
    /// sealed file at `path`. The TPM checks the signature at
    /// [`open`](Self::open); this only checks its form.
    pub fn authorize_policy(
        path: &Path,
        pcrs: &[u8],
        signature_der: &[u8],
    ) -> Result<(), KeyStoreError> {
        let mut file = read_sealed(path)?;
        if file.policy_authority.is_none() {
            return Err(unavailable(format!(
                "tpm: {} was not sealed with a policy authority",
                path.display()
            )));
        }
        let pcrs = normalize_pcrs(pcrs)?;
        if pcrs.is_empty() {
            return Err(unavailable("tpm: a PCR policy needs at least one PCR"));
        }
        parse_p256_der_signature(signature_der)?;
        file.authorized_policies.push(AuthorizedPolicy {
            pcrs,
            signature: STANDARD.encode(signature_der),
        });
        write_sealed(path, &file, true)
    }

    /// Unseal the key in the sealed file at `path` (see
    /// [`seal`](Self::seal) for `tcti`).
    pub fn open(path: &Path, tcti: Option<&str>) -> Result<Self, KeyStoreError> {
        let file = read_sealed(path)?;
        let decode = |name: &str, v: &str| {
            STANDARD
                .decode(v)
                .map_err(|e| unavailable(format!("tpm: `{name}` is not base64: {e}")))
        };
        let expected: [u8; 32] = decode("public_key", &file.public_key)?
            .try_into()
            .map_err(|_| unavailable("tpm: `public_key` is not 32 bytes"))?;
        let pcrs = normalize_pcrs(&file.pcrs)?;
        let mut authorized = Vec::new();
        let authority = match &file.policy_authority {
            Some(point) => {
                let point: [u8; 65] = decode("policy_authority", point)?
                    .try_into()
                    .map_err(|_| unavailable("tpm: `policy_authority` is not 65 bytes"))?;
                if !pcrs.is_empty() {
                    return Err(unavailable(
                        "tpm: a file with a policy authority must not also set `pcrs`",
                    ));
                }
                if file.authorized_policies.is_empty() {
                    return Err(unavailable(format!(
                        "tpm: {} has no authority-signed PCR policy yet (keys tpm-authorize)",
                        path.display()
                    )));
                }
                for (i, p) in file.authorized_policies.iter().enumerate() {
                    let sig = decode(&format!("authorized_policies[{i}].signature"), &p.signature)?;
                    let (r, s) = parse_p256_der_signature(&sig)?;
                    authorized.push((normalize_pcrs(&p.pcrs)?, r, s));
                }
                Some(point)
            }
            None => None,
        };
        let policy_ref = decode_policy_ref(&file)?;
        let policy = match &authority {
            Some(point) => imp::UnsealPolicy::Authorized {
                authority: point,
                policy_ref: &policy_ref,
                policies: &authorized,
            },
            None if pcrs.is_empty() => imp::UnsealPolicy::None,
            None => imp::UnsealPolicy::Pcrs(&pcrs),
        };
        let seed = imp::unseal(
            &decode("tpm_public", &file.tpm_public)?,
            &decode("tpm_private", &file.tpm_private)?,
            tcti,
            policy,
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

/// The file's `policyRef` (empty when absent; at most 32 bytes).
fn decode_policy_ref(file: &SealedKeyFile) -> Result<Vec<u8>, KeyStoreError> {
    let Some(encoded) = &file.policy_ref else {
        return Ok(Vec::new());
    };
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|e| unavailable(format!("tpm: `policy_ref` is not base64: {e}")))?;
    if bytes.len() > 32 {
        return Err(unavailable("tpm: `policy_ref` is longer than 32 bytes"));
    }
    Ok(bytes)
}

fn read_sealed(path: &Path) -> Result<SealedKeyFile, KeyStoreError> {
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
    Ok(file)
}

/// Write a sealed file with mode 0600: exclusively when `replace` is false,
/// otherwise through a temporary file renamed over `path`.
fn write_sealed(path: &Path, file: &SealedKeyFile, replace: bool) -> Result<(), KeyStoreError> {
    let json = serde_json::to_string_pretty(file)
        .map_err(|e| unavailable(format!("tpm: encode sealed file: {e}")))?;
    let err = |e: std::io::Error| unavailable(format!("tpm: write {}: {e}", path.display()));
    if !replace {
        return write_new_private(path, json.as_bytes()).map_err(err);
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    write_new_private(&tmp, json.as_bytes()).map_err(err)?;
    std::fs::rename(&tmp, path).map_err(err)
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

/// How a seed is sealed (shared by both `imp` variants). The stub never
/// reads the fields.
#[cfg_attr(not(feature = "tpm"), allow(dead_code))]
mod policy {
    pub(super) enum SealPolicy<'a> {
        None,
        Pcrs(&'a [u8]),
        /// Authority public point and policyRef.
        Authority(&'a [u8; 65], &'a [u8]),
    }

    /// One authority-signed policy: PCRs, signature r, signature s.
    pub(super) type SignedPcrPolicy = (Vec<u8>, [u8; 32], [u8; 32]);

    pub(super) enum UnsealPolicy<'a> {
        None,
        Pcrs(&'a [u8]),
        Authorized {
            authority: &'a [u8; 65],
            policy_ref: &'a [u8],
            policies: &'a [SignedPcrPolicy],
        },
    }
}

#[cfg(feature = "tpm")]
mod imp {
    pub(super) use super::policy::{SealPolicy, UnsealPolicy};
    use super::{unavailable, KeyStoreError};
    use std::str::FromStr;
    use tss_esapi::{
        attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
        constants::SessionType,
        handles::{KeyHandle, SessionHandle},
        interface_types::{
            algorithm::{HashingAlgorithm, PublicAlgorithm},
            ecc::EccCurve,
            key_bits::RsaKeyBits,
            resource_handles::Hierarchy,
            session_handles::{AuthSession, PolicySession},
        },
        structures::{
            Digest, EccParameter, EccPoint, EccScheme, EccSignature, HashScheme, KeyedHashScheme,
            Name, Nonce, PcrSelectionList, PcrSelectionListBuilder, PcrSlot, Private, Public,
            PublicBuilder, PublicEccParametersBuilder, PublicKeyedHashParameters, RsaExponent,
            SensitiveData, Signature, SymmetricDefinition, SymmetricDefinitionObject,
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
    fn pcr_policy_digest_in(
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
        seal_policy: SealPolicy<'_>,
    ) -> Result<(Vec<u8>, Vec<u8>), KeyStoreError> {
        let mut ctx = context(tcti)?;
        let primary = primary_and_session(&mut ctx)?;
        let created = (|| {
            let policy = match seal_policy {
                SealPolicy::None => None,
                SealPolicy::Pcrs(pcrs) => Some(pcr_policy_digest_in(&mut ctx, primary, pcrs)?),
                SealPolicy::Authority(point, policy_ref) => {
                    let (handle, name) = load_authority(&mut ctx, point)?;
                    let _ = ctx.flush_context(handle.into());
                    Some(policy_authorize_digest(&name, policy_ref)?)
                }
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
        policy: UnsealPolicy<'_>,
    ) -> Result<Vec<u8>, KeyStoreError> {
        let public = Public::unmarshall(public).map_err(err("sealed public part"))?;
        let private = Private::try_from(private.to_vec()).map_err(err("sealed private part"))?;
        let mut ctx = context(tcti)?;
        let primary = primary_and_session(&mut ctx)?;
        let result = ctx
            .load(primary, private, public)
            .map_err(err("load sealed object (sealed to a different TPM?)"))
            .and_then(|object| {
                let out = match policy {
                    UnsealPolicy::None => ctx.unseal(object.into()).map_err(err("unseal")),
                    UnsealPolicy::Pcrs(pcrs) => {
                        unseal_with_pcr_policy(&mut ctx, primary, object, pcrs)
                    }
                    UnsealPolicy::Authorized {
                        authority,
                        policy_ref,
                        policies,
                    } => unseal_authorized(
                        &mut ctx, primary, object, authority, policy_ref, policies,
                    ),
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

    /// Public PCR policy digest on this TPM (no primary key needed: an
    /// unsalted trial session suffices, the digest is the same).
    pub(super) fn pcr_policy_digest(
        pcrs: &[u8],
        tcti: Option<&str>,
    ) -> Result<[u8; 32], KeyStoreError> {
        let mut ctx = context(tcti)?;
        let primary = primary_and_session(&mut ctx)?;
        let digest = pcr_policy_digest_in(&mut ctx, primary, pcrs);
        release(&mut ctx, primary);
        digest?
            .value()
            .try_into()
            .map_err(|_| unavailable("tpm: policy digest is not 32 bytes"))
    }

    /// Template of the external ECDSA P-256 policy-authority key. Its TPM
    /// name (which the sealed object's policy commits to) depends on every
    /// field here, so it must never change.
    fn authority_public(point: &[u8; 65]) -> Result<Public, KeyStoreError> {
        let attributes = ObjectAttributesBuilder::new()
            .with_user_with_auth(true)
            .with_sign_encrypt(true)
            .with_decrypt(false)
            .with_restricted(false)
            .build()
            .map_err(err("authority attributes"))?;
        let params = PublicEccParametersBuilder::new_unrestricted_signing_key(
            EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        )
        .build()
        .map_err(err("authority parameters"))?;
        let coord = |b: &[u8]| EccParameter::try_from(b.to_vec()).map_err(err("authority point"));
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(params)
            .with_ecc_unique_identifier(EccPoint::new(coord(&point[1..33])?, coord(&point[33..])?))
            .build()
            .map_err(err("authority template"))
    }

    /// Load the authority's public key (owner hierarchy, so that
    /// `TPM2_VerifySignature` returns a usable ticket) and its name.
    fn load_authority(
        ctx: &mut Context,
        point: &[u8; 65],
    ) -> Result<(KeyHandle, Name), KeyStoreError> {
        let handle = ctx
            .load_external_public(authority_public(point)?, Hierarchy::Owner)
            .map_err(err("load policy authority (not a valid P-256 point?)"))?;
        match ctx.tr_get_name(handle.into()) {
            Ok(name) => Ok((handle, name)),
            Err(e) => {
                let _ = ctx.flush_context(handle.into());
                Err(err("policy authority name")(e))
            }
        }
    }

    /// `TPM2_PolicyAuthorize(keySign = name, policyRef)` from a fresh
    /// session: `H(H(0^32 || TPM_CC_PolicyAuthorize || name) || policyRef)`
    /// (TPM 2.0 Part 3, 23.16).
    fn policy_authorize_digest(name: &Name, policy_ref: &[u8]) -> Result<Digest, KeyStoreError> {
        use sha2::{Digest as _, Sha256};
        const TPM_CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;
        let mut h = Sha256::new();
        h.update([0u8; 32]);
        h.update(TPM_CC_POLICY_AUTHORIZE.to_be_bytes());
        h.update(name.value());
        let step1 = h.finalize();
        let mut h = Sha256::new();
        h.update(step1);
        h.update(policy_ref);
        let step2 = h.finalize();
        Digest::try_from(step2.to_vec()).map_err(err("policy digest"))
    }

    /// Try each authority-signed PCR policy, newest first: PolicyPCR, then
    /// the TPM verifies the authority's signature over that digest and
    /// PolicyAuthorize swaps it for the sealed object's policy.
    fn unseal_authorized(
        ctx: &mut Context,
        primary: KeyHandle,
        object: KeyHandle,
        authority: &[u8; 65],
        policy_ref: &[u8],
        policies: &[super::policy::SignedPcrPolicy],
    ) -> Result<SensitiveData, KeyStoreError> {
        let (auth_handle, name) = load_authority(ctx, authority)?;
        let mut failures = Vec::new();
        let mut result = None;
        for (i, (pcrs, r, s)) in policies.iter().enumerate().rev() {
            match unseal_one_authorized(
                ctx,
                primary,
                object,
                auth_handle,
                &name,
                policy_ref,
                pcrs,
                r,
                s,
            ) {
                Ok(data) => {
                    result = Some(data);
                    break;
                }
                Err(e) => failures.push(format!("policy {i} (PCRs {pcrs:?}): {e}")),
            }
        }
        let _ = ctx.flush_context(auth_handle.into());
        result.ok_or_else(|| {
            unavailable(format!(
                "tpm: no authorized PCR policy matches the current boot state: {}",
                failures.join("; ")
            ))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn unseal_one_authorized(
        ctx: &mut Context,
        primary: KeyHandle,
        object: KeyHandle,
        auth_handle: KeyHandle,
        name: &Name,
        policy_ref: &[u8],
        pcrs: &[u8],
        r: &[u8; 32],
        s: &[u8; 32],
    ) -> Result<SensitiveData, KeyStoreError> {
        use sha2::{Digest as _, Sha256};
        let hmac = ctx.sessions();
        let session = pcr_policy_session(ctx, primary, pcrs, false)?;
        let run = |ctx: &mut Context| -> Result<SensitiveData, KeyStoreError> {
            let policy = PolicySession::try_from(session).map_err(err("policy session"))?;
            let approved = ctx
                .policy_get_digest(policy)
                .map_err(err("policy digest"))?;
            // aHash = H(approvedPolicy || policyRef)
            let mut h = Sha256::new();
            h.update(approved.value());
            h.update(policy_ref);
            let ahash = Digest::try_from(h.finalize().to_vec()).map_err(err("aHash"))?;
            let signature = Signature::EcDsa(
                EccSignature::create(
                    HashingAlgorithm::Sha256,
                    EccParameter::try_from(r.to_vec()).map_err(err("signature r"))?,
                    EccParameter::try_from(s.to_vec()).map_err(err("signature s"))?,
                )
                .map_err(err("signature"))?,
            );
            let ticket = ctx
                .verify_signature(auth_handle, ahash, signature)
                .map_err(err(
                    "authority signature does not verify for these PCR values",
                ))?;
            let policy_ref = Nonce::try_from(policy_ref.to_vec()).map_err(err("policyRef"))?;
            ctx.policy_authorize(policy, approved, policy_ref, name, ticket)
                .map_err(err("PolicyAuthorize"))?;
            ctx.set_sessions((Some(session), None, None));
            ctx.unseal(object.into()).map_err(err("unseal"))
        };
        let out = run(ctx);
        ctx.set_sessions(hmac);
        let _ = ctx.flush_context(SessionHandle::from(session).into());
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
    pub(super) use super::policy::{SealPolicy, UnsealPolicy};
    use super::{unavailable, KeyStoreError};

    const NOT_BUILT: &str = "TPM 2.0 backend not built — rebuild with `--features tpm` \
                             (needs the tpm2-tss library)";

    pub(super) fn seal(
        _seed: &[u8],
        _tcti: Option<&str>,
        _policy: SealPolicy<'_>,
    ) -> Result<(Vec<u8>, Vec<u8>), KeyStoreError> {
        Err(unavailable(NOT_BUILT))
    }

    pub(super) fn pcr_policy_digest(
        _pcrs: &[u8],
        _tcti: Option<&str>,
    ) -> Result<[u8; 32], KeyStoreError> {
        Err(unavailable(NOT_BUILT))
    }

    pub(super) fn unseal(
        _public: &[u8],
        _private: &[u8],
        _tcti: Option<&str>,
        _policy: UnsealPolicy<'_>,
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
            policy_authority: None,
            authorized_policies: vec![],
            policy_ref: None,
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

    const AUTHORITY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEvmHp3qIx5pU3aGWhNP5SyJQqFHP
CF4y+Oj9eMBnXpUqGjcwrqhyoGV2fuKDtM2yuIQL6RXhO8sB04fhNwgkPg==
-----END PUBLIC KEY-----
";
    /// `openssl dgst -sha256 -sign` output: 32-byte r, 33-byte s (leading 0).
    const SIG_DER_HEX: &str = "3045022026d253dc59e7ab9bcd806864f4b19cb7d4853c1cb080e5a2f45bc2ff198a8924022100ab9ab8836063622a210dcafe75616faec0a678ac2f0069de2522fab4f5977cdc";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn parses_openssl_p256_public_keys_and_rejects_others() {
        let point = parse_p256_public_key(AUTHORITY_PEM.as_bytes()).unwrap();
        assert_eq!(point[0], 0x04);
        assert_eq!(&point[1..4], &[0x12, 0xf9, 0x87]);
        // DER form gives the same point.
        let der = STANDARD
            .decode(
                AUTHORITY_PEM
                    .lines()
                    .filter(|l| !l.starts_with("-----"))
                    .collect::<String>(),
            )
            .unwrap();
        assert_eq!(parse_p256_public_key(&der).unwrap(), point);
        // Truncated, wrong curve OID byte, compressed point: rejected.
        assert!(parse_p256_public_key(&der[..90]).is_err());
        let mut wrong = der.clone();
        wrong[25 - 6] ^= 1;
        assert!(parse_p256_public_key(&wrong).is_err());
        let mut compressed = der.clone();
        compressed[26] = 0x02;
        assert!(parse_p256_public_key(&compressed).is_err());
    }

    #[test]
    fn parses_der_ecdsa_signatures_strictly() {
        let der = unhex(SIG_DER_HEX);
        let (r, s) = parse_p256_der_signature(&der).unwrap();
        assert_eq!(&r[..2], &[0x26, 0xd2]);
        assert_eq!(&s[..2], &[0xab, 0x9a]); // leading 0x00 stripped
                                            // Short integers are left-padded.
        let short = unhex("3006020101020102");
        let (r, s) = parse_p256_der_signature(&short).unwrap();
        assert_eq!((r[31], s[31], r[30]), (1, 2, 0));
        for bad in [
            "",
            "3006020101020102ff", // trailing byte
            "3106020101020102",   // wrong tag
            "3006020100020102",   // r = 0
            "300702020001020102", // non-minimal r
            "3006020181020102",   // negative r
            "302802210101010101010101010101010101010101010101010101010101010101010102010102", // 33-byte r
        ] {
            assert!(parse_p256_der_signature(&unhex(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn policy_refs_differ_per_key_and_old_files_mean_empty() {
        assert_ne!(policy_ref_for("a"), policy_ref_for("b"));
        assert_eq!(policy_ref_for("a"), policy_ref_for("a"));
        let mut file = SealedKeyFile {
            format: SEALED_FORMAT.into(),
            kid: "k".into(),
            public_key: String::new(),
            tpm_public: String::new(),
            tpm_private: String::new(),
            pcrs: vec![],
            policy_authority: None,
            authorized_policies: vec![],
            policy_ref: None,
        };
        assert!(decode_policy_ref(&file).unwrap().is_empty());
        file.policy_ref = Some(STANDARD.encode([7u8; 33]));
        assert!(decode_policy_ref(&file).is_err());
    }

    #[test]
    fn authorize_policy_needs_an_authority_file_and_a_valid_signature() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.tpm.json");
        let mut file = SealedKeyFile {
            format: SEALED_FORMAT.into(),
            kid: "k".into(),
            public_key: STANDARD.encode([0u8; 32]),
            tpm_public: STANDARD.encode(b"x"),
            tpm_private: STANDARD.encode(b"y"),
            pcrs: vec![],
            policy_authority: None,
            authorized_policies: vec![],
            policy_ref: None,
        };
        write_sealed(&path, &file, false).unwrap();
        let sig = unhex(SIG_DER_HEX);
        let err = TpmKeyStore::authorize_policy(&path, &[7], &sig).unwrap_err();
        assert!(err.to_string().contains("policy authority"), "{err}");

        let point = parse_p256_public_key(AUTHORITY_PEM.as_bytes()).unwrap();
        file.policy_authority = Some(STANDARD.encode(point));
        std::fs::remove_file(&path).unwrap();
        write_sealed(&path, &file, false).unwrap();
        // No policy yet: open says so before touching a TPM.
        let err = TpmKeyStore::open(&path, Some("device:/nonexistent")).unwrap_err();
        assert!(err.to_string().contains("no authority-signed"), "{err}");

        assert!(TpmKeyStore::authorize_policy(&path, &[], &sig).is_err());
        assert!(TpmKeyStore::authorize_policy(&path, &[7], b"junk").is_err());
        TpmKeyStore::authorize_policy(&path, &[7, 0], &sig).unwrap();
        TpmKeyStore::authorize_policy(&path, &[4], &sig).unwrap();
        let back = read_sealed(&path).unwrap();
        assert_eq!(back.authorized_policies.len(), 2);
        assert_eq!(back.authorized_policies[0].pcrs, vec![0, 7]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Authority files must not also carry plain `pcrs`.
        let mut mixed = back.clone();
        mixed.pcrs = vec![1];
        let mixed_path = dir.path().join("mixed.json");
        write_sealed(&mixed_path, &mixed, false).unwrap();
        let err = TpmKeyStore::open(&mixed_path, Some("device:/nonexistent")).unwrap_err();
        assert!(err.to_string().contains("must not also set"), "{err}");
    }

    /// Needs a TPM or swtpm (`TPM_AVAILABLE=1`, `TCTI`) and the `openssl`
    /// CLI, which plays the offline policy authority. Uses PCR 23.
    #[cfg(feature = "tpm")]
    #[test]
    fn tpm_policy_authorize_survives_a_signed_boot_state_change() {
        if std::env::var("TPM_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let d = |n: &str| dir.path().join(n);
        let openssl = |args: &[&str]| {
            let st = Command::new("openssl")
                .args(args)
                .status()
                .expect("openssl");
            assert!(st.success(), "openssl {args:?}");
        };
        let p = |n: &str| d(n).to_str().unwrap().to_string();
        for who in ["auth", "rogue"] {
            openssl(&[
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                &p(&format!("{who}.pem")),
            ]);
        }
        openssl(&[
            "ec",
            "-in",
            &p("auth.pem"),
            "-pubout",
            "-out",
            &p("auth.pub.pem"),
        ]);
        let sign = |who: &str, message: &[u8], out: &str| -> Vec<u8> {
            std::fs::write(d("digest.bin"), message).unwrap();
            openssl(&[
                "dgst",
                "-sha256",
                "-sign",
                &p(&format!("{who}.pem")),
                "-out",
                &p(out),
                &p("digest.bin"),
            ]);
            std::fs::read(d(out)).unwrap()
        };

        let sk = key();
        let sealed = d("op.tpm.json");
        TpmKeyStore::seal_with_authority(
            "op",
            &sk,
            &sealed,
            None,
            &std::fs::read(d("auth.pub.pem")).unwrap(),
        )
        .unwrap();

        // A second key under the same authority, for the cross-key check.
        let other = d("other.tpm.json");
        TpmKeyStore::seal_with_authority(
            "other",
            &key(),
            &other,
            None,
            &std::fs::read(d("auth.pub.pem")).unwrap(),
        )
        .unwrap();

        // A signature by anyone but the authority does not unlock it.
        let digest = TpmKeyStore::policy_to_sign(&sealed, &[23], None).unwrap();
        assert_eq!(digest.len(), 64, "digest || policyRef");
        assert_eq!(&digest[32..], &policy_ref_for("op"));
        TpmKeyStore::authorize_policy(&sealed, &[23], &sign("rogue", &digest, "rogue.sig"))
            .unwrap();
        let err = TpmKeyStore::open(&sealed, None).unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err}");

        // The authority's signature for the current PCR 23 does.
        TpmKeyStore::authorize_policy(&sealed, &[23], &sign("auth", &digest, "v1.sig")).unwrap();
        let store = TpmKeyStore::open(&sealed, None).unwrap();
        assert_eq!(store.verifying_key().unwrap(), sk.verifying_key());

        // The authority's signature for key "other" does not open "op":
        // the policyRef differs.
        let for_other = TpmKeyStore::policy_to_sign(&other, &[23], None).unwrap();
        assert_eq!(&for_other[..32], &digest[..32], "same PCR digest");
        let cross = d("cross.tpm.json");
        std::fs::copy(&sealed, &cross).unwrap();
        let mut cross_file = read_sealed(&cross).unwrap();
        cross_file.authorized_policies.clear();
        write_sealed(&cross, &cross_file, true).unwrap();
        TpmKeyStore::authorize_policy(&cross, &[23], &sign("auth", &for_other, "x.sig")).unwrap();
        let err = TpmKeyStore::open(&cross, None).unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err}");

        // "Firmware update": PCR 23 changes, the signed policy no longer matches.
        imp::extend_pcr(23, b"firmware v2", None).unwrap();
        let err = TpmKeyStore::open(&sealed, None).unwrap_err();
        assert!(
            err.to_string().contains("no authorized PCR policy matches"),
            "{err}"
        );

        // The authority signs the new state; the same sealed key opens again.
        let digest2 = TpmKeyStore::policy_to_sign(&sealed, &[23], None).unwrap();
        assert_ne!(digest, digest2);
        TpmKeyStore::authorize_policy(&sealed, &[23], &sign("auth", &digest2, "v2.sig")).unwrap();
        let store = TpmKeyStore::open(&sealed, None).unwrap();
        assert_eq!(store.verifying_key().unwrap(), sk.verifying_key());
    }
}
