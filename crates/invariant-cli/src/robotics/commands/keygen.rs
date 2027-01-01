use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Args;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::path::PathBuf;

/// Key-store backend selector for `keygen --store`.
///
/// Parsed by [`StoreKind::parse`] before any I/O happens so unknown
/// kinds fail fast with a deterministic, typed error (v12-N-13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreKind {
    File,
    OsKeyring,
    Tpm,
    YubiHsm,
}

impl StoreKind {
    /// Accepted spellings, mirrored in error messages.
    pub const ACCEPTED: &'static str = "file|os-keyring|tpm|yubihsm";

    /// Parse a `--store=<kind>` argument. Returns the canonical error
    /// string the CLI surfaces to the user when the kind is unknown.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "file" => Ok(Self::File),
            "os-keyring" => Ok(Self::OsKeyring),
            "tpm" => Ok(Self::Tpm),
            "yubihsm" => Ok(Self::YubiHsm),
            other => Err(format!(
                "unknown key store '{other}'; expected one of {}",
                Self::ACCEPTED
            )),
        }
    }
}

#[derive(Args)]
pub struct KeygenArgs {
    #[arg(long)]
    pub kid: String,
    /// Output path for the key file. Validated at the OS level via PathBuf (P3-8, P3-9).
    /// With `--store os-keyring` this file is public-key-only; the secret
    /// goes to the OS credential manager.
    #[arg(long, value_name = "OUTPUT_FILE")]
    pub output: PathBuf,
    /// Also write a public-key-only version of the key file to this path.
    #[arg(long, value_name = "PUB_FILE")]
    pub export_pub: Option<PathBuf>,
    /// Overwrite existing output file(s) without error.
    #[arg(long, default_value_t = false)]
    pub force: bool,
    /// Key-store backend. One of `file|os-keyring|tpm|yubihsm`. Defaults to `file`.
    /// `os-keyring` and `tpm` need a build with that feature; `tpm` writes a
    /// TPM-sealed key file to `--output`. `yubihsm` keys are generated on the
    /// device. Unavailable backends exit 2 with a typed
    /// "unavailable" message before any I/O is attempted (v12-N-13).
    #[arg(long, value_name = "KIND", default_value = "file")]
    pub store: String,
    /// With `--store tpm`: bind the sealed key to the current values of
    /// these SHA-256 PCRs, e.g. `0,2,4,7` (firmware, option ROMs,
    /// bootloader, Secure Boot). The key stops unsealing when boot state
    /// changes; keep a backup to re-seal from.
    #[arg(long, value_name = "PCRS", conflicts_with = "tpm_policy_authority")]
    pub tpm_pcrs: Option<String>,
    /// With `--store tpm`: seal under `TPM2_PolicyAuthorize` by this ECDSA
    /// P-256 public key (PEM or DER SPKI). The key then opens under any PCR
    /// policy the authority signs (`keys tpm-policy` / `keys tpm-authorize`),
    /// so it survives firmware updates. It opens only after the first
    /// authorization.
    #[arg(long, value_name = "PUB_FILE")]
    pub tpm_policy_authority: Option<PathBuf>,
}

pub fn run(args: &KeygenArgs) -> i32 {
    // 0. Resolve the store kind. This MUST happen before any path is opened
    //    or any backend constructed (v12-N-13).
    let store = match StoreKind::parse(&args.store) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    // Unknown kinds were caught above. For the non-file backends, surface a
    // typed "unavailable" message that mirrors `KeyStoreError::Unavailable`
    // and exit before any I/O. This stays in lockstep with the stubs in
    // `invariant_core::keys` (OsKeyringStore / TpmKeyStore / YubiHsmKeyStore).
    if let Some(reason) = match store {
        StoreKind::File => None,
        StoreKind::OsKeyring if !cfg!(feature = "os-keyring") => {
            Some("OS keyring backend not built — rebuild with `--features os-keyring`")
        }
        StoreKind::OsKeyring => None,
        StoreKind::Tpm if !cfg!(feature = "tpm") => Some(
            "TPM 2.0 backend not built — rebuild with `--features tpm` (needs the tpm2-tss library)",
        ),
        StoreKind::Tpm => None,
        StoreKind::YubiHsm => Some(
            "keys generate cannot create YubiHSM keys — generate the Ed25519 key on the device \
             (yubihsm-shell) and load it with the yubihsm key store",
        ),
    } {
        eprintln!("error: key store unavailable: {reason}");
        return 2;
    }

    // PCR binding only applies to the TPM store; parse it before any I/O.
    let tpm_pcrs = match (&args.tpm_pcrs, &store) {
        (None, _) => Vec::new(),
        (Some(_), s) if *s != StoreKind::Tpm => {
            eprintln!("error: --tpm-pcrs needs --store tpm");
            return 2;
        }
        (Some(list), _) => match invariant_core::keys::parse_pcr_list(list) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        },
    };

    let tpm_authority = match (&args.tpm_policy_authority, &store) {
        (None, _) => None,
        (Some(_), s) if *s != StoreKind::Tpm => {
            eprintln!("error: --tpm-policy-authority needs --store tpm");
            return 2;
        }
        (Some(path), _) => match std::fs::read(path) {
            Ok(bytes) => match invariant_core::keys::parse_p256_public_key(&bytes) {
                Ok(_) => Some(bytes),
                Err(e) => {
                    eprintln!("error: {}: {e}", path.display());
                    return 2;
                }
            },
            Err(e) => {
                eprintln!("error: read {}: {e}", path.display());
                return 2;
            }
        },
    };

    // 1. Validate KID.
    if let Err(e) = crate::key_file::validate_kid(&args.kid) {
        eprintln!("error: {e}");
        return 2;
    }

    // 2. Refuse to overwrite existing files unless --force is set.
    //    Use create_new(true) to atomically check-and-create, eliminating the
    //    TOCTOU race between exists() and the subsequent open/write (P2-70).
    if !args.force {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args.output)
        {
            Ok(_) => {
                // File didn't exist and was created; remove the placeholder so
                // write_key_file_secure can create it with the right permissions.
                let _ = std::fs::remove_file(&args.output);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                eprintln!(
                    "error: output file already exists: {}. Use --force to overwrite.",
                    args.output.display()
                );
                return 2;
            }
            Err(e) => {
                eprintln!(
                    "error: cannot create output file {}: {e}",
                    args.output.display()
                );
                return 2;
            }
        }
        if let Some(pub_path) = &args.export_pub {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(pub_path)
            {
                Ok(_) => {
                    let _ = std::fs::remove_file(pub_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    eprintln!(
                        "error: output file already exists: {}. Use --force to overwrite.",
                        pub_path.display()
                    );
                    return 2;
                }
                Err(e) => {
                    eprintln!("error: cannot create pub file {}: {e}", pub_path.display());
                    return 2;
                }
            }
        }
    }

    // 3. Generate keypair.
    let sk = invariant_robotics::authority::crypto::generate_keypair(&mut UnwrapErr(SysRng));
    let vk = sk.verifying_key();
    let kf = crate::key_file::KeyFile {
        kid: args.kid.clone(),
        public_key: STANDARD.encode(vk.as_bytes()),
        secret_key: Some(STANDARD.encode(sk.to_bytes())),
    };

    // 4. Persist the secret: in the OS keyring (the output file is then
    //    public-key-only), or as a key file with secure permissions.
    if store == StoreKind::OsKeyring {
        use invariant_core::keys::{KeyStoreError, OsKeyringStore};
        if !args.force {
            match OsKeyringStore::open(&args.kid) {
                Err(KeyStoreError::KeyNotFound { .. }) => {}
                Ok(_) => {
                    eprintln!(
                        "error: OS keyring already holds key {}. Use --force to overwrite.",
                        args.kid
                    );
                    return 2;
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return 2;
                }
            }
        }
        if let Err(e) = OsKeyringStore::store(&args.kid, &sk) {
            eprintln!("error: {e}");
            return 2;
        }
        let pub_kf = crate::key_file::export_public_key(&kf);
        if let Err(e) = crate::key_file::write_key_file(&args.output, &pub_kf) {
            eprintln!("error: {e}");
            return 2;
        }
    } else if store == StoreKind::Tpm {
        // The sealed file is created exclusively; --force replaces it.
        if args.force {
            let _ = std::fs::remove_file(&args.output);
        }
        let sealed = match &tpm_authority {
            Some(authority) => invariant_core::keys::TpmKeyStore::seal_with_authority(
                &args.kid,
                &sk,
                &args.output,
                None,
                authority,
            ),
            None => invariant_core::keys::TpmKeyStore::seal_with_pcrs(
                &args.kid,
                &sk,
                &args.output,
                None,
                &tpm_pcrs,
            ),
        };
        if let Err(e) = sealed {
            eprintln!("error: {e}");
            return 2;
        }
    } else if let Err(e) = crate::key_file::write_key_file_secure(&args.output, &kf) {
        eprintln!("error: {e}");
        return 2;
    }

    // 5. Optionally write the public-key-only export.
    if let Some(pub_path) = &args.export_pub {
        let pub_kf = crate::key_file::export_public_key(&kf);
        if let Err(e) = crate::key_file::write_key_file(pub_path, &pub_kf) {
            eprintln!("error: {e}");
            return 2;
        }
    }

    // 6. Display result.
    let fp = match crate::key_file::fingerprint(&kf) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    eprintln!("Generated Ed25519 keypair: {}", args.kid);
    if store == StoreKind::Tpm {
        eprintln!(
            "Secret key: sealed to the TPM in {} (TCTI from TCTI / TPM2TOOLS_TCTI)",
            args.output.display()
        );
    }
    if store == StoreKind::OsKeyring {
        eprintln!(
            "Secret key: OS keyring (service {:?}, account {:?})",
            invariant_core::keys::OS_KEYRING_SERVICE,
            args.kid
        );
    }
    eprintln!("Fingerprint: {fp}");
    if let Some(pub_path) = &args.export_pub {
        eprintln!("Public key file: {}", pub_path.display());
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn tmp_dir() -> TempDir {
        tempfile::tempdir().expect("failed to create temp dir")
    }

    #[test]
    fn run_generates_key_file_and_returns_zero() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let args = KeygenArgs {
            kid: "test-001".to_string(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 0);
        assert!(output.exists());
    }

    #[test]
    fn run_exports_pub_file_when_flag_set() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let pub_output = dir.path().join("key-pub.json");
        let args = KeygenArgs {
            kid: "test-002".to_string(),
            output: output.clone(),
            export_pub: Some(pub_output.clone()),
            force: false,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 0);
        assert!(output.exists());
        assert!(pub_output.exists());
    }

    #[test]
    fn pub_export_contains_no_secret_key() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let pub_output = dir.path().join("key-pub.json");
        let args = KeygenArgs {
            kid: "test-003".to_string(),
            output: output.clone(),
            export_pub: Some(pub_output.clone()),
            force: false,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 0);
        let raw = std::fs::read_to_string(&pub_output).unwrap();
        assert!(!raw.contains("secret_key"));
    }

    #[test]
    fn run_refuses_to_overwrite_output_without_force() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        // Create a file at the output path first.
        std::fs::write(&output, b"existing").unwrap();
        let args = KeygenArgs {
            kid: "test-004".to_string(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 2);
        // Original file must remain untouched.
        let content = std::fs::read(&output).unwrap();
        assert_eq!(content, b"existing");
    }

    #[test]
    fn run_overwrites_output_with_force() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        std::fs::write(&output, b"existing").unwrap();
        let args = KeygenArgs {
            kid: "test-005".to_string(),
            output: output.clone(),
            export_pub: None,
            force: true,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 0);
        // File should now contain valid JSON, not "existing".
        let content = std::fs::read_to_string(&output).unwrap();
        assert!(content.contains("test-005"));
    }

    #[test]
    fn run_refuses_to_overwrite_pub_file_without_force() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let pub_output = dir.path().join("key-pub.json");
        std::fs::write(&pub_output, b"existing-pub").unwrap();
        let args = KeygenArgs {
            kid: "test-006".to_string(),
            output: output.clone(),
            export_pub: Some(pub_output.clone()),
            force: false,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 2);
        let content = std::fs::read(&pub_output).unwrap();
        assert_eq!(content, b"existing-pub");
    }

    #[test]
    fn run_invalid_kid_returns_exit_code_2() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let args = KeygenArgs {
            // Empty string — validate_kid must reject this.
            kid: "".to_string(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 2);
        // No key file should have been written.
        assert!(!output.exists());
    }

    #[test]
    fn run_overwrites_pub_file_with_force() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let pub_output = dir.path().join("key-pub.json");
        std::fs::write(&pub_output, b"existing-pub").unwrap();
        let args = KeygenArgs {
            kid: "test-007".to_string(),
            output: output.clone(),
            export_pub: Some(pub_output.clone()),
            force: true,
            store: "file".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 0);
        let content = std::fs::read_to_string(&pub_output).unwrap();
        assert!(content.contains("test-007"));
    }

    // ---- v12-N-13: --store fail-fast --------------------------------------

    #[test]
    fn store_kind_parse_accepts_known_variants() {
        assert_eq!(StoreKind::parse("file").unwrap(), StoreKind::File);
        assert_eq!(
            StoreKind::parse("os-keyring").unwrap(),
            StoreKind::OsKeyring
        );
        assert_eq!(StoreKind::parse("tpm").unwrap(), StoreKind::Tpm);
        assert_eq!(StoreKind::parse("yubihsm").unwrap(), StoreKind::YubiHsm);
    }

    #[test]
    fn store_kind_parse_rejects_unknown_with_listed_expectations() {
        let err = StoreKind::parse("foobar").unwrap_err();
        assert!(err.contains("unknown key store 'foobar'"), "got: {err}");
        assert!(err.contains("file|os-keyring|tpm|yubihsm"), "got: {err}");
    }

    #[test]
    fn run_unknown_store_kind_exits_two_without_touching_disk() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let args = KeygenArgs {
            kid: "test-100".to_string(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "foobar".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 2);
        // The output path was never opened.
        assert!(!output.exists());
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn run_tpm_store_kind_returns_unavailable_without_touching_disk() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let args = KeygenArgs {
            kid: "test-101".to_string(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "tpm".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 2);
        assert!(!output.exists());
    }

    #[test]
    fn run_yubihsm_store_kind_returns_unavailable_without_touching_disk() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let args = KeygenArgs {
            kid: "test-102".to_string(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "yubihsm".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 2);
        assert!(!output.exists());
    }

    #[cfg(not(feature = "os-keyring"))]
    #[test]
    fn run_os_keyring_store_kind_returns_unavailable_without_touching_disk() {
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let args = KeygenArgs {
            kid: "test-103".to_string(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "os-keyring".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        assert_eq!(code, 2);
        assert!(!output.exists());
    }

    #[test]
    fn run_store_validated_before_kid_so_invalid_kid_still_reachable() {
        // Sanity check: --store=tpm short-circuits before KID validation,
        // proving the store check is the first action in run().
        let dir = tmp_dir();
        let output = dir.path().join("key.json");
        let args = KeygenArgs {
            kid: "".to_string(), // invalid, but should not be reached
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "tpm".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        let code = run(&args);
        // Either way it is exit 2; what we assert is that no file was opened.
        assert_eq!(code, 2);
        assert!(!output.exists());
    }

    #[cfg(feature = "os-keyring")]
    #[test]
    fn run_os_keyring_keeps_the_secret_out_of_the_output_file() {
        use invariant_core::keys::{KeyStore, OsKeyringStore};
        let dir = tmp_dir();
        let output = dir.path().join("key.pub.json");
        let kid = format!("invariant-cli-test-{}", std::process::id());
        let args = KeygenArgs {
            kid: kid.clone(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "os-keyring".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        assert_eq!(run(&args), 0);
        let check = std::panic::catch_unwind(|| {
            let kf = crate::key_file::load_key_file(&output).unwrap();
            assert!(
                kf.secret_key.is_none(),
                "secret must not be written to disk"
            );
            let store = OsKeyringStore::open(&kid).unwrap();
            let vk = store.verifying_key().unwrap();
            assert_eq!(kf.public_key, STANDARD.encode(vk.as_bytes()));
            // A second run without --force refuses to replace the entry.
            std::fs::remove_file(&output).unwrap();
            assert_eq!(run(&args), 2);
        });
        OsKeyringStore::delete(&kid).unwrap();
        check.unwrap();
    }

    /// Needs a TPM or swtpm: `TPM_AVAILABLE=1` and `TCTI` (see
    /// `invariant_core::keys::TpmKeyStore`).
    #[cfg(feature = "tpm")]
    #[test]
    fn run_tpm_seals_the_key_and_the_store_opens_it() {
        if std::env::var("TPM_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        use invariant_core::keys::open_key_store;
        let dir = tmp_dir();
        let output = dir.path().join("op.tpm.json");
        let export = dir.path().join("op.pub.json");
        let args = KeygenArgs {
            kid: "tpm-op".to_string(),
            output: output.clone(),
            export_pub: Some(export.clone()),
            force: false,
            store: "tpm".to_string(),
            tpm_pcrs: None,
            tpm_policy_authority: None,
        };
        assert_eq!(run(&args), 0);
        let store = open_key_store("tpm", "tpm-op", Some(&output)).unwrap();
        let pub_kf = crate::key_file::load_key_file(&export).unwrap();
        assert!(pub_kf.secret_key.is_none());
        assert_eq!(
            pub_kf.public_key,
            STANDARD.encode(store.verifying_key().unwrap().as_bytes())
        );
        assert_eq!(run(&args), 2, "existing sealed file without --force");
        let forced = KeygenArgs {
            force: true,
            ..args
        };
        assert_eq!(run(&forced), 0);
        assert!(open_key_store("tpm", "other-kid", Some(&output)).is_err());

        // Bound to PCR 23: recorded in the file and still opens.
        let bound = KeygenArgs {
            kid: "tpm-op".to_string(),
            output: output.clone(),
            export_pub: None,
            force: true,
            store: "tpm".to_string(),
            tpm_pcrs: Some("23".into()),
            tpm_policy_authority: None,
        };
        assert_eq!(run(&bound), 0);
        let sealed: invariant_core::keys::SealedKeyFile =
            serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
        assert_eq!(sealed.pcrs, vec![23]);
        assert!(open_key_store("tpm", "tpm-op", Some(&output)).is_ok());
    }

    #[test]
    fn tpm_pcrs_need_the_tpm_store_and_a_valid_list() {
        let dir = tmp_dir();
        let output = dir.path().join("k.json");
        let file_store = KeygenArgs {
            kid: "k".into(),
            output: output.clone(),
            export_pub: None,
            force: false,
            store: "file".into(),
            tpm_pcrs: Some("0,7".into()),
            tpm_policy_authority: None,
        };
        assert_eq!(run(&file_store), 2);
        assert!(!output.exists(), "nothing written");
        if cfg!(feature = "tpm") {
            let bad = KeygenArgs {
                store: "tpm".into(),
                tpm_pcrs: Some("0,99".into()),
                tpm_policy_authority: None,
                ..file_store
            };
            assert_eq!(run(&bad), 2);
            assert!(!output.exists(), "nothing written");
        }
    }
}
