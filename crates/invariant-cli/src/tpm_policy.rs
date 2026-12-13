//! `invariant keys tpm-policy` / `keys tpm-authorize`: the policy-authority
//! workflow for TPM-sealed keys (see `invariant_core::keys::TpmKeyStore`).
//!
//! ```sh
//! # once, offline: the policy authority
//! openssl ecparam -name prime256v1 -genkey -noout -out authority.pem
//! openssl ec -in authority.pem -pubout -out authority.pub.pem
//! invariant keys generate --kid op --output op.tpm.json --store tpm \
//!   --tpm-policy-authority authority.pub.pem
//! # on the machine, after every firmware / bootloader change
//! invariant keys tpm-policy --sealed op.tpm.json --pcrs 0,2,4,7 \
//!   --output policy.bin
//! openssl dgst -sha256 -sign authority.pem -out policy.sig policy.bin
//! invariant keys tpm-authorize --sealed op.tpm.json --pcrs 0,2,4,7 \
//!   --signature policy.sig
//! ```

use std::path::PathBuf;

use clap::Args;
use invariant_core::keys::{parse_pcr_list, TpmKeyStore};

#[derive(Args)]
pub struct TpmPolicyArgs {
    /// TPM-sealed key file created with `--tpm-policy-authority`; its
    /// `policyRef` scopes the signature to this key.
    #[arg(long, value_name = "FILE")]
    pub sealed: PathBuf,
    /// SHA-256 PCRs, e.g. `0,2,4,7`.
    #[arg(long, value_name = "PCRS")]
    pub pcrs: String,
    /// Write the bytes to sign here: the 32-byte PCR policy digest followed
    /// by the key's `policyRef`.
    #[arg(long, value_name = "FILE")]
    pub output: PathBuf,
}

#[derive(Args)]
pub struct TpmAuthorizeArgs {
    /// TPM-sealed key file created with `--tpm-policy-authority`.
    #[arg(long, value_name = "FILE")]
    pub sealed: PathBuf,
    /// The PCRs the signed digest was computed over.
    #[arg(long, value_name = "PCRS")]
    pub pcrs: String,
    /// DER ECDSA P-256 signature by the policy authority over the digest
    /// file (`openssl dgst -sha256 -sign`).
    #[arg(long, value_name = "FILE")]
    pub signature: PathBuf,
}

/// Print the bytes to sign (hex) and write them to `--output`.
pub fn run_policy(args: &TpmPolicyArgs) -> i32 {
    let result = parse_pcr_list(&args.pcrs)
        .and_then(|pcrs| TpmKeyStore::policy_to_sign(&args.sealed, &pcrs, None))
        .map_err(|e| e.to_string())
        .and_then(|digest| {
            if args.output.exists() {
                return Err(format!("{} exists", args.output.display()));
            }
            std::fs::write(&args.output, &digest)
                .map_err(|e| format!("write {}: {e}", args.output.display()))?;
            Ok(digest)
        });
    match result {
        Ok(digest) => {
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            println!("{hex}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

/// Append an authority-signed PCR policy to a sealed key file.
pub fn run_authorize(args: &TpmAuthorizeArgs) -> i32 {
    let result = parse_pcr_list(&args.pcrs)
        .map_err(|e| e.to_string())
        .and_then(|pcrs| {
            let sig = std::fs::read(&args.signature)
                .map_err(|e| format!("read {}: {e}", args.signature.display()))?;
            TpmKeyStore::authorize_policy(&args.sealed, &pcrs, &sig).map_err(|e| e.to_string())
        });
    match result {
        Ok(()) => {
            eprintln!(
                "authorized PCR policy added to {}; it applies at the next open",
                args.sealed.display()
            );
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_inputs_exit_2_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("p.bin");
        let bad_pcrs = TpmPolicyArgs {
            sealed: dir.path().join("missing.json"),
            pcrs: "0,99".into(),
            output: out.clone(),
        };
        assert_eq!(run_policy(&bad_pcrs), 2);
        assert!(!out.exists());
        let missing = TpmAuthorizeArgs {
            sealed: dir.path().join("missing.json"),
            pcrs: "7".into(),
            signature: dir.path().join("missing.sig"),
        };
        assert_eq!(run_authorize(&missing), 2);
    }

    /// The documented workflow end to end: keygen with an authority,
    /// tpm-policy, openssl sign, tpm-authorize, then sign with the key.
    /// Needs `TPM_AVAILABLE=1`, `TCTI` and the `openssl` CLI.
    #[cfg(feature = "tpm")]
    #[test]
    fn tpm_policy_authority_workflow_via_the_cli() {
        if std::env::var("TPM_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        use crate::robotics::commands::keygen::{run as keygen, KeygenArgs};
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let s = |n: &str| p(n).to_str().unwrap().to_string();
        let openssl = |args: &[&str]| {
            let ok = std::process::Command::new("openssl")
                .args(args)
                .status()
                .unwrap();
            assert!(ok.success(), "openssl {args:?}");
        };
        openssl(&[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            &s("auth.pem"),
        ]);
        openssl(&[
            "ec",
            "-in",
            &s("auth.pem"),
            "-pubout",
            "-out",
            &s("auth.pub.pem"),
        ]);

        let gen = KeygenArgs {
            kid: "op".into(),
            output: p("op.tpm.json"),
            export_pub: None,
            force: false,
            store: "tpm".into(),
            tpm_pcrs: None,
            tpm_policy_authority: Some(p("auth.pub.pem")),
        };
        assert_eq!(keygen(&gen), 0);
        // Not usable until the authority signs a policy.
        assert!(crate::key_source::load_signer("tpm", &p("op.tpm.json"), None).is_err());

        let policy = TpmPolicyArgs {
            sealed: p("op.tpm.json"),
            pcrs: "23".into(),
            output: p("policy.bin"),
        };
        assert_eq!(run_policy(&policy), 0);
        assert_eq!(std::fs::read(p("policy.bin")).unwrap().len(), 64);
        assert_eq!(run_policy(&policy), 2, "refuses to overwrite");
        openssl(&[
            "dgst",
            "-sha256",
            "-sign",
            &s("auth.pem"),
            "-out",
            &s("policy.sig"),
            &s("policy.bin"),
        ]);
        let authorize = TpmAuthorizeArgs {
            sealed: p("op.tpm.json"),
            pcrs: "23".into(),
            signature: p("policy.sig"),
        };
        assert_eq!(run_authorize(&authorize), 0);

        let signer = crate::key_source::load_signer("tpm", &p("op.tpm.json"), None).unwrap();
        let sig = signer.identity.sign(b"m").unwrap();
        signer.verifying_key.verify_strict(b"m", &sig).unwrap();
    }
}
