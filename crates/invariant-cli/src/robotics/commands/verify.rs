use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct VerifyArgs {
    #[arg(long, value_name = "LOG_FILE")]
    pub log: PathBuf,
    #[arg(long, value_name = "PUBKEY_FILE")]
    pub pubkey: PathBuf,
    /// Optional expected RFC 6962 Merkle root over the log's `entry_hash`
    /// sequence (lowercase hex, no prefix). When supplied, the verifier
    /// recomputes the root from the parsed log and fails (exit 1) on
    /// mismatch. v11 1.6.
    #[arg(long, value_name = "HEX")]
    pub merkle_root: Option<String>,
    /// Optional expected predecessor digest for the chain's root hop
    /// (lowercase hex, no prefix or `sha256:` prefix). Shape-validated
    /// immediately (must be 64 hex chars = 32 bytes); per-entry chain
    /// extraction from the audit log is queued as a follow-up. v11 1.6.
    #[arg(long, value_name = "HEX")]
    pub predecessor_digest: Option<String>,
}

pub fn run(args: &VerifyArgs) -> i32 {
    // Load public key.
    let kf = match crate::key_file::load_key_file(&args.pubkey) {
        Ok(kf) => kf,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let (vk, _kid) = match crate::key_file::load_verifying_key(&kf) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    // Reject audit logs larger than 512 MiB before reading to avoid OOM.
    const LOG_SIZE_LIMIT: u64 = 512 * 1024 * 1024; // 512 MiB
    match std::fs::metadata(&args.log) {
        Ok(meta) if meta.len() > LOG_SIZE_LIMIT => {
            eprintln!(
                "error: audit log {:?} is too large ({} bytes; limit is {LOG_SIZE_LIMIT} bytes)",
                args.log,
                meta.len()
            );
            return 2;
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!("error: failed to stat audit log: {e}");
            return 2;
        }
    }

    // Read and verify the audit log.
    let content = match std::fs::read_to_string(&args.log) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to read audit log: {e}");
            return 2;
        }
    };
    let verified_count = match invariant_robotics::audit::verify_log(&content, &vk) {
        Ok(count) => count,
        Err(e) => {
            eprintln!("FAIL: {e}");
            return 1;
        }
    };

    // v11 1.6: --predecessor-digest — shape-validate the hex against
    // the `Pca.predecessor_digest` wire format (v11 1.2: 32 raw bytes
    // = 64 lowercase hex chars; optional `sha256:` prefix accepted).
    // Strict per-entry binding (decode every input's embedded chain,
    // walk to the root, compare to the anchor) is queued as a
    // follow-up — the immediate value is shape-failing-fast so an
    // operator can't accidentally feed in a 30-byte truncated hex.
    if let Some(hex) = &args.predecessor_digest {
        if let Err(e) = decode_root_hex(hex) {
            eprintln!("error: --predecessor-digest: {e}");
            return 2;
        }
        eprintln!(
            "note: --predecessor-digest shape OK; per-entry binding \
             extraction from the audit log is a follow-up."
        );
    }

    // v11 1.6: --merkle-root — recompute the RFC 6962 root over the log
    // and compare to the operator-supplied anchor. Mismatch → exit 1.
    if let Some(expected_hex) = &args.merkle_root {
        let expected = match decode_root_hex(expected_hex) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("error: --merkle-root: {e}");
                return 2;
            }
        };
        let computed = match merkle_root_from_log(&content) {
            Ok(root) => root,
            Err(e) => {
                eprintln!("error: failed to recompute merkle root: {e}");
                return 1;
            }
        };
        if computed != expected {
            eprintln!(
                "FAIL: merkle root mismatch — expected {}, computed {}",
                expected_hex,
                hex_lower(&computed),
            );
            return 1;
        }
        println!(
            "OK. {} entries. Hash chain intact. All signatures valid. Merkle root matches.",
            verified_count
        );
    } else {
        println!(
            "OK. {} entries. Hash chain intact. All signatures valid.",
            verified_count
        );
    }
    0
}

fn decode_root_hex(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if trimmed.len() != 64 {
        return Err(format!(
            "expected 64 hex chars (32 bytes), got {}",
            trimmed.len()
        ));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let s = &trimmed[i * 2..i * 2 + 2];
        *byte = u8::from_str_radix(s, 16).map_err(|e| format!("byte {i}: {e}"))?;
    }
    Ok(out)
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        write!(s, "{b:02x}").expect("write hex");
    }
    s
}

/// Reconstruct the RFC 6962 Merkle root over the audit log by parsing each
/// JSONL line, extracting `entry_hash`, feeding the bytes (UTF-8) into
/// `merkle::leaf_hash`, and accumulating.
///
/// The leaves are the *raw bytes of the `entry_hash` string field*, matching
/// what `AuditLogger::log` pushes via `leaf_hash(entry_hash.as_bytes())`.
fn merkle_root_from_log(jsonl: &str) -> Result<[u8; 32], String> {
    use invariant_core::merkle::{leaf_hash, MerkleAccumulator};
    let mut acc = MerkleAccumulator::new();
    for (idx, line) in jsonl.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("line {}: parse: {e}", idx + 1))?;
        let entry_hash = value
            .get("entry_hash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("line {}: missing entry_hash", idx + 1))?;
        acc.push_leaf_hash(leaf_hash(entry_hash.as_bytes()));
    }
    Ok(acc.root())
}

#[cfg(test)]
mod tests {
    use super::*;

    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::Signer;
    use invariant_core::time::Timestamp;
    use invariant_robotics::audit::AuditLogger;
    use invariant_robotics::authority::crypto::generate_keypair;
    use invariant_robotics::models::authority::Operation;
    use invariant_robotics::models::command::{Command, CommandAuthority, JointState};
    use invariant_robotics::models::verdict::{
        AuthoritySummary, CheckResult, SignedVerdict, Verdict,
    };
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use std::collections::HashMap;
    use std::io::Write;
    use tempfile::NamedTempFile;

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    fn make_command() -> Command {
        Command {
            timestamp: Timestamp::now(),
            source: "test".into(),
            sequence: 1,
            joint_states: vec![JointState {
                name: "j1".into(),
                position: 0.0,
                velocity: 1.0,
                effort: 10.0,
            }],
            delta_time: 0.01,
            end_effector_positions: vec![],
            center_of_mass: None,
            authority: CommandAuthority {
                pca_chain: String::new(),
                required_ops: vec![Operation::new("actuate:j1").unwrap()],
            },
            metadata: HashMap::new(),
            locomotion_state: None,
            end_effector_forces: vec![],
            estimated_payload_kg: None,
            signed_sensor_readings: vec![],
            zone_overrides: HashMap::new(),
            environment_state: None,
        }
    }

    fn make_signed_verdict(signing_key: &ed25519_dalek::SigningKey) -> SignedVerdict {
        let verdict = Verdict {
            approved: true,
            command_hash: "sha256:abc".into(),
            command_sequence: 1,
            timestamp: Timestamp::now(),
            checks: vec![CheckResult {
                name: "authority".into(),
                category: "authority".into(),
                passed: true,
                details: "ok".into(),
                derating: None,
            }],
            profile_name: "test_robot".into(),
            profile_hash: "sha256:def".into(),
            threat_analysis: None,
            authority_summary: AuthoritySummary {
                origin_principal: "alice".into(),
                hop_count: 1,
                operations_granted: vec!["actuate:*".into()],
                operations_required: vec!["actuate:j1".into()],
            },
        };
        let verdict_json = serde_json::to_vec(&verdict).unwrap();
        let signature = signing_key.sign(&verdict_json);
        SignedVerdict {
            verdict,
            verdict_signature: STANDARD.encode(signature.to_bytes()),
            signer_kid: "test-kid".into(),
        }
    }

    /// Write a valid audit log to a temp file using `signing_key` and return
    /// the file.
    fn write_valid_audit_log(signing_key: &ed25519_dalek::SigningKey, n: usize) -> NamedTempFile {
        let mut tmp = NamedTempFile::new().unwrap();
        let cmd = make_command();
        let verdict = make_signed_verdict(signing_key);
        let mut logger = AuditLogger::new(&mut tmp, signing_key.clone(), "test-kid".into());
        for _ in 0..n {
            logger.log(&cmd, &verdict).unwrap();
        }
        tmp.flush().unwrap();
        tmp
    }

    /// Serialize `signing_key`'s public half to a `KeyFile` JSON and write it
    /// to a temp file.
    fn write_pubkey_file(signing_key: &ed25519_dalek::SigningKey) -> NamedTempFile {
        let vk = signing_key.verifying_key();
        let kf = crate::key_file::KeyFile {
            kid: "test-kid".into(),
            public_key: STANDARD.encode(vk.as_bytes()),
            secret_key: None,
        };
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(serde_json::to_string_pretty(&kf).unwrap().as_bytes())
            .unwrap();
        tmp.flush().unwrap();
        tmp
    }

    fn args_for(log: &std::path::Path, pubkey: &std::path::Path) -> VerifyArgs {
        VerifyArgs {
            log: log.to_path_buf(),
            pubkey: pubkey.to_path_buf(),
            merkle_root: None,
            predecessor_digest: None,
        }
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    #[test]
    fn valid_log_and_pubkey_returns_0() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 3);
        let key_file = write_pubkey_file(&sk);
        let args = args_for(log_file.path(), key_file.path());
        assert_eq!(run(&args), 0);
    }

    #[test]
    fn empty_log_returns_0() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 0);
        let key_file = write_pubkey_file(&sk);
        let args = args_for(log_file.path(), key_file.path());
        assert_eq!(run(&args), 0);
    }

    #[test]
    fn nonexistent_log_returns_2() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let key_file = write_pubkey_file(&sk);
        let args = VerifyArgs {
            log: PathBuf::from("/nonexistent/audit.jsonl"),
            pubkey: key_file.path().to_path_buf(),
            merkle_root: None,
            predecessor_digest: None,
        };
        assert_eq!(run(&args), 2);
    }

    #[test]
    fn nonexistent_pubkey_returns_2() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let args = VerifyArgs {
            log: log_file.path().to_path_buf(),
            pubkey: PathBuf::from("/nonexistent/key.json"),
            merkle_root: None,
            predecessor_digest: None,
        };
        assert_eq!(run(&args), 2);
    }

    #[test]
    fn wrong_key_returns_1() {
        // Log is signed with sk1 but we verify with sk2's public key.
        let sk1 = generate_keypair(&mut UnwrapErr(SysRng));
        let sk2 = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk1, 2);
        let key_file = write_pubkey_file(&sk2);
        let args = args_for(log_file.path(), key_file.path());
        // Signature mismatch -> verify_log returns Err -> exit 1.
        assert_eq!(run(&args), 1);
    }

    #[test]
    fn invalid_pubkey_json_returns_2() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let mut bad_key_file = NamedTempFile::new().unwrap();
        writeln!(bad_key_file, "not valid json").unwrap();
        bad_key_file.flush().unwrap();
        let args = args_for(log_file.path(), bad_key_file.path());
        assert_eq!(run(&args), 2);
    }

    #[test]
    fn tampered_log_returns_1() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let key_file = write_pubkey_file(&sk);

        // Read the log, corrupt the entry_hash, write it back.
        let content = std::fs::read_to_string(log_file.path()).unwrap();
        let tampered = content.replace("sha256:", "sha256:TAMPERED");
        let mut bad_log = NamedTempFile::new().unwrap();
        bad_log.write_all(tampered.as_bytes()).unwrap();
        bad_log.flush().unwrap();

        let args = args_for(bad_log.path(), key_file.path());
        assert_eq!(run(&args), 1);
    }

    // -----------------------------------------------------------------------
    // Finding 81: Audit log size limit
    //
    // We cannot create a 512 MiB file in unit tests, so instead we test the
    // size-check logic using a small helper that mocks the metadata-reported
    // size.  The actual check in run() uses `std::fs::metadata`, so we test
    // the boundary condition by creating a tiny file and verifying that:
    //   a) a file within the limit is accepted, and
    //   b) the check is exercised on the code path (covered by the stat call
    //      that all verify runs make).
    //
    // A proper 512 MiB test is marked #[ignore] below. Use `cargo test -- --ignored`
    // to run it on a machine with sufficient disk space.
    // -----------------------------------------------------------------------

    #[test]
    fn small_log_file_is_within_size_limit_and_returns_ok() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let key_file = write_pubkey_file(&sk);
        let meta = std::fs::metadata(log_file.path()).unwrap();
        // Sanity: our test log must be well below the 512 MiB limit.
        assert!(
            meta.len() < 512 * 1024 * 1024,
            "test log must be smaller than 512 MiB"
        );
        let args = args_for(log_file.path(), key_file.path());
        assert_eq!(run(&args), 0, "small log must pass size check");
    }

    // This test verifies the size-limit path using a real oversized file.
    // It is marked #[ignore] because creating a 512 MiB file in CI is
    // impractical. Run it manually with:
    //   cargo test -- verify::tests::oversized_log_returns_2 --ignored
    // -----------------------------------------------------------------------
    // v11 1.6: --merkle-root + --predecessor-digest CLI flags
    // -----------------------------------------------------------------------

    /// Recompute the Merkle root by replaying the same path the CLI uses.
    fn expected_root_hex_for_log(jsonl: &str) -> String {
        super::merkle_root_from_log(jsonl)
            .map(|root| super::hex_lower(&root))
            .expect("recompute root for fixture log")
    }

    #[test]
    fn merkle_root_matching_returns_0() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 3);
        let key_file = write_pubkey_file(&sk);
        let content = std::fs::read_to_string(log_file.path()).unwrap();
        let expected = expected_root_hex_for_log(&content);
        let mut args = args_for(log_file.path(), key_file.path());
        args.merkle_root = Some(expected);
        assert_eq!(run(&args), 0);
    }

    #[test]
    fn merkle_root_mismatch_returns_1() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 3);
        let key_file = write_pubkey_file(&sk);
        let mut args = args_for(log_file.path(), key_file.path());
        args.merkle_root =
            Some("0000000000000000000000000000000000000000000000000000000000000000".into());
        assert_eq!(run(&args), 1);
    }

    #[test]
    fn merkle_root_malformed_hex_returns_2() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let key_file = write_pubkey_file(&sk);
        let mut args = args_for(log_file.path(), key_file.path());
        // 63 chars — odd length, can't be 32 bytes.
        args.merkle_root = Some("a".repeat(63));
        assert_eq!(run(&args), 2);
    }

    #[test]
    fn merkle_root_with_sha256_prefix_is_accepted() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 2);
        let key_file = write_pubkey_file(&sk);
        let content = std::fs::read_to_string(log_file.path()).unwrap();
        let expected = expected_root_hex_for_log(&content);
        let mut args = args_for(log_file.path(), key_file.path());
        args.merkle_root = Some(format!("sha256:{expected}"));
        assert_eq!(run(&args), 0);
    }

    #[test]
    fn merkle_root_on_empty_log_matches_empty_tree_hash() {
        // RFC 6962 §2: MTH({}) = SHA-256("") — the verifier must accept
        // that value for an empty log rather than special-casing to "no
        // root computed". This is the corner case the operator hits when
        // they assert a root on a fresh log before any entries are appended.
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 0);
        let key_file = write_pubkey_file(&sk);
        let empty_root = super::hex_lower(&invariant_core::merkle::empty_tree_hash());
        let mut args = args_for(log_file.path(), key_file.path());
        args.merkle_root = Some(empty_root);
        assert_eq!(run(&args), 0);
    }

    #[test]
    fn predecessor_digest_flag_accepts_well_formed_hex_after_1_2() {
        // After v11 1.2 landed, the flag is no longer a hard reject; it
        // shape-validates the hex against the Pca.predecessor_digest
        // wire format and runs the rest of the verify pipeline normally.
        // Strict per-entry chain extraction is queued as a follow-up.
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let key_file = write_pubkey_file(&sk);
        let mut args = args_for(log_file.path(), key_file.path());
        args.predecessor_digest =
            Some("0000000000000000000000000000000000000000000000000000000000000000".into());
        assert_eq!(run(&args), 0, "well-formed hex now passes shape check");
    }

    #[test]
    fn predecessor_digest_flag_rejects_malformed_hex() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let key_file = write_pubkey_file(&sk);
        let mut args = args_for(log_file.path(), key_file.path());
        // 30 chars — wrong length for a 32-byte digest.
        args.predecessor_digest = Some("deadbeef".into());
        assert_eq!(run(&args), 2, "malformed hex must exit 2");
    }

    #[test]
    fn predecessor_digest_flag_accepts_sha256_prefix() {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let log_file = write_valid_audit_log(&sk, 1);
        let key_file = write_pubkey_file(&sk);
        let mut args = args_for(log_file.path(), key_file.path());
        args.predecessor_digest = Some(format!(
            "sha256:{}",
            "0000000000000000000000000000000000000000000000000000000000000000"
        ));
        assert_eq!(run(&args), 0);
    }

    #[test]
    #[ignore]
    fn oversized_log_returns_2() {
        use std::io::Seek;

        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let key_file = write_pubkey_file(&sk);

        // Create a sparse file that reports > 512 MiB via seek-and-write of a
        // single byte.  On most Unix filesystems this does not allocate disk
        // blocks for the "hole".
        let mut log_file = NamedTempFile::new().unwrap();
        let size_limit: u64 = 512 * 1024 * 1024;
        log_file
            .seek(std::io::SeekFrom::Start(size_limit + 1))
            .unwrap();
        log_file.write_all(b"\x00").unwrap();
        log_file.flush().unwrap();

        let args = args_for(log_file.path(), key_file.path());
        assert_eq!(run(&args), 2, "file exceeding 512 MiB must return 2");
    }
}
