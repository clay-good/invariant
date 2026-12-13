//! `invariant robotics audit witness` — publish an audit log's RFC 6962
//! Merkle root (and optionally every entry) to an external HTTP witness
//! that countersigns its responses (spec-v11 4.2).

use clap::Args;
use std::path::PathBuf;

use invariant_core::replication::{AuditReplicator, WebhookWitness, WitnessRecord};

#[derive(Args)]
pub struct AuditWitnessArgs {
    /// Signed audit log (JSONL).
    #[arg(long, value_name = "LOG_FILE")]
    pub log: PathBuf,
    /// Witness endpoint (`http://` only; terminate TLS at a sidecar).
    #[arg(long, value_name = "URL")]
    pub url: String,
    /// Witness public key file. When given, every response must carry a
    /// valid `X-Invariant-Witness-Sig` countersignature or the run fails.
    #[arg(long, value_name = "KEY_FILE")]
    pub receiver_key: Option<PathBuf>,
    /// Also POST every entry as `{sequence, hash, signature}` before the root.
    #[arg(long)]
    pub entries: bool,
    /// I/O timeout per request, in seconds.
    #[arg(long, default_value_t = 5)]
    pub timeout_secs: u64,
}

/// Exit codes: 0 published (and countersigned, when a key was given);
/// 1 the witness refused, failed, or its countersignature did not verify;
/// 2 bad input (unreadable log or key, empty log).
pub fn run(args: &AuditWitnessArgs) -> i32 {
    let log = match std::fs::read_to_string(&args.log) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read {:?}: {e}", args.log);
            return 2;
        }
    };
    let Some(root) = super::verify_package::rfc6962_root_from_log(&log) else {
        eprintln!("error: {:?} has no parseable audit entries", args.log);
        return 2;
    };
    let entry_count = log.lines().filter(|l| !l.trim().is_empty()).count() as u64;

    let mut witness = WebhookWitness::new(args.url.clone())
        .with_timeout(std::time::Duration::from_secs(args.timeout_secs));
    if let Some(path) = &args.receiver_key {
        let vk = match crate::key_file::load_key_file(path)
            .and_then(|kf| crate::key_file::load_verifying_key(&kf))
        {
            Ok((vk, _kid)) => vk,
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        };
        witness = witness.with_receiver_key(vk);
    }

    if args.entries {
        for line in log.lines().filter(|l| !l.trim().is_empty()) {
            if let Err(e) = witness.replicate_entry(line) {
                eprintln!("error: {e}");
                return 2;
            }
        }
        if let Err(e) = witness.flush() {
            eprintln!(
                "error: entry delivery stopped with {} entries undelivered: {e}",
                witness.queued()
            );
            return 1;
        }
    }

    let record = WitnessRecord {
        merkle_root: format!("rfc6962:{root}"),
        entry_count,
        timestamp: invariant_core::time::Timestamp::now().to_string(),
        log_source: args.log.display().to_string(),
        signature: String::new(),
        signer_kid: String::new(),
    };
    match witness.publish(&record) {
        Ok(receipt) => {
            let out = serde_json::json!({
                "merkle_root": record.merkle_root,
                "entry_count": entry_count,
                "entries_published": if args.entries { entry_count } else { 0 },
                "status": receipt.status,
                "countersignature_verified": receipt.signature_verified,
            });
            println!("{out}");
            if !receipt.signature_verified {
                eprintln!(
                    "warning: witness response was not countersignature-verified \
                     (pass --receiver-key to require it)"
                );
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use tempfile::NamedTempFile;

    /// Fake witness answering `n` requests, countersigning each response
    /// body with `key`. Returns the URL and the request bodies it saw.
    fn witness(n: usize, key: SigningKey) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/w", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = Arc::clone(&seen);
        std::thread::spawn(move || {
            for _ in 0..n {
                let Ok((mut s, _)) = listener.accept() else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let k = s.read(&mut chunk).unwrap_or(0);
                    buf.extend_from_slice(&chunk[..k]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    let done = text.find("\r\n\r\n").is_some_and(|h| {
                        let len: usize = text
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        buf.len() >= h + 4 + len
                    });
                    if done || k == 0 {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                seen2
                    .lock()
                    .unwrap()
                    .push(text.split("\r\n\r\n").nth(1).unwrap_or("").to_string());
                let body = r#"{"witnessed":true}"#;
                let sig = STANDARD.encode(key.sign(body.as_bytes()).to_bytes());
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nX-Invariant-Witness-Sig: {sig}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (url, seen)
    }

    fn log_file(lines: usize) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        for i in 1..=lines {
            writeln!(
                f,
                r#"{{"sequence":{i},"entry_hash":"sha256:{i:064}","entry_signature":"s{i}","signer_kid":"k"}}"#
            )
            .unwrap();
        }
        f
    }

    fn pubkey_file(key: &SigningKey) -> NamedTempFile {
        let kf = crate::key_file::KeyFile {
            kid: "witness".into(),
            public_key: STANDARD.encode(key.verifying_key().as_bytes()),
            secret_key: None,
        };
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(serde_json::to_string(&kf).unwrap().as_bytes())
            .unwrap();
        f
    }

    fn args(log: &NamedTempFile, url: String, key: Option<&NamedTempFile>) -> AuditWitnessArgs {
        AuditWitnessArgs {
            log: log.path().to_path_buf(),
            url,
            receiver_key: key.map(|k| k.path().to_path_buf()),
            entries: false,
            timeout_secs: 5,
        }
    }

    #[test]
    fn publishes_root_and_entries_with_verified_countersignature() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let (url, seen) = witness(4, key.clone());
        let log = log_file(3);
        let pk = pubkey_file(&key);
        let mut a = args(&log, url, Some(&pk));
        a.entries = true;
        assert_eq!(run(&a), 0);

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "three entries then the root");
        let first: serde_json::Value = serde_json::from_str(&seen[0]).unwrap();
        assert_eq!(first["sequence"], 1);
        let root: WitnessRecord = serde_json::from_str(&seen[3]).unwrap();
        assert_eq!(root.entry_count, 3);
        let expected = super::super::verify_package::rfc6962_root_from_log(
            &std::fs::read_to_string(log.path()).unwrap(),
        )
        .unwrap();
        assert_eq!(root.merkle_root, format!("rfc6962:{expected}"));
    }

    #[test]
    fn wrong_receiver_key_fails_with_exit_1() {
        let (url, _) = witness(1, SigningKey::from_bytes(&[3u8; 32]));
        let log = log_file(2);
        let other = pubkey_file(&SigningKey::from_bytes(&[4u8; 32]));
        assert_eq!(run(&args(&log, url, Some(&other))), 1);
    }

    #[test]
    fn no_receiver_key_publishes_unverified() {
        let (url, _) = witness(1, SigningKey::from_bytes(&[3u8; 32]));
        let log = log_file(1);
        assert_eq!(run(&args(&log, url, None)), 0);
    }

    #[test]
    fn bad_input_exits_2() {
        let empty = NamedTempFile::new().unwrap();
        assert_eq!(run(&args(&empty, "http://127.0.0.1:9/".into(), None)), 2);
        let mut a = args(&log_file(1), "http://127.0.0.1:9/".into(), None);
        a.log = PathBuf::from("/nonexistent/audit.jsonl");
        assert_eq!(run(&a), 2);
    }
}
