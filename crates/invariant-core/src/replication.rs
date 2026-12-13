//! Audit log replication and Merkle root witness (Section 10.4).
//!
//! Provides:
//! - `AuditReplicator` trait — abstract audit log replication backend
//! - `FileReplicator` — copies entries to a second local file
//! - `MerkleTree` — computes Merkle root from audit entry hashes
//! - `WitnessRecord` — data structure for Merkle root publication
//! - `WebhookWitness` — per-entry and Merkle-root publication to an HTTP
//!   witness that countersigns its response (spec-v11 4.2)
//! - Stub backend for S3 (descoped; needs `aws-sdk-s3`)

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Merkle tree
// ---------------------------------------------------------------------------

/// Computes a Merkle root from a set of leaf hashes.
///
/// The tree is built bottom-up: pairs of adjacent hashes are concatenated
/// and SHA-256'd.  If the number of leaves is odd, the last leaf is
/// duplicated to form a complete pair.
///
/// Returns `None` for an empty leaf set.
///
/// # Examples
///
/// ```
/// use invariant_core::replication::merkle_root;
///
/// // Empty set returns None.
/// assert!(merkle_root(&[]).is_none());
///
/// // Single leaf returns a sha256: prefixed root.
/// let root = merkle_root(&["sha256:abc".to_string()]).unwrap();
/// assert!(root.starts_with("sha256:"));
///
/// // Two leaves produce a deterministic root.
/// let r1 = merkle_root(&["a".to_string(), "b".to_string()]).unwrap();
/// let r2 = merkle_root(&["a".to_string(), "b".to_string()]).unwrap();
/// assert_eq!(r1, r2);
///
/// // Order matters.
/// let r3 = merkle_root(&["b".to_string(), "a".to_string()]).unwrap();
/// assert_ne!(r1, r3);
/// ```
pub fn merkle_root(leaves: &[String]) -> Option<String> {
    if leaves.is_empty() {
        return None;
    }

    let mut current: Vec<Vec<u8>> = leaves
        .iter()
        .map(|h| Sha256::digest(h.as_bytes()).to_vec())
        .collect();

    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        for pair in current.chunks(2) {
            let mut hasher = Sha256::new();
            hasher.update(&pair[0]);
            if pair.len() == 2 {
                hasher.update(&pair[1]);
            } else {
                // Odd leaf: duplicate.
                hasher.update(&pair[0]);
            }
            next.push(hasher.finalize().to_vec());
        }
        current = next;
    }

    Some(crate::util::sha256_hex(&current[0]))
}

/// Compute Merkle root from an audit log JSONL file.
///
/// Extracts `entry_hash` from each line and builds the tree.
///
/// # Examples
///
/// ```
/// use invariant_core::replication::merkle_root_from_log;
///
/// let log = r#"{"entry_hash":"sha256:aaa","sequence":0}
/// {"entry_hash":"sha256:bbb","sequence":1}
/// {"entry_hash":"sha256:ccc","sequence":2}"#;
///
/// let root = merkle_root_from_log(log).unwrap();
/// assert!(root.starts_with("sha256:"));
///
/// // Empty log returns None.
/// assert!(merkle_root_from_log("").is_none());
///
/// // Lines without entry_hash are skipped.
/// assert!(merkle_root_from_log("garbage line\n").is_none());
/// ```
pub fn merkle_root_from_log(jsonl: &str) -> Option<String> {
    let hashes: Vec<String> = jsonl
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).ok()?;
            v.get("entry_hash")?.as_str().map(|s| s.to_string())
        })
        .collect();

    merkle_root(&hashes)
}

// ---------------------------------------------------------------------------
// Witness record
// ---------------------------------------------------------------------------

/// A Merkle root witness record for external publication (RFC 9162 pattern).
///
/// # Examples
///
/// ```
/// use invariant_core::replication::WitnessRecord;
///
/// let record = WitnessRecord {
///     merkle_root: "sha256:abc123".to_string(),
///     entry_count: 42,
///     timestamp: "2026-01-01T00:00:00Z".to_string(),
///     log_source: "audit.jsonl".to_string(),
///     signature: String::new(),
///     signer_kid: String::new(),
/// };
///
/// assert_eq!(record.entry_count, 42);
/// let json = serde_json::to_string(&record).unwrap();
/// let back: WitnessRecord = serde_json::from_str(&json).unwrap();
/// assert_eq!(back.merkle_root, "sha256:abc123");
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WitnessRecord {
    /// Merkle root hash over all audit entry hashes.
    pub merkle_root: String,
    /// Number of audit entries included in this root.
    pub entry_count: u64,
    /// ISO 8601 timestamp of the witness computation.
    pub timestamp: String,
    /// The source audit log file or identifier.
    pub log_source: String,
    /// Ed25519 signature over the canonical JSON of this record (optional).
    #[serde(default)]
    pub signature: String,
    /// Signer key identifier.
    #[serde(default)]
    pub signer_kid: String,
}

// ---------------------------------------------------------------------------
// AuditReplicator trait
// ---------------------------------------------------------------------------

/// Errors from replication operations.
#[derive(Debug, thiserror::Error)]
pub enum ReplicationError {
    /// An I/O error occurred while writing to the replica file.
    #[error("I/O error: {reason}")]
    Io {
        /// Human-readable I/O error description.
        reason: String,
    },

    /// The replication backend is not available or not yet implemented.
    #[error("backend unavailable: {reason}")]
    Unavailable {
        /// Human-readable reason for unavailability.
        reason: String,
    },

    /// The backend was reachable but delivery failed (connect/I/O error,
    /// malformed or non-2xx response).
    #[error("delivery failed: {reason}")]
    DeliveryFailed {
        /// Human-readable failure description.
        reason: String,
    },

    /// The witness's countersignature over its response was missing or did
    /// not verify against the configured receiver key.
    #[error("witness signature rejected: {reason}")]
    WitnessSignature {
        /// Why the signature was rejected.
        reason: String,
    },
}

/// Abstract audit log replication backend.
///
/// Implementations stream audit entries to a secondary store for
/// tamper-proofing against local disk destruction.
pub trait AuditReplicator: Send + Sync {
    /// Replicate a single JSONL audit entry.
    fn replicate_entry(&mut self, jsonl_line: &str) -> Result<(), ReplicationError>;

    /// Flush/commit any buffered entries.
    fn flush(&mut self) -> Result<(), ReplicationError>;

    /// Backend name for diagnostics.
    fn backend_name(&self) -> &str;
}

// ---------------------------------------------------------------------------
// FileReplicator — local file copy
// ---------------------------------------------------------------------------

/// Replicates audit entries to a second local file.
///
/// This is the simplest replicator — suitable for development and as a
/// reference implementation. Production would use S3 or blockchain.
pub struct FileReplicator {
    writer: std::io::BufWriter<std::fs::File>,
}

impl FileReplicator {
    /// Open (or create) a replica file at `path`.
    pub fn open(path: &std::path::Path) -> Result<Self, ReplicationError> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| ReplicationError::Io {
                reason: format!("{}: {e}", path.display()),
            })?;
        Ok(Self {
            writer: std::io::BufWriter::new(file),
        })
    }
}

impl AuditReplicator for FileReplicator {
    fn replicate_entry(&mut self, jsonl_line: &str) -> Result<(), ReplicationError> {
        use std::io::Write;
        writeln!(self.writer, "{jsonl_line}").map_err(|e| ReplicationError::Io {
            reason: e.to_string(),
        })
    }

    fn flush(&mut self) -> Result<(), ReplicationError> {
        use std::io::Write;
        self.writer.flush().map_err(|e| ReplicationError::Io {
            reason: e.to_string(),
        })
    }

    fn backend_name(&self) -> &str {
        "file"
    }
}

// ---------------------------------------------------------------------------
// S3Replicator — stub
// ---------------------------------------------------------------------------

/// S3 replication stub (requires `aws-sdk-s3` crate and AWS credentials).
pub struct S3Replicator {
    bucket: String,
    prefix: String,
}

impl S3Replicator {
    /// Create a new S3 replicator stub targeting the given bucket and key prefix.
    pub fn new(bucket: String, prefix: String) -> Self {
        Self { bucket, prefix }
    }
}

impl AuditReplicator for S3Replicator {
    fn replicate_entry(&mut self, _jsonl_line: &str) -> Result<(), ReplicationError> {
        Err(ReplicationError::Unavailable {
            reason: format!(
                "S3 replicator not yet implemented — target: s3://{}/{}",
                self.bucket, self.prefix
            ),
        })
    }

    fn flush(&mut self) -> Result<(), ReplicationError> {
        Ok(())
    }

    fn backend_name(&self) -> &str {
        "s3"
    }
}

// ---------------------------------------------------------------------------
// WebhookWitness — external witness over HTTP (spec-v11 4.2)
// ---------------------------------------------------------------------------

/// Default bound on [`WebhookWitness`]'s per-entry queue.
pub const WITNESS_QUEUE_CAPACITY: usize = 10_000;

/// Response header carrying the witness's base64 Ed25519 signature over the
/// raw response body.
pub const WITNESS_SIG_HEADER: &str = "X-Invariant-Witness-Sig";

/// What [`WebhookWitness`] sends for each audit entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessEntry {
    /// Audit entry sequence number.
    pub sequence: u64,
    /// The entry's `entry_hash`.
    pub hash: String,
    /// The entry's `entry_signature` (the validator's signature).
    pub signature: String,
}

impl WitnessEntry {
    /// Extract the witnessed fields from one signed audit JSONL line.
    pub fn from_audit_line(line: &str) -> Result<Self, ReplicationError> {
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| ReplicationError::Io {
                reason: format!("witness: audit line is not JSON: {e}"),
            })?;
        let field = |name: &str| {
            v.get(name).ok_or_else(|| ReplicationError::Io {
                reason: format!("witness: audit line lacks `{name}`"),
            })
        };
        let sequence = field("sequence")?
            .as_u64()
            .ok_or_else(|| ReplicationError::Io {
                reason: "witness: `sequence` is not an unsigned integer".into(),
            })?;
        let text = |name: &str| -> Result<String, ReplicationError> {
            field(name)?
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| ReplicationError::Io {
                    reason: format!("witness: `{name}` is not a string"),
                })
        };
        Ok(Self {
            sequence,
            hash: text("entry_hash")?,
            signature: text("entry_signature")?,
        })
    }
}

/// Outcome of one successful delivery to the witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessReceipt {
    /// HTTP status (always 2xx here).
    pub status: u16,
    /// `true` when the response carried a countersignature that verified
    /// against the configured receiver key. Always `false` when no key is
    /// configured.
    pub signature_verified: bool,
    /// The raw response body the countersignature covers.
    pub body: Vec<u8>,
}

/// Publishes audit evidence to an external HTTP witness.
///
/// - [`publish`](Self::publish) POSTs a Merkle-root [`WitnessRecord`].
/// - As an [`AuditReplicator`], each audit line is reduced to a
///   [`WitnessEntry`] `{sequence, hash, signature}` and queued; `flush`
///   POSTs queued entries in order, stopping at the first failure and
///   keeping it (and everything after it) queued for the next flush.
///
/// Every delivery must get a 2xx response. The witness is expected to
/// return an [`WITNESS_SIG_HEADER`] header: a base64 Ed25519 signature over
/// the raw response body. With a receiver key configured
/// ([`with_receiver_key`](Self::with_receiver_key)) a missing or invalid
/// countersignature is a failure ([`ReplicationError::WitnessSignature`]),
/// so an unattested entry stays queued. Without a key the delivery succeeds
/// unverified, and is logged and alerted.
///
/// The queue is bounded (default [`WITNESS_QUEUE_CAPACITY`]); when full,
/// the oldest entry is dropped, counted, logged and alerted.
///
/// Transport is plain `http://` over `std::net` (no TLS stack in
/// `invariant-core`); terminate TLS at a sidecar.
pub struct WebhookWitness {
    url: String,
    timeout: std::time::Duration,
    receiver_key: Option<ed25519_dalek::VerifyingKey>,
    alert_sink: Option<Box<dyn crate::incident::AlertSink>>,
    queue: std::collections::VecDeque<WitnessEntry>,
    capacity: usize,
    dropped: u64,
    unverified: std::sync::atomic::AtomicU64,
}

impl WebhookWitness {
    /// A witness posting to `url`, 5-second I/O timeout, no receiver key.
    pub fn new(url: String) -> Self {
        Self {
            url,
            timeout: std::time::Duration::from_secs(5),
            receiver_key: None,
            alert_sink: None,
            queue: std::collections::VecDeque::new(),
            capacity: WITNESS_QUEUE_CAPACITY,
            dropped: 0,
            unverified: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Require responses countersigned by `key`.
    pub fn with_receiver_key(mut self, key: ed25519_dalek::VerifyingKey) -> Self {
        self.receiver_key = Some(key);
        self
    }

    /// Set the I/O timeout (applied to connect, write and read).
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Bound the per-entry queue at `capacity` (minimum 1).
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity.max(1);
        self
    }

    /// Send queue-overflow and unverified-delivery alerts to `sink`.
    pub fn with_alert_sink(mut self, sink: Box<dyn crate::incident::AlertSink>) -> Self {
        self.alert_sink = Some(sink);
        self
    }

    /// Entries waiting for the next flush.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Entries dropped because the queue was full.
    pub fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Successful deliveries that carried no verified countersignature.
    pub fn unverified_count(&self) -> u64 {
        self.unverified.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// POST a Merkle-root witness record.
    pub fn publish(&self, record: &WitnessRecord) -> Result<WitnessReceipt, ReplicationError> {
        self.deliver(
            &serde_json::to_string(record).map_err(|e| ReplicationError::Io {
                reason: e.to_string(),
            })?,
        )
    }

    /// POST one per-entry witness payload.
    pub fn publish_entry(&self, entry: &WitnessEntry) -> Result<WitnessReceipt, ReplicationError> {
        self.deliver(
            &serde_json::to_string(entry).map_err(|e| ReplicationError::Io {
                reason: e.to_string(),
            })?,
        )
    }

    fn alert(&self, message: &str) {
        tracing::warn!(target: "invariant::witness", "{message}");
        if let Some(sink) = &self.alert_sink {
            // Alerting is best-effort: a failing alert path must not turn
            // into a replication failure.
            let _ = sink.send_alert(message);
        }
    }

    fn deliver(&self, body: &str) -> Result<WitnessReceipt, ReplicationError> {
        use crate::http::{post_json, HttpError};
        use base64::{engine::general_purpose::STANDARD, Engine};

        let resp = post_json(&self.url, body, self.timeout, "witness").map_err(|e| match e {
            HttpError::Unsupported(reason) => ReplicationError::Unavailable { reason },
            HttpError::Delivery(reason) => ReplicationError::DeliveryFailed { reason },
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(ReplicationError::DeliveryFailed {
                reason: format!(
                    "witness: HTTP {} from {}: {}",
                    resp.status, self.url, resp.status_line
                ),
            });
        }

        let Some(key) = &self.receiver_key else {
            self.unverified
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.alert(&format!(
                "witness: delivery to {} accepted without a verified countersignature \
                 (no receiver key configured)",
                self.url
            ));
            return Ok(WitnessReceipt {
                status: resp.status,
                signature_verified: false,
                body: resp.body,
            });
        };
        let reject = |reason: String| {
            self.alert(&reason);
            ReplicationError::WitnessSignature { reason }
        };
        let header = resp.header(WITNESS_SIG_HEADER).ok_or_else(|| {
            reject(format!(
                "witness: {} returned no {WITNESS_SIG_HEADER} header",
                self.url
            ))
        })?;
        let sig_bytes = STANDARD
            .decode(header)
            .map_err(|e| reject(format!("witness: {WITNESS_SIG_HEADER} is not base64: {e}")))?;
        let sig = ed25519_dalek::Signature::from_slice(&sig_bytes)
            .map_err(|e| reject(format!("witness: {WITNESS_SIG_HEADER} is malformed: {e}")))?;
        key.verify_strict(&resp.body, &sig).map_err(|_| {
            reject(format!(
                "witness: countersignature from {} does not verify",
                self.url
            ))
        })?;
        Ok(WitnessReceipt {
            status: resp.status,
            signature_verified: true,
            body: resp.body,
        })
    }
}

impl AuditReplicator for WebhookWitness {
    fn replicate_entry(&mut self, jsonl_line: &str) -> Result<(), ReplicationError> {
        let entry = WitnessEntry::from_audit_line(jsonl_line)?;
        if self.queue.len() >= self.capacity {
            if let Some(old) = self.queue.pop_front() {
                self.dropped += 1;
                self.alert(&format!(
                    "witness: queue full ({} entries); dropped oldest entry sequence {}",
                    self.capacity, old.sequence
                ));
            }
        }
        self.queue.push_back(entry);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ReplicationError> {
        while let Some(entry) = self.queue.front() {
            self.publish_entry(entry)?;
            self.queue.pop_front();
        }
        Ok(())
    }

    fn backend_name(&self) -> &str {
        "webhook-witness"
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // --- Merkle tree ---

    #[test]
    fn merkle_root_empty_returns_none() {
        assert!(merkle_root(&[]).is_none());
    }

    #[test]
    fn merkle_root_single_leaf() {
        let root = merkle_root(&["sha256:aaa".into()]);
        assert!(root.is_some());
        assert!(root.unwrap().starts_with("sha256:"));
    }

    #[test]
    fn merkle_root_two_leaves() {
        let root = merkle_root(&["sha256:aaa".into(), "sha256:bbb".into()]);
        assert!(root.is_some());
    }

    #[test]
    fn merkle_root_deterministic() {
        let leaves = vec!["a".into(), "b".into(), "c".into()];
        let r1 = merkle_root(&leaves).unwrap();
        let r2 = merkle_root(&leaves).unwrap();
        assert_eq!(r1, r2);
    }

    #[test]
    fn merkle_root_different_inputs_differ() {
        let r1 = merkle_root(&["a".into(), "b".into()]).unwrap();
        let r2 = merkle_root(&["a".into(), "c".into()]).unwrap();
        assert_ne!(r1, r2);
    }

    #[test]
    fn merkle_root_order_matters() {
        let r1 = merkle_root(&["a".into(), "b".into()]).unwrap();
        let r2 = merkle_root(&["b".into(), "a".into()]).unwrap();
        assert_ne!(r1, r2, "Merkle tree is order-sensitive");
    }

    #[test]
    fn merkle_root_odd_leaves() {
        // 3 leaves: last one is duplicated internally.
        let root = merkle_root(&["a".into(), "b".into(), "c".into()]);
        assert!(root.is_some());
    }

    #[test]
    fn merkle_root_from_log_valid() {
        let log = r#"{"entry_hash":"sha256:aaa","sequence":0}
{"entry_hash":"sha256:bbb","sequence":1}
{"entry_hash":"sha256:ccc","sequence":2}"#;
        let root = merkle_root_from_log(log);
        assert!(root.is_some());
    }

    #[test]
    fn merkle_root_from_log_empty() {
        assert!(merkle_root_from_log("").is_none());
        assert!(merkle_root_from_log("\n\n").is_none());
    }

    #[test]
    fn merkle_root_from_log_ignores_invalid_lines() {
        let log = "not json\n{\"entry_hash\":\"sha256:aaa\"}\nmore garbage";
        let root = merkle_root_from_log(log);
        assert!(root.is_some()); // one valid entry
    }

    // --- WitnessRecord ---

    #[test]
    fn witness_record_serde_roundtrip() {
        let record = WitnessRecord {
            merkle_root: "sha256:abc".into(),
            entry_count: 100,
            timestamp: "2026-03-30T00:00:00Z".into(),
            log_source: "audit.jsonl".into(),
            signature: "sig".into(),
            signer_kid: "kid".into(),
        };
        let json = serde_json::to_string(&record).unwrap();
        let parsed: WitnessRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, record);
    }

    // --- FileReplicator ---

    #[test]
    fn file_replicator_writes_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replica.jsonl");

        let mut repl = FileReplicator::open(&path).unwrap();
        assert_eq!(repl.backend_name(), "file");

        repl.replicate_entry(r#"{"sequence":0}"#).unwrap();
        repl.replicate_entry(r#"{"sequence":1}"#).unwrap();
        repl.flush().unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"sequence\":0"));
        assert!(lines[1].contains("\"sequence\":1"));
    }

    #[test]
    fn file_replicator_appends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("append.jsonl");

        // First writer.
        {
            let mut repl = FileReplicator::open(&path).unwrap();
            repl.replicate_entry("line1").unwrap();
            repl.flush().unwrap();
        }
        // Second writer.
        {
            let mut repl = FileReplicator::open(&path).unwrap();
            repl.replicate_entry("line2").unwrap();
            repl.flush().unwrap();
        }

        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 2);
    }

    // --- S3Replicator stub ---

    #[test]
    fn s3_replicator_returns_unavailable() {
        let mut repl = S3Replicator::new("bucket".into(), "prefix/".into());
        assert_eq!(repl.backend_name(), "s3");
        let err = repl.replicate_entry("test").unwrap_err();
        assert!(matches!(err, ReplicationError::Unavailable { .. }));
    }

    // --- WebhookWitness ---

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A fake witness: for each of `n` connections, record the request body
    /// and answer with `respond(request_index, body) -> (status, sig_header, body)`.
    fn fake_witness<F>(n: usize, respond: F) -> (String, Arc<Mutex<Vec<String>>>)
    where
        F: Fn(usize, &str) -> (u16, Option<String>, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/witness", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = Arc::clone(&seen);
        std::thread::spawn(move || {
            for i in 0..n {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read until the full body (per Content-Length) has arrived.
                loop {
                    let k = s.read(&mut chunk).unwrap();
                    buf.extend_from_slice(&chunk[..k]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(h) = text.find("\r\n\r\n") {
                        let len: usize = text
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() >= h + 4 + len || k == 0 {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let (status, sig, resp_body) = respond(i, &body);
                seen2.lock().unwrap().push(body);
                let sig = sig
                    .map(|v| format!("{WITNESS_SIG_HEADER}: {v}\r\n"))
                    .unwrap_or_default();
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\n{sig}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
            }
        });
        (url, seen)
    }

    /// Shares one `MemoryAlertSink` between the witness and the test.
    struct SharedSink(Arc<crate::incident::MemoryAlertSink>);
    impl crate::incident::AlertSink for SharedSink {
        fn send_alert(&self, m: &str) -> Result<(), crate::incident::AlertError> {
            self.0.send_alert(m)
        }
        fn backend_name(&self) -> &str {
            "shared-memory"
        }
    }
    fn shared_sink() -> (Box<SharedSink>, Arc<crate::incident::MemoryAlertSink>) {
        let inner = Arc::new(crate::incident::MemoryAlertSink::new());
        (Box::new(SharedSink(Arc::clone(&inner))), inner)
    }

    fn witness_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
    }

    fn countersign(body: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::Signer;
        STANDARD.encode(witness_key().sign(body.as_bytes()).to_bytes())
    }

    fn audit_line(seq: u64) -> String {
        format!(
            r#"{{"sequence":{seq},"previous_hash":"p","command":{{}},"verdict":{{}},"entry_hash":"sha256:{seq:04}","entry_signature":"sig{seq}","signer_kid":"k"}}"#
        )
    }

    fn record() -> WitnessRecord {
        WitnessRecord {
            merkle_root: "sha256:root".into(),
            entry_count: 3,
            timestamp: "2026-01-01T00:00:00Z".into(),
            log_source: "test".into(),
            signature: String::new(),
            signer_kid: String::new(),
        }
    }

    #[test]
    fn webhook_witness_rejects_https_as_unavailable() {
        let w = WebhookWitness::new("https://witness.example.com".into());
        let err = w.publish(&record()).unwrap_err();
        assert!(matches!(err, ReplicationError::Unavailable { .. }));
    }

    #[test]
    fn witness_entry_extracts_sequence_hash_signature() {
        let e = WitnessEntry::from_audit_line(&audit_line(7)).unwrap();
        assert_eq!(
            e,
            WitnessEntry {
                sequence: 7,
                hash: "sha256:0007".into(),
                signature: "sig7".into()
            }
        );
        assert!(WitnessEntry::from_audit_line("not json").is_err());
        assert!(WitnessEntry::from_audit_line(r#"{"sequence":1}"#).is_err());
        assert!(WitnessEntry::from_audit_line(
            r#"{"sequence":-1,"entry_hash":"h","entry_signature":"s"}"#
        )
        .is_err());
    }

    #[test]
    fn publish_verifies_countersignature() {
        let (url, seen) = fake_witness(1, |_, _| {
            let body = r#"{"ok":true}"#.to_string();
            (200, Some(countersign(&body)), body)
        });
        let w = WebhookWitness::new(url).with_receiver_key(witness_key().verifying_key());
        let receipt = w.publish(&record()).unwrap();
        assert!(receipt.signature_verified);
        assert_eq!(receipt.body, br#"{"ok":true}"#);
        let sent: WitnessRecord = serde_json::from_str(&seen.lock().unwrap()[0]).unwrap();
        assert_eq!(sent, record());
    }

    #[test]
    fn publish_rejects_forged_and_missing_countersignatures() {
        // Signature over a different body than the one returned.
        let (url, _) = fake_witness(1, |_, _| (200, Some(countersign("other")), "body".into()));
        let w = WebhookWitness::new(url).with_receiver_key(witness_key().verifying_key());
        assert!(matches!(
            w.publish(&record()),
            Err(ReplicationError::WitnessSignature { .. })
        ));

        let (url, _) = fake_witness(1, |_, _| (200, None, "body".into()));
        let w = WebhookWitness::new(url).with_receiver_key(witness_key().verifying_key());
        let err = w.publish(&record()).unwrap_err();
        assert!(
            matches!(err, ReplicationError::WitnessSignature { reason } if reason.contains("no X-Invariant-Witness-Sig"))
        );

        let (url, _) = fake_witness(1, |_, _| (200, Some("%%%".into()), "body".into()));
        let w = WebhookWitness::new(url).with_receiver_key(witness_key().verifying_key());
        assert!(matches!(
            w.publish(&record()),
            Err(ReplicationError::WitnessSignature { .. })
        ));
    }

    #[test]
    fn publish_without_key_is_unverified_and_alerted() {
        let (url, _) = fake_witness(1, |_, _| (200, None, "ok".into()));
        let (sink, alerts) = shared_sink();
        let w = WebhookWitness::new(url).with_alert_sink(sink);
        let receipt = w.publish(&record()).unwrap();
        assert!(!receipt.signature_verified);
        assert_eq!(w.unverified_count(), 1);
        assert_eq!(alerts.alerts().len(), 1);
        assert!(alerts.alerts()[0].contains("without a verified countersignature"));
    }

    #[test]
    fn publish_non_2xx_is_delivery_failure() {
        let (url, _) = fake_witness(1, |_, _| (503, None, String::new()));
        let w = WebhookWitness::new(url);
        assert!(matches!(
            w.publish(&record()),
            Err(ReplicationError::DeliveryFailed { reason }) if reason.contains("HTTP 503")
        ));
    }

    #[test]
    fn flush_delivers_in_order_and_keeps_undelivered_entries() {
        // Second delivery fails: entries 2 and 3 must stay queued.
        let (url, seen) = fake_witness(2, |i, body| {
            if i == 1 {
                (500, None, String::new())
            } else {
                let resp = format!("ack {body}");
                let sig = countersign(&resp);
                (200, Some(sig), resp)
            }
        });
        let mut w = WebhookWitness::new(url).with_receiver_key(witness_key().verifying_key());
        for seq in 1..=3 {
            w.replicate_entry(&audit_line(seq)).unwrap();
        }
        assert_eq!(w.queued(), 3);
        assert!(w.flush().is_err());
        assert_eq!(
            w.queued(),
            2,
            "the failed entry and the one after it stay queued"
        );
        let sent: Vec<WitnessEntry> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|b| serde_json::from_str(b).unwrap())
            .collect();
        assert_eq!(sent[0].sequence, 1);
        assert_eq!(sent[1].sequence, 2);
    }

    #[test]
    fn queue_is_bounded_with_oldest_drop_and_alert() {
        let (sink, alerts) = shared_sink();
        let mut w = WebhookWitness::new("http://127.0.0.1:9/".into())
            .with_capacity(3)
            .with_alert_sink(sink);
        for seq in 1..=5 {
            w.replicate_entry(&audit_line(seq)).unwrap();
        }
        assert_eq!(w.queued(), 3);
        assert_eq!(w.dropped_count(), 2);
        assert_eq!(alerts.alerts().len(), 2);
        assert!(alerts.alerts()[0].contains("dropped oldest entry sequence 1"));
        assert!(alerts.alerts()[1].contains("dropped oldest entry sequence 2"));
        assert_eq!(w.backend_name(), "webhook-witness");
    }

    #[test]
    fn default_queue_capacity_is_ten_thousand() {
        let mut w = WebhookWitness::new("http://127.0.0.1:9/".into());
        for seq in 0..10_001 {
            w.replicate_entry(&audit_line(seq)).unwrap();
        }
        assert_eq!(w.queued(), WITNESS_QUEUE_CAPACITY);
        assert_eq!(w.dropped_count(), 1);
    }

    // ── Merkle tree corruption documentation tests ─────────

    #[test]
    fn merkle_root_from_log_with_partial_corruption_produces_different_root() {
        // Documents that silently dropping a corrupt line changes the Merkle root.
        // An attacker who corrupts one line causes evidence to be excluded.
        let valid_log = "{\"entry_hash\":\"sha256:aaa\"}\n{\"entry_hash\":\"sha256:bbb\"}\n";
        let corrupt_log = "{\"entry_hash\":\"sha256:aaa\"}\ncorrupt garbage\n";

        let root_full = merkle_root_from_log(valid_log);
        let root_partial = merkle_root_from_log(corrupt_log);

        // Both produce Some, but with different roots (evidence of silent drop).
        assert!(root_full.is_some());
        assert!(root_partial.is_some());
        assert_ne!(
            root_full, root_partial,
            "corrupt line changes the Merkle root (evidence dropped)"
        );
    }

    #[test]
    fn merkle_root_from_log_all_corrupt_returns_none() {
        // If all lines are corrupt, no Merkle root can be computed.
        let log = "garbage\nnot json\nalso bad\n";
        assert!(
            merkle_root_from_log(log).is_none(),
            "all-corrupt log must return None"
        );
    }

    #[test]
    fn merkle_root_single_entry_deterministic() {
        let log = "{\"entry_hash\":\"sha256:aaa\"}\n";
        let r1 = merkle_root_from_log(log).unwrap();
        let r2 = merkle_root_from_log(log).unwrap();
        assert_eq!(r1, r2, "Merkle root must be deterministic");
    }
}
