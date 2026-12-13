//! S3 audit replication (spec-v11 4.2) over plain HTTP + SigV4.
//!
//! `invariant-core` carries no AWS SDK, HTTP or TLS stack, so this speaks
//! the S3 REST API directly (path-style, `http://` only; terminate TLS at
//! a sidecar or use an S3-compatible store such as MinIO on a private
//! network).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;

use super::sigv4::{encode_path, sha256_hex, Signer};
use super::{AuditReplicator, ReplicationError};
use crate::http::{parse_http_url, request, HttpError, HttpResponse, HttpUrl};

/// Default bound on [`S3Replicator`]'s in-memory queue.
pub const S3_QUEUE_CAPACITY: usize = 10_000;

/// Name of the sidecar object holding the last replicated sequence.
pub const S3_SIDECAR_NAME: &str = "last_replicated_sequence";

/// Largest object body [`S3Replicator::get_object`] reads back.
const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;

/// Where and as whom [`S3Replicator`] writes.
#[derive(Clone)]
pub struct S3Config {
    /// `http://host[:port]` of the S3 endpoint (path-style addressing).
    pub endpoint: String,
    /// Signing region, e.g. `us-east-1`.
    pub region: String,
    /// Target bucket.
    pub bucket: String,
    /// Key prefix (may be empty); leading/trailing `/` are ignored.
    pub prefix: String,
    /// Shard name: one writer per shard (e.g. the validator instance id).
    pub shard: String,
    /// Access key id.
    pub access_key_id: String,
    /// Secret access key.
    pub secret_access_key: String,
    /// Session token for temporary credentials.
    pub session_token: Option<String>,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("shard", &self.shard)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Replicates signed audit JSONL to S3.
///
/// - Each `flush` writes the queued entries as one object per batch,
///   `{prefix}/{shard}/{first:020}-{last:020}.jsonl`, then records the
///   batch's last sequence in the sidecar object
///   `{prefix}/{shard}/last_replicated_sequence`.
/// - On first use the sidecar is read back, and entries at or below the
///   recorded sequence are skipped, so a restarted process does not
///   re-push. A crash between the object and the sidecar write re-sends
///   the same range under the same key (an idempotent overwrite).
/// - Requests that fail to connect, or get 429/5xx, are retried with
///   exponential backoff plus jitter. Other responses (e.g. 403) fail at
///   once.
/// - When a flush still fails, the queue is spilled to the local spool
///   file (if configured with [`with_spool`](Self::with_spool)), an alert
///   is raised and [`ReplicationError::DeliveryFailed`] is returned. The
///   spool is reloaded on the next start and removed once delivered.
/// - The in-memory queue is bounded (default [`S3_QUEUE_CAPACITY`]); when
///   full, the oldest entry is dropped, counted, logged and alerted.
pub struct S3Replicator {
    config: S3Config,
    endpoint: Option<HttpUrl>,
    timeout: Duration,
    max_attempts: u32,
    base_delay: Duration,
    max_batch: usize,
    spool: Option<PathBuf>,
    alert_sink: Option<Box<dyn crate::incident::AlertSink>>,
    queue: VecDeque<(u64, String)>,
    capacity: usize,
    dropped: u64,
    resumed: bool,
    last_replicated: Option<u64>,
    objects_written: u64,
}

impl S3Replicator {
    /// A replicator for `config`: 10-second timeout, 5 attempts from a
    /// 200 ms base delay, batches of up to 1,000 entries, no spool.
    /// Nothing is sent until [`resume`](Self::resume) or the first flush.
    pub fn new(config: S3Config) -> Self {
        let endpoint = parse_http_url(&config.endpoint, "s3").ok();
        Self {
            config,
            endpoint,
            timeout: Duration::from_secs(10),
            max_attempts: 5,
            base_delay: Duration::from_millis(200),
            max_batch: 1_000,
            spool: None,
            alert_sink: None,
            queue: VecDeque::new(),
            capacity: S3_QUEUE_CAPACITY,
            dropped: 0,
            resumed: false,
            last_replicated: None,
            objects_written: 0,
        }
    }

    /// Set the I/O timeout (connect, write and read).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Retry a failed request up to `max_attempts` times in all (minimum
    /// 1), waiting `base_delay * 2^n` plus up to `base_delay` of jitter.
    pub fn with_retry(mut self, max_attempts: u32, base_delay: Duration) -> Self {
        self.max_attempts = max_attempts.max(1);
        self.base_delay = base_delay;
        self
    }

    /// Write at most `max_batch` entries per object (minimum 1).
    pub fn with_max_batch(mut self, max_batch: usize) -> Self {
        self.max_batch = max_batch.max(1);
        self
    }

    /// Spill undelivered entries to `path` on persistent failure, and
    /// reload them on the next start.
    pub fn with_spool(mut self, path: PathBuf) -> Self {
        self.spool = Some(path);
        self
    }

    /// Bound the in-memory queue at `capacity` (minimum 1).
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity.max(1);
        self
    }

    /// Send overflow and delivery-failure alerts to `sink`.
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

    /// Objects written by this replicator (sidecar writes not counted).
    pub fn objects_written(&self) -> u64 {
        self.objects_written
    }

    /// The last sequence known to be replicated (from the sidecar or this
    /// process), if any.
    pub fn last_replicated_sequence(&self) -> Option<u64> {
        self.last_replicated
    }

    /// Key of the object holding entries `first..=last`.
    pub fn object_key(&self, first: u64, last: u64) -> String {
        self.key(&format!("{first:020}-{last:020}.jsonl"))
    }

    /// Key of the sidecar object.
    pub fn sidecar_key(&self) -> String {
        self.key(S3_SIDECAR_NAME)
    }

    fn key(&self, name: &str) -> String {
        [
            self.config.prefix.trim_matches('/'),
            &self.config.shard,
            name,
        ]
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join("/")
    }

    /// Read the sidecar and the spool (once). Returns the last replicated
    /// sequence. Called by the first flush if not called explicitly.
    pub fn resume(&mut self) -> Result<Option<u64>, ReplicationError> {
        if self.resumed {
            return Ok(self.last_replicated);
        }
        let sidecar = self.get_object(&self.sidecar_key())?;
        let remote = match sidecar {
            None => None,
            Some(body) => {
                let text = String::from_utf8_lossy(&body);
                Some(
                    text.trim()
                        .parse::<u64>()
                        .map_err(|e| ReplicationError::Io {
                            reason: format!("s3: sidecar {:?} is not a sequence: {e}", text.trim()),
                        })?,
                )
            }
        };
        self.last_replicated = remote.max(self.last_replicated);
        if let Some(path) = &self.spool {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        let seq = sequence_of(line)?;
                        self.queue.push_back((seq, line.to_string()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(ReplicationError::Io {
                        reason: format!("s3: read spool {}: {e}", path.display()),
                    })
                }
            }
        }
        self.queue.make_contiguous().sort_by_key(|(seq, _)| *seq);
        let mut seen = std::collections::HashSet::new();
        self.queue.retain(|(seq, _)| seen.insert(*seq));
        self.resumed = true;
        Ok(self.last_replicated)
    }

    /// Read an object back (`None` if it does not exist).
    pub fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, ReplicationError> {
        let resp = self.send_with_retry("GET", &self.object_path(key), &[], None)?;
        match resp.status {
            200..=299 => Ok(Some(resp.body)),
            404 => Ok(None),
            _ => Err(self.status_error("GET", key, &resp)),
        }
    }

    /// Create the bucket; an already existing bucket owned by the caller is
    /// not an error. Intended for test and first-run setup.
    pub fn create_bucket(&self) -> Result<(), ReplicationError> {
        let path = format!("/{}", self.config.bucket);
        let resp = self.send_with_retry("PUT", &path, &[], None)?;
        let owned = resp.status == 409
            && String::from_utf8_lossy(&resp.body).contains("BucketAlreadyOwnedByYou");
        if (200..300).contains(&resp.status) || owned {
            Ok(())
        } else {
            Err(self.status_error("PUT bucket", &self.config.bucket, &resp))
        }
    }

    fn object_path(&self, key: &str) -> String {
        format!("/{}/{key}", self.config.bucket)
    }

    fn put_object(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
    ) -> Result<(), ReplicationError> {
        let resp = self.send_with_retry("PUT", &self.object_path(key), body, Some(content_type))?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(self.status_error("PUT", key, &resp))
        }
    }

    fn status_error(&self, what: &str, key: &str, resp: &HttpResponse) -> ReplicationError {
        let body = String::from_utf8_lossy(&resp.body);
        let code = body
            .split("<Code>")
            .nth(1)
            .and_then(|s| s.split("</Code>").next())
            .unwrap_or("");
        ReplicationError::DeliveryFailed {
            reason: format!("s3: {what} {key} returned HTTP {} {code}", resp.status)
                .trim_end()
                .to_string(),
        }
    }

    fn alert(&self, message: &str) {
        tracing::warn!(target: "invariant::s3", "{message}");
        if let Some(sink) = &self.alert_sink {
            // Best-effort: a failing alert path must not mask the S3 error.
            let _ = sink.send_alert(message);
        }
    }

    /// Send a request, retrying connection failures and 429/5xx responses.
    /// Returns the first response that is not retryable (any status), or
    /// the last failure.
    fn send_with_retry(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: Option<&str>,
    ) -> Result<HttpResponse, ReplicationError> {
        let mut last = None;
        for attempt in 0..self.max_attempts {
            if attempt > 0 {
                std::thread::sleep(self.backoff(attempt - 1));
            }
            match self.send(method, path, body, content_type) {
                Ok(resp) if resp.status == 429 || resp.status >= 500 => {
                    last = Some(self.status_error(method, path, &resp));
                }
                Ok(resp) => return Ok(resp),
                Err(e @ ReplicationError::Unavailable { .. }) => return Err(e),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| ReplicationError::DeliveryFailed {
            reason: "s3: no attempt made".into(),
        }))
    }

    fn backoff(&self, retry: u32) -> Duration {
        let exp = self
            .base_delay
            .saturating_mul(1u32 << retry.min(16))
            .min(Duration::from_secs(30));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let base = self.base_delay.as_nanos() as u64;
        let jitter = if base == 0 {
            0
        } else {
            u64::from(nanos) % base
        };
        exp + Duration::from_nanos(jitter)
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: Option<&str>,
    ) -> Result<HttpResponse, ReplicationError> {
        let base = self.endpoint.as_ref().ok_or_else(|| {
            let reason = match parse_http_url(&self.config.endpoint, "s3") {
                Err(HttpError::Unsupported(m)) | Err(HttpError::Delivery(m)) => m,
                Ok(_) => "s3: endpoint unavailable".into(),
            };
            ReplicationError::Unavailable { reason }
        })?;
        let encoded = encode_path(path);
        let target = HttpUrl {
            host: base.host.clone(),
            port: base.port,
            path: encoded.clone(),
        };
        let host = target.host_header();
        let amz_date = jiff::Timestamp::now()
            .strftime("%Y%m%dT%H%M%SZ")
            .to_string();
        let payload = sha256_hex(body);
        let mut headers: Vec<(&str, &str)> = vec![
            ("host", &host),
            ("x-amz-content-sha256", &payload),
            ("x-amz-date", &amz_date),
        ];
        if let Some(token) = &self.config.session_token {
            headers.push(("x-amz-security-token", token));
        }
        if let Some(ct) = content_type {
            headers.push(("content-type", ct));
        }
        let authorization = Signer {
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            region: &self.config.region,
            service: "s3",
        }
        .authorization(method, &encoded, &headers, &payload);
        let mut wire: Vec<(&str, &str)> =
            headers.into_iter().filter(|(k, _)| *k != "host").collect();
        wire.push(("Authorization", &authorization));
        request(
            method,
            &target,
            &wire,
            body,
            self.timeout,
            "s3",
            MAX_OBJECT_BYTES,
        )
        .map_err(|e| match e {
            HttpError::Unsupported(reason) => ReplicationError::Unavailable { reason },
            HttpError::Delivery(reason) => ReplicationError::DeliveryFailed { reason },
        })
    }

    fn spill(&self) -> Result<(), ReplicationError> {
        let Some(path) = &self.spool else {
            return Ok(());
        };
        let mut text = String::new();
        for (_, line) in &self.queue {
            text.push_str(line);
            text.push('\n');
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, text)
            .and_then(|_| std::fs::rename(&tmp, path))
            .map_err(|e| ReplicationError::Io {
                reason: format!("s3: write spool {}: {e}", path.display()),
            })
    }

    fn clear_spool(&self) -> Result<(), ReplicationError> {
        let Some(path) = &self.spool else {
            return Ok(());
        };
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(ReplicationError::Io {
                reason: format!("s3: remove spool {}: {e}", path.display()),
            }),
        }
    }

    fn flush_batches(&mut self) -> Result<(), ReplicationError> {
        if let Some(last) = self.last_replicated {
            self.queue.retain(|(seq, _)| *seq > last);
        }
        while !self.queue.is_empty() {
            let n = self.max_batch.min(self.queue.len());
            let first = self.queue[0].0;
            let last = self.queue[n - 1].0;
            let mut body = String::new();
            for (_, line) in self.queue.iter().take(n) {
                body.push_str(line);
                body.push('\n');
            }
            self.put_object(
                &self.object_key(first, last),
                body.as_bytes(),
                "application/x-ndjson",
            )?;
            self.put_object(
                &self.sidecar_key(),
                last.to_string().as_bytes(),
                "text/plain",
            )?;
            self.queue.drain(..n);
            self.last_replicated = Some(last);
            self.objects_written += 1;
        }
        Ok(())
    }
}

/// The `sequence` field of a signed audit JSONL line.
fn sequence_of(line: &str) -> Result<u64, ReplicationError> {
    let v: serde_json::Value = serde_json::from_str(line).map_err(|e| ReplicationError::Io {
        reason: format!("s3: audit line is not JSON: {e}"),
    })?;
    v.get("sequence")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| ReplicationError::Io {
            reason: "s3: audit line lacks an unsigned `sequence`".into(),
        })
}

impl AuditReplicator for S3Replicator {
    fn replicate_entry(&mut self, jsonl_line: &str) -> Result<(), ReplicationError> {
        let seq = sequence_of(jsonl_line)?;
        if self.queue.len() >= self.capacity {
            if let Some((old, _)) = self.queue.pop_front() {
                self.dropped += 1;
                self.alert(&format!(
                    "s3: queue full ({} entries); dropped oldest entry sequence {old}",
                    self.capacity
                ));
            }
        }
        self.queue.push_back((seq, jsonl_line.to_string()));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ReplicationError> {
        let result = self.resume().and_then(|_| self.flush_batches());
        match result {
            Ok(()) => self.clear_spool(),
            Err(e) => {
                let spilled = self.spill();
                self.alert(&format!(
                    "s3: replication to s3://{}/{} failed with {} entries queued: {e}",
                    self.config.bucket,
                    self.key(""),
                    self.queue.len()
                ));
                spilled?;
                Err(e)
            }
        }
    }

    fn backend_name(&self) -> &str {
        "s3"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    const SECRET: &str = "test-secret-key";

    #[derive(Default)]
    struct Store {
        objects: HashMap<String, Vec<u8>>,
        /// Statuses to answer the next requests with, before storing.
        script: VecDeque<u16>,
        requests: Vec<String>,
    }

    /// A fake S3: path-style PUT/GET of objects, signature and payload
    /// hash checked on every request.
    fn fake_s3() -> (String, Arc<Mutex<Store>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(Mutex::new(Store::default()));
        let shared = Arc::clone(&store);
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { return };
                let (method, path, headers, body) = read_request(&mut s);
                let (status, resp) = answer(&shared, &method, &path, &headers, &body);
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp.len()
                );
                let _ = s.write_all(&resp);
            }
        });
        (endpoint, store)
    }

    type Headers = Vec<(String, String)>;

    fn read_request(s: &mut std::net::TcpStream) -> (String, String, Headers, Vec<u8>) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let k = s.read(&mut chunk).unwrap();
            buf.extend_from_slice(&chunk[..k]);
            if let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..h]).to_string();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if buf.len() >= h + 4 + len || k == 0 {
                    let mut lines = head.split("\r\n");
                    let mut first = lines.next().unwrap().split(' ');
                    let method = first.next().unwrap().to_string();
                    let path = first.next().unwrap().to_string();
                    let headers = lines
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                        .collect();
                    return (method, path, headers, buf[h + 4..h + 4 + len].to_vec());
                }
            }
        }
    }

    fn answer(
        store: &Mutex<Store>,
        method: &str,
        path: &str,
        headers: &Headers,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let mut st = store.lock().unwrap();
        st.requests.push(format!("{method} {path}"));
        if let Some(status) = st.script.pop_front() {
            return (status, b"<Error><Code>Scripted</Code></Error>".to_vec());
        }
        let h = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        if h("x-amz-content-sha256") != sha256_hex(body) {
            return (
                400,
                b"<Error><Code>XAmzContentSHA256Mismatch</Code></Error>".to_vec(),
            );
        }
        // Recompute the signature over the headers the client says it signed.
        let auth = h("authorization");
        let signed: Vec<&str> = auth
            .split("SignedHeaders=")
            .nth(1)
            .and_then(|s| s.split(',').next())
            .unwrap_or("")
            .split(';')
            .collect();
        let pairs: Vec<(&str, &str)> = signed.iter().map(|k| (*k, h(k))).collect();
        let region = auth.split('/').nth(2).unwrap_or("");
        let expected = Signer {
            access_key_id: "AKID",
            secret_access_key: SECRET,
            region,
            service: "s3",
        }
        .authorization(method, path, &pairs, h("x-amz-content-sha256"));
        if auth != expected || !signed.contains(&"host") || !signed.contains(&"x-amz-date") {
            return (
                403,
                b"<Error><Code>SignatureDoesNotMatch</Code></Error>".to_vec(),
            );
        }
        match method {
            "PUT" => {
                st.objects.insert(path.to_string(), body.to_vec());
                (200, Vec::new())
            }
            "GET" => match st.objects.get(path) {
                Some(b) => (200, b.clone()),
                None => (404, b"<Error><Code>NoSuchKey</Code></Error>".to_vec()),
            },
            _ => (405, Vec::new()),
        }
    }

    fn config(endpoint: &str) -> S3Config {
        S3Config {
            endpoint: endpoint.to_string(),
            region: "us-east-1".into(),
            bucket: "audit".into(),
            prefix: "/fleet/".into(),
            shard: "robot-7".into(),
            access_key_id: "AKID".into(),
            secret_access_key: SECRET.into(),
            session_token: None,
        }
    }

    fn replicator(endpoint: &str) -> S3Replicator {
        S3Replicator::new(config(endpoint)).with_retry(3, Duration::ZERO)
    }

    fn line(seq: u64) -> String {
        format!(r#"{{"sequence":{seq},"entry_hash":"sha256:{seq:02x}","entry_signature":"s"}}"#)
    }

    fn feed(r: &mut S3Replicator, seqs: std::ops::RangeInclusive<u64>) {
        for s in seqs {
            r.replicate_entry(&line(s)).unwrap();
        }
    }

    fn object(store: &Mutex<Store>, key: &str) -> Option<String> {
        store
            .lock()
            .unwrap()
            .objects
            .get(&format!("/audit/{key}"))
            .map(|b| String::from_utf8(b.clone()).unwrap())
    }

    #[test]
    fn flush_writes_a_sequence_range_object_and_the_sidecar() {
        let (ep, store) = fake_s3();
        let mut r = replicator(&ep);
        feed(&mut r, 1..=3);
        r.flush().unwrap();
        assert_eq!(
            r.object_key(1, 3),
            "fleet/robot-7/00000000000000000001-00000000000000000003.jsonl"
        );
        let body = object(&store, &r.object_key(1, 3)).unwrap();
        assert_eq!(body, format!("{}\n{}\n{}\n", line(1), line(2), line(3)));
        assert_eq!(
            object(&store, "fleet/robot-7/last_replicated_sequence").unwrap(),
            "3"
        );
        assert_eq!(
            (
                r.queued(),
                r.objects_written(),
                r.last_replicated_sequence()
            ),
            (0, 1, Some(3))
        );
        assert_eq!(
            r.get_object(&r.object_key(1, 3)).unwrap().unwrap(),
            body.as_bytes()
        );
        assert_eq!(r.get_object("fleet/robot-7/missing").unwrap(), None);
    }

    #[test]
    fn batches_are_split_at_max_batch() {
        let (ep, store) = fake_s3();
        let mut r = replicator(&ep).with_max_batch(2);
        feed(&mut r, 10..=14);
        r.flush().unwrap();
        for (a, b) in [(10, 11), (12, 13), (14, 14)] {
            assert!(object(&store, &r.object_key(a, b)).is_some(), "{a}-{b}");
        }
        assert_eq!(r.objects_written(), 3);
    }

    #[test]
    fn restart_resumes_from_the_sidecar_without_re_pushing() {
        let (ep, store) = fake_s3();
        let mut first = replicator(&ep);
        feed(&mut first, 1..=5);
        first.flush().unwrap();
        drop(first);

        // A new process re-reads the whole log and replays it.
        let mut second = replicator(&ep);
        assert_eq!(second.resume().unwrap(), Some(5));
        feed(&mut second, 1..=7);
        second.flush().unwrap();
        let objects = store.lock().unwrap().objects.len();
        assert_eq!(objects, 3, "two range objects plus the sidecar");
        assert_eq!(
            object(&store, &second.object_key(6, 7)).unwrap(),
            format!("{}\n{}\n", line(6), line(7))
        );
        assert_eq!(object(&store, &second.sidecar_key()).unwrap(), "7");
    }

    #[test]
    fn transient_failures_are_retried() {
        let (ep, store) = fake_s3();
        let mut r = replicator(&ep);
        r.resume().unwrap();
        store.lock().unwrap().script.extend([503, 429]);
        feed(&mut r, 1..=1);
        r.flush().unwrap();
        assert!(object(&store, &r.object_key(1, 1)).is_some());
    }

    #[test]
    fn client_errors_are_not_retried() {
        let (ep, store) = fake_s3();
        let mut cfg = config(&ep);
        cfg.secret_access_key = "wrong".into();
        let mut r = S3Replicator::new(cfg).with_retry(5, Duration::ZERO);
        feed(&mut r, 1..=1);
        let err = r.flush().unwrap_err();
        assert!(
            matches!(&err, ReplicationError::DeliveryFailed { reason } if reason.contains("403 SignatureDoesNotMatch")),
            "{err}"
        );
        assert_eq!(
            store.lock().unwrap().requests.len(),
            1,
            "403 must not be retried"
        );
        assert_eq!(r.queued(), 1);
    }

    #[test]
    fn persistent_failure_spills_to_the_spool_and_the_next_start_delivers_it() {
        let dir = tempfile::tempdir().unwrap();
        let spool = dir.path().join("s3.spool");
        let (ep, store) = fake_s3();
        let (sink, alerts) = crate::replication::tests::shared_sink();

        let mut r = replicator(&ep)
            .with_spool(spool.clone())
            .with_alert_sink(sink);
        r.resume().unwrap();
        store.lock().unwrap().script.extend([500, 500, 500]);
        feed(&mut r, 1..=3);
        assert!(matches!(
            r.flush(),
            Err(ReplicationError::DeliveryFailed { .. })
        ));
        assert_eq!(
            std::fs::read_to_string(&spool).unwrap(),
            format!("{}\n{}\n{}\n", line(1), line(2), line(3))
        );
        assert!(alerts
            .alerts()
            .iter()
            .any(|a| a.contains("3 entries queued")));
        drop(r);

        // Next start: spooled entries come back ahead of new ones.
        let mut next = replicator(&ep).with_spool(spool.clone());
        feed(&mut next, 3..=4);
        next.flush().unwrap();
        assert_eq!(
            object(&store, &next.object_key(1, 4)).unwrap(),
            format!("{}\n{}\n{}\n{}\n", line(1), line(2), line(3), line(4))
        );
        assert!(!spool.exists(), "spool removed once delivered");
    }

    #[test]
    fn unreachable_endpoint_is_a_delivery_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ep = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let mut r = replicator(&ep).with_timeout(Duration::from_millis(200));
        feed(&mut r, 1..=1);
        assert!(matches!(
            r.flush(),
            Err(ReplicationError::DeliveryFailed { .. })
        ));
        assert_eq!(r.queued(), 1);
    }

    #[test]
    fn https_endpoint_is_unavailable() {
        let mut r = replicator("https://s3.amazonaws.com");
        feed(&mut r, 1..=1);
        assert!(matches!(
            r.flush(),
            Err(ReplicationError::Unavailable { reason }) if reason.contains("https://")
        ));
    }

    #[test]
    fn queue_is_bounded_with_oldest_drop_and_alert() {
        let (sink, alerts) = crate::replication::tests::shared_sink();
        let mut r = replicator("http://127.0.0.1:1")
            .with_capacity(2)
            .with_alert_sink(sink);
        feed(&mut r, 1..=3);
        assert_eq!((r.queued(), r.dropped_count()), (2, 1));
        assert!(alerts.alerts()[0].contains("dropped oldest entry sequence 1"));
        assert_eq!(S3_QUEUE_CAPACITY, 10_000);
    }

    #[test]
    fn rejects_lines_without_a_sequence() {
        let mut r = replicator("http://127.0.0.1:1");
        assert!(r.replicate_entry("not json").is_err());
        assert!(r.replicate_entry(r#"{"sequence":-1}"#).is_err());
        assert_eq!(r.queued(), 0);
    }

    #[test]
    fn debug_redacts_credentials() {
        let mut cfg = config("http://h");
        cfg.session_token = Some("tok-123".into());
        let shown = format!("{cfg:?}");
        assert!(
            !shown.contains(SECRET) && !shown.contains("tok-123"),
            "{shown}"
        );
        assert!(shown.contains("AKID"));
    }

    #[test]
    fn session_token_is_sent_and_signed() {
        let (ep, store) = fake_s3();
        let mut cfg = config(&ep);
        cfg.session_token = Some("tok".into());
        let mut r = S3Replicator::new(cfg).with_retry(1, Duration::ZERO);
        feed(&mut r, 1..=1);
        r.flush().unwrap();
        assert!(object(&store, &r.object_key(1, 1)).is_some());
    }
}
