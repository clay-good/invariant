//! S3 replication against a real S3-compatible store (spec-v11 4.2).
//!
//! Runs only with `--features replication-integration`, and then requires
//! `INVARIANT_S3_ENDPOINT`, `INVARIANT_S3_ACCESS_KEY` and
//! `INVARIANT_S3_SECRET_KEY` (CI starts MinIO for it):
//!
//! ```sh
//! docker run -d -p 9000:9000 -e MINIO_ROOT_USER=invariant \
//!   -e MINIO_ROOT_PASSWORD=invariant-secret chainguard/minio server /data
//! INVARIANT_S3_ENDPOINT=http://127.0.0.1:9000 INVARIANT_S3_ACCESS_KEY=invariant \
//!   INVARIANT_S3_SECRET_KEY=invariant-secret \
//!   cargo test -p invariant-protocol --features replication-integration --test s3_minio
//! ```
#![cfg(feature = "replication-integration")]

use invariant_core::replication::{AuditReplicator, S3Config, S3Replicator};
use std::time::Duration;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set for replication-integration"))
}

fn config(shard: &str) -> S3Config {
    S3Config {
        endpoint: env("INVARIANT_S3_ENDPOINT"),
        region: std::env::var("INVARIANT_S3_REGION").unwrap_or_else(|_| "us-east-1".into()),
        bucket: "invariant-audit".into(),
        prefix: "it".into(),
        shard: shard.into(),
        access_key_id: env("INVARIANT_S3_ACCESS_KEY"),
        secret_access_key: env("INVARIANT_S3_SECRET_KEY"),
        session_token: None,
    }
}

fn line(seq: u64) -> String {
    format!(r#"{{"sequence":{seq},"entry_hash":"sha256:{seq:064x}","entry_signature":"sig"}}"#)
}

#[test]
fn replicates_and_resumes_from_the_sidecar_across_a_restart() {
    // A fresh shard per run keeps reruns against one store independent.
    let shard = format!(
        "run-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let open = || S3Replicator::new(config(&shard)).with_retry(5, Duration::from_millis(100));
    open().create_bucket().expect("create bucket");

    let mut first = open();
    assert_eq!(first.resume().unwrap(), None);
    for s in 1..=5 {
        first.replicate_entry(&line(s)).unwrap();
    }
    first.flush().unwrap();
    drop(first);

    // Restart: replay the whole log; only 6..=7 may be pushed.
    let mut second = open().with_max_batch(1);
    assert_eq!(second.resume().unwrap(), Some(5));
    for s in 1..=7 {
        second.replicate_entry(&line(s)).unwrap();
    }
    second.flush().unwrap();
    assert_eq!(second.objects_written(), 2);

    let get = |key: String| String::from_utf8(second.get_object(&key).unwrap().unwrap()).unwrap();
    let expected: String = (1..=5).map(|s| line(s) + "\n").collect();
    assert_eq!(get(second.object_key(1, 5)), expected);
    assert_eq!(get(second.object_key(6, 6)), line(6) + "\n");
    assert_eq!(get(second.object_key(7, 7)), line(7) + "\n");
    assert_eq!(get(second.sidecar_key()), "7");
    assert_eq!(second.get_object(&second.object_key(1, 7)).unwrap(), None);
}
