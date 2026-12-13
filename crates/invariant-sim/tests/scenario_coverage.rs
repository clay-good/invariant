//! Spec-ID coverage for `docs/robotics/spec-15m-campaign.md` §3 (v12-N-1).
//!
//! A spec ID is covered either by a `ScenarioType` generator (`spec_id()`)
//! or, for the wire-shape Category N rows that cannot be expressed as typed
//! `Command` emission, by an out-of-band harness listed in [`OUT_OF_BAND`].
//! The gap report is a hard assertion: every spec ID must be covered except
//! the ones in [`KNOWN_GAPS`], and a known gap that gains coverage must be
//! removed from that list.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use invariant_sim::robotics::scenario::ScenarioType;

/// Spec IDs covered outside the `ScenarioType` generator layer:
/// `(spec ID, workspace-relative evidence file, marker that must appear in it)`.
const OUT_OF_BAND: &[(&str, &str, &str)] = &[
    // Grammar-based fuzzing: correctly-typed, semantically invalid JSON;
    // every mutation must parse and be rejected while the base is approved.
    (
        "N-03",
        "crates/invariant-fuzz/src/robotics/protocol/wire.rs",
        "fn n_03_grammar_mutations_parse_and_are_rejected",
    ),
    // Coverage-guided fuzzing: libFuzzer over the full validate pipeline.
    (
        "N-04",
        "fuzz/fuzz_targets/fuzz_validate_pipeline.rs",
        "VALIDATOR.validate(",
    ),
    // Differential fuzzing: 50,000 seeded adversarial commands through the
    // Rust validator and the independent Python reference; P1/P2/P3/P5/P8
    // verdicts must agree on every command.
    (
        "N-05",
        "crates/invariant-fuzz/tests/n05_differential.rs",
        "fn n05_rust_and_python_reference_agree",
    ),
    // JSON bomb: depth-wrapped adversarial JSON into the deserializer.
    ("N-06", "fuzz/fuzz_targets/fuzz_json_bomb.rs", "N-06"),
    // COSE/CBOR: raw bytes as a `SignedPca` envelope into `verify_chain`.
    ("N-07", "fuzz/fuzz_targets/fuzz_cose_envelope.rs", "N-07"),
    // Type confusion: every node of a fully-populated command x every
    // wrong JSON kind; nothing may be silently coerced.
    (
        "N-09",
        "crates/invariant-fuzz/src/robotics/protocol/wire.rs",
        "fn n_09_type_confusion_never_coerces",
    ),
];

/// Spec IDs with no coverage yet. Shrink only; empty since every §3 row
/// gained a generator or an out-of-band harness.
const KNOWN_GAPS: &[&str] = &[];

/// Step 1: `Scenario::all()` enumerates the full variant set with no duplicates.
///
/// We do not pull `strum::IntoEnumIterator` in just for the count. Instead,
/// `ScenarioType::spec_id` is an exhaustive match (no `_` arm), so any
/// new variant is a compile error until it is bound in `spec_id` AND added
/// to `all()`. This test asserts the second half of that contract — every
/// item in `all()` is distinct and `spec_id` is callable on every one.
#[test]
fn all_is_distinct_and_spec_id_callable() {
    let variants = ScenarioType::all();
    assert!(
        !variants.is_empty(),
        "ScenarioType::all() must not be empty"
    );

    let mut seen = HashSet::new();
    for v in variants {
        let inserted = seen.insert(format!("{v:?}"));
        assert!(inserted, "ScenarioType::all() contains a duplicate: {v:?}");
        // spec_id must not panic on any variant.
        let _ = v.spec_id();
    }
    assert_eq!(seen.len(), variants.len());
}

/// Step 2: every spec_id is either "unassigned" or matches `^[A-N]-\d{2}$`.
#[test]
fn every_spec_id_is_unassigned_or_well_formed() {
    for v in ScenarioType::all() {
        let id = v.spec_id();
        if id == "unassigned" {
            continue;
        }
        assert!(
            is_well_formed_spec_id(id),
            "ScenarioType::{v:?} returned malformed spec_id {id:?}; \
             expected 'unassigned' or `[A-N]-\\d{{2}}`"
        );
    }
}

/// Step 3: every spec ID in `docs/robotics/spec-15m-campaign.md` is covered
/// by a generator or an out-of-band harness, except [`KNOWN_GAPS`].
#[test]
fn spec_id_gap_report() {
    let spec_ids = extract_spec_ids_from_campaign_doc();
    assert!(
        spec_ids.len() >= 100,
        "expected ≥100 spec IDs in docs/robotics/spec-15m-campaign.md, found {}",
        spec_ids.len()
    );

    let mut implemented: BTreeSet<&'static str> = BTreeSet::new();
    for v in ScenarioType::all() {
        let id = v.spec_id();
        if id != "unassigned" {
            implemented.insert(id);
        }
    }
    for &(id, _, _) in OUT_OF_BAND {
        implemented.insert(id);
    }

    let missing: Vec<String> = spec_ids
        .iter()
        .filter(|id| !implemented.contains(id.as_str()))
        .cloned()
        .collect();

    eprintln!(
        "spec_id coverage: {}/{} ids implemented; {} gaps",
        implemented.len(),
        spec_ids.len(),
        missing.len()
    );
    for id in &missing {
        eprintln!("  - {id}");
    }

    let unexpected: Vec<&String> = missing
        .iter()
        .filter(|id| !KNOWN_GAPS.contains(&id.as_str()))
        .collect();
    assert!(
        unexpected.is_empty(),
        "spec IDs with no generator and no out-of-band harness: {unexpected:?}"
    );
    let stale: Vec<&&str> = KNOWN_GAPS
        .iter()
        .filter(|id| !missing.iter().any(|m| m == *id))
        .collect();
    assert!(
        stale.is_empty(),
        "KNOWN_GAPS lists covered IDs; remove them: {stale:?}"
    );
}

/// Step 4: every out-of-band entry points at a real file that still
/// carries its marker, is a real spec ID, and does not double-book an ID
/// that a generator already covers.
#[test]
fn out_of_band_evidence_exists() {
    let spec_ids = extract_spec_ids_from_campaign_doc();
    let generator_ids: BTreeSet<&str> = ScenarioType::all().iter().map(|v| v.spec_id()).collect();
    for &(id, rel, marker) in OUT_OF_BAND {
        assert!(spec_ids.contains(id), "{id} is not a spec ID");
        assert!(
            !generator_ids.contains(id),
            "{id} is covered by a generator; drop it from OUT_OF_BAND"
        );
        let path = workspace_root().join(rel);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{id}: evidence {} unreadable: {e}", path.display()));
        assert!(text.contains(marker), "{id}: {rel} lacks marker {marker:?}");
    }
}

// ---- helpers ---------------------------------------------------------------

fn is_well_formed_spec_id(s: &str) -> bool {
    // `^[A-N]-\d{2}$` without pulling in `regex`.
    let bytes = s.as_bytes();
    bytes.len() == 4
        && (bytes[0] >= b'A' && bytes[0] <= b'N')
        && bytes[1] == b'-'
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit()
}

fn extract_spec_ids_from_campaign_doc() -> BTreeSet<String> {
    let path = workspace_root()
        .join("docs")
        .join("robotics")
        .join("spec-15m-campaign.md");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));

    let mut ids = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let b = bytes[i];
        if (b'A'..=b'N').contains(&b)
            && bytes.get(i + 1) == Some(&b'-')
            && bytes
                .get(i + 2)
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            && bytes
                .get(i + 3)
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
        {
            // Reject if the character before is alphanumeric (avoid matching
            // mid-word like `bA-01`).
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            // Reject if the character after is alphanumeric.
            let after = bytes.get(i + 4);
            let after_ok = after.is_none() || !after.unwrap().is_ascii_alphanumeric();
            if prev_ok && after_ok {
                ids.insert(std::str::from_utf8(&bytes[i..i + 4]).unwrap().to_string());
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    ids
}

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR points at crates/invariant-sim/.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root must be two levels above the crate manifest")
        .to_path_buf()
}

#[test]
fn well_formed_helper_matches_only_expected_shape() {
    assert!(is_well_formed_spec_id("A-01"));
    assert!(is_well_formed_spec_id("N-10"));
    assert!(!is_well_formed_spec_id("a-01"));
    assert!(!is_well_formed_spec_id("O-01")); // O is past N
    assert!(!is_well_formed_spec_id("A-1"));
    assert!(!is_well_formed_spec_id("A-001"));
    assert!(!is_well_formed_spec_id("unassigned"));
}
