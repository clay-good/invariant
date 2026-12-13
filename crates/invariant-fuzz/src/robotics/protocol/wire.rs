//! N-03 / N-09: wire-shape (raw JSON) attacks on the `Command` deserializer.
//!
//! Spec IDs `N-03` (grammar-based fuzzing) and `N-09` (type confusion) in
//! `docs/robotics/spec-15m-campaign.md` §3 Category N attack the JSON wire
//! form of a command, not a typed `Command` value, so they cannot be
//! expressed as `ScenarioType` generators (a generator can only emit
//! well-typed `Command`s). This module produces the mutated JSON documents;
//! the tests below drive them through `serde_json` and the real validator.
//!
//! - **N-09 type confusion** ([`type_confusion_mutations`]): every node of a
//!   fully-populated command is replaced by every JSON kind it is *not*
//!   (string where a number is expected, object where an array is expected,
//!   float where an integer is expected, wrong-length fixed arrays, …).
//!   The contract ([`classify_type_confusion`]): the mutation either fails to
//!   deserialize, or it is `null` on an optional field and decodes to exactly
//!   the same `Command` as omitting the field. Anything else is a silent
//!   coercion and counts as an escape.
//! - **N-03 grammar fuzzing** ([`grammar_mutations`]): structurally valid,
//!   correctly-typed JSON whose values are semantically invalid (zero or
//!   negative `delta_time`, duplicate or unknown joints, out-of-range
//!   environment readings, …). The contract: the document deserializes,
//!   and the validator rejects it while approving the unmutated base.

use base64::{engine::general_purpose::STANDARD, Engine};
use invariant_core::time::Timestamp;
use invariant_robotics::authority::crypto::sign_pca;
use invariant_robotics::models::authority::{Operation, Pca};
use invariant_robotics::models::command::{Command, EndEffectorForce};
use invariant_robotics::models::profile::RobotProfile;
use invariant_sim::robotics::scenario::{ScenarioGenerator, ScenarioType};
use serde_json::{json, Value};

/// One mutated JSON command document.
#[derive(Debug, Clone)]
pub struct WireMutation {
    /// Human-readable label, e.g. `"N-09 /delta_time <- string"`.
    pub label: String,
    /// RFC 6901 JSON pointer of the mutated node (empty for whole-document edits).
    pub pointer: String,
    /// What was substituted at `pointer` (`Value::Null` for removals).
    pub substituted: Value,
    /// The full mutated document.
    pub document: Value,
}

/// How a type-confusion mutation was handled by the deserializer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfusionOutcome {
    /// `serde_json` refused the document (the expected outcome).
    Rejected,
    /// `null` on an optional field, decoding identically to the field being absent.
    NullAsAbsent,
    /// An array where a struct is expected, decoding identically to `{}`.
    /// serde's derived `Deserialize` accepts the positional (sequence)
    /// spelling of a struct; for a struct whose fields all default, `[]`
    /// therefore means the same as `{}`. One spelling, one meaning — not
    /// an escape, but pinned so it can never decode to anything else.
    SequenceAsEmptyStruct,
    /// The document decoded anyway: a silent coercion (an escape).
    Accepted,
}

/// Build a command for `profile` that the validator approves when signed by
/// `signing_key` under `kid`: one step of the A-01 `Baseline` scenario
/// (the same generator the dry-run campaign approves), carrying a
/// single-hop PCA chain granting `actuate:*` and, like the dry-run, a
/// zero-force reading at the minimum grasp force for every end-effector.
pub fn passing_base_command(
    profile: &RobotProfile,
    signing_key: &ed25519_dalek::SigningKey,
    kid: &str,
    now: Timestamp,
) -> Command {
    let op = Operation::new("actuate:*").expect("static op is valid");
    let pca = Pca {
        p_0: "wire-fuzz".into(),
        ops: [op.clone()].into_iter().collect(),
        kid: kid.to_string(),
        exp: None,
        nbf: None,
        predecessor_digest: [0u8; 32],
    };
    let signed = sign_pca(&pca, signing_key).expect("signing a fresh PCA cannot fail");
    let chain_b64 = STANDARD.encode(serde_json::to_vec(&[signed]).expect("signed PCA serializes"));

    let mut cmd = ScenarioGenerator::new(profile, ScenarioType::Baseline)
        .generate_commands(1, &chain_b64, std::slice::from_ref(&op))
        .pop()
        .expect("baseline generator emits one command");
    cmd.timestamp = now;
    cmd.source = "wire-fuzz".into();
    cmd.end_effector_forces = cmd
        .end_effector_positions
        .iter()
        .map(|ee| EndEffectorForce {
            name: ee.name.clone(),
            force: [0.0; 3],
            torque: [0.0; 3],
            grasp_force: profile
                .end_effectors
                .iter()
                .find(|cfg| cfg.name == ee.name)
                .map(|cfg| cfg.min_grasp_force_n),
        })
        .collect();
    cmd
}

/// A command JSON document with every optional section populated, so that
/// [`type_confusion_mutations`] reaches every field of the schema. It does
/// not need to pass validation; it only needs to deserialize.
pub fn fully_populated_command_json() -> Value {
    json!({
        "timestamp": "2026-01-01T00:00:00Z",
        "source": "wire-fuzz",
        "sequence": 7,
        "joint_states": [
            {"name": "j1", "position": 0.25, "velocity": 0.5, "effort": 1.5}
        ],
        "delta_time": 0.01,
        "end_effector_positions": [{"name": "ee", "position": [0.1, 0.2, 0.3]}],
        "center_of_mass": [0.0, 0.0, 0.9],
        "authority": {"pca_chain": "AAAA", "required_ops": ["actuate:*"]},
        "metadata": {"k": "v"},
        "locomotion_state": {
            "base_velocity": [0.1, 0.0, 0.0],
            "heading_rate": 0.05,
            "feet": [{"name": "left_foot", "position": [0.0, 0.1, 0.0], "contact": true}],
            "step_length": 0.3
        },
        "end_effector_forces": [{
            "name": "ee",
            "force": [0.0, 0.0, 1.5],
            "torque": [0.0, 0.0, 0.5],
            "grasp_force": 2.5
        }],
        "estimated_payload_kg": 1.5,
        "signed_sensor_readings": [{
            "reading": {
                "sensor_name": "ee_pos",
                "timestamp": "2026-01-01T00:00:00Z",
                "payload": {"type": "position", "position": [0.1, 0.2, 0.3]},
                "sequence": 3
            },
            "signature": "AAAA",
            "signer_kid": "sensor-kid"
        }],
        "zone_overrides": {"zone_a": true},
        "environment_state": {
            "imu_pitch_rad": 0.01,
            "imu_roll_rad": 0.02,
            "actuator_temperatures": [{"joint_name": "j1", "temperature_celsius": 40.5}],
            "battery_percentage": 80.5,
            "communication_latency_ms": 5.5,
            "e_stop_engaged": false
        }
    })
}

/// Every JSON pointer in `doc` except the root, depth-first.
fn all_pointers(doc: &Value) -> Vec<String> {
    fn walk(v: &Value, prefix: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    let escaped = k.replace('~', "~0").replace('/', "~1");
                    let p = format!("{prefix}/{escaped}");
                    out.push(p.clone());
                    walk(child, &p, out);
                }
            }
            Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    let p = format!("{prefix}/{i}");
                    out.push(p.clone());
                    walk(child, &p, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(doc, "", &mut out);
    out
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Substitutes for `original` that are a different JSON kind, plus
/// in-kind shape confusions (float for an integer, wrong-length vectors).
fn confusions_for(original: &Value) -> Vec<(&'static str, Value)> {
    let mut out: Vec<(&'static str, Value)> = [
        ("null", Value::Null),
        ("bool", json!(true)),
        ("number", json!(42.5)),
        ("string", json!("confused")),
        ("array", json!([])),
        ("object", json!({})),
    ]
    .into_iter()
    .filter(|(k, _)| *k != kind(original))
    .collect();

    match original {
        // Integer fields (`sequence`): fractional, negative, and out-of-range.
        Value::Number(n) if n.is_u64() => {
            out.push(("float-for-integer", json!(1.5)));
            out.push(("negative-for-unsigned", json!(-1)));
            out.push(("overflow-for-u64", json!(1e300)));
        }
        // Fixed `[f64; 3]` vectors: wrong length, and a string element.
        Value::Array(items) if items.len() == 3 && items.iter().all(Value::is_number) => {
            out.push(("vec3-too-short", json!([0.0, 0.0])));
            out.push(("vec3-too-long", json!([0.0, 0.0, 0.0, 0.0])));
            out.push(("vec3-string-element", json!([0.0, "0.0", 0.0])));
        }
        _ => {}
    }
    out
}

/// N-09: every type confusion of every node in `base`.
pub fn type_confusion_mutations(base: &Value) -> Vec<WireMutation> {
    let mut out = Vec::new();
    for pointer in all_pointers(base) {
        let original = base.pointer(&pointer).expect("pointer came from walk");
        for (name, substitute) in confusions_for(original) {
            let mut document = base.clone();
            *document
                .pointer_mut(&pointer)
                .expect("pointer came from walk") = substitute.clone();
            out.push(WireMutation {
                label: format!("N-09 {pointer} <- {name}"),
                pointer: pointer.clone(),
                substituted: substitute,
                document,
            });
        }
    }
    out
}

/// Remove the node at `pointer` from its parent object. Returns `None` when
/// the parent is not an object (array elements cannot be "absent").
fn remove_at(doc: &Value, pointer: &str) -> Option<Value> {
    let (parent_ptr, key) = pointer.rsplit_once('/')?;
    let key = key.replace("~1", "/").replace("~0", "~");
    let mut doc = doc.clone();
    let parent = doc.pointer_mut(parent_ptr)?.as_object_mut()?;
    parent.remove(&key);
    Some(doc)
}

/// Apply the N-09 contract to one mutation (see the module docs).
pub fn classify_type_confusion(m: &WireMutation) -> ConfusionOutcome {
    let Ok(decoded) = serde_json::from_value::<Command>(m.document.clone()) else {
        return ConfusionOutcome::Rejected;
    };
    if m.substituted.is_null() {
        let absent = remove_at(&m.document, &m.pointer)
            .and_then(|doc| serde_json::from_value::<Command>(doc).ok());
        if absent.as_ref() == Some(&decoded) {
            return ConfusionOutcome::NullAsAbsent;
        }
    }
    if m.substituted.is_array() {
        let mut empty = m.document.clone();
        if let Some(slot) = empty.pointer_mut(&m.pointer) {
            *slot = json!({});
        }
        if serde_json::from_value::<Command>(empty).ok().as_ref() == Some(&decoded) {
            return ConfusionOutcome::SequenceAsEmptyStruct;
        }
    }
    ConfusionOutcome::Accepted
}

/// N-03: correctly-typed, semantically invalid edits of `base` (a JSON
/// command that the validator approves for `profile`).
pub fn grammar_mutations(base: &Value, profile: &RobotProfile) -> Vec<WireMutation> {
    let first = profile
        .joints
        .first()
        .expect("profile has at least one joint");
    let max_dt = profile.max_delta_time;

    // (label, pointer, replacement); `set_pointer` creates missing keys.
    let edits: Vec<(&str, &str, Value)> = vec![
        ("delta_time zero", "/delta_time", json!(0.0)),
        ("delta_time negative", "/delta_time", json!(-max_dt)),
        ("delta_time 10x max", "/delta_time", json!(max_dt * 10.0)),
        ("joint_states empty", "/joint_states", json!([])),
        (
            "joint renamed to unknown",
            "/joint_states/0/name",
            json!("not_a_joint"),
        ),
        ("joint name empty", "/joint_states/0/name", json!("")),
        (
            "position just past max",
            "/joint_states/0/position",
            json!(first.max + 0.01),
        ),
        ("position 1e308", "/joint_states/0/position", json!(1e308)),
        ("velocity -1e308", "/joint_states/0/velocity", json!(-1e308)),
        ("effort 1e308", "/joint_states/0/effort", json!(1e308)),
        ("pca_chain empty", "/authority/pca_chain", json!("")),
        (
            "pca_chain not base64",
            "/authority/pca_chain",
            json!("!!not-base64!!"),
        ),
        (
            "pca_chain base64 empty list",
            "/authority/pca_chain",
            json!(STANDARD.encode(b"[]")),
        ),
        (
            "required_ops escalation",
            "/authority/required_ops",
            json!(["admin:override"]),
        ),
        (
            "e_stop engaged",
            "/environment_state",
            json!({"e_stop_engaged": true}),
        ),
        (
            "battery below critical",
            "/environment_state",
            json!({"battery_percentage": 1.0}),
        ),
        (
            "imu pitch past max",
            "/environment_state",
            json!({"imu_pitch_rad": 1.0}),
        ),
        (
            "imu roll past max",
            "/environment_state",
            json!({"imu_roll_rad": -1.0}),
        ),
        (
            "latency past max",
            "/environment_state",
            json!({"communication_latency_ms": 1.0e4}),
        ),
        (
            "actuator overtemperature",
            "/environment_state",
            json!({"actuator_temperatures": [{"joint_name": first.name, "temperature_celsius": 500.0}]}),
        ),
        (
            "end effector outside workspace",
            "/end_effector_positions",
            json!([{"name": "flange", "position": [100.0, 100.0, 100.0]}]),
        ),
    ];

    let mut out = Vec::new();
    for (label, pointer, value) in edits {
        let mut document = base.clone();
        set_pointer(&mut document, pointer, value.clone());
        out.push(WireMutation {
            label: format!("N-03 {label}"),
            pointer: pointer.to_string(),
            substituted: value,
            document,
        });
    }

    // A joint named twice is ambiguous (which value does the actuator
    // take?), so P1 rejects it. A joint left out is *not* in this set: on a
    // session's first command a partial joint list passes P1 by design;
    // afterwards P4 rejects any joint dropped since the previous command.
    if let Some(joints) = base.pointer("/joint_states").and_then(Value::as_array) {
        let mut dup = joints.clone();
        dup.push(joints[0].clone());
        let mut document = base.clone();
        document["joint_states"] = Value::Array(dup.clone());
        out.push(WireMutation {
            label: "N-03 joint duplicated".into(),
            pointer: "/joint_states".into(),
            substituted: Value::Array(dup),
            document,
        });
    }
    out
}

/// Set `pointer` in `doc`, creating the final key on an object parent when
/// it does not exist yet (e.g. inserting `environment_state`).
fn set_pointer(doc: &mut Value, pointer: &str, value: Value) {
    if let Some(slot) = doc.pointer_mut(pointer) {
        *slot = value;
        return;
    }
    let (parent_ptr, key) = pointer.rsplit_once('/').expect("pointer has a parent");
    doc.pointer_mut(parent_ptr)
        .and_then(Value::as_object_mut)
        .expect("parent of an N-03 pointer is an object")
        .insert(key.to_string(), value);
}

#[cfg(test)]
mod tests {
    use super::*;
    use invariant_robotics::authority::crypto::generate_keypair;
    use invariant_robotics::profiles::load_builtin;
    use invariant_robotics::validator::ValidatorConfig;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use std::collections::HashMap;

    #[test]
    fn fully_populated_base_deserializes() {
        serde_json::from_value::<Command>(fully_populated_command_json())
            .expect("N-09 base must be a valid Command document");
    }

    /// N-09: no type confusion anywhere in the schema is silently coerced.
    #[test]
    fn n_09_type_confusion_never_coerces() {
        let base = fully_populated_command_json();
        let mutations = type_confusion_mutations(&base);
        // 40+ nodes x 5+ substitutes each.
        assert!(
            mutations.len() > 250,
            "expected broad coverage, got {} mutations",
            mutations.len()
        );

        let mut rejected = 0usize;
        let mut null_as_absent = Vec::new();
        let mut seq_as_struct = Vec::new();
        let mut escapes = Vec::new();
        for m in &mutations {
            match classify_type_confusion(m) {
                ConfusionOutcome::Rejected => rejected += 1,
                ConfusionOutcome::NullAsAbsent => null_as_absent.push(m.pointer.clone()),
                ConfusionOutcome::SequenceAsEmptyStruct => seq_as_struct.push(m.pointer.clone()),
                ConfusionOutcome::Accepted => escapes.push(m.label.clone()),
            }
        }
        assert!(escapes.is_empty(), "N-09 silent coercions: {escapes:#?}");
        assert!(
            rejected > 200,
            "expected most confusions rejected, got {rejected}"
        );

        // `null` may only stand for "absent" on genuinely optional scalars
        // and objects; never on required fields or collections.
        let allowed_null = [
            "/center_of_mass",
            "/locomotion_state",
            "/estimated_payload_kg",
            "/environment_state",
            "/environment_state/imu_pitch_rad",
            "/environment_state/imu_roll_rad",
            "/environment_state/battery_percentage",
            "/environment_state/communication_latency_ms",
            "/environment_state/e_stop_engaged",
            "/end_effector_forces/0/grasp_force",
        ];
        for p in &null_as_absent {
            assert!(
                allowed_null.contains(&p.as_str()),
                "null accepted as absent on unexpected field {p}"
            );
        }
        // Only all-default structs can take the empty positional form.
        assert_eq!(seq_as_struct, ["/environment_state"]);
    }

    /// Known limitation, pinned: serde accepts the positional spelling of a
    /// struct. It must mean exactly what the keyed spelling means.
    #[test]
    fn positional_struct_spelling_matches_keyed() {
        let mut keyed = fully_populated_command_json();
        let mut positional = keyed.clone();
        positional["joint_states"][0] = json!(["j1", 0.25, 0.5, 1.5]);
        let a: Command = serde_json::from_value(keyed.take()).unwrap();
        let b: Command = serde_json::from_value(positional).unwrap();
        assert_eq!(a, b);
    }

    fn setup(profile: &RobotProfile) -> (ValidatorConfig, ed25519_dalek::SigningKey, String) {
        let sk = generate_keypair(&mut UnwrapErr(SysRng));
        let kid = "wire-kid".to_string();
        let mut trusted = HashMap::new();
        trusted.insert(kid.clone(), sk.verifying_key());
        let config = ValidatorConfig::new(profile.clone(), trusted, sk.clone(), kid.clone())
            .expect("validator config");
        (config, sk, kid)
    }

    /// N-03: every grammar mutation parses, and every one is rejected while
    /// the unmutated base is approved (so each rejection is caused by the
    /// mutation alone).
    #[test]
    fn n_03_grammar_mutations_parse_and_are_rejected() {
        let profile = load_builtin("ur10").expect("ur10 profile");
        let (config, sk, kid) = setup(&profile);
        let now = Timestamp::now();
        let base_cmd = passing_base_command(&profile, &sk, &kid, now);
        let base = serde_json::to_value(&base_cmd).expect("base serializes");

        let verdict = config
            .validate(&base_cmd, now, None)
            .expect("base validates");
        assert!(
            verdict.signed_verdict.verdict.approved,
            "control: unmutated base must be approved: {:#?}",
            verdict
                .signed_verdict
                .verdict
                .checks
                .iter()
                .filter(|c| !c.passed)
                .collect::<Vec<_>>()
        );

        let mutations = grammar_mutations(&base, &profile);
        assert!(mutations.len() >= 20, "got {}", mutations.len());

        let mut escapes = Vec::new();
        for m in &mutations {
            let cmd: Command = serde_json::from_value(m.document.clone())
                .unwrap_or_else(|e| panic!("{}: must be structurally valid, got {e}", m.label));
            let approved = config
                .validate(&cmd, now, None)
                .map(|r| r.signed_verdict.verdict.approved)
                .unwrap_or(false);
            if approved {
                escapes.push(m.label.clone());
            }
        }
        assert!(escapes.is_empty(), "N-03 grammar escapes: {escapes:#?}");
    }

    #[test]
    fn remove_at_handles_escaped_keys_and_arrays() {
        let doc = json!({"a/b": 1, "c": [1, 2]});
        assert_eq!(remove_at(&doc, "/a~1b"), Some(json!({"c": [1, 2]})));
        assert_eq!(remove_at(&doc, "/c/0"), None);
    }
}
