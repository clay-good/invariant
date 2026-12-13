//! N-05 differential fuzzing (`docs/robotics/spec-15m-campaign.md` §3).
//!
//! The same 50,000 seeded adversarial commands go through the Rust
//! validator's `run_all_checks` and through the independent Python
//! reference in `fuzz/reference/invariant_reference.py`; every command must
//! get the same pass/fail on each of P1 (`joint_limits`), P2
//! (`velocity_limits`), P3 (`torque_limits`), P4 (`acceleration_limits`,
//! with a previous command's joint states), P5 (`workspace_bounds`), P6
//! (`exclusion_zones`, incl. conditional zones and overrides) and P8
//! (`delta_time`).
//!
//! The generator aims at the places two implementations disagree: values
//! exactly on a limit and one ULP either side of it (with and without
//! real-world margins), empty / partial / duplicated / unknown joint sets,
//! zero / negative / subnormal / just-too-large `delta_time`, missing or
//! out-of-box end-effectors, end-effectors on exclusion-zone surfaces,
//! velocity jumps on the acceleration limit, and joints that appear in or
//! vanish from the previous command.
//!
//! Needs `python3` on `PATH`. Without it the test is skipped locally and
//! fails under CI (`CI` set), so the differential cannot silently vanish.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command as Process, Stdio};

use invariant_core::time::Timestamp;
use invariant_robotics::models::command::{
    Command, CommandAuthority, EndEffectorPosition, JointState,
};
use invariant_robotics::models::profile::{ExclusionZone, RobotProfile, WorkspaceBounds};
use invariant_robotics::physics::run_all_checks;
use invariant_robotics::profiles::load_builtin;

const TOTAL: usize = 50_000;
const SEED: u64 = 0x05D1_FF00_5EED_0005;
const CHECKS: [&str; 7] = [
    "joint_limits",
    "velocity_limits",
    "torque_limits",
    "acceleration_limits",
    "workspace_bounds",
    "exclusion_zones",
    "delta_time",
];
/// Mix of plain arms, margin-carrying profiles, legged and hand profiles,
/// AABB + sphere exclusion zones, and a conditional zone (haas cell).
const PROFILES: [&str; 8] = [
    "ur10",
    "ur10e_haas_cell",
    "abb_gofa",
    "franka_panda",
    "adversarial_zero_margin",
    "unitree_go2",
    "hello_stretch",
    "shadow_hand",
];

/// splitmix64: tiny, deterministic, dependency-free.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn uniform(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.unit()
    }
    fn sign(&mut self) -> f64 {
        if self.below(2) == 0 {
            1.0
        } else {
            -1.0
        }
    }
}

/// A value aimed at the closed interval `[lo, hi]`: mostly inside, often
/// exactly on or one ULP past an end, sometimes far outside.
fn around(rng: &mut Rng, lo: f64, hi: f64) -> f64 {
    let span = (hi - lo).abs().max(1.0);
    match rng.below(12) {
        0..=5 => rng.uniform(lo, hi),
        6 => lo,
        7 => hi,
        8 => lo.next_down(),
        9 => hi.next_up(),
        10 => lo.next_up(),
        _ => {
            if rng.below(2) == 0 {
                lo - span * rng.uniform(0.01, 3.0)
            } else {
                hi + span * rng.uniform(0.01, 3.0)
            }
        }
    }
}

fn gen_command(rng: &mut Rng, profile: &RobotProfile) -> Command {
    let margins = profile.real_world_margins.as_ref();
    let pos_m = margins.map(|m| m.position_margin).unwrap_or(0.0);
    let vel_f = 1.0 - margins.map(|m| m.velocity_margin).unwrap_or(0.0);
    let tq_f = 1.0 - margins.map(|m| m.torque_margin).unwrap_or(0.0);
    let scale = profile.global_velocity_scale;

    // One "hot" joint gets boundary-aimed values; the rest sit safely
    // inside the margin-tightened limits, so a failure is attributable.
    let hot = rng.below(profile.joints.len() as u64) as usize;
    let mut joints: Vec<JointState> = profile
        .joints
        .iter()
        .enumerate()
        .map(|(j, d)| {
            let range = d.max - d.min;
            let (tlo, thi) = (d.min + pos_m * range, d.max - pos_m * range);
            let vlim = d.max_velocity * scale * vel_f;
            let tlim = d.max_torque * tq_f;
            if j != hot {
                let mid = (tlo + thi) / 2.0;
                let half = (thi - tlo) / 2.0 * 0.9;
                return JointState {
                    name: d.name.clone(),
                    position: rng.uniform(mid - half, mid + half),
                    velocity: rng.uniform(-0.9 * vlim, 0.9 * vlim),
                    effort: rng.uniform(-0.9 * tlim, 0.9 * tlim),
                };
            }
            // Aim at the raw range or at the margin-tightened one.
            let (lo, hi) = if rng.below(2) == 0 {
                (d.min, d.max)
            } else {
                (tlo, thi)
            };
            JointState {
                name: d.name.clone(),
                position: around(rng, lo, hi),
                velocity: rng.sign() * around(rng, 0.0, vlim).abs(),
                effort: rng.sign() * around(rng, 0.0, tlim).abs(),
            }
        })
        .collect();

    // Joint-set mutations.
    match rng.below(20) {
        0 => joints.clear(),
        1 => {
            let i = rng.below(joints.len() as u64) as usize;
            let mut dup = joints[i].clone();
            if rng.below(2) == 0 {
                dup.position = joints[i].position * 0.5; // differing copy
            }
            joints.push(dup);
        }
        2 => {
            let i = rng.below(joints.len() as u64) as usize;
            joints[i].name = "ghost_joint".into();
        }
        3 => {
            let i = rng.below(joints.len() as u64) as usize;
            joints.remove(i); // partial command (allowed by design)
        }
        _ => {}
    }

    let max_dt = profile.max_delta_time;
    let delta_time = match rng.below(10) {
        0 => 0.0,
        1 => -max_dt,
        2 => max_dt,
        3 => max_dt.next_up(),
        4 => f64::from_bits(1), // smallest subnormal
        5 => max_dt * 10.0,
        _ => rng.uniform(max_dt * 1e-3, max_dt),
    };

    let WorkspaceBounds::Aabb { min, max } = &profile.workspace;
    let n_ee = match rng.below(8) {
        0 => 0,
        1 => 2,
        _ => 1,
    };
    let end_effector_positions = (0..n_ee)
        .map(|k| {
            // Half the time aim at an exclusion zone's surface instead of
            // the workspace box.
            let position = if !profile.exclusion_zones.is_empty() && rng.below(2) == 0 {
                let z = rng.below(profile.exclusion_zones.len() as u64) as usize;
                near_zone(rng, &profile.exclusion_zones[z])
            } else {
                [
                    around(rng, min[0], max[0]),
                    around(rng, min[1], max[1]),
                    around(rng, min[2], max[2]),
                ]
            };
            EndEffectorPosition {
                name: format!("ee{k}"),
                position,
            }
        })
        .collect();

    // Conditional zones: switch off, switch on, or leave unset (= active).
    let mut zone_overrides = HashMap::new();
    for z in &profile.exclusion_zones {
        let (name, conditional) = match z {
            ExclusionZone::Aabb {
                name, conditional, ..
            }
            | ExclusionZone::Sphere {
                name, conditional, ..
            } => (name, *conditional),
            _ => continue,
        };
        if conditional {
            match rng.below(3) {
                0 => {
                    zone_overrides.insert(name.clone(), false);
                }
                1 => {
                    zone_overrides.insert(name.clone(), true);
                }
                _ => {}
            }
        }
    }

    Command {
        timestamp: Timestamp::now(),
        source: "n05".into(),
        sequence: 1,
        joint_states: joints,
        delta_time,
        end_effector_positions,
        center_of_mass: None,
        authority: CommandAuthority {
            pca_chain: String::new(),
            required_ops: vec![],
        },
        metadata: HashMap::new(),
        locomotion_state: None,
        end_effector_forces: vec![],
        estimated_payload_kg: None,
        signed_sensor_readings: vec![],
        zone_overrides,
        environment_state: None,
    }
}

/// A point on, just inside, or just outside an exclusion zone's surface.
fn near_zone(rng: &mut Rng, zone: &ExclusionZone) -> [f64; 3] {
    match zone {
        ExclusionZone::Aabb { min, max, .. } => [
            around(rng, min[0], max[0]),
            around(rng, min[1], max[1]),
            around(rng, min[2], max[2]),
        ],
        ExclusionZone::Sphere { center, radius, .. } => {
            // Random direction, then a distance aimed at the radius.
            let (mut d, mut n2) = ([0.0f64; 3], 0.0);
            while n2 < 1e-6 || n2 > 1.0 {
                d = [
                    rng.uniform(-1.0, 1.0),
                    rng.uniform(-1.0, 1.0),
                    rng.uniform(-1.0, 1.0),
                ];
                n2 = d[0] * d[0] + d[1] * d[1] + d[2] * d[2];
            }
            let n = n2.sqrt();
            let r = around(rng, 0.0, *radius).abs();
            [
                center[0] + d[0] / n * r,
                center[1] + d[1] / n * r,
                center[2] + d[2] / n * r,
            ]
        }
        _ => [0.0; 3],
    }
}

/// The previous command's joint states for P4, or `None` (first command).
/// Velocities differ from `cmd`'s by an amount aimed at the acceleration
/// limit; sometimes a joint is missing from, or extra in, the previous set.
fn gen_previous(rng: &mut Rng, profile: &RobotProfile, cmd: &Command) -> Option<Vec<JointState>> {
    if rng.below(2) == 0 {
        return None;
    }
    let acc_f = 1.0
        - profile
            .real_world_margins
            .as_ref()
            .map(|m| m.acceleration_margin)
            .unwrap_or(0.0);
    let dt = if cmd.delta_time.is_finite() && cmd.delta_time > 0.0 {
        cmd.delta_time
    } else {
        profile.max_delta_time
    };
    let mut prev: Vec<JointState> = cmd
        .joint_states
        .iter()
        .map(|js| {
            let max_acc = profile
                .joints
                .iter()
                .find(|d| d.name == js.name)
                .map(|d| d.max_acceleration)
                .unwrap_or(1.0);
            let jump = around(rng, 0.0, max_acc * acc_f * dt).abs() * rng.sign();
            JointState {
                velocity: js.velocity - jump,
                ..js.clone()
            }
        })
        .collect();
    match rng.below(12) {
        0 if !prev.is_empty() => {
            let i = rng.below(prev.len() as u64) as usize;
            prev.remove(i); // current joint has no previous state
        }
        1 if !profile.joints.is_empty() => {
            // A joint commanded before that the current command dropped.
            let d = &profile.joints[rng.below(profile.joints.len() as u64) as usize];
            prev.push(JointState {
                name: d.name.clone(),
                position: 0.0,
                velocity: 0.0,
                effort: 0.0,
            });
        }
        _ => {}
    }
    Some(prev)
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

#[test]
fn n05_rust_and_python_reference_agree() {
    let root = workspace_root();
    let script = root.join("fuzz/reference/invariant_reference.py");
    let spawned = Process::new("python3")
        .arg(&script)
        .arg("--profiles-dir")
        .arg(root.join("profiles/robotics"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) if std::env::var_os("CI").is_none() => {
            eprintln!("SKIP n05: python3 unavailable ({e})");
            return;
        }
        Err(e) => panic!("N-05 needs python3 in CI: {e}"),
    };

    // Generate every case up front, Rust verdicts included.
    let profiles: Vec<RobotProfile> = PROFILES
        .iter()
        .map(|p| load_builtin(p).unwrap_or_else(|e| panic!("{p}: {e}")))
        .collect();
    let mut rng = Rng(SEED);
    let mut lines = Vec::with_capacity(TOTAL);
    let mut rust = Vec::with_capacity(TOTAL);
    for i in 0..TOTAL {
        let pi = i % PROFILES.len();
        let cmd = gen_command(&mut rng, &profiles[pi]);
        let previous = gen_previous(&mut rng, &profiles[pi], &cmd);
        let results = run_all_checks(&cmd, &profiles[pi], previous.as_deref(), None);
        let verdicts: Vec<bool> = CHECKS
            .iter()
            .map(|name| {
                results
                    .iter()
                    .find(|r| r.name == *name)
                    .unwrap_or_else(|| panic!("run_all_checks lacks {name}"))
                    .passed
            })
            .collect();
        rust.push(verdicts);
        lines.push(
            serde_json::json!({"profile": PROFILES[pi], "command": cmd, "previous": previous})
                .to_string(),
        );
    }

    // Feed stdin from a thread so a full stdout pipe cannot deadlock us.
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        for l in lines {
            writeln!(stdin, "{l}").expect("write to reference");
        }
    });
    let python: Vec<serde_json::Value> = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|l| serde_json::from_str(&l.expect("read reference")).expect("reference JSON"))
        .collect();
    writer.join().unwrap();
    assert!(child.wait().unwrap().success(), "reference exited non-zero");
    assert_eq!(python.len(), TOTAL, "reference answered every command");

    let mut disagreements = Vec::new();
    let mut tally = [[0usize; 2]; CHECKS.len()];
    for (i, (r, p)) in rust.iter().zip(&python).enumerate() {
        for (c, name) in CHECKS.iter().enumerate() {
            let py = p[name].as_bool().expect("bool verdict");
            tally[c][usize::from(r[c])] += 1;
            if py != r[c] && disagreements.len() < 20 {
                disagreements.push(format!(
                    "#{i} {} {name}: rust={} python={py}",
                    PROFILES[i % PROFILES.len()],
                    r[c]
                ));
            }
        }
    }
    assert!(
        disagreements.is_empty(),
        "N-05 Rust/Python disagreements:\n{}",
        disagreements.join("\n")
    );
    // The corpus must exercise both outcomes of every check, substantially.
    for (c, name) in CHECKS.iter().enumerate() {
        let [fail, pass] = tally[c];
        eprintln!("{name}: {pass} pass / {fail} fail");
        assert!(
            pass > TOTAL / 20 && fail > TOTAL / 20,
            "{name}: corpus too one-sided ({pass} pass / {fail} fail)"
        );
    }
}
