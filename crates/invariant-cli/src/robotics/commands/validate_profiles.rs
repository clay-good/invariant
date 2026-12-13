//! `invariant robotics validate-profiles` — walk a directory of profile
//! JSON files (or the built-in set) and run validators. With `--strict`,
//! additionally enforce cross-field consistency checks beyond the base
//! `Validate::validate` impl (see [`strict_consistency`]).
//!
//! v11-5.3.

use clap::Args;
use std::path::{Path, PathBuf};

use invariant_robotics::models::error::Validate;
use invariant_robotics::models::profile::{
    ExclusionZone, ProximityZone, RobotProfile, WorkspaceBounds,
};

#[derive(Args)]
pub struct ValidateProfilesArgs {
    /// Directory containing profile JSON files. If omitted, validates
    /// every built-in profile shipped in the binary.
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Enable strict cross-field consistency checks.
    #[arg(long, default_value_t = false)]
    pub strict: bool,
    /// Print one line per profile (default: only print failures + summary).
    #[arg(long, default_value_t = false)]
    pub verbose: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationOutcome {
    Ok,
    Fail { reason: String },
}

pub fn run(args: &ValidateProfilesArgs) -> i32 {
    let results = match &args.dir {
        Some(dir) => validate_dir(dir, args.strict),
        None => validate_builtins(args.strict),
    };

    let mut failures = 0usize;
    let total = results.len();
    for (name, outcome) in &results {
        match outcome {
            ValidationOutcome::Ok => {
                if args.verbose {
                    println!("OK   {name}");
                }
            }
            ValidationOutcome::Fail { reason } => {
                println!("FAIL {name}: {reason}");
                failures += 1;
            }
        }
    }
    println!(
        "validate-profiles: {} OK, {} failed, {} total{}",
        total - failures,
        failures,
        total,
        if args.strict { " (strict mode)" } else { "" }
    );

    if failures == 0 {
        0
    } else {
        1
    }
}

/// Validate every JSON file directly under `dir` (non-recursive).
fn validate_dir(dir: &Path, strict: bool) -> Vec<(String, ValidationOutcome)> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            out.push((
                dir.display().to_string(),
                ValidationOutcome::Fail {
                    reason: format!("cannot read directory: {e}"),
                },
            ));
            return out;
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    for path in paths {
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        out.push((name, validate_one_file(&path, strict)));
    }
    out
}

fn validate_one_file(path: &Path, strict: bool) -> ValidationOutcome {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            return ValidationOutcome::Fail {
                reason: format!("read: {e}"),
            }
        }
    };
    let profile: RobotProfile = match serde_json::from_str(&text) {
        Ok(p) => p,
        Err(e) => {
            return ValidationOutcome::Fail {
                reason: format!("parse: {e}"),
            }
        }
    };
    classify(&profile, strict)
}

fn validate_builtins(strict: bool) -> Vec<(String, ValidationOutcome)> {
    let mut out = Vec::new();
    for name in invariant_robotics::profiles::list_builtins().iter() {
        let outcome = match invariant_robotics::profiles::load_builtin(name) {
            Ok(p) => classify(&p, strict),
            Err(e) => ValidationOutcome::Fail {
                reason: format!("load: {e}"),
            },
        };
        out.push((name.to_string(), outcome));
    }
    out
}

fn classify(profile: &RobotProfile, strict: bool) -> ValidationOutcome {
    // Base validator.
    if let Err(e) = profile.validate() {
        return ValidationOutcome::Fail {
            reason: format!("validate: {e}"),
        };
    }
    if strict {
        if let Err(reason) = strict_consistency(profile) {
            return ValidationOutcome::Fail { reason };
        }
    }
    ValidationOutcome::Ok
}

/// Cross-field consistency checks not covered by `Validate::validate`.
/// Every rule holds for all built-in profiles (enforced in CI), and each
/// catches a misconfiguration that would otherwise make a check silently
/// vacuous or ambiguous:
///
/// 1. Workspace AABB is strictly ordered (`min[i] < max[i]`, finite): a
///    degenerate box gives a zero-volume workspace and a vacuous P5.
/// 2. Every static proximity zone intersects the workspace. End-effectors
///    are confined to the workspace (P5), so a zone outside it can never
///    be occupied and its velocity derating never fires. `dynamic` zones
///    are exempt: their centre is updated at runtime.
/// 3. No collision pair names the same link twice, and no pair is listed
///    twice (in either order).
/// 4. Exclusion-zone, proximity-zone and end-effector names are unique, so
///    rejections and per-effector limits are unambiguous.
///
/// Not enforced, because the profile cannot express them: that collision
/// pair links exist (they are URDF link names, not joint or end-effector
/// names), and that profiles with collision pairs declare end-effectors
/// (legged robots legitimately have none). Exclusion zones outside the
/// workspace are allowed: they are redundant with P5, not unsafe.
pub fn strict_consistency(profile: &RobotProfile) -> Result<(), String> {
    let (ws_min, ws_max) = match &profile.workspace {
        WorkspaceBounds::Aabb { min, max } => (*min, *max),
    };
    for axis in 0..3 {
        // Reject NaN and `min >= max` in a single test that handles
        // partial-ordering cleanly.
        if !ws_min[axis].is_finite() || !ws_max[axis].is_finite() || ws_min[axis] >= ws_max[axis] {
            return Err(format!(
                "workspace axis {axis}: min={} must be strictly less than max={}",
                ws_min[axis], ws_max[axis]
            ));
        }
    }

    for zone in &profile.proximity_zones {
        let ProximityZone::Sphere {
            name,
            center,
            radius,
            dynamic,
            ..
        } = zone
        else {
            continue;
        };
        if *dynamic {
            continue;
        }
        let dist_sq: f64 = (0..3)
            .map(|i| {
                let d = (ws_min[i] - center[i]).max(center[i] - ws_max[i]).max(0.0);
                d * d
            })
            .sum();
        if dist_sq >= radius * radius {
            return Err(format!(
                "proximity zone `{name}` does not intersect the workspace, so it can never trigger"
            ));
        }
    }

    let mut pairs = std::collections::HashSet::new();
    for pair in &profile.collision_pairs {
        if pair.link_a == pair.link_b {
            return Err(format!("collision pair links `{}` to itself", pair.link_a));
        }
        let key = if pair.link_a < pair.link_b {
            (pair.link_a.as_str(), pair.link_b.as_str())
        } else {
            (pair.link_b.as_str(), pair.link_a.as_str())
        };
        if !pairs.insert(key) {
            return Err(format!(
                "collision pair `{}`/`{}` is listed twice",
                key.0, key.1
            ));
        }
    }

    let exclusion = profile.exclusion_zones.iter().map(|z| match z {
        ExclusionZone::Aabb { name, .. } | ExclusionZone::Sphere { name, .. } => name.as_str(),
        #[allow(unreachable_patterns)]
        _ => "",
    });
    unique_names("exclusion zone", exclusion)?;
    let proximity = profile.proximity_zones.iter().map(|z| match z {
        ProximityZone::Sphere { name, .. } => name.as_str(),
        #[allow(unreachable_patterns)]
        _ => "",
    });
    unique_names("proximity zone", proximity)?;
    unique_names(
        "end-effector",
        profile.end_effectors.iter().map(|e| e.name.as_str()),
    )?;
    Ok(())
}

fn unique_names<'a>(kind: &str, names: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(format!("{kind} name `{name}` is used twice"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_builtins_non_strict_passes() {
        let results = validate_builtins(false);
        assert!(!results.is_empty(), "must validate at least one profile");
        let failures: Vec<_> = results
            .iter()
            .filter(|(_, o)| !matches!(o, ValidationOutcome::Ok))
            .collect();
        assert!(
            failures.is_empty(),
            "non-strict mode must pass every built-in profile; failures: {failures:?}"
        );
    }

    #[test]
    fn strict_consistency_passes_franka_panda() {
        let p = invariant_robotics::profiles::load_builtin("franka_panda").unwrap();
        // The franka_panda built-in must pass strict; if it doesn't, the
        // strict rule is too tight for production profiles.
        if let Err(e) = strict_consistency(&p) {
            panic!("franka_panda must satisfy strict consistency, got: {e}");
        }
    }

    fn franka() -> RobotProfile {
        invariant_robotics::profiles::load_builtin("franka_panda").unwrap()
    }

    #[test]
    fn strict_rejects_static_proximity_zone_outside_workspace() {
        let mut p = franka();
        let mut set = |c: [f64; 3], dyn_: bool| {
            if let ProximityZone::Sphere {
                center, dynamic, ..
            } = &mut p.proximity_zones[0]
            {
                *center = c;
                *dynamic = dyn_;
            }
            strict_consistency(&p)
        };
        // Workspace z max is 1.2, radius 0.8: out of reach.
        let err = set([0.0, 0.0, 2.0], false).unwrap_err();
        assert!(err.contains("human_warning"), "{err}");
        // Overlapping the workspace passes.
        set([0.0, 0.0, 1.99], false).unwrap();
        // A dynamic zone may start anywhere.
        set([0.0, 0.0, 9.0], true).unwrap();
    }

    #[test]
    fn strict_rejects_bad_collision_pairs_and_duplicate_names() {
        use invariant_robotics::models::profile::CollisionPair;
        let pair = |a: &str, b: &str| CollisionPair {
            link_a: a.into(),
            link_b: b.into(),
        };
        let mut p = franka();
        p.collision_pairs.push(pair("panda_link3", "panda_link3"));
        assert!(strict_consistency(&p).unwrap_err().contains("to itself"));

        let mut p = franka();
        p.collision_pairs.push(pair("panda_link0", "panda_link7"));
        assert!(strict_consistency(&p).unwrap_err().contains("listed twice"));

        let mut p = franka();
        let dup = p.exclusion_zones[0].clone();
        p.exclusion_zones.push(dup);
        assert!(strict_consistency(&p)
            .unwrap_err()
            .contains("exclusion zone name `table_surface`"));

        let mut p = franka();
        let dup = p.end_effectors[0].clone();
        p.end_effectors.push(dup);
        assert!(strict_consistency(&p)
            .unwrap_err()
            .contains("end-effector name `flange`"));
    }

    #[test]
    fn strict_rejects_degenerate_workspace() {
        let mut p = invariant_robotics::profiles::load_builtin("franka_panda").unwrap();
        // Collapse the workspace to a plane via pattern match.
        match &mut p.workspace {
            WorkspaceBounds::Aabb { min, max } => {
                max[2] = min[2];
            }
        }
        let err = strict_consistency(&p).unwrap_err();
        assert!(err.contains("workspace axis 2"), "got: {err}");
    }

    #[test]
    fn run_without_dir_uses_builtins() {
        let args = ValidateProfilesArgs {
            dir: None,
            strict: false,
            verbose: false,
        };
        assert_eq!(run(&args), 0);
    }

    #[test]
    fn run_strict_succeeds_on_builtins() {
        // If this fails, either a built-in profile is missing
        // end_effectors or strict_consistency is too strict for
        // production — either way it should be addressed in source.
        let args = ValidateProfilesArgs {
            dir: None,
            strict: true,
            verbose: false,
        };
        assert_eq!(run(&args), 0);
    }

    #[test]
    fn run_failing_dir_returns_one() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("broken.json"), b"{not json").unwrap();
        let args = ValidateProfilesArgs {
            dir: Some(dir.path().to_path_buf()),
            strict: false,
            verbose: false,
        };
        assert_eq!(run(&args), 1);
    }

    #[test]
    fn run_empty_dir_returns_zero() {
        let dir = tempfile::tempdir().unwrap();
        let args = ValidateProfilesArgs {
            dir: Some(dir.path().to_path_buf()),
            strict: false,
            verbose: false,
        };
        assert_eq!(run(&args), 0);
    }
}
