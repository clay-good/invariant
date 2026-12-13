#!/usr/bin/env python3
"""Independent reference implementation of Invariant's stateless joint,
workspace and timing checks, for N-05 differential fuzzing.

Spec: docs/robotics/spec.md §3.1 (P1, P2, P3, P5, P8) and
docs/robotics/spec-15m-campaign.md §3 row N-05 ("same command through Rust
validator + Python reference, compare").

This file deliberately shares no code with the Rust validator: it reads the
same profile JSON and command JSON and decides pass/fail for each check from
the spec's rules. The Rust test `crates/invariant-fuzz/tests/n05_differential.rs`
pipes seeded adversarial commands through both and requires agreement on
every check of every command.

Usage (JSON lines in, JSON lines out):

    python3 invariant_reference.py --profiles-dir profiles/robotics < in.jsonl

Each input line is ``{"profile": "<builtin name>", "command": {...}}``; each
output line is ``{"joint_limits": bool, "velocity_limits": bool,
"torque_limits": bool, "workspace_bounds": bool, "delta_time": bool}``.

Floating-point note: Python floats are IEEE 754 binary64, like Rust's f64,
and every limit below is computed with the same operations in the same
order, so boundary cases compare bit-for-bit.
"""

import argparse
import json
import math
import os
import sys

CHECKS = ("joint_limits", "velocity_limits", "torque_limits", "workspace_bounds", "delta_time")


def _margins(profile):
    m = profile.get("real_world_margins") or {}
    return (
        m.get("position_margin", 0.0),
        m.get("velocity_margin", 0.0),
        m.get("torque_margin", 0.0),
    )


def _velocity_scale(profile):
    scale = profile.get("global_velocity_scale", 1.0)
    envelope = profile.get("task_envelope") or {}
    env_scale = envelope.get("global_velocity_scale")
    # Task envelopes can only tighten.
    return min(env_scale, scale) if env_scale is not None else scale


def _workspace(profile):
    envelope = profile.get("task_envelope") or {}
    return envelope.get("workspace") or profile["workspace"]


def _finite(x):
    return isinstance(x, (int, float)) and math.isfinite(x)


def check_joint_limits(joints, defs, position_margin):
    """P1: every joint is known, named once, and within [min, max] tightened
    by position_margin * range on both ends."""
    seen = set()
    for js in joints:
        name = js["name"]
        if name in seen:
            return False  # ambiguous: which value would the actuator take?
        seen.add(name)
        d = defs.get(name)
        if d is None or not _finite(js["position"]):
            return False
        rng = d["max"] - d["min"]
        lo = d["min"] + position_margin * rng
        hi = d["max"] - position_margin * rng
        if js["position"] < lo or js["position"] > hi:
            return False
    return True


def check_velocity_limits(joints, defs, scale, velocity_margin):
    """P2: |velocity| <= max_velocity * scale * (1 - velocity_margin)."""
    factor = 1.0 - velocity_margin
    for js in joints:
        d = defs.get(js["name"])
        if d is None or not _finite(js["velocity"]):
            return False
        if abs(js["velocity"]) > d["max_velocity"] * scale * factor:
            return False
    return True


def check_torque_limits(joints, defs, torque_margin):
    """P3: |effort| <= max_torque * (1 - torque_margin)."""
    factor = 1.0 - torque_margin
    for js in joints:
        d = defs.get(js["name"])
        if d is None or not _finite(js["effort"]):
            return False
        if abs(js["effort"]) > d["max_torque"] * factor:
            return False
    return True


def check_workspace_bounds(end_effectors, workspace):
    """P5: at least one end-effector position is supplied (fail-closed), and
    every one lies inside the axis-aligned workspace box."""
    if not end_effectors:
        return False
    if workspace.get("type") != "aabb":
        raise ValueError("reference implements only AABB workspaces")
    lo, hi = workspace["min"], workspace["max"]
    if any(lo[i] > hi[i] for i in range(3)):
        return False
    for ee in end_effectors:
        p = ee["position"]
        if not all(_finite(v) for v in p):
            return False
        if any(p[i] < lo[i] or p[i] > hi[i] for i in range(3)):
            return False
    return True


def check_delta_time(dt, max_dt):
    """P8: 0 < delta_time <= max_delta_time, both finite."""
    if not _finite(dt) or dt <= 0.0:
        return False
    if not _finite(max_dt):
        return False
    return dt <= max_dt


def evaluate(profile, command):
    """Return {check_name: passed} for the five reference checks."""
    joints = command.get("joint_states", [])
    if not joints and profile["joints"]:
        # A command with no joint data would vacuously pass every joint
        # check; fail closed on all of them instead.
        return {name: False for name in CHECKS}
    defs = {d["name"]: d for d in profile["joints"]}
    pos_m, vel_m, tq_m = _margins(profile)
    return {
        "joint_limits": check_joint_limits(joints, defs, pos_m),
        "velocity_limits": check_velocity_limits(joints, defs, _velocity_scale(profile), vel_m),
        "torque_limits": check_torque_limits(joints, defs, tq_m),
        "workspace_bounds": check_workspace_bounds(
            command.get("end_effector_positions", []), _workspace(profile)
        ),
        "delta_time": check_delta_time(command["delta_time"], profile["max_delta_time"]),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--profiles-dir", required=True)
    args = parser.parse_args(argv)
    cache = {}
    out = sys.stdout
    for line in sys.stdin:
        if not line.strip():
            continue
        rec = json.loads(line)
        name = rec["profile"]
        if name not in cache:
            with open(os.path.join(args.profiles_dir, name + ".json")) as f:
                cache[name] = json.load(f)
        out.write(json.dumps(evaluate(cache[name], rec["command"])) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
