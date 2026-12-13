#!/usr/bin/env python3
"""Independent reference implementation of Invariant's stateless joint,
workspace and timing checks, for N-05 differential fuzzing.

Spec: docs/robotics/spec.md §3.1 (P1-P6, P8) and
docs/robotics/spec-15m-campaign.md §3 row N-05 ("same command through Rust
validator + Python reference, compare").

This file deliberately shares no code with the Rust validator: it reads the
same profile JSON and command JSON and decides pass/fail for each check from
the spec's rules. The Rust test `crates/invariant-fuzz/tests/n05_differential.rs`
pipes seeded adversarial commands through both and requires agreement on
every check of every command.

Usage (JSON lines in, JSON lines out):

    python3 invariant_reference.py --profiles-dir profiles/robotics < in.jsonl

Each input line is ``{"profile": "<builtin name>", "command": {...},
"previous": [joint states] | null}`` (``previous`` is the prior command's
``joint_states``, for P4; omit or null for a session's first command); each
output line maps every name in ``CHECKS`` to a bool.

Floating-point note: Python floats are IEEE 754 binary64, like Rust's f64,
and every limit below is computed with the same operations in the same
order, so boundary cases compare bit-for-bit.
"""

import argparse
import json
import math
import os
import sys

CHECKS = (
    "joint_limits",
    "velocity_limits",
    "torque_limits",
    "acceleration_limits",
    "workspace_bounds",
    "exclusion_zones",
    "delta_time",
)


def _margins(profile):
    m = profile.get("real_world_margins") or {}
    return (
        m.get("position_margin", 0.0),
        m.get("velocity_margin", 0.0),
        m.get("torque_margin", 0.0),
        m.get("acceleration_margin", 0.0),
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


def check_acceleration_limits(joints, previous, defs, dt, acceleration_margin):
    """P4: |v - v_prev| / dt <= max_acceleration * (1 - acceleration_margin)
    for every joint. Skipped (pass) on a session's first command. Every
    current joint must have a previous state, and no previously commanded
    joint may disappear."""
    if previous is None:
        return True
    if not _finite(dt) or dt <= 0.0:
        return False
    prev = {p["name"]: p for p in previous}
    factor = 1.0 - acceleration_margin
    for js in joints:
        d = defs.get(js["name"])
        p = prev.get(js["name"])
        if d is None or p is None:
            return False
        if not _finite(js["velocity"]) or not _finite(p["velocity"]):
            return False
        if abs(js["velocity"] - p["velocity"]) / dt > d["max_acceleration"] * factor:
            return False
    current = {js["name"] for js in joints}
    return all(p["name"] in current for p in previous)


def _in_zone(point, zone):
    """Inside-or-on-the-boundary test. Non-finite zone geometry counts as
    inside (fail closed)."""
    if zone["type"] == "aabb":
        lo, hi = zone["min"], zone["max"]
        if not all(_finite(v) for v in list(lo) + list(hi)):
            return True
        return all(lo[i] <= point[i] <= hi[i] for i in range(3))
    if zone["type"] == "sphere":
        c, r = zone["center"], zone["radius"]
        if not _finite(r) or not all(_finite(v) for v in list(c) + list(point)):
            return True
        dx, dy, dz = point[0] - c[0], point[1] - c[1], point[2] - c[2]
        return dx * dx + dy * dy + dz * dz <= r * r
    raise ValueError("unknown zone type %r" % zone["type"])


def check_exclusion_zones(end_effectors, zones, overrides):
    """P6: no end-effector inside an active exclusion zone. A conditional
    zone is active unless the command's zone_overrides sets it to false.
    With any active zone, at least one end-effector must be supplied."""
    active = [z for z in zones if not z.get("conditional") or overrides.get(z["name"], True)]
    if not active:
        return True
    if not end_effectors:
        return False
    for ee in end_effectors:
        p = ee["position"]
        if not all(_finite(v) for v in p):
            return False
        if any(_in_zone(p, z) for z in active):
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


def _zones(profile):
    envelope = profile.get("task_envelope") or {}
    return list(profile.get("exclusion_zones", [])) + list(
        envelope.get("additional_exclusion_zones", [])
    )


def evaluate(profile, command, previous=None):
    """Return {check_name: passed} for every check in CHECKS."""
    joints = command.get("joint_states", [])
    if not joints and profile["joints"]:
        # A command with no joint data would vacuously pass every joint
        # check; fail closed on all of them instead.
        return {name: False for name in CHECKS}
    defs = {d["name"]: d for d in profile["joints"]}
    pos_m, vel_m, tq_m, acc_m = _margins(profile)
    ees = command.get("end_effector_positions", [])
    return {
        "joint_limits": check_joint_limits(joints, defs, pos_m),
        "velocity_limits": check_velocity_limits(joints, defs, _velocity_scale(profile), vel_m),
        "torque_limits": check_torque_limits(joints, defs, tq_m),
        "acceleration_limits": check_acceleration_limits(
            joints, previous, defs, command["delta_time"], acc_m
        ),
        "workspace_bounds": check_workspace_bounds(ees, _workspace(profile)),
        "exclusion_zones": check_exclusion_zones(
            ees, _zones(profile), command.get("zone_overrides", {})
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
        result = evaluate(cache[name], rec["command"], rec.get("previous"))
        out.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
