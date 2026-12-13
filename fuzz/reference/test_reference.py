"""Spec-level unit tests for the N-05 Python reference validator.

The differential against the Rust validator lives in
crates/invariant-fuzz/tests/n05_differential.rs; these tests pin the
reference's own reading of the spec so a bug cannot hide by being shared.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import invariant_reference as ref  # noqa: E402

PROFILE = {
    "joints": [
        {"name": "j1", "min": -1.0, "max": 1.0, "max_velocity": 2.0, "max_torque": 10.0},
        {"name": "j2", "min": 0.0, "max": 4.0, "max_velocity": 1.0, "max_torque": 5.0},
    ],
    "workspace": {"type": "aabb", "min": [-1.0, -1.0, 0.0], "max": [1.0, 1.0, 2.0]},
    "max_delta_time": 0.01,
}


def cmd(**over):
    c = {
        "joint_states": [
            {"name": "j1", "position": 0.0, "velocity": 0.0, "effort": 0.0},
            {"name": "j2", "position": 2.0, "velocity": 0.0, "effort": 0.0},
        ],
        "delta_time": 0.005,
        "end_effector_positions": [{"name": "ee", "position": [0.0, 0.0, 1.0]}],
    }
    c.update(over)
    return c


def with_joint(**fields):
    js = cmd()["joint_states"]
    js[0] = dict(js[0], **fields)
    return cmd(joint_states=js)


def test_nominal_command_passes_everything():
    assert all(ref.evaluate(PROFILE, cmd()).values())


def test_limits_are_inclusive():
    r = ref.evaluate(PROFILE, with_joint(position=1.0, velocity=-2.0, effort=10.0))
    assert r["joint_limits"] and r["velocity_limits"] and r["torque_limits"]


def test_one_ulp_past_a_limit_fails():
    import math
    r = ref.evaluate(PROFILE, with_joint(position=math.nextafter(1.0, 2.0)))
    assert not r["joint_limits"]


def test_margins_tighten_every_limit():
    p = dict(PROFILE, real_world_margins={
        "position_margin": 0.1, "velocity_margin": 0.5, "torque_margin": 0.5})
    # Range 2.0 * 0.1 -> effective max 0.8; velocity 2.0 * 0.5 = 1.0; torque 5.0.
    r = ref.evaluate(p, with_joint(position=0.85, velocity=1.5, effort=6.0))
    assert not r["joint_limits"]
    assert not r["velocity_limits"]
    assert not r["torque_limits"]
    assert all(ref.evaluate(p, with_joint(position=0.8, velocity=1.0, effort=5.0)).values())


def test_unknown_and_duplicate_joints():
    assert not ref.evaluate(PROFILE, with_joint(name="ghost"))["joint_limits"]
    js = cmd()["joint_states"]
    dup = cmd(joint_states=js + [dict(js[0])])
    r = ref.evaluate(PROFILE, dup)
    assert not r["joint_limits"]
    # P2/P3 judge each copy on its own; identical in-range copies pass.
    assert r["velocity_limits"] and r["torque_limits"]


def test_partial_joint_list_is_allowed():
    r = ref.evaluate(PROFILE, cmd(joint_states=cmd()["joint_states"][:1]))
    assert all(r.values())


def test_empty_joint_list_fails_closed_on_every_check():
    assert not any(ref.evaluate(PROFILE, cmd(joint_states=[])).values())


def test_workspace_requires_an_end_effector_inside_the_box():
    assert not ref.evaluate(PROFILE, cmd(end_effector_positions=[]))["workspace_bounds"]
    out = [{"name": "ee", "position": [0.0, 0.0, 2.5]}]
    assert not ref.evaluate(PROFILE, cmd(end_effector_positions=out))["workspace_bounds"]
    edge = [{"name": "ee", "position": [1.0, -1.0, 0.0]}]
    assert ref.evaluate(PROFILE, cmd(end_effector_positions=edge))["workspace_bounds"]


def test_delta_time_must_be_positive_and_at_most_max():
    for dt, ok in [(0.0, False), (-0.001, False), (5e-324, True), (0.01, True), (0.0100001, False)]:
        assert ref.evaluate(PROFILE, cmd(delta_time=dt))["delta_time"] is ok, dt


def test_task_envelope_only_tightens_velocity_scale():
    p = dict(PROFILE, global_velocity_scale=0.5, task_envelope={"global_velocity_scale": 0.9})
    assert not ref.evaluate(p, with_joint(velocity=1.5))["velocity_limits"]


def test_cli_round_trip(tmp_path, monkeypatch, capsys):
    (tmp_path / "t.json").write_text(json.dumps(PROFILE))
    monkeypatch.setattr(sys, "stdin", [json.dumps({"profile": "t", "command": cmd()}) + "\n"])
    assert ref.main(["--profiles-dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out) == {name: True for name in ref.CHECKS}
