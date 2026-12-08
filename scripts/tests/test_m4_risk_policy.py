
import pytest

from backend.risk import (
    compute_behavior_score,
    compute_device_score,
    compute_context_score,
    compute_session_score,
    fuse_risk,
    smooth_risk,
    build_profile,
    score_window,
)

from backend.policy import (
    initialize_policy_state,
    classify_band,
    next_band,
)


PROFILE = {
    "n": 20,
    "mean": [0.0] * 58,
    "std": [1.0] * 58,
    "version": 1,
    "frozen": False,
}


# ---------------- RISK TESTS ----------------

def test_behavior_zero_vector():
    assert compute_behavior_score([0.0] * 58, PROFILE) == pytest.approx(0.0759, abs=0.001)


def test_behavior_three_vector():
    assert compute_behavior_score([3.0] * 58, PROFILE) == pytest.approx(0.5, abs=0.001)


def test_behavior_eight_vector():
    assert compute_behavior_score([8.0] * 58, PROFILE) == pytest.approx(0.9848, abs=0.001)


def test_device_fingerprint_change():
    score, notes = compute_device_score(fingerprint_changed=True)
    assert score == 0.9
    assert "fingerprint_mismatch" in notes


def test_device_score_capped():
    score, _ = compute_device_score(True, True)
    assert score == 1.0


def test_context_score():
    score, notes = compute_context_score(
        ip_changed=True,
        hour=2,
        blur_count=3,
        paste_count=3,
        keystroke_count=10,
    )
    assert score == 1.0
    assert "ip_change" in notes
    assert "unusual_hour" in notes
    assert "focus_thrash" in notes
    assert "paste_heavy" in notes


def test_session_score():
    assert compute_session_score(0) == 0.0
    assert compute_session_score(1) == 0.5
    assert compute_session_score(3) == 1.0


def test_fusion_device_reference():
    assert fuse_risk(0, 0.9, 0, 0) == pytest.approx(22.5)


def test_first_window_ema_seed():
    assert smooth_risk(40) == 40


def test_ema_smoothing():
    assert smooth_risk(40, 20) == pytest.approx(29.0)


def test_invalid_vector_length():
    with pytest.raises(ValueError):
        compute_behavior_score([0.0] * 57, PROFILE)


def test_enrollment_profile_not_ready():
    profile = build_profile([[0.0] * 58, [1.0] * 58])
    assert profile["n"] == 2
    assert profile["frozen"] is False


def test_enrollment_does_not_enforce():
    result = score_window([0.0] * 58, {"n": 2})
    assert result["enrollment"] is True
    assert result["raw_risk"] == 0.0
    assert "enrollment_mode" in result["notes"]


def test_single_spike_is_smoothed():
    state = {}
    normal = score_window([0.0] * 58, PROFILE, state)
    spike = score_window([20.0] * 58, PROFILE, state)

    assert spike["smooth_risk"] < spike["raw_risk"]
    assert spike["smooth_risk"] > normal["smooth_risk"]


# ---------------- POLICY TESTS ----------------

@pytest.mark.parametrize(
    "risk, expected",
    [
        (10, "CONTINUE"),
        (25, "MONITOR"),
        (50, "STEP_UP"),
        (70, "RESTRICT"),
        (85, "REVOKE"),
    ],
)
def test_band_thresholds(risk, expected):
    assert classify_band(risk) == expected


def test_monitor_requires_two_windows():
    state = initialize_policy_state()

    assert next_band(30, state, now=1) == "CONTINUE"
    assert next_band(30, state, now=2) == "MONITOR"


def test_stepup_requires_three_windows():
    state = initialize_policy_state()

    assert next_band(55, state, now=1) == "CONTINUE"
    assert next_band(55, state, now=2) == "CONTINUE"
    assert next_band(55, state, now=3) == "STEP_UP"


def test_stepup_hold():
    state = initialize_policy_state()

    for t in (1, 2, 3):
        next_band(55, state, now=t)

    assert state["stepup_pending"] is True
    assert next_band(90, state, now=4) == "STEP_UP"


def test_failed_stepup_revokes_immediately():
    state = initialize_policy_state()

    result = next_band(10, state, now=1, stepup_result=False)

    assert result == "REVOKE"
    assert state["revoked"] is True


def test_successful_stepup_resets_band():
    state = initialize_policy_state()

    for t in (1, 2, 3):
        next_band(55, state, now=t)

    assert next_band(10, state, now=4, stepup_result=True) == "CONTINUE"
    assert state["stepup_pending"] is False


def test_cooldown_blocks_deescalation():
    state = initialize_policy_state()
    state["band"] = "RESTRICT"
    state["last_band_change"] = 100

    assert next_band(10, state, now=110) == "RESTRICT"
    assert next_band(10, state, now=116) == "CONTINUE"


def test_revoke_is_terminal():
    state = initialize_policy_state()
    state["band"] = "REVOKE"
    state["revoked"] = True

    assert next_band(0, state, now=200) == "REVOKE"

def test_completed_profile_is_frozen():
    windows = [
        [0.0] * 58,
        [1.0] * 58,
        [2.0] * 58,
    ]

    profile = build_profile(windows)

    assert profile["n"] == 3
    assert profile["frozen"] is True