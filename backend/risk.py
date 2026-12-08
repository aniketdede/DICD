
"""
DICD Risk Engine — M4
Contract: CONTRACTS.md v1.1

Responsibilities:
- Enrollment baseline management
- Behavioral anomaly scoring
- Device, context and session evidence
- Risk fusion and EMA smoothing
"""

from __future__ import annotations

import math
from statistics import mean, pstdev
from typing import Any, Sequence

FEATURE_COUNT = 58
MIN_ENROLLMENT_WINDOWS = 3

WEIGHTS = {
    "behavioral": 0.50,
    "device": 0.25,
    "context": 0.15,
    "session": 0.10,
}

ALLOWED_NOTES = {
    "enrollment_mode",
    "profile_not_ready",
    "sparse_keystroke",
    "sparse_mouse",
    "fingerprint_mismatch",
    "ua_family_changed",
    "ip_change",
    "unusual_hour",
    "focus_thrash",
    "paste_heavy",
    "stepup_failed",
    "cooldown_hold",
    "guard_1_of_3",
    "escalate_to_STEP_UP",
    "deescalate_to_CONTINUE",
    "fail_open",
}


def _validate_vector(vector: Sequence[float]) -> list[float]:
    """Validate and normalize the 58-dimensional feature vector."""
    if len(vector) != FEATURE_COUNT:
        raise ValueError("Feature vector must contain exactly 58 values")

    values = [float(x) for x in vector]

    if not all(math.isfinite(x) for x in values):
        raise ValueError("Feature vector contains non-finite values")

    return values


def build_profile(
    feature_windows: Sequence[Sequence[float]],
) -> dict[str, Any]:
    """
    Build the user's behavioral baseline.

    The first three scored windows are used for enrollment.
    Standard deviation is floored at 1e-6.
    """

    windows = [_validate_vector(w) for w in feature_windows]

    # Enrollment is incomplete until three windows are collected.
    if len(windows) < MIN_ENROLLMENT_WINDOWS:
        return {
            "n": len(windows),
            "mean": [0.0] * FEATURE_COUNT,
            "std": [1.0] * FEATURE_COUNT,
            "version": 1,
            "frozen": False,
        }

    # Use only the first three enrollment windows.
    windows = windows[:MIN_ENROLLMENT_WINDOWS]

    feature_columns = list(zip(*windows))

    means = [mean(column) for column in feature_columns]

    stds = [
        max(pstdev(column), 1e-6)
        for column in feature_columns
    ]

    # Three enrollment windows completed: baseline is frozen.
    return {
        "n": len(windows),
        "mean": means,
        "std": stds,
        "version": 1,
        "frozen": True,
    }


def compute_behavior_score(
    feature_vector: Sequence[float],
    profile: dict[str, Any],
) -> float:
    """
    Compute behavioral anomaly score b using CONTRACTS.md §5.1.
    """

    values = _validate_vector(feature_vector)

    if profile.get("n", 0) < MIN_ENROLLMENT_WINDOWS:
        return 0.0

    baseline_mean = profile["mean"]
    baseline_std = profile["std"]

    if len(baseline_mean) != FEATURE_COUNT:
        raise ValueError("Profile mean must contain 58 values")

    if len(baseline_std) != FEATURE_COUNT:
        raise ValueError("Profile std must contain 58 values")

    z_scores = []

    for x, mu, sigma in zip(values, baseline_mean, baseline_std):
        sigma = max(float(sigma), 1e-6)
        z = abs((x - float(mu)) / sigma)
        z_scores.append(min(z, 10.0))

    z_scores.sort(reverse=True)

    # Drop the two largest deviations.
    remaining = z_scores[2:]
    aggregate = sum(remaining) / len(remaining)

    return 1.0 / (1.0 + math.exp(-(aggregate - 3.0) / 1.2))


def compute_device_score(
    fingerprint_changed: bool = False,
    browser_family_changed: bool = False,
) -> tuple[float, list[str]]:
    """Compute device evidence d."""

    score = 0.0
    notes = []

    if fingerprint_changed:
        score += 0.9
        notes.append("fingerprint_mismatch")

    if browser_family_changed:
        score += 0.5
        notes.append("ua_family_changed")

    return min(score, 1.0), notes


def compute_context_score(
    ip_changed: bool = False,
    hour: int | None = None,
    blur_count: int = 0,
    paste_count: int = 0,
    keystroke_count: int = 0,
) -> tuple[float, list[str]]:
    """Compute contextual evidence c."""

    score = 0.0
    notes = []

    if ip_changed:
        score += 0.7
        notes.append("ip_change")

    if hour is not None and 1 <= hour <= 5:
        score += 0.15
        notes.append("unusual_hour")

    if blur_count >= 3:
        score += 0.2
        notes.append("focus_thrash")

    if (
        keystroke_count > 0
        and paste_count >= 2
        and paste_count / keystroke_count > 0.25
    ):
        score += 0.25
        notes.append("paste_heavy")

    return min(score, 1.0), notes


def compute_session_score(failed_stepups: int) -> float:
    """Compute session evidence s."""

    if failed_stepups < 0:
        raise ValueError("failed_stepups cannot be negative")

    return min(0.5 * failed_stepups, 1.0)


def fuse_risk(
    behavioral: float,
    device: float,
    context: float,
    session: float,
) -> float:
    """Calculate raw risk R according to CONTRACTS.md."""

    values = (behavioral, device, context, session)

    if not all(math.isfinite(float(v)) for v in values):
        raise ValueError("Risk inputs must be finite")

    if not all(0.0 <= float(v) <= 1.0 for v in values):
        raise ValueError("Risk inputs must be between 0 and 1")

    risk = 100.0 * (
        0.50 * behavioral
        + 0.25 * device
        + 0.15 * context
        + 0.10 * session
    )

    return max(0.0, min(100.0, risk))


def smooth_risk(
    raw_risk: float,
    previous_risk: float | None = None,
) -> float:
    """
    Apply EMA smoothing.

    First window: seed previous risk with current raw risk.
    """

    if not math.isfinite(float(raw_risk)):
        raise ValueError("raw_risk must be finite")

    if previous_risk is None:
        return float(raw_risk)

    return 0.45 * raw_risk + 0.55 * previous_risk


def score_window(
    feature_vector: Sequence[float],
    profile: dict[str, Any],
    state: dict[str, Any] | None = None,
    *,
    fingerprint_changed: bool = False,
    browser_family_changed: bool = False,
    ip_changed: bool = False,
    hour: int | None = None,
    blur_count: int = 0,
    paste_count: int = 0,
    keystroke_count: int = 0,
    failed_stepups: int = 0,
) -> dict[str, Any]:
    """
    Calculate one complete risk window.

    State stores the previous smoothed risk between calls.
    """

    state = state if state is not None else {}

    try:
        values = _validate_vector(feature_vector)

        # Do not enforce decisions during enrollment.
        if profile.get("n", 0) < MIN_ENROLLMENT_WINDOWS:
            return {
                "raw_risk": 0.0,
                "smooth_risk": 0.0,
                "behavioral": 0.0,
                "device": 0.0,
                "context": 0.0,
                "session": 0.0,
                "confidence": 0.0,
                "enrollment": True,
                "notes": ["enrollment_mode", "profile_not_ready"],
            }

        b = compute_behavior_score(values, profile)

        d, device_notes = compute_device_score(
            fingerprint_changed,
            browser_family_changed,
        )

        c, context_notes = compute_context_score(
            ip_changed,
            hour,
            blur_count,
            paste_count,
            keystroke_count,
        )

        s = compute_session_score(failed_stepups)

        raw = fuse_risk(b, d, c, s)

        previous = state.get("previous_smooth_risk")
        smoothed = smooth_risk(raw, previous)

        state["previous_smooth_risk"] = smoothed

        notes = device_notes + context_notes

        if failed_stepups > 0:
            notes.append("stepup_failed")

        return {
            "raw_risk": round(raw, 2),
            "smooth_risk": round(smoothed, 2),
            "behavioral": round(b, 4),
            "device": round(d, 4),
            "context": round(c, 4),
            "session": round(s, 4),
            "confidence": 1.0,
            "enrollment": False,
            "notes": notes[:12],
        }

    except Exception:
        # CONTRACTS.md §5.4: fail open.
        return {
            "raw_risk": 0.0,
            "smooth_risk": 0.0,
            "behavioral": 0.0,
            "device": 0.0,
            "context": 0.0,
            "session": 0.0,
            "confidence": 0.0,
            "enrollment": False,
            "notes": ["fail_open"],
        }
