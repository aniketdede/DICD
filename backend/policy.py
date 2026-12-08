
"""
DICD Policy Engine — M4
Contract: CONTRACTS.md v1.1

Responsibilities:
- Risk band classification
- Consecutive-window escalation guards
- 15-second de-escalation cooldown
- STEP_UP hold
- Immediate escalation on failed step-up
- Fail-open behavior
"""

from __future__ import annotations

import math
import time
from typing import Any

BANDS = ("CONTINUE", "MONITOR", "STEP_UP", "RESTRICT", "REVOKE")

THRESHOLDS = {
    "MONITOR": 25.0,
    "STEP_UP": 50.0,
    "RESTRICT": 70.0,
    "REVOKE": 85.0,
}

ESCALATION_GUARDS = {
    "MONITOR": 2,
    "STEP_UP": 3,
    "RESTRICT": 2,
    "REVOKE": 1,
}

COOLDOWN_SECONDS = 15.0


def classify_band(smooth_risk: float) -> str:
    """Map smoothed risk to the contract's five bands."""
    risk = float(smooth_risk)

    if not math.isfinite(risk) or not 0.0 <= risk <= 100.0:
        raise ValueError("smooth_risk must be finite and between 0 and 100")

    if risk >= 85:
        return "REVOKE"
    if risk >= 70:
        return "RESTRICT"
    if risk >= 50:
        return "STEP_UP"
    if risk >= 25:
        return "MONITOR"

    return "CONTINUE"


def _band_index(band: str) -> int:
    if band not in BANDS:
        raise ValueError(f"Unknown policy band: {band}")
    return BANDS.index(band)


def initialize_policy_state() -> dict[str, Any]:
    """Create independent policy state for one session."""
    return {
        "band": "CONTINUE",
        "candidate_band": None,
        "candidate_count": 0,
        "last_band_change": None,
        "stepup_pending": False,
        "revoked": False,
        "notes": [],
    }


def next_band(
    smooth_risk: float,
    state: dict[str, Any] | None = None,
    *,
    now: float | None = None,
    stepup_result: bool | None = None,
) -> str:
    """
    Evaluate the next policy band.

    Args:
        smooth_risk: EMA-smoothed risk score (0..100).
        state: Persistent per-session policy state.
        now: Optional timestamp, useful for deterministic tests.
        stepup_result:
            None  = no result received
            True  = host reports successful verification
            False = host reports failed verification

    Returns:
        The selected band as a string.

    Additional information is written to state["notes"].
    """
    if state is None:
        state = initialize_policy_state()

    try:
        timestamp = time.monotonic() if now is None else float(now)

        if not math.isfinite(timestamp):
            raise ValueError("Invalid policy timestamp")

        current = state.get("band", "CONTINUE")

        if current not in BANDS:
            raise ValueError("Invalid current band")

        state.setdefault("candidate_band", None)
        state.setdefault("candidate_count", 0)
        state.setdefault("last_band_change", None)
        state.setdefault("stepup_pending", False)
        state.setdefault("revoked", False)
        state["notes"] = []

        # REVOKE is terminal for this session.
        if state["revoked"]:
            return "REVOKE"

        # A failed step-up is a verified critical event.
        # It bypasses EMA and all consecutive-window guards.
        if stepup_result is False:
            state["band"] = "REVOKE"
            state["revoked"] = True
            state["stepup_pending"] = False
            state["candidate_band"] = None
            state["candidate_count"] = 0
            state["last_band_change"] = timestamp
            state["notes"] = ["stepup_failed"]
            return "REVOKE"

        # A successful step-up clears the hold and returns
        # the policy to CONTINUE as specified by the contract.
        if stepup_result is True:
            state["band"] = "CONTINUE"
            state["stepup_pending"] = False
            state["candidate_band"] = None
            state["candidate_count"] = 0
            state["last_band_change"] = timestamp
            state["notes"] = ["deescalate_to_CONTINUE"]
            return "CONTINUE"

        # Hold STEP_UP until the host reports a result.
        if state["stepup_pending"]:
            state["notes"] = ["cooldown_hold"]
            return "STEP_UP"

        target = classify_band(smooth_risk)
        current_index = _band_index(current)
        target_index = _band_index(target)

        # No band change is required.
        if target == current:
            state["candidate_band"] = None
            state["candidate_count"] = 0
            return current

        # De-escalation: wait for the 15-second cooldown.
        if target_index < current_index:
            last_change = state.get("last_band_change")

            if last_change is not None:
                elapsed = timestamp - float(last_change)

                if elapsed < 0:
                    raise ValueError("Policy timestamp moved backwards")

                if elapsed < COOLDOWN_SECONDS:
                    state["notes"] = ["cooldown_hold"]
                    return current

            state["band"] = target
            state["candidate_band"] = None
            state["candidate_count"] = 0
            state["last_band_change"] = timestamp
            state["notes"] = ["deescalate_to_CONTINUE"] if target == "CONTINUE" else []
            return target

        # Escalation: require consecutive windows at the target band.
        if state.get("candidate_band") == target:
            state["candidate_count"] += 1
        else:
            state["candidate_band"] = target
            state["candidate_count"] = 1

        required = ESCALATION_GUARDS[target]
        observed = state["candidate_count"]

        if observed < required:
            if target == "STEP_UP" and required == 3:
                state["notes"] = ["guard_1_of_3"] if observed == 1 else []
            return current

        state["band"] = target
        state["candidate_band"] = None
        state["candidate_count"] = 0
        state["last_band_change"] = timestamp

        if target == "STEP_UP":
            state["stepup_pending"] = True
            state["notes"] = ["escalate_to_STEP_UP"]

        if target == "REVOKE":
            state["revoked"] = True

        return target

    except Exception:
        # CONTRACTS §5.4: never lock a user out because of a bug.
        state["band"] = "CONTINUE"
        state["candidate_band"] = None
        state["candidate_count"] = 0
        state["stepup_pending"] = False
        state["revoked"] = False
        state["notes"] = ["fail_open"]
        return "CONTINUE"
