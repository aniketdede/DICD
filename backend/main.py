"""
DICD Core API — M1 (Aniket).

STAGE 2 (now): REAL scoring. The chain is:
    extract_features (Shreya) -> score_window (Mahadev) -> next_band (Mahadev)
The old STAGE 1 fake block is gone.

Run:
    cd backend
    uvicorn main:app --reload --port 8000

Check:
    http://localhost:8000/api/v1/health
    http://localhost:8000/docs      <- Swagger UI for demo
"""
from __future__ import annotations

import random
import string
import time
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# --- real modules (M3 + M4) ------------------------------------ #
from features import extract_features                    # Shreya (M3)
from risk import (                                       # Mahadev (M4)
    build_profile,
    score_window,
    MIN_ENROLLMENT_WINDOWS,
)
from policy import initialize_policy_state, next_band    # Mahadev (M4)
from risk import WEIGHTS  # noqa: F401  (kept for debugging / /docs readability)

app = FastAPI(title="DICD Core API", version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],      # dev only
    allow_methods=["*"],
    allow_headers=["*"],
)

# in-memory state (store.py replaces this later)
SESSIONS: dict[str, dict] = {}
WINDOWS: dict[str, list] = {}
EVENTS: dict[str, list] = {}
RISK_STATE: dict[str, dict] = {}

SLIDING_WINDOW_MS = 30_000
MAX_EVENTS = 800


# ---------------------------------------------------------------- #
# schemas (must match CONTRACTS.md)
# ---------------------------------------------------------------- #
class SessionStart(BaseModel):
    user_ref: str
    tenant_id: str = "demo-tenant"
    policy: str = "balanced"
    device_fingerprint: str | None = None
    user_agent: str | None = None
    ip_hint: str | None = None


class SessionStartOut(BaseModel):
    session_id: str
    enrollment: bool
    band: str
    policy: str
    message: str


class EventBatch(BaseModel):
    session_id: str
    client_seq: int = 0
    sent_at: float
    events: list[dict] = Field(default_factory=list)


class Evidence(BaseModel):
    behavioral: float = 0.0
    device: float = 0.0
    context: float = 0.0
    session: float = 0.0
    notes: list[str] = Field(default_factory=list)


class Decision(BaseModel):
    session_id: str
    window_id: int
    raw_risk: float
    smooth_risk: float
    band: str
    evidence: Evidence
    policy: str = "balanced"
    policy_version: str = "v1.2"
    confidence: float = 1.0
    enrollment: bool = False


class StepUpResult(BaseModel):
    passed: bool


# ---------------------------------------------------------------- #
# helpers
# ---------------------------------------------------------------- #
def new_session_id() -> str:
    return "sess_" + "".join(random.choices(string.hexdigits.lower()[:16], k=12))


def require_session(sid: str) -> dict:
    s = SESSIONS.get(sid)
    if not s:
        raise HTTPException(404, "unknown session")
    return s


def trim_events(buf: list) -> list:
    """Keep the trailing 30 s window (by event 't') and hard-cap the size."""
    cutoff = time.time() * 1000 - SLIDING_WINDOW_MS

    def keep(e):
        try:
            return float(e.get("t", 0) or 0) >= cutoff
        except (TypeError, ValueError):
            return True  # unparseable timestamp: keep, never drop data

    buf = [e for e in buf if keep(e)]
    if len(buf) > MAX_EVENTS:
        buf = buf[-MAX_EVENTS:]
    return buf


def count_type(buf: list, prefix: str) -> int:
    return sum(1 for e in buf if str(e.get("type", "")).startswith(prefix))


def count_exact(buf: list, wanted: str) -> int:
    return sum(1 for e in buf if str(e.get("type", "")) == wanted)


# ---------------------------------------------------------------- #
# meta
# ---------------------------------------------------------------- #
@app.get("/api/v1/health")
def health() -> dict:
    return {"status": "ok", "version": "0.2.0", "sessions": len(SESSIONS)}


# ---------------------------------------------------------------- #
# 1. session start
# ---------------------------------------------------------------- #
@app.post("/api/v1/session/start", response_model=SessionStartOut)
def session_start(req: SessionStart, request: Request) -> SessionStartOut:
    sid = new_session_id()
    SESSIONS[sid] = {
        "user_ref": req.user_ref,
        "policy": req.policy,
        "enrolled_fp": req.device_fingerprint,
        "enrolled_ua": req.user_agent,
        "enrolled_ip": req.ip_hint,
        "start_ts": time.time(),
        "windows": 0,
        "enroll_windows": [],       # feature vectors of first windows -> profile
        "profile": build_profile([]),  # n=0, not frozen yet
        "band": "CONTINUE",
        "failed_stepups": 0,
        "policy_state": initialize_policy_state(),
        "pending_stepup": None,
    }
    WINDOWS[sid] = []
    EVENTS[sid] = []
    RISK_STATE[sid] = {}
    return SessionStartOut(
        session_id=sid,
        enrollment=True,
        band="CONTINUE",
        policy=req.policy,
        message="Enrollment in progress — telemetry only, no enforcement.",
    )


# ---------------------------------------------------------------- #
# 2. events — THE hot path (REAL scoring)
# ---------------------------------------------------------------- #
@app.post("/api/v1/events", response_model=Decision)
def events(batch: EventBatch, request: Request) -> Decision:
    s = require_session(batch.session_id)
    sid = batch.session_id

    # --- validation (CONTRACTS §1, §2.1) ---
    if len(batch.events) > 500:
        raise HTTPException(413, "batch too large")
    now_ms = time.time() * 1000
    for e in batch.events:
        if abs(now_ms - float(e.get("t", now_ms))) > 5 * 60 * 1000:
            raise HTTPException(400, "event timestamp outside allowed skew")
        if e.get("type", "").startswith("key") and len(str(e.get("key", ""))) > 12:
            raise HTTPException(400, "key must be a coarse category")

    # --- observed device, from the REQUEST (not the body) ---
    observed_fp = request.headers.get("x-dicd-device-fp")
    observed_ip = request.headers.get("x-forwarded-for") or (
        request.client.host if request.client else None)

    # first fingerprint ever seen for this session becomes the enrolled one
    if s["enrolled_fp"] is None and observed_fp:
        s["enrolled_fp"] = observed_fp
    if s["enrolled_ip"] is None and observed_ip:
        s["enrolled_ip"] = observed_ip

    # --- accumulate a 30 s sliding window ---
    buf = trim_events(EVENTS.get(sid, []) + list(batch.events))
    EVENTS[sid] = buf

    # --- feature vector (Shreya) ---
    try:
        vec = extract_features(buf) if buf else [0.0] * 58
    except Exception:
        vec = [0.0] * 58
        src_notes = ["fail_open"]
    else:
        src_notes = list(getattr(extract_features, "last_sparse_notes", []))

    # --- enrollment: freeze a baseline from the first windows ---
    n = s["windows"] = s["windows"] + 1
    enrollment = s["profile"].get("n", 0) < MIN_ENROLLMENT_WINDOWS
    if enrollment:
        s["enroll_windows"].append(vec)
        s["profile"] = build_profile(s["enroll_windows"])
        enrollment = s["profile"].get("n", 0) < MIN_ENROLLMENT_WINDOWS

    # --- device / context / session evidence (observed, not body) ---
    fp_changed = bool(
        s["enrolled_fp"] and observed_fp and observed_fp != s["enrolled_fp"]
    )
    ip_changed = bool(
        s["enrolled_ip"] and observed_ip and observed_ip != s["enrolled_ip"]
    )
    blur_count = count_exact(buf, "blur")
    paste_count = count_exact(buf, "paste")
    keystrokes = count_type(buf, "key_down")
    hour_now = datetime.now().hour

    # --- risk fusion + EMA (Mahadev) ---
    sw = score_window(
        vec,
        s["profile"],
        RISK_STATE[sid],
        fingerprint_changed=fp_changed,
        browser_family_changed=False,   # UA family check: backlog
        ip_changed=ip_changed,
        hour=hour_now,
        blur_count=blur_count,
        paste_count=paste_count,
        keystroke_count=keystrokes,
        failed_stepups=s["failed_stepups"],
    )

    # --- policy band (Mahadev) — step-up results applied via state ---
    stepup_result = s.pop("pending_stepup", None)
    band = next_band(sw["smooth_risk"], s["policy_state"],
                     stepup_result=stepup_result)
    if enrollment:
        band = "CONTINUE"   # contract: no enforcement during enrollment
    s["band"] = band

    notes = list(dict.fromkeys(src_notes + sw.get("notes", [])
                               + s["policy_state"].get("notes", [])))

    decision = Decision(
        session_id=sid,
        window_id=n,
        raw_risk=sw["raw_risk"],
        smooth_risk=sw["smooth_risk"],
        band=band,
        evidence=Evidence(
            behavioral=sw["behavioral"],
            device=sw["device"],
            context=sw["context"],
            session=sw["session"],
            notes=notes[:12],
        ),
        policy=s.get("policy", "balanced"),
        confidence=sw.get("confidence", 1.0),
        enrollment=enrollment or bool(sw.get("enrollment")),
    )
    WINDOWS[sid].append(
        {"window_id": n, "ts": time.time(), "score": decision.smooth_risk,
         "band": decision.band})
    if len(WINDOWS[sid]) > 500:
        WINDOWS[sid] = WINDOWS[sid][-500:]
    return decision


# ---------------------------------------------------------------- #
# 3. session end
# ---------------------------------------------------------------- #
@app.post("/api/v1/session/end")
def session_end(session_id: str) -> dict:
    session_end_state(session_id)
    return {"session_id": session_id, "closed": True}


def session_end_state(sid: str) -> None:
    SESSIONS.pop(sid, None)
    EVENTS.pop(sid, None)
    RISK_STATE.pop(sid, None)


# ---------------------------------------------------------------- #
# 4. step-up result
# ---------------------------------------------------------------- #
@app.post("/api/v1/stepup/{sid}/result")
def stepup(sid: str, body: StepUpResult) -> dict:
    s = require_session(sid)
    if body.passed:
        s["failed_stepups"] = 0
    else:
        s["failed_stepups"] += 1
    # apply immediately, even between event batches
    s["pending_stepup"] = bool(body.passed)
    band = next_band(0.0 if body.passed else 100.0,
                     s["policy_state"],
                     stepup_result=bool(body.passed))
    s["band"] = band
    return {"session_id": sid, "band": band, "failed_stepups": s["failed_stepups"]}


# ---------------------------------------------------------------- #
# 5. score + history
# ---------------------------------------------------------------- #
@app.get("/api/v1/session/{sid}/score")
def score(sid: str) -> dict:
    require_session(sid)
    hist = WINDOWS.get(sid, [])
    if not hist:
        raise HTTPException(404, "no window scored yet")
    last = hist[-1]
    return {"session_id": sid, "smooth_risk": last["score"], "band": last["band"],
            "window_id": last["window_id"], "last_updated": last["ts"]}


@app.get("/api/v1/session/{sid}/history")
def history(sid: str, limit: int = 200) -> dict:
    require_session(sid)
    return {"session_id": sid, "windows": WINDOWS.get(sid, [])[-limit:]}


# ---------------------------------------------------------------- #
# demo page + sdk
# ---------------------------------------------------------------- #
ROOT = Path(__file__).resolve().parent.parent
HOST = ROOT / "host"

if (HOST / "sdk").exists():
    app.mount("/sdk", StaticFiles(directory=str(HOST / "sdk")), name="sdk")


@app.get("/")
def demo():
    f = HOST / "index.html"
    if f.exists():
        return FileResponse(str(f))
    return {"message": "host/index.html not created yet"}