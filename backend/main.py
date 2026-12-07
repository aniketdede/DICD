"""
DICD Core API — M1 (Aniket).

STAGE 1 (now): fake logic only. Every endpoint answers, nothing is real.
Why: Krishna's SDK needs `/events` to exist TODAY. Real logic is wired in at
hour 3 when M3 and M4 hand over their functions.

Run:
    pip install fastapi uvicorn
    uvicorn main:app --reload --port 8000

Check:
    http://localhost:8000/api/v1/health
    http://localhost:8000/docs      <- free Swagger UI, use it at the demo
"""
from __future__ import annotations

import random
import string
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# ---------------------------------------------------------------- #
# TODO hour 3: replace these fakes with the real modules
# from features import extract_features      # Shreya (M3)
# from risk import compute_behavior_score    # Mahadev (M4)
# from policy import next_band               # Mahadev (M4)
# from store import (init_db, create_session, save_window, save_decision)
# ---------------------------------------------------------------- #

app = FastAPI(title="DICD Core API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],      # dev only
    allow_methods=["*"],
    allow_headers=["*"],
)

# in-memory for stage 1 — store.py replaces this
SESSIONS: dict[str, dict] = {}
WINDOWS: dict[str, list] = {}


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
    policy_version: str = "v1"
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


# ---------------------------------------------------------------- #
# meta
# ---------------------------------------------------------------- #
@app.get("/api/v1/health")
def health() -> dict:
    return {"status": "ok", "version": "0.1.0", "sessions": len(SESSIONS)}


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
        "band": "CONTINUE",
        "failed_stepups": 0,
    }
    WINDOWS[sid] = []
    return SessionStartOut(
        session_id=sid,
        enrollment=True,
        band="CONTINUE",
        policy=req.policy,
        message="Enrollment in progress — telemetry only, no enforcement.",
    )


# ---------------------------------------------------------------- #
# 2. events — THE hot path
# ---------------------------------------------------------------- #
@app.post("/api/v1/events", response_model=Decision)
def events(batch: EventBatch, request: Request) -> Decision:
    s = require_session(batch.session_id)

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
    _fp = request.headers.get("x-dicd-device-fp")
    _ua = request.headers.get("user-agent")
    _ip = request.headers.get("x-forwarded-for") or (
        request.client.host if request.client else None)

    s["windows"] += 1
    n = s["windows"]
    enrollment = n < 3

    # --- STAGE 1 FAKE SCORING -------------------------------------
    # hour 3: replace with extract_features -> compute_behavior_score -> next_band
    dummy_behavior = min(0.05 * n, 0.9) if not enrollment else 0.0
    decision = Decision(
        session_id=batch.session_id,
        window_id=n,
        raw_risk=round(dummy_behavior * 100, 2),
        smooth_risk=round(dummy_behavior * 100, 2),
        band="CONTINUE" if dummy_behavior < 0.5 else "MONITOR",
        evidence=Evidence(
            behavioral=round(dummy_behavior, 3),
            notes=["enrollment_mode"] if enrollment else ["fake_stage1"],
        ),
        policy=s.get("policy", "balanced"),
        enrollment=enrollment,
    )
    WINDOWS[batch.session_id].append(
        {"window_id": n, "ts": time.time(), "score": decision.smooth_risk,
         "band": decision.band})
    s["band"] = decision.band
    return decision


# ---------------------------------------------------------------- #
# 3. session end
# ---------------------------------------------------------------- #
@app.post("/api/v1/session/end")
def session_end(session_id: str) -> dict:
    SESSIONS.pop(session_id, None)
    return {"session_id": session_id, "closed": True}


# ---------------------------------------------------------------- #
# 4. step-up result
# ---------------------------------------------------------------- #
@app.post("/api/v1/stepup/{sid}/result")
def stepup(sid: str, body: StepUpResult) -> dict:
    s = require_session(sid)
    if body.passed:
        s["failed_stepups"] = 0
        s["band"] = "CONTINUE"
    else:
        s["failed_stepups"] += 1
        s["band"] = "REVOKE"
    return {"session_id": sid, "band": s["band"]}


# ---------------------------------------------------------------- #
# 5. score + history
# ---------------------------------------------------------------- #
@app.get("/api/v1/session/{sid}/score")
def score(sid: str) -> dict:
    s = require_session(sid)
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
