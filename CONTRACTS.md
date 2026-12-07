# DICD — Frozen Interfaces (v1)

**Rule: nothing in this file changes without M1's approval.**
Everything below is copy-paste-able between members. If your code disagrees with
this file, your code is wrong.

Owners: M1 = lead/integration · M2 = SDK · M3 = ingest/features · M4 = risk/policy

---

## 1. Event object (M2 → M3)

The browser SDK sends batches of these. `key` is a **category, never the typed character**.
Passwords, emails and `[data-sensitive]` fields are **never** captured.

```json
{
  "type": "key_down | key_up | mouse_move | click | scroll | focus | blur | paste",
  "t": 1733582400123,
  "key": "alnum | space | backspace | modifier | other",
  "x": 412,
  "y": 288,
  "button": 0,
  "scroll_dy": -120
}
```

Rules:

| Field | Required for | Notes |
|---|---|---|
| `type` | always | one of the 8 values above |
| `t` | always | epoch milliseconds (`performance.timeOrigin + e.timeStamp`) |
| `key` | key_down / key_up | **category only** — never `"a"` or `"password123"` |
| `x`,`y` | mouse_move, click | client coordinates |
| `button` | click | 0 = left, 1 = middle, 2 = right |
| `scroll_dy` | scroll | signed delta |

**Batch envelope** (what actually gets POSTed):

```json
{
  "session_id": "sess_a1b2c3d4e5f6",
  "client_seq": 7,
  "sent_at": 1733582400500,
  "events": [ /* array of event objects */ ]
}
```

Flush every **2500 ms** or every **20 events**, whichever first.

---

## 2. The five endpoints (M1 owns the contract, M3/M4 fill them in)

Base URL: `http://localhost:8000`

### POST `/api/v1/session/start`
Request:
```json
{
  "user_ref": "user-alice",
  "tenant_id": "demo-tenant",
  "policy": "balanced",
  "device_fingerprint": "fp_9a2c11",
  "user_agent": "Mozilla/5.0 ...",
  "ip_hint": "203.0.113.10"
}
```
Response:
```json
{
  "session_id": "sess_a1b2c3d4e5f6",
  "enrollment": true,
  "band": "CONTINUE",
  "policy": "balanced",
  "message": "Enrollment in progress — telemetry only, no enforcement."
}
```

### POST `/api/v1/events`
Request: the batch envelope from §1.
Response: the **Decision object** from §3.

### POST `/api/v1/session/end?session_id=sess_xxx`
Response: `{ "session_id": "...", "closed": true }`

### POST `/api/v1/stepup/{sid}/result`
Request: `{ "passed": true }`
Response: `{ "session_id": "...", "band": "CONTINUE" }`

### GET `/api/v1/session/{sid}/score`
Response:
```json
{
  "session_id": "sess_xxx",
  "smooth_risk": 18.4,
  "band": "CONTINUE",
  "window_id": 12,
  "last_updated": 1733582401.22
}
```

---

## 3. Decision object (M4 → M1 → host page)

```json
{
  "session_id": "sess_a1b2c3d4e5f6",
  "window_id": 12,
  "raw_risk": 22.5,
  "smooth_risk": 18.4,
  "band": "CONTINUE",
  "evidence": {
    "behavioral": 0.31,
    "device": 0.00,
    "context": 0.00,
    "session": 0.00,
    "notes": ["enrollment_mode"]
  },
  "policy": "balanced",
  "policy_version": "v1",
  "confidence": 0.82,
  "enrollment": false
}
```

- `raw_risk`, `smooth_risk` → `0..100`
- `behavioral`, `device`, `context`, `session` → `0..1` (for the UI bars)
- `notes` → short snake_case strings, e.g. `sparse_mouse`, `fingerprint_mismatch`, `escalate_to_STEP_UP`

---

## 4. Feature vector — 58 numbers, fixed order (M3 → M4)

Shape: **26 keystroke + 23 mouse + 9 context**.

### Keystroke — indices 0–25
| idx | name |
|---|---|
| 0–4 | `dwell_mean`, `dwell_std`, `dwell_p5`, `dwell_p50`, `dwell_p95` |
| 5–8 | `flight_dd_mean`, `flight_dd_std`, `flight_ud_mean`, `flight_ud_std` |
| 9–16 | `digraph_0` … `digraph_7` (8 most-supported digraphs, deterministic order) |
| 17–20 | `trigraph_0` … `trigraph_3` |
| 21 | `typing_cpm` |
| 22 | `error_rate` (backspace ratio) |
| 23 | `rhythm_entropy` |
| 24 | `mod_shift_ratio` |
| 25 | `mod_other_ratio` (ctrl + alt) |

### Mouse — indices 26–48
| idx | name |
|---|---|
| 26–30 | `speed_mean`, `speed_std`, `speed_p5`, `speed_p50`, `speed_p95` |
| 31–34 | `accel_mean`, `accel_std`, `jerk_mean`, `jerk_std` |
| 35 | `curvature_mean` |
| 36 | `dir_change_rate` |
| 37 | `path_efficiency` |
| 38–41 | `click_dwell_mean`, `click_dwell_std`, `interclick_mean`, `interclick_std` |
| 42 | `click_rate` |
| 43 | `doubleclick_ratio` |
| 44 | `scroll_speed` |
| 45 | `scroll_dir_ratio` |
| 46 | `idle_ratio` |
| 47–48 | `move_duration_mean`, `move_duration_total` |

### Context — indices 49–57
| idx | name |
|---|---|
| 49 | `tod_sin` |
| 50 | `tod_cos` |
| 51 | `is_weekend` |
| 52 | `ip_change` |
| 53 | `asn_change` |
| 54 | `ua_change` |
| 55 | `viewport_change` |
| 56 | `focus_loss_rate` |
| 57 | `paste_rate` |

**Hard rules**
- Always a flat array of exactly 58 floats. No nested objects, no missing values.
- A sparse window returns **zeros for the missing modality**, plus a `sparse_*` note — an absent signal must never look like an attack.
- Same input events → same vector, always. No randomness.

---

## 5. Windowing, scoring and bands (M4)

```
window = 30 s of activity, slide = 5 s
score only if >= 10 keystrokes or >= 20 mouse samples
```

**Risk fusion**
```
R  = 100 × (0.50·b + 0.25·d + 0.15·c + 0.10·s)      clamped to 0..100
R̄  = 0.45·R + 0.55·R̄_prev                          (EMA; seed R̄_prev = R first window)
```

**Bands — policy "balanced"**

| R̄ | band | host action |
|---|---|---|
| < 25 | `CONTINUE` | nothing |
| 25 – 50 | `MONITOR` | advisory only, raise sampling |
| 50 – 70 | `STEP_UP` | require MFA / password re-entry |
| 70 – 85 | `RESTRICT` | block sensitive actions |
| ≥ 85 | `REVOKE` | kill session, log incident |

**Guards**
- Escalation needs `k` consecutive windows: MONITOR `k=2`, STEP_UP `k=3`, RESTRICT `k=2`, REVOKE `k=1`
- Cooldown: **15 s** before dropping to a lower band
- After STEP_UP is issued, hold that band until the host reports the result
- A verified critical security event (e.g. failed step-up) may escalate immediately, bypassing EMA and guards

**Enrollment**
- Learn-only. No enforcement while `enrollment = true`.
- Demo value: **1 minute / 3 windows**. Update `enrollment` to `false` when done.

---

## 6. File ownership — do not edit another member's folder

| Owner | Paths |
|---|---|
| **M1** | `CONTRACTS.md`, `README.md`, `host/index.html`, `backend/store.py`, `backend/main.py`, `scripts/`, integration tests |
| **M2** | `host/sdk/` |
| **M3** | `backend/ingest.py`, `backend/features.py` |
| **M4** | `backend/risk.py`, `backend/policy.py` |

Need a change outside your folder? **Message the owner.** M1 is the only person
who merges into `main`.

---

## 7. Definition of done for tonight (v0.5)

1. Clone the repo, run the documented command, app opens.
2. Sign in, type for a minute → risk stays low (CONTINUE).
3. Trigger the attack script → band climbs MONITOR → STEP_UP → REVOKE.
4. Log shows each window: score, band, and the evidence notes.
5. A second run reproduces the same escalation.
