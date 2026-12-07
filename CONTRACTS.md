DICD — Frozen Interfaces (v1.1)
Rule: nothing in this file changes without M1's approval.
If your code disagrees with this file, your code is wrong.

Owners: M1 = Aniket (lead/integration) · M2 = Krishna (SDK) · M3 = Shreya (ingest/features) · M4 = Mahadev (risk/policy)

Change log
v1.1 — added §5.1 (who computes b/d/c/s + exact formulas), §5.2 (profile format),
§5.3 (test vectors), §2.1 (headers + errors), §4.1 (units). Closed the gap Mahadev found.
v1.0 — first freeze.
1. Event object (M2 → M3)
The browser SDK sends batches of these. key is a category, never the typed character.
Passwords, emails and [data-sensitive] fields are never captured.

JSON

{
  "type": "key_down | key_up | mouse_move | click | scroll | focus | blur | paste",
  "t": 1733582400123,
  "key": "alnum | space | backspace | modifier | other",
  "x": 412,
  "y": 288,
  "button": 0,
  "scroll_dy": -120
}
Field	Required for	Notes
type	always	one of the 8 values above
t	always	epoch milliseconds (performance.timeOrigin + e.timeStamp)
key	key_down / key_up	category only — never "a" or "password123"
x,y	mouse_move, click	client pixel coordinates
button	click	0 = left, 1 = middle, 2 = right
scroll_dy	scroll	signed wheel delta
Batch envelope (what gets POSTed):

JSON

{
  "session_id": "sess_a1b2c3d4e5f6",
  "client_seq": 7,
  "sent_at": 1733582400500,
  "events": [ /* array of event objects */ ]
}
Flush every 2500 ms or every 20 events, whichever comes first.

Hard rule: a key_down whose key string is longer than 12 characters is rejected
with HTTP 400 by the API. That is the privacy guardrail — do not send real characters.

2. The five endpoints (M1 builds them, M3/M4 supply the logic)
Base URL: http://localhost:8000

2.1 Headers and errors (applies to every endpoint)
The SDK sends its device fingerprint as a header, not in the body — the server
reads it from the request so a replayed session cannot spoof it:

text

X-DICD-Device-FP: fp_9a2c11
User-Agent: Mozilla/5.0 ...
X-Forwarded-For: 203.0.113.10        (optional; otherwise M1 uses request.client.host)
CORS is open during development (allow_origins=["*"]), so the page can call the API
from any local port.

Every endpoint returns errors in this shape:

JSON

{ "detail": "unknown session" }
Code	When
400	bad payload, timestamp skew > 5 min, key too long, unknown policy name
404	session id not found
413	more than 500 events in one batch
500	internal failure (M1 must return CONTINUE instead — see §5.4)
POST /api/v1/session/start
Request:

JSON

{
  "user_ref": "user-alice",
  "tenant_id": "demo-tenant",
  "policy": "balanced",
  "device_fingerprint": "fp_9a2c11",
  "user_agent": "Mozilla/5.0 ...",
  "ip_hint": "203.0.113.10"
}
Response:

JSON

{
  "session_id": "sess_a1b2c3d4e5f6",
  "enrollment": true,
  "band": "CONTINUE",
  "policy": "balanced",
  "message": "Enrollment in progress — telemetry only, no enforcement."
}
policy must be one of balanced, low_friction, high_security, silent_audit.
Default balanced. All other fields may be omitted except user_ref.

POST /api/v1/events
Request: the batch envelope from §1. Requires the X-DICD-Device-FP header.
Response: the Decision object from §3.

POST /api/v1/session/end?session_id=sess_xxx
Response: { "session_id": "sess_xxx", "closed": true }

POST /api/v1/stepup/{sid}/result
Request: { "passed": true } · Response: { "session_id": "sess_xxx", "band": "CONTINUE" }

passed = true → clear the step-up lock, reset the behavioural smoothing, band back to CONTINUE
passed = false → increment failed_stepups, escalate immediately (see §5.4)
GET /api/v1/session/{sid}/score
Response:

JSON

{
  "session_id": "sess_xxx",
  "smooth_risk": 18.4,
  "band": "CONTINUE",
  "window_id": 12,
  "last_updated": 1733582401.22
}
Rate-limited to ~1 call/second per session. Returns 404 if no window has been scored yet.

GET /api/v1/health · GET /api/v1/session/{sid}/history
/health → { "status": "ok", "version": "0.1.0" } — use this to know the server is up.
/history → { "session_id": "...", "windows": [ { "window_id", "ts", "score", "band" } ] }
Used by the demo trace and by the results chapter. Limit 200 newest.

3. Decision object (M4 → M1 → host page)
JSON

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
Field	Range	Meaning
raw_risk	0–100	this window only, before smoothing
smooth_risk	0–100	EMA-smoothed — this is the number the UI shows and the band uses
band	5 values	see §5
behavioral … session	0–1	the four inputs, for the UI bars and for explainability
notes	list of strings	short snake_case reasons, max 12
confidence	0–1	lowest of the modality confidences in this window; low confidence must never cause escalation
enrollment	bool	true = learn-only, no enforcement
Allowed notes values (use these, don't invent new ones silently):
enrollment_mode, profile_not_ready, sparse_keystroke, sparse_mouse,
fingerprint_mismatch, ua_family_changed, ip_change, unusual_hour,
focus_thrash, paste_heavy, stepup_failed, cooldown_hold,
guard_1_of_3, escalate_to_STEP_UP, deescalate_to_CONTINUE, fail_open

4. Feature vector — 58 numbers, fixed order (M3 → M4)
Shape: 26 keystroke + 23 mouse + 9 context. Flat array of exactly 58 floats.

4.1 Units — M4 must assume these
Block	Unit
dwell, flight, digraph, trigraph, click timings, move duration	milliseconds
speeds, scroll speed	pixels per second
accel, jerk	px/s², px/s³
typing_cpm, click_rate, focus_loss_rate	per minute
every *_ratio, *_change, is_weekend, sin/cos, entropy	0..1 (entropy not clamped)
Keystroke — indices 0–25
idx	name
0–4	dwell_mean, dwell_std, dwell_p5, dwell_p50, dwell_p95
5–8	flight_dd_mean, flight_dd_std, flight_ud_mean, flight_ud_std
9–16	digraph_0 … digraph_7 (8 most-supported digraphs, deterministic order)
17–20	trigraph_0 … trigraph_3
21	typing_cpm
22	error_rate (backspace ratio)
23	rhythm_entropy
24	mod_shift_ratio
25	mod_other_ratio (ctrl + alt)
Mouse — indices 26–48
idx	name
26–30	speed_mean, speed_std, speed_p5, speed_p50, speed_p95
31–34	accel_mean, accel_std, jerk_mean, jerk_std
35	curvature_mean
36	dir_change_rate
37	path_efficiency
38–41	click_dwell_mean, click_dwell_std, interclick_mean, interclick_std
42	click_rate
43	doubleclick_ratio
44	scroll_speed
45	scroll_dir_ratio
46	idle_ratio
47–48	move_duration_mean, move_duration_total
Context — indices 49–57
idx	name
49	tod_sin
50	tod_cos
51	is_weekend
52	ip_change
53	asn_change
54	ua_change
55	viewport_change
56	focus_loss_rate
57	paste_rate
Hard rules

Exactly 58 floats. No nested objects, no None, no NaN — use 0.0.
Missing modality → zeros + a sparse_* note. An absent signal must never look like an attack.
Same events in → same vector out. No randomness, no time-based values inside the vector.
5. Windowing, scoring and bands (M4)
text

window = 30 s of activity, slide = 5 s
score only if >= 10 keystrokes OR >= 20 mouse samples
Combined keystroke + mouse z-scores are used, so this is an OR, not an AND.
Keystroke Z-scores alone are 26/58 of the vector; mouse alone is 23/58 — both are enough.

5.1 Who computes b, d, c, s — M4 computes all four
Shreya (M3) hands over only the 58 numbers. Mahadev (M4) derives everything below
and owns the enrollment baseline. Use exactly these formulas — do not invent your own.

b (behavioral) — 58 numbers vs the user's baseline

text

z_i = |(x_i - mean_i) / std_i|        for each of the 58 features
z_i = min(z_i, 10)                    clip, so one sparse window can't explode
drop the 2 largest z
agg = mean of the remaining 56
b   = 1 / (1 + exp(-(agg - 3) / 1.2))
Reference points: agg = 3 → b ≈ 0.50 · agg = 5 → b ≈ 0.84 · agg = 7 → b ≈ 0.97
If the profile is not ready (< 3 windows) → b = 0.0 and the band is CONTINUE.

d (device) — rule-based, starts at 0, cap at 1.0

Condition	Add
fingerprint differs from enrolled	+0.9
browser family differs (chrome / firefox / edg / safari)	+0.5
c (context) — rule-based, starts at 0, cap at 1.0

Condition	Add
IP differs from the session's enrolled IP	+0.7
hour is 1–5 am	+0.15
3 or more blur events in the window	+0.2
pastes / keystrokes > 0.25 and at least 2 pastes	+0.25
s (session)

text

s = min(0.5 * failed_stepups, 1.0)
Fusion and smoothing

text

R  = 100 × (0.50·b + 0.25·d + 0.15·c + 0.10·s)     clamp 0..100
R̄  = 0.45·R + 0.55·R̄_prev                          seed R̄_prev = R on the first window
5.2 Profile format (M4 owns it, M1 stores it later)
Python

profile = {
    "n": 12,              # number of windows used to build it
    "mean": [...58],      # per-feature mean
    "std":  [...58],      # per-feature std, floor at 1e-6
    "version": 1,
    "frozen": False,      # set True after a REVOKE
}
Built from the first 3 scored windows (demo value; the report's spec is 60 min / 3 sessions).
While n < 3 → enrollment = True, b = 0, band CONTINUE, enforce nothing.
On reaching n >= 3 → enrollment = False, baseline is frozen for the session.
5.3 Test vectors for M4 (use these to prove your code works alone)
Feed a fake profile with mean = zeros(58), std = ones(58), n = 20:

Vector	Expect
[0.0] * 58	b ≈ 0.08, band CONTINUE
[3.0] * 58	b ≈ 0.50
[8.0] * 58	b ≈ 0.98, band climbs to STEP_UP after 3 windows
[0.0] * 58 then one [20.0]*58	stays low — smoothing must absorb the single spike
Add a rule-based test too: fp_now != fp_enrolled must give d = 0.9,
and d=0.9, b=0, c=0, s=0 must give R = 22.5.

5.4 Bands, guards, edge cases
R̄	band	host action
< 25	CONTINUE	nothing
25 – 50	MONITOR	advisory only, raise sampling
50 – 70	STEP_UP	require MFA / password re-entry
70 – 85	RESTRICT	block sensitive actions
≥ 85	REVOKE	kill session, log incident, freeze profile
Guards

Escalation needs k consecutive windows: MONITOR k=2, STEP_UP k=3, RESTRICT k=2, REVOKE k=1
Cooldown 15 s before dropping to a lower band
After STEP_UP is issued, hold that band until the host reports the step-up result
A verified critical event (failed step-up) escalates immediately, bypassing EMA and guards
Fail-open: if any component errors, return CONTINUE with notes: ["fail_open"].
DICD must never lock a user out because of a bug.
6. File ownership — do not edit another member's files
Owner	Paths
M1 Aniket	
CONTRACTS.md
, README.md, host/index.html, backend/main.py, backend/store.py, scripts/, integration tests
M2 Krishna	host/sdk/
M3 Shreya	backend/features.py
M4 Mahadev	backend/risk.py, backend/policy.py
Need a change outside your folder? Message the owner. M1 is the only person who merges into main.

7. Definition of done for tonight (v0.5)
Clone the repo, run the documented command, the app opens.
Sign in, type for a minute → risk stays low (CONTINUE).
Trigger the attack script → band climbs MONITOR → STEP_UP → REVOKE.
The log shows each window: score, band, and the evidence notes.
A second run reproduces the same escalation.