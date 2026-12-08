# Status — night 7 Dec

## Where we are

| Piece | Owner | State |
|---|---|---|
| Repo, contracts v1.1 | Aniket | ✅ done, pushed |
| 5 API endpoints (fake scoring) | Aniket | ✅ working, tested in Swagger |
| Demo page (login + score display) | Aniket | ✅ working, tested in browser |
| SDK (event capture) | Krishna | ⬜ not started |
| features.py (58 numbers) | Shreya | ⬜ not started |
| risk.py + policy.py | Mahadev | ⬜ not started |

**The whole chain page → API → page is alive.** Only the middle (SDK → features → risk) is empty, and the backend returns fake zeros there.

## First thing in the morning — in this order

1. `git pull` — make sure everyone is on latest `main` with contracts v1.1
2. Send the status message (YES/NO ×3) to all three
3. Merge whoever is ready: **SDK → features → risk**
4. Swap the fake scoring block in `backend/main.py` for the real chain
5. Run the attack simulation → band must climb CONTINUE → STEP_UP → REVOKE
6. Record a 2-min demo screen capture

## How to run it

```
cd backend
pip install fastapi uvicorn
uvicorn main:app --reload --port 8000
```
- App: http://localhost:8000
- API tester: http://localhost:8000/docs

## Known shortcuts (fine for demo, list them as limitations later)

- Session IDs live in memory only — restarting uvicorn kills all sessions
- Scoring is FAKE in `main.py` until the real modules land (look for `STAGE 1 FAKE SCORING`)
- No persistence yet (`store.py` is still empty)
- Enrollment = 3 windows (~1 min) instead of the report's 60 min / 3 sessions

## The one thing that decides the demo

Type in the textarea → the number must move. If the number never moves, the SDK
and the `/events` endpoint aren't talking. Debug that first, everything else after.
