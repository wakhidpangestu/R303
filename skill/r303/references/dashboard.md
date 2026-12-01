# Dashboard, API and realtime socket

## Start it

```powershell
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard   # supervised dashboard + discovery (what START.bat runs)
.\.venv\Scripts\python.exe -m r303 serve                           # dashboard + discovery pipeline (direct)
.\.venv\Scripts\python.exe -m r303 dashboard                       # dashboard only
```

Serves `http://127.0.0.1:8787`.

- `START.bat`: launches `scripts/supervise.py --with-dashboard` (dashboard + discovery under auto-restart supervision)
- `STATUS.bat`: read-only status probe, does not disturb a running instance

## Realtime architecture

The UI is **server-push**, not polling. A single background task polls the database once per
tick and fans the frame out to every connected client, so N browser tabs cost the same as
one and a stalled tab cannot block the others.

```
one DB poll (every ~1.75s)
   → WebSocket /ws/live  → all clients
```

Frame keys:

| Key | Contents |
|---|---|
| `stats` | total, verified_total, bounty_locked_ready, by_status, by_grade |
| `pipeline` | running, cycle, uptime, per-stage inserted counts |
| `new_nodes` | rows discovered since the previous frame (for live 3D animation) |
| `events` | recent telemetry lines |
| `job` | current job/stepper state |
| `seq`, `server_time`, `type` | envelope fields |

## Latency facts

| Endpoint | Cost |
|---|---|
| `/api/stats` (cold) | ~1.9 s (rebuilds the whole 3D graph) |
| `/api/stats` (warm, 10 s TTL) | **2–3 ms** |
| `/api/stats/live` (cheap counters) | ~40 ms |
| `/api/graph` | ~2.5 s, ~477 KB |
| `/api/clusters` | ~2.7 s |

**Never call `get_stats()` on a live tick.** Use `_cheap_stats` / `quick_counts`, or the
10-second cache. The original polling design hammered a 1.9 s endpoint every 1.5 s and made
the demo stutter.

## Key endpoints

| Endpoint | Purpose |
|---|---|
| `GET /` | dashboard HTML |
| `GET /api/stats` | full stats (cached 10 s) |
| `GET /api/stats/live` | cheap counters |
| `GET /api/graph` | 3D network graph payload |
| `GET /api/clusters` | syndicate clusters |
| `GET /api/urls` | vault table, filterable |
| `GET /api/urls/detail` | one target's forensic detail |
| `GET /api/batches` | submit batches with members |
| `GET /api/autosubmit/rules` | official limits as the UI shows them |
| `GET /api/pipeline/status` | pipeline state |
| `POST /api/pipeline/start` / `stop` | pipeline control |
| `GET /api/export/json` / `csv` | full export |
| `WS /ws/live` | realtime frames |

## Driving the pipeline from the UI or API

```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8787/api/pipeline/start" -Method POST
Invoke-WebRequest -Uri "http://127.0.0.1:8787/api/pipeline/status"
Invoke-WebRequest -Uri "http://127.0.0.1:8787/api/pipeline/stop" -Method POST
```

`pipeline.start()` needs a running event loop, so it must be called from an async route
handler, never from the CLI thread directly.

## Reading a live frame from a script

```python
from websockets.sync.client import connect
import json

with connect("ws://127.0.0.1:8787/ws/live", open_timeout=10) as ws:
    frame = json.loads(ws.recv(timeout=10))
    print(frame["stats"]["bounty_locked_ready"])
```

## UI notes

- The 3D view is Three.js; nodes animate in as `new_nodes` arrive.
- CSP note: `three.min.js` is the deprecated UMD build and prints a console warning.
- Inline `onclick` handlers receive scraped titles and URLs. `esc()` must escape `\` first
  and map `'` to `\u0027` (a JS-inert form): plain HTML entity escaping is **not** safe inside
  a JS string literal, because the browser decodes entities before the JS parser sees them.

## Troubleshooting

| Symptom | Cause |
|---|---|
| counters show 0 while pipeline runs | stats refreshed only at cycle end; use `quick_counts` |
| port 8787 already in use | an earlier instance is still running; stop it or restart |
| `/api/stats` slow every call | cache TTL bypassed, or `get_stats()` called on a tick |
| dashboard loads but no live updates | WebSocket blocked by a proxy; a slow fallback poll still runs |
