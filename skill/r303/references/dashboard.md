# Dashboard, REST API, WebSocket, and Security Model

## Starting the Workbench

```powershell
# Production supervised stack: dashboard (:8787) + continuous discovery + auto-restart
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard

# Direct single-process dashboard + discovery (FastAPI lifespan runs pipeline on one loop)
.\.venv\Scripts\python.exe -m r303 serve --host 127.0.0.1 --port 8787

# Dashboard only (no background pipeline)
.\.venv\Scripts\python.exe -m r303 dashboard --host 127.0.0.1 --port 8787
```

Serves `http://127.0.0.1:8787`.
- `START.bat` (Windows): launches `scripts/supervise.py --with-dashboard`.
- `STATUS.bat` (Windows): read-only health probe (`scripts/status.py`).

## Realtime Push Architecture (`/ws/live`)

The UI uses **server-push**, not per-tab polling. A thread-safe `_LiveBroadcastHub` reads
cheap SQLite counters once per tick (~1.75s) and broadcasts frames to every connected browser
client over `/ws/live`:

| Frame Key | Contents |
|---|---|
| `stats` | `total`, `verified_total` (`VERIFIED` only), `bounty_locked_ready`, `by_status`, `by_grade` |
| `pipeline` | `running`, `cycle`, `uptime_seconds`, per-stage `runs`/`found`/`inserted`/`last_error` |
| `new_nodes` | Rows discovered since previous tick (live pop-in animation in 3D view) |
| `events` | Recent telemetry log entries |
| `job` | Current background job / Autopilot stage state |
| `seq`, `server_time`, `type` | Envelope metadata |

## Production REST & WebSocket Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Workbench HTML (injects per-session CSRF token) |
| `/api/stats` | `GET` | Full vault statistics (10s TTL cache; ~2-3ms warm) |
| `/api/stats/live` | `GET` | Lightweight live counters (~40ms) |
| `/api/pipeline/status` | `GET` | Continuous pipeline cycle and per-stage health |
| `/api/pipeline/start` | `POST` | Start the continuous discovery pipeline |
| `/api/pipeline/stop` | `POST` | Stop the continuous discovery pipeline (cross-loop safe) |
| `/api/urls` | `GET` | Filterable vault table (`status`, `tier`, `category`, `search`, `limit`, `offset`) |
| `/api/urls/detail` | `GET` | Full forensic dossier for one `canonical_key` |
| `/api/urls/status` | `POST` | Update status for a single target |
| `/api/urls/bulk` | `POST` | Bulk triage actions on selected URLs |
| `/api/urls/pivot` | `POST` | Trigger OSINT pivot or deep forensic second-opinion on one target |
| `/api/clusters` | `GET` | Syndicate clusters (shared favicon, root domain, white-label engine) |
| `/api/graph` | `GET` | 3-tier WebGL 3D network graph payload (capped at 360 nodes for 60fps) |
| `/api/validate-urls` | `POST` | Preview canonicalization and deduplication against the vault |
| `/api/ingest-validated` | `POST` | Ingest validated URLs into the vault and optionally trigger 3x verification |
| `/api/arsenal/status` | `GET` | Availability of the 12 integrated OSINT / scraping tools |
| `/api/arsenal/run` | `POST` | Run a bounded OSINT tool on one target (SSRF-guarded) |
| `/api/engines/{engine}` | `POST` | Trigger one specific discovery or verification engine on demand |
| `/api/autopilot/start` / `stop` | `POST` | Start or immediately cancel the 5-stage OSINT + 3-pass Autopilot job |
| `/api/jobs` | `GET` | Current background job state |
| `/api/logs` / `/api/logs/clear` | `GET` / `POST` | Read or clear in-memory telemetry logs |
| `/api/settings` | `GET` / `POST` | Read masked config or hot-reload `.env` keys |
| `/api/settings/test-ai` | `POST` | Health check for configured DeepSeek/Gemini second-opinion |
| `/api/export/csv` | `GET` | Streaming full CSV export (`?status=`, `?category=`, `?limit=0`) |
| `/api/export/json` | `GET` | JSON export |
| `/api/export/writeup` | `GET` | Download forensic Markdown threat report |
| `/ws/live` | `WS` | Realtime telemetry and live 3D node stream |

**Performance rule:** Never call `VaultDB.get_stats()` on a short polling timer; use
`/api/stats/live` or `/ws/live` (`quick_counts` / `_cheap_stats`).

## Local Security Model (`r303/dashboard.py`)

The workbench enforces strict localhost-only hardening by default:

1. **Host allowlist:** Rejects non-local `Host` headers (`403`) outside `127.0.0.1`,
   `localhost`, `::1` (plus `testserver` in unit tests).
2. **CSRF & Fetch Metadata protection:** On all mutating requests (`POST`/`PUT`/`PATCH`/`DELETE`),
   rejects cross-site `Sec-Fetch-Site` headers (`403`), rejects foreign `Origin`/`Referer`
   hostnames (`403`), and requires a matching per-session `X-R303-Token` header whenever a
   browser `Origin` header is present (the UI auto-attaches it via its `fetch` wrapper).
3. **WebSocket Origin check:** `/ws/live` closes connections from non-local origins with code
   `1008`.
4. **LLM endpoint allowlist:** `POST /api/settings` rejects any `DEEPSEEK_BASE_URL` that is
   not HTTPS on an allowlisted host (`api.deepseek.com`, `api.openai.com`,
   `generativelanguage.googleapis.com`, `openrouter.ai`), preventing API key exfiltration.
5. **XSS & CSV injection defense:** `esc()` (`workbench_ui.py`) and `escHtml()`
   (`game3d_network.js`) escape `\`, `\r`, `\n`, HTML entities, and `'` (`\u0027`), and
   `/api/export/csv` neutralizes spreadsheet formula prefixes.
6. **Thread-safe stop/start:** Cancelling Autopilot stops promptly (`< 0.8s`), while
   `_has_active_bg_threads()` returns `409 Conflict` if a new job attempts to start before a
   draining background thread finishes writing to SQLite.

## Driving the Pipeline via Local CLI / PowerShell

Local scripts without a browser `Origin` header can call the local API directly:

```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:8787/api/pipeline/start" -Method POST
Invoke-WebRequest -Uri "http://127.0.0.1:8787/api/pipeline/status" | Select-Object -ExpandProperty Content
Invoke-WebRequest -Uri "http://127.0.0.1:8787/api/pipeline/stop" -Method POST
```

## 3D Syndicate Graph Notes (`r303/static/game3d_network.js`)

- Renders up to 360 top connected nodes in Three.js for smooth 60fps interaction (while the
  vault itself may hold 100,000+ rows and thousands of root clusters).
- Automatically pauses its `requestAnimationFrame` loop when the user leaves the **Syndicate
  Clusters** view or hides the browser tab, and cleans up shared geometries (`_liveGeo1`,
  `_liveGeo2`), `liveGrowth` animations, and global event listeners on rebuild/unload.
