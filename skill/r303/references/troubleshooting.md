# Troubleshooting R303

## 1. Diagnosing `found > 0, inserted = 0` vs Pool Exhaustion

| Observation | Diagnosis |
|---|---|
| `found = 0`, stage returns quickly | Input pool exhausted (expected, not a bug) |
| `found > 0`, `inserted = 0` repeatedly | Selector bug: stage is re-finding rows already in the vault |
| Stage never completes | Unbounded inner loop blocking promotion (`promote_fully_observed`) |
| `inserted` rises, `VERIFIED` stays flat | Rows failing quality gate (`Tier C` / `hard_reject`) or `promote_fully_observed` error |
| `last_error` non-empty in `/api/pipeline/status` | Concrete runtime exception in that stage |

### Check per-stage counters over HTTP

There is no `/api/runs` endpoint; live stage telemetry lives at `/api/pipeline/status`:

```powershell
# Windows (PowerShell)
Invoke-WebRequest "http://127.0.0.1:8787/api/pipeline/status" | Select-Object -ExpandProperty Content
```

```bash
# macOS / Linux
curl -fsSL http://127.0.0.1:8787/api/pipeline/status
```

### Check `path_surface` progress (crawled vs live hosts)

```powershell
# Windows (PowerShell)
.\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('data/r303.db'); print('crawled:', c.execute('SELECT COUNT(*) FROM surface_attempts').fetchone()[0]); print('live_hosts:', c.execute(\"SELECT COUNT(DISTINCT host) FROM urls WHERE http_status=200 AND host<>''\").fetchone()[0])"
```

```bash
# macOS / Linux
.venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/r303.db'); print('crawled:', c.execute('SELECT COUNT(*) FROM surface_attempts').fetchone()[0]); print('live_hosts:', c.execute(\"SELECT COUNT(DISTINCT host) FROM urls WHERE http_status=200 AND host<>''\").fetchone()[0])"
```

If `crawled` stops rising while `path_surface` runs, verify `db.mark_host_crawled()` is not
throwing warnings in logs.

### Check `blocklist_discovery` intake

```powershell
# Windows (PowerShell)
.\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('data/r303.db'); print('blocklist_live:', c.execute(\"SELECT COUNT(*) FROM urls WHERE source='blocklist_live'\").fetchone()[0])"
```

```bash
# macOS / Linux
.venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/r303.db'); print('blocklist_live:', c.execute(\"SELECT COUNT(*) FROM urls WHERE source='blocklist_live'\").fetchone()[0])"
```

If `blocklist_live` stays flat, verify `data/trustpositif_domains.txt` exists and is not
truncated (~33 MB). Re-sync with `python -m r303 sync-trustpositif`.

## 2. Port `8787` Already in Use or Old UI Showing After Update

If the browser shows stale UI after pulling code updates, an older `supervise.py` or
`r303 serve` process is still bound to port `8787`.

```powershell
# Windows (PowerShell): inspect listeners on 8787 and running R303 processes
Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'supervise\.py|r303 serve' } | Select-Object ProcessId, Name, CommandLine
```

```bash
# macOS / Linux
lsof -i :8787
pgrep -af "supervise.py|r303 serve"
```

Stop the stale process cleanly, restart `scripts/supervise.py --with-dashboard`, and hard-refresh
the browser (`Ctrl+F5`).

## 3. Common Security & API Errors

| Error | Cause & Fix |
|---|---|
| `403 Forbidden` on `/api/*` | Request used a non-local `Host`, foreign `Origin`, `Sec-Fetch-Site: cross-site`, or missing `X-R303-Token` from a browser context. Use `http://127.0.0.1:8787` or include the page's CSRF token. |
| `400 Bad Request` on `POST /api/settings` | `DEEPSEEK_BASE_URL` must be HTTPS on an allowlisted LLM host (`api.deepseek.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `openrouter.ai`). |
| `409 Conflict` on `/api/autopilot/start` | A previously cancelled sync engine thread is still finishing its SQLite write; wait 1-2 seconds and retry. |
| `SSRFBlockedError` in logs | Target URL or redirect hop resolved to loopback, private LAN, or cloud metadata IP. Expected security behavior; do not disable `r303/ssrf.py`. |
| `sqlite3.OperationalError: database is locked` | Another script opened `data/r303.db` without `timeout=30.0` / `PRAGMA busy_timeout=30000`. Always access via `VaultDB` or set `busy_timeout`. |

## 4. Verify Pipeline Growth Live (2-Minute Sample)

```powershell
# Windows (PowerShell)
.\.venv\Scripts\python.exe -c "import sqlite3, time; c=sqlite3.connect('data/r303.db', timeout=30); q=lambda: c.execute(\"SELECT COUNT(*) FROM urls WHERE status='VERIFIED'\").fetchone()[0]; a=q(); time.sleep(120); b=q(); print(f'verified: {a:,} -> {b:,} (+{b-a} in 2 min)')"
```

```bash
# macOS / Linux
.venv/bin/python -c "import sqlite3, time; c=sqlite3.connect('data/r303.db', timeout=30); q=lambda: c.execute(\"SELECT COUNT(*) FROM urls WHERE status='VERIFIED'\").fetchone()[0]; a=q(); time.sleep(120); b=q(); print(f'verified: {a:,} -> {b:,} (+{b-a} in 2 min)')"
```

## 5. Historical Regressions (Never Reintroduce)

| Historical Bug | Symptom | Guard in Code |
|---|---|---|
| Zero-yield hosts not recorded | `path_surface` loops on same dead hosts | `db.mark_host_crawled(host, len(rows))` called even when `rows == []` |
| Unbounded `_expand` loop | Promotion stage never runs | Bounded by `SURFACE_ROUNDS_PER_CYCLE` |
| Missing `host, title` in `promote_fully_observed` | `IndexError` crashing Stage 3 | Selected explicitly and tested in `test_audit_fixes.py` |
| Uninitialized `retry_cnt` in Pass 1 | `UnboundLocalError` on any Pass-1 403/5xx | Initialized before Pass-1 loop and tested in `test_audit_fixes.py` |
| Allowlisted `.go.id`/`.ac.id` root promoted | Legitimate university/gov root marked `VERIFIED` | `expand_host` checks `is_allowlisted` + `score_page` on root |
| Cross-event-loop `pipeline.stop()` | `RuntimeError: attached to a different loop` | Single-loop FastAPI lifespan + thread-safe `pipeline.stop()` |
