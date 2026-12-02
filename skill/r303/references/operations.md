# Operations: Running R303 24/7 in Production

## Starting & Supervising Locally

```powershell
# Windows (PowerShell): supervised dashboard + continuous discovery + auto-restart
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard

# Direct single-process mode (without supervisor)
.\.venv\Scripts\python.exe -m r303 serve
```

```bash
# macOS / Linux
.venv/bin/python scripts/supervise.py --with-dashboard
```

On Windows, `START.bat` wraps `scripts/supervise.py --with-dashboard`. Closing that terminal
window stops the stack. Disable OS sleep/hibernate for unattended multi-day operation.

### Supervisor behavior (`scripts/supervise.py`)
- Cross-platform virtualenv detection (`.venv/Scripts/python.exe` on Windows, `.venv/bin/python`
  on POSIX).
- Restarts crashed child processes with exponential backoff (5s up to 120s), resetting backoff
  once a child stays healthy for >600s.
- Appends timestamped restart records to `data/supervisor.log`.
- Supports `--max-restarts N` for bounded runs:

```powershell
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard --max-restarts 5
```

## Read-Only Health Checks

```powershell
# Process alive, uptime, cycle, vault counts, supervisor log tail
.\.venv\Scripts\python.exe scripts\status.py

# Root vs path split, Tier A/B/C distribution, host concentration, title coverage
.\.venv\Scripts\python.exe scripts\queue_mix.py

# Repository, vault, and test integrity check
.\.venv\Scripts\python.exe scripts\final_check.py

# Full unit & security regression suite (expect 43 passed, 0 warnings)
.\.venv\Scripts\python.exe -m pytest -q
```

## Storage & Concurrency (`data/`)

```text
data/
  r303.db                    SQLite vault (WAL mode, busy_timeout=30000)
  trustpositif_domains.txt   Komdigi blocklist seed cache (~33 MB, 1.89M domains)
  supervisor.log             Supervisor restart and incident log
  exports/                   Generated CSV/JSON/Markdown/feed exports
logs/                        Runtime logs
```

- `data/` is git-ignored so harvested intelligence never leaks into source control.
- `VaultDB` configures `PRAGMA journal_mode=WAL` once in `init_schema()`, gates migrations
  via `PRAGMA user_version`, and indexes `(host, source)` and `(http_status)` for fast queries
  at 100k+ rows.
- Never open `data/r303.db` with an exclusive lock while the pipeline is running.
- For backups while running, use SQLite's online backup API (`sqlite3 data/r303.db ".backup data/r303_backup.db"`) rather than copying the `.db` file mid-write.

## Machine & Dependency Requirements

- **Python 3.12+** with isolated `.venv` (`pip install -e .`).
- **Go OSINT binaries** (optional, strongly recommended for full speed) in `GO_BIN_DIR`
  (defaults to `~/go/bin` with `PATH` fallback): `dnsx`, `subfinder`, `pd-httpx`, `katana`,
  `gau`, `xurlfind3r`, `certstream-server-go`.
- Without Go binaries, `blocklist_discovery` falls back to HTTP probing and subdomain/mirror
  expansion tools are unavailable.

## Deploying R303 Online (VPS Production Pattern)

R303 is a stateful 24/7 Python service with SQLite WAL and Go CLI binaries, so it does **not**
run on stateless serverless platforms (Vercel, Netlify, Cloudflare Pages). Deploy it on a
Linux VPS (Ubuntu 24.04, 2+ vCPU, 2-4 GB RAM, 40 GB SSD) or container host with persistent
storage for `data/`:

1. Keep `r303 serve` bound to **`127.0.0.1:8787`** so the local security guard remains intact
   and the workbench is never exposed unauthenticated to the public internet.
2. Access the workbench securely from any device using either:
   - **Tailscale:** private mesh access directly to the server's loopback/Tailscale interface.
   - **Cloudflare Tunnel (`cloudflared`) + Cloudflare Access:** authenticated SSO/OTP gate in
     front of `http://127.0.0.1:8787`.
3. Run under `systemd` (or `scripts/supervise.py --with-dashboard` inside a `systemd` unit)
   with log rotation and daily online SQLite backups.

## Long-Run Maintenance Checklist

1. Periodically refresh the Komdigi seed corpus (`python -m r303 sync-trustpositif`).
2. Check `scripts/status.py` and `data/supervisor.log` to confirm cycles complete cleanly with
   empty `last_error` across stages.
3. Run `scripts/backfill_titles.py --limit 1200 --concurrency 50` periodically if title
   coverage dips below 70%.
4. Watch disk free space on the partition holding `data/` (keep >= 10 GB free for WAL
   checkpoints and exports).
