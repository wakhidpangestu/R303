# Operations: running R303 for days

## Start

```powershell
# Supervised: dashboard + discovery, auto-restart on crash
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard

# Or directly
.\.venv\Scripts\python.exe -m python -m r303 serve
```

`START.bat` wraps the supervised form. **Closing that window stops the system.** The
supervisor restarts a crashed child but cannot wake a sleeping or shut-down machine.

## Status without disturbing it

```powershell
.\.venv\Scripts\python.exe scripts\status.py
```

Read-only. Reports pipeline state, uptime, cycle, vault totals from **both** the process and
the database directly, plus the supervisor log tail.

## Supervisor

`scripts/supervise.py`

- restarts the child on exit, with exponential backoff from 5 s up to 120 s
- resets backoff after a child that survived >600 s
- appends every incident to `data/supervisor.log` with a timestamp, so a silent failure
  leaves evidence
- `--max-restarts N` for a bounded run

```powershell
python scripts\supervise.py --with-dashboard --max-restarts 5
```

## Health checks

```powershell
# Is it alive and growing?
.\.venv\Scripts\python.exe scripts\status.py

# Queue composition (root vs path, tiers, host concentration)
.\.venv\Scripts\python.exe scripts\queue_mix.py

# Batch mode comparison (default / root-first / strict)
.\.venv\Scripts\python.exe scripts\batch_modes.py

# Overall integrity
.\.venv\Scripts\python.exe scripts\final_check.py

# Tests
.\.venv\Scripts\python.exe -m pytest -q
```

## Failure modes seen in practice

### A stage produces nothing and looks idle
Usually the input pool is exhausted, not a crash. Check for:
- `path_surface`: how many live hosts remain unexpanded (`surface_attempts` vs live hosts)
- `blocklist`: whether mining finds new domains or only duplicates already in the vault

A stage that reports finds but `inserted=0` is re-finding known rows — a selector bug, not
an empty corpus. This happened twice: once from ordering on `rows_on_host ASC`, once from
never recording zero-yield hosts.

### Cycle never finishes
If a stage loops unbounded, the promotion and batch-restock steps never run. `_cycle` must
always terminate; bound every inner loop (`SURFACE_ROUNDS_PER_CYCLE`,
`MINE_CHUNKS_PER_CYCLE`).

### Counters show 0 while work happens
Stats were refreshed only at cycle end. Fixed by a 5-second ticker using `quick_counts`
instead of the 1.9 s `get_stats`.

### Database size / WAL growth
The vault is SQLite in WAL mode with `busy_timeout=30000`. Everything (pipeline, dashboard,
scripts) can write concurrently. Do not open the DB in exclusive mode while the pipeline runs.

## Data layout

```
data/
  r303.db                  vault (SQLite, WAL)
  trustpositif_domains.txt blocklist cache (~32 MB, 1.89M domains)
  supervisor.log           restart/incident log
  dayh_runner_state.json   submission counters + persisted 3s gap
  exports/dayh_queue/      paste-ready submission batches
logs/
```

`data/` is git-ignored on purpose: the vault is a deliverable, not source.

## Machine requirements

- Python 3.12+ (venv at `.venv`)
- Go OSINT binaries in `GO_BIN_DIR` (default `C:\Users\<you>\go\bin`): `dnsx`, `subfinder`,
  `pd-httpx`, `katana`, `gau`, `xurlfind3r`, `certstream-server-go`
- Network access to the blocklist mirrors, DNS resolvers, and scraped hosts

Without the Go binaries, `mine-blocklist` degrades to HTTP-only probing (much slower) and
subdomain enumeration is unavailable.

## Reinstall from scratch

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m pytest -q      # expect green
```

## Long-run checklist

1. Disable sleep/hibernate on the machine.
2. Start `START.bat` and leave the window open.
3. Periodically confirm `status.py` shows a rising `SIAP SUBMIT`.
4. Watch `supervisor.log` for repeated restarts — that means a real crash, not a blip.
5. Before any submission window, re-run `backfill_titles.py` so the distinctness gate has
   data to work with.
