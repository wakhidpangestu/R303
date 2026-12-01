# Running R303: commands and invocation

## How to invoke it

**R303 is usually NOT installed as a global command.** `r303` on PATH may not exist. Always
run it through the project's virtualenv:

```powershell
cd <checkout>
.\.venv\Scripts\python.exe -m r303 <command> [flags]
```

On macOS/Linux the interpreter is `.venv/bin/python`.

A `r303` console script exists only if `pip install -e .` was run and its Scripts directory
is on PATH. Verify before relying on it:

```powershell
Get-Command r303          # Windows
command -v r303           # macOS/Linux
```

If that fails, use `python -m r303`. Every command below works either way; examples show the
explicit interpreter form because it always works.

## The two batch-producing commands are different

This trips people up, so it is stated plainly:

| Command | What it does | Use when |
|---|---|---|
| `dayh` | Drains the queue into **posts of 20**, enforces the 3s gap, writes paste-ready `.txt` + `.json` per post | **This is the canonical submission path.** Use it for the actual submission run. |
| `export-batch` | Reserves **one** batch and prints the links to stdout, marking those rows as batched | Inspection, spot-checking, or feeding another script |

`export-batch` also defaults to `--tier 1`; `dayh` does not filter by tier. If you want a
real submission, use `dayh`.

## Discovery

### `mine-blocklist`
Differentially mine the national Komdigi blocklist for sites that are still live.

| Flag | Default | Meaning |
|---|---|---|
| `--batch` | 900 | domains sampled per round |
| `--rounds` | 1 | sampling rounds |
| `--min-score` | 40 | minimum page score to accept |

Writes straight to `VERIFIED`: a regulator-adjudicated domain that is live and carries
gambling content needs no further lock.

### `surface`
Multiply live hosts into every distinct page they publish (~25 entries/host).

| Flag | Default | Meaning |
|---|---|---|
| `--limit` | 40 | live hosts to expand |
| `--min-score` | 35 | minimum page score to accept a path |

### `continuous`
The always-on pipeline (blocklist → surface → promote → restock) until Ctrl-C.

**Aggregate growth, measured:** about **+15,800 submit-ready entries per hour** (~264/minute)
on a machine already saturated with queued hosts. Early on it is faster because the queue is
empty; later it settles. Per-stage rates are in `measurements.md`.

### `serve`
Dashboard **and** pipeline in one process. `START.bat` launches `scripts/supervise.py --with-dashboard`, which runs `python -m r303 serve` under automatic restart supervision.

### `dashboard`
Dashboard only, no pipeline. `--host 127.0.0.1 --port 8787`.

## Verification

### `verify`
Three-stage verification for `CANDIDATE` rows.
`--limit 100 --use-stealth/--no-stealth --use-ai/--no-ai`

### `verify-3x`
Multi-pass lock to `BOUNTY_LOCKED_3X`. `--limit 80 --jitter 1.0`

"3x" is two network probes plus one re-score: temporal stability, not three independent
fetches.

### `reverify-all`
Re-check `CANDIDATE` and `VERIFIED`. Cannot downgrade an already-locked row.
`--limit 500`

## Legacy harvesters (gap fillers, not primary discovery)

```powershell
.\.venv\Scripts\python.exe -m r303 hunt-feeds --limit 150        # URLScan / crt.sh / threat feeds
.\.venv\Scripts\python.exe -m r303 hunt-gov-edu --limit 150      # defaced .ac.id/.go.id/.sch.id
.\.venv\Scripts\python.exe -m r303 hunt-goldmines --limit 300    # bio-link hubs, cloud/AMP clones, clusters
.\.venv\Scripts\python.exe -m r303 hunt-certstream --minutes 5   # CertStream live logs
.\.venv\Scripts\python.exe -m r303 expand-mirrors --limit 20     # subfinder + katana + dnsx permutations
.\.venv\Scripts\python.exe -m r303 wave-harvest                  # chains all of the above
```

Known weakness: URLScan pagination is unimplemented here, so each call reads page one only.

## Batch inspection

### `export-batch`
Reserve one batch and print its links.

| Flag | Default | Meaning |
|---|---|---|
| `--size` | 20 | hard max 20 |
| `--tier` | **1** | tier filter (1, 2, or omit) |
| `--category` | ALL | category filter |
| `--root-first` | off | domain-root entries before path entries |
| `--per-host` | 4 | max entries from one host |

### `stats`
Vault summary, goldmine breakdown, recent runs.

### `writeup-report`
Evidence Markdown report. `--out data/writeup_report.md`

## Submission

### `dayh`: the canonical path
Drain verified entries into posts every 3 seconds.

| Flag | Default | Meaning |
|---|---|---|
| `--live` / `--dry-run` | **dry-run** | actually POST |
| `--max-posts` | 0 | stop after N posts (0 = until queue empty) |
| `--root-first` | off | spend domain-root entries first |
| `--per-host` | 4 | max entries from one host per post |

```powershell
# Strongest evidence first, one entry per host, dry run (writes paste-ready files)
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1

# Bounded dry run
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1 --max-posts 10

# Live posting (needs form contract + session cookie)
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1 --live
```

Output separates **RUN INI** from **TOTAL KUMULATIF**. The counters persist across restarts,
so never quote the cumulative figure as this run's result.

### `sync-trustpositif`
Refresh the blocklist cache.

## Queue-composition and health scripts

These answer questions the CLI does not:

| Script | Answers |
|---|---|
| `scripts/status.py` | is it alive, uptime, cycle, vault totals (process + DB) |
| `scripts/queue_mix.py` | root vs path split, tier A/B/C, host concentration, title coverage |
| `scripts/batch_modes.py` | default vs root-first vs strict batch composition |
| `scripts/final_check.py` | tests, vault, git, sync state in one view |
| `scripts/backfill_titles.py` | fill missing `<title>` so the distinctness gate can rank |
