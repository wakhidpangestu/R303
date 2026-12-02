# R303 Production CLI Reference

## Invocation

Always invoke R303 through the checkout's virtualenv so it works even when `r303` is not on
the global `PATH`:

```powershell
# Windows (PowerShell)
cd <checkout>
.\.venv\Scripts\python.exe -m r303 <command> [flags]
```

```bash
# macOS / Linux
cd <checkout>
.venv/bin/python -m r303 <command> [flags]
```

If `pip install -e .` added the virtualenv's `Scripts`/`bin` folder to `PATH`, `r303 <command>`
works identically. Verify first with `Get-Command r303` (Windows) or `command -v r303` (POSIX).

## Seed Corpus & Discovery

### `sync-trustpositif`
Downloads and atomically updates the local Indonesian TrustPositif blocklist cache
(`data/trustpositif_domains.txt`, ~1.89M domains). Strips inline comments and normalizes `www.`.

### `mine-blocklist`
Differentially samples `data/trustpositif_domains.txt`, mass-resolves with `dnsx`, probes live
hosts over verified TLS (`verify=True`, SSRF-guarded), scores pages across all four illegal
categories (`JUDOL`, `DEFACEMENT_JUDOL`, `PHISHING_ID`, `PINJOL_ILEGAL`), and writes live
confirmed hits to the vault.

| Flag | Default | Meaning |
|---|---|---|
| `--batch` | `900` | Domains sampled per round |
| `--rounds` | `1` | Number of sampling rounds |
| `--min-score` | `40` | Minimum page score to accept |

### `surface`
Expands live hosts into all distinct published on-site pages (`href` navigation only, respects
`robots.txt`, deduplicates by SHA-256 content hash, blocks allowlisted roots like `.go.id`/`.ac.id`).

| Flag | Default | Meaning |
|---|---|---|
| `--limit` | `40` | Number of live hosts to expand |
| `--min-score` | `35` | Minimum page score to accept a discovered path |

### `continuous`
Runs the always-on 24/7 discovery pipeline (`blocklist_discovery` + `path_surface` +
`feeds_multi` -> `promote_fully_observed`) until interrupted with `Ctrl+C`.

### Targeted OSINT Harvesters

Run individually for focused multi-category collection (`JUDOL`, `DEFACEMENT_JUDOL`,
`PHISHING_ID`, `PINJOL_ILEGAL`):

| Command | Key Flags (Default) | Purpose |
|---|---|---|
| `hunt-feeds` | `--limit 150` | URLScan, crt.sh, OpenPhish, URLhaus, Phishing.Database (includes pinjol & ID phishing queries) |
| `hunt-gov-edu` | `--limit 150` | Compromised `.go.id`, `.ac.id`, `.sch.id`, `.desa.id`, `.or.id`, `.ponpes.id` defacement paths |
| `hunt-goldmines` | `--limit 300` | Bio-link hubs, cloud/AMP clones, and syndicate pivots |
| `hunt-certstream` | `--minutes 5.0`, `--spawn-local` (`False`) | Real-time Certificate Transparency log monitoring (`--minutes 0` = continuous with reconnect backoff) |
| `expand-mirrors` | `--limit 20` | Subfinder, katana, and dnsx permutations seeded from verified targets |
| `wave-harvest` | `--stealth/--no-stealth` (`False`), `--use-ai/--no-ai` (`True`) | Chains feeds, gov/edu, goldmines, verification, and mirror expansion in one pass |

## Verification

### `verify`
Single-pass live verification for `CANDIDATE` rows with SSRF guard, lexicon scoring, and
optional AI borderline review.

| Flag | Default | Meaning |
|---|---|---|
| `--limit` | `100` | Maximum `CANDIDATE` rows to verify |
| `--stealth/--no-stealth` (alias `--use-stealth`) | `False` | Opt-in Scrapling fetch (`solve_cloudflare` stays `False`) |
| `--use-ai/--no-ai` | `True` | Use configured DeepSeek/Gemini for borderline scores (`30..64`) |

### `verify-3x`
Multi-pass deterministic verification (Pass 1 resolver probe -> jitter -> Pass 2 independent
re-fetch -> Pass 3 Deep DOM / content hash lock) upgrading confirmed targets to `BOUNTY_LOCKED_3X`.

| Flag | Default | Meaning |
|---|---|---|
| `--limit` | `80` | Maximum targets to verify |
| `--jitter` | `1.0` | Delay in seconds between Pass 1 and Pass 2 |
| `--stealth/--no-stealth` (alias `--use-stealth`) | `False` | Opt-in Scrapling fetch (`solve_cloudflare` stays `False`) |
| `--use-ai/--no-ai` | `True` | Optional AI second-opinion on borderline scores |

### `reverify-all`
Re-checks existing `CANDIDATE` and `VERIFIED` rows without ever downgrading a previously
locked 3-pass row.

| Flag | Default | Meaning |
|---|---|---|
| `--limit` | `500` | Maximum rows to re-check |
| `--stealth/--no-stealth` (alias `--use-stealth`) | `False` | Opt-in Scrapling fetch |
| `--use-ai/--no-ai` | `True` | Optional AI second-opinion |

## Server, Telemetry & Reporting

### `serve`
Starts the FastAPI workbench and the continuous discovery pipeline together inside a single
event loop (FastAPI lifespan via `R303_AUTOSTART_PIPELINE=1`).

| Flag | Default | Meaning |
|---|---|---|
| `--host` | `127.0.0.1` | Bind address |
| `--port` | `8787` | Bind port |

### `dashboard`
Starts the FastAPI workbench without auto-starting the background discovery pipeline.
Accepts `--host` (`127.0.0.1`) and `--port` (`8787`).

### `stats`
Prints vault counts by status/tier/category, syndicate summary, and recent engine runs.

### `writeup-report`
Exports a structured Markdown threat-intelligence and evidence report from the vault.

| Flag | Default | Meaning |
|---|---|---|
| `--out` | `data/writeup_report.md` | Output Markdown file path |

## Operator Helper Scripts (`scripts/`)

| Script | Purpose |
|---|---|
| `scripts/supervise.py --with-dashboard` | Production supervisor running `python -m r303 serve` with exponential-backoff auto-restart |
| `scripts/status.py` | Read-only health check: process state, uptime, cycle, vault counts, supervisor log tail |
| `scripts/queue_mix.py` | Breakdown of root vs path entries, Tier A/B/C distribution, host concentration, and title coverage |
| `scripts/backfill_titles.py` | Safely backfills missing `<title>` tags on verified rows without overwriting existing titles |
| `scripts/final_check.py` | End-to-end integrity check across tests, vault, and repository state |
| `scripts/validate_skill.py` | Validates the `skill/r303/` package integrity |
| `scripts/package_skill.py` | Validates and builds `dist/r303-skill.zip` (supports `--install`) |
