---
name: r303
description: >-
  Operate R303, a production-grade Indonesian illegal-web threat intelligence radar:
  a Python CLI and FastAPI workbench that discovers, verifies, clusters, and exports
  illegal online gambling ("judol"), compromised .go.id/.ac.id defacements, Indonesian
  financial phishing, and illegal online lenders ("pinjol ilegal"). Use when the user
  mentions "r303", "judol", "anti-judol", "situs judol", "pinjol ilegal", "blocklist Komdigi",
  "TrustPositif", "defacement go.id/ac.id", or asks to discover, verify, cluster, monitor,
  or export Indonesian illegal-web IOCs and blocklist feeds. Also use when a workspace
  contains an `r303/` package, a `data/r303.db` vault, or `START.bat`/`scripts/supervise.py`.
  Covers discovery engines, 3-pass verification, evidence quality gates, threat-intel
  exports (CSV/JSON/Markdown), the realtime 3D syndicate dashboard, and 24/7 operations.
  NOT for general web scraping unrelated to Indonesian illegal-web threat intelligence.
metadata: { "tags": "osint, threat-intelligence, anti-judol, pinjol-ilegal, phishing-id, blocklist, ioc-discovery, r303, indonesia, fastapi, cli" }
---

# R303

Production threat-intelligence radar for Indonesian illegal web infrastructure across four
categories: **`JUDOL`** (online gambling), **`DEFACEMENT_JUDOL`** (compromised `.go.id`/`.ac.id`
pages), **`PHISHING_ID`** (Indonesian banking/e-wallet/government phishing), and
**`PINJOL_ILEGAL`** (unlicensed online lenders).

R303 ships as a Typer CLI, a security-hardened FastAPI workbench with a realtime Three.js 3D
syndicate graph, and an always-on 24/7 discovery pipeline backed by SQLite WAL.

**Core invariant:** every verified record must be backed by real, live, non-allowlisted
content evidence. Quality gates and allowlists exist to keep precision high and prevent
false positives on legitimate news, academic, government, bank, or OJK-licensed fintech sites.

## How to run it (read before any command)

**`r303` is usually NOT on PATH.** Always invoke through the project's virtualenv:

```powershell
# Windows (PowerShell)
cd <checkout>
.\.venv\Scripts\python.exe -m r303 <command>
```

```bash
# macOS / Linux
cd <checkout>
.venv/bin/python -m r303 <command>
```

Every command in the reference files uses this explicit form so it works reliably across
any shell or agent environment.

## Locating or bootstrapping a checkout

Inside an R303 checkout you will find: `r303/` (package), `data/r303.db` (SQLite WAL vault),
`scripts/` (supervision and diagnostics), and `tests/`. If you are outside a checkout, locate
it before acting:

```powershell
# Windows
Get-ChildItem -Recurse -Filter pyproject.toml -ErrorAction SilentlyContinue | Select-String -Pattern 'name = "r303"'
```

```bash
# macOS / Linux
grep -rl 'name = "r303"' --include=pyproject.toml . 2>/dev/null
```

If no checkout exists yet, see `INSTALL.md` for clean installation steps.

## Reference router (load on demand)

| Task | Read |
|---|---|
| Run any CLI command or check exact flags | `references/cli.md` |
| Understand discovery engines and rejected pivots | `references/discovery.md` |
| Understand verification, allowlists, and quality gates | `references/verification.md` |
| Export IOCs (CSV/JSON/Markdown) or build blocklist feeds | `references/export_and_reporting.md` |
| Drive the dashboard, REST API, WebSocket, and security model | `references/dashboard.md` |
| Run R303 24/7 with supervision or deploy on a VPS | `references/operations.md` |
| Diagnose stalled stages, lock errors, or skewed counters | `references/troubleshooting.md` |
| Check measured throughput, latency, and known limits | `references/measurements.md` |

Load only the reference file the current task requires. Read `references/measurements.md`
before quoting throughput, coverage, or performance numbers.

## 60-second mental model

```text
Komdigi TrustPositif corpus (1.89M domains) + public feeds (URLScan/OpenPhish/URLhaus)
   -> blocklist_discovery (dnsx 300 threads + HTTP probe)  [differential live hosts]
   -> path_surface (on-site href crawl, robots.txt obeyed) [~25 distinct URLs/host]
   -> feeds_multi (PHISHING_ID, PINJOL_ILEGAL, JUDOL)      [multi-category sweep]
   -> quality gate + allowlists (media, banks, OJK, .go.id/.ac.id root protection)
   -> 3-pass verification + Deep DOM + optional AI second-opinion
   -> SQLite WAL vault (data/r303.db)
   -> 3D syndicate dashboard (:8787 /ws/live) & streaming CSV/JSON/Markdown IOC export
```

## Non-negotiables (safety and compliance)

1. **Never fabricate a path.** Every candidate path must come from an `href` published by the
   target site itself. Do not brute-force guessed paths.
2. **Respect `robots.txt`.** `path_surface` obeys `Disallow` directives; never bypass it.
3. **Passive verification by default.** `use_stealth=False` and `solve_cloudflare=False` are
   the defaults across CLI and pipeline. Challenge pages stay `CANDIDATE` for retry or human
   review; never force anti-bot bypasses.
4. **Never disable SSRF or TLS guards.** All outbound probes use `r303/ssrf.py` (`verify=True`,
   `follow_redirects=False` with per-hop public-IP validation) to block loopback, private LAN,
   and cloud metadata targets.
5. **Protect allowlisted roots and legitimate services.** Never promote `.go.id`/`.ac.id` root
   homepages (only confirmed defacement subpaths), media/academic articles, official banks, or
   OJK-licensed fintechs.
6. **Never drop quality gates.** Tier C boilerplate (`/login`, `/privacy-policy`, `/lang/id`)
   and `hard_reject` rows (URL shorteners, bio-link roots, parked/for-sale pages) must stay
   excluded from verified exports and feeds.

## Most common production workflows

```powershell
# 1. Start the full supervised production stack (dashboard :8787 + 24/7 discovery pipeline)
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard

# 2. Run headless 24/7 discovery and promotion (no web UI)
.\.venv\Scripts\python.exe -m r303 continuous

# 3. Inspect vault counts and recent stage health without disturbing a running instance
.\.venv\Scripts\python.exe scripts\status.py

# 4. Generate a forensic Markdown threat-intelligence report
.\.venv\Scripts\python.exe -m r303 writeup-report --out data/threat_report.md
```

For streaming CSV/JSON IOC exports (full vault or filtered by `status` and `category`), use
`/api/export/csv` and `/api/export/json` documented in `references/export_and_reporting.md`.

## Reporting results to users

When reporting vault state or scan outcomes, present the full funnel rather than a single
headline number:

- Total rows, `VERIFIED` count, `CANDIDATE` count, `REJECTED`/`DEAD` counts
- Category split (`JUDOL`, `DEFACEMENT_JUDOL`, `PHISHING_ID`, `PINJOL_ILEGAL`)
- Domain-root vs path-level split (root domains are stronger standalone IOCs)
- Any stage `last_error`, timeouts, or missing optional Go binaries reported honestly
