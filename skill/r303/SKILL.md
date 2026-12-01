---
name: r303
description: >-
  Operate R303, an anti-online-gambling infrastructure radar: a Python CLI + FastAPI
  dashboard that discovers, verifies and exports Indonesian illegal gambling ("judol")
  domains and URLs. Use when the user says "r303", "judol", "anti-judol", "site judi",
  "situs judol", "blocklist Komdigi", "TrustPositif", or asks to find/scrape/verify/
  report illegal gambling sites, build a judol blocklist, hunt togel/slot/casino domains,
  run an OSINT discovery pipeline, or submit entries to the IMPHNEN anti-judol hackathon.
  Also use when a repo contains an `r303/` package, a `data/r303.db` vault, or a
  START.bat/STATUS.bat pair next to a `scripts/supervise.py`. Covers the discovery
  engines, the verification funnel, the evidence-quality gate, batch/submission rules,
  and the realtime 3D dashboard. NOT for general web scraping unrelated to judol.
metadata: { "tags": "osint, anti-judol, gambling-blocklist, ioc-discovery, hackathon, r303, indonesia, fastapi, cli" }
---

# R303

Radar for Indonesian illegal online-gambling infrastructure. Discovers sites at scale,
verifies that a page really is a live gambling portal, and turns them into
submission-ready entries. Ships as a Typer CLI, a FastAPI dashboard with a realtime 3D
network view, and an always-on discovery pipeline.

**The invariant that matters:** the scoring unit is *one verified, valid link*. Every
design decision below exists to maximise verified links per hour and to avoid spending a
submit slot on an entry that will be rejected.

## How to run it: read this before any command

**`r303` is usually NOT on PATH.** If you type `r303 ...` it will probably fail with
"not recognized". Always invoke through the project's virtualenv:

```powershell
cd <checkout>
.\.venv\Scripts\python.exe -m r303 <command>
```

macOS/Linux: `.venv/bin/python -m r303 <command>`.

Every command in the references is written with that explicit form for this reason.

## Where the code lives

If you are inside an R303 checkout: `r303/` (package), `data/r303.db` (SQLite vault),
`scripts/` (operators), `tests/`. If you are outside one, find it before acting:

```powershell
Get-ChildItem -Recurse -Filter pyproject.toml | Select-String -Pattern 'name = "r303"'
```

## Which file to read next

| You need to… | Read |
|---|---|
| Run any CLI command, know its flags | `references/cli.md` |
| Understand discovery (how hosts are found) | `references/discovery.md` |
| Understand verification and the quality gate | `references/verification.md` |
| Build/validate a submission batch | `references/submission.md` |
| Drive the dashboard, API or realtime socket | `references/dashboard.md` |
| Run it 24/7, supervise | `references/operations.md` |
| Diagnose a stalled stage or wrong counter | `references/troubleshooting.md` |
| Know the measured numbers and hard limits | `references/measurements.md` |

Load only the file the task needs. `references/measurements.md` is short and worth reading
before making claims about yield or coverage.

## The 60-second mental model

```
blocklist Komdigi (1.89M adjudicated domains)
   → dnsx mass-resolve (300 threads)        ~26% resolve
   → HTTP probe (conc 300, 8s)              ~47% of resolved are live
   → lexicon scoring                        is the page gambling content?
   → path surface expansion                 ~25 entries per live host
   → quality gate                           drop legal/login/locale pages
   → vault (data/r303.db)                   status VERIFIED, grade BOUNTY_LOCKED_3X
   → batch of 20 → submission runner        3s gap, rule-validated
```

## Non-negotiables

1. **Never fabricate a path.** Every candidate must come from an `href` the site itself
   publishes. Brute-forcing invented paths is fabrication and gets entries rejected.
2. **Respect `robots.txt`.** The surface expander already does; do not bypass it.
3. **Do not defeat anti-bot protections.** `use_stealth=False` and `solve_cloudflare=False`
   are off by default. If a page challenges, park it for a human; do not force it.
4. **Never spend a slot on a weak page.** `privacy-policy`, `login`, `register`, `/lang/id`
   score high automatically (the footer carries gambling keywords) but a human reviewer
   rejects them. The quality gate exists for this; do not bypass it.
5. **Validate immediately before sending.** The submission rules are hard limits, not
   tuning knobs. Re-run `validate_batch` on the final payload.

## Two commands that cover most requests

```powershell
# Find and verify more sites (grows the vault, runs indefinitely)
# Measured: ~264 submit-ready entries per minute, ~15,800 per hour
.\.venv\Scripts\python.exe -m r303 continuous

# Produce a submission-ready batch: domain-root entries first, max 1 per host
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1
```

`dayh` is the **canonical submission path** (it drains the queue into posts of 20 and
enforces the 3 s gap). `export-batch` is for inspection only (it reserves a single batch).
`dayh` is **dry-run by default** and writes paste-ready files under
`data/exports/autosubmit_queue/`. It only POSTs when a form contract and session cookie are
present in `.env` *and* `--live` is passed.

## Reporting results

When summarising for the user, report the funnel, not just the headline:

- `total` rows, `status='VERIFIED'` count, and how many are unbatched
- how many are **domain-root** vs **path** entries (path entries are weaker evidence)
- tier A/B/C split if the question is about submission quality
- anything that failed or timed out, rather than implying it worked

Never claim a submission succeeded without a positive marker from the form. `dayh`
already requires one; do not relax that.
