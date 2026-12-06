# Verification and the evidence-quality gate

## Status lifecycle

```
CANDIDATE ──verify──> VERIFIED ──submit──> SUBMITTED
    │                    │
    │                    └──duplicate on form──> CLAIMED_OTHER  (never retried)
    ├──404/410──> DEAD
    └──transient (403/429/5xx/None)──> stays CANDIDATE with a retry counter
```

`REJECTED` is reserved for a definitive verdict on a body that was actually fetched.

## Grades

| Grade | Meaning |
|---|---|
| `UNVERIFIED` | not yet probed |
| `PASS_1_HTTP` | one successful fetch, title-only evidence |
| `PASS_2_CONSISTENT` | two passes agreed |
| `BOUNTY_LOCKED_3X` | submit-grade: stable across passes with content evidence |
| `FLAKY_TRANSIENT` | intermittently reachable; retried, never terminal |

## The four failure modes that used to destroy rows

These were real bugs, fixed; do not reintroduce them.

### 1. Transient errors graded terminal
403, 429, 5xx and `http_status=None` were written as `DEAD`/`REJECTED`. Measured: 122 of
204 DEAD rows had `http_status IS NULL`, i.e. no evidence at all. Re-probing 194
"unreachable" rows found **25.8% live again**, 10 with strong judol content.

**Rule:** only a definitive 404/410, or a `SAFE` verdict on a body you actually fetched,
may be terminal. Everything else stays `CANDIDATE` with an incremented retry counter
(`MAX_VERIFY_RETRIES = 4`, then `FLAKY_TRANSIENT`).

### 2. `verify_passes` was a label, not a count
The locked path hardcoded `3`. A re-verify could keep `BOUNTY_LOCKED_3X` on single-pass
evidence, and `include_verified=True` could *downgrade* a locked row.

**Rule:** write the real pass count; never downgrade an existing `BOUNTY_LOCKED_3X`.

### 3. Cloudflare-blocked pages judged as false positives
A 403 fell through to `score_page` with an empty body → score 0 → `REJECTED/SAFE`. That
discarded live gambling sites that sit behind a challenge.

**Rule:** a challenge page is a retry, not a rejection.

### 4. Rows stuck forever behind a score gate
`list_for_multipass_lock` required `heuristic_score >= 35`, but several engines clamped
scores to 30–34. Result: 888 candidates permanently invisible to the only path that
produced locked entries.

**Rule:** if a gate filters rows, audit how many rows it permanently excludes and report it.

## The quality gate (`r303/quality.py`)

Automatic lexicon scoring cannot distinguish a gambling content page from the same site's
privacy policy, because a judol footer carries "slot / togel / deposit" on **every** page.

`classify_path` grades each recorded path:

| Tier | Meaning | Examples |
|---|---|---|
| **A** | deep content page with a product signal | `/game/slot/joker`, `/category/188bet-slot` |
| **B** | named level-1 page, or app-shell route | `/promotion`, `/sportsbook` |
| **C** | weak — **never submitted** | `/privacy-policy`, `/terms`, `/login`, `/register`, `/forgot/password`, `/lang/id`, `/index.php`, `/contact-us` |

Measured: **19.9%** of automatically collected entries are tier C.

### Distinctness gate

Beyond tier, rows whose `<title>` duplicates another row **on the same host** rank below
title-distinct rows, because a reviewer opening them sees the same page.

Measured examples:

- `slotamia.org` — 188 entries, **188 distinct titles** (genuinely many pages → fine)
- `vpnslotfafa88.fun` — 84 entries, **1 distinct title** (one page under many route names)
- `goodchefrestaurant.com`, `pomegranatecenter.org` — 6 entries, all identical titles

A host whose every entry shares one title is limited to **1 entry per post**.

### Simulation result

Testing the strictest reviewer heuristic (page title) against the 14 highest-volume hosts:

| Host | Entries tested | Distinct titles | Survival |
|---|---|---|---|
| slotamia.org | 6 | 6 | 100% |
| a-zhomeinspections.com | 6 | 6 | 100% |
| 3prizetotoa.site | 6 | 2 | 33% |
| goodchefrestaurant.com | 6 | 1 | 17% |
| **overall** | **84** | **66** | **78.6%** |

So ~79 of every 100 path entries look like different pages to a careful reviewer, and a
concentrated minority look like one page wearing many URLs. This is why `--root-first`
exists: domain-root entries are unambiguous.

## Backfilling titles

`<title>` is what makes the distinctness gate work, and older rows predate it being stored.

```powershell
.\.venv\Scripts\python.exe scripts\backfill_titles.py --limit 1200 --concurrency 50
```

Report at the end lists hosts where every entry shares one title. Treat those as one site.

## AI verifier

Optional and offline-safe. With no `.env` key, `settings.has_ai` is false and
`classify_borderline` returns `None` — it degrades gracefully rather than crashing. Used
only for borderline scores; it never alone satisfies a hard proof requirement.
