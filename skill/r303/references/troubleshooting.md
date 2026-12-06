# Diagnosing a stalled or wrong pipeline

## The one symptom that matters

```
found=N (>0), inserted=0
```

A stage that reports findings but inserts nothing is **re-finding rows it already has**. It
is a selector bug, not an empty corpus. (The earlier contradictory wording in this file was
wrong: exhaustion shows up as `found=0`, not `found>0, inserted=0`.)

### Where to look, per stage

**`path_surface`** — is it re-crawling hosts it already expanded?

```py
# hosts already crawled (including zero-yield ones) vs hosts still eligible
python - <<'PY'
import sqlite3
c = sqlite3.connect("data/r303.db")
print("crawled     :", c.execute("select count(*) from surface_attempts").fetchone()[0])
print("live hosts  :", c.execute(
  "select count(distinct host) from urls where http_status=200 and host<>''").fetchone()[0])
PY
```

If `crawled` stops rising while the stage runs, `mark_host_crawled()` is not being called —
that was the historical bug: zero-yield hosts were never recorded and got re-crawled forever
(measured: 10 of 18 sampled hosts yield zero).

**`blocklist`** — is it sampling only domains already in the vault?

```py
python - <<'PY'
import sqlite3
c = sqlite3.connect("data/r303.db")
print(c.execute("select count(*) from urls where source='blocklist_live'").fetchone()[0])
PY
```

If the number does not move across rounds, the differential filter is returning hits that
already exist — check that `known_canonical_keys()` is consulted and that the blocklist file
is actually being read (it is ~32 MB; a truncated cache returns nothing).

## Exhaustion versus a bug

| Observation | Meaning |
|---|---|
| `found=0`, stage returns quickly | pool exhausted — expected, not a bug |
| `found>0`, `inserted=0` | selector bug — rows already present |
| stage never returns | unbounded inner loop; a cycle that never finishes also stalls promotion and batch restock |
| `inserted` rises but `ready` does not | rows are going somewhere other than `VERIFIED` — check `promote_fully_observed` and the tier gate |

## Per-stage counters over HTTP

There is no `/api/runs` endpoint. Pipeline stage counters (runs, found, inserted, last
error, last duration) are exposed here:

```powershell
Invoke-WebRequest http://127.0.0.1:8787/api/pipeline/status | Select-Object -ExpandProperty Content
```

```json
{"running":true,"cycle":7,"vault_total":46160,"submit_ready":38270,
 "stages":{"blocklist":{"runs":12,"found":2100,"inserted":2050,"last_error":""},
           "path_surface":{"runs":50,"found":14579,"inserted":13333,"last_error":""}}}
```

`last_error` non-empty is the fastest signal that a stage is failing rather than idle.
A non-zero `last_seconds` with a flat `inserted` across cycles is the "re-finding known
rows" signature.

`scripts/status.py` gives the same view in a readable form, plus the supervisor log tail.

## The historical bug list

These were real failures. If a symptom recurs, check whether one of these regressed.

| Bug | Symptom | Cause |
|---|---|---|
| Zero-yield hosts never recorded | stage reports ~370 finds, 0 inserts | `surface_attempts` row written only on success |
| Ordering on `rows_on_host ASC` | same few hosts re-selected forever | seed row count never changes after expansion |
| Unbounded `_expand` loop | cycle never completes; promotion/restock never run | inner `while` with no round cap |
| Stats refreshed only at cycle end | dashboard shows 0 while pipeline works | `get_stats()` (1.9 s) called once per cycle |
| Stage cap too low | 888 candidates permanently unverifiable | `heuristic_score >= 35` gate vs engines clamping to 30–34 |
| Title missing | distinctness gate ranks a minority of rows | `upsert_candidates` did not store `title` |

## Title coverage — a live caveat

The distinctness gate can only rank rows that have a `<title>`. Rows written before titles
were stored, and rows whose fetch failed, have none. Coverage was about **46% of the queue**
at last measurement, so the gate is blind for the rest.

Before any submission run:

```powershell
.\.venv\Scripts\python.exe scripts\backfill_titles.py --limit 1200 --concurrency 50
```

It reports hosts where every entry shares one title; treat those as a single site.

## Confirming the fix worked

```powershell
# ready count should rise
python - <<'PY'
import sqlite3, time
c = sqlite3.connect("data/r303.db")
def ready(): return c.execute(
    "select count(*) from urls where status='VERIFIED' and batch_id is null").fetchone()[0]
a = ready(); time.sleep(120); b = ready()
print(f"ready {a:,} -> {b:,}  (+{b-a} in 2 min)")
PY
```

A healthy pipeline adds on the order of **250–270 ready entries per minute** when fed a live
host pool.
