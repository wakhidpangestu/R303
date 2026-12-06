# Measured numbers and hard limits

Every figure was measured on a single Windows machine against live infrastructure.
**Counts drift constantly** because the pipeline writes while you read this, so treat
absolute counts as a snapshot and trust the ratios and rates. Re-measure before quoting.

## Vault funnel

Snapshot **2026-12-01 10:05** (machine left running):

| Metric | Value |
|---|---|
| rows in vault | 46,835 |
| `status='VERIFIED'` | 39,302 |
| unbatched and ready to submit | 38,862 |
| domain-root entries | **13.6%** of ready |
| path entries | **86.4%** of ready |
| rows carrying a `<title>` | **47%** of ready |

The two ratios are the ones that matter:

- **~14% root / ~86% path** — most of the queue is path-level evidence. Legally valid, but
  weaker than a bare domain, which is why `--root-first` exists.
- **only ~47% of rows have a title** — so the distinctness gate can rank slightly less than
  half the queue. Run `backfill_titles.py` before a submission run.

## Aggregate growth rate

The number an operator actually wants:

| Measurement | Result |
|---|---|
| `continuous` growth, 5-minute sample | **+15,844 submit-ready entries/hour** |
| same, per minute | **~264 ready entries/minute** |
| rows added (all statuses) | +17,943/hour |
| early-run growth | faster (empty queue); settles as the live-host pool drains |

This is much lower than the theoretical discovery ceiling below, because page expansion is
the binding constraint once the host pool is large: ~0.86 hosts/second × ~25 entries/host.

## Discovery throughput (per stage)

| Stage | Measured |
|---|---|
| dnsx, batch 2400, 300 threads, retry 1 | 14,365 domains tested/min; **26%** resolve |
| dnsx, same with retry 2 | 8,706/min — slower for +5% resolutions, not worth it |
| HTTP probe, concurrency 300, timeout 8 s | **~53 hosts/second** |
| HTTP probe, concurrency 100, timeout 10 s | 32 hosts/second |
| Live rate among resolved blocklist hosts | **47%** |
| Blocklist size | 1,888,914 adjudicated Komgi domains |

## Page expansion (the scoring multiplier)

| Metric | Measured |
|---|---|
| entries per expanded host | **~25** average |
| maximum paths on one portal | 2,269 |
| expansion throughput | ~0.86 hosts/second at concurrency 14 |
| zero-yield hosts | 10 of 18 sampled — must be recorded or the stage starves |

## Quality

| Check | Result |
|---|---|
| path entries still live at HTTP 200 | 99.6% |
| path entries carrying gambling evidence | 99.6% |
| tier C in the queue | 0 (gate prevents it) |
| duplicate recorded forms | 0 |
| rule violations | 0 |

### Reviewer-verisimilitude (title-distinctness test)

Across the 14 highest-volume hosts, 84 sampled paths produced 66 distinct page titles:
**78.6% survival**. Worst hosts **17%** (6 entries, 1 title); best **100%**
(`slotamia.org`: 188 entries, 188 titles).

Path entries mostly do read as separate pages, but a concentrated minority are one page
wearing many URLs. Spend domain-root claims first.

## Normalisation correctness

Adversarial set of 35 cases — path case sensitivity, trailing slash, query, fragment,
punycode, port, userinfo, IPv4/IPv6, localhost, >300 chars, scheme-relative, uppercase
scheme, trailing dot, embedded whitespace: **35/35 correct**.

Known edge bugs (documented, not fixed):

- a trailing `;` or `,` is stripped from the whole URL, so `site.com/a;` and `site.com/a,`
  collapse to one key (no current rows affected)
- zero-width characters are stripped inside the path as well as the host
- Unicode IDN hosts are rejected while their punycode form is accepted

## Performance

| Endpoint | Latency |
|---|---|
| `/api/stats` cold | 1,620–2,006 ms |
| `/api/stats` warm (10 s TTL) | **2–3 ms** |
| `/api/stats/live` | ~40 ms |
| `/api/graph` | 2,453–3,174 ms, ~477 KB |
| `/api/clusters` | 2,614–2,895 ms |

## Rules that are not negotiable

| Rule | Value |
|---|---|
| max links per post | **20** |
| minimum gap between posts | **3.0 s** |
| max characters per link | **300** |
| note | 140 chars, single-link posts only |
| scheme | http or https only |
| port / userinfo / IP / localhost | rejected |
| dedup: path | **kept, case-sensitive** |
| dedup: dropped | scheme, `www.`, domain case, query, fragment, trailing slash |

## Submission capacity arithmetic

24 h ÷ 3 s = 28,800 posts → × 20 links = **576,000 links maximum per day**.

Far above any realistic vault here, so submission is never the bottleneck. The constraints
are: how many verified, defensible entries exist, and how early you record them (the first
recorded entry holds a duplicated link).

## Testing

`pytest -q` → **22 passed**. Covers:

- `violated_rules` / `validate_batch` never raise on adversarial input
- payload restoration across a simulated restart (no link leak)
- `stop()` releases parked/manual/failed payloads back to the pool
- a 200 response containing "Duplicate" is treated as failure + release, not success
- the 3 s gap survives a restart
- verifier does not grade 403/None as terminal

## Honest gaps

1. `dayh --live` has **never** been run against the real submission form.
2. URLScan pagination (`search_after`) is unimplemented; that source is under-read ~8×.
3. crt.sh paths are effectively dead at current timeouts.
4. Four non-commodity pivots were measured and rejected — see `discovery.md`.
5. Only ~47% of the queue has a title, so the distinctness gate is blind for the rest.
