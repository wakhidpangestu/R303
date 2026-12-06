# Measured numbers and hard limits

Every figure here was measured on a single Windows machine against live infrastructure.
Re-measure before quoting them for a new environment — network conditions move.

## Vault funnel

| Stage | Count (representative run) |
|---|---|
| rows in vault | ~35,000 |
| `status='VERIFIED'` | ~29,000 |
| unbatched and ready to submit | ~28,500 |
| domain-root entries | **~14%** |
| path entries | **~86%** |
| tier A (deep content) | ~14,000 |
| tier B (level-1 / app-shell) | ~15,000 |
| tier C (weak, never sent) | a few dozen |

The ratio is the important part: **most of the queue is path-level evidence**, which is
legally valid but weaker than a bare domain. `--root-first` exists because of this.

## Discovery throughput

| Stage | Measured |
|---|---|
| dnsx, batch 2400, 300 threads, retry 1 | 14,365 domains tested/min; **26%** resolve |
| dnsx, batch 2400, 300 threads, retry 2 | 8,706/min — slower for +5% resolutions, not worth it |
| HTTP probe, concurrency 300, timeout 8 s | **~53 hosts/second** |
| HTTP probe, concurrency 100, timeout 10 s | 32 hosts/second |
| Live rate among resolved blocklist hosts | **47%** |
| Blocklist size | 1,888,914 domain adjudikasi Komdigi |

Ceiling estimate from these rates: roughly 500,000+ live adjudicated domains exist. Reaching
them is a matter of run time, not of discovery method.

## Page expansion (the multiplier)

| Metric | Measured |
|---|---|
| entries per expanded host | **~25** average |
| maximum paths on one portal | 2,269 |
| expansion throughput | ~0.86 hosts/second at concurrency 14 |
| zero-yield hosts | 10 of 18 sampled — these must be recorded or they starve the stage |

## Quality

| Check | Result |
|---|---|
| path entries still live at HTTP 200 | 99.6% |
| path entries carrying gambling evidence | 99.6% |
| tier C in the queue | 0 (gate prevents it) |
| duplicate recorded forms in queue | 0 |
| rule violations in queue | 0 |

### Reviewer-verisimilitude (title-distinctness test)

Across the 14 highest-volume hosts, 84 sampled paths produced 66 distinct page titles:
**78.6% survival rate**. Worst hosts drop to **17%** (6 entries, 1 title). Best hosts are
100% (`slotamia.org`: 188 entries, 188 distinct titles).

Interpretation: path entries mostly do read as separate pages, but a concentrated minority
are one page wearing many URLs. Spend domain-root claims first.

## Normalisation correctness

Adversarial test set of 35 cases — path case sensitivity, trailing slash, query, fragment,
punycode, port, userinfo, IPv4/IPv6, localhost, >300 chars, scheme-relative, uppercase
scheme, trailing dot, embedded whitespace: **35/35 correct**.

Known edge bugs (documented, not fixed):

- `normalize.py` strips a trailing `;` or `,` from the whole URL, so `site.com/a;` and
  `site.com/a,` collapse to the same key. No current rows affected.
- Zero-width characters are stripped inside the path as well as the host, which can collapse
  a distinct recorded form.
- Unicode IDN hosts are rejected while their punycode form is accepted.

## Performance

| Endpoint | Latency |
|---|---|
| `/api/stats` cold | 1,620–2,006 ms |
| `/api/stats` warm (10 s TTL) | **2–3 ms** |
| `/api/stats/live` | ~40 ms |
| `/api/graph` | 2,453–3,174 ms, ~477 KB |
| `/api/clusters` | 2,614–2,895 ms |
| `/api/urls?limit=50` | 228 KB (carries full evidence JSON per row) |

## Rules that are not negotiable

| Rule | Value |
|---|---|
| max links per post | **20** |
| minimum gap between posts | **3.0 s** |
| max characters per link | **300** |
| note length / applicability | 140 chars, single-link posts only |
| scheme | http or https only |
| port / userinfo / IP / localhost | rejected |
| dedup: path | **kept, case-sensitive** |
| dedup: dropped | scheme, `www.`, domain case, query, fragment, trailing slash |

## Submission capacity arithmetic

24 hours ÷ 3 s = 28,800 posts → × 20 links = **576,000 links maximum per day**.

That is far above any realistic vault size here, so submission is never the bottleneck. The
constraint is how many verified, defensible entries exist, and how early you record them
(the first recorded entry holds a duplicated link).

## Testing

`pytest -q` → **22 passed**. Coverage includes:

- `violated_rules` / `validate_batch` never raise on adversarial input
- payload restoration across a simulated restart (no link leak)
- `stop()` releases parked/manual/failed payloads back to the pool
- a 200 response containing "Duplicate" is treated as failure + release, not success
- the 3 s gap survives a restart
- verifier does not grade 403/None as terminal

## Honest gaps

1. `dayh --live` has never been run against the real submission form.
2. URLScan pagination (`search_after`) is unimplemented in the legacy harvester, so that
   source is under-read by roughly 8×.
3. crt.sh paths are effectively dead at current timeouts.
4. Four non-commodity pivots (NS clustering, cert SAN, reverse-WHOIS, favicon) were measured
   and rejected — see `discovery.md`.
