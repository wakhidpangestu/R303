# Measured Throughput, Latency, and Known Limits

Every benchmark below was measured on a single desktop/laptop workstation against live
infrastructure. Absolute vault counts grow continuously while the pipeline runs, so rely on
the **rates, ratios, and latency profiles**, and re-query the local DB before quoting live totals.

## Discovery & Pipeline Throughput

| Stage / Metric | Measured Result |
|---|---|
| `continuous` aggregate verified growth (saturated host pool) | **~15,800 verified entries/hour** (~264/min) |
| `dnsx` batch 2,400, 300 threads, `retry 1` | `14,365` domains tested/min; **26%** resolve |
| `dnsx` same with `retry 2` | `8,706`/min (+5% resolves at +65% time cost; not used) |
| HTTP probe concurrency 300, 8s timeout | **~53 hosts/sec**; **47%** live rate among resolved hosts |
| `path_surface` yield per expanded live host | **~25 distinct pages** average (max observed `2,269`) |
| `path_surface` throughput (concurrency 14) | **~0.86 hosts/sec** |
| Zero-yield hosts in `path_surface` | `10` of `18` sampled hosts (recorded in `surface_attempts` to prevent re-crawl) |
| TrustPositif Komdigi seed corpus | `1,888,914` adjudicated domains (~33 MB) |

## Evidence Quality & Composition Ratios

| Metric | Measured Result |
|---|---|
| Domain-root vs path-level split in mature vault | **~13-15% root / ~85-87% path** |
| Tier C boilerplate automatically filtered out | **~19.9%** of raw discovered paths |
| Path entries still returning HTTP 200 on re-check | **99.6%** |
| Title-distinctness survival across 14 highest-volume hosts | **78.6%** (`66` distinct titles across `84` paths; best `100%`, worst single-shell host `17%`) |
| URL normalization adversarial suite | **35/35** cases accurate (path case-sensitive; backslashes, IPs, ports, userinfo, >300 chars rejected) |

## Workbench API Latency

| Endpoint | Latency | Notes |
|---|---|---|
| `GET /api/stats` (cold) | `1.6-2.0 s` | Full aggregation |
| `GET /api/stats` (warm, 10s TTL) | **`2-3 ms`** | Cached |
| `GET /api/stats/live` | `~40 ms` | Lightweight SQLite counters (`_cheap_stats`) |
| `GET /api/graph` | `2.4-3.1 s` | Capped at 360 nodes (~477 KB) for 60fps Three.js |
| `GET /api/clusters` | `2.6-2.9 s` | Top 24 favicon + top 24 root clusters + engine signatures |
| `GET /api/export/csv` | Streaming | Chunked 5,000 rows/yield, no 5,000-row cap |

## Automated Test Suite

Run with `.\.venv\Scripts\python.exe -m pytest -q` (Windows) or `.venv/bin/python -m pytest -q` (POSIX):

**`44 passed, 0 failed, 0 warnings`**:
- `tests/test_core.py` (`22` tests): canonicalization, lexicon & anti-edu/news guards, 3-pass
  verification, 3D syndicate graph, persistence, and UI/autopilot contracts.
- `tests/test_validator.py` (`6` tests): weighted Indonesian locale classification, word
  boundaries, foreign-site rejection, and parked/retry states.
- `tests/test_audit_fixes.py` (`16` tests): strict production skill package validation, SSRF
  redirect blocking, Host/Origin/CSRF/WS security guards, `DEEPSEEK_BASE_URL` allowlist, CSV
  formula neutralization, backslash XSS escaping, prompt-injection defense,
  `promote_fully_observed` & `hard_reject` gating, Pass-1 transient retry handling,
  `.ac.id`/`.go.id` root allowlist protection, `PINJOL_ILEGAL` detection + OJK fintech
  allowlist, and cross-loop `pipeline.stop()`.

## Honest Known Limitations

1. **URLScan pagination (`search_after`)** is not yet implemented in `feed_harvester`, so each
   URLScan query reads page 1 only.
2. **`crt.sh` public JSON API** frequently exceeds short timeouts under heavy load; real-time
   CT discovery works best with a local `certstream-server-go` instance.
3. **Title coverage on older rows** may be incomplete until `scripts/backfill_titles.py` runs,
   limiting the title-distinctness ranker on backlogged hosts.
4. **Unicode IDN hosts** require punycode input (`xn--...`); raw non-ASCII hostnames are
   rejected by `canonicalize_url()`.
5. **Single-node SQLite ceiling:** SQLite WAL handles 100k-500k+ rows cleanly on one machine;
   multi-node national-scale deployments should migrate storage to PostgreSQL.
