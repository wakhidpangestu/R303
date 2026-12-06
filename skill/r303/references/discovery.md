# Discovery engines

Two engines actually move the needle. The rest are legacy.

## 1. `blocklist_discovery` — mine the national blocklist

`data/trustpositif_domains.txt` holds **1,888,914 domains** the Indonesian regulator
(Komdigi/TrustPositif) has already adjudicated as illegal gambling infrastructure.

Almost every public tool in this space uses such a list as a **deny/allow filter**. R303
uses it as a **pre-adjudicated seed corpus** and mines it differentially: only domains not
already in the vault, and only those still answering today.

```
random sample (differential)
  → dnsx -a -t 300 -retry 1     # mass resolve, whole batch in one process
  → HTTP probe conc 300, 8s     # only resolvers get a request
  → lexicon score               # is this page gambling content?
  → vault as VERIFIED
```

### Why random sampling, not head()

The file is 33 MB and alphabetically front-loaded with `0-*`, `00*` numeric cohorts. A naive
`head` only ever surfaces one operator cluster. `run_blocklist_discovery` picks with a seeded
`random.Random` and skips anything already known.

### Measured capacity

| Stage | Throughput |
|---|---|
| dnsx batch 2400, 300 threads | 14,365 domains tested/min, 26% resolve |
| HTTP probe, conc 300, 8s timeout | ~53 hosts/second |
| Live rate among resolved | 47% |

Wider concurrency than 300 does not help on a single machine. `retry 2` costs 65% more time
for 5% more resolutions — not worth it.

### Aggregators are excluded

`SKIP_ROOTS` drops shared-hosting roots (`pages.dev`, `blogspot.com`, `wordpress.com`,
shorteners). A `*.pages.dev` URL is still a valid submission target — it just is not the
*root* of a gambling operation. Note the subtlety: `trustpositif.is_blocked()` deliberately
skips root matching for `SHARED_CLOUD_ROOT_DOMAINS`, which is correct for scoring a
subdomain but means the root itself is never a blocklist hit.

## 2. `path_surface` — multiply one site into its real pages

The scoring rule keeps the **path**, case-sensitively. So `site.com` and
`site.com/amp.html` are two distinct entries. Public tools stop at the root domain; a single
portal can publish hundreds of genuine pages.

```
live host
  → GET / and robots.txt
  → collect same-site hrefs (published navigation only)
  → probe each path, keep HTTP 200
  → drop identical content (SHA-256 of normalised body)
  → score; classify tier
  → emit one row per distinct real page
```

### Hard rules baked into the engine

- **Never invent a path.** Every candidate comes from an `href` on the site.
- **Honour `robots.txt`** (`Disallow` rules for `*`).
- **Dedup by content hash**, so identical pages are not padding.
- **Cap at 250 paths per host** so one portal cannot monopolise the queue.
- **Record every attempt**, including zero-yield hosts, in `surface_attempts`. Without that
  record, single-page and parked hosts get re-crawled every cycle forever — measured 10 of
  18 sampled hosts yielded zero, which was burning most of the stage's throughput.

### Measured yield

**~25 distinct entries per live host**, max observed 2,269 paths on one portal.
Throughput ~0.86 hosts/second with concurrency 14.

### App-shell honesty

Single-page apps return HTTP 200 for any client route but render the same shell. A path that
only *appears* distinct is weaker evidence. The engine records whether the final URL still
matched the requested path:

- `own-document` → score 100
- `app-shell` → score 88, and flagged in `evidence_snippet`

## 3. Legacy engines (gap fillers, not primary)

| Engine | Reality |
|---|---|
| `feed_harvester` (URLScan) | **No pagination** (`search_after` never sent). Reads page 1 only. Best precision source (31%) but recall is 8× under-used. |
| `certstream_hunter` | 577 rows, 6.6% verified. Real-time but low precision. |
| `goldmine_pivots` | Bio-link hubs, cloud/AMP clones, syndicate clusters. Useful, moderate precision. |
| `gov_edu_hunter` | Defaced `.ac.id`/`.go.id`. High value per entry, low volume. |
| `mirror_expander` | subfinder/katana/dnsx pivots off confirmed judol seeds. |
| crt.sh paths | **Effectively dead**: 15–30s API called with 4.5–9s timeouts, then `except: pass`. |

## Vectors that were tested and rejected

Do not re-propose these without new evidence — each was measured and failed:

| Vector | Measured result |
|---|---|
| Nameserver reverse-clustering | 400 domains → 126 NS groups, only 4 held ≥3 domains |
| Certificate SAN siblings | 3 of 83 certs named another domain; rest were the site's own `*.domain` |
| Reverse-WHOIS registrant | 10/25 returned an email, all `abuse@` registrar contacts |
| Favicon mmh3 / kit fingerprint | 65 distinct hashes from 66 favicons; 50 distinct kits from 51 sites |

The reason is structural: Indonesian judol operators rotate infrastructure on cheap
throwaway registrations, so infrastructure pivots that work against a stable enterprise
estate find almost nothing here. The blocklist works precisely because it is *state
adjudication*, not an inference.

## Adding a new engine

1. Sample real data first and measure yield before writing the engine.
2. Emit rows through `db.upsert_candidates` with `http_status` set when the fetch proved it.
3. Record attempts even when the yield is zero, or the stage will starve.
4. Register it in `pipeline.py` only after you know its entries-per-second, and give the
   faster stage the larger share of the cycle.
