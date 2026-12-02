# Discovery Engines

R303 runs three concurrent discovery stages in its continuous pipeline (`r303/pipeline.py`),
backed by additional targeted OSINT harvesters for deep investigations. All discovery paths
support four Indonesian illegal-web categories: `JUDOL`, `DEFACEMENT_JUDOL`, `PHISHING_ID`,
and `PINJOL_ILEGAL`.

## 1. `blocklist_discovery` (differential corpus mining)

`data/trustpositif_domains.txt` holds **1,888,914 domains** previously adjudicated by the
Indonesian regulator (Komdigi / TrustPositif). Instead of treating this list purely as a
static deny filter, R303 uses it as a pre-adjudicated seed corpus and mines it differentially:
skipping domains already in the vault and keeping only domains still answering live today.

```text
cached blocklist in memory (keyed by path, mtime, size)
  -> seeded random differential sample (strips www. and inline # comments)
  -> dnsx -a -t 300 -retry 1             # batch DNS resolution
  -> safe_async_get (verify=True, conc 300, 8s, SSRF-guarded)
  -> lexicon.score_page (JUDOL / DEFACEMENT_JUDOL / PHISHING_ID / PINJOL_ILEGAL)
  -> vault as VERIFIED
```

### Design notes
- **Random sampling over head():** The 33 MB file is alphabetically front-loaded with numeric
  operator cohorts (`0-*`, `00*`). Seeded random sampling surfaces diverse syndicates.
- **In-memory cache:** `_BLOCKLIST_CACHE` caches parsed domains keyed by `(path, mtime, size)`
  so continuous cycles do not re-read 1.89M lines from disk repeatedly.
- **Shared-host exclusions:** `SKIP_ROOTS` excludes generic shared hosting and shortener roots
  (`pages.dev`, `blogspot.com`, `wordpress.com`, `heylink.me`, etc.). Tenant subdomains or
  specific paths are discovered separately without marking the parent platform itself malicious.
- **Public suffix accuracy:** Registrable domain extraction uses offline `tldextract` so
  multi-level Indonesian TLDs (`.co.id`, `.ac.id`, `.go.id`) are never mis-grouped.

### Measured capacity
- `dnsx` batch 2,400 at 300 threads (`retry 1`): ~14,365 domains tested/min, **~26%** resolve.
- HTTP probe concurrency 300 (8s timeout): **~53 hosts/sec**, **~47%** of resolved hosts live.

## 2. `path_surface` (on-site URL expansion)

Many illegal portals publish dozens of distinct functional pages under a single live domain
(e.g., `/game/slot/...`, `/rtp`, `/daftar`, `/ajukan`), and compromised `.go.id`/`.ac.id`
hosts hide defacement subpaths beneath clean root homepages.

```text
live host (not yet in surface_attempts)
  -> safe_async_get / and /robots.txt (verify=True, follow_redirects=False, SSRF-guarded)
  -> score root page ONLY if host is NOT allowlisted (protects .go.id/.ac.id/banks/OJK)
  -> extract published same-site hrefs honoring robots.txt Disallow rules
  -> probe each path, keep HTTP 200, require same-site final URL for own-document
  -> deduplicate identical bodies via SHA-256 content hash
  -> score_page across all 4 categories; cap at 250 paths per host
  -> record host in surface_attempts even on zero yield (prevents re-crawl starvation)
```

### Hard safeguards
- **Never invents paths:** Only probes `href` links actually published by the site.
- **Allowlist root guard:** Even when a compromised `.go.id` or `.ac.id` host has live
  defacement subpaths, its root homepage is never promoted to `VERIFIED`.
- **Cross-domain redirect check:** A path that redirects to another domain is never marked
  `own-document` (`served=True`).
- **App-shell transparency:** SPA routes returning HTTP 200 with a shared shell are scored
  lower (`88` vs `100`) and tagged `[surface-path ... app-shell]` in `evidence_snippet`.

## 3. `feeds_multi` (`feed_harvester` in continuous pipeline)

Runs a lightweight concurrent multi-category sweep (`fast_mode=True`) during every continuous
pipeline cycle to keep `PHISHING_ID`, `PINJOL_ILEGAL`, and fresh non-blocklist `JUDOL`
flowing into the vault:

- **URLScan queries:** Indonesian gambling keywords, banking/e-wallet/gov phishing (`brimo`,
  `dana kaget`, `klikbca`, `livin mandiri`, `e-tilang`), and illegal lenders (`pinjaman online`,
  `pinjol`, `dana kilat`, `cair cepat`, `tanpa bi checking`).
- **Public threat feeds:** OpenPhish, URLhaus, and Phishing.Database filtered with Indonesian
  keyword signals and cross-feed deduplication (`seen` set).
- **Certificate Transparency (`crt.sh`):** Patterns including `%pinjol%`, `%danakilat%`,
  `%pinjamanonline%`, `%caircepat%`, `%brimo%`, `%danakaget%`, `%slotgacor%`.

## 4. Targeted OSINT Harvesters (on-demand CLI / Autopilot)

| Engine | Focus | Operational Notes |
|---|---|---|
| `certstream_hunter` | Real-time SSL/TLS cert stream + `crt.sh` fallback | Bounded FIFO memory (`50,000` cap) + exponential-backoff WebSocket reconnect in continuous mode (`--minutes 0`) |
| `gov_edu_hunter` | Defaced `.go.id`, `.ac.id`, `.sch.id`, `.desa.id`, `.or.id` | High-value institutional defacement alerts; root domains strictly protected |
| `goldmine_pivots` | Bio-link hubs, cloud/AMP clones, outbound link extraction | Refuses outbound extraction from `SAFE`, parked, or allowlisted pages |
| `mirror_expander` | `subfinder`, `katana`, and `dnsx` permutations | Expands known verified seeds into sibling mirror domains |

## Pivots tested and rejected as primary sources

Do not re-propose these as primary discovery engines without new empirical evidence:

| Pivot | Measured Result | Why Rejected |
|---|---|---|
| Nameserver reverse-clustering | 400 domains -> 126 NS groups, only 4 held >=3 domains | Shared registrar/Cloudflare NS dominates |
| Certificate SAN siblings | 3 of 83 certs listed another domain | Mostly self-wildcards (`*.domain`) |
| Reverse-WHOIS registrant | 10/25 returned emails, all registrar `abuse@` | Privacy proxies hide operators |
| Favicon `mmh3` / kit fingerprint | 65 unique hashes from 66 favicons | Useful as secondary 3D cluster signal, not high-yield discovery |

## Adding a new discovery engine

1. Measure yield on a real sample before wiring it into `r303/pipeline.py`.
2. Route all outbound HTTP requests through `r303/ssrf.py` (`verify=True`, `follow_redirects=False`).
3. Upsert through `db.upsert_candidates` with accurate `category` and `http_status`.
4. Always record zero-yield attempts so continuous cycles cannot starve on dead inputs.
