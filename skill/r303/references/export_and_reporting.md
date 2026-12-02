# Threat-Intelligence Export and Reporting

R303 stores every discovered and verified indicator in `data/r303.db` (SQLite WAL) and exposes
multiple production export paths for SOC teams, SIEM/SOAR ingestion, DNS RPZ blocklists, and
regulatory or CSIRT abuse reporting.

## 1. Streaming CSV Export (Full Vault or Filtered)

`GET /api/export/csv` streams the vault in 5,000-row chunks (`StreamingResponse`) so exporting
100,000+ rows stays low-memory and never hits an artificial 5,000-row cap.

| Query Param | Default | Meaning |
|---|---|---|
| `status` | all | Filter by status (`VERIFIED`, `CANDIDATE`, `REJECTED`, `DEAD`) |
| `category` | all | Filter by category (`JUDOL`, `DEFACEMENT_JUDOL`, `PHISHING_ID`, `PINJOL_ILEGAL`) |
| `limit` | `0` (all) | `0` exports every matching row; set `> 0` to cap row count |

```powershell
# Windows (PowerShell): export all VERIFIED indicators to CSV
Invoke-WebRequest "http://127.0.0.1:8787/api/export/csv?status=VERIFIED" -OutFile "verified_iocs.csv"

# Export only illegal online lenders (PINJOL_ILEGAL)
Invoke-WebRequest "http://127.0.0.1:8787/api/export/csv?status=VERIFIED&category=PINJOL_ILEGAL" -OutFile "pinjol_iocs.csv"
```

```bash
# macOS / Linux
curl -fsSL "http://127.0.0.1:8787/api/export/csv?status=VERIFIED" -o verified_iocs.csv
```

**CSV Formula Safety:** Every string field is passed through `_csv_safe()` in
`r303/dashboard.py`, neutralizing leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters with a
leading apostrophe so exported spreadsheets cannot trigger Excel/Calc formula injection.

## 2. JSON & Forensic Markdown Reports

- **JSON export:** `GET /api/export/json` downloads structured JSON rows with verification
  metadata (`verify_grade`, `verify_passes`, `http_status`, `content_hash`, `favicon_hash`,
  `trustpositif_blocked`, `evidence_snippet`).
- **Forensic Markdown report (CLI or HTTP):**

```powershell
# CLI (works offline without running the dashboard)
.\.venv\Scripts\python.exe -m r303 writeup-report --out data/threat_report.md

# Or over HTTP when dashboard is running
Invoke-WebRequest "http://127.0.0.1:8787/api/export/writeup" -OutFile "threat_report.md"
```

## 3. Direct SQLite Queries for SIEM, DNS RPZ, and Takedown Feeds

Because `data/r303.db` runs in WAL mode with `busy_timeout=30000`, downstream tools can read
high-confidence indicators concurrently without stopping the discovery pipeline.

### Extract high-confidence root domains (suitable for DNS RPZ / firewall blocklists)

Never feed shared cloud/bio-link platforms or compromised `.go.id`/`.ac.id` roots into a
domain-wide DNS blocklist. Filter to non-defacement root entries with 3-pass lock:

```powershell
# Windows (PowerShell)
.\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('data/r303.db'); rows=c.execute(\"SELECT DISTINCT host FROM urls WHERE status='VERIFIED' AND verify_grade='BOUNTY_LOCKED_3X' AND category IN ('JUDOL','PHISHING_ID','PINJOL_ILEGAL') AND (path='' OR path='/') ORDER BY host\").fetchall(); open('data/exports/rpz_domains.txt','w',encoding='utf-8').write('\n'.join(r[0] for r in rows)+'\n'); print(len(rows), 'domains exported')"
```

```bash
# macOS / Linux
.venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/r303.db'); rows=c.execute(\"SELECT DISTINCT host FROM urls WHERE status='VERIFIED' AND verify_grade='BOUNTY_LOCKED_3X' AND category IN ('JUDOL','PHISHING_ID','PINJOL_ILEGAL') AND (path='' OR path='/') ORDER BY host\").fetchall(); open('data/exports/rpz_domains.txt','w',encoding='utf-8').write('\n'.join(r[0] for r in rows)+'\n'); print(len(rows), 'domains exported')"
```

### Extract per-URL institutional defacement alerts (for CSIRT / domain owners)

```powershell
.\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('data/r303.db'); rows=c.execute(\"SELECT canonical_key, http_status, title FROM urls WHERE status='VERIFIED' AND category='DEFACEMENT_JUDOL' ORDER BY root_domain, canonical_key\").fetchall(); print(len(rows), 'defacement URLs'); print('\n'.join(f'https://{r[0]} | HTTP {r[1]} | {r[2]}' for r in rows[:20]))"
```

## 4. URL Canonicalization & Deduplication Contract (`r303/normalize.py`)

Every row's primary key is `canonical_key`, produced by `canonicalize_url()`:

- **Dropped:** scheme (`http://`/`https://`), leading `www.`, domain case, query string,
  URL fragment, and trailing slash.
- **Preserved:** subdomain and case-sensitive path (`site.com/a` and `site.com/b` are stored
  as separate IOCs; `mirror-a.xyz` and `mirror-b.info` remain distinct even with identical HTML).
- **Rejected at ingest:** non-http(s) schemes, ports, userinfo (`user:pass@`), literal IPs,
  `localhost`/`.local`, backslashes `\`, and URLs longer than 300 characters.

## 5. Quality Verification Before Sharing Feeds

Before distributing an external blocklist or regulatory feed:

1. Require `status = 'VERIFIED'` and `verify_grade = 'BOUNTY_LOCKED_3X'` for automated feeds.
2. Run `scripts/queue_mix.py` to inspect domain-root vs path split and title coverage.
3. Run `scripts/backfill_titles.py` if title coverage is low, so single-page SPA shells can
   be distinguished from multi-page portals.
4. Keep `DEFACEMENT_JUDOL` URLs in a **per-URL CSIRT takedown feed**, separate from
   domain-level DNS RPZ feeds, so legitimate university and government domains stay online.
