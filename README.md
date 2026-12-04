# R303 // Indonesian Illegal-Web Threat-Intel Radar & Hackathon 303 Suite

**R** = radar. **303** = Indonesian illegal online gambling (`judol`), illegal lending (`pinjol_ilegal`), and localized phishing (`phishing_id`) intelligence.

R303 combines a **production differential threat-intel pipeline** (mining 1.89M TrustPositif domains, passive `path_surface` discovery, 3-pass `BOUNTY_LOCKED_3X` verification, and a 3D Three.js Carbon workbench) with a **100% passive Hackathon 303 OSINT, 2-pass PDF Dossier, and Legal Multi-Rail Abuse Takedown suite** (`r303 h303`).

---

## 1. Strict 100% Passive OSINT Compliance & Safety Architecture

- **Read-Only Passive Collection Only:** Every collector uses `GET` / `HEAD` public requests, public DNS/RDAP, Certificate Transparency (`crt.sh`), and public web archives (`urlscan.io`, Wayback). Zero active pentesting, zero exploitation, zero brute-force path guessing, zero DDoS, zero `DEEP_WRITE`, and zero DOM tampering.
- **Shared SSRF & DNS-Rebinding Guard (`r303/ssrf.py`):** Blocks loopback, RFC1918, link-local, metadata (`169.254.169.254`), and private IPv6 ranges before every request, with `follow_redirects=False` and per-hop validation.
- **Allowlist & Institutional Protection (`r303/lexicon.py`):** `SAFE_ROOT_DOMAINS`, `SHARED_PUBLIC_PLATFORMS`, `BIOLINK_HUB_DOMAINS`, and `SHORTENER_HOSTS` prevent false positives. `.go.id` / `.ac.id` institutional roots are never promoted to `VERIFIED` or `seed_domain`.
- **3-Pass Verification (`BOUNTY_LOCKED_3X`):** Requires >= 3 deterministic/AI verification passes before promotion, separating Tier A/B content pages from Tier C boilerplate (`/login`, `/privacy-policy`) and `hard_reject` parked/blocked domains.
- **Netra AI Hard-Lock (`r303/hackathon303/netra_client.py`):** Strictly pins `https://api.netra.sh/v1` with `deepseek/deepseek-v4.1-flash:uncensored`, bounded <= 28 RPM, HTML prompt-injection sanitization, randomized nonces, `temperature=0.0`, and raw-quote substring verification.
- **Local Dashboard Security (`r303/dashboard.py`):** Localhost-only bind (`127.0.0.1`), `Host`/`Origin`/`Sec-Fetch-Site` + CSRF token guards on mutating routes, XSS escaping, CSV formula-injection neutralization, and zero secret exposure.

---

## 2. Tech Stack & Passive OSINT Toolkit

- **Core Runtime:** Python 3.11+, FastAPI, Uvicorn, SQLite WAL (`data/r303.db`), Typer + Rich, `httpx`, `dnspython`, `beautifulsoup4`, `mmh3`, `Pillow`, `ReportLab`, `pypdf`, `Playwright`.
- **12 Passive Go OSINT Binaries (`GO_BIN_DIR`, default `~/go/bin`):**
  - Core Discovery: `subfinder`, `dnsx`, `pd-httpx`, `katana`, `gau`, `xurlfind3r`, `certstream-server-go`
  - Attribution & Visuals: `uncover`, `tlsx`, `cdncheck`, `asnmap`, `gowitness`
- **Python Passive Forensics Stack:** `urlscan-cli` / urlscan API, `waybackpy`, `abuse_whois`, `opencv-python-headless`, `pyqris`, `androguard`, `AnalyticsRelationships`.

---

## 3. Installation & `.env` Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
```

Optional Playwright browser install (for 1440x900 passive dossier screenshots):

```powershell
.\.venv\Scripts\python.exe -m playwright install chromium
```

Edit `.env` (never commit `.env` or real keys) using [`.env.example`](.env.example):
- Set `NETRA_API_KEY`, `H303_TEAM_NAME`, and `H303_CONTACT_EMAIL` for Hackathon 303 submissions.
- Optional passive OSINT keys: `URLSCAN_API_KEY`, `SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET`, `FOFA_EMAIL`, `FOFA_KEY`, `SECURITYTRAILS_API_KEY`, `VIRUSTOTAL_API_KEY`.

---

## 4. CLI Quickstart

### 4.1 Production Threat-Intel Commands (`r303`)

```powershell
# Start Dashboard (http://127.0.0.1:8787) + continuous discovery pipeline
.\.venv\Scripts\python.exe -m r303 serve

# Sync TrustPositif blocklist corpus and mine differentially
.\.venv\Scripts\python.exe -m r303 sync-trustpositif
.\.venv\Scripts\python.exe -m r303 mine-blocklist --limit 500

# Passive feed harvesting, verification, and 3-pass bounty locking
.\.venv\Scripts\python.exe -m r303 hunt-feeds --limit 100
.\.venv\Scripts\python.exe -m r303 verify --limit 100
.\.venv\Scripts\python.exe -m r303 verify-3x --limit 50

# Vault statistics & CSV/Batch exports
.\.venv\Scripts\python.exe -m r303 stats
.\.venv\Scripts\python.exe -m r303 export-batch --size 20
```

Or double-click [`START.bat`](START.bat) on Windows to launch the supervised dashboard + pipeline, and [`STATUS.bat`](STATUS.bat) for a non-intrusive vault check.

### 4.2 Hackathon 303 Passive OSINT & Dossier Commands (`r303 h303`)

```powershell
# 1. Read-only audit of local Vault eTLD+1 roots & multi-class clusters
.\.venv\Scripts\python.exe -m r303 h303 audit-vault --out data/h303_root_clusters.json --top 15

# 2. Live passive HTTP 200 OK & canonical redirect verification on top seeds
.\.venv\Scripts\python.exe -m r303 h303 verify-roots --clusters-json data/h303_root_clusters.json --limit 50 --out data/h303_verified_roots.json

# 3. Collect passive evidence & build 2-pass synchronized dossier.pdf + claims.json
.\.venv\Scripts\python.exe -m r303 h303 prepare-dossier --seed-domain contoh-slot123.xyz --submission-id SUB-000001 --out-dir data/h303_submissions/SUB-000001 --screenshots

# 4. Validate claims.json + dossier.pdf against Lampiran A, Lampiran C & CISO PII rules
.\.venv\Scripts\python.exe -m r303 h303 validate-submission data/h303_submissions/SUB-000001/claims.json --pdf data/h303_submissions/SUB-000001/dossier.pdf

# 5. AFTER submitting dossier v1 while target is HTTP 200 OK (Submit-v1-First rule):
#    Generate multi-rail abuse drafts (Origin VPS, Registrar, Cloudflare, Ads/Payment, Komdigi)
.\.venv\Scripts\python.exe -m r303 h303 generate-abuse-kit --out-dir data/h303_submissions/SUB-000001 --v1-submitted

# 6. Attach real abuse ticket/aduan ref_id & rebuild dossier via Free Update (max 5)
.\.venv\Scripts\python.exe -m r303 h303 attach-ticket --out-dir data/h303_submissions/SUB-000001 --rail origin_hosting --ref-id HS-2291-XYZ

# 7. Check passive takedown effects (NXDOMAIN / 5xx / Indonesian ISP block) for audit updates
.\.venv\Scripts\python.exe -m r303 h303 check-effect data/h303_submissions/SUB-000001/evidence.json
```

Additional automation subcommands (`preflight`, `verify-vault`, `expand-clusters`, `autopilot`) are documented in [`docs/HACKATHON_303_STRATEGY.md`](docs/HACKATHON_303_STRATEGY.md).

### 4.3 Full Orca Browser Queue Auto-Submitter (`r303 h303`)

Passive, cooldown-safe sequential submission via the authenticated Orca Embedded Browser tab and deterministic folder outbox (`data/h303_outbox/{pending,updates,submitted,failed}`):

```powershell
# 1. Autopilot builds Lampiran C validated bundles and auto-enqueues them (--enqueue is default)
.\.venv\Scripts\python.exe -m r303 h303 autopilot --mode lock-first --top 4 --enqueue

# 2. Or manually validate & enqueue any submission bundle (v1 or free update)
.\.venv\Scripts\python.exe -m r303 h303 enqueue data/h303_submissions/SUB-000001_example.xyz --mode v1
.\.venv\Scripts\python.exe -m r303 h303 queue-status

# 3. Inspect the live authenticated portal submit tab once (saves data/h303_submit_profile.json)
orca tab list --json
.\.venv\Scripts\python.exe -m r303 h303 orca-inspect --page <browserPageId>

# 4. Dry-run preview (validates, resolves fresh @eN refs, fills without clicking Submit)
.\.venv\Scripts\python.exe -m r303 h303 orca-submit-next --page <browserPageId> --dry-run

# 5. Run the sequential 310s cooldown-safe submitter daemon (hard CAPTCHA/login halt, zero bypass)
.\.venv\Scripts\python.exe -m r303 h303 orca-daemon --page <browserPageId> --interval 310 --max-submissions 60
```

---

## 5. Official Templates, Dashboard & Strategy Docs

- **Official Template Library (`templates/hackathon303/`):**
  - [`claims.template.json`](templates/hackathon303/claims.template.json) (Lampiran B schema with Netra DeepSeek Uncensored prefilled)
  - [`dossier_template.md`](templates/hackathon303/dossier_template.md) (10-section Lampiran D dossier + Lampiran C checklist)
  - [`abuse_origin_vps.md`](templates/hackathon303/abuse_origin_vps.md) (Origin VPS / Hosting Provider abuse notice)
  - [`abuse_registrar.md`](templates/hackathon303/abuse_registrar.md) (Registrar `clientHold` suspension request)
  - [`abuse_cloudflare.md`](templates/hackathon303/abuse_cloudflare.md) (Cloudflare Trust & Safety form payload)
  - [`abuse_komdigi_trustpositif.md`](templates/hackathon303/abuse_komdigi_trustpositif.md) (Komdigi AduanKonten / TrustPositif report)
  - [`abuse_ads_payment.md`](templates/hackathon303/abuse_ads_payment.md) (Google AdSense / Safe Browsing, Meta Ads, Play Store, Bank/QRIS/PG `PAY_DOSSIER`)
  - [`top20_writeup_template.md`](templates/hackathon303/top20_writeup_template.md) (Handbook Bagian 7.3 Top 20 mandatory write-up, tools table & feedback)
- **Hackathon 303 Readiness Dashboard (`http://127.0.0.1:8787/#h303`):**
  - Read-only JSON APIs: `GET /api/h303/overview`, `GET /api/h303/clusters`, `GET /api/h303/submissions`, `GET /api/h303/queue`
  - Displays Netra key status (boolean only, never leaks secret), 12 passive Go binary badges, multi-class cluster scoreboard (Top 4 full 1.0x + slots 5-60 0.5x projection), and Lampiran C submission bundle status.
- **Full Competition Strategy & 24H Solo Runbook:** See [`docs/HACKATHON_303_STRATEGY.md`](docs/HACKATHON_303_STRATEGY.md).
- **Portable Production Agent Skill:** See [`skill/r303/SKILL.md`](skill/r303/SKILL.md) (production-neutral scope).

---

## 6. Testing & Verification

```powershell
# Full pytest suite
.\.venv\Scripts\python.exe -m pytest -q

# Production agent skill integrity validator
.\.venv\Scripts\python.exe scripts\validate_skill.py

# JavaScript syntax checks on dashboard scripts
node --check r303/static/h303_panel.js
node --check r303/static/game3d_network.js
```

---

## 7. OpSec & Data Security Checklist

- **Local Pre-Commit Secret Guard:** `.git/hooks/pre-commit` executes `scripts/h303_security_check.py --staged` (`gitleaks` + built-in regex scanner) so `.env`, `data/*.db`, private keys, and real `NETRA_API_KEY` values cannot be committed to Git.
- **Pre-Submit Bundle & Repo Audit:** Run `.\.venv\Scripts\python.exe -m r303 h303 security-check --repo` (or `scripts/h303_security_check.py --scan-bundles data/h303_submissions data/h303_outbox`) to scan PDF text layers (`pypdf`) and `claims.json` for leaked API keys, 16-digit Indonesian NIK/victim PII, and em-dash characters.
- **Tamper-Evident Evidence Backup (Handbook Section 8 #8):** Run `.\.venv\Scripts\python.exe -m r303 h303 backup-evidence` to write `data/backups/h303_evidence_<YYYYMMDD_HHMMSS>.zip` and its companion `.sha256` integrity manifest while strictly excluding `.env`, `*secret*`/`*key*` files, and `data/r303.db`.
- **Static Offline APK Forensics:** `r303.hackathon303.evidence_collector.inspect_apk_static()` inspects downloaded APKs strictly offline via `androguard` (with `zipfile` fallback) and never executes untrusted APK binaries.
- **Toolkit Readiness Verification:** Run `.\.venv\Scripts\python.exe -m r303 h303 preflight` to verify all 12 Go binaries, Python packages, and optional passive/OpSec tools (`urlscan`, `gitleaks`, `androguard`).
