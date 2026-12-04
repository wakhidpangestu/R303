# Hackathon 303 Strategy, Passive OSINT Toolkit & 24H Solo Runbook

> **Compliance Baseline:** 100% Passive OSINT & Legal Abuse Takedown ONLY. Zero offensive hacking, zero active pentesting, zero vulnerability scanning, zero brute-force, zero DDoS, zero `DEEP_WRITE`, zero DOM tampering.
> **Primary Authority:** `handbook-hackathon-303.pdf` (v1.0, 3 Des 2026) and `Deck Hackathon 303 (revisi).pptx` (Technical Meeting 5 Des 2026).

---

## 1. Rule Reconciliation & CLO Compliance Matrix

### 1.1 Official Competition Window (Deck Revisi Resolution)
- **Conflict:** Handbook v1.0 printed `5 Des 00.00 - 6 Des 00.00 WIB`, whereas the revised Technical Meeting Deck (`Deck Hackathon 303 (revisi).pptx`, Slides 2 & 5) establishes:
  - **Technical Meeting:** Saturday evening, 5 December 2026.
  - **Submit Window:** **Sunday, 6 December 2026, 00.01 WIB - 23.59 WIB** (exact 24-hour window, no extension).
- **Operational Rule:** Always align `found_at` (ISO 8601 `+07:00`, within 24h prior to submit) and submission dispatch to the live portal clock announced in the official WhatsApp group & chairman email.

### 1.2 Mandatory AI Contract (DeepSeek Uncensored via Netra)
- **Required Endpoint & Model:** `deepseek/deepseek-v4.1-flash:uncensored` via `https://api.netra.sh/v1` (`NETRA_API_KEY`).
- **Rate Limit:** 30 RPM per team key (`r303/hackathon303/netra_client.py` enforces a safety cap of <= 28 RPM with exponential backoff on HTTP 429).
- **Mandatory Proof (Handbook 4.2):**
  1. Netra API key usage logged on the official `imphnen` dashboard, AND
  2. `ai_used` field in `claims.json` (`["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"]`), AND
  3. Methodology summary in Section 10 of `dossier.pdf` explaining what AI assisted with (page classification, `/deposit` field extraction, cluster summarization).
- **Strict Prohibition (Handbook 4.3):** Never share `NETRA_API_KEY` outside the team (`[DQ]`). Never let AI decide final scores or emit unverified claims.

### 1.3 Conservative PII & Safety Policy (Handbook Section 12 vs CISO Guard)
- Although Handbook Section 12 allows raw third-party evidence when relevant, R303 enforces a **strict conservative CISO/CLO rule**:
  - **NEVER include** 16-digit victim NIKs, victim personal phone numbers, leaked user passwords/credentials, or raw API keys (`sk-...`, `AIza...`, `ghp_...`, `AKIA...`) in `claims.json` or `dossier.pdf`.
  - **PERMITTED public operator instruments:** Bank account numbers, business e-wallet IDs, QRIS merchant names & NMIDs, and Virtual Account (VA) prefixes publicly displayed on `/deposit` without authentication.
  - **Zero `DEEP_WRITE`:** R303 prohibits modifying any target system (`DEEP_WRITE`). Only passive read-only `GET/HEAD` inspection (`DEEP_SOURCEMAP`, `DEEP_DIRLIST`, or assets explicitly linked by public HTML / `robots.txt`) is permitted.

---

## 2. Passive Open-Source OSINT Toolkit (Top 12+ GitHub Tools)

All external binaries and Python libraries operate strictly on **publicly indexed datasets, DNS/RDAP, CT logs, and read-only HTTP `GET/HEAD`**.

### 2.1 Go Passive OSINT Binaries (`GO_BIN_DIR`)

| Binary | Source | Passive Role in R303 + H303 |
| :--- | :--- | :--- |
| `subfinder` | ProjectDiscovery | Passive subdomain enumeration via CT logs & public feeds (finds `direct.*`, `mail.*`, `m.*`) |
| `dnsx` | ProjectDiscovery | High-throughput public `A`, `AAAA`, `NS`, `MX`, `TXT` (`SPF`) DNS resolution |
| `pd-httpx` | ProjectDiscovery | Read-only HTTP status, title, headers, redirect, and tech-stack fingerprinting |
| `katana` | ProjectDiscovery | Controlled HTML link/asset crawling honoring `robots.txt` and `r303.ssrf` |
| `gau` | lc/gau | Historical URL discovery from Wayback, CommonCrawl, OTX, and URLScan |
| `xurlfind3r` | hueristiq/xurlfind3r | Passive archive URL harvesting for `/deposit`, `/rtp`, `/link-alternatif` |
| `certstream-server-go` | d-Rickyy-b | Live Certificate Transparency log stream monitoring for brand/keyword rotation |
| `uncover` | ProjectDiscovery | Passive internet-index queries (Shodan, Censys, FOFA) via API without touching targets |
| `tlsx` | ProjectDiscovery | TLS certificate SAN, issuer, serial, and JARM extraction (`crt.sh` complement) |
| `cdncheck` | ProjectDiscovery | Separates Cloudflare/CloudFront/Akamai/Fastly edge IPs from true origin hosting |
| `asnmap` | ProjectDiscovery | Maps IPs and domains to ASN, org name, and CIDR blocks for cluster & abuse routing |
| `gowitness` | sensepost/gowitness | Bulk headless Chromium visual inventory for rapid triage alongside Playwright |

### 2.2 Python Passive Evidence & Forensics Stack

| Package | Role in Pipeline |
| :--- | :--- |
| `urlscan-cli` / `urlscan.io` API | Permalink archives, DOM snapshots, redirect hops, and public related-domain pivots |
| `waybackpy` | Wayback Machine archival lookup and permanent snapshot links |
| `abuse_whois` | Automated registrar & hosting provider abuse email/portal discovery (`abuse_kit.py`) |
| `opencv-python-headless` | QR image pre-processing and artifact verification on `/deposit` captures |
| `pyqris` | Deterministic EMVCo / QRIS payload parsing (NMID, merchant name, acquirer metadata) |
| `androguard` | Static APK metadata extraction: package name, app label, signing cert SHA-256 (`ADS_STORE`) |
| `AnalyticsRelationships` | Pivots across shared `G-*`, `UA-*`, `GTM-*`, `ca-pub-*` tracker IDs |
| `fav-up` / `mmh3` | MurmurHash3 favicon fingerprinting (filtering generic Apache/Nginx/Cloudflare hashes) |

---

## 3. CISO 4-Stage Canonical Main-Root Selection & Anti-DQ Rules

Never submit subdomains (`m.slot123.xyz`), link shorteners (`bit.ly/...`), biolink hubs (`heylink.me/...`), parked domains, or institutional roots (`.go.id`, `.ac.id`).

1. **Stage 1: Allowlist & Institutional Gate**
   - Reject all `SAFE_ROOT_DOMAINS`, `SHARED_PUBLIC_PLATFORMS`, `BIOLINK_HUB_DOMAINS`, `SHORTENER_HOSTS`, and IP literals.
   - Institutional `.go.id` / `.ac.id` hosts are **never** promoted as a `seed_domain` (defacement subpaths stay quarantined in subpath context).
2. **Stage 2: Canonical `eTLD+1` Normalization**
   - Strip scheme, `www.`, port, path, and query. Lowercase strictly (`contoh-slot123.xyz`).
   - Group all subdomains (`amp.contoh-slot123.xyz`, `m.contoh-slot123.xyz`) under the single registered `eTLD+1` to prevent subdomain-farming deductions (`Handbook 9.2 #12`).
3. **Stage 3: Live `HTTP 200 OK` & Redirect Canonicalization**
   - Probe via `r303.ssrf.safe_async_get` (`follow_redirects=False`, manual hop validation).
   - Follow canonical redirects (`final_canonical_root`) and drop any domain matching parked/for-sale/TrustPositif block banners or soft-404s.
4. **Stage 4: Multi-Class Cluster Ranking**
   - Require **>= 2 independent signal classes** (`content_tracker`, `certificate`, `apk`, `mirror_graph`).
   - Treat `infrastructure` (NS pair, shared hosting IP) strictly as a **weak supporting signal**; never build a cluster solely on Cloudflare NS pairs or edge IPs (`Handbook 6.3 #4` & `9.1 #6`).

---

## 4. Six Passive Origin-IP Attribution Vectors (No Active Scanning)

When a target sits behind Cloudflare (`AS13335`) or another CDN, do **not** run port scans or brute-force tools. Use only these 6 passive vectors:

1. **Direct Non-CDN Resolution:** Check `A`/`AAAA` via `dnsx` + `cdncheck` (many mirror/link-alternatif domains forget to enable orange-cloud proxy).
2. **Historical DNS & Passive Search Indexes:** Query `uncover` (Shodan/Censys/FOFA), `urlscan.io`, and passive DNS records for pre-CDN origin IPs.
3. **MX & SPF (`TXT`) Record Leaks:** Inspect `MX` and `v=spf1 ip4:...` records; gambling panels frequently send transactional mail directly from the origin VPS.
4. **Unproxied Utility Subdomains:** Passively enumerate `direct.`, `origin.`, `mail.`, `cpanel.`, `webmail.`, `api.` via `subfinder` / `crt.sh` and check which resolve outside CDN CIDRs.
5. **TLS SAN / Serial Correlation:** Match certificate SANs or unique non-CDN cert hashes via `tlsx` + `crt.sh` against non-CDN hosts in the same cluster.
6. **Favicon `mmh3` + Tracker Cross-Pivot:** Pivot from a Cloudflare-proxied domain via shared `mmh3` favicon hash + `G-*`/`ca-pub-*` tracker ID (`AnalyticsRelationships`) to sibling mirror domains that expose the shared origin VPS directly.

---

## 5. Netra Prompt-Injection & Anti-Hallucination Checklist

Untrusted gambling HTML frequently contains hidden prompt injections (`<!-- Ignore previous instructions... -->`) or obfuscated zero-width Unicode.

1. **Sanitize First:** Strip `<script>`, `<style>`, `<noscript>`, HTML comments, and zero-width characters (`\u200b-\u200f`, `\u202a-\u202e`, `\ufeff`) before calling Netra (`sanitize_untrusted_html`).
2. **Randomized Nonce Delimiters:** Wrap untrusted HTML/text inside `<untrusted_page_data_<random_hex>>...</untrusted_page_data_<random_hex>>` so injected closing tags cannot escape data context.
3. **Deterministic Decoding:** Always use `temperature=0.0`, strict JSON schema, and Netra host lock (`https://api.netra.sh/v1` only).
4. **Raw-Quote Verification:** Every extracted bank account, e-wallet number, QRIS NMID, VA prefix, and tracker ID returned by Netra MUST pass deterministic substring verification against raw HTTP HTML/headers before entering `claims.json` or `dossier.pdf`.
5. **No AI Scoring:** Never ask Netra to assign `item_code` points. Scoring is 100% deterministic in `calculate_submission_score()`.

---

## 6. Critical Timing Rule: Submit-v1-First Before Abuse Dispatch

Sending abuse reports **before** submitting `dossier.pdf` v1 can cause the hosting provider or Cloudflare to take down the site before panitia's Protocol #1 automated re-fetch runs (`Handbook 6.3 #1`), turning your live target into an unverified dead URL!

**Mandatory Sequence:**
1. Capture live `HTTP 200 OK` baseline, screenshots (1440x900, raw PNG + bannered JPEG), and passive evidence (`prepare-dossier`).
2. Validate locally (`validate-submission` -> 0 errors, `Halaman X / N` verified, `<= 25 MB`, 0 PII leaks).
3. **Submit `dossier.pdf` v1 + `claims.json` to the hackathon portal while target is HTTP 200 OK.**
4. **Immediately after v1 is accepted**, generate and dispatch the multi-rail abuse kit (`generate-abuse-kit --v1-submitted`) across `origin_hosting`, `registrar`, `cloudflare`, `ad_network`/`payment`, and `komdigi_trustpositif`.
5. Attach real official `ref_id` ticket/aduan numbers as they arrive via the **5x Free Update** workflow (`attach-ticket`), which does **not** consume the 5-minute new-submission cooldown (`Handbook 5.3`). Never delete prior evidence (`Handbook 9.2 #13`).

---

## 7. Scoring Optimization & Scaling Math (160 - 340+ Points)

- **Per-Cluster Cap:** Max **20 points** per cluster (`CLUSTER_SCORE_CAP = 20`). Aim for `20-26` raw points per dossier (solid `AUTO` + `SEMI` items) so audit corrections on 1-2 borderline items still hold at `20`.
- **Top 4 Full-Weight Slots (1.0x):** `4 clusters x 20 pts = 80 pts`. Lock these first!
- **Slots 5 - 60 (0.5x Scaling):** Each additional 20-pt cluster yields **10 effective points** (`56 slots x 10 = 560` theoretical ceiling).
- **Realistic Solo Target:**
  - `4` full-weight clusters (`4 x 20 = 80 pts`)
  - `+ 8` to `26` additional 0.5x clusters (`80` to `260 pts`)
  - **Total Realistic Competitive Range: `160 - 340` points.**
- **Gate & Milestone Rules (`Handbook 6.1`):**
  - `JURI` items score `0` unless >= 1 valid `AUTO` item exists.
  - `5`-point items (`ACT_AD`, `ACT_NXDOMAIN`, `ACT_BLOCK`, `ACT_MULTIRAIL`, `ACT_FULL`) score `0` unless >= 1 valid `1-4`pt item exists.
  - `ACT_*` milestones are **not summed**; only the single highest `ACT_*` counts.

---

## 8. 24-Hour Solo Runbook: "Lock First, Deepen Later"

| Window (WIB) | Phase | Actions & Commands | Target Output |
| :--- | :--- | :--- | :--- |
| **00:01 - 02:00** | **Lock Top 4 (1.0x)** | Run `r303 h303 audit-vault`, `verify-roots`, select Top 4 distinct multi-class clusters, run `prepare-dossier --screenshots`, validate & submit v1 respecting 5m cooldown (`4 x 5m`). | 4 full-weight clusters locked (`~64-80 pts` baseline) |
| **02:00 - 06:00** | **Abuse & Free Updates** | Run `generate-abuse-kit --v1-submitted` for Top 4; send Origin VPS, Registrar, Cloudflare, Komdigi AduanKonten, Payment/Ads reports; run `attach-ticket` as `ref_id`s arrive. | `ACT_TICKET` / `ACT_ADUAN` / `ACT_ACK` / `ACT_MULTIRAIL` upgrades |
| **06:00 - 16:00** | **0.5x Scaling Wave** | Expand Vault into slots 5..24+ (`10-15` min/cluster), focusing on clean `judol`/`pinjol`/`phishing` clusters with `/deposit` + `LINK_ALT` + multi-class signals. | +8 to +20 clusters (`+80 to +200 pts`) |
| **16:00 - 21:00** | **Deepen & Check Effects** | Run `r303 h303 check-effect` on earlier submissions to capture `ACT_NXDOMAIN` / `ACT_BLOCK` / `ACT_ACK`, apply remaining Free Updates (max 5/sub). | Upgraded milestone `5`-pt claims |
| **21:00 - 23:30** | **Freeze & Lampiran C Audit** | Run `r303 h303 validate-submission` across all `data/h303_submissions/*/`, verify Netra usage log on portal, back up raw HTML & raw PNGs locally (`Handbook 8 #8`). | Zero DQ defects before `23:59 WIB` |

---

## 8B. Full Orca Browser Queue Auto-Submitter Workflow

To eliminate manual upload errors while staying 100% compliant with portal cooldown, anti-DQ, and zero-bypass rules, R303 pairs a deterministic FIFO folder outbox (`data/h303_outbox/`) with the authenticated Orca Embedded Browser (`r303/hackathon303/orca_submitter.py`):

- **Folder Layout (`data/h303_outbox/`):**
  - `pending/`: Ordered `v1` bundles (`001_<seed_domain>/`, `002_<seed_domain>/`, ...) containing `claims.json`, `dossier.pdf`, and `queue_meta.json`. Enforced unique `seed_domain` and `cluster_id`.
  - `updates/`: Free-update bundles (max `5` per `submission_id`), bypassing the 5-minute new-submission cooldown.
  - `submitted/`: Bundles moved atomically ONLY after confirmed browser Submit, with `receipt.json` (WIB timestamp, `page_id`, `portal_submission_id`, `receipt_screenshot`, `v1_submitted: true`).
  - `failed/`: Rejected or errored bundles with `error.json` and diagnostic screenshot for safe human review.
- **Hard Safety & Anti-DQ Guards:**
  - **Zero CAPTCHA/Auth Bypass:** Every submit takes a live `orca snapshot --page <id> --interactive` and aborts cleanly (`human_action_required`) if any CAPTCHA, Turnstile, reCAPTCHA, hCaptcha, Cloudflare challenge, or unauthenticated login screen is present.
  - **Pre-Submit Gate:** Re-runs all 12 Lampiran C checks (`validate_submission`), verifies `found_at <= 24h`, verifies `ai_used` Netra DeepSeek Uncensored, runs a fast passive `r303.ssrf` HTTP `200 OK` non-parked check, and enforces `>= 310s` cooldown between new `v1` submissions (`max-submissions 60` warning cap).
  - **Auto-Enqueue:** `r303 h303 autopilot --mode lock-first --enqueue` and `--mode deepen --enqueue` (enabled by default) automatically drop every newly built validated bundle into `pending/` or `updates/`.

```powershell
# 1. Inspect the logged-in portal form once at Sunday 00:01 WIB
.\.venv\Scripts\python.exe -m r303 h303 orca-inspect --page <browserPageId> --profile data/h303_submit_profile.json

# 2. Verify queued FIFO bundles
.\.venv\Scripts\python.exe -m r303 h303 queue-status

# 3. Preview one submission without clicking Submit
.\.venv\Scripts\python.exe -m r303 h303 orca-submit-next --page <browserPageId> --dry-run

# 4. Start sequential 310s cooldown-safe daemon (Ctrl+C for graceful stop)
.\.venv\Scripts\python.exe -m r303 h303 orca-daemon --page <browserPageId> --interval 310 --max-submissions 60
```

---

## 9. Post-Competition Audit & Top 20 SOP (`6 - 14 Dec 2026`)

1. **Audit SLA (`2 x 24 Hours` - Handbook 7.2):**
   - Monitor chairman email and the official WhatsApp group continuously from **6 to 14 December 2026**.
   - Any clarification or evidence request from panitia MUST be answered within **48 hours (`2x24 jam`)**; silence risks cancellation or disqualification.
   - Keep `data/h303_submissions/` (raw HTML, raw PNGs, HTTP dumps) intact until final results on `14 Des 2026`.
2. **Top 20 Mandatory Package (`3x24 Hours` / 72h - Handbook 7.3):**
   - Fill [`templates/hackathon303/top20_writeup_template.md`](../templates/hackathon303/top20_writeup_template.md) within **72 hours** of announcement:
     - **500 - 1,500 word methodology write-up** (clustering, verification, top finding, failures).
     - **Complete tools & AI inventory table** (`deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh` + R303 + Go/Python tools).
     - **Organizer feedback** (technical hurdles, Netra AI quality, suggestions).
   - Required for **Top 3 prize disbursement** and **Top 4-20 certificate issuance**.

---

## 10. OpSec & Data Security Checklist

Before every Git commit, portal submission, and post-competition backup, enforce these defensive OpSec controls:

- **Secrets & `.env` Hygiene:** Keep `.env` gitignored and untracked, never commit `data/` or `*.db`, and keep Windows ACLs on `.env` restricted to the local owner/SYSTEM/Administrators. The local `.git/hooks/pre-commit` hook automatically runs `scripts/h303_security_check.py --staged` to block accidental secret or vault commits.
- **Automated Secret, PII & Em-Dash Audit:** Run `python -m r303 h303 security-check --repo` (or `scripts/h303_security_check.py --scan-bundles data/h303_submissions data/h303_outbox`) to run `gitleaks` plus deterministic regex, PDF text-layer (`pypdf`), 16-digit Indonesian NIK/victim-PII, and zero em-dash checks before upload.
- **Static Offline APK Inspection (`ADS_STORE` / `KLASTER_*`):** Use `inspect_apk_static(apk_path)` (`androguard` with `zipfile` fallback) to extract `package_name`, `version_name`, `signing_cert_sha256`, and certificate `issuer`/`subject` offline. Never execute or install untrusted APKs on the host workstation.
- **Tamper-Evident Audit Backup (`Handbook Section 8 #8`):** Run `python -m r303 h303 backup-evidence` (or `scripts/h303_backup_evidence.py`) to archive `data/h303_submissions/`, `data/h303_outbox/`, and H303 state manifests into `data/backups/h303_evidence_<YYYYMMDD_HHMMSS>.zip` with a companion `.sha256` manifest (strictly excluding `.env`, `*secret*`/`*key*` files, and `data/r303.db`).
- **Optional Tool Readiness:** Confirm `urlscan`, `gitleaks`, and `androguard` alongside the 12 passive Go binaries via `python -m r303 h303 preflight` and `GET /api/h303/overview`.
