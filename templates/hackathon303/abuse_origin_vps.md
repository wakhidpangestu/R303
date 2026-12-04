# Abuse Takedown Notice: Origin VPS / Hosting Provider (`ACT_TICKET`)

- **Rail:** `origin_hosting`
- **Target Provider:** `<Hosting / VPS Provider Name>`
- **Abuse Contact:** `<abuse@provider.example / Abuse Portal URL>`
- **Timing Rule:** Dispatch ONLY AFTER `dossier.pdf` v1 + `claims.json` are submitted while target is live (`Submit-v1-First`).
- **Submission Reference:** `<SUB-XXXXXX>` | **Reporter:** `<Team Name>` (`<contact@example.com>`)

---

## Email Subject

`[ABUSE REPORT] Illegal Online Gambling & Fraudulent Payment Infrastructure Hosted on <ORIGIN_IP> (<ASN>) - <seed_domain>`

---

## Message Body (Bilingual EN / ID)

Dear `<Hosting / VPS Provider>` Trust & Safety / Abuse Team,

We are writing to formally report illegal online gambling ("judi online / judol") and fraudulent digital financial infrastructure actively operating from IP address **`<ORIGIN_IP>`** (`<ORIGIN_ASN>` - `<ORIGIN_ORG>`), which is assigned to your network.

Under Indonesian law, unauthorized online gambling and its facilitation are prohibited under:
- **UU ITE (Law No. 11 of 2008 as amended by Law No. 1 of 2024), Article 27(2) and Article 45(3)** (distribution and transmission of electronic information containing gambling content).
- **Indonesian Penal Code (KUHP Article 303 / Law No. 1 of 2023 Article 426)** (illegal gambling operations).

### 1. Target & Cluster Evidence Summary

| Field | Verified Passive Value |
| :--- | :--- |
| **Primary Seed Domain** | `<seed_domain>` |
| **Resolved / Origin IP** | `<ORIGIN_IP>` (`<ORIGIN_ASN>`) |
| **Attribution Method (100% Passive)** | `<e.g. Direct A record / Passive SPF-MX leak / TLS SAN correlation / Historical DNS>` |
| **Observed Timestamp (UTC / WIB)** | `<YYYY-MM-DDTHH:MM:SS+07:00>` |
| **HTTP Status & Final URL** | `HTTP <STATUS>` - `https://<seed_domain>/` |
| **Raw HTML SHA-256** | `<RAW_HTML_SHA256>` |
| **Public Archive Permalink** | `<urlscan.io / web.archive.org link>` |

### 2. Correlated Cluster Domains (Multi-Class Signals)

All domains below share independent passive fingerprints (favicon `mmh3` `<FAVICON_HASH>`, tracker IDs `<GA_GTM_ADSENSE>`, TLS certificate SANs, and active mirror links):

- `<seed_domain>`
- `<cluster_domain_1>`
- `<cluster_domain_2>`
- `<cluster_domain_3>`

### 3. Publicly Displayed Illegal Deposit Instruments

The site publicly solicits illegal gambling deposits on `<DEPOSIT_URL>` without authentication:
- **Bank Accounts / VA / QRIS:** `<e.g. Bank BCA xxxx / QRIS NMID IDxxxx>` (public merchant display only, no victim PII).

### 4. Methodology & Non-Intrusive Verification Statement

All evidence was collected strictly via passive, read-only public HTTP `GET/HEAD` requests, public DNS/RDAP lookups, and public certificate/archive records. No vulnerability scanning, unauthorized access, or service disruption was performed.

### 5. Requested Action

1. Investigate and suspend/terminate the offending service hosted on `<ORIGIN_IP>` in accordance with your Acceptable Use Policy (AUP).
2. Please reply to `<contact@example.com>` with an official **Abuse Ticket / Reference ID** so we may track remediation status (`ACT_TICKET` / `ACT_ACK`).

---

**Ringkasan Bahasa Indonesia:**
Yth. Tim Abuse `<Hosting / VPS Provider>`, kami melaporkan operasional situs perjudian daring ilegal (`<seed_domain>` beserta domain klaster terkait) yang terhubung ke alamat IP `<ORIGIN_IP>` (`<ORIGIN_ASN>`) pada jaringan Anda, melanggar UU ITE Pasal 27 ayat (2) dan KUHP Pasal 303. Seluruh bukti dikumpulkan secara pasif dari halaman publik, DNS/RDAP, dan arsip publik. Mohon tindak lanjut penangguhan layanan sesuai AUP dan konfirmasi nomor tiket resmi ke `<contact@example.com>`.

Respectfully / Hormat kami,  
`<Team Name>`  
`<contact@example.com>`
