# Registrar Abuse Suspension Request (`clientHold` / `ACT_NXDOMAIN`)

- **Rail:** `registrar`
- **Target Registrar:** `<Registrar Name>`
- **Abuse Email / Portal:** `<registrar-abuse@example.com / Registrar Abuse Form URL>`
- **Timing Rule:** Dispatch ONLY AFTER `dossier.pdf` v1 + `claims.json` are submitted while target is live (`Submit-v1-First`).
- **Submission Reference:** `<SUB-XXXXXX>` | **Reporter:** `<Team Name>` (`<contact@example.com>`)

---

## Email Subject

`[REGISTRAR ABUSE] Request for Domain Suspension (clientHold) - Illegal Online Gambling: <seed_domain>`

---

## Message Body

Dear `<Registrar Name>` Abuse & Compliance Team,

We are submitting a formal abuse report requesting investigation and domain suspension (`clientHold`) for the domain **`<seed_domain>`** and associated domains registered under your registrar for operating illegal online gambling and fraudulent financial solicitation targeting users in Indonesia.

This activity violates:
- **Indonesian Law No. 11 of 2008 (as amended by Law No. 1 of 2024 / UU ITE), Article 27(2)** prohibiting the distribution of online gambling content.
- **Indonesian Penal Code (KUHP Article 303 / Law No. 1 of 2023 Article 426)** prohibiting illegal gambling operations.
- Standard Registrar Registration Agreement Terms of Service prohibiting unlawful use and deceptive financial conduct.

### 1. Registration & Passive DNS Evidence

| Field | Value |
| :--- | :--- |
| **Domain Reported** | `<seed_domain>` |
| **Registrar (RDAP / WHOIS)** | `<Registrar Name>` (IANA ID: `<IANA_ID>`) |
| **Created / Updated Date** | `<CREATED_AT>` / `<UPDATED_AT>` |
| **Authoritative Nameservers** | `<NS_LIST>` |
| **Public Edge / A Records** | `<DNS_A_LIST>` |
| **Observed Active Status** | `HTTP <STATUS>` at `<YYYY-MM-DD HH:MM WIB>` |
| **Archive / Visual Proof** | `<urlscan.io permalink>` |

### 2. Related Mirror / Cluster Domains Under Abuse Pattern

The domain operates as part of a multi-domain illegal gambling mirror network verified via shared favicon hash (`<FAVICON_HASH>`), analytics/ad trackers (`<TRACKER_IDS>`), and TLS certificate SANs:
- `<seed_domain>`
- `<cluster_domain_1>`
- `<cluster_domain_2>`

### 3. Passive Collection Guarantee

All evidence was obtained strictly through read-only public HTTP `GET/HEAD` requests, public RDAP/WHOIS queries, public DNS resolution, and public web archives.

### 4. Requested Action

1. Review the attached public evidence and place the domain on **`clientHold` / suspension** if found in violation of your Abuse Policy.
2. Provide an official **Ticket / Case Reference ID** via reply to `<contact@example.com>` for audit documentation.

Sincerely,  
`<Team Name>`  
`<contact@example.com>`
