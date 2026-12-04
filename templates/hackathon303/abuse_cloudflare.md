# Cloudflare Trust & Safety Abuse Form Payload (`ACT_TICKET`)

- **Rail:** `cloudflare`
- **Portal URL:** `https://abuse.cloudflare.com/`
- **Timing Rule:** Dispatch ONLY AFTER `dossier.pdf` v1 + `claims.json` are submitted while target is live (`Submit-v1-First`).
- **Submission Reference:** `<SUB-XXXXXX>` | **Reporter:** `<Team Name>` (`<contact@example.com>`)

---

## Form Fields Mapping

| Form Field | Value to Paste |
| :--- | :--- |
| **Abuse Category** | `Phishing / Fraudulent / Illegal Activity` (or `Malware` / `General Abuse` as applicable) |
| **Your Name** | `<Reporter Full Name / Team Lead>` |
| **Your Email** | `<contact@example.com>` |
| **Organization / Team** | `<Team Name> (Hackathon 303 Indonesian Illegal Web Monitoring)` |
| **Target Domain** | `<seed_domain>` |
| **Infringing / Abusive URLs (max per form)** | `https://<seed_domain>/`<br>`https://<seed_domain>/deposit`<br>`https://<seed_domain>/link-alternatif`<br>`https://<cluster_domain_1>/` |
| **Edge IPs & CF-Ray Observed** | `IPs: <DNS_A_LIST>` (`AS13335 Cloudflare`) / `cf-ray: <CF_RAY_HEADER>` |
| **Observed Timestamp (UTC/WIB)** | `<YYYY-MM-DDTHH:MM:SS+07:00>` |

---

## Evidence / Comments Field (Paste-Ready)

```text
Report Type: Illegal Online Gambling & Fraudulent Deposit Solicitation (Indonesia)
Target Domain: <seed_domain>
Observed Active URL: https://<seed_domain>/ (HTTP <STATUS>, cf-ray: <CF_RAY_HEADER>)
Timestamp: <YYYY-MM-DDTHH:MM:SS+07:00>
Public Archive: <urlscan.io permalink>

Legal Basis (Indonesia):
- Law No. 11/2008 as amended by Law No. 1/2024 (UU ITE), Article 27(2) & Article 45(3)
- Indonesian Penal Code (KUHP Article 303 / Law No. 1/2023 Article 426)

Passive Evidence Summary:
1. Public homepage (<https://<seed_domain>/>) promotes illegal real-money online slot/togel gambling in Indonesian ("Deposit", "Withdraw", "RTP Live").
2. Public deposit page (<DEPOSIT_URL>) solicits unverified financial transfers via: <BANK / E-WALLET / QRIS NMID / VA PREFIX>.
3. Independent passive signals (favicon mmh3 <FAVICON_HASH>, tracker IDs <TRACKER_IDS>, TLS SANs) link this domain to mirror cluster: <cluster_domain_1>, <cluster_domain_2>.
4. Passive Origin Attribution (if any): <ORIGIN_IP / Not exposed behind Cloudflare>.

Collection Method: 100% passive read-only public GET/HEAD, DNS, RDAP, and archive lookup. No active scanning or modification was performed.

Requested Action: Please forward this abuse notice to the hosting provider / account owner and provide a Case Reference ID to <contact@example.com>.
```

---

## Post-Submit Tracking

- **Cloudflare Case / Ticket ID (`ref_id`):** `<CF-XXXXXXX>`
- **Command to attach `ref_id` via Free Update:**
  `python -m r303 h303 attach-ticket --out-dir <OUT_DIR> --rail cloudflare --ref-id <CF-XXXXXXX> --target "Cloudflare Trust & Safety"`
