# Multi-Rail Ad Network, Safe Browsing, App Store & Payment Rail Abuse Template (`ACT_AD` / `PAY_DOSSIER`)

- **Rails Covered:** Google AdSense / Safe Browsing, Meta Ads, Google Play Store / APK, and Indonesian Bank / E-Wallet / QRIS / Payment Gateway (`PAY_DOSSIER`)
- **Timing Rule:** Dispatch ONLY AFTER `dossier.pdf` v1 + `claims.json` are submitted while target is live (`Submit-v1-First`).
- **Submission Reference:** `<SUB-XXXXXX>` | **Reporter:** `<Team Name>` (`<contact@example.com>`)

---

## 1. Google Safe Browsing & AdSense Policy Violation (`ACT_TICKET` / `ACT_AD`)

- **Google Safe Browsing Report:** `https://safebrowsing.google.com/safebrowsing/report_phish/` (or deceptive/harmful site report)
- **Google AdSense Policy Violation Form:** `https://support.google.com/adsense/troubleshooter/1190500`
- **Publisher ID Detected:** `<ca-pub-XXXXXXXXXXXXXXXX>`
- **GA4 / GTM IDs:** `<G-XXXXXXXXXX>`, `<GTM-XXXXXXX>`

```text
Reported Publisher / Site: <seed_domain> (AdSense Publisher ID: <ca-pub-XXXXXXXXXXXXXXXX>)
Violation: Illegal Online Gambling / Deceptive Financial Promotion in Indonesia.
Evidence:
- Active site https://<seed_domain>/ embeds AdSense <ca-pub-XXXXXXXXXXXXXXXX> and redirects via paid/affiliate clickid links to illegal gambling deposit pages.
- Public archive permalink: <urlscan.io permalink>
- Redirect chain (<=5 hops):
  1) <HOP_1_URL>
  2) <HOP_2_URL>
  3) https://<seed_domain>/?clickid=<CLICK_ID>
Requested Action: Terminate AdSense monetization for <ca-pub-XXXXXXXXXXXXXXXX> and review URL for Safe Browsing warning.
```

---

## 2. Meta Ads / Meta Pixel & Redirect Chain Report (`ADS_NETWORK` / `ADS_REDIRECT`)

- **Meta Ad Library / Ad Report:** `https://www.facebook.com/ads/library/`
- **Meta Pixel ID Detected:** `<PIXEL_ID>`
- **Redirect Landing URL:** `https://<seed_domain>/?clickid=<CLICK_ID>`

```text
Meta Pixel ID <PIXEL_ID> is deployed on illegal Indonesian online gambling domain https://<seed_domain>/ (and cluster: <cluster_domain_1>). Paid social redirect hop observed from <HOP_1_URL> preserving clickid=<CLICK_ID>. Violates Meta Advertising Standards on Unauthorized Online Gambling & Gaming.
```

---

## 3. Google Play Store / Malicious APK Report (`ADS_STORE` / `ACT_AD`)

- **Portal:** Google Play Store Flag / App Takedown (`https://support.google.com/googleplay/android-developer/contact/takedown`)
- **Package Name:** `<com.example.judolapp>`
- **Play Store URL:** `https://play.google.com/store/apps/details?id=<com.example.judolapp>`
- **APK Signer SHA-256 (passive metadata):** `<APK_SIGNER_SHA256>`

```text
App <com.example.judolapp> distributes or wraps illegal Indonesian online gambling portal https://<seed_domain>/ (violating Google Play Real-Money Gambling policy and Indonesian UU ITE Article 27(2)). Please review and remove listing; send confirmation ticket ID to <contact@example.com>.
```

---

## 4. Payment Rail / Bank / QRIS / Payment Gateway Dossier (`PAY_DOSSIER`)

> Target Audience: Fraud / Compliance Desk of Indonesian Commercial Banks (BCA, BRI, BNI, Mandiri), E-Wallets (DANA, OVO, GoPay), ASPI/QRIS Acquirer, or Payment Gateway (Midtrans, Xendit, DOKU, Faspay, Tripay, Duitku).
> Compliance Notice: All account numbers, merchant names, QRIS NMIDs, and VA prefixes below were publicly displayed on `<DEPOSIT_URL>` without authentication. Zero victim PII is included.

### Subject

`[FRAUD / AML COMPLIANCE NOTICE] Merchant & Deposit Account Misuse for Illegal Online Gambling - <seed_domain>`

### Body

Yth. Tim Anti-Fraud / Kepatuhan AML `<Nama Bank / E-Wallet / Acquirer QRIS / Payment Gateway>`,

Kami menyampaikan paket bukti (`PAY_DOSSIER`) terkait penyalahgunaan kanal pembayaran untuk operasional perjudian daring ilegal di Indonesia oleh situs **`<seed_domain>`** (klaster `<N>` domain).

| Jenis Instrumen | Detail Terpampang Publik | Atas Nama / Merchant | Indikasi Gateway / Acquirer | URL Sumber Publik |
| :--- | :--- | :--- | :--- | :--- |
| **Bank** | `<BCA / BRI / BNI / Mandiri + No. Rek>` | `<Nama Rekening Publik>` | Direct Bank Transfer | `<DEPOSIT_URL>` |
| **E-wallet** | `<DANA / OVO / GoPay + ID>` | `<Nama Merchant Publik>` | E-Wallet Merchant | `<DEPOSIT_URL>` |
| **QRIS** | `NMID <NMID_ID>` | `<Nama Merchant QRIS>` | Acquirer QRIS | `<DEPOSIT_URL>` |
| **Virtual Account** | `<No. VA> (Prefix <PREFIX>)` | `<Nama Merchant>` | `<PG Hint - klaim SEMI>` | `<DEPOSIT_URL>` |

- **Dasar Hukum:** UU ITE Pasal 27 ayat (2), KUHP Pasal 303, serta regulasi anti pencucian uang (UU TPPU / ketentuan Bank Indonesia & OJK terkait larangan fasilitasi transaksi perjudian daring).
- **Integritas Bukti:** Screenshot halaman deposit ber-timestamp (`Screenshot 03`), hash HTML mentah (`<RAW_HTML_SHA256>`), dan arsip `urlscan.io` (`<urlscan_permalink>`) dilampirkan sebagai referensi verifikasi independen.

Mohon dilakukan verifikasi internal dan penutupan/pembekuan merchant/rekening penampung sesuai ketentuan kepatuhan yang berlaku, serta konfirmasi nomor laporan resmi ke `<contact@example.com>`.

Hormat kami,  
`<Team Name>`  
`<contact@example.com>`
