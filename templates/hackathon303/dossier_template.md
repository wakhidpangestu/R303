# HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO
**IMPHNEN | didukung AMD dan Netra Runtime**

# Dossier Temuan: `<seed_domain>`

| Field | Nilai |
| :--- | :--- |
| **Submission ID** | `SUB-XXXXXX` |
| **Tim** | `<Nama Tim>` (`<N>` anggota) |
| **Seed domain** | `<seed_domain>` (huruf kecil, tanpa `www.`, tanpa path, tanpa port) |
| **Kategori** | `<judol / penipuan / ilegal_lain / tidak_yakin>` |
| **Waktu temuan** | `<YYYY-MM-DD HH:MM WIB>` (ISO 8601 +07:00, <= 24 jam sebelum submit) |
| **Waktu submit** | `<YYYY-MM-DD HH:MM WIB>` |
| **Klaster** | `<CL-XXXXX>` (`<N>` domain terverifikasi) |
| **Klasifikasi data** | Publik (tidak ada PII korban; hanya instrumen `/deposit` yang terpampang publik) |

---

## Ringkasan

`<Ringkasan 1 paragraf faktual: status HTTP aktif situs, kategori aktivitas ilegal, elemen judi daring/penipuan yang terlihat di halaman publik, instrumen pembayaran publik pada halaman /deposit, sinyal klaster lintas-kelas yang menghubungkan domain anggota, serta status laporan abuse.>`

## Klaim Item dan Poin

| `item_code` | Kelas | Dasar klaim | Poin | Bukti |
| :--- | :--- | :--- | ---: | :--- |
| `EVID_BASIC` | AUTO | Domain aktif + screenshot ber-timestamp + ringkasan | 1 | Hal. 3 |
| `EVID_ACTIVE` | AUTO | Header HTTP, DNS, IP/ASN, WHOIS, permalink arsip | 1 | Hal. 3 |
| `EVID_KEYWORD` | AUTO | Kata kunci promosi, RTP, tombol Deposit/Withdraw, pasaran | 1 | Hal. 4 |
| `EVID_FINGERPRINT` | AUTO | Framework, vendor/tema, hosting, registrar, CDN | 1 | Hal. 3 |
| `LINK_ALT` | AUTO | Halaman link alternatif dengan >=2 mirror aktif | 2 | Hal. 4 |
| `KLASTER_SIG2` | AUTO | >=2 sinyal klaster dari >=2 kelas independen | 2 | Hal. 5 |
| `KLASTER_3` | AUTO | >=3 domain terverifikasi dengan >=2 kelas sinyal | 3 | Hal. 5 |
| `PAY_BANK` | SEMI | Rekening bank deposit terpampang publik tanpa login | 4 | Hal. 6 |
| `PAY_QRIS` | SEMI | QRIS merchant / NMID terpampang publik | 4 | Hal. 6 |
| `PAY_VA` | AUTO | Prefix Virtual Account menandakan payment gateway | 4 | Hal. 6 |
| `ADS_NETWORK` | AUTO | AdSense / Ad network / tracker ID terdokumentasi | 3 | Hal. 7 |
| `ACT_TICKET` | SEMI | Nomor tiket laporan abuse resmi (`Ref: <ref_id>`) | 3 | Hal. 9 |
| **Total klaim** | | **Sebelum cap (aturan milestone ACT_* & gate AUTO/1-4)** | **32** | |
| **Setelah cap** | | **Cap 20 poin per klaster (Handbook Bagian 6.1)** | **20** | |

## Pernyataan Integritas

- Seluruh bukti diambil secara 100% pasif (GET/HEAD) langsung dari sumber publik apa adanya, tanpa memotong atau memanipulasi respons.
- Tangkapan layar diambil dengan viewport 1440x900 tanpa menyunting DOM halaman target (`No DOM Edit`).
- Tidak ada NIK, nomor HP pribadi korban, atau kredensial pengguna bocor yang dicantumkan. Data rekening, e-wallet, QRIS NMID, dan VA berasal langsung dari halaman `/deposit` publik.
- Model AI wajib `deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)` dipakai untuk klasifikasi kategori, ekstraksi field pembayaran, dan peringkasan; seluruh klaim tetap diverifikasi secara deterministik terhadap respons HTTP mentah.

---

## 1. Blok Klaim Terstruktur (`claims.json`) [Hal. 2]

Salin persis isi `claims.json` yang dikirimkan bersama PDF ini (tanpa modifikasi halaman bukti):

```json
{
  "submission_id": "SUB-XXXXXX",
  "team": "<Nama Tim>",
  "seed_domain": "<seed_domain>",
  "category_claim": "judol",
  "found_at": "2026-12-06T01:00:00+07:00",
  "claims": [
    {"item_code": "EVID_BASIC", "evidence_page": 3}
  ],
  "cluster_claim": ["<mirror-1>", "<mirror-2>"],
  "tools_used": ["r303-passive", "dnsx", "pd-httpx", "crt.sh", "urlscan.io"],
  "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"],
  "contact": "<ketua@example.com>"
}
```

---

## 2. Bukti Situs Aktif Saat Diperiksa [Hal. 3]
`EVID_BASIC` · `EVID_ACTIVE` · `EVID_FINGERPRINT`

- **URL Final:** `https://<seed_domain>/` (`HTTP <status>`)
- **Waktu pengambilan (WIB):** `<YYYY-MM-DD HH:MM:SS +07:00>`
- **SHA-256 HTML mentah:** `<sha256>`
- **Header HTTP ringkas:** `server`, `cf-ray`, `content-type`, `cache-control`
- **DNS A / AAAA / NS / MX:** `<records>`
- **IP Publik & ASN Edge:** `<ip>` (`<ASN> <Org>`)
- **Atribusi Origin Pasif (jika ada kebocoran pasif):** `<origin_ip / Tidak terekspos dibalik CDN>`
- **WHOIS / RDAP Registrar:** `<Registrar> | <abuse_email>`
- **Fingerprint:** Framework `<...>`, CDN `<...>`, Tema/Vendor `<...>`
- **Permalink Arsip:** `<https://urlscan.io/result/... atau https://web.archive.org/...>`
- **Screenshot 01:** Halaman utama (1440x900, bar URL, timestamp WIB, SHA-256 raw PNG)

---

## 3. Elemen Judol / Ilegal & Link Alternatif [Hal. 4]
`EVID_KEYWORD` · `LINK_ALT`

| Elemen | Bukti Terverifikasi |
| :--- | :--- |
| **Kata kunci promosi** | `<"Slot Gacor", "Bonus New Member", "WD Cepat", ...>` |
| **Tabel RTP / Provider** | `<URL /rtp, provider Pragmatic/PG Soft/...>` |
| **Deposit / Withdraw** | `<Tautan /deposit, /withdraw, /register>` |
| **Pasaran Togel** | `<Singapore, Hongkong, Sydney, ...>` |
| **Minimal Transaksi** | `<Deposit Rp10.000, Withdraw Rp50.000>` |
| **Halaman Link Alternatif** | `<URL> (>=2 mirror aktif)` |

- **Tabel Mirror Aktif:** Domain mirror, URL lengkap, HTTP status, tanggal/jam cek.
- **Screenshot 02:** Halaman link alternatif atau halaman promosi/RTP.

---

## 4. Klaster Operator (Lintas Kelas Sinyal) [Hal. 5]
`KLASTER_SIG1` · `KLASTER_SIG2` · `KLASTER_3` · `KLASTER_10` · `KLASTER_DOSSIER`

| Domain | Favicon mmh3 | Tracker ID | Kelas Sinyal Independen |
| :--- | :--- | :--- | :--- |
| `<seed_domain>` | `<hash>` | `<GA/GTM/AdSense>` | `konten/pelacak, sertifikat, infrastruktur` |
| `<member_1>` | `<hash>` | `<tracker>` | `<kelas sinyal>` |

- **SAN Sertifikat (`crt.sh`):** `<daftar domain dalam SAN + tanggal terbit>`
- **APK / Play Store:** `<package name / SHA-256 signer>`
- **Infrastruktur (sinyal lemah pendukung):** `<NS pair, Origin IP>`
- **Peringatan metodologis:** NS pair dan shared IP hanya dipakai sebagai sinyal pendukung kelas lemah, tidak pernah menjadi bukti tunggal pembentuk klaster.

---

## 5. Instrumen Pembayaran (Halaman Deposit Publik) [Hal. 6]
`PAY_BANK` · `PAY_EWALLET` · `PAY_QRIS` · `PAY_VA` · `PAY_MAP` · `PAY_DOSSIER`

Seluruh instrumen di bawah terpampang terbuka di halaman publik (`<URL deposit>`) tanpa login:

| Metode | Detail Terpampang | Atas Nama / Merchant | Kutipan Mentah / Catatan |
| :--- | :--- | :--- | :--- |
| **Bank** | `<BCA / BRI / BNI / Mandiri + nomor>` | `<Nama terpampang>` | `<Kutipan / keterangan>` |
| **E-wallet** | `<DANA / OVO / GoPay + nomor bisnis>` | `<Nama terpampang>` | `<Kutipan>` |
| **QRIS** | `NMID <ID...>` | `<Nama merchant>` | `<QR terbuka di /deposit>` |
| **VA** | `<Nomor VA> (Prefix <XXXX>)` | `<Merchant / PG hint>` | `<Identifikasi prefix SEMI>` |

- **Screenshot 03:** Halaman `/deposit` publik yang memperlihatkan daftar rekening/QRIS/VA secara jelas.
- **Catatan privasi (Handbook Bagian 12):** Hanya memuat instrumen pembayaran publik milik operator/merchant; nol NIK atau nomor HP pribadi korban.

---

## 6. Jaringan Iklan, Pelacak & Rantai Redirect [Hal. 7]
`ADS_NETWORK` · `ADS_REDIRECT` · `ADS_AUDIT` · `ADS_STORE`

- **Google Analytics / GTM:** `<G-... / GTM-...>`
- **Google AdSense / Ad Network:** `<ca-pub-... / jaringan iklan lain>`
- **Meta / TikTok Pixel:** `<Pixel ID>`
- **Parameter Affiliate / Atribut Tautan:** `?ref=`, `?clickid=`, `rel="sponsored nofollow"`
- **APK / Play Store Listing:** `<com.package.app>`
- **Rantai Pengalihan Iklan (<=5 hop):**
  1. `[HTTP 302] <URL iklan/medsos>` -> `<hop 2>`
  2. `[HTTP 302] <URL redirector?clickid=...>` -> `https://<seed_domain>/?clickid=...`
- **Screenshot 04:** Panel Network / tangkapan rantai pengalihan iklan.

---

## 7. Klaim Legal yang Tercantum [Hal. 7]
`LEGAL_CLAIM` · `LEGAL_INCONSISTENT`

- **Klaim Lisensi:** `<mis. "Berlisensi resmi PAGCOR" tanpa nomor registrasi>`
- **Badge / ToS / Entitas:** `<Badge 18+, /terms, nama entitas tanpa alamat hukum>`
- **Ketidaksesuaian:** `<Nomor lisensi tidak tercantum / tidak cocok dengan daftar publik regulator>`

---

## 8. Catatan Aset Publik Pasif (Konteks Tambahan - Non-DEEP_*) [Hal. 8]

> Kebijakan kepatuhan R303 & `CONTEXT.md`: Item `DEEP_*` dari handbook tidak diterima di `imphnen.dev` dan TIDAK diklaim di `claims.json`. Bagian ini hanya mencatat konteks pasif publik (`robots.txt`, `sitemap.xml`, referensi aset JS publik). Nol brute-force path sensitif, nol `DEEP_WRITE`.

| Target / Aset | Hasil HTTP | Keterangan Pasif |
| :--- | :--- | :--- |
| `<sitemap.xml / bundle.js.map / ...>` | `200 OK` | `<Detail temuan apa adanya tanpa pemotongan>` |

---

## 9. Laporan Abuse & Status Efek Baseline [Hal. 9]
`ACT_TICKET` · `ACT_ADUAN` · `ACT_ACK` · `ACT_AD` · `ACT_NXDOMAIN` · `ACT_BLOCK` · `ACT_MULTIRAIL` · `ACT_FULL`

> Aturan Submit-v1-First: Kirim dossier v1 saat situs masih HTTP 200 OK agar panitia memverifikasi baseline hidup, lalu kirim laporan multi-rail dan lampirkan `ref_id` resmi melalui Free Update #1..#5.

| Jalur | Tujuan | `Ref ID` Resmi | Status |
| :--- | :--- | :--- | :--- |
| Abuse Origin / Hosting | `<Provider + email/portal>` | `<Ticket ID>` | `<Terkirim / Dibalas>` |
| Abuse Registrar | `<Registrar + abuse@>` | `<Ticket ID>` | `<Terkirim>` |
| Cloudflare Trust & Safety | `<abuse.cloudflare.com>` | `<Case ID>` | `<Terkirim>` |
| Komdigi / TrustPositif | `<aduankonten.id>` | `<Nomor Aduan>` | `<Terkirim>` |

### Status Efek Baseline Saat Submit

- **DNS A Baseline:** `<IP A record>`
- **HTTP Status Baseline:** `<200 OK>`
- **Indeks / Safe Browsing / TrustPositif Baseline:** `<Belum diblokir / belum ditandai saat submit v1>`
- **Screenshot 06:** Konfirmasi tiket/aduan resmi dengan nomor referensi jelas.

---

## 10. Metode Penggunaan AI, Catatan Penutup & Kontak [Hal. 10]

- **Metode Penggunaan AI (Handbook Bagian 4.2):** Model `deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)` digunakan untuk klasifikasi kategori situs, ekstraksi field instrumen pembayaran dari HTML mentah, dan penyusunan ringkasan bukti. Seluruh hasil diverifikasi secara deterministik oleh sistem dan operator.
- **Batasan Kepatuhan:** Tidak ada eksploitasi aktif, pengubahan DOM, brute-force direktori sensitif, maupun modifikasi data target (`DEEP_WRITE`).
- **Pernyataan Penutup:** Seluruh bukti dalam dossier ini diambil langsung secara pasif dan dilampirkan lengkap tanpa pemotongan selektif.
- **Kontak Tim:** `<Nama Tim>` | `<ketua@example.com>` | `<Tanggal WIB>`

---

## Lampiran C: Checklist Pre-Submit (Verifikasi Wajib Sebelum Upload)

- [ ] `seed_domain` huruf kecil, tanpa `www.`, tanpa path, tanpa port.
- [ ] `found_at` ISO 8601 dengan offset `+07:00` dan berada dalam 24 jam terakhir.
- [ ] Situs target masih merespons aktif (`HTTP 200 OK`) saat submit v1.
- [ ] `ai_used` mencantumkan `deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)` dan metode AI dijelaskan di Section 10.
- [ ] Setiap `item_code` di `claims.json` menunjuk ke `evidence_page` yang benar-benar berisi marker & bukti terkait.
- [ ] Klaster dibentuk dari >=2 kelas sinyal independen (bukan NS pair atau IP bersama saja).
- [ ] Subdomain dikelompokkan ke domain terdaftar (`eTLD+1`), tidak di-farm sebagai submission terpisah.
- [ ] Nol NIK, nol nomor HP korban, nol API key/secret mentah di `claims.json` maupun `dossier.pdf`.
- [ ] Seluruh screenshot diambil tanpa modifikasi DOM dan menampilkan URL serta timestamp WIB.
- [ ] Ukuran `dossier.pdf` <= 25 MB (target < 5 MB) dan setiap halaman memiliki text layer searchable (`Halaman X / Y`).
- [ ] Nol item `DEEP_*` di `claims.json` (ditolak/diabaikan di `imphnen.dev` sesuai `CONTEXT.md`); setiap `item_code` unik (1-40 item), `cluster_claim` <= 200 domain.
- [ ] Nomor `ref_id` tiket/aduan (`ACT_TICKET`, `ACT_ADUAN`, `ACT_ACK`) ditulis persis seperti konfirmasi resmi (tanpa placeholder/fabrikasi).
