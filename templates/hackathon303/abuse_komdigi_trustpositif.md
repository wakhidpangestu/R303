# Formulir Aduan Komdigi / AduanKonten / TrustPositif (`ACT_ADUAN` -> `ACT_BLOCK`)

- **Rail:** `komdigi_trustpositif`
- **Portal Resmi:** `https://aduankonten.id/` / `https://trustpositif.komdigi.go.id/` (atau email resmi `aduankonten@komdigi.go.id`)
- **Aturan Waktu:** Kirim HANYA SETELAH `dossier.pdf` v1 + `claims.json` selesai disubmit saat target masih hidup (`Submit-v1-First`).
- **Referensi Submission:** `<SUB-XXXXXX>` | **Pelapor:** `<Team Name>` (`<contact@example.com>`)

---

## Ringkasan Isian Formulir AduanKonten

| Kolom Formulir | Isi yang Disiapkan |
| :--- | :--- |
| **Kategori Pelanggaran** | `Perjudian Online` (atau `Penipuan Digital` / `Pinjaman Online Ilegal` sesuai `category_claim`) |
| **URL / Domain Utama (`seed_domain`)** | `https://<seed_domain>/` |
| **Daftar URL Mirror / Klaster (eTLD+1)** | `https://<cluster_domain_1>/`, `https://<cluster_domain_2>/`, `https://<cluster_domain_3>/` |
| **Waktu Pengambilan Bukti (WIB)** | `<YYYY-MM-DD HH:MM WIB>` |
| **Status Akses Saat Pelaporan** | Aktif (`HTTP <STATUS>`), belum masuk TrustPositif saat baseline dicatat |
| **Lampiran Visual** | `screenshot_01_raw.png` (Halaman Utama) & `screenshot_03_raw.png` (Halaman `/deposit`) |

---

## Teks Kronologi & Alasan Pelaporan (Siap Salin)

```text
Yth. Tim Direktorat Pengendalian Aplikasi Informatika / AduanKonten Kementerian Komunikasi dan Digital (Komdigi),

Dengan hormat, kami melaporkan situs dan jaringan mirror aktif yang menyelenggarakan aktivitas ilegal kategori <Perjudian Online / Penipuan / Pinjol Ilegal> yang menargetkan masyarakat Indonesia:

1. Domain Utama: <seed_domain> (https://<seed_domain>/)
2. Domain Klaster / Link Alternatif Terhubung:
   - <cluster_domain_1>
   - <cluster_domain_2>
   - <cluster_domain_3>

Dasar Hukum:
- UU No. 11 Tahun 2008 jo. UU No. 1 Tahun 2024 (UU ITE) Pasal 27 ayat (2) dan Pasal 45 ayat (3)
- KUHP Pasal 303 / UU No. 1 Tahun 2023 Pasal 426

Bukti Terverifikasi (100% Pasif / Read-Only):
- Halaman publik memuat promosi judi daring / RTP / tombol Deposit & Withdraw berbahasa Indonesia (SHA-256 HTML: <RAW_HTML_SHA256>).
- Halaman /deposit publik menampilkan instrumen penampungan dana: <Rekening Bank / E-Wallet / QRIS NMID / Prefix VA>.
- Korelasi klaster lintas-kelas sinyal independen: favicon mmh3 <FAVICON_HASH>, pelacak <TRACKER_IDS>, dan SAN sertifikat TLS.
- Permalink arsip publik: <urlscan.io permalink>.
- Seluruh data dikumpulkan secara pasif tanpa memodifikasi sistem dan tanpa mencantumkan data pribadi korban.

Mohon tindak lanjut pemblokiran akses melalui sistem TrustPositif / DNS ISP Indonesia serta penerbitan nomor tiket aduan untuk pencatatan resmi.

Hormat kami,
<Team Name>
<contact@example.com>
```

---

## Pencatatan Nomor Aduan (`ACT_ADUAN` -> `ACT_BLOCK`)

- **Nomor Tiket / Aduan Resmi (`ref_id`):** `<ADUAN-XXXXXXX>`
- **Lampirkan ke dossier via Free Update:**
  `python -m r303 h303 attach-ticket --out-dir <OUT_DIR> --rail komdigi_trustpositif --ref-id <ADUAN-XXXXXXX> --target "Komdigi AduanKonten"`
- **Cek efek blokir pada fase audit:**
  `python -m r303 h303 check-effect <OUT_DIR>/evidence.json`
