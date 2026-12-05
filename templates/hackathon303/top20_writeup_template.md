# Kewajiban Top 20 Hackathon 303: Write-Up Metodologi, Daftar Tools & Feedback

> **Dokumen Wajib (Handbook Bagian 7.3):**
> - Diserahkan dalam **3x24 jam** setelah pengumuman resmi (14 Desember 2026).
> - Syarat pencairan hadiah bagi **Juara 1, 2, dan 3** serta syarat penerbitan **Sertifikat Top 20** untuk peringkat 4-20.
> - Panjang narasi metodologi: **500 - 1.500 kata**.

---

## Bagian 1: Write-Up Metodologi (500 - 1.500 Kata)

**Tim:** `<Nama Tim>`  
**Submission Unggulan:** `<SUB-XXXXXX>` (`<seed_domain>`)  
**Kontak Ketua:** `<ketua@example.com>`

### 1.1 Pendekatan Umum & Arsitektur Kerja (100% Pasif)
`<Jelaskan alur kerja tim dari penemuan benih domain hingga penyusunan dossier dan pelaporan abuse. Tekankan kepatuhan 100% pasif (hanya GET/HEAD publik, DNS/RDAP, arsip publik, tanpa brute-force atau modifikasi DOM target). Jelaskan strategi "Lock First, Deepen Later" untuk memaksimalkan 4 klaster penuh x 20 poin sebelum memperluas ke slot tambahan.>`

### 1.2 Cara Mengelompokkan Klaster (Korelasi Lintas-Kelas Sinyal)
`<Jelaskan bagaimana tim menghindari sinyal lemah tunggal (NS pair atau shared CDN IP Cloudflare). Jabarkan minimal 2 kelas sinyal independen yang dipakai:>`
- **Kelas Konten & Pelacak:** Favicon `mmh3` hash (mengabaikan hash default Apache/Nginx/Cloudflare), ID Google Analytics (`G-*`), Google Tag Manager (`GTM-*`), Google AdSense (`ca-pub-*`), dan Meta Pixel.
- **Kelas Sertifikat TLS:** Subject Alternative Name (SAN) dari `crt.sh` dan `tlsx` (dengan mengecualikan sertifikat CDN bersama seperti `pages.dev` atau `cloudflaressl.com`).
- **Kelas Infrastruktur & Graf Mirror:** Ekstraksi link alternatif resmi, canonical redirect root, dan atribusi origin IP pasif (tanpa active scanning).

### 1.3 Cara Memverifikasi Klaim & Mencegah Halusinasi AI
`<Jelaskan verifikasi deterministik lapis demi lapis:>`
1. Validasi situs aktif (`HTTP 200 OK`) dan deteksi halaman parkir/blokir sebelum membangun dossier.
2. Penggunaan wajib **`deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)`** dengan sanitasi HTML anti prompt-injection, temperature `0.0`, serta verifikasi kutipan mentah (setiap nomor rekening, NMID QRIS, prefix VA, dan tracker ID harus muncul persis pada HTML/header mentah).
3. Verifikasi 2-pass PDF dengan `pypdf` agar setiap `evidence_page` pada `claims.json` sinkron 100% dengan halaman bukti di `dossier.pdf`, memiliki text layer di setiap halaman, bebas NIK/PII korban, dan berukuran di bawah 25 MB.
4. Aturan *Submit-v1-First*: submit dossier v1 saat target masih aktif, lalu kirim laporan abuse multi-rail dan lampirkan `ref_id` resmi melalui fitur Free Update.

### 1.4 Temuan Paling Menarik
`<Ceritakan 1-2 studi kasus klaster terbesar yang berhasil dibongkar (jumlah domain, rel pembayaran seperti VA/QRIS/rekening yang sama di beberapa merek judol, atau rantai redirect iklan yang terungkap) dengan angka yang faktual.>`

### 1.5 Hal yang Gagal & Pelajaran yang Dipetik
`<Jelaskan secara jujur kendala atau hipotesis yang gagal: misalnya domain yang ternyata parkir/redirect ke situs aman, pembatasan rate limit 30 RPM Netra, domain dibalik Cloudflare tanpa kebocoran origin pasif, atau situs yang belum berubah status ke NXDOMAIN dalam jendela 24 jam.>`

---

## Bagian 2: Daftar Tools & Model AI yang Digunakan

| Tool / Model | Versi / Endpoint | Fungsi Spesifik dalam Pipeline | Catatan Kepatuhan / Verifikasi |
| :--- | :--- | :--- | :--- |
| **DeepSeek Uncensored (Wajib)** | `deepseek/deepseek-v4.1-flash:uncensored` via `https://api.netraruntime.com/v1` | Klasifikasi kategori, ekstraksi field `/deposit` kotor, ringkasan dossier | Zero data retention, `temperature=0.0`, output diverifikasi ulang terhadap HTML mentah |
| **R303 OS** | `v3.2` (Python 3.11+ / FastAPI / ReportLab) | Audit Vault eTLD+1, korelasi klaster, bukti pasif, 2-pass PDF + Lampiran C validator | `r303/ssrf.py` guard, nol `DEEP_WRITE`, nol manipulasi DOM |
| **dnsx** | ProjectDiscovery | Resolusi massal record A/AAAA/NS/MX | Query DNS publik pasif |
| **pd-httpx** | ProjectDiscovery | Probe HTTP GET/HEAD status, title, header, tech stack | Read-only, batas timeout & rate terkontrol |
| **subfinder** | ProjectDiscovery | Enumerasi subdomain pasif (CT logs & sumber publik) | Pasif tanpa brute-force |
| **tlsx / crt.sh** | ProjectDiscovery / crt.sh | Inspeksi sertifikat TLS & SAN untuk korelasi klaster | Eksklusi sertifikat CDN bersama |
| **cdncheck / asnmap** | ProjectDiscovery | Identifikasi edge CDN vs ASN/IP hosting | Mencegah salah atribusi IP Cloudflare |
| **gowitness / Playwright** | Chromium headless 1440x900 | Pengambilan screenshot ber-timestamp WIB + raw SHA-256 | Tanpa edit DOM, banner metadata terpisah di atas gambar |
| **urlscan.io / Wayback** | API / Arsip Publik | Permalink arsip independen & baseline historis | Bukti permanen saat target offline di fase audit |
| **abuse_whois / RDAP** | RDAP / WHOIS publik | Penemuan kontak abuse resmi registrar & hosting | Lookup pasif tanpa pengiriman spam |

---

## Bagian 3: Feedback Penyelenggaraan Hackathon 303

### 3.1 Kendala Teknis yang Dialami
- `<Contoh: perilaku rate limit 30 RPM Netra pada jam sibuk, ketersediaan endpoint submit/update, atau variasi halaman deposit berbasis SPA.>`

### 3.2 Kualitas Akses AI (Netra Runtime + DeepSeek Uncensored)
- `<Penilaian latensi, konsistensi format JSON, dan efektivitas kebijakan zero data retention untuk analisis konten judol/ilegal.>`

### 3.3 Kejelasan Handbook, Rubric & Verifikasi
- `<Komentar konstruktif mengenai Handbook v1.0, contoh-submission.pdf, serta sistem skor sementara vs audit final.>`

### 3.4 Saran Perbaikan untuk Edisi Berikutnya
- `<1-3 saran konkret yang membantu panitia dan peserta di penyelenggaraan berikutnya.>`
