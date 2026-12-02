# R303

**R** = radar. **303** = angka judol.

Radar otonom untuk infrastruktur judi online ilegal Indonesia: **penemuan diferensial, verifikasi forensik 3-pass, pemetaan sindikat 3D, dan pelaporan presisi.**

Dibuat untuk [IMPHNEN Hackathon Berantas Web Ilegal di Indo](https://imphnen.dev/hackaton-anti-judol) (jendela submit 5 Des 00.00 -> 6 Des 00.00 WIB 2026: **satu entri valid = satu poin**).

---

## Ringkasan Kapasitas & Keunggulan

- **Korpus Pra-Adjudikasi:** menambang `1.888.914` domain TrustPositif Komdigi secara diferensial + perluasan path on-site (`path_surface`), dengan **100.000+ entri `VERIFIED`** (`>99%` berstatus `BOUNTY_LOCKED_3X`) dan **4.900+ root cluster** di Vault lokal.
- **Zero-False-Positive Quality Gate:** memisahkan target kuat (Tier A/B), soft weak routes (Tier C seperti `/login`, `/privacy-policy`), serta `hard_reject` (shortener & halaman parkir) agar slot submit tidak terbuang.
- **Security-Hardened Workbench:** dilengkapi shared SSRF & DNS-rebinding guard (`r303/ssrf.py`), proteksi CSRF/Origin/Host pada dashboard lokal, sanitasi XSS & CSV formula injection, serta prompt-injection guard untuk AI verifier.
- **Agent-Ready:** dilengkapi skill portabel (`skill/r303/`) sehingga agent AI apa pun bisa mengoperasikan pipeline, mendiagnosa bottleneck, dan mengekspor batch siap submit.

---

## 0. Cara Menyalakan

> **Punya agent AI?** Skill `r303` sudah tersedia di `skill/r303/`, jadi agent mana pun bisa langsung mengoperasikan tool ini tanpa membaca kode sumber. Lihat [Bagian 8](#8-skill-untuk-agent-ai).

**Klik dua kali [`START.bat`](START.bat).** Jendela terminal akan terbuka:

```text
 R303 sedang dinyalakan...
 Dashboard : http://127.0.0.1:8787
 Hentikan  : tutup jendela ini (atau Ctrl+C)
```

Lalu buka **<http://127.0.0.1:8787>**.

> **Biarkan jendela itu terbuka.** Menutupnya = sistem berhenti. Supervisor di dalamnya otomatis menyalakan ulang pipeline jika proses mati, tetapi tidak bisa membangunkan komputer yang sleep atau shutdown.

| File | Fungsi |
| :--- | :--- |
| **`START.bat`** | Menyalakan semuanya sekaligus: Dashboard 3D + Pipeline penemuan kontinu + Supervisor |
| **`STATUS.bat`** | Cek ringkasan status Vault dan proses tanpa mengganggu pipeline yang berjalan |

### Menjalankan Manual (tanpa `.bat`)

```powershell
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard   # produksi (recommended)
.\.venv\Scripts\python.exe -m r303 serve                           # dashboard + pipeline kontinu
.\.venv\Scripts\python.exe -m r303 continuous                      # pipeline penemuan saja
```

### Instalasi dari Nol (Mesin Baru)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e .
Copy-Item .env.example .env
```

- **Binary Go opsional/OSINT** di `GO_BIN_DIR` (default `~/go/bin`): `dnsx`, `subfinder`, `pd-httpx`, `katana`, `gau`, `xurlfind3r`, `certstream-server-go`.
- **API Key AI (Opsional):** DeepSeek/Gemini bisa dimasukkan langsung lewat tab **Settings & Write-Up** di dashboard (`Save & Hot-Reload .env`) untuk second-opinion pada kasus borderline. Tanpa API key pun sistem tetap berjalan penuh menggunakan **Local Deep DOM Forensic Engine**.

---

## 1. Yang Membuat R303 Berbeda

Sebagian besar peserta memakai sumber publik yang sama (URLScan, crt.sh, CertStream, subfinder), sehingga daftar temuan mereka cenderung mirip. R303 mengambil dua jalur yang jarang dipakai dan **keduanya terukur**:

### A. Blocklist Komdigi sebagai *Sumber*, Bukan Sekadar Filter

`data/trustpositif_domains.txt` berisi **1.888.914 domain** yang sudah **diadjudikasi negara** sebagai infrastruktur judi ilegal. Tool biasa memakainya sebagai daftar blokir. R303 memakainya sebagai korpus benih dan menambangnya secara diferensial: hanya domain yang belum ada di Vault dan masih merespons aktif hari ini.

Kapasitas terukur di mesin lokal:

| Tahap | Kapasitas Terukur |
| :--- | :--- |
| `dnsx` batch 2.400, 300 thread | `14.365` domain diuji/menit -> `26%` resolve |
| HTTP probe konkurensi 300, timeout 8s | `~53` host/detik |
| Live rate pada host ter-resolve | **`47%`** |

### B. Permukaan Path (`path_surface`): Satu Situs = Puluhan Entri Sah

Aturan resmi mempertahankan **path** secara case-sensitive (`site.com` dan `site.com/amp.html` dihitung sebagai **dua entri berbeda**). Tool lain berhenti di root domain.

- Terukur: **rata-rata `25` entri per host** (maksimum `2.269` path pada satu portal).
- Root domain yang masuk allowlist (seperti `.go.id` / `.ac.id`) dijaga ketat: hanya subpath defacement yang lolos, domain induk instansi tidak pernah dipromosikan ke `VERIFIED`.

### C. Quality Gate (`Tier A/B/C` + `hard_reject`)

Skor leksikon otomatis tidak bisa membedakan halaman konten judi dari *privacy policy* situs yang sama, karena footer situs judi memuat kata `"slot/togel/deposit"` di setiap halaman. R303 memisahkan:

| Kelas | Arti | Contoh | Status Submit |
| :--- | :--- | :--- | :--- |
| **Tier A** | Halaman konten dalam | `/game/slot/joker`, `/category/188bet-slot` | Prioritas tinggi |
| **Tier B** | Halaman bernama level-1 | `/promotion`, `/sportsbook` | Prioritas normal |
| **Tier C (Soft Weak)** | Rute fungsional/boilerplate | `/privacy-policy`, `/login`, `/register`, `/lang/id` | Tidak dipromosikan |
| **`hard_reject`** | Shortener, bio-link root, atau halaman parkir/dijual | `heylink.me/...`, `Sedo domain for sale` | Diblokir permanen dari batch |

Terukur: **19,9%** entri yang terkumpul otomatis adalah Tier C dan ditahan agar tidak pernah memakan kuota submit.

---

## 2. Arsitektur Sistem

```text
              data/trustpositif_domains.txt   (1.89M, adjudikasi Komdigi)
                                 |
                                 v
              +------------------+------------------+
              |         blocklist_discovery         |
              |    dnsx 300 thread -> HTTP probe    |   hanya domain yang
              |          (diferensial)              |   belum ada di vault
              +------------------+------------------+
                                 |  host hidup + konten judi
                                 v
              +------------------+------------------+
              |            path_surface             |   crawl navigasi situs,
              |     (allowlist & SSRF guarded)      |   robots.txt dihormati,
              +------------------+------------------+   dedup isi & cross-host
                                 |  ~25 entri / host
                                 v
              +------------------+------------------+
              |            quality gate             |   tier A/B/C, hard_reject,
              |                                     |   konsistensi judul
              +------------------+------------------+
                                 |
                                 v
              +------------------+------------------+
              |        promote_fully_observed       |   bukti lengkap ->
              |                                     |   BOUNTY_LOCKED_3X
              +------------------+------------------+
                                 |
                                 v
              +------------------+------------------+     +---------------------+
              |           submit queues             |---->|  dayh_runner / API  |
              |   (batch 20/post, root-first opt)   |     |   jeda 3 detik      |
              +------------------+------------------+     +---------------------+
                                 |
                                 v
              +------------------+------------------+
              |          pipeline (24/7)            |--->  dashboard (:8787)
              |      (single-loop lifespan)         |      /ws/live (3D realtime)
              +-------------------------------------+
```

Setiap tahap mengukur dirinya sendiri; tahap yang berhenti menghasilkan dicatat `WARN`, bukan berputar diam-diam.

---

## 3. Batas yang Harus Diketahui (Jujur)

Tiga batasan nyata yang tetap harus diperhatikan operator saat hari-H:

1. **Path-level entries berisiko ditolak reviewer manual.**
   Aturan dedup memang menghitung empat rute internal satu portal sebagai empat entri sah. Namun reviewer membuka link satu per satu. Pengukuran pada host terburuk (`vpnslotfafa88.fun`: 84 entri dengan 1 judul unik) dan simulasi reviewer pada 14 host terbesar memberi **survival rate `78,6%`** (3 host terburuk `17%`).
   Mitigasi aktif di `db.py`:
   - Host dengan semua entri berjudul identik dibatasi **1 entri per post**.
   - Maksimum **4 entri per host** per post (dari 20).
   - Tier C dan `hard_reject` tidak pernah masuk batch.
   - Mode `--root-first --per-host 1` tersedia untuk menghabiskan klaim domain-root terkuat lebih dulu.

2. **Vektor non-standar yang diukur rendah (tidak dipaksakan sebagai sumber utama).**

| Vektor | Hasil Terukur | Keputusan |
| :--- | :--- | :--- |
| Nameserver reverse-clustering | 4 grup NS berisi >=3 domain dari 400 | Dibuang sebagai sumber utama |
| Certificate SAN siblings | 3 dari 83 cert membawa domain lain | Sekunder (graf 3D saja) |
| Reverse-WHOIS | Mayoritas email `abuse@` registrar | Dibuang |
| Favicon / kit fingerprint | 65 hash unik dari 66 sampel | Sekunder (graf 3D saja) |

3. **`dayh --live` belum diuji ke form kompetisi sungguhan.**
   Runner memiliki pengaman lengkap (dry-run default, jeda 3 detik dipersist lintas restart, validasi ulang aturan resmi, deteksi `DUPLICATE`, detach link invalid). Tetap uji **1 post kecil** saat form resmi baru dibuka sebelum menjalankan loop penuh.

---

## 4. Perintah CLI

| Perintah | Fungsi |
| :--- | :--- |
| `r303 serve` | Menyalakan dashboard (`:8787`) + continuous discovery pipeline dalam satu event loop |
| `r303 continuous` | Menjalankan continuous discovery pipeline saja |
| `r303 surface --limit 60` | Memperluas host hidup menjadi halaman-halaman nyatanya |
| `r303 mine-blocklist --batch 2400` | Menambang blocklist Komdigi secara diferensial |
| `r303 export-batch --root-first` | Mencetak 20 link dengan domain-root diutamakan |
| `r303 dayh` | **Dry-run:** menulis batch siap-tempel tiap 3 detik ke `data/exports/` |
| `r303 dayh --root-first` | Urutan aman: domain-root dulu, path belakangan |
| `r303 dayh --live` | Posting langsung (butuh kontrak form + cookie sesi) |
| `r303 stats` | Ringkasan statistik Vault |

### Mode Urutan Batch

Untuk hari-H, disarankan menghabiskan klaim **root-first** lebih dulu:

| Mode | Perintah | Karakter Batch |
| :--- | :--- | :--- |
| Campur (default) | `r303 export-batch` | Gabungan root + path (maks 4/host) |
| **Root-first** | `r303 export-batch --root-first --per-host 1` | **20 domain-root berbeda, 20 host, 0 path** |
| Ketat Day-H | `r303 dayh --root-first --per-host 1` | 20 domain berbeda, maks 1/host, jeda 3s |

Script pendukung di `scripts/`: `supervise.py`, `status.py`, `backfill_titles.py`, `queue_mix.py`, `batch_modes.py`, `run_day_h.py`, `validate_skill.py`, `package_skill.py`.

---

## 5. Runbook Day-H

**Sebelum window buka:**

```powershell
.\.venv\Scripts\python.exe scripts\status.py      # cek stok siap-submit
.\.venv\Scripts\python.exe -m r303 dayh           # uji format batch (dry-run)
```

Periksa `data/exports/autosubmit_queue/`: setiap file berisi maksimal 20 baris `https://...`, tanpa baris kosong, dan maksimal 4 entri/host.

**Saat window buka:** Rebut klaim secepat mungkin (kapasitas form: 20 link/post, jeda 3 detik -> hingga `576.000` entri/24 jam).

```powershell
# URUTAN AMAN: domain-root dulu, maks 1 entri per host, parkir untuk tempel manual
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1

# Jika form tanpa CAPTCHA & kontrak form + cookie sesi sudah diisi
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1 --live
```

Pengaman di [`r303/dayh_runner.py`](r303/dayh_runner.py):
- **Dry-run default:** tidak ada request POST keluar tanpa kontrak form eksplisit.
- **Jeda 3 detik** dihitung pada monotonic clock (`spacing_ok` dicek sebelum reservasi batch) dan dipersist lintas restart.
- **Deteksi teks terlihat (`_visible_text`):** menghapus `<script>`, `<style>`, dan tag HTML sebelum mencocokkan marker sukses/duplikat agar class CSS seperti `btn-success` tidak memicu false positive.
- **Link invalid dilepas (`_release_bad_links`):** link yang di-drop oleh `validate_batch` tidak pernah ikut ditandai `SUBMITTED`.
- **Penanda duplikat:** langsung ditandai `CLAIMED_OTHER`, tidak pernah dikirim ulang.

---

## 6. Kepatuhan & Hardening Keamanan

- **Pasif & Patuh `robots.txt`:** hanya `GET` publik terhadap halaman yang dipublikasikan situs itu sendiri; path tidak direkayasa.
- **Anti-Cloudflare Bypass Default:** `use_stealth=False` dan `solve_cloudflare=False` secara default pada seluruh CLI & script (`verify`, `verify-3x`, `wave-harvest`, `reverify-all`, `run_day_h.py`).
- **SSRF & TLS Guard (`r303/ssrf.py`):** seluruh fetcher HTTP/OSINT menggunakan `verify=True`, `follow_redirects=False`, dan validasi IP publik di setiap hop redirect (memblokir loopback, LAN privat, dan cloud metadata).
- **Dashboard & Export Security (`r303/dashboard.py`):** validasi `Host`, `Sec-Fetch-Site`, `Origin`/`Referer`, token CSRF `X-R303-Token`, guard WebSocket `/ws/live`, allowlist HTTPS untuk `DEEPSEEK_BASE_URL`, escaping `\`/`\r`/`\n` anti-XSS, serta sanitasi CSV formula injection (`=`, `+`, `-`, `@`).
- **Prompt Injection Guard (`r303/ai_verifier.py`):** data scrape dibungkus delimiter `<untrusted_page_data>`, dan output `SAFE` dari LLM tidak dapat menimpa skor forensik DOM berkeyakinan tinggi (`score >= 65`).

---

## 7. Status Pengujian

```powershell
.\.venv\Scripts\python.exe -m pytest -v tests
```

**`44 passed, 0 failed, 0 warnings`**:
- [`tests/test_core.py`](tests/test_core.py) (`22` tests): kanonikalisasi, leksikon, anti-edu/news guard, 3-pass verifier, clustering 3D, submit rules, `AutosubmitController`, dan kontrak UI/autopilot.
- [`tests/test_validator.py`](tests/test_validator.py) (`6` tests): pembobotan locale Indonesia vs situs judi asing, word boundaries, dan status retry/parked.
- [`tests/test_audit_fixes.py`](tests/test_audit_fixes.py) (`16` tests): regresi keamanan, reliability, dan skill production (`skill/r303` strict validator, SSRF redirect block, CSRF/Host/Origin guard, `DEEPSEEK_BASE_URL` allowlist, CSV formula escaping, backslash XSS, prompt-injection guard, `promote_fully_observed` & `create_batch` hard-reject/pagination, Pass-1 retry `UnboundLocalError`, `path_surface` allowlist `.ac.id`/`.go.id`, deteksi `PINJOL_ILEGAL` & allowlist fintech OJK, `dayh_runner` bad-link detach, dan cross-loop `pipeline.stop()`).

Lihat [`AUDIT.md`](AUDIT.md) untuk catatan arsip historis audit pra-perbaikan awal (30 Nov 2026).

---

## 8. Skill untuk Agent AI (Production Plug-and-Play)

Tool ini dibungkus sebagai **skill agent production** yang portabel di `skill/r303/` (umum untuk semua kebutuhan threat-intelligence, tanpa aturan hackathon/submit):

```text
skill/r303/
  SKILL.md                          entry point: mental model, non-negotiables, router referensi
  references/
    cli.md                          perintah CLI production, flags, dan defaults
    discovery.md                    mining blocklist, path_surface, feeds_multi (4 kategori)
    verification.md                 3-pass verifier, allowlist OJK/gov, quality gate, AI guard
    export_and_reporting.md         streaming CSV/JSON export, Markdown report, SIEM/RPZ feed
    dashboard.md                    FastAPI workbench, /ws/live, graf 3D, local security model
    operations.md                   supervisi 24/7, SQLite WAL, VPS/Tailscale deployment
    measurements.md                 angka terukur, latency, dan batas yang diketahui
    troubleshooting.md              diagnosa stage macet, error umum, dan pemulihan
  INSTALL.md                        cara pasang plug-and-play lintas agent & bootstrap
```

### Pasang & Validasi

```powershell
# Validasi ketat (frontmatter, CLI parity, encoding, zero hackathon/path leak)
.\.venv\Scripts\python.exe scripts\validate_skill.py

# Bangun dist/r303-skill.zip sekaligus install ke ~/.agents/skills/r303
.\.venv\Scripts\python.exe scripts\package_skill.py --install
```

---

## 9. Visi & Rekomendasi Arsitektur Anti-Judol Nasional (untuk Komdigi)

Pemblokiran konvensional berbasis daftar DNS ISP lokal mudah ditembus melalui **DNS-over-HTTPS (DoH)**, **VPN**, **Cloudflare Anycast**, **Encrypted Client Hello (ECH)**, dan rotasi domain murah harian. Agar pemblokiran bersifat permanen dari hulu ke hilir, R303 dirancang sebagai fondasi **Radar & Pre-Blocker Otonom** yang dapat diintegrasikan Komdigi ke dalam **Arsitektur 5-Lapis Teknologi Frontier**:

| Lapis | Fokus | Mekanisme Frontier & Integrasi |
| :--- | :--- | :--- |
| **1. Global Takedown (`serverHold`)** | Matikan domain di akar global (kebal VPN/DoH) | **Machine-to-Machine Verified Abuse API** langsung ke Registrar/Registry (`serverHold` / `clientHold`), CDN (Cloudflare), dan **Google Safe Browsing** berbasis bukti forensik otomatis (3-pass HTTP + hash konten). |
| **2. Cekik Jalur Uang (FinTech)** | Lumpuhkan arus deposit Rupiah | **Autonomous Deposit Harvester** mengekstrak payload **QRIS (`NMID`)**, Virtual Account, rekening mule, dan e-wallet dari halaman deposit target, lalu dikirim realtime ke **BI / OJK / PPATK / PTEN** untuk auto-freeze. |
| **3. Radar CT-Log & Graph AI** | Deteksi mirror sebelum sempat viral | Pemantauan **Certificate Transparency (CT) Logs** & Passive DNS realtime digabung dengan **Graph Clustering** (kesamaan favicon `mmh3`, TLS SAN, signature white-label engine) untuk mendeteksi seluruh pohon sindikat dalam hitungan menit. |
| **4. Next-Gen ISP Filtering** | Tutup celah akses domestik secara instan | Distribusi **Realtime DNS RPZ (Response Policy Zone)** ke seluruh resolver ISP dalam hitungan detik, dipadukan dengan **Wire-speed DPI (`eBPF` / SmartNIC / DPDK)** pada backbone NAP/ISP serta kepatuhan RPZ untuk resolver DoH publik. |
| **5. CSIRT & Ad-Tech Takedown** | Lindungi domain sah & cegah distribusi | Auto-ticket khusus per-URL (bukan blokir domain induk) ke **BSSN CSIRT** untuk defacement `.go.id` / `.ac.id`, plus pelaporan otomatis hash APK ilegal ke **Google Play Protect** dan penghapusan iklan di Meta/Google Ads. |

Dengan menggabungkan **deteksi sindikat otonom (R303)**, **pencabutan domain/Safe Browsing global (Lapis 1)**, dan **pembekuan `NMID` QRIS / rekening penampung otomatis (Lapis 2)**, ekosistem judi online dapat dilumpuhkan secara permanen baik dari sisi infrastruktur teknis maupun aliran finansialnya.
