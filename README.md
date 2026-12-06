# R303

**R** = radar. **303** = angka judol.

Radar untuk infrastruktur judi online ilegal Indonesia: penemuan, verifikasi, dan pelaporan.

Dibuat untuk [IMPHNEN Hackathon Berantas Web Ilegal di Indo](https://imphnen.dev/hackaton-anti-judol)
â€” **satu entri valid = satu poin**, jendela submit 5 Des 00.00 â†’ 6 Des 00.00 WIB 2026.

---

## 0. Cara menyalakan

**Klik dua kali `START.bat`.** Jendela akan terbuka:

```
 R303 sedang dinyalakan...

 Dashboard : http://127.0.0.1:8787
 Hentikan  : tutup jendela ini (atau Ctrl+C)
```

Lalu buka <http://127.0.0.1:8787>.

> **Biarkan jendela itu terbuka.** Menutupnya = sistem berhenti. Supervisor di dalamnya
> otomatis menyalakan ulang pipeline kalau proses mati, tapi tidak bisa membangunkan laptop
> yang sleep atau shutdown.

| File | Fungsi |
|---|---|
| **`START.bat`** | Nyalakan semuanya: dashboard + penemuan kontinu + supervisor |
| **`STATUS.bat`** | Cek status tanpa mengganggu proses yang jalan |

### Manual (tanpa `.bat`)

```powershell
.\.venv\Scripts\python.exe scripts\supervise.py --with-dashboard   # produksi
.\.venv\Scripts\python.exe -m r303 serve                           # dashboard + penemuan
.\.venv\Scripts\python.exe -m r303 continuous                      # penemuan saja
```

### Instalasi dari nol (sekali, di mesin baru)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e .
```

Butuh binary Go di `GO_BIN_DIR` (default `C:\Users\<you>\go\bin`): `dnsx`, `subfinder`,
`pd-httpx`, `katana`, `gau`, `xurlfind3r`, `certstream-server-go`.

---

## 1. Yang membuat R303 berbeda

Sebagian besar peserta akan memakai sumber publik yang sama: URLScan, crt.sh, CertStream,
subfinder. Report mereka akan mirip. R303 mengambil dua jalur yang tidak dipakai publik, dan
keduanya **diukur**, bukan diasumsikan.

### A. Blocklist Komdigi sebagai *sumber*, bukan sekadar filter

`data/trustpositif_domains.txt` berisi **1.888.914 domain** yang sudah **diadjudikasi negara**
sebagai infrastruktur judi ilegal. Tool publik memakainya sebagai daftar blokir. R303 memakainya
sebagai korpus benih pra-adjudikasi dan menambangnya secara diferensial: hanya domain yang belum
ada di vault dan masih hidup hari ini.

Kapasitas terukur di mesin ini:

| Tahap | Kapasitas |
|---|---|
| `dnsx` batch 2.400, 300 thread | 14.365 domain diuji/menit â†’ 26% resolve |
| HTTP probe konkurensi 300, timeout 8s | ~53 host/detik |
| Live rate pada host ter-resolve | **47%** |

Presisinya tinggi karena asalnya bukan tebakan: negara sudah menyatakan domain itu judi.

### B. Permukaan path: satu situs = puluhan entri sah

Aturan resmi mempertahankan **path** secara case-sensitive dan menyatakan `site.com` dan
`site.com/amp.html` sebagai **dua entri berbeda**. Tool lain berhenti di root domain.

Terukur: **rata-rata 25 entri per host** (maksimum 2.269 path pada satu portal).

Namun ini punya batas yang jujur harus disebut â€” lihat bagian 3.

### C. Quality gate

Skor leksikon otomatis tidak bisa membedakan halaman konten judi dari *privacy policy* situs yang
sama, karena footer situs judi memuat kata "slot/togel/deposit" di **setiap** halaman. R303
mengklasifikasikan bentuk path:

| Tier | Arti | Contoh |
|---|---|---|
| **A** | halaman konten dalam | `/game/slot/joker`, `/category/188bet-slot` |
| **B** | halaman bernama level-1 | `/promotion`, `/sportsbook` |
| **C** | lemah, **tidak pernah dikirim** | `/privacy-policy`, `/login`, `/register`, `/lang/id` |

Terukur: **19,9%** entri yang terkumpul otomatis adalah tier C. Tidak pernah memakan slot submit.

---

## 2. Arsitektur

```
                 data/trustpositif_domains.txt  (1.89M, adjudikasi Komdigi)
                              â”‚
                    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                    â”‚ blocklist_discoveryâ”‚  dnsx 300 thread â†’ HTTP probe 300
                    â”‚  (diferensial)     â”‚  hanya yang belum ada di vault
                    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                              â”‚  host hidup + konten judi
                    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                    â”‚   path_surface     â”‚  crawl navigasi situs sendiri,
                    â”‚  (pengali skor)    â”‚  robots.txt dihormati, dedup konten
                    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜  ~25 entri / host
                              â”‚
                    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                    â”‚   quality gate     â”‚  tier A/B/C + konsistensi judul
                    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                              â”‚
                    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                    â”‚  promote_fully_    â”‚  bukti sudah lengkap â†’ BOUNTY_LOCKED_3X
                    â”‚    observed        â”‚
                    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                              â”‚
                    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”        â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                    â”‚   submit queues    â”‚â”€â”€â”€â”€â”€â”€â”€â–¶â”‚  dayh_runner     â”‚
                    â”‚  (batch 20 / post) â”‚        â”‚  jeda 3 detik    â”‚
                    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜        â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                              â”‚
                    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                    â”‚  pipeline (24/7)   â”‚â”€â”€â–¶ dashboard /ws/live (3D realtime)
                    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
```

Setiap tahap mengukur dirinya; tahap yang berhenti menghasilkan dicatat `WARN`, bukan berputar
diam-diam.

---

## 3. Batas yang harus diketahui (jujur)

Ini bukan sistem yang "menang otomatis". Tiga batasan nyata:

**1. Path-level entries berisiko ditolak panitia.**
Aturan dedup memang menghitung empat rute internal satu portal sebagai empat entri. Tapi panitia
membuka linknya satu per satu. Diukur pada host terburuk: `vpnslotfafa88.fun` punya **84 entri
dengan 1 judul unik** â€” semuanya halaman identik. Uji simulasi reviewer teliti (uji judul) pada
14 host terbesar memberi **survival rate 78,6%**; tiga host terburuk hanya **17%**.

Mitigasi yang sudah terpasang:
- Host yang semua entrinya berjudul sama dibatasi **1 entri per post**
- Maksimum 4 entri per host per post (dari 20)
- Tier C tidak pernah dikirim

Tapi entri path tetap **bukti lebih lemah** daripada domain root. Antrean saat ini ~15% domain
root, ~85% path. Kalau ingin aman, kirim yang root-heavy lebih dulu.

**2. Vektor non-standar saya yang gagal (dibuang, bukan dipaksakan).**

| Vektor | Hasil terukur | Keputusan |
|---|---|---|
| Nameserver reverse-clustering | 4 grup NS berisi â‰¥3 domain dari 400 | dibuang |
| Certificate SAN siblings | 3 dari 83 cert membawa domain lain | dibuang |
| Reverse-WHOIS | semua email `abuse@` registrar, bukan registrant | dibuang |
| Favicon / kit fingerprint | 65 hash unik dari 66 | dibuang |

Yang bertahan hanya dua (blocklist diferensial + permukaan path), karena keduanya bertumpu pada
data yang sudah diadjudikasi negara.

**3. `dayh --live` belum pernah diuji ke form sungguhan.**
Runner sudah punya pengaman (dry-run default, jeda 3s dipersist, validasi ulang, deteksi
duplikat), tapi belum ada POST nyata ke kompetisi. Uji satu post kecil sebelum 00.00.

---

## 4. Perintah

| Perintah | Fungsi |
|---|---|
| `r303 serve` | dashboard + penemuan kontinu |
| `r303 continuous` | penemuan kontinu saja |
| `r303 surface --limit 60` | perluas host hidup menjadi semua halaman nyatanya |
| `r303 mine-blocklist --batch 2400` | tambang blocklist Komdigi secara diferensial |
| `r303 dayh` | **dry-run**: tulis batch siap-tempel tiap 3 detik |
| `r303 dayh --live` | posting sungguhan (butuh kontrak form + cookie sesi) |
| `r303 stats` | ringkasan vault |

Script pendukung: `scripts\supervise.py`, `scripts\status.py`,
`scripts\backfill_titles.py`, `scripts\run_day_h.py`.

---

## 5. Runbook Day-H

**Sebelum window.**
```powershell
.\.venv\Scripts\python.exe scripts\status.py      # cek siap-submit
.\.venv\Scripts\python.exe -m r303 dayh           # uji format batch (dry-run)
```
Periksa `data\exports\dayh_queue\`: tiap file â‰¤20 baris `https://â€¦`, tanpa baris kosong,
maks 4 entri/host.

**Saat window buka.** Rebut klaim secepat mungkin â€” dedup resmi: *yang lebih dulu tercatat yang
memegang link*. Kapasitas form: 20 link/post, jeda 3 detik â†’ hingga 576.000 entri/24 jam.

```powershell
.\.venv\Scripts\python.exe -m r303 dayh          # parkir untuk tempel manual
.\.venv\Scripts\python.exe -m r303 dayh --live   # kalau form contract + cookie sudah diisi
```

Pengaman di `r303/dayh_runner.py`:
- **Dry-run default.** Tidak ada yang dikirim tanpa kontrak form eksplisit.
- Jeda 3 detik pada jam monotonik **dan dipersist** lintas restart.
- Validasi ulang aturan resmi tepat sebelum kirim.
- Sukses butuh penanda positif (`berhasil/sukses/diterima/â€¦`).
- Penanda duplikat = link hilang â†’ `CLAIMED_OTHER`, **tidak pernah dikirim ulang**.
- `2xx` tanpa penanda â†’ diparkir untuk manusia, bukan ditebak.

---

## 6. Kepatuhan

- **Pasif saja.** Hanya GET publik terhadap halaman yang dipublikasikan situs itu sendiri.
- **robots.txt dihormati** pada crawl permukaan.
- Tidak ada path yang direkayasa: setiap kandidat berasal dari `href` on-site.
- `solve_cloudflare` dimatikan secara default; halaman yang menantang diparkir, bukan dipaksa.
- Tujuannya menghasilkan bukti; pemblokiran adalah keputusan otoritas.

---

## 7. Status pengujian

`22 passed` â€” mencakup tidak-raise pada input adversarial, pemulihan payload lintas restart,
deteksi 200-"Duplicate", preservasi jeda 3 detik, dan verifier yang tidak lagi membakar baris
pada 403/5xx.

Lihat [AUDIT.md](AUDIT.md) untuk audit kritis sistem awal (8 bug submission,
XSS, risiko diskualifikasi, analisis 1,89 juta blocklist).
