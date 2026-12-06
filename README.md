# R303

**R** = radar. **303** = angka judol.

Radar untuk infrastruktur judi online ilegal Indonesia: penemuan, verifikasi, dan pelaporan.

Dibuat untuk [IMPHNEN Hackathon Berantas Web Ilegal di Indo](https://imphnen.dev/hackaton-anti-judol) — **satu entri valid = satu poin**, jendela submit 5 Des 00.00 → 6 Des 00.00 WIB 2026.

---

## 0. Cara menyalakan

> **Punya agent AI?** Skill `r303` sudah tersedia — agent mana pun bisa langsung
> mengoperasikan tool ini tanpa membaca kode. Lihat [bagian 8](#8-skill-untuk-agent-ai).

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

Butuh binary Go di `GO_BIN_DIR` (default `C:\Users\<you>\go\bin`): `dnsx`, `subfinder`, `pd-httpx`, `katana`, `gau`, `xurlfind3r`, `certstream-server-go`.

---

## 1. Yang membuat R303 berbeda

Sebagian besar peserta akan memakai sumber publik yang sama: URLScan, crt.sh, CertStream, subfinder. Report mereka akan mirip. R303 mengambil dua jalur yang tidak dipakai publik, dan keduanya **diukur**, bukan diasumsikan.

### A. Blocklist Komdigi sebagai *sumber*, bukan sekadar filter

`data/trustpositif_domains.txt` berisi **1.888.914 domain** yang sudah **diadjudikasi negara** sebagai infrastruktur judi ilegal. Tool publik memakainya sebagai daftar blokir. R303 memakainya sebagai korpus benih pra-adjudikasi dan menambangnya secara diferensial: hanya domain yang belum ada di vault dan masih hidup hari ini.

Kapasitas terukur di mesin ini:

| Tahap | Kapasitas |
|---|---|
| `dnsx` batch 2.400, 300 thread | 14.365 domain diuji/menit → 26% resolve |
| HTTP probe konkurensi 300, timeout 8s | ~53 host/detik |
| Live rate pada host ter-resolve | **47%** |

Presisinya tinggi karena asalnya bukan tebakan: negara sudah menyatakan domain itu judi.

### B. Permukaan path: satu situs = puluhan entri sah

Aturan resmi mempertahankan **path** secara case-sensitive dan menyatakan `site.com` dan `site.com/amp.html` sebagai **dua entri berbeda**. Tool lain berhenti di root domain.

Terukur: **rata-rata 25 entri per host** (maksimum 2.269 path pada satu portal).

Namun ini punya batas yang jujur harus disebut — lihat bagian 3.

### C. Quality gate

Skor leksikon otomatis tidak bisa membedakan halaman konten judi dari *privacy policy* situs yang sama, karena footer situs judi memuat kata "slot/togel/deposit" di **setiap** halaman. R303 mengklasifikasikan bentuk path:

| Tier | Arti | Contoh |
|---|---|---|
| **A** | halaman konten dalam | `/game/slot/joker`, `/category/188bet-slot` |
| **B** | halaman bernama level-1 | `/promotion`, `/sportsbook` |
| **C** | lemah, **tidak pernah dikirim** | `/privacy-policy`, `/login`, `/register`, `/lang/id` |

Terukur: **19,9%** entri yang terkumpul otomatis adalah tier C. Tidak pernah memakan slot submit.

---

## 2. Arsitektur

```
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
              |            path_surface             |   crawl navigasi situs
              |           (pengali skor)            |   sendiri, robots.txt
              +------------------+------------------+   dihormati, dedup isi
                                 |  ~25 entri / host
                                 v
              +------------------+------------------+
              |            quality gate             |   tier A/B/C +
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
              |           submit queues             |---->|     dayh_runner     |
              |        (batch 20 / post)            |     |   jeda 3 detik      |
              +------------------+------------------+     +---------------------+
                                 |
                                 v
              +------------------+------------------+
              |          pipeline (24/7)            |--->  dashboard
              |                                     |      /ws/live (3D realtime)
              +-------------------------------------+
```

Setiap tahap mengukur dirinya; tahap yang berhenti menghasilkan dicatat `WARN`, bukan berputar diam-diam.

---

## 3. Batas yang harus diketahui (jujur)

Ini bukan sistem yang "menang otomatis". Tiga batasan nyata:

**1. Path-level entries berisiko ditolak panitia.**

Aturan dedup memang menghitung empat rute internal satu portal sebagai empat entri. Tapi panitia membuka linknya satu per satu. Diukur pada host terburuk: `vpnslotfafa88.fun` punya **84 entri dengan 1 judul unik** — semuanya halaman identik. Uji simulasi reviewer teliti (uji judul) pada 14 host terbesar memberi **survival rate 78,6%**; tiga host terburuk hanya **17%**.

Mitigasi yang sudah terpasang:

- Host yang semua entrinya berjudul sama dibatasi **1 entri per post**
- Maksimum 4 entri per host per post (dari 20)
- Tier C tidak pernah dikirim

Tapi entri path tetap **bukti lebih lemah** daripada domain root. Antrean saat ini ~15% domain root, ~85% path. Kalau ingin aman, kirim yang root-heavy lebih dulu.

**2. Vektor non-standar saya yang gagal (dibuang, bukan dipaksakan).**

| Vektor | Hasil terukur | Keputusan |
|---|---|---|
| Nameserver reverse-clustering | 4 grup NS berisi ≥3 domain dari 400 | dibuang |
| Certificate SAN siblings | 3 dari 83 cert membawa domain lain | dibuang |
| Reverse-WHOIS | semua email `abuse@` registrar, bukan registrant | dibuang |
| Favicon / kit fingerprint | 65 hash unik dari 66 | dibuang |

Yang bertahan hanya dua (blocklist diferensial + permukaan path), karena keduanya bertumpu pada data yang sudah diadjudikasi negara.

**3. `dayh --live` belum pernah diuji ke form sungguhan.**

Runner sudah punya pengaman (dry-run default, jeda 3s dipersist, validasi ulang, deteksi duplikat), tapi belum ada POST nyata ke kompetisi. Uji satu post kecil sebelum 00.00.

---

## 4. Perintah

| Perintah | Fungsi |
|---|---|
| `r303 serve` | dashboard + penemuan kontinu |
| `r303 continuous` | penemuan kontinu saja |
| `r303 surface --limit 60` | perluas host hidup menjadi semua halaman nyatanya |
| `r303 mine-blocklist --batch 2400` | tambang blocklist Komdigi secara diferensial |
| `r303 export-batch --root-first` | cetak 20 link, domain-root diutamakan |
| `r303 dayh` | **dry-run**: tulis batch siap-tempel tiap 3 detik |
| `r303 dayh --root-first` | posting urutan aman: domain dulu, path belakangan |
| `r303 dayh --live` | posting sungguhan (butuh kontrak form + cookie sesi) |
| `r303 stats` | ringkasan vault |

### Mode urutan batch

Antrean saat ini **15% domain-root, 85% path**. Keduanya sah menurut aturan dedup, tapi domain-root adalah bukti yang tidak bisa dibantah, sedangkan empat rute satu portal bisa dibaca panitia sebagai satu situs. Karena itu ada tiga mode:

| Mode | Perintah | Isi batch (contoh nyata) |
|---|---|---|
| Campur (default) | `r303 export-batch` | 8 root + 12 path, 11 host |
| **Root-first** | `r303 export-batch --root-first --per-host 1` | **20 root, 20 host, 0 path** |
| Ketat | `r303 dayh --root-first --per-host 1` | 20 domain berbeda, maks 1/host |

Untuk hari-H, gunakan `--root-first`: habiskan klaim terkuat lebih dulu.

Script pendukung: `scripts\supervise.py`, `scripts\status.py`, `scripts\backfill_titles.py`, `scripts\queue_mix.py`, `scripts\batch_modes.py`, `scripts\run_day_h.py`.

---

## 5. Runbook Day-H

**Sebelum window.**

```powershell
.\.venv\Scripts\python.exe scripts\status.py      # cek siap-submit
.\.venv\Scripts\python.exe -m r303 dayh           # uji format batch (dry-run)
```

Periksa `data\exports\dayh_queue\`: tiap file ≤20 baris `https://…`, tanpa baris kosong, maks 4 entri/host.

**Saat window buka.** Rebut klaim secepat mungkin — dedup resmi: *yang lebih dulu tercatat yang

memegang link*. Kapasitas form: 20 link/post, jeda 3 detik → hingga 576.000 entri/24 jam.

```powershell
# URUTAN AMAN: domain-root dulu, maks 1 entri per host, parkir untuk tempel
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1

# kalau kontrak form + cookie sesi sudah diisi di .env
.\.venv\Scripts\python.exe -m r303 dayh --root-first --per-host 1 --live
```

Pengaman di `r303/dayh_runner.py`:

- **Dry-run default.** Tidak ada yang dikirim tanpa kontrak form eksplisit.
- Jeda 3 detik pada jam monotonik **dan dipersist** lintas restart.
- Validasi ulang aturan resmi tepat sebelum kirim.
- Sukses butuh penanda positif (`berhasil/sukses/diterima/…`).
- Penanda duplikat = link hilang → `CLAIMED_OTHER`, **tidak pernah dikirim ulang**.
- `2xx` tanpa penanda → diparkir untuk manusia, bukan ditebak.

---

## 6. Kepatuhan

- **Pasif saja.** Hanya GET publik terhadap halaman yang dipublikasikan situs itu sendiri.
- **robots.txt dihormati** pada crawl permukaan.
- Tidak ada path yang direkayasa: setiap kandidat berasal dari `href` on-site.
- `solve_cloudflare` dimatikan secara default; halaman yang menantang diparkir, bukan dipaksa.
- Tujuannya menghasilkan bukti; pemblokiran adalah keputusan otoritas.

---

## 7. Status pengujian

`22 passed` — mencakup tidak-raise pada input adversarial, pemulihan payload lintas restart, deteksi 200-"Duplicate", preservasi jeda 3 detik, dan verifier yang tidak lagi membakar baris pada 403/5xx.

Lihat [AUDIT.md](AUDIT.md) untuk audit kritis sistem awal (8 bug submission, XSS, risiko diskualifikasi, analisis 1,89 juta blocklist).

---

## 8. Skill untuk agent AI

Tool ini dibungkus sebagai **skill agent** portabel: satu folder Markdown yang bisa langsung
dipakai agent mana pun (Claude Code, Codex, Cursor, DSH, dan sejenisnya) tanpa membaca kode
sumber.

### Isi

```
skill/r303/
  SKILL.md                 entry point: mental model, non-negotiables, router referensi
  references/
    cli.md                 semua perintah + flag
    discovery.md           cara host ditemukan, yield terukur, vektor yang DITOLAK
    verification.md        siklus status, grade, quality gate, distinctness
    submission.md          aturan resmi, batching, keamanan Day-H runner
    dashboard.md           API, WebSocket, latensi, troubleshooting
    operations.md          jalan 24/7, supervisor, mode kegagalan
    measurements.md        semua angka terukur + celah yang jujur
  INSTALL.md               cara pasang di berbagai agent
```

`SKILL.md` adalah satu-satunya file yang dimuat default; referensi diambil sesuai kebutuhan,
sehingga konteks agent tetap kecil.

### Pasang

```powershell
# Windows - ke lokasi skill bersama
Copy-Item -Recurse skill\r303 "$env:USERPROFILE\.agents\skills\r303"

# atau ke Claude Code
Copy-Item -Recurse skill\r303 "$env:USERPROFILE\.claude\skills\r303"
```

```bash
# macOS / Linux
cp -r skill/r303 ~/.agents/skills/
```

Atau pakai paket siap-kirim:

```powershell
.\.venv\Scripts\python.exe scripts\package_skill.py   # dist/r303-skill.zip
```

### Validasi

```powershell
.\.venv\Scripts\python.exe scripts\validate_skill.py
```

Memeriksa frontmatter YAML, `name` cocok dengan nama direktori, panjang dan kata kunci
`description`, semua file referensi yang dirujuk benar-benar ada, dan tidak ada kerusakan
encoding.

### Kenapa ini portabel

- Tidak ada path pengguna yang di-hardcode - agent diarahkan menemukan checkout sendiri
- Tidak mengasumsikan perintah global terpasang (`python -m r303` ditampilkan)
- Tidak terikat skema tool-calling agent tertentu

### Apa yang bisa dilakukan agent dengan skill ini

- menjalankan pipeline penemuan dan menafsirkan hasilnya
- menilai apakah suatu temuan bukti kuat atau lemah
- menyusun batch submit yang memaksimalkan entri valid
- mendiagnosa tahap yang macet atau counter yang salah
- menjelaskan batas terukur dan vektor yang sudah ditolak, bukan mengusulkannya lagi
