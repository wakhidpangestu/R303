# Verification, Allowlists, and Quality Gates

## Status lifecycle

```text
CANDIDATE --verify--> VERIFIED
    |
    +-- 404 / 410 ---------------------> DEAD
    +-- confirmed benign / allowlisted -> REJECTED
    +-- transient (403/429/5xx/None) --> stays CANDIDATE (retry counter increments)
```

- **`DEAD`** is reserved for definitive HTTP `404`/`410` responses.
- **`REJECTED`** is reserved for allowlisted domains or a confirmed `SAFE` verdict on a body
  that was actually fetched.
- **Transient failures (`403`, `429`, `5xx`, timeout/`None`, Cloudflare challenge)** never burn
  a candidate; they increment the retry counter up to `MAX_VERIFY_RETRIES = 4`, then mark the
  grade `FLAKY_TRANSIENT` while keeping `status = 'CANDIDATE'`.

## Verification grades (`verify_grade` column)

| Grade | Meaning |
|---|---|
| `UNVERIFIED` | Discovered, not yet probed |
| `PASS_1_HTTP` | One successful live probe (header/title-level evidence) |
| `PASS_2_CONSISTENT` | Two independent resolver/temporal passes agreed |
| `BOUNTY_LOCKED_3X` | Highest confidence: 3-pass deterministic verification with live body evidence and SHA-256 content hash (historical column enum name retained for DB schema compatibility) |
| `FLAKY_TRANSIENT` | Intermittently reachable or behind challenge; retained for retry/review |

**Immutability rule:** `verify_passes` records the actual number of completed passes, and
re-verification (`reverify-all`) never downgrades an existing `BOUNTY_LOCKED_3X` row.

## Multi-category classification & allowlists (`r303/lexicon.py`)

R303 scores both domain/path signals and fetched HTML (`<title>` + body text) with zero-width,
NFKC homoglyph, and leetspeak normalization (`sl0t g4c0r`) across four threat categories:

- **`JUDOL`**: Indonesian slot, togel, casino, sportsbook, QRIS/DANA/OVO deposit CTAs
- **`DEFACEMENT_JUDOL`**: Gambling content injected on `.go.id`, `.ac.id`, `.sch.id`, `.desa.id`, `.or.id`
- **`PHISHING_ID`**: Impersonation of Indonesian banks (BRImo, KlikBCA, Livin, BNI, BSI), e-wallets (DANA Kaget), or government portals (e-tilang, bansos, BPJS, Bea Cukai, DJP)
- **`PINJOL_ILEGAL`**: Unlicensed online lenders ("tanpa BI checking / SLIK OJK", "cukup KTP langsung cair", "unduh APK pinjol", "tanpa DC lapangan")

### Built-in false-positive protections
1. **`SAFE_ROOT_DOMAINS` allowlist:** Protects Indonesian national media (`kompas.com`,
   `detik.com`, `tempo.co`, etc.), official banks and e-wallets (`bri.co.id`, `bca.co.id`,
   `bankmandiri.co.id`, `dana.id`, `ovo.id`, `gopay.co.id`), regulators (`ojk.go.id`,
   `bi.go.id`, `ppatk.go.id`, `pajak.go.id`, `komdigi.go.id`), and **OJK-licensed P2P fintech
   lenders** (`kredivo.com`, `akulaku.com`, `adakami.id`, `indodana.id`, `kreditpintar.com`,
   `modalku.co.id`, `amartha.com`, `tunaiku.com`, `julo.co.id`, `easycash.id`,
   `rupiahcepat.co.id`, `danamas.co.id`, `asetku.co.id`, `singa.id`).
2. **Anti-educational / news / OJS guard:** Prevents university repositories, OJS journals,
   KKN articles, police news, and anti-judol/anti-pinjol awareness pages from being misclassified.
3. **Bio-link & shared platform rules:** Root homepages of `heylink.me`, `linktr.ee`,
   `pages.dev`, `vercel.app`, etc. are always protected; only malicious tenant paths/subdomains
   can be scored.

## Evidence quality gate (`r303/quality.py`)

Automatic keyword scoring alone cannot distinguish an active gambling/pinjol content page
from a site's `/privacy-policy` or `/login` page (whose footer repeats the same keywords).
`classify_path()` assigns both a `tier` and a `hard_reject` flag:

| Classification | Flag | Examples | Handling |
|---|---|---|---|
| **Tier A** | `is_weak=False`, `hard_reject=False` | `/game/slot/joker`, `/category/188bet`, root domain | Highest priority |
| **Tier B** | `is_weak=False`, `hard_reject=False` | `/promotion`, `/sportsbook`, named landing page | Normal priority |
| **Tier C (soft weak)** | `is_weak=True`, `hard_reject=False` | `/privacy-policy`, `/terms`, `/login`, `/register`, `/lang/id`, `/contact-us`, app-shell | Never auto-promoted by `promote_fully_observed` |
| **`hard_reject`** | `is_weak=True`, `hard_reject=True` | Shortener hosts (`bit.ly`, `heylink.me`, `linktr.ee`), parked/for-sale domains (`Sedo`, `Dan.com`), Apache/Nginx directory listings | Permanently excluded from verified promotions and curated exports |

### Title distinctness gate
Rows whose `<title>` duplicates another URL on the same host are ranked below title-distinct
rows. Hosts where every observed route renders a single identical title are treated as one
single-page portal rather than dozens of distinct pages.

To improve title coverage on older rows without overwriting existing titles:

```powershell
.\.venv\Scripts\python.exe scripts\backfill_titles.py --limit 1200 --concurrency 50
```

## Weighted Indonesian locale validator (`r303/validator.py`)

For standalone content validation (e.g., distinguishing genuine Indonesian-targeted illegal
sites from foreign casinos in Thai, German, or English):

- Uses a linear-time `O(N)` `HTMLParser` (immune to `<script>` regex backtracking), extracts
  `<meta>`, `<img alt>`, and `__NEXT_DATA__` / JSON-LD strings, and applies `normalize_obfuscated_text`.
- Enforces `is_allowlisted()`, anti-edu/news guards, multi-level Indonesian TLD matching
  (`.co.id`, `.ac.id`, `.go.id`, etc.), body-level Cloudflare/Turnstile challenge detection,
  and returns `Verdict.RETRY` (never `INVALID`) when `status is None`.

## Deep DOM & optional AI second-opinion (`r303/ai_verifier.py`)

- Works fully offline with zero API keys via local Deep DOM forensic scoring.
- When `DEEPSEEK_API_KEY` or `GEMINI_API_KEY` is configured, borderline cases (`score 30..64`)
  can be sent for structured JSON second-opinion review.
- **Prompt-injection hardening:** Untrusted scraped URLs, titles, and body excerpts are wrapped
  in `<untrusted_page_data>` delimiters, and an LLM `SAFE` response is prevented from overriding
  high-confidence local DOM detections (`score >= 65` without educational/academic markers).
- `DEEPSEEK_BASE_URL` is restricted to HTTPS allowlisted provider hosts (`api.deepseek.com`,
  `api.openai.com`, `generativelanguage.googleapis.com`, `openrouter.ai`).
