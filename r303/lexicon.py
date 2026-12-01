"""Indonesian anti-judol / phishing / pinjol lexicon, anti-edu/news guard, bio-link rules, and allowlist."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from r303.normalize import canonicalize_url, is_gov_edu_host, unwrap_redirect_url

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
})

# Bio-link / link-in-bio platforms heavily abused by Indonesian judol syndicates for Link Alternatif hubs.
# Root homepages (empty path) and platform system routes are strictly protected; tenant paths/subdomains are allowed.
BIOLINK_HUB_DOMAINS: frozenset[str] = frozenset({
    "heylink.me",
    "linktr.ee",
    "mez.ink",
    "bio.site",
    "lynk.id",
    "taplink.cc",
    "campsite.bio",
    "carrd.co",
    "lit.link",
    "beacons.ai",
    "solo.to",
    "biolinky.co",
    "msha.ke",
    "snipfeed.co",
    "desty.page",
})

PATH_ONLY_HUB_DOMAINS: frozenset[str] = frozenset({
    "heylink.me",
    "linktr.ee",
    "mez.ink",
    "bio.site",
    "lynk.id",
    "taplink.cc",
    "campsite.bio",
    "lit.link",
    "beacons.ai",
    "solo.to",
    "biolinky.co",
    "msha.ke",
    "snipfeed.co",
    "desty.page",
    "sites.google.com",
})

SUBDOMAIN_SHARED_ROOTS: frozenset[str] = frozenset({
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "github.io",
    "gitlab.io",
    "surge.sh",
    "blogspot.com",
    "wordpress.com",
    "webflow.io",
    "carrd.co",
    "canva.site",
})

HUB_RESERVED_PREFIXES: tuple[str, ...] = (
    "/login",
    "/signin",
    "/signup",
    "/register",
    "/pricing",
    "/privacy",
    "/terms",
    "/about",
    "/contact",
    "/help",
    "/faq",
    "/blog",
    "/features",
    "/templates",
    "/discover",
    "/marketplace",
    "/admin",
    "/dashboard",
    "/cookie",
    "/_next/",
    "/static/",
    "/assets/",
    "/cdn-cgi/",
)

NON_HTML_ASSET_EXTS: tuple[str, ...] = (
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".zip",
    ".rar",
    ".7z",
    ".gz",
    ".tar",
    ".mp4",
    ".mp3",
    ".avi",
    ".mkv",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".xml",
    ".json",
    ".csv",
)

# Strict safe allowlist: major ID media, official banks/ewallets, major tech/social/CDN platforms.
SAFE_ROOT_DOMAINS: frozenset[str] = frozenset({
    # Indonesian news & media
    "kompas.com",
    "kompas.id",
    "detik.com",
    "cnnindonesia.com",
    "tribunnews.com",
    "liputan6.com",
    "tempo.co",
    "cnbcindonesia.com",
    "antaranews.com",
    "tirto.id",
    "suara.com",
    "okezone.com",
    "kumparan.com",
    "bisnis.com",
    "kontan.co.id",
    "republika.co.id",
    "sindonews.com",
    "merdeka.com",
    "viva.co.id",
    "katadata.co.id",
    # Official Indonesian banks & e-wallets
    "bri.co.id",
    "bca.co.id",
    "klikbca.com",
    "bankmandiri.co.id",
    "bni.co.id",
    "btn.co.id",
    "bankbsi.co.id",
    "dana.id",
    "ovo.id",
    "gopay.co.id",
    "gojek.com",
    "bi.go.id",
    "ojk.go.id",
    "ppatk.go.id",
    "pajak.go.id",
    "komdigi.go.id",
    "kominfo.go.id",
    # OJK-licensed Indonesian P2P / fintech lenders (prevent false positives on PINJOL_ILEGAL)
    "kredivo.com",
    "akulaku.com",
    "adakami.id",
    "indodana.id",
    "kreditpintar.com",
    "modalku.co.id",
    "amartha.com",
    "tunaiku.com",
    "julo.co.id",
    "easycash.id",
    "rupiahcepat.co.id",
    "danamas.co.id",
    "asetku.co.id",
    "singa.id",
    # Big tech, social, marketplaces & CDNs
    "google.com",
    "google.co.id",
    "googleapis.com",
    "gstatic.com",
    "googletagmanager.com",
    "google-analytics.com",
    "doubleclick.net",
    "youtube.com",
    "youtu.be",
    "github.com",
    "githubusercontent.com",
    "wikipedia.org",
    "wikimedia.org",
    "instagram.com",
    "tiktok.com",
    "facebook.com",
    "fb.com",
    "x.com",
    "twitter.com",
    "linkedin.com",
    "tokopedia.com",
    "shopee.co.id",
    "lazada.co.id",
    "blibli.com",
    "bukalapak.com",
    "cloudflare.com",
    "cloudflareinsights.com",
    "jsdelivr.net",
    "cdnjs.com",
    "unpkg.com",
    "w3.org",
    "schema.org",
    "ampproject.org",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "whatsapp.com",
    "wa.me",
    "telegram.org",
    "t.me",
    "livechat.com",
    "livechatinc.com",
    "tawk.to",
    "jivochat.com",
    "stripe.com",
    "sentry.io",
    "intercom.io",
    "hotjar.com",
    "clarity.ms",
    "onetrust.com",
    "cookielaw.org",
    "fontawesome.com",
    "vimeo.com",
    "spotify.com",
    "soundcloud.com",
    "discord.com",
    "discord.gg",
    "pinterest.com",
    "amazonaws.com",
    "azurewebsites.net",
    "windows.net",
})

# Weighted domain/URL slug patterns (regex, weight, label)
DOMAIN_JUDOL_SIGNALS: tuple[tuple[str, int, str], ...] = (
    (r"\bslot\s*gacor\b|slotgacor", 45, "slotgacor"),
    (r"\bmaxwin\b|maxw1n", 40, "maxwin"),
    (r"\brtp\s*live\b|rtplive|rtpslot", 40, "rtplive"),
    (r"\btogel\b|totomacau|toto\s*macau|togelhk|togelsgp|togelsdy|\btoto\b|[a-z0-9]{3,14}toto\b", 38, "togel"),
    (r"\blink\s*alternatif\b|linkalternatif", 35, "linkalternatif"),
    (r"\bgacor\b", 32, "gacor"),
    (r"\bslot\b|slots", 26, "slot"),
    (r"\bzeus\b|olympus|mahjong|scatter|rungkad|jp\s*max", 28, "slot_theme"),
    (r"\bjudol\b|judi\s*online|judionline", 42, "judol"),
    (r"\bsbobet\b|idnpoker|idnsport|pay4d|nexusengine|sv388|sabung\s*ayam|\bpkv\b|infini88", 40, "provider_judol"),
    (r"\bdewagg\b|dewa\s*slot|raja\s*slot|juragan\s*slot|mpo\d+|slot\d{2,4}|gacor\d{2,4}|toto\d{2,4}|hokage\d*|hoki\d{2,4}|cuan\d{2,4}|\b[a-z]{3,12}(?:4d|88|77|138|168|303|777|888)\b|\b(?!(?:alpha|sor|ti|sher)bet\b)[a-z]{3,12}bet\b", 34, "brand_judol"),
    (r"\bcasino\b|kasino|baccarat|roulette|bola88|taruhan", 26, "casino"),
    (r"\bdeposit\s*dana\b|slot\s*qris|slot\s*dana|slot\s*pulsa", 38, "deposit_slot"),
    (r"\bbet\d{2,4}\b|wede|wd\d{2,4}|jp\d{2,4}|win\d{2,4}", 18, "bet_numeric"),
)

DOMAIN_PHISHING_ID_SIGNALS: tuple[tuple[str, int, str], ...] = (
    (r"brimo|bri-?online|ib-?bri|bni-?mobile|livin-?mandiri|klik-?bca|mybca|bca-?mobile|bsi-?mobile", 36, "bank_phish_id"),
    (r"dana-?kaget|danakaget|klaim-?dana|ovo-?hadiah|gopay-?gratis|shopeepay-?gratis|saldo-?dana", 40, "ewallet_phish_id"),
    (r"etilang|e-?tilang|tilang-?kejaksaan|bansos-?kemensos|cekbansos|bpjs-?kesehatan|beacukai|bea-?cukai|cukai-?resmi|djp-?pajak|coretax-?pajak", 35, "gov_phish_id"),
    (r"kur-?bri|pinjaman-?bri|daftar-?bansos|subsidi-?bbm|kartu-?prakerja|undian-?bri|gebyar-?bri|poin-?telkomsel", 30, "scam_phish_id"),
)

DOMAIN_PINJOL_SIGNALS: tuple[tuple[str, int, str], ...] = (
    (r"pinjol|pinjaman-?online|pinjaman-?kilat|pinjaman-?cepat|pinjam-?cepat|pinjam-?duit|pinjam-?uang", 36, "pinjol_brand"),
    (r"dana-?kilat|kredit-?cepat|uang-?instan|cair-?cepat|modal-?kilat|tunai-?cepat|dompet-?kilat|kas-?cepat|uang-?kilat|modal-?instan|dana-?darurat|dana-?mudah|kredit-?instan", 34, "pinjol_lender"),
    (r"pinjam-?tanpa-?ktp|tanpa-?bi-?checking|cair-?5-?menit|apk-?pinjol|pinjol-?ilegal|pinjol-?mudah", 38, "pinjol_pitch"),
)

# Page title + body content signals (strong Indonesian illegal web evidence)
PAGE_JUDOL_STRONG: tuple[tuple[str, int, str], ...] = (
    (r"slot\s+gacor", 35, "slot gacor"),
    (r"\bmaxwin\b", 28, "maxwin"),
    (r"rtp\s+live|rtp\s+slot|bocoran\s+rtp", 32, "rtp live"),
    (r"link\s+alternatif", 26, "link alternatif"),
    (r"togel\s+(?:hk|sgp|sdy|hongkong|singapore|sydney|online)|toto\s+(?:macau|slot|4d|online)|keluaran\s+(?:hk|sgp|sdy)", 35, "togel"),
    (r"pragmatic\s*play|pg\s*soft|habanero|spadegaming|joker123|microgaming|nolimit\s*city", 30, "slot_provider"),
    (r"gates\s+of\s+olympus|mahjong\s+ways|starlight\s+princess|sweet\s+bonanza|kakek\s+zeus|scatter\s+hitam", 32, "slot_game"),
    (r"deposit\s+(?:qris|dana|ovo|gopay|pulsa|\d+\s*(?:rb|ribu|k))|dep0sit\s+(?:qris|dana|pulsa)|depo\s+(?:dana|qris|pulsa|10k|5k|20k)|minimal\s+deposit", 32, "deposit_ewallet"),
    (r"withdraw|wd\s+cepat|garansi\s+kekalahan|anti\s+rungkad|bonus\s+new\s+member|turnover", 24, "judol_promo"),
    (r"\bsbobet\b|sabung\s+ayam|\bsv388\b|\bpay4d\b|\bidnpoker\b|\bnexus\s*engine\b|\bmpo\s*slot\b|\binfini88\b", 35, "judol_platform"),
    (r"daftar\s+(?:slot|sekarang|akun\s+(?:vip|pro|gacor))|login\s+slot|situs\s+judi|agen\s+(?:slot|togel)|bandar\s+(?:togel|slot|bola|toto)", 34, "situs_judi"),
    (r"jackpot\s+(?:terbesar|hari\s+ini|slot|jutaan)|pola\s+gacor|jam\s+gacor", 26, "pola_gacor"),
)

PAGE_PHISHING_ID_STRONG: tuple[tuple[str, int, str], ...] = (
    (r"(?:login|verifikasi|aktivasi|blokir|perbarui)\s+(?:brimo|klikbca|livin|bni\s+mobile|rekening\s+bri|bca|mandiri)", 35, "bank_login_phish"),
    (r"(?:klaim|ambil|dapat)\s+(?:dana\s+kaget|saldo\s+dana\s+gratis|hadiah\s+dana)", 38, "dana_kaget_phish"),
    (r"(?:bayar|cek)\s+(?:e-?tilang|denda\s+tilang)|kejaksaan\s+ri.*tilang", 32, "etilang_phish"),
    (r"(?:cek|daftar|pencairan)\s+(?:bansos|blt|pkh|bpnt|bpjs)", 28, "bansos_phish"),
    (r"(?:tarif|perubahan\s+tarif)\s+(?:bri|bca|mandiri|bni|transfer).*?(?:pin|otp|cvv|kartu\s+atm)", 40, "otp_phish"),
    (r"masukkan\s+(?:pin|kode\s+otp|user\s*id\s+dan\s+password)", 28, "credential_harvest"),
)

PAGE_PINJOL_STRONG: tuple[tuple[str, int, str], ...] = (
    (r"pinjaman\s+online\s+(?:cepat\s+cair|tanpa\s+agunan|langsung\s+cair|bunga\s+rendah|mudah\s+cair|tanpa\s+jaminan)", 34, "pinjol_promo"),
    (r"(?:limit|plafon)\s+pinjaman.*?(?:juta|cair\s+5\s+menit|tanpa\s+agunan)", 30, "pinjol_limit"),
    (r"tanpa\s+(?:bi\s+checking|slik\s+ojk|verifikasi\s+wajah|slip\s+gaji|survei)|cukup\s+ktp\s+(?:langsung\s+)?cair", 36, "pinjol_no_slik"),
    (r"(?:unduh|download|install)\s+apk\s+(?:pinjol|pinjaman|dana\s+kilat|kredit\s+cepat)", 38, "pinjol_apk"),
    (r"(?:ajukan|daftar)\s+pinjaman\s+(?:sekarang|online|kilat)|pencairan\s+(?:instan|5\s+menit|langsung\s+ke\s+(?:rekening|dana|ovo))", 30, "pinjol_cta"),
    (r"pinjol\s+(?:langsung\s+cair|mudah\s+cair|terbaru|cepat\s+cair|tanpa\s+dc\s+lapangan)", 38, "pinjol_illegal_phrase"),
)

# Anti-Educational / News / Academic / Law-Enforcement False-Positive Guard
EDU_NEWS_URL_SIGNALS: tuple[tuple[str, str], ...] = (
    (r"(?:^|\.)(?:repository|eprints|digilib|etd|scholar)\.", "academic_repo"),
    (r"/(?:berita|news|siaran-pers|press-release|pengumuman|opini|kkn|edukasi|penyuluhan|sosialisasi)(?:/|-|$)", "news_edu_path"),
    (r"/(?:article|artikel)/(?:view|download)/", "ojs_article"),
    (r"(?:sosialisasi|bahaya[-_]judi|anti[-_]judi|pemberantasan|berantas[-_]jud|edukasi[-_]|penyuluhan|mahasiswa[-_]kkn|skripsi|penelitian|cegah[-_]jud|pencegahan[-_]jud|dampak[-_]jud|larangan[-_]jud|polisi[-_]tangkap|tersangka)", "anti_judol_slug"),
)

EDU_NEWS_CONTENT_SIGNALS: tuple[tuple[str, str], ...] = (
    (r"\bsosialisasi\b", "sosialisasi"),
    (r"bahaya\s+jud(?:i|ol)|dampak\s+(?:negatif\s+|buruk\s+)?jud(?:i|ol)|kecanduan\s+jud(?:i|ol)", "bahaya_judi"),
    (r"pemberantasan\s+jud(?:i|ol)|berantas\s+jud(?:i|ol)|cegah\s+jud(?:i|ol)|pencegahan\s+jud(?:i|ol)|anti\s*[-]?\s*jud(?:i|ol)|satgas\s+(?:pemberantasan\s+)?judi", "pemberantasan"),
    (r"\bedukasi\b|\bpenyuluhan\b|literasi\s+digital", "edukasi"),
    (r"mahasiswa\s+kkn|kuliah\s+kerja\s+nyata|pengabdian\s+(?:kepada\s+)?masyarakat", "mahasiswa_kkn"),
    (r"\bskripsi\b|\btesis\b|\bdisertasi\b|jurnal\s+(?:ilmiah|penelitian|hukum|pendidikan|komunikasi)|\bpenelitian\b|abstrak\b|open\s+journal\s+systems|\bojs\b", "akademik_jurnal"),
    (r"polisi\s+tangkap|ditangkap\s+polisi|\btersangka\b|bareskrim|polda\b|polres\b|ancaman\s+pidana|pasal\s+\d+\s+kuhp", "berita_hukum"),
    (r"\bberita\b.*(?:judi\s+online|judol|blokir|komdigi|kominfo)|komdigi\s+blokir|kominfo\s+blokir", "berita_media"),
)

# Explicit Transactional Gambling CTA signals that override educational/OJS footers on real defacements
TRANSACTIONAL_GAMBLING_CTA_SIGNALS: tuple[tuple[str, str], ...] = (
    (r"daftar\s+sekarang|klik\s+daftar|daftar\s+slot|daftar\s+akun\s+(?:vip|pro|gacor)", "cta_daftar"),
    (r"\bdaftar\b.*\b(?:maxwin|deposit|depo|withdraw|qris)\b|\b(?:deposit|depo)\b.*\bdaftar\b", "cta_daftar_depo"),
    (r"login\s+(?:slot|alternatif|resmi|sekarang|disini|vip)|link\s+login\s+resmi", "cta_login"),
    (r"deposit\s+(?:qris|dana|ovo|gopay|pulsa|\d+\s*(?:rb|ribu|k))|dep0sit\s+(?:qris|dana)|depo\s+(?:qris|dana|pulsa|5k|10k|20k)", "cta_deposit_qris"),
    (r"minimal\s+deposit|min\s+depo", "cta_min_deposit"),
    (r"rtp\s+live\s+hari\s+ini|bocoran\s+rtp\s+(?:slot|hari\s+ini|akurat)", "cta_rtp_live"),
    (r"link\s+alternatif\s+(?:resmi|terbaru|login)", "cta_link_alt"),
    (r"\bwithdraw\b|wd\s+cepat|garansi\s+kekalahan|bonus\s+new\s+member", "cta_withdraw"),
)

EXPLICIT_JUDOL_SLUG_OVERRIDE_RE = re.compile(
    r"(?:slot[-_]?gacor|maxwin|rtp[-_]?live|toto[-_]?4d|slot88|gacor88|sbobet|pay4d|link[-_]?alternatif|deposit[-_]?qris)",
    re.IGNORECASE,
)

BLOCK_OR_PARKED_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"internet\s*positif|internetpositif", "ISP_BLOCK_INTERNETPOSITIF"),
    (r"trust\s*positif|trustpositif", "KOMDIGI_BLOCK_TRUSTPOSITIF"),
    (r"aduan\s*konten|aduankonten", "KOMDIGI_BLOCK_ADUANKONTEN"),
    (r"laman\s*labuh|lamanlabuh", "ISP_BLOCK_LAMANLABUH"),
    (r"situs\s+ini\s+(?:telah\s+)?diblokir|website\s+blocked\s+by\s+(?:kominfo|komdigi|government)", "KOMDIGI_BLOCK_PAGE"),
    (r"kominfo\.go\.id|komdigi\.go\.id", "KOMDIGI_BLOCK_REDIRECT"),
    (r"domain\s+(?:is\s+)?for\s+sale|buy\s+this\s+domain|inquire\s+about\s+this\s+domain", "PARKED_FOR_SALE"),
    (r"sedoparking|bodis\.com|dan\.com/buy-domain|hugedomains|afternic|parkingcrew", "PARKED_DOMAIN"),
)

SOFT_404_PATTERNS: tuple[str, ...] = (
    "404 not found",
    "page not found",
    "halaman tidak ditemukan",
    "laman tidak ditemukan",
    "403 forbidden",
    "default web site page",
    "apache2 ubuntu default page",
    "welcome to nginx",
)

CLOUDFLARE_CHALLENGE_PATTERNS: tuple[str, ...] = (
    "just a moment...",
    "one moment, please",
    "mohon tunggu sebentar",
    "tunggu sebentar...",
    "attention required! | cloudflare",
    "checking your browser before accessing",
    "cf-browser-verification",
    "challenge-platform",
    "enable javascript and cookies to continue",
)

LINK_ALT_TEXT_RE = re.compile(
    r"(?:link\s*alternatif|alternatif|daftar|login|rtp|mirror|resmi|slot|masuk|vip|main\s*sekarang|kunjungi|akses)",
    re.IGNORECASE,
)
META_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\";>\s]+)", re.IGNORECASE)
RAW_HTTPS_URL_RE = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&()*+,;=%-]{8,280}")


@dataclass(slots=True)
class DomainScore:
    score: int
    category: str
    matched_terms: list[str]


@dataclass(slots=True)
class PageScore:
    score: int
    category: str
    matched_terms: list[str]
    evidence_snippet: str
    blocked_or_parked: str | None


def normalize_obfuscated_text(text: str) -> tuple[str, str]:
    """Return (nfkc_lower, leet_decoded) with zero-width chars stripped."""
    if not text:
        return "", ""
    nfkc = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", nfkc).lower()
    collapsed = re.sub(r"\s+", " ", cleaned).strip()
    leet = collapsed.translate(_LEET_MAP)
    return collapsed, leet


def is_non_html_asset_path(path: str) -> bool:
    if not path:
        return False
    low = path.lower().rstrip("/")
    return any(low.endswith(ext) for ext in NON_HTML_ASSET_EXTS)


def is_biolink_hub_host(host: str, root_domain: str = "") -> bool:
    h = host.lower().rstrip(".")
    rd = (root_domain or h).lower().rstrip(".")
    return h in BIOLINK_HUB_DOMAINS or rd in BIOLINK_HUB_DOMAINS


def is_allowlisted(host: str, root_domain: str, path: str = "") -> bool:
    """Strictly protect legitimate media, banks, tech giants, root .go.id/.ac.id/.sch.id, and bare bio-link roots.

    Notes:
    - .ac.id/.go.id/.sch.id/.desa.id/.or.id/.ponpes.id/.mil.id are ONLY allowed through when path is non-empty.
    - Bio-link & shared page hosts (heylink.me, linktr.ee, mez.ink, sites.google.com, etc.) reject bare root "/"
      and platform routes (/login, /pricing, etc.), while allowing non-empty user hub paths (e.g. heylink.me/slot88).
    """
    h = host.lower().rstrip(".")
    rd = root_domain.lower().rstrip(".")
    norm_path = (path or "").strip()
    low_path = norm_path.lower()

    if is_non_html_asset_path(low_path):
        return True

    # Handle sites.google.com BEFORE generic google.com root allowlist
    if h == "sites.google.com":
        if not norm_path or norm_path == "/" or not low_path.startswith("/view/"):
            return True
        slug = low_path[len("/view/") :].strip("/")
        return not bool(slug)

    # Path-based bio-link hubs: reject root homepage & platform routes, allow tenant paths
    if h in PATH_ONLY_HUB_DOMAINS or rd in PATH_ONLY_HUB_DOMAINS:
        if not norm_path or norm_path == "/":
            return True
        if any(low_path == pref.rstrip("/") or low_path.startswith(pref) for pref in HUB_RESERVED_PREFIXES):
            return True
        return False

    # Subdomain-based shared hosts (carrd.co, wordpress.com, my.canva.site): require a tenant subdomain
    if rd in SUBDOMAIN_SHARED_ROOTS:
        if h == rd or h in ("www." + rd, "my.canva.site"):
            return True
        return False

    if rd in SAFE_ROOT_DOMAINS or h in SAFE_ROOT_DOMAINS:
        return True

    if is_gov_edu_host(h):
        # Protect clean root homepages of gov/edu institutions; non-empty paths are evaluated for defacement.
        return not bool(norm_path and norm_path != "/")

    return False


def detect_block_or_parked(title: str = "", body: str = "", final_url: str = "") -> str | None:
    """Detect Indonesian ISP/Komdigi block pages or parked/for-sale domains."""
    combined = f"{title} {final_url} {body[:4000]}"
    norm, _ = normalize_obfuscated_text(combined)
    for pattern, reason in BLOCK_OR_PARKED_PATTERNS:
        if re.search(pattern, norm, re.IGNORECASE):
            return reason
    return None


def is_cloudflare_challenge(http_status: int | None, title: str = "", body: str = "") -> bool:
    """Detect whether response looks like a Cloudflare / anti-bot interstitial."""
    norm, _ = normalize_obfuscated_text(f"{title} {body[:3000]}")
    if any(pat in norm for pat in CLOUDFLARE_CHALLENGE_PATTERNS):
        return True
    if http_status in (403, 503) and ("cloudflare" in norm or "cf-ray" in norm or not title.strip()):
        return True
    return False


def _match_rules(rules: tuple[tuple[str, int, str], ...], raw_norm: str, leet_norm: str) -> tuple[int, list[str]]:
    score = 0
    matched: list[str] = []
    for pattern, weight, label in rules:
        if re.search(pattern, raw_norm, re.IGNORECASE) or re.search(pattern, leet_norm, re.IGNORECASE):
            score += weight
            matched.append(label)
    return score, matched


def _detect_edu_news_context(url_str: str, title_norm: str, body_norm: str) -> list[str]:
    hits: list[str] = []
    low_url = url_str.lower()
    for pat, label in EDU_NEWS_URL_SIGNALS:
        if re.search(pat, low_url, re.IGNORECASE):
            hits.append(label)
    combined_text = f"{title_norm} {body_norm}"
    for pat, label in EDU_NEWS_CONTENT_SIGNALS:
        if re.search(pat, combined_text, re.IGNORECASE):
            hits.append(label)
    return list(dict.fromkeys(hits))


def _detect_transactional_ctas(title_raw: str, title_leet: str, body_raw: str, body_leet: str) -> list[str]:
    hits: list[str] = []
    combined_raw = f"{title_raw} {body_raw}"
    combined_leet = f"{title_leet} {body_leet}"
    for pat, label in TRANSACTIONAL_GAMBLING_CTA_SIGNALS:
        if re.search(pat, combined_raw, re.IGNORECASE) or re.search(pat, combined_leet, re.IGNORECASE):
            hits.append(label)
    return list(dict.fromkeys(hits))


def score_domain(host: str, path: str = "", root_domain: str = "") -> DomainScore:
    """Fast heuristic score on domain + URL path for CertStream, crt.sh, and passive URL lists."""
    rd = root_domain or host
    if is_allowlisted(host, rd, path):
        return DomainScore(score=0, category="SAFE", matched_terms=[])

    full_url_slug = f"{host}{path}".lower()
    # Guard against educational / anti-judol news URLs right at intake unless explicit judol promo slug overrides
    if any(re.search(pat, full_url_slug, re.IGNORECASE) for pat, _ in EDU_NEWS_URL_SIGNALS):
        if not EXPLICIT_JUDOL_SLUG_OVERRIDE_RE.search(path or ""):
            return DomainScore(score=0, category="SAFE", matched_terms=[])

    target = f"{host} {path}".replace("-", " ").replace("_", " ").replace("/", " ")
    raw_norm, leet_norm = normalize_obfuscated_text(target)

    judol_score, judol_terms = _match_rules(DOMAIN_JUDOL_SIGNALS, raw_norm, leet_norm)
    phish_score, phish_terms = _match_rules(DOMAIN_PHISHING_ID_SIGNALS, raw_norm, leet_norm)
    pinjol_score, pinjol_terms = _match_rules(DOMAIN_PINJOL_SIGNALS, raw_norm, leet_norm)

    if is_gov_edu_host(host):
        if judol_score > 0:
            # Non-empty path on .ac.id/.go.id/.sch.id with judol slug signals -> DEFACEMENT_JUDOL
            return DomainScore(score=min(100, judol_score + 15), category="DEFACEMENT_JUDOL", matched_terms=judol_terms)
        return DomainScore(score=0, category="SAFE", matched_terms=[])

    best_score = max(judol_score, phish_score, pinjol_score)
    if best_score == 0:
        return DomainScore(score=0, category="UNKNOWN", matched_terms=[])

    if judol_score >= phish_score and judol_score >= pinjol_score:
        return DomainScore(score=min(100, judol_score), category="JUDOL", matched_terms=judol_terms)
    if phish_score >= pinjol_score:
        return DomainScore(score=min(100, phish_score), category="PHISHING_ID", matched_terms=phish_terms)
    return DomainScore(score=min(100, pinjol_score), category="PINJOL_ILEGAL", matched_terms=pinjol_terms)


def score_page(
    host: str,
    path: str,
    title: str = "",
    body: str = "",
    final_url: str = "",
    root_domain: str = "",
) -> PageScore:
    """Full content + domain + URL scoring for Stage C verification with strict anti-edu/news guard."""
    rd = root_domain or host
    if is_allowlisted(host, rd, path):
        return PageScore(
            score=0,
            category="SAFE",
            matched_terms=[],
            evidence_snippet="Protected by strict safe allowlist",
            blocked_or_parked=None,
        )

    blocked_reason = detect_block_or_parked(title=title, body=body, final_url=final_url)
    if blocked_reason:
        return PageScore(
            score=0,
            category="BLOCKED_OR_PARKED",
            matched_terms=[],
            evidence_snippet=f"Filtered: {blocked_reason} | title={title[:100]}",
            blocked_or_parked=blocked_reason,
        )

    # Check if final_url redirected onto a clean allowlisted homepage (e.g. kampus.ac.id/slot -> kampus.ac.id/)
    if final_url:
        final_norm = canonicalize_url(final_url)
        if final_norm and is_allowlisted(final_norm.host, final_norm.root_domain, final_norm.path):
            return PageScore(
                score=0,
                category="BLOCKED_OR_PARKED",
                matched_terms=[],
                evidence_snippet=f"Redirected to allowlisted root ({final_norm.canonical_key})",
                blocked_or_parked="REDIRECTED_TO_ALLOWLIST_ROOT",
            )

    domain_res = score_domain(host, path, rd)

    title_raw, title_leet = normalize_obfuscated_text(title)
    body_raw, body_leet = normalize_obfuscated_text(body[:20000])

    # Soft-404 / default server page check when page has no gambling title
    t_j_score, t_j_terms = _match_rules(PAGE_JUDOL_STRONG, title_raw, title_leet)
    b_j_score, b_j_terms = _match_rules(PAGE_JUDOL_STRONG, body_raw, body_leet)
    content_judol_score = int(t_j_score * 1.35) + b_j_score

    if content_judol_score == 0 and title_raw and any(pat in title_raw for pat in SOFT_404_PATTERNS):
        return PageScore(
            score=0,
            category="BLOCKED_OR_PARKED",
            matched_terms=[],
            evidence_snippet=f"Soft-404 / error page: title={title[:100]}",
            blocked_or_parked="SOFT_404_PAGE",
        )

    # Anti-Educational / News / Research / Police Report Penalty
    edu_news_hits = _detect_edu_news_context(f"{host}{path} {final_url}", title_raw, body_raw)
    cta_hits = _detect_transactional_ctas(title_raw, title_leet, body_raw, body_leet)

    if edu_news_hits and not cta_hits:
        return PageScore(
            score=0,
            category="SAFE",
            matched_terms=[],
            evidence_snippet=f"Filtered educational/news context ({', '.join(edu_news_hits[:5])}) | title={title[:90]}",
            blocked_or_parked=None,
        )

    judol_total = content_judol_score + (15 if len(cta_hits) >= 2 else 0)
    judol_terms = list(dict.fromkeys([*domain_res.matched_terms, *t_j_terms, *b_j_terms, *cta_hits]))
    if domain_res.category in ("JUDOL", "DEFACEMENT_JUDOL") and (content_judol_score > 0 or not body):
        judol_total += min(35, domain_res.score)

    t_p_score, t_p_terms = _match_rules(PAGE_PHISHING_ID_STRONG, title_raw, title_leet)
    b_p_score, b_p_terms = _match_rules(PAGE_PHISHING_ID_STRONG, body_raw, body_leet)
    phish_total = int(t_p_score * 1.35) + b_p_score
    phish_terms = list(
        dict.fromkeys([*(domain_res.matched_terms if domain_res.category == "PHISHING_ID" else []), *t_p_terms, *b_p_terms])
    )
    if domain_res.category == "PHISHING_ID":
        phish_total += min(35, domain_res.score)

    t_pj_score, t_pj_terms = _match_rules(PAGE_PINJOL_STRONG, title_raw, title_leet)
    b_pj_score, b_pj_terms = _match_rules(PAGE_PINJOL_STRONG, body_raw, body_leet)
    pinjol_total = int(t_pj_score * 1.35) + b_pj_score
    pinjol_terms = list(
        dict.fromkeys([*(domain_res.matched_terms if domain_res.category == "PINJOL_ILEGAL" else []), *t_pj_terms, *b_pj_terms])
    )
    if domain_res.category == "PINJOL_ILEGAL":
        pinjol_total += min(35, domain_res.score)

    if is_gov_edu_host(host):
        # Strictly require real gambling content signals on non-empty path (prevents soft-404 / "slot jadwal" FPs)
        if not path or path == "/" or content_judol_score < 28 or judol_total < 40:
            return PageScore(
                score=min(25, content_judol_score),
                category="SAFE",
                matched_terms=judol_terms,
                evidence_snippet=f"Gov/Edu protected (insufficient live defacement content) | title={title[:100]}",
                blocked_or_parked=None,
            )
        final_score = min(100, judol_total)
        snippet = f"title={title[:120]} | signals={', '.join(judol_terms[:8])}"
        return PageScore(
            score=final_score,
            category="DEFACEMENT_JUDOL",
            matched_terms=judol_terms,
            evidence_snippet=snippet,
            blocked_or_parked=None,
        )

    best_score = max(judol_total, phish_total, pinjol_total)
    if judol_total >= phish_total and judol_total >= pinjol_total:
        category = "JUDOL"
        terms = judol_terms
    elif phish_total >= pinjol_total:
        category = "PHISHING_ID"
        terms = phish_terms
    else:
        category = "PINJOL_ILEGAL"
        terms = pinjol_terms

    final_score = min(100, best_score)
    snippet = f"title={title[:120]} | signals={', '.join(terms[:8])}" if terms else f"title={title[:120]}"
    return PageScore(
        score=final_score,
        category=category if final_score > 0 else "UNKNOWN",
        matched_terms=terms,
        evidence_snippet=snippet,
        blocked_or_parked=None,
    )


_SIGNAL_EXPLANATIONS_ID: dict[str, str] = {
    "slotgacor": "Slug URL/domain memuat kata kunci utama 'slot gacor'",
    "maxwin": "Indikator janji kemenangan judi 'maxwin'",
    "rtplive": "Indikator 'RTP Live / Bocoran RTP Slot'",
    "togel": "Indikator perjudian togel / situs toto 4D",
    "linkalternatif": "Indikator rotator 'Link Alternatif' sindikat",
    "gacor": "Terminologi promosi slot 'gacor'",
    "slot": "Terminologi permainan mesin 'slot'",
    "slot_theme": "Tema permainan slot populer (Zeus / Olympus / Mahjong / Scatter)",
    "judol": "Frasa eksplisit perjudian daring",
    "provider_judol": "Nama provider/mesin white-label judi (SBOBET / Pay4D / Nexus / PKV / Infini88)",
    "brand_judol": "Pola penamaan brand sindikat judol (akhiran 4D/88/77/138/168/303/777/bet)",
    "casino": "Terminologi kasino / taruhan bola daring",
    "deposit_slot": "Slug transaksi deposit slot (QRIS / DANA / Pulsa)",
    "bet_numeric": " Pola angka taruhan / withdraw sindikat",
    "slot gacor": "Konten halaman mempromosikan 'Slot Gacor'",
    "rtp live": "Konten halaman menampilkan 'RTP Live / Bocoran RTP'",
    "link alternatif": "Konten menyediakan tombol/daftar 'Link Alternatif'",
    "slot_provider": "Daftar provider slot aktif (Pragmatic Play / PG Soft / Habanero / Joker123)",
    "slot_game": "Judul game slot spesifik (Gates of Olympus / Mahjong Ways / Starlight Princess / Scatter Hitam)",
    "deposit_ewallet": "Instruksi transaksi perjudian (Deposit QRIS / DANA / OVO / Pulsa / Minimal Deposit)",
    "judol_promo": "Promosi perjudian (Withdraw Cepat / Garansi Kekalahan / Bonus New Member / Anti Rungkad)",
    "judol_platform": "Platform white-label perjudian terkonfirmasi (Pay4D / Nexus Engine / IDNPoker / MPO / SV388)",
    "situs_judi": "Ajakan pendaftaran 'Daftar Slot / Agen Slot / Bandar Togel'",
    "pola_gacor": "Promosi 'Jackpot Terbesar / Pola Gacor / Jam Gacor'",
    "cta_daftar": "Tombol CTA transaksional 'Daftar Sekarang / Daftar Akun VIP'",
    "cta_daftar_depo": "Kombinasi CTA pendaftaran + transaksi deposit/maxwin",
    "cta_login": "Tombol CTA 'Login Resmi / Login Alternatif'",
    "cta_deposit_qris": "Instruksi pembayaran aktif 'Deposit QRIS / Depo 5K-10K'",
    "cta_min_deposit": "Ketentuan transaksional 'Minimal Deposit'",
    "cta_rtp_live": "Umpan langsung 'RTP Live Hari Ini'",
    "cta_link_alt": "Tautan aktif 'Link Alternatif Resmi'",
    "cta_withdraw": "Jaminan pencairan taruhan 'Withdraw Cepat'",
    "bank_login_phish": "Halaman tiruan kredensial perbankan Indonesia (BRImo / KlikBCA / Livin)",
    "dana_kaget_phish": "Umpan phishing saldo e-wallet ('Klaim DANA Kaget')",
    "etilang_phish": "Penipuan surat tilang elektronik palsu (E-Tilang)",
    "bansos_phish": "Penipuan pendaftaran bantuan sosial palsu",
    "otp_phish": " Pencurian PIN / kode OTP / kartu ATM",
    "credential_harvest": "Formulir pencurian kredensial pengguna",
}


def explain_page_signals(
    host: str,
    path: str,
    title: str = "",
    body: str = "",
    final_url: str = "",
    root_domain: str = "",
) -> dict[str, Any]:
    """Produce a detailed per-signal weighted breakdown in Bahasa Indonesia for causal explainability."""
    rd = root_domain or host
    ps = score_page(host, path, title=title, body=body, final_url=final_url, root_domain=rd)
    dom_res = score_domain(host, path, rd)
    title_raw, title_leet = normalize_obfuscated_text(title)
    body_raw, body_leet = normalize_obfuscated_text(body[:20000])
    edu_hits = _detect_edu_news_context(f"{host}{path} {final_url}", title_raw, body_raw)
    cta_hits = _detect_transactional_ctas(title_raw, title_leet, body_raw, body_leet)

    breakdown: list[dict[str, Any]] = []
    seen_labels: set[str] = set()

    # Domain slug signals
    target_slug = f"{host} {path}".replace("-", " ").replace("_", " ").replace("/", " ")
    s_raw, s_leet = normalize_obfuscated_text(target_slug)
    for pat, weight, label in (*DOMAIN_JUDOL_SIGNALS, *DOMAIN_PHISHING_ID_SIGNALS, *DOMAIN_PINJOL_SIGNALS):
        if re.search(pat, s_raw, re.IGNORECASE) or re.search(pat, s_leet, re.IGNORECASE):
            seen_labels.add(label)
            breakdown.append({
                "layer": "URL / Domain Slug",
                "signal": label,
                "weight": weight,
                "reason_id": _SIGNAL_EXPLANATIONS_ID.get(label, f"Pola URL cocok dengan sinyal '{label}'"),
            })

    # Title & Body signals
    for pat, weight, label in (*PAGE_JUDOL_STRONG, *PAGE_PHISHING_ID_STRONG, *PAGE_PINJOL_STRONG):
        in_title = bool(re.search(pat, title_raw, re.IGNORECASE) or re.search(pat, title_leet, re.IGNORECASE))
        in_body = bool(re.search(pat, body_raw, re.IGNORECASE) or re.search(pat, body_leet, re.IGNORECASE))
        if in_title or in_body:
            eff_weight = (int(weight * 1.35) if in_title else 0) + (weight if in_body else 0)
            where = "Judul <title> & Konten" if (in_title and in_body) else ("Judul <title>" if in_title else "Konten Halaman")
            seen_labels.add(label)
            breakdown.append({
                "layer": where,
                "signal": label,
                "weight": eff_weight,
                "reason_id": _SIGNAL_EXPLANATIONS_ID.get(label, f"Konten halaman memuat indikator '{label}'"),
            })

    for cta in cta_hits:
        breakdown.append({
            "layer": "Tombol / Transaksi CTA",
            "signal": cta,
            "weight": 15 if len(cta_hits) >= 2 else 10,
            "reason_id": _SIGNAL_EXPLANATIONS_ID.get(cta, f"Sinyal transaksi aktif '{cta}'"),
        })

    signal_groups = sum([
        1 if dom_res.score > 0 else 0,
        1 if any(b["layer"].startswith("Judul") for b in breakdown) else 0,
        1 if any("Konten" in b["layer"] for b in breakdown) else 0,
        1 if cta_hits else 0,
    ])

    return {
        "page_score": ps.score,
        "category": ps.category,
        "blocked_or_parked": ps.blocked_or_parked,
        "matched_terms": ps.matched_terms,
        "cta_hits": cta_hits,
        "edu_news_hits": edu_hits,
        "edu_penalty_applied": bool(edu_hits and not cta_hits),
        "signal_groups": signal_groups,
        "breakdown": breakdown,
    }


def extract_link_alternatif_urls(html: str, base_url: str, *, aggressive: bool = False, max_links: int = 45) -> list[str]:
    """Extract & unwrap outbound mirror / Link Alternatif / CTA candidate URLs from HTML & embedded JSON."""
    if not html:
        return []
    found: list[str] = []
    seen: set[str] = set()

    base_norm = canonicalize_url(base_url)
    base_host = base_norm.host if base_norm else ""

    def _record(raw_candidate: str, require_signal: bool) -> None:
        if len(found) >= max_links or not raw_candidate:
            return
        cand = raw_candidate.strip().strip("'\"<>")
        if not cand or cand.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
            return
        abs_u = urljoin(base_url, cand)
        unwrapped = unwrap_redirect_url(abs_u)
        norm = canonicalize_url(unwrapped)
        if not norm:
            return
        if is_allowlisted(norm.host, norm.root_domain, norm.path):
            return
        # On bio-link hubs (e.g. heylink.me/brand88), ignore other internal routes on same bio-link host
        if base_host and norm.host == base_host and is_biolink_hub_host(base_host, norm.root_domain):
            return
        if require_signal and not LINK_ALT_TEXT_RE.search(unwrapped):
            d_res = score_domain(norm.host, norm.path, norm.root_domain)
            if d_res.score == 0:
                return
        if norm.fetch_url not in seen:
            seen.add(norm.fetch_url)
            found.append(unwrapped)

    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    # 1. Anchor & area tags + data-url / data-href buttons
    for tag in soup.find_all(["a", "area", "button", "div"], limit=600):
        raw_target = (tag.get("href") or tag.get("data-href") or tag.get("data-url") or "").strip()
        if not raw_target:
            continue
        anchor_text = tag.get_text(" ", strip=True)
        has_cta_text = bool(LINK_ALT_TEXT_RE.search(anchor_text) or LINK_ALT_TEXT_RE.search(raw_target))
        if aggressive or has_cta_text:
            _record(raw_target, require_signal=False)
            if len(found) >= max_links:
                return found

    # 2. Meta refresh redirects
    for meta in soup.find_all("meta"):
        equiv = str(meta.get("http-equiv") or "").lower()
        content = str(meta.get("content") or "")
        if equiv == "refresh" and content:
            m = META_REFRESH_URL_RE.search(content)
            if m:
                _record(m.group(1), require_signal=False)

    # 3. Embedded JSON / script state (essential for Linktree __NEXT_DATA__, Heylink, Beacons, AMP analytics, inline JS)
    if aggressive and len(found) < max_links:
        unescaped = html[:150000].replace(r"\/", "/").replace(r"\u002F", "/").replace(r"\u0026", "&")
        for m in RAW_HTTPS_URL_RE.finditer(unescaped):
            raw_u = m.group(0).rstrip(".,;)]}\"'\\")
            _record(raw_u, require_signal=False)
            if len(found) >= max_links:
                break

    return found
