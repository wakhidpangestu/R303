"""Definitive validity classifier for a candidate gambling entry.

The organisation scores a submission **Valid** only when a human concludes "this is an
Indonesian illegal gambling site". Automatic lexicon scoring alone cannot make that call: a
German casino payment page and a Nigerian casino review blog carry the same English words as a
real judol portal, and a judol brand is often glued to a number (`SLOT138`, `OLXTOTO`,
`M77CASINO`) so a naive ``\\bslot\\b`` never matches it.

This module decides validity from four independent signals and returns a verdict with the
evidence that produced it:

    1. INFRASTRUCTURE  - shortener / link-in-bio / cloaking proxy?  -> invalid
    2. STATE           - parked, expired, for-sale, bot-challenge?   -> retryable, not invalid
    3. LOCALE          - does the page actually address an Indonesian audience?
    4. LEXICON         - unmistakable gambling vocabulary, brand-aware

A page is VALID only when it is live, not infrastructure, carries gambling vocabulary, **and**
addresses an Indonesian audience. Everything else is either RETRY (transient) or INVALID.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from r303.lexicon import (
    _detect_edu_news_context,
    _detect_transactional_ctas,
    is_allowlisted,
    normalize_obfuscated_text,
)
from r303.normalize import registrable_domain

# --------------------------------------------------------------------------- infrastructure
SHORTENER_HOSTS: frozenset[str] = frozenset({
    "many.link", "heylink.me", "linktr.ee", "linksta.cc", "bio.link", "taplink.cc",
    "rebrand.ly", "bit.ly", "tinyurl.com", "ln.run", "cutt.ly", "t.ly", "s.id",
    "telegram.me", "t.me", "wa.me", "carrd.co", "msha.ke", "beacons.ai", "linkpop.com",
    "solo.to", "linkin.bio", "tap.bio", "shor.by", "shorturl.at", "is.gd", "v.gd",
    "rb.gy", "tiny.one", "clck.ru", "goo.gl", "ow.ly", "buff.ly", "snip.ly",
    "linknagamasuk.com", "gatottech.io", "yourls.org", "bit.do", "x.co", "1url.com",
})

_SHORTENER_TITLE = re.compile(
    r"url\s*shortener|link\s*shortener|shortlink|short\s*link|link\s*in\s*bio|"
    r"biolink|free\s*url|free\s*link|yourls|linktree|taplink|shorturl|"
    r"shorten\s+your\s+links?|manage\s+every\s+link", re.I)

# Cloaking / redirect proxies: <brand>.cp.<random>.com style gates.
_CLOAKING_HOST = re.compile(r"\.cp\.[a-z0-9-]{6,}\.(?:com|net|org|info|xyz|site)$", re.I)

# --------------------------------------------------------------------------- page state
_PARKED = re.compile(
    r"index\s+of\s*/|directory\s+listing|coming\s+soon|under\s+construction|"
    r"domain\s+(?:is\s+)?for\s+sale|buy\s+this\s+domain|parked\s+(?:domain|page|free)|"
    r"this\s+domain\s+(?:is|may\s+be)\s+for\s+sale|default\s+web\s*page|"
    r"welcome\s+to\s+nginx|apache2?\s+.*default\s+page|domain\s+has\s+expired|"
    r"expired\s+domain|sedo\s+domain|afternic|hugedomains|"
    r"this\s+domain\s+is\s+parked|domain\s+parking", re.I)

# A challenge page is not evidence of anything: the site may be a live judol portal that we
# simply may not see. Treat as RETRY, never as a rejection.
_CHALLENGE = re.compile(
    r"one\s+moment,?\s*please|checking\s+your\s+browser|please\s+wait\s+while\s+your\s+"
    r"request\s+is\s+being\s+verified|just\s+a\s+moment|verify\s+you\s+are\s+human|"
    r"enable\s+javascript\s+and\s+cookies|cf-browser-verification|challenge-platform|"
    r"cf-turnstile|challenges\.cloudflare\.com/turnstile|cdn-cgi/challenge-platform|"
    r"ddos\s+protection|attention\s+required|access\s+denied.*cloudflare", re.I)

# --------------------------------------------------------------------------- locale
# Judol targets the Indonesian market, so the page must address it. These are split by how
# much weight they carry: common function words ("untuk", "dengan", "yang", "dan") can appear
# in translated boilerplate or foreign snippets, so they carry low weight (1x) and cannot
# validate a non-.id page on their own without strong Indonesian market signals.
# Market-specific markers (Indonesian payment rails, "link alternatif", "situs togel",
# telco pulsa, Indonesian gambling slang) carry high weight (3x).
_ID_STRONG_MARKERS = re.compile(
    r"\b(?:link\s+alternatif|situs\s+(?:slot|togel|judi|toto|resmi|terpercaya|gacor)|"
    r"slot\s+gacor|gacor\s+(?:hari\s+ini|maxwin)|anti\s+rungkad|garansi\s+kekalahan|"
    r"pola\s+(?:gacor|slot)|jam\s+gacor|bocoran\s+(?:rtp|slot)|"
    r"togel\s+(?:online|hk|sgp|sdy|macau|4d|resmi)|toto\s+(?:macau|4d|5d|online|resmi)|"
    r"judi\s+(?:online|bola|slot|togel)|judol|taruhan\s+bola|sabung\s+ayam|tembak\s+ikan|"
    r"via\s+(?:dana|ovo|gopay|qris|pulsa|bca|bri|bni|mandiri|bank\s+lokal)|"
    r"(?:bank|transfer|deposit|depo|withdraw|wd|e-?wallet|ewallet|pembayaran)\s+"
    r"(?:via\s+)?(?:dana|ovo|gopay|qris|pulsa|bca|bri|bni|mandiri)|"
    r"bank\s+(?:bca|bri|bni|mandiri)|"
    r"qris|gopay|shopeepay|linkaja|sakupay|rupiah|"
    r"pulsa\s+(?:telkomsel|xl|indosat|axis|tri|tanpa\s+potongan)|tanpa\s+potongan|"
    r"bonus\s+(?:new\s+member|harian|rollingan|cashback|kekalahan)|"
    r"rtp\s+(?:slot|live|tinggi)|bo\s+resmi|proses\s+(?:wd|depo(?:sit)?)|"
    r"wd\s+(?:cepat|kilat|lunas)|"
    r"minimal\s+(?:depo(?:sit)?|wd)|min\s+depo|depo\s+\d+\s*(?:k|rb|ribu)|"
    r"keluaran\s+(?:hk|sgp|sdy|togel|macau)|pengeluaran\s+(?:hk|sgp|sdy|togel|macau)|"
    r"prediksi\s+(?:togel|sgp|hk|sdy|macau)|"
    r"bandar\s+(?:togel|slot|judi|bola|toto)|agen\s+(?:slot|togel|judi|resmi)|"
    r"daftar\s+(?:slot|togel|judi|akun|sekarang|disini)|"
    r"login\s+(?:slot|togel|resmi|alternatif|vip)|"
    r"hari\s+ini|terpercaya|terbaik\s+di|terlengkap|paling\s+jitu|auto\s+cuan|"
    r"no\.?\s*1\s+(?:di\s+)?indonesia|"
    r"indonesia\s+(?:casino|slot|togel|gambling|betting|wallets?|players?))\b", re.I)

# Generic Indonesian function words: weak evidence on their own (word-bounded, >=3 chars to
# avoid 2-letter HTML/JS/foreign collisions like "di" or "ke").
_ID_WEAK_MARKERS = re.compile(
    r"\b(?:anda|kamu|kami|kita|bisa|dapat|dengan|untuk|yang|tidak|sudah|akan|"
    r"juga|hanya|lebih|sangat|tanpa|dari|pada|adalah|atau|dan|bagi|saat|agar|"
    r"karena|semua|setiap|sekarang|resmi|mudah|aman|cepat)\b", re.I)

# TLDs that are overwhelmingly used by Indonesian judol, and ccTLDs that are not Indonesian.
_ID_TLDS = frozenset({".id", ".co.id", ".my.id", ".web.id", ".biz.id", ".sch.id",
                      ".or.id", ".go.id", ".ac.id", ".desa.id", ".ponpes.id"})

# Foreign-market language markers (avoid generic English footer/UI words like "review" or
# "privacy policy" that also appear on Indonesian sites, and omit \b around Thai words since
# Thai script has no spaces between words).
_FOREIGN_LATIN_MARKERS = re.compile(
    r"\b(?:und|der|das|einzahlung|auszahlung|sicherheit|vergleich|gebühren|bewertung|spieler|"
    r"avec|pour|dans|les|des|retrait|paiement|revue|jeux|argent|fiable|inscription|"
    r"della|sono|pagamento|prelievo|scommesse|giochi|benvenuto|"
    r"apuestas|juegos|bonos|retiro|depósito|bônus|saque|apostas)\b", re.I)
_FOREIGN_SCRIPT_MARKERS = re.compile(
    r"(?:เว็บพนัน|คาสิโน|สล็อต|เดิมพัน|เข้าสู่ระบบ|สมัครสมาชิก|เครดิตฟรี|ฝากถอน)"
)

_META_NAMES = frozenset({"description", "keywords", "og:title", "og:description"})
_SKIP_TAGS = frozenset({"script", "style", "noscript"})
_FOREIGN_LANG_CODES = frozenset({
    "th", "de", "fr", "it", "es", "pt", "vi", "ru", "ja", "ko",
    "zh", "ar", "hi", "ur", "bn", "tr", "pl", "nl",
})

# --------------------------------------------------------------------------- lexicon
# Brand-aware roots: judol brands glue the word to a number or word (`SLOT138`, `OLXTOTO`,
# `M77CASINO`, `JOKER123`), so no trailing word boundary is required on these roots.
# Short or collision-prone terms (`rtp`, `ovo`, `dana`, `depo`, `result`, `4d`) keep strict
# word boundaries so substrings like "smartphone", "startprice", or "novomatic" never trigger.
_STRONG_GLUED = re.compile(
    r"(?:slot|togel|toto|casino|kasino|judol|gacor|maxwin|jackpot|"
    r"pragmatic|habanero|spadegaming|joker123|pgsoft|idn(?:live|poker|play|sport)|"
    r"bandar|situs|taruhan|prediksi|keluaran|pengeluaran|rollingan|"
    r"mahjong|olympus|bonanza|\bjudi(?!ci|cial|cature|catory))",
    re.I)
# Core gambling terms that still require word boundaries (no overlap with _STRONG_GLUED).
_STRONG_GAMBLING_BOUNDED = re.compile(
    r"\b(?:rtp|scatter|zeus|link\s*alternatif|4d|[a-z]{3,14}4d)\b",
    re.I)
# Payment / promo terms common on Indonesian judol sites, but also present on legitimate
# fintech/e-commerce sites — counted toward total strong_terms only alongside core gambling vocabulary.
_STRONG_PAYMENT_PROMO = re.compile(
    r"\b(?:depo(?:\d+k?)?|deposit|withdraw|result|bonus|new\s*member|cashback|"
    r"qris|dana|ovo|gopay|pulsa)\b",
    re.I)

_WEAK = re.compile(r"\b(?:bet|betting|game|games|play|player|lobby|spin|free\s*spin)\b", re.I)


class Verdict(str, Enum):
    VALID = "VALID"          # safe to submit: a reviewer will accept it
    INVALID = "INVALID"      # will be rejected: wrong infrastructure, wrong market, no evidence
    RETRY = "RETRY"          # unknown, not the entry's fault (challenge, timeout, 5xx)


@dataclass(slots=True)
class Validity:
    verdict: Verdict
    reason: str
    confidence: int
    strong_terms: int = 0
    id_markers: int = 0
    foreign_markers: int = 0
    evidence: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return self.verdict is Verdict.VALID

    @property
    def is_retryable(self) -> bool:
        return self.verdict is Verdict.RETRY


def _host_of(url_or_host: str) -> str:
    s = (url_or_host or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    return s.split("/")[0].removeprefix("www.")


def _path_of(url: str) -> str:
    if not url:
        return ""
    try:
        parts = urlsplit(url if "://" in url else f"https://{url}")
        return parts.path or ""
    except ValueError:
        return ""


def _collect_json_strings(obj: Any, out: list[str], budget: list[int]) -> None:
    if budget[0] <= 0:
        return
    if isinstance(obj, str):
        s = obj.strip()
        if s and len(s) >= 2 and not s.startswith(("http://", "https://", "/", "_next")):
            piece = s[:500]
            out.append(piece)
            budget[0] -= len(piece)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("buildId", "assetPrefix", "scriptLoader", "gssp", "gip", "isFallback"):
                continue
            _collect_json_strings(v, out, budget)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out, budget)


class _SurfaceTextParser(HTMLParser):
    """Linear-time O(N) HTML text/meta/alt/JSON-LD extractor resilient to unclosed script/style tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: str = ""
        self.meta_parts: list[str] = []
        self.visible_parts: list[str] = []
        self.json_parts: list[str] = []
        self._skip_depth: int = 0
        self._capture_json_script: bool = False
        self._json_buf: list[str] = []
        self._json_buf_len: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs if k}

        if t == "html" and not self.html_lang:
            lang = attr_map.get("lang", "").strip().lower()
            if lang:
                self.html_lang = lang
        elif t == "meta":
            key = (attr_map.get("name") or attr_map.get("property") or "").strip().lower()
            content = attr_map.get("content", "").strip()
            if key in _META_NAMES and content:
                self.meta_parts.append(content)
        elif t == "img":
            alt = attr_map.get("alt", "").strip()
            if alt:
                self.visible_parts.append(alt)

        if t in _SKIP_TAGS:
            self._skip_depth += 1
            if t == "script":
                script_id = attr_map.get("id", "").strip()
                script_type = attr_map.get("type", "").strip().lower()
                if script_id == "__NEXT_DATA__" or script_type == "application/ld+json":
                    self._capture_json_script = True
                    self._json_buf = []
                    self._json_buf_len = 0

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            if t == "script" and self._capture_json_script:
                self._flush_json_script()
            if self._skip_depth > 0:
                self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._capture_json_script:
            if self._json_buf_len < 65536:
                chunk = data[: 65536 - self._json_buf_len]
                self._json_buf.append(chunk)
                self._json_buf_len += len(chunk)
            return
        if self._skip_depth == 0:
            self.visible_parts.append(data)

    def _flush_json_script(self) -> None:
        raw_json = "".join(self._json_buf).strip()
        self._capture_json_script = False
        self._json_buf = []
        self._json_buf_len = 0
        if not raw_json:
            return
        try:
            parsed = json.loads(raw_json)
        except Exception:
            return
        budget = [20000]
        _collect_json_strings(parsed, self.json_parts, budget)


def _extract_surface_text(title: str, body: str) -> tuple[str, str]:
    """Return (html_lang, visible_and_meta_text) in O(N) time free of script/style/tag noise."""
    raw = body[:1_000_000]
    parser = _SurfaceTextParser()
    try:
        parser.feed(raw)
        parser.close()
    except Exception:
        pass
    combined = " ".join(
        part
        for part in (
            title,
            " ".join(parser.meta_parts),
            " ".join(parser.visible_parts),
            " ".join(parser.json_parts),
        )
        if part
    )
    surface = re.sub(r"\s+", " ", combined).strip()
    return parser.html_lang, surface[:400000]


def classify_entry(
    *,
    url: str = "",
    host: str = "",
    title: str = "",
    body: str = "",
    status: int | None = None,
    min_strong: int = 3,
    min_id: int = 2,
) -> Validity:
    """Decide whether one entry is a valid Indonesian illegal-gambling submission.

    Thresholds are deliberately conservative: a false reject only costs one point, while a
    false accept spends a slot on an entry the committee rejects and dilutes the batch.
    """
    h = (host or _host_of(url)).lower().rstrip(".")
    path = _path_of(url)
    root_domain = registrable_domain(h) or h
    t = (title or "").strip()
    b = body or ""
    raw_head = f"{t} {b[:4000]}"

    # 1. infrastructure & allowlist -----------------------------------------
    if h in SHORTENER_HOSTS:
        return Validity(Verdict.INVALID, "shortener/link-in-bio host", 99)
    if _CLOAKING_HOST.search(h):
        # .cp.<random>.tld is a redirect/cloak gate, not an operation of its own.
        return Validity(Verdict.INVALID, "cloaking/redirect proxy host", 90)
    if _SHORTENER_TITLE.search(t):
        return Validity(Verdict.INVALID, "page announces itself as a shortener", 95)
    if h and is_allowlisted(h, root_domain, path):
        return Validity(Verdict.INVALID, "allowlisted legitimate domain/path", 99)

    # 2. page state ---------------------------------------------------------
    if status is None:
        return Validity(Verdict.RETRY, "missing HTTP status (fetch incomplete)", 70)
    if status in (404, 410):
        return Validity(Verdict.INVALID, f"gone (HTTP {status})", 95)
    if status in (403, 429, 451) or status >= 500:
        return Validity(Verdict.RETRY, f"transient (HTTP {status})", 80)
    if status == 0:
        return Validity(Verdict.RETRY, "unreachable", 70)
    if (t and _CHALLENGE.search(t)) or (b and _CHALLENGE.search(b[:8000])):
        return Validity(Verdict.RETRY, "bot challenge page", 80)
    if _PARKED.search(t) or _PARKED.search(raw_head):
        return Validity(Verdict.INVALID, "parked/expired/for-sale domain", 95)

    html_lang, text = _extract_surface_text(t, b)
    if _PARKED.search(text[:4000]):
        return Validity(Verdict.INVALID, "parked/expired/for-sale domain", 95)

    # Normalize obfuscated text (NFKC homoglyphs, zero-width stripping, leetspeak decoding).
    title_norm, title_leet = normalize_obfuscated_text(t)
    text_norm, text_leet = normalize_obfuscated_text(text)

    # Anti-news / anti-academic / OJS / law-enforcement guard (from r303.lexicon).
    edu_news_hits = _detect_edu_news_context(f"{h}{path}", title_norm, text_norm)
    cta_hits = _detect_transactional_ctas(title_norm, title_leet, text_norm, text_leet)
    if edu_news_hits and not cta_hits:
        return Validity(
            Verdict.INVALID,
            f"educational/news/academic context ({', '.join(edu_news_hits[:4])})",
            94,
        )

    # 3. locale -------------------------------------------------------------
    # Weighted: market-specific Indonesian markers count 3x, generic function words 1x.
    # A foreign affiliate site with a few translated common words ("untuk", "dengan") scores
    # low and has 0 strong markers; a real judol portal scores high via payment rails,
    # "link alternatif", or explicit Indonesian gambling phrasing.
    id_strong_hits = len(
        {m.lower() for m in _ID_STRONG_MARKERS.findall(text_norm)}
        | {m.lower() for m in _ID_STRONG_MARKERS.findall(text_leet)}
    )
    id_weak_hits = len({m.lower() for m in _ID_WEAK_MARKERS.findall(text_norm)})
    is_id_tld = any(h.endswith(tld) and len(h) > len(tld) for tld in _ID_TLDS)
    is_id_lang = bool(
        html_lang and (html_lang == "id" or html_lang.startswith("id-") or html_lang.endswith("-id"))
    )
    id_score = id_strong_hits * 3 + id_weak_hits + (2 if is_id_lang else 0) + (3 if is_id_tld else 0)

    foreign_hits = (
        len({m.lower() for m in _FOREIGN_LATIN_MARKERS.findall(text_norm)})
        + len({m for m in _FOREIGN_SCRIPT_MARKERS.findall(text)})
    )
    lang_prefix = html_lang.split("-", 1)[0] if html_lang else ""
    if lang_prefix in _FOREIGN_LANG_CODES:
        foreign_hits += 2

    # 4. lexicon ------------------------------------------------------------
    core_gambling = (
        {m.lower() for m in _STRONG_GLUED.findall(text_norm)}
        | {m.lower() for m in _STRONG_GLUED.findall(text_leet)}
        | {m.lower() for m in _STRONG_GAMBLING_BOUNDED.findall(text_norm)}
        | {m.lower() for m in _STRONG_GAMBLING_BOUNDED.findall(text_leet)}
    )
    payment_promo = (
        {m.lower() for m in _STRONG_PAYMENT_PROMO.findall(text_norm)}
        | {m.lower() for m in _STRONG_PAYMENT_PROMO.findall(text_leet)}
    )
    strong = core_gambling | payment_promo
    weak = {m.lower() for m in _WEAK.findall(text_norm)}
    n_strong = len(strong)
    n_weak = len(weak)

    evidence = sorted(strong)[:8]

    # A foreign-language page that lacks Indonesian market markers (even on a .id TLD).
    if foreign_hits >= 4 and id_strong_hits == 0:
        return Validity(
            Verdict.INVALID,
            f"foreign-market page (id_strong=0, foreign={foreign_hits})",
            90, n_strong, id_score, foreign_hits, evidence)

    # The decisive test: does the page actually target Indonesian players? A Canadian, Thai,
    # or German casino site carries gambling words (or a couple of generic boilerplate words)
    # without Indonesian market markers (no QRIS/GoPay/DANA/OVO, no "link alternatif", no
    # "bo resmi", no .id TLD).
    has_id_locale = (
        is_id_tld
        or (id_strong_hits >= 1 and id_score >= min_id * 2)
        or (id_weak_hits >= 6 and foreign_hits == 0)
    )
    if not has_id_locale:
        return Validity(
            Verdict.INVALID,
            f"not an Indonesian-market page (id_score={id_score}, id_strong={id_strong_hits}, foreign={foreign_hits})",
            92, n_strong, id_score, foreign_hits, evidence)

    # Legitimate Indonesian fintech/e-commerce/bank pages mention QRIS/DANA/OVO/bonus/deposit
    # without any core gambling vocabulary — reject when zero core gambling terms appear.
    if not core_gambling:
        return Validity(
            Verdict.INVALID,
            f"no core gambling vocabulary (payment_promo={len(payment_promo)})",
            90, n_strong, id_score, foreign_hits, evidence)

    if n_strong < min_strong and (n_strong + n_weak) < min_strong + 2:
        return Validity(
            Verdict.INVALID,
            f"insufficient gambling evidence (strong={n_strong}, weak={n_weak})",
            85, n_strong, id_score, foreign_hits, evidence)

    if n_strong < min_strong:
        # Only weak generic words ("game", "play") plus a couple of strong ones.
        return Validity(
            Verdict.INVALID,
            f"only generic gambling wording (strong={n_strong})",
            78, n_strong, id_score, foreign_hits, evidence)

    # Valid: live, right market, unmistakable evidence.
    conf = min(99, 70 + min(n_strong, 10) * 2 + min(id_strong_hits, 8))
    return Validity(
        Verdict.VALID,
        f"live Indonesian judol (strong={n_strong}, id_score={id_score})",
        conf, n_strong, id_score, foreign_hits, evidence)


def classify_batch_entry(row: dict, *, body: str = "", status: int | None = None) -> Validity:
    """Convenience wrapper for a vault row (dict with canonical_key/host/title)."""
    return classify_entry(
        url=f"https://{row.get('canonical_key', '')}",
        host=row.get("host", ""),
        title=row.get("title", "") or "",
        body=body,
        status=status,
    )
