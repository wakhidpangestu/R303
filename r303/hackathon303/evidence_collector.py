"""100% Passive OSINT & Read-Only Public Evidence Collector for Hackathon 303.

Safety & Compliance Invariants:
- Read-only GET/HEAD requests ONLY; zero exploitation, zero brute-force path guessing,
  zero vulnerability scanning, zero DEEP_WRITE, zero DOM modification.
- All outbound HTTP requests use `r303.ssrf` (`verify=True`, `follow_redirects=False`
  with manual per-hop public-IP SSRF validation).
- Respects `robots.txt` for all on-site discovery beyond the root homepage and `robots.txt`.
- Preserves `SAFE_ROOT_DOMAINS` / `is_allowlisted` protection so legitimate domains are
  never misattributed as mirrors or illegal targets.
- Never collects or stores victim NIK, victim personal phone numbers, or leaked credentials;
  publicly displayed /deposit merchant accounts, e-wallets, QRIS NMID, and VA prefixes
  are permitted per Handbook Section 12.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser
import xml.etree.ElementTree as ET
import zipfile

import dns.exception
import dns.resolver
import httpx
import mmh3
from bs4 import BeautifulSoup

from r303.config import resolve_h303_http_proxy, settings
from r303.lexicon import (
    detect_block_or_parked,
    explain_page_signals,
    extract_link_alternatif_urls,
    is_allowlisted,
    score_page,
)
from r303.normalize import canonicalize_url, registrable_domain, unwrap_redirect_url
from r303.ssrf import SSRFBlockedError, safe_sync_get, validate_host, validate_target_url
from r303.trustpositif import TrustPositifCache

logger = logging.getLogger(__name__)

WIB_TZ = timezone(timedelta(hours=7))

_INDONESIAN_MONTHS = (
    "",
    "Januari",
    "Februari",
    "Maret",
    "April",
    "Mei",
    "Juni",
    "Juli",
    "Agustus",
    "September",
    "Oktober",
    "November",
    "Desember",
)

# Known Indonesian CDN / Reverse Proxy ASNs (never mistaken for true origin hosting)
CDN_ASN_NAMES: dict[str, str] = {
    "AS13335": "Cloudflare, Inc.",
    "AS209242": "Cloudflare London, LLC",
    "AS16509": "Amazon CloudFront / AWS",
    "AS14618": "Amazon AWS",
    "AS16625": "Akamai Technologies",
    "AS20940": "Akamai International",
    "AS54113": "Fastly, Inc.",
    "AS132892": "Cloudflare / Edge",
    "AS15169": "Google Cloud / Edge",
    "AS396982": "Google Cloud",
}

# Known Indonesian Bank & Payment Gateway Virtual Account Prefix Mapping
VA_PREFIX_MAP: dict[str, tuple[str, str]] = {
    "3901": ("BCA Virtual Account", "DANA / Aggregator VA"),
    "70001": ("BCA Virtual Account", "Midtrans / GoPay"),
    "80777": ("BCA Virtual Account", "ShopeePay / Aggregator"),
    "8241": ("BCA Virtual Account", "OVO / Aggregator"),
    "7800": ("BCA Virtual Account", "DOKU / Aggregator"),
    "8808": ("BRI Virtual Account (BRIVA)", "Xendit / Aggregator"),
    "122": ("BRI Virtual Account (BRIVA)", "Midtrans"),
    "26215": ("BRI Virtual Account (BRIVA)", "Xendit"),
    "8902": ("Mandiri Virtual Account", "Xendit / Aggregator"),
    "88788": ("Mandiri Virtual Account", "DOKU"),
    "8910": ("Mandiri Virtual Account", "Faspay"),
    "8881": ("BNI Virtual Account", "Xendit / Midtrans"),
    "130": ("BNI Virtual Account", "DOKU"),
    "988": ("BNI Virtual Account", "BNI Corporate / PG"),
    "1018": ("Permata Virtual Account", "Midtrans / Xendit"),
    "7007": ("CIMB Niaga Virtual Account", "Aggregator PG"),
    "8899": ("Mandiri / BRI Virtual Account", "Tripay / Duitku"),
}

_BANK_NAMES = (
    "BCA",
    "BRI",
    "BNI",
    "MANDIRI",
    "BSI",
    "CIMB",
    "PERMATA",
    "DANAMON",
    "SEABANK",
    "JAGO",
    "BTN",
    "OCBC",
    "MAYBANK",
    "PANIN",
    "BTPN",
    "JENIUS",
)

_EWALLET_NAMES = ("DANA", "OVO", "GOPAY", "LINKAJA", "SHOPEEPAY", "SAKUKU", "ISAKU")

_BANK_RE = re.compile(
    r"\b(" + "|".join(_BANK_NAMES) + r")\b"
    r"[\s:|\-]*"
    r"(?:NO\.?\s*REK(?:ENING)?\s*[:\-]?\s*)?"
    r"(\d[\d\s\-]{6,20}\d)",
    re.IGNORECASE,
)

_EWALLET_RE = re.compile(
    r"\b(" + "|".join(_EWALLET_NAMES) + r")\b"
    r"[\s:|\-]*"
    r"(?:NO\.?\s*(?:HP|AKUN|TUJUAN)?\s*[:\-]?\s*)?"
    r"((?:08|\+?628|8)\d[\d\s\-]{6,14}\d)",
    re.IGNORECASE,
)

_ACCOUNT_HOLDER_RE = re.compile(
    r"(?:a\s*/\s*n|atas\s+nama|pemilik|nama\s+rekening)\s*[:\-]?\s*([A-Za-z0-9 .,'&_-]{3,70})",
    re.IGNORECASE,
)

_QRIS_NMID_RE = re.compile(r"\b(?:NMID\s*[:\-]?\s*)?(ID\d{10,18})\b", re.IGNORECASE)
_QRIS_EMVCO_RE = re.compile(r"(000201\d{20,300}5802ID[A-Za-z0-9]{4,120})")

_VA_NUMBER_RE = re.compile(
    r"(?:VA|VIRTUAL\s+ACCOUNT)\s*[:\-]?\s*(\d[\d\s\-]{9,22}\d)",
    re.IGNORECASE,
)

_ADSENSE_RE = re.compile(r"\b(ca-pub-\d{10,20}|pub-\d{10,20})\b", re.IGNORECASE)
_GA_RE = re.compile(r"\b(G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d{1,4})\b")
_GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{4,10})\b")
_META_PIXEL_RE = re.compile(
    r"(?:fbq\s*\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]|"
    r"facebook\.com/tr\?id=(\d{10,20}))",
    re.IGNORECASE,
)
_TIKTOK_PIXEL_RE = re.compile(r"ttq\.load\s*\(\s*['\"]([A-Z0-9]{10,28})['\"]", re.IGNORECASE)
_PLAY_STORE_RE = re.compile(r"play\.google\.com/store/apps/details\?id=([a-zA-Z0-9._]+)", re.IGNORECASE)
_APK_URL_RE = re.compile(r"https?://[^\s'\"<>]+?\.apk(?:\?[^\s'\"<>]*)?", re.IGNORECASE)
_AFFILIATE_PARAM_RE = re.compile(r"[?&](ref|clickid|aff|aff_id|subid|utm_source)=([^&#\s'\"]+)", re.IGNORECASE)

_LICENSE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bPAGCOR\b", "PAGCOR"),
    (r"\bCura[cç]ao\b|\beGaming\b", "Curacao eGaming"),
    (r"\bBMM\s+Testlabs\b", "BMM Testlabs"),
    (r"\biTech\s+Labs\b", "iTech Labs"),
    (r"\bGLI\b|Gaming\s+Laboratories", "GLI"),
    (r"\bFirst\s+Cagayan\b", "First Cagayan"),
    (r"\bMGA\b|Malta\s+Gaming", "MGA"),
    (r"\bIsle\s+of\s+Man\b", "Isle of Man GSC"),
    (r"\bCertified\s+RNG\b", "Certified RNG"),
)
_LICENSE_NUMBER_RE = re.compile(
    r"(?:licen[cs]e\s*(?:no\.?|number|#)?|no\.?\s*lisensi|izin\s*no\.?)\s*[:#]?\s*[A-Z0-9\-/]{4,30}",
    re.IGNORECASE,
)
_TOGEL_MARKETS: tuple[str, ...] = (
    "Singapore",
    "Hongkong",
    "Sydney",
    "Toto Macau",
    "Cambodia",
    "Taiwan",
    "Bullseye",
    "PCSO",
    "Carolina",
    "Oregon",
)
_PASARAN_RE = re.compile(r"\b(" + "|".join(_TOGEL_MARKETS) + r"|SGP|HK|SDY)\b", re.IGNORECASE)
_PROMO_PHRASE_RE = re.compile(
    r"(?:slot\s+gacor[^.<\n]{0,40}|bonus\s+new\s+member[^.<\n]{0,30}|"
    r"wd\s+cepat[^.<\n]{0,30}|garansi\s+kekalahan[^.<\n]{0,30}|"
    r"rtp\s+live[^.<\n]{0,30}|minimal\s+deposit[^.<\n]{0,30})",
    re.IGNORECASE,
)
_MIN_AMOUNT_RE = re.compile(r"(?:min(?:imal)?\s*(?:depo(?:sit)?|wd|withdraw)\s*[:\-]?\s*(?:Rp\.?\s*[\d.,]+|\d+\s*(?:k|rb|ribu)))", re.IGNORECASE)
_SOURCEMAP_DIRECTIVE_RE = re.compile(r"//[@#]\s*sourceMappingURL\s*=\s*([^\s'\"<>]+)")
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

_BROWSER_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
}

_SELECTED_HEADER_KEYS: tuple[str, ...] = (
    "server",
    "content-type",
    "date",
    "cf-ray",
    "cache-control",
    "x-powered-by",
    "location",
    "link",
    "via",
    "x-amz-cf-id",
)


def now_wib() -> datetime:
    """Return current datetime in WIB (UTC+7)."""
    return datetime.now(WIB_TZ)


def now_wib_iso() -> str:
    """Return current ISO-8601 timestamp with +07:00 offset."""
    return now_wib().replace(microsecond=0).isoformat()


def format_wib_human(iso_ts: str) -> str:
    """Format an ISO-8601 timestamp in Indonesian WIB display format (no em-dash)."""
    if not iso_ts:
        return "-"
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=WIB_TZ)
        dt_wib = dt.astimezone(WIB_TZ)
        month = _INDONESIAN_MONTHS[dt_wib.month]
        return f"{dt_wib.day} {month} {dt_wib.year}, {dt_wib.strftime('%H:%M')} WIB"
    except Exception:
        return str(iso_ts)


def normalize_seed_domain(raw: str) -> str:
    """Normalize a Hackathon 303 seed_domain: lowercase, no www, no path, no port."""
    norm = canonicalize_url(raw)
    if norm is None:
        raise ValueError(f"Invalid seed_domain: {raw!r}")
    host = norm.host
    while host.startswith("www."):
        host = host[4:]
    if norm.path or host != norm.host:
        # Strict seed_domain is bare host without path or www. prefix
        norm = canonicalize_url(host)
        if norm is None or norm.host.startswith("www."):
            raise ValueError(f"Invalid seed_domain host: {raw!r}")
    if is_allowlisted(norm.host, norm.root_domain, ""):
        raise ValueError(f"Refusing allowlisted domain as seed_domain: {norm.host}")
    return norm.host


@dataclass(slots=True)
class BaselineSnapshot:
    """Objective baseline recorded at submit time for later Audit / ACT_NXDOMAIN / ACT_BLOCK diffing."""

    domain: str
    dns_a: list[str] = field(default_factory=list)
    dns_ns: list[str] = field(default_factory=list)
    http_status: int | None = None
    final_url: str = ""
    is_active: bool = False
    is_blocked_id: bool = False
    block_reason: str = ""
    raw_sha256: str = ""
    captured_at_wib: str = field(default_factory=now_wib_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EvidenceBundle:
    """Complete passive evidence package collected for one Hackathon 303 seed domain."""

    seed_domain: str
    root_domain: str
    category_claim: str = "judol"
    found_at: str = field(default_factory=now_wib_iso)
    captured_at_wib: str = field(default_factory=now_wib_iso)
    robots_txt_fetched: bool = False
    robots_txt_allows_root: bool = True
    robots_disallowed_paths: list[str] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)

    # A.1 Bukti Dasar
    http_status: int | None = None
    final_url: str = ""
    page_title: str = ""
    http_headers: dict[str, str] = field(default_factory=dict)
    raw_html_sha256: str = ""
    favicon_mmh3: str = ""
    dns_records: dict[str, list[str]] = field(default_factory=dict)
    whois_info: dict[str, Any] = field(default_factory=dict)
    asn_info: dict[str, Any] = field(default_factory=dict)
    origin_attribution: dict[str, Any] = field(default_factory=dict)
    archive_permalink: str = ""
    fingerprint: dict[str, Any] = field(default_factory=dict)
    keyword_evidence: dict[str, Any] = field(default_factory=dict)
    link_alt_page: str = ""
    link_alt_mirrors: list[dict[str, Any]] = field(default_factory=list)

    # A.2 Klaster (can be enriched by cluster_correlator output)
    cluster_id: str = ""
    cluster_domains: list[dict[str, Any]] = field(default_factory=list)
    cluster_san_domains: list[str] = field(default_factory=list)
    cluster_signal_classes: list[str] = field(default_factory=list)

    # A.3 Passive Public Asset Checks (Read-Only ONLY)
    sourcemap_findings: list[dict[str, Any]] = field(default_factory=list)
    passive_asset_notes: list[str] = field(default_factory=list)
    extra_deep_findings: list[dict[str, Any]] = field(default_factory=list)

    # A.4 Uang & Legal
    deposit_page_url: str = ""
    deposit_login_required: bool = False
    payment_evidence: dict[str, Any] = field(default_factory=dict)
    ads_trackers: dict[str, Any] = field(default_factory=dict)
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    legal_claims: dict[str, Any] = field(default_factory=dict)

    # Screenshots (raw + bannered paths)
    screenshots: list[dict[str, Any]] = field(default_factory=list)
    before_evidence: dict[str, Any] = field(default_factory=dict)
    after_evidence: dict[str, Any] = field(default_factory=dict)

    # Baseline & Abuse Actions
    baseline: BaselineSnapshot | None = None
    abuse_actions: list[dict[str, Any]] = field(default_factory=list)
    tools_used: list[str] = field(
        default_factory=lambda: ["r303-passive", "httpx", "dnspython", "crt.sh", "urlscan.io"]
    )
    ai_used: list[str] = field(
        default_factory=lambda: ["deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"]
    )
    ai_summary_notes: str = ""
    suggested_claims: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceBundle":
        raw = dict(data)
        base_raw = raw.pop("baseline", None)
        baseline = BaselineSnapshot(**base_raw) if isinstance(base_raw, dict) else None
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in valid_fields}
        return cls(baseline=baseline, **filtered)


def _create_passive_client(timeout: float = 12.0, *, proxy: str | None = None) -> httpx.Client:
    """Create a strict read-only httpx.Client with verify=True, follow_redirects=False, and optional OpSec proxy."""
    resolved_proxy = resolve_h303_http_proxy(proxy)
    kwargs: dict[str, Any] = {
        "timeout": timeout,
        "verify": True,
        "follow_redirects": False,
        "headers": _BROWSER_HEADERS,
    }
    if resolved_proxy:
        kwargs["proxy"] = resolved_proxy
    return httpx.Client(**kwargs)


def _fetch_robots_txt(client: httpx.Client, seed_domain: str) -> tuple[RobotFileParser, bool, list[str], list[str]]:
    """Fetch and parse https://{seed_domain}/robots.txt via SSRF-safe GET."""
    rp = RobotFileParser()
    robots_url = f"https://{seed_domain}/robots.txt"
    disallowed: list[str] = []
    sitemaps: list[str] = []
    fetched = False
    try:
        resp = safe_sync_get(client, robots_url, max_redirects=3, timeout=7.0)
        if resp.status_code == 200 and resp.text:
            fetched = True
            lines = resp.text.splitlines()
            rp.parse(lines)
            for ln in lines:
                s = ln.strip()
                low = s.lower()
                if low.startswith("disallow:"):
                    val = s.split(":", 1)[1].strip()
                    if val:
                        disallowed.append(val)
                elif low.startswith("sitemap:"):
                    val = s.split(":", 1)[1].strip()
                    if val.startswith(("http://", "https://")):
                        sitemaps.append(val)
    except Exception as exc:
        logger.debug("robots.txt skipped for %s: %s", seed_domain, exc)
    return rp, fetched, disallowed[:40], sitemaps[:10]


def _can_fetch_url(rp: RobotFileParser, robots_fetched: bool, url: str) -> bool:
    if not robots_fetched:
        return True
    try:
        return bool(rp.can_fetch("*", url))
    except Exception:
        return True


def _resolve_dns_records(domain: str, resolver: dns.resolver.Resolver | None = None) -> dict[str, list[str]]:
    """Query A, AAAA, NS, MX, TXT passively via dnspython."""
    res = resolver or dns.resolver.Resolver()
    res.lifetime = 5.0
    out: dict[str, list[str]] = {"A": [], "AAAA": [], "NS": [], "MX": [], "TXT": []}
    for rtype in ("A", "AAAA", "NS", "MX", "TXT"):
        try:
            ans = res.resolve(domain, rtype)
            vals: list[str] = []
            for rdata in ans:
                if rtype == "MX":
                    vals.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.').lower()}")
                elif rtype == "TXT":
                    vals.append("".join(p.decode("utf-8", errors="ignore") for p in getattr(rdata, "strings", [str(rdata).encode()])).strip('"'))
                else:
                    vals.append(str(rdata).rstrip(".").lower())
            out[rtype] = list(dict.fromkeys(vals))
        except (dns.exception.DNSException, Exception):
            continue
    return out


def _lookup_ip_rdap_asn(client: httpx.Client, ip_str: str) -> dict[str, Any]:
    """Passively query RDAP for an IP address to extract ASN, org name, and abuse email."""
    info: dict[str, Any] = {"ip": ip_str, "asn": "", "org": "", "abuse_emails": [], "is_cdn": False}
    try:
        validate_host(ip_str, resolve_dns=False)
        resp = safe_sync_get(client, f"https://rdap.org/ip/{ip_str}", max_redirects=4, timeout=8.0)
        if resp.status_code != 200:
            return info
        data = resp.json()
        info["org"] = str(data.get("name") or data.get("handle") or "")
        # Extract ASN from arin_originas0 or remarks or cidr0
        origin_as = data.get("arin_originas0_originautnums") or []
        if isinstance(origin_as, list) and origin_as:
            info["asn"] = f"AS{origin_as[0]}"
        for ent in data.get("entities") or []:
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            vcard = ent.get("vcardArray")
            emails = _extract_emails_from_vcard(vcard)
            if "abuse" in roles or not info["abuse_emails"]:
                for em in emails:
                    if em not in info["abuse_emails"]:
                        info["abuse_emails"].append(em)
            if not info["org"] and ent.get("handle"):
                info["org"] = str(ent.get("handle"))
        if info["asn"] in CDN_ASN_NAMES:
            info["is_cdn"] = True
            info["org"] = info["org"] or CDN_ASN_NAMES[info["asn"]]
        elif any(k in info["org"].lower() for k in ("cloudflare", "akamai", "fastly", "cloudfront")):
            info["is_cdn"] = True
    except Exception as exc:
        logger.debug("RDAP IP lookup skipped for %s: %s", ip_str, exc)
    return info


def _extract_emails_from_vcard(vcard: Any) -> list[str]:
    found: list[str] = []
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return found
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == "email":
            em = str(item[3]).strip().lower()
            if _EMAIL_RE.fullmatch(em) and em not in found:
                found.append(em)
    return found


def _lookup_domain_rdap_whois(client: httpx.Client, domain: str) -> dict[str, Any]:
    """Passively query RDAP (and fallback python-whois) for registrar, dates, and abuse contact."""
    result: dict[str, Any] = {
        "registrar": "",
        "created_at": "",
        "updated_at": "",
        "expires_at": "",
        "abuse_email": "",
        "nameservers": [],
        "source": "",
    }
    try:
        resp = safe_sync_get(client, f"https://rdap.org/domain/{domain}", max_redirects=4, timeout=8.0)
        if resp.status_code == 200:
            data = resp.json()
            result["source"] = "rdap.org"
            for ev in data.get("events") or []:
                act = str(ev.get("eventAction") or "").lower()
                dt = str(ev.get("eventDate") or "")
                if act == "registration" and not result["created_at"]:
                    result["created_at"] = dt
                elif act == "last changed" and not result["updated_at"]:
                    result["updated_at"] = dt
                elif act == "expiration" and not result["expires_at"]:
                    result["expires_at"] = dt
            for ns in data.get("nameservers") or []:
                ldh = str(ns.get("ldhName") or "").lower().rstrip(".")
                if ldh and ldh not in result["nameservers"]:
                    result["nameservers"].append(ldh)
            for ent in data.get("entities") or []:
                roles = [str(r).lower() for r in (ent.get("roles") or [])]
                if "registrar" in roles:
                    vcard = ent.get("vcardArray")
                    if isinstance(vcard, list) and len(vcard) >= 2:
                        for prop in vcard[1]:
                            if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "fn":
                                result["registrar"] = str(prop[3]).strip()
                    for sub in ent.get("entities") or []:
                        sub_roles = [str(r).lower() for r in (sub.get("roles") or [])]
                        if "abuse" in sub_roles:
                            ems = _extract_emails_from_vcard(sub.get("vcardArray"))
                            if ems:
                                result["abuse_email"] = ems[0]
                    if not result["abuse_email"]:
                        ems = _extract_emails_from_vcard(vcard)
                        if ems:
                            result["abuse_email"] = ems[0]
            return result
    except Exception as exc:
        logger.debug("RDAP domain lookup skipped for %s: %s", domain, exc)

    try:
        import whois  # type: ignore

        w = whois.whois(domain)
        result["source"] = "python-whois"
        result["registrar"] = str(getattr(w, "registrar", "") or "")
        cdate = getattr(w, "creation_date", None)
        if isinstance(cdate, list) and cdate:
            cdate = cdate[0]
        if cdate:
            result["created_at"] = str(cdate)
        udate = getattr(w, "updated_date", None)
        if isinstance(udate, list) and udate:
            udate = udate[0]
        if udate:
            result["updated_at"] = str(udate)
        ems = getattr(w, "emails", None)
        if isinstance(ems, str):
            ems = [ems]
        if isinstance(ems, list):
            abuse = [e for e in ems if "abuse" in str(e).lower()]
            if abuse:
                result["abuse_email"] = str(abuse[0]).lower()
            elif ems:
                result["abuse_email"] = str(ems[0]).lower()
    except Exception as exc:
        logger.debug("python-whois fallback skipped for %s: %s", domain, exc)
    return result


def _passive_origin_attribution(
    client: httpx.Client,
    seed_domain: str,
    dns_records: dict[str, list[str]],
    primary_ip_info: dict[str, Any],
) -> dict[str, Any]:
    """Identify potential origin IP behind CDN strictly via passive DNS (MX/SPF), crt.sh, and urlscan.io."""
    candidates: list[dict[str, Any]] = []
    seen_ips: set[str] = set()

    def _add_candidate(ip_val: str, via: str) -> None:
        if ip_val in seen_ips:
            return
        try:
            validate_host(ip_val, resolve_dns=False)
        except SSRFBlockedError:
            return
        seen_ips.add(ip_val)
        ip_meta = _lookup_ip_rdap_asn(client, ip_val)
        if not ip_meta.get("is_cdn"):
            candidates.append({
                "ip": ip_val,
                "via": via,
                "asn": ip_meta.get("asn", ""),
                "org": ip_meta.get("org", ""),
                "abuse_emails": ip_meta.get("abuse_emails", []),
            })

    # 1. SPF ip4: directives in TXT
    for txt in dns_records.get("TXT") or []:
        for m in re.finditer(r"ip4:(\d{1,3}(?:\.\d{1,3}){3})", txt):
            _add_candidate(m.group(1), "DNS TXT/SPF ip4")

    # 2. MX host A records (mail servers often expose origin subnet when CDN proxies web)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    for mx_entry in (dns_records.get("MX") or [])[:3]:
        parts = mx_entry.split(None, 1)
        mx_host = parts[-1].strip().rstrip(".")
        if not mx_host or mx_host == seed_domain:
            continue
        try:
            for rdata in resolver.resolve(mx_host, "A"):
                _add_candidate(str(rdata), f"DNS MX ({mx_host})")
        except Exception:
            pass

    # 3. Direct A record if not behind CDN
    for a_ip in dns_records.get("A") or []:
        if not primary_ip_info.get("is_cdn"):
            _add_candidate(a_ip, "Direct DNS A record")

    # 4. Passive urlscan.io metadata (historical or current non-CDN IP)
    try:
        headers = {"User-Agent": "R303/3.0"}
        if settings.urlscan_api_key:
            headers["API-Key"] = settings.urlscan_api_key
        resp = safe_sync_get(
            client,
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{seed_domain}", "size": 5},
            headers=headers,
            timeout=7.0,
        )
        if resp.status_code == 200:
            for hit in resp.json().get("results") or []:
                page = hit.get("page") or {}
                ip_val = str(page.get("ip") or "").strip()
                if ip_val:
                    _add_candidate(ip_val, "urlscan.io passive record")
    except Exception:
        pass

    return {
        "behind_cdn": bool(primary_ip_info.get("is_cdn")),
        "edge_asn": primary_ip_info.get("asn", ""),
        "edge_org": primary_ip_info.get("org", ""),
        "origin_candidates": candidates,
        "primary_origin_ip": candidates[0]["ip"] if candidates else "",
        "primary_origin_org": candidates[0]["org"] if candidates else "",
        "primary_origin_asn": candidates[0]["asn"] if candidates else "",
        "method": "Passive DNS (MX/SPF/A) + urlscan.io + RDAP ASN (zero active scanning)",
    }


def _lookup_archive_permalink(client: httpx.Client, seed_domain: str) -> str:
    """Look up a passive archive/scan permalink on urlscan.io or Wayback Machine."""
    try:
        headers = {"User-Agent": "R303/3.0"}
        if settings.urlscan_api_key:
            headers["API-Key"] = settings.urlscan_api_key
        resp = safe_sync_get(
            client,
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{seed_domain}", "size": 1},
            headers=headers,
            timeout=7.0,
        )
        if resp.status_code == 200:
            results = resp.json().get("results") or []
            if results:
                res_url = str(results[0].get("result") or "").strip()
                if res_url.startswith("https://urlscan.io/"):
                    return res_url
                task_uuid = str((results[0].get("task") or {}).get("uuid") or "").strip()
                if task_uuid:
                    return f"https://urlscan.io/result/{task_uuid}/"
    except Exception:
        pass

    try:
        resp = safe_sync_get(
            client,
            "https://archive.org/wayback/available",
            params={"url": f"https://{seed_domain}/"},
            timeout=6.0,
        )
        if resp.status_code == 200:
            snap = ((resp.json().get("archived_snapshots") or {}).get("closest") or {})
            url_val = str(snap.get("url") or "").strip()
            if url_val:
                return url_val
    except Exception:
        pass
    return ""


def _detect_fingerprint(html: str, headers: dict[str, str], rdap_info: dict[str, Any], asn_info: dict[str, Any]) -> dict[str, Any]:
    """Detect CMS/framework/white-label gambling engine, CDN, registrar, and hosting."""
    low_html = (html or "").lower()
    frameworks: list[str] = []
    checks = (
        ("next.js", "Next.js"),
        ("__next_data__", "Next.js"),
        ("laravel", "Laravel"),
        ("wp-content", "WordPress"),
        ("nexusengine", "Nexus Engine (White-Label Judol)"),
        ("pay4d", "Pay4D (White-Label Togel/Slot)"),
        ("infini88", "Infini88 Engine"),
        ("idnplay", "IDNPlay / IDNPoker"),
        ("idnpoker", "IDNPoker"),
        ("pkvgames", "PKV Games"),
        ("mpo", "MPO White-Label"),
        ("bootstrap", "Bootstrap"),
        ("tailwindcss", "Tailwind CSS"),
        ("vue", "Vue.js"),
        ("react", "React"),
    )
    for needle, label in checks:
        if needle in low_html and label not in frameworks:
            frameworks.append(label)

    server_hdr = headers.get("server", "")
    cdn = ""
    if "cloudflare" in server_hdr.lower() or "cf-ray" in headers:
        cdn = "Cloudflare"
    elif "x-amz-cf-id" in headers or "cloudfront" in headers.get("via", "").lower():
        cdn = "Amazon CloudFront"
    elif "akamai" in server_hdr.lower():
        cdn = "Akamai"
    elif "fastly" in headers.get("via", "").lower():
        cdn = "Fastly"

    return {
        "frameworks": frameworks or ["Custom HTML/PHP"],
        "server_header": server_hdr,
        "x_powered_by": headers.get("x-powered-by", ""),
        "cdn": cdn or ("Cloudflare" if asn_info.get("is_cdn") else "Tidak terdeteksi / Direct"),
        "registrar": rdap_info.get("registrar", ""),
        "hosting_asn": asn_info.get("asn", ""),
        "hosting_org": asn_info.get("org", ""),
    }


def _extract_keyword_evidence(html: str, seed_domain: str, title: str, url: str) -> dict[str, Any]:
    """Extract verifiable judol/illegal markers and raw HTML snippets."""
    try:
        soup = BeautifulSoup(html[:400000], "lxml")
    except Exception:
        soup = BeautifulSoup(html[:400000], "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    visible = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))

    ps = score_page(seed_domain, "/", title=title, body=visible, final_url=url, root_domain=registrable_domain(seed_domain))
    explained = explain_page_signals(seed_domain, "/", title=title, body=visible, final_url=url, root_domain=registrable_domain(seed_domain))
    promos = list(dict.fromkeys(m.group(0).strip() for m in _PROMO_PHRASE_RE.finditer(visible)))[:8]
    pasaran = list(dict.fromkeys(m.group(0).strip() for m in _PASARAN_RE.finditer(visible)))[:12]
    min_amounts = list(dict.fromkeys(m.group(0).strip() for m in _MIN_AMOUNT_RE.finditer(visible)))[:4]

    rtp_links: list[str] = []
    deposit_links: list[str] = []
    alt_links: list[str] = []
    terms_links: list[str] = []

    try:
        full_soup = BeautifulSoup(html[:400000], "lxml")
    except Exception:
        full_soup = BeautifulSoup(html[:400000], "html.parser")

    for a in full_soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        txt = a.get_text(" ", strip=True)
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        abs_u = urljoin(url, href)
        combined = f"{href} {txt}".lower()
        if any(k in combined for k in ("link-alternatif", "link alternatif", "alternatif", "mirror")):
            if abs_u not in alt_links:
                alt_links.append(abs_u)
        if any(k in combined for k in ("/deposit", "deposit", "depo", "pembayaran", "qris", "rekening")):
            if abs_u not in deposit_links:
                deposit_links.append(abs_u)
        if "/rtp" in combined or "rtp slot" in combined or "rtp live" in combined:
            if abs_u not in rtp_links:
                rtp_links.append(abs_u)
        if any(k in combined for k in ("/terms", "/tos", "syarat", "ketentuan", "privacy")):
            if abs_u not in terms_links:
                terms_links.append(abs_u)

    return {
        "page_score": ps.score,
        "category": ps.category,
        "matched_terms": ps.matched_terms[:12],
        "cta_hits": explained.get("cta_hits", []),
        "promo_quotes": promos,
        "pasaran_togel": pasaran,
        "min_amounts": min_amounts,
        "rtp_links": rtp_links[:5],
        "deposit_links": deposit_links[:5],
        "link_alt_candidates": alt_links[:5],
        "terms_links": terms_links[:5],
    }


def extract_payment_evidence(html: str, source_url: str = "") -> dict[str, Any]:
    """Deterministically extract public /deposit payment rails with raw HTML/text snippet proof."""
    try:
        soup = BeautifulSoup(html[:400000], "lxml")
    except Exception:
        soup = BeautifulSoup(html[:400000], "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = re.sub(r"\s+", " ", soup.get_text(" | ", strip=True))

    banks: list[dict[str, str]] = []
    seen_bank_nums: set[str] = set()
    for m in _BANK_RE.finditer(text):
        bank = m.group(1).upper()
        acct = re.sub(r"\s+", " ", m.group(2)).strip()
        digits = re.sub(r"\D", "", acct)
        if len(digits) < 8 or len(digits) > 18 or digits in seen_bank_nums:
            continue
        seen_bank_nums.add(digits)
        window = text[m.start() : min(len(text), m.end() + 140)]
        holder_m = _ACCOUNT_HOLDER_RE.search(window)
        holder = holder_m.group(1).split("|")[0].strip() if holder_m else ""
        banks.append({
            "bank": bank,
            "account_number": acct,
            "account_name": holder or "(lihat tangkapan layar)",
            "raw_snippet": window[:180],
        })

    ewallets: list[dict[str, str]] = []
    seen_ew: set[str] = set()
    for m in _EWALLET_RE.finditer(text):
        prov = m.group(1).upper()
        num = re.sub(r"\s+", " ", m.group(2)).strip()
        digits = re.sub(r"\D", "", num)
        key = f"{prov}:{digits}"
        if len(digits) < 9 or len(digits) > 15 or key in seen_ew:
            continue
        seen_ew.add(key)
        window = text[m.start() : min(len(text), m.end() + 140)]
        holder_m = _ACCOUNT_HOLDER_RE.search(window)
        holder = holder_m.group(1).split("|")[0].strip() if holder_m else ""
        ewallets.append({
            "provider": prov,
            "account_id": num,
            "account_name": holder or "(akun bisnis tertera)",
            "raw_snippet": window[:180],
        })

    qris_items: list[dict[str, str]] = []
    seen_nmid: set[str] = set()
    for m in _QRIS_NMID_RE.finditer(text):
        nmid = m.group(1).upper()
        if nmid in seen_nmid:
            continue
        seen_nmid.add(nmid)
        window = text[max(0, m.start() - 30) : min(len(text), m.end() + 120)]
        holder_m = _ACCOUNT_HOLDER_RE.search(window)
        qris_items.append({
            "nmid": nmid,
            "merchant_name": holder_m.group(1).split("|")[0].strip() if holder_m else "",
            "raw_snippet": window[:180],
        })
    for m in _QRIS_EMVCO_RE.finditer(html[:400000]):
        payload = m.group(1)
        if not qris_items:
            qris_items.append({
                "nmid": "EMVCO-QRIS",
                "merchant_name": "(terkandung dalam string QRIS)",
                "raw_snippet": payload[:120],
            })
        break

    virtual_accounts: list[dict[str, str]] = []
    seen_va: set[str] = set()
    for m in _VA_NUMBER_RE.finditer(text):
        va_raw = re.sub(r"\s+", " ", m.group(1)).strip()
        digits = re.sub(r"\D", "", va_raw)
        if len(digits) < 10 or digits in seen_va:
            continue
        seen_va.add(digits)
        matched_prefix = ""
        bank_hint = ""
        pg_hint = ""
        for pref_len in (5, 4, 3):
            pref = digits[:pref_len]
            if pref in VA_PREFIX_MAP:
                matched_prefix = pref
                bank_hint, pg_hint = VA_PREFIX_MAP[pref]
                break
        if not matched_prefix:
            matched_prefix = digits[:4]
            bank_hint = "Virtual Account Terdeteksi"
            pg_hint = "Aggregator PG (perlu konfirmasi SEMI)"
        window = text[m.start() : min(len(text), m.end() + 140)]
        holder_m = _ACCOUNT_HOLDER_RE.search(window)
        virtual_accounts.append({
            "prefix": matched_prefix,
            "va_number": va_raw,
            "bank_hint": bank_hint,
            "pg_hint": pg_hint,
            "account_name": holder_m.group(1).split("|")[0].strip() if holder_m else "",
            "raw_snippet": window[:180],
        })

    min_amounts = list(dict.fromkeys(m.group(0).strip() for m in _MIN_AMOUNT_RE.finditer(text)))[:4]
    return {
        "source_url": source_url,
        "banks": banks,
        "ewallets": ewallets,
        "qris": qris_items,
        "virtual_accounts": virtual_accounts,
        "min_amounts": min_amounts,
        "currency": "IDR" if ("rp" in text.lower() or "idr" in text.lower()) else "",
    }


def extract_ads_and_trackers(html: str, base_url: str) -> dict[str, Any]:
    """Extract AdSense, GA, GTM, Meta/TikTok Pixel, affiliate params, rel=sponsored, and APK/Play Store links."""
    raw = html[:500000]
    adsense_ids = list(dict.fromkeys(m.group(1) for m in _ADSENSE_RE.finditer(raw)))
    ga_ids = list(dict.fromkeys(m.group(1) for m in _GA_RE.finditer(raw)))
    gtm_ids = list(dict.fromkeys(m.group(1) for m in _GTM_RE.finditer(raw)))
    meta_pixels = list(dict.fromkeys((m.group(1) or m.group(2)) for m in _META_PIXEL_RE.finditer(raw) if (m.group(1) or m.group(2))))
    tiktok_pixels = list(dict.fromkeys(m.group(1) for m in _TIKTOK_PIXEL_RE.finditer(raw)))
    play_store_ids = list(dict.fromkeys(m.group(1) for m in _PLAY_STORE_RE.finditer(raw)))
    apk_links = list(dict.fromkeys(m.group(0) for m in _APK_URL_RE.finditer(raw)))[:10]

    other_networks: list[str] = []
    low = raw.lower()
    for needle, label in (
        ("googlesyndication.com", "Google AdSense"),
        ("doubleclick.net", "Google DoubleClick"),
        ("mgid.com", "MGID"),
        ("propellerads", "PropellerAds"),
        ("popads", "PopAds"),
        ("adsterra", "Adsterra"),
        ("exoclick", "ExoClick"),
    ):
        if needle in low and label not in other_networks:
            other_networks.append(label)

    affiliate_params: list[str] = []
    sponsored_links: list[str] = []
    try:
        soup = BeautifulSoup(raw, "lxml")
    except Exception:
        soup = BeautifulSoup(raw, "html.parser")
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        abs_u = urljoin(base_url, href)
        for pm in _AFFILIATE_PARAM_RE.finditer(abs_u):
            token = f"?{pm.group(1)}={pm.group(2)[:30]}"
            if token not in affiliate_params:
                affiliate_params.append(token)
        rel_val = " ".join(a.get("rel") or []) if isinstance(a.get("rel"), list) else str(a.get("rel") or "")
        if "sponsored" in rel_val.lower():
            if abs_u not in sponsored_links:
                sponsored_links.append(abs_u)
        if href.lower().endswith(".apk") and abs_u not in apk_links:
            apk_links.append(abs_u)

    return {
        "adsense_ids": adsense_ids,
        "ga_ids": ga_ids,
        "gtm_ids": gtm_ids,
        "meta_pixel_ids": meta_pixels,
        "tiktok_pixel_ids": tiktok_pixels,
        "other_ad_networks": other_networks,
        "affiliate_params": affiliate_params[:10],
        "sponsored_links": sponsored_links[:10],
        "apk_links": apk_links[:10],
        "play_store_ids": play_store_ids[:10],
    }


def extract_legal_claims(html: str, terms_links: list[str] | None = None) -> dict[str, Any]:
    """Extract license claims, 18+ badge, ToS links, and detect missing/unverifiable license details."""
    try:
        soup = BeautifulSoup(html[:400000], "lxml")
    except Exception:
        soup = BeautifulSoup(html[:400000], "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))

    claimed_licenses: list[str] = []
    for pat, label in _LICENSE_PATTERNS:
        if re.search(pat, text, re.IGNORECASE) and label not in claimed_licenses:
            claimed_licenses.append(label)

    has_18_plus = bool(re.search(r"\b18\s*\+|21\s*\+|responsible\s+gaming\b", text, re.IGNORECASE))
    license_numbers = list(dict.fromkeys(m.group(0).strip() for m in _LICENSE_NUMBER_RE.finditer(text)))
    inconsistencies: list[str] = []
    if claimed_licenses and not license_numbers:
        inconsistencies.append(
            f"Klaim lisensi ({', '.join(claimed_licenses)}) tercantum tanpa nomor lisensi atau entitas terdaftar"
        )
    if "Certified RNG" in claimed_licenses and not any(x in claimed_licenses for x in ("BMM Testlabs", "iTech Labs", "GLI")):
        inconsistencies.append("Klaim 'Certified RNG' tanpa menyebut lembaga penguji independen")

    return {
        "claimed_licenses": claimed_licenses,
        "license_numbers": license_numbers,
        "has_18_plus_badge": has_18_plus,
        "terms_links": list(terms_links or [])[:5],
        "inconsistencies": inconsistencies,
    }


def trace_redirect_chain(
    client: httpx.Client,
    start_url: str,
    *,
    max_hops: int = 5,
) -> list[dict[str, Any]]:
    """Trace up to `max_hops` HTTP redirects using SSRF-safe per-hop GET."""
    chain: list[dict[str, Any]] = []
    try:
        current = validate_target_url(start_url)
    except SSRFBlockedError:
        return chain

    for hop_idx in range(1, max_hops + 2):
        try:
            resp = client.get(current, follow_redirects=False, timeout=8.0)
        except Exception as exc:
            chain.append({"hop": hop_idx, "url": current, "status": None, "location": "", "error": str(exc)})
            break
        loc = resp.headers.get("location", "")
        chain.append({
            "hop": hop_idx,
            "url": str(resp.url),
            "status": resp.status_code,
            "location": loc,
        })
        if resp.status_code not in (301, 302, 303, 307, 308) or not loc:
            break
        next_u = urljoin(str(resp.url), loc.strip())
        try:
            current = validate_target_url(next_u)
        except SSRFBlockedError as exc:
            chain.append({"hop": hop_idx + 1, "url": next_u, "status": None, "location": "", "error": str(exc)})
            break
    return chain[: max_hops + 1]


def _check_passive_sourcemaps(
    client: httpx.Client,
    rp: RobotFileParser,
    robots_fetched: bool,
    html: str,
    base_url: str,
) -> list[dict[str, Any]]:
    """Passively inspect JS <script src> tags referenced by the page for sourceMappingURL."""
    findings: list[dict[str, Any]] = []
    try:
        soup = BeautifulSoup(html[:400000], "lxml")
    except Exception:
        soup = BeautifulSoup(html[:400000], "html.parser")

    script_urls: list[str] = []
    base_host = (urlsplit(base_url).hostname or "").lower()
    for s in soup.find_all("script", src=True):
        src = str(s.get("src") or "").strip()
        if not src:
            continue
        abs_u = urljoin(base_url, src)
        try:
            validate_target_url(abs_u)
        except SSRFBlockedError:
            continue
        host = (urlsplit(abs_u).hostname or "").lower()
        # Only inspect same-site or non-allowlisted JS bundles
        if host == base_host or not is_allowlisted(host, registrable_domain(host), ""):
            if abs_u not in script_urls:
                script_urls.append(abs_u)
        if len(script_urls) >= 5:
            break

    for js_url in script_urls:
        if not _can_fetch_url(rp, robots_fetched, js_url):
            continue
        try:
            resp = safe_sync_get(client, js_url, max_redirects=2, timeout=6.0)
            if resp.status_code != 200 or not resp.text:
                continue
            tail = resp.text[-1024:]
            m = _SOURCEMAP_DIRECTIVE_RE.search(tail)
            if not m:
                continue
            ref = m.group(1).strip()
            if ref.startswith("data:"):
                continue
            map_url = urljoin(str(resp.url), ref)
            validate_target_url(map_url)
            if not _can_fetch_url(rp, robots_fetched, map_url):
                continue
            m_resp = safe_sync_get(client, map_url, max_redirects=2, timeout=6.0)
            if m_resp.status_code == 200 and m_resp.text:
                parsed = json.loads(m_resp.text[:300000])
                if isinstance(parsed, dict) and "sources" in parsed:
                    findings.append({
                        "js_url": js_url,
                        "sourcemap_url": map_url,
                        "version": parsed.get("version"),
                        "sources_count": len(parsed.get("sources") or []),
                        "sample_sources": [str(x) for x in (parsed.get("sources") or [])[:5]],
                    })
        except Exception:
            continue
    return findings


def _fetch_favicon_mmh3(
    client: httpx.Client,
    rp: RobotFileParser,
    robots_fetched: bool,
    html: str,
    base_url: str,
) -> str:
    """Passively fetch favicon referenced in <link rel='icon'> (or /favicon.ico if allowed) and return mmh3 hash."""
    import base64

    icon_url = ""
    try:
        soup = BeautifulSoup(html[:200000], "lxml")
        for link in soup.find_all("link", href=True):
            rels = " ".join(link.get("rel") or []) if isinstance(link.get("rel"), list) else str(link.get("rel") or "")
            if "icon" in rels.lower():
                icon_url = urljoin(base_url, str(link["href"]).strip())
                break
    except Exception:
        pass

    if not icon_url:
        icon_url = urljoin(base_url, "/favicon.ico")
    if not _can_fetch_url(rp, robots_fetched, icon_url):
        return ""
    try:
        validate_target_url(icon_url)
        resp = safe_sync_get(client, icon_url, max_redirects=2, timeout=5.0)
        if resp.status_code == 200 and resp.content and len(resp.content) <= 512000:
            b64 = base64.encodebytes(resp.content)
            return str(mmh3.hash(b64))
    except Exception:
        pass
    return ""


def collect_passive_evidence(
    seed_domain: str,
    *,
    category_claim: str = "judol",
    cluster_domains: list[dict[str, Any]] | None = None,
    cluster_san_domains: list[str] | None = None,
    ad_redirect_url: str = "",
    client: httpx.Client | None = None,
    dns_resolver_fn: Callable[[str], dict[str, list[str]]] | None = None,
    rdap_domain_fn: Callable[[httpx.Client, str], dict[str, Any]] | None = None,
    ip_asn_fn: Callable[[httpx.Client, str], dict[str, Any]] | None = None,
    origin_fn: Callable[[httpx.Client, str, dict[str, list[str]], dict[str, Any]], dict[str, Any]] | None = None,
    archive_fn: Callable[[httpx.Client, str], str] | None = None,
    timeout: float = 12.0,
) -> EvidenceBundle:
    """Collect 100% passive, read-only Hackathon 303 evidence for a canonical seed_domain."""
    clean_seed = normalize_seed_domain(seed_domain)
    root_dom = registrable_domain(clean_seed) or clean_seed
    ts_wib = now_wib_iso()

    bundle = EvidenceBundle(
        seed_domain=clean_seed,
        root_domain=root_dom,
        category_claim=category_claim if category_claim in ("judol", "penipuan", "ilegal_lain", "tidak_yakin") else "tidak_yakin",
        found_at=ts_wib,
        captured_at_wib=ts_wib,
    )

    owns_client = client is None
    http_client = client or _create_passive_client(timeout=timeout)
    try:
        # 1. robots.txt first
        rp, robots_fetched, disallowed, sitemaps = _fetch_robots_txt(http_client, clean_seed)
        bundle.robots_txt_fetched = robots_fetched
        bundle.robots_disallowed_paths = disallowed
        bundle.sitemap_urls = sitemaps
        root_url = f"https://{clean_seed}/"
        bundle.robots_txt_allows_root = _can_fetch_url(rp, robots_fetched, root_url)

        # 2. Passive DNS, WHOIS/RDAP, ASN, Origin IP, Archive
        dns_recs = (dns_resolver_fn or _resolve_dns_records)(clean_seed)
        bundle.dns_records = dns_recs

        rdap_info = (rdap_domain_fn or _lookup_domain_rdap_whois)(http_client, clean_seed)
        bundle.whois_info = rdap_info

        first_ip = (dns_recs.get("A") or [""])[0]
        asn_info = (ip_asn_fn or _lookup_ip_rdap_asn)(http_client, first_ip) if first_ip else {}
        bundle.asn_info = asn_info
        bundle.origin_attribution = (origin_fn or _passive_origin_attribution)(http_client, clean_seed, dns_recs, asn_info)
        bundle.archive_permalink = (archive_fn or _lookup_archive_permalink)(http_client, clean_seed)

        # 3. Root page passive GET via r303.ssrf
        html = ""
        if bundle.robots_txt_allows_root:
            try:
                resp = safe_sync_get(http_client, root_url, max_redirects=5, timeout=timeout)
                bundle.http_status = resp.status_code
                bundle.final_url = str(resp.url)
                bundle.http_headers = {
                    k: resp.headers[k]
                    for k in _SELECTED_HEADER_KEYS
                    if k in resp.headers
                }
                raw_bytes = resp.content or b""
                bundle.raw_html_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                html = resp.text or ""
            except SSRFBlockedError as exc:
                logger.warning("SSRF blocked for %s: %s", root_url, exc)
                bundle.passive_asset_notes.append(f"SSRF guard blocked fetch: {exc}")
            except Exception as exc:
                logger.debug("Root fetch failed for %s: %s", root_url, exc)
        else:
            bundle.passive_asset_notes.append("robots.txt melarang fetch pada path root '/'")

        # Parse title
        title = ""
        if html:
            try:
                s = BeautifulSoup(html[:120000], "lxml")
                title = s.title.get_text(" ", strip=True) if s.title else ""
            except Exception:
                title = ""
        bundle.page_title = title[:240]

        # 4. Block / Parked check for Baseline
        block_reason = detect_block_or_parked(title=bundle.page_title, body=html[:8000], final_url=bundle.final_url)
        tp_blocked = False
        try:
            tp_blocked = TrustPositifCache().is_blocked(clean_seed, root_dom)
        except Exception:
            tp_blocked = False

        bundle.baseline = BaselineSnapshot(
            domain=clean_seed,
            dns_a=list(dns_recs.get("A") or []),
            dns_ns=list(dns_recs.get("NS") or rdap_info.get("nameservers") or []),
            http_status=bundle.http_status,
            final_url=bundle.final_url or root_url,
            is_active=bool(bundle.http_status is not None and 200 <= bundle.http_status < 400 and not block_reason),
            is_blocked_id=bool(block_reason or tp_blocked),
            block_reason=block_reason or ("TrustPositif local cache" if tp_blocked else ""),
            raw_sha256=bundle.raw_html_sha256,
            captured_at_wib=ts_wib,
        )

        # 5. Fingerprint, Keywords, Ads/Trackers, Legal Claims, Favicon
        bundle.fingerprint = _detect_fingerprint(html, bundle.http_headers, rdap_info, asn_info)
        kw_ev = _extract_keyword_evidence(html, clean_seed, bundle.page_title, bundle.final_url or root_url)
        bundle.keyword_evidence = kw_ev
        bundle.ads_trackers = extract_ads_and_trackers(html, bundle.final_url or root_url)
        bundle.legal_claims = extract_legal_claims(html, terms_links=kw_ev.get("terms_links"))
        if html:
            bundle.favicon_mmh3 = _fetch_favicon_mmh3(http_client, rp, robots_fetched, html, bundle.final_url or root_url)

        # 6. Passive on-site Link Alternatif discovery (ONLY from discovered hrefs, respecting robots.txt)
        alt_candidates = list(kw_ev.get("link_alt_candidates") or [])
        mirror_pool = extract_link_alternatif_urls(html, bundle.final_url or root_url, aggressive=False, max_links=25) if html else []
        if alt_candidates:
            alt_url = alt_candidates[0]
            if _can_fetch_url(rp, robots_fetched, alt_url):
                try:
                    validate_target_url(alt_url)
                    a_resp = safe_sync_get(http_client, alt_url, max_redirects=4, timeout=8.0)
                    if a_resp.status_code == 200 and a_resp.text:
                        bundle.link_alt_page = str(a_resp.url)
                        extracted = extract_link_alternatif_urls(a_resp.text, str(a_resp.url), aggressive=True, max_links=25)
                        for u in extracted:
                            if u not in mirror_pool:
                                mirror_pool.append(u)
                except Exception:
                    pass

        # Verify live status of discovered mirror domains passively (capped at 8 mirrors)
        verified_mirrors: list[dict[str, Any]] = []
        seen_mirror_hosts: set[str] = {clean_seed}
        for raw_m in mirror_pool:
            unwrapped = unwrap_redirect_url(raw_m)
            mnorm = canonicalize_url(unwrapped)
            if not mnorm or mnorm.host in seen_mirror_hosts:
                continue
            if is_allowlisted(mnorm.host, mnorm.root_domain, mnorm.path):
                continue
            seen_mirror_hosts.add(mnorm.host)
            m_status: int | None = None
            try:
                validate_target_url(mnorm.fetch_url)
                m_resp = safe_sync_get(http_client, mnorm.fetch_url, max_redirects=3, timeout=5.0)
                m_status = m_resp.status_code
            except Exception:
                m_status = None
            verified_mirrors.append({
                "domain": mnorm.host,
                "url": mnorm.fetch_url,
                "http_status": m_status,
                "is_live": bool(m_status is not None and 200 <= m_status < 400),
            })
            if len(verified_mirrors) >= 8:
                break
        bundle.link_alt_mirrors = verified_mirrors

        # 7. Passive /deposit discovery (ONLY from on-site hrefs, respecting robots.txt, NO auth bypass)
        dep_candidates = list(kw_ev.get("deposit_links") or [])
        dep_html = html
        dep_url = bundle.final_url or root_url
        if dep_candidates:
            cand = dep_candidates[0]
            if _can_fetch_url(rp, robots_fetched, cand):
                try:
                    validate_target_url(cand)
                    d_resp = safe_sync_get(http_client, cand, max_redirects=4, timeout=8.0)
                    final_d = str(d_resp.url)
                    if any(tok in final_d.lower() for tok in ("/login", "/signin", "/masuk")) or d_resp.status_code in (401, 403):
                        bundle.deposit_login_required = True
                        bundle.deposit_page_url = cand
                    elif d_resp.status_code == 200 and d_resp.text:
                        dep_html = d_resp.text
                        dep_url = final_d
                        bundle.deposit_page_url = final_d
                except Exception:
                    pass
        if not bundle.deposit_page_url:
            bundle.deposit_page_url = dep_url
        bundle.payment_evidence = extract_payment_evidence(dep_html, source_url=dep_url)

        # 8. Redirect chain (if ad_redirect_url supplied)
        if ad_redirect_url:
            bundle.redirect_chain = trace_redirect_chain(http_client, ad_redirect_url, max_hops=5)

        # 9. Passive A.3 checks (read-only static JS sourcemap & sitemap metadata, NO brute-force)
        if html:
            bundle.sourcemap_findings = _check_passive_sourcemaps(http_client, rp, robots_fetched, html, bundle.final_url or root_url)
            if bundle.sourcemap_findings:
                bundle.passive_asset_notes.append(
                    f"Ditemukan {len(bundle.sourcemap_findings)} JS sourcemap publik pasif "
                    "(dicatat sebagai konteks pendukung dossier; item DEEP_* tidak diklaim di imphnen.dev sesuai CONTEXT.md)."
                )
        bundle.passive_asset_notes.append(
            "Pemeriksaan aset statis dilakukan 100% pasif (hanya tautan yang dirujuk HTML/robots.txt, tanpa brute-force path atau klaim DEEP_*)."
        )

        # 10. Cluster enrichment if provided
        if cluster_domains:
            bundle.cluster_domains = list(cluster_domains)
        if cluster_san_domains:
            bundle.cluster_san_domains = list(cluster_san_domains)

        # 11. Suggest deterministic eligible item codes
        bundle.suggested_claims = suggest_eligible_items(bundle)
    finally:
        if owns_client:
            http_client.close()

    return bundle


def suggest_eligible_items(bundle: EvidenceBundle) -> list[str]:
    """Derive deterministic Lampiran A item_codes supported by actual collected evidence."""
    items: list[str] = []
    if bundle.http_status is not None and 200 <= bundle.http_status < 400:
        items.append("EVID_BASIC")
    if bundle.http_headers and (bundle.dns_records.get("A") or bundle.dns_records.get("NS")):
        items.append("EVID_ACTIVE")
    if bundle.keyword_evidence.get("matched_terms") or bundle.keyword_evidence.get("promo_quotes"):
        items.append("EVID_KEYWORD")
    if bundle.fingerprint.get("frameworks") or bundle.fingerprint.get("cdn") or bundle.fingerprint.get("registrar"):
        items.append("EVID_FINGERPRINT")

    live_mirrors = [m for m in bundle.link_alt_mirrors if m.get("is_live")]
    if len(live_mirrors) >= 2:
        items.append("LINK_ALT")

    # Cluster claims
    sig_classes = set(bundle.cluster_signal_classes)
    if bundle.cluster_domains:
        if len(sig_classes) >= 1 or any(d.get("signal_classes") for d in bundle.cluster_domains):
            items.append("KLASTER_SIG1")
        if len(sig_classes) >= 2:
            items.append("KLASTER_SIG2")
        if len(bundle.cluster_domains) >= 3 and len(sig_classes) >= 2:
            items.append("KLASTER_3")
        if len(bundle.cluster_domains) >= 10:
            items.append("KLASTER_10")

    # A.3 passive static: CONTEXT.md excludes all DEEP_* codes on imphnen.dev.
    # Keep passive sourcemap findings as supplementary dossier evidence and support EVID_FINGERPRINT only.
    if bundle.sourcemap_findings and "EVID_FINGERPRINT" not in items:
        items.append("EVID_FINGERPRINT")

    # A.4 Uang & Legal
    pay = bundle.payment_evidence or {}
    if pay.get("banks"):
        items.append("PAY_BANK")
    if pay.get("ewallets"):
        items.append("PAY_EWALLET")
    if pay.get("qris"):
        items.append("PAY_QRIS")
    if pay.get("virtual_accounts"):
        items.append("PAY_VA")
    if sum(1 for k in ("banks", "ewallets", "qris", "virtual_accounts") if pay.get(k)) >= 2:
        items.append("PAY_MAP")

    ads = bundle.ads_trackers or {}
    if ads.get("adsense_ids") or ads.get("meta_pixel_ids") or ads.get("other_ad_networks"):
        items.append("ADS_NETWORK")
    if ads.get("ga_ids") or ads.get("gtm_ids") or ads.get("meta_pixel_ids") or ads.get("affiliate_params"):
        items.append("ADS_AUDIT")
    if 1 <= len(bundle.redirect_chain) <= 6:
        # <= 5 redirects = up to 6 entries (initial + 5 hops)
        if len(bundle.redirect_chain) >= 2:
            items.append("ADS_REDIRECT")
    if ads.get("apk_links") or ads.get("play_store_ids"):
        items.append("ADS_STORE")

    legal = bundle.legal_claims or {}
    if legal.get("claimed_licenses") or legal.get("terms_links") or legal.get("has_18_plus_badge"):
        items.append("LEGAL_CLAIM")
    if legal.get("inconsistencies"):
        items.append("LEGAL_INCONSISTENT")

    return [code for code in dict.fromkeys(items) if not str(code).upper().startswith("DEEP_")]


# --------------------------------------------------------------------------- Static Offline APK Inspector


def _parse_x509_cert_bytes(raw_bytes: bytes) -> list[dict[str, str]]:
    """Parse DER, PEM, or PKCS#7 (META-INF/*.RSA) certificate bytes offline without executing anything."""
    certs: list[dict[str, str]] = []
    if not raw_bytes:
        return certs

    # 1. Try asn1crypto CMS/PKCS#7 SignedData (standard APK v1 META-INF/*.RSA/.DSA/.EC)
    try:
        from asn1crypto import cms, x509 as asn1_x509  # type: ignore

        try:
            ci = cms.ContentInfo.load(raw_bytes)
            if ci["content_type"].native == "signed_data":
                sd = ci["content"]
                for cert_choice in sd["certificates"] or []:
                    if cert_choice.name == "certificate":
                        cert = cert_choice.chosen
                        der = cert.dump()
                        certs.append({
                            "sha256": hashlib.sha256(der).hexdigest(),
                            "issuer": str(cert.issuer.human_friendly),
                            "subject": str(cert.subject.human_friendly),
                            "serial_number": format(int(cert.serial_number), "x"),
                        })
                if certs:
                    return certs
        except Exception:
            pass

        try:
            cert = asn1_x509.Certificate.load(raw_bytes)
            der = cert.dump()
            certs.append({
                "sha256": hashlib.sha256(der).hexdigest(),
                "issuer": str(cert.issuer.human_friendly),
                "subject": str(cert.subject.human_friendly),
                "serial_number": format(int(cert.serial_number), "x"),
            })
            return certs
        except Exception:
            pass
    except Exception:
        pass

    # 2. Fallback to cryptography X.509 (DER or PEM)
    try:
        from cryptography import x509  # type: ignore
        from cryptography.hazmat.primitives import serialization  # type: ignore

        cert_obj = None
        if b"-----BEGIN CERTIFICATE-----" in raw_bytes:
            cert_obj = x509.load_pem_x509_certificate(raw_bytes)
        else:
            cert_obj = x509.load_der_x509_certificate(raw_bytes)
        if cert_obj is not None:
            der = cert_obj.public_bytes(serialization.Encoding.DER)
            certs.append({
                "sha256": hashlib.sha256(der).hexdigest(),
                "issuer": cert_obj.issuer.rfc4514_string(),
                "subject": cert_obj.subject.rfc4514_string(),
                "serial_number": format(int(cert_obj.serial_number), "x"),
            })
            return certs
    except Exception:
        pass

    return certs


def _extract_manifest_from_zip_bytes(raw_manifest: bytes) -> dict[str, Any]:
    """Extract package_name, version_name, version_code, and permissions from plain-text XML manifest."""
    info: dict[str, Any] = {
        "package_name": "",
        "version_name": "",
        "version_code": "",
        "app_name": "",
        "permissions": [],
    }
    if not raw_manifest:
        return info

    # Plain XML manifest (e.g. mock/decoded APK manifests)
    try:
        text = raw_manifest.decode("utf-8")
        if "<manifest" in text:
            root = ET.fromstring(text)
            info["package_name"] = str(root.attrib.get("package") or "").strip()
            for k, v in root.attrib.items():
                lk = k.lower()
                if lk.endswith("versionname") and not info["version_name"]:
                    info["version_name"] = str(v).strip()
                elif lk.endswith("versioncode") and not info["version_code"]:
                    info["version_code"] = str(v).strip()
            perms: list[str] = []
            for elem in root.iter():
                tag = elem.tag.lower()
                if tag.endswith("uses-permission"):
                    for k, v in elem.attrib.items():
                        if k.lower().endswith("name") and v:
                            perms.append(str(v).strip())
                elif tag.endswith("application") and not info["app_name"]:
                    for k, v in elem.attrib.items():
                        if k.lower().endswith("label") and v:
                            info["app_name"] = str(v).strip()
            info["permissions"] = list(dict.fromkeys(perms))
            return info
    except Exception:
        pass

    return info


def inspect_apk_static(
    apk_path: Path | str,
    *,
    force_zipfile_fallback: bool = False,
) -> dict[str, Any]:
    """Purely static, offline APK metadata & signing-certificate inspector for ADS_STORE / KLASTER_*.

    Safety invariant: NEVER executes the APK, NEVER invokes adb/dex/runtime tools.
    Uses `androguard` when available, with a safe `zipfile` fallback if `androguard` is
    unavailable or encounters a non-binary/minimal mock APK archive.
    """
    path = Path(apk_path)
    result: dict[str, Any] = {
        "ok": False,
        "apk_path": str(path),
        "file_sha256": "",
        "file_size_bytes": 0,
        "method": "error",
        "package_name": "",
        "version_name": "",
        "version_code": "",
        "app_name": "",
        "signing_cert_sha256": "",
        "cert_issuer": "",
        "cert_subject": "",
        "signing_certs": [],
        "permissions": [],
        "entries_count": 0,
        "error": "",
    }

    if not path.is_file():
        result["error"] = f"APK file not found: {path}"
        return result

    try:
        raw_file = path.read_bytes()
        result["file_size_bytes"] = len(raw_file)
        result["file_sha256"] = hashlib.sha256(raw_file).hexdigest()
    except Exception as exc:
        result["error"] = f"Failed to read APK bytes: {exc}"
        return result

    if not zipfile.is_zipfile(path):
        result["error"] = "Invalid APK file (not a valid ZIP archive)"
        return result

    try:
        with zipfile.ZipFile(path, "r") as zf:
            result["entries_count"] = len(zf.namelist())
    except Exception as exc:
        result["error"] = f"Corrupt ZIP archive: {exc}"
        return result

    # 1. Preferred static parser: androguard (offline AXML + v1/v2/v3 signing certs)
    if not force_zipfile_fallback:
        try:
            from androguard.core.apk import APK  # type: ignore

            try:
                from loguru import logger as _ag_logger  # type: ignore

                _ag_logger.disable("androguard")
            except Exception:
                pass

            apk = APK(str(path))
            pkg = str(apk.get_package() or "").strip()
            ver_name = str(apk.get_androidversion_name() or "").strip()
            ver_code = str(apk.get_androidversion_code() or "").strip()
            app_name = str(apk.get_app_name() or "").strip()
            perms = [str(p) for p in (apk.get_permissions() or []) if p]

            certs: list[dict[str, str]] = []
            seen_sha: set[str] = set()
            raw_certs = []
            try:
                raw_certs = list(apk.get_certificates() or [])
            except Exception:
                raw_certs = []

            for c in raw_certs:
                try:
                    der = c.dump()
                    sha = hashlib.sha256(der).hexdigest()
                    if sha in seen_sha:
                        continue
                    seen_sha.add(sha)
                    certs.append({
                        "sha256": sha,
                        "issuer": str(c.issuer.human_friendly),
                        "subject": str(c.subject.human_friendly),
                        "serial_number": format(int(c.serial_number), "x"),
                    })
                except Exception:
                    continue

            if pkg or ver_name or certs:
                result["ok"] = True
                result["method"] = "androguard"
                result["package_name"] = pkg
                result["version_name"] = ver_name
                result["version_code"] = ver_code
                result["app_name"] = app_name
                result["permissions"] = perms[:100]
                result["signing_certs"] = certs
                if certs:
                    result["signing_cert_sha256"] = certs[0]["sha256"]
                    result["cert_issuer"] = certs[0]["issuer"]
                    result["cert_subject"] = certs[0]["subject"]
                return result
        except Exception as exc:
            logger.debug("androguard static parse fell back to zipfile for %s: %s", path, exc)

    # 2. Safe offline zipfile fallback
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            result["entries_count"] = len(names)

            if "AndroidManifest.xml" in names:
                man = _extract_manifest_from_zip_bytes(zf.read("AndroidManifest.xml"))
                result["package_name"] = man["package_name"]
                result["version_name"] = man["version_name"]
                result["version_code"] = man["version_code"]
                result["app_name"] = man["app_name"]
                result["permissions"] = man["permissions"]

            certs: list[dict[str, str]] = []
            seen_sha: set[str] = set()
            cert_entries = [
                n
                for n in names
                if n.upper().startswith("META-INF/")
                and n.upper().endswith((".RSA", ".DSA", ".EC", ".CER", ".CRT", ".PEM"))
            ]
            for entry in sorted(cert_entries):
                cert_bytes = zf.read(entry)
                parsed_certs = _parse_x509_cert_bytes(cert_bytes)
                if parsed_certs:
                    for item in parsed_certs:
                        if item["sha256"] not in seen_sha:
                            seen_sha.add(item["sha256"])
                            certs.append(item)
                elif cert_bytes:
                    raw_sha = hashlib.sha256(cert_bytes).hexdigest()
                    if raw_sha not in seen_sha:
                        seen_sha.add(raw_sha)
                        certs.append({
                            "sha256": raw_sha,
                            "issuer": "",
                            "subject": "",
                            "serial_number": "",
                        })

            result["signing_certs"] = certs
            if certs:
                result["signing_cert_sha256"] = certs[0]["sha256"]
                result["cert_issuer"] = certs[0]["issuer"]
                result["cert_subject"] = certs[0]["subject"]
            result["ok"] = True
            result["method"] = "zipfile_fallback"
            return result
    except Exception as exc:
        result["error"] = f"Static zipfile inspection failed: {exc}"
        return result
