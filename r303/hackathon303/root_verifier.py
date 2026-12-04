"""Hackathon 303 Vault Root-Domain Verifier, Anti-DQ Filter, and Primary Seed Selector."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import csv
import logging
import re
import sqlite3
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import mmh3
from bs4 import BeautifulSoup

from r303.db import SHARED_PUBLIC_PLATFORMS
from r303.lexicon import (
    BIOLINK_HUB_DOMAINS,
    SAFE_ROOT_DOMAINS,
    SUBDOMAIN_SHARED_ROOTS,
    detect_block_or_parked,
    extract_link_alternatif_urls,
    is_cloudflare_challenge,
    score_page,
)
from r303.normalize import (
    BLOCKED_LOCAL_SUFFIXES,
    GOV_EDU_SUFFIXES,
    _is_ip_literal,
    _is_valid_fqdn,
    is_gov_edu_host,
    registrable_domain,
)
from r303.ssrf import SSRFBlockedError, safe_async_get, validate_host, validate_target_url
from r303.validator import SHORTENER_HOSTS

logger = logging.getLogger(__name__)

EXCLUDED_SHARED_ROOTS: frozenset[str] = frozenset({
    *SHARED_PUBLIC_PLATFORMS,
    *BIOLINK_HUB_DOMAINS,
    *SUBDOMAIN_SHARED_ROOTS,
    *SHORTENER_HOSTS,
    "pages.dev",
    "workers.dev",
    "heylink.me",
    "linktr.ee",
    "vercel.app",
    "blogspot.com",
    "s.id",
    "bit.ly",
    "t.me",
})

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_SOFT_404_TITLE_RE = re.compile(
    r"(?:404\s+not\s+found|page\s+not\s+found|halaman\s+tidak\s+ditemukan|"
    r"laman\s+tidak\s+ditemukan|index\s+of\s*/|directory\s+listing|"
    r"welcome\s+to\s+nginx|apache2?\s+.*default\s+page|default\s+web\s*(?:site\s*)?page|"
    r"coming\s+soon|under\s+construction)",
    re.IGNORECASE,
)

# Passive tracker ID regexes (compiled once).
_GA4_RE = re.compile(r"\b(G-[A-Z0-9]{6,16})\b")
_UA_RE = re.compile(r"\b(UA-\d{4,12}-\d{1,4})\b")
_GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{4,12})\b")
_ADSENSE_RE = re.compile(r"\b(ca-pub-\d{10,20})\b", re.IGNORECASE)
_META_PIXEL_RE = re.compile(
    r"(?:fbq\s*\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]|"
    r"facebook\.com/tr\?[^\"'>]*\bid=(\d{10,20}))",
    re.IGNORECASE,
)
_LIVECHAT_LICENSE_RE = re.compile(
    r"(?:__lc\.license\s*=\s*(\d{5,12})|"
    r"__lc\s*=\s*\{[^}]{0,120}?license\s*:\s*(\d{5,12})|"
    r"livechatinc\.com/tracking\.js[^\s'\"<>]*?(\d{5,12}))",
    re.IGNORECASE,
)
_TAWK_WIDGET_RE = re.compile(r"embed\.tawk\.to/([a-f0-9]{20,32}/[a-z0-9]+)", re.IGNORECASE)
_JIVO_WIDGET_RE = re.compile(r"code\.jivosite\.com/widget/([A-Za-z0-9]{6,20})", re.IGNORECASE)
_CRISP_WIDGET_RE = re.compile(r"CRISP_WEBSITE_ID\s*=\s*['\"]([a-f0-9-]{20,40})['\"]", re.IGNORECASE)
_PLAY_STORE_PKG_RE = re.compile(r"play\.google\.com/store/apps/details\?id=([a-zA-Z0-9._]+)", re.IGNORECASE)
_APK_FILE_RE = re.compile(r"https?://[^\s'\"<>]+?/([a-zA-Z0-9._-]+\.apk)(?:\?[^\s'\"<>]*)?", re.IGNORECASE)
_EXTRA_PARKED_RE = re.compile(
    r"(?:domain\s+(?:has\s+)?expired|this\s+domain\s+(?:is\s+)?parked|"
    r"godaddy\s+domain\s+parking|namecheap\s+parking|courtesy\s+of\s+sedo|"
    r"account\s+suspended|website\s+is\s+currently\s+unavailable)",
    re.IGNORECASE,
)
_DEPOSIT_HINT_RE = re.compile(
    r"(?:/deposit\b|/depo\b|\bdeposit\s+(?:qris|dana|ovo|gopay|bank|pulsa)\b|\bminimal\s+deposit\b)",
    re.IGNORECASE,
)
_LINK_ALT_HINT_RE = re.compile(r"(?:/link-?alternatif\b|\blink\s+alternatif\b)", re.IGNORECASE)
_RTP_HINT_RE = re.compile(r"(?:/rtp\b|\brtp\s+live\b|\bbocoran\s+rtp\b)", re.IGNORECASE)
_FAST_PARKED_PRECHECK_RE = re.compile(
    r"positif|aduan|labuh|blokir|blocked|kominfo|komdigi|for\s+sale|buy\s+this|inquire|"
    r"sedo|bodis|dan\.com|hugedomains|afternic|parking|404|not\s+found|tidak\s+ditemukan|"
    r"index\s+of|directory\s+listing|nginx|apache|default\s+web|coming\s+soon|under\s+construction",
    re.IGNORECASE,
)


def normalize_root_domain(raw_url_or_host: str) -> str | None:
    """Normalize a raw URL or hostname to its canonical lowercase eTLD+1 root domain.

    Strips scheme, www., path, query, fragment, and port; rejects IPs, credentials,
    localhost/.local, and malformed hostnames.
    """
    if not raw_url_or_host or not isinstance(raw_url_or_host, str):
        return None
    cleaned = _ZERO_WIDTH_RE.sub("", raw_url_or_host).strip().strip("<>\"'`,;")
    if not cleaned or "\\" in cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None

    if "://" in cleaned:
        scheme = cleaned.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            return None
        to_parse = cleaned
    elif cleaned.startswith("//"):
        to_parse = f"https:{cleaned}"
    else:
        to_parse = f"https://{cleaned}"

    try:
        parts = urlsplit(to_parse)
    except ValueError:
        return None

    netloc = parts.netloc
    if not netloc or "@" in netloc or parts.username is not None or parts.password is not None:
        return None
    if "[" in netloc or "]" in netloc:
        return None

    host = (parts.hostname or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]

    if not host or _is_ip_literal(host) or not _is_valid_fqdn(host):
        return None
    if host == "localhost" or any(host.endswith(sfx) for sfx in BLOCKED_LOCAL_SUFFIXES):
        return None

    root = registrable_domain(host)
    if not root or _is_ip_literal(root) or not _is_valid_fqdn(root):
        return None
    return root


@dataclass(slots=True)
class RootEligibility:
    root_domain: str | None
    eligible_as_seed: bool
    reason: str
    is_institutional: bool = False
    is_defacement_target: bool = False
    is_shared_host: bool = False
    is_safe_domain: bool = False
    is_parked_or_blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_root_eligibility(
    raw_or_host: str,
    *,
    path: str = "",
    title: str = "",
    body: str = "",
    final_url: str = "",
    category: str = "",
    status: str | None = None,
    verify_grade: str | None = None,
    require_bounty_locked: bool = False,
) -> RootEligibility:
    """Apply strict anti-farming, anti-DQ, and BOUNTY_LOCKED_3X rules to a candidate."""
    root = normalize_root_domain(raw_or_host)
    if not root:
        return RootEligibility(root_domain=None, eligible_as_seed=False, reason="INVALID_DOMAIN")

    if root in SAFE_ROOT_DOMAINS:
        return RootEligibility(
            root_domain=root,
            eligible_as_seed=False,
            reason="SAFE_ALLOWLIST",
            is_safe_domain=True,
        )

    if root in EXCLUDED_SHARED_ROOTS:
        return RootEligibility(
            root_domain=root,
            eligible_as_seed=False,
            reason="SHARED_HOST_OR_BIOLINK",
            is_shared_host=True,
        )

    if is_gov_edu_host(root):
        norm_path = (path or "").strip()
        is_deface = (category or "").upper() == "DEFACEMENT_JUDOL" and bool(norm_path and norm_path != "/")
        return RootEligibility(
            root_domain=root,
            eligible_as_seed=False,
            reason="INSTITUTIONAL_DEFACEMENT_TARGET" if is_deface else "INSTITUTIONAL_ROOT_PROTECTED",
            is_institutional=True,
            is_defacement_target=is_deface,
        )

    if detect_block_or_parked(title=title, body=body, final_url=final_url) or _SOFT_404_TITLE_RE.search(title or ""):
        return RootEligibility(
            root_domain=root,
            eligible_as_seed=False,
            reason="PARKED_OR_BLOCKED",
            is_parked_or_blocked=True,
        )

    if require_bounty_locked:
        st = (status or "").upper()
        gr = (verify_grade or "").upper()
        if st != "VERIFIED" or gr != "BOUNTY_LOCKED_3X":
            return RootEligibility(
                root_domain=root,
                eligible_as_seed=False,
                reason="NOT_VERIFIED_BOUNTY_LOCKED_3X",
            )

    return RootEligibility(
        root_domain=root,
        eligible_as_seed=True,
        reason="ELIGIBLE_STANDALONE_SEED",
    )


@contextlib.contextmanager
def open_readonly_sqlite(db_path: Path | str) -> Iterator[sqlite3.Connection]:
    """Open an existing SQLite database strictly read-only without mutating WAL/rows."""
    p = Path(db_path)
    if not p.exists():
        raise FileNotFoundError(f"Vault database not found: {p}")
    uri = f"file:{p.resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    try:
        yield conn
    finally:
        conn.close()


def load_candidates_from_file(file_path: Path | str) -> list[dict[str, Any]]:
    """Load candidate domains/URLs from a .txt or .csv file."""
    p = Path(file_path)
    if not p.is_file():
        raise FileNotFoundError(f"Candidate file not found: {p}")

    out: list[dict[str, Any]] = []
    if p.suffix.lower() == ".csv":
        with p.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames:
                key_cols = ("seed_domain", "raw_url", "url", "domain", "host", "canonical_key")
                for row in reader:
                    raw = ""
                    for col in key_cols:
                        if row.get(col):
                            raw = str(row[col]).strip()
                            break
                    if not raw:
                        first_val = next(iter(row.values()), "")
                        raw = str(first_val or "").strip()
                    root = normalize_root_domain(raw)
                    if root:
                        out.append({
                            "raw_url": raw,
                            "root_domain": root,
                            "category": str(row.get("category") or "JUDOL").upper(),
                            "status": str(row.get("status") or ""),
                            "verify_grade": str(row.get("verify_grade") or ""),
                        })
                return out

    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "#" in s:
            s = s.split("#", 1)[0].strip()
        root = normalize_root_domain(s)
        if root:
            out.append({"raw_url": s, "root_domain": root, "category": "JUDOL"})
    return out


def audit_vault_roots(
    db_path: Path | str,
    *,
    max_seed_examples: int = 5000,
) -> dict[str, Any]:
    """Run a read-only audit of a Vault SQLite DB, enforcing BOUNTY_LOCKED_3X and eTLD+1 rules."""
    status_counts: dict[str, int] = {}
    grade_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}

    verified_count = 0
    bounty_locked_3x_count = 0
    verified_and_locked_count = 0
    non_locked_verified_count = 0
    candidate_count = 0

    excluded_counts: dict[str, int] = {
        "SAFE_ALLOWLIST": 0,
        "SHARED_HOST_OR_BIOLINK": 0,
        "INSTITUTIONAL_ROOT_PROTECTED": 0,
        "INSTITUTIONAL_DEFACEMENT_TARGET": 0,
        "PARKED_OR_BLOCKED": 0,
        "INVALID_DOMAIN": 0,
    }

    locked_roots_by_cat: dict[str, set[str]] = {
        "JUDOL": set(),
        "PHISHING_ID": set(),
        "PINJOL_ILEGAL": set(),
        "DEFACEMENT_JUDOL": set(),
    }
    all_roots_by_cat: dict[str, set[str]] = {
        "JUDOL": set(),
        "PHISHING_ID": set(),
        "PINJOL_ILEGAL": set(),
        "DEFACEMENT_JUDOL": set(),
    }

    # Signal preview accumulators across distinct roots in the vault.
    favicon_to_roots: dict[str, set[str]] = {}
    san_to_roots: dict[str, set[str]] = {}
    outbound_edges: dict[str, set[str]] = {}
    root_best_row: dict[str, dict[str, Any]] = {}
    defacement_targets: dict[str, dict[str, Any]] = {}

    _outbound_re = re.compile(r"(?:outbound_from|biolink_hub)=([^\s|]+)")
    root_cache: dict[str, str | None] = {}

    def _cached_root(val: str) -> str | None:
        if val in root_cache:
            return root_cache[val]
        res = normalize_root_domain(val)
        if len(root_cache) < 200_000:
            root_cache[val] = res
        return res

    with open_readonly_sqlite(db_path) as conn:
        total_rows = int(conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0])
        cursor = conn.execute(
            """
            SELECT canonical_key, raw_url, host, root_domain, path, source, category,
                   tier, http_status, final_url, title, favicon_hash,
                   heuristic_score, evidence_snippet, status, verify_passes,
                   verify_grade, server_header, tls_sans_json
            FROM urls
            """
        )

        while True:
            batch = cursor.fetchmany(5000)
            if not batch:
                break
            for r in batch:
                st = str(r["status"] or "UNKNOWN").upper()
                gr = str(r["verify_grade"] or "UNVERIFIED").upper()
                cat = str(r["category"] or "JUDOL").upper()

                status_counts[st] = status_counts.get(st, 0) + 1
                grade_counts[gr] = grade_counts.get(gr, 0) + 1
                category_counts[cat] = category_counts.get(cat, 0) + 1

                if st == "VERIFIED":
                    verified_count += 1
                    if gr == "BOUNTY_LOCKED_3X":
                        verified_and_locked_count += 1
                    else:
                        non_locked_verified_count += 1
                elif st == "CANDIDATE":
                    candidate_count += 1

                if gr == "BOUNTY_LOCKED_3X":
                    bounty_locked_3x_count += 1

                host_or_url = str(r["host"] or r["canonical_key"] or r["raw_url"] or "")
                root = _cached_root(host_or_url)
                if not root:
                    excluded_counts["INVALID_DOMAIN"] += 1
                    continue

                if root in SAFE_ROOT_DOMAINS:
                    excluded_counts["SAFE_ALLOWLIST"] += 1
                    continue
                if root in EXCLUDED_SHARED_ROOTS:
                    excluded_counts["SHARED_HOST_OR_BIOLINK"] += 1
                    continue

                path_val = str(r["path"] or "")
                title_val = str(r["title"] or "")
                body_val = str(r["evidence_snippet"] or "")
                final_val = str(r["final_url"] or "")

                if is_gov_edu_host(root):
                    norm_path = path_val.strip()
                    is_deface = cat == "DEFACEMENT_JUDOL" and bool(norm_path and norm_path != "/")
                    if is_deface:
                        excluded_counts["INSTITUTIONAL_DEFACEMENT_TARGET"] += 1
                        if st == "VERIFIED" and gr == "BOUNTY_LOCKED_3X":
                            locked_roots_by_cat["DEFACEMENT_JUDOL"].add(root)
                        all_roots_by_cat["DEFACEMENT_JUDOL"].add(root)
                        if root not in defacement_targets:
                            defacement_targets[root] = {
                                "canonical_key": r["canonical_key"],
                                "root_domain": root,
                                "status": st,
                                "verify_grade": gr,
                                "title": title_val,
                            }
                    else:
                        excluded_counts["INSTITUTIONAL_ROOT_PROTECTED"] += 1
                    continue

                if (title_val or body_val or final_val) and (
                    _FAST_PARKED_PRECHECK_RE.search(title_val)
                    or _FAST_PARKED_PRECHECK_RE.search(body_val)
                    or _FAST_PARKED_PRECHECK_RE.search(final_val)
                ):
                    if detect_block_or_parked(title=title_val, body=body_val, final_url=final_val) or (
                        title_val and _SOFT_404_TITLE_RE.search(title_val)
                    ):
                        excluded_counts["PARKED_OR_BLOCKED"] += 1
                        continue

                if cat in all_roots_by_cat:
                    all_roots_by_cat[cat].add(root)

                if st == "VERIFIED" and gr == "BOUNTY_LOCKED_3X":
                    if cat in locked_roots_by_cat:
                        locked_roots_by_cat[cat].add(root)

                    # Keep strongest representative row per standalone root and merge observed signals.
                    hscore = int(r["heuristic_score"] or 0)
                    is_root_path = not (r["path"] or "").strip("/")
                    prev = root_best_row.get(root)
                    if prev is None:
                        root_best_row[root] = {
                            "canonical_key": r["canonical_key"],
                            "root_domain": root,
                            "host": r["host"],
                            "path": r["path"] or "",
                            "category": cat,
                            "status": st,
                            "verify_grade": gr,
                            "http_status": r["http_status"],
                            "final_url": r["final_url"] or "",
                            "title": r["title"] or "",
                            "favicon_hash": r["favicon_hash"] or "",
                            "heuristic_score": hscore,
                            "server_header": r["server_header"] or "",
                            "tls_sans_json": r["tls_sans_json"] or "",
                            "evidence_snippet": r["evidence_snippet"] or "",
                            "is_root_path": is_root_path,
                        }
                    else:
                        if (is_root_path and not prev["is_root_path"]) or hscore > prev["heuristic_score"]:
                            prev["canonical_key"] = r["canonical_key"]
                            prev["host"] = r["host"]
                            prev["path"] = r["path"] or ""
                            prev["heuristic_score"] = hscore
                            prev["is_root_path"] = is_root_path
                            if r["title"]:
                                prev["title"] = r["title"]
                        if not prev["favicon_hash"] and r["favicon_hash"]:
                            prev["favicon_hash"] = r["favicon_hash"]
                        if not prev["tls_sans_json"] and r["tls_sans_json"]:
                            prev["tls_sans_json"] = r["tls_sans_json"]
                        if not prev["final_url"] and r["final_url"]:
                            prev["final_url"] = r["final_url"]
                        if not prev["evidence_snippet"] and r["evidence_snippet"]:
                            prev["evidence_snippet"] = r["evidence_snippet"]

                # Track vault signals across valid standalone roots.
                fh = str(r["favicon_hash"] or "").strip()
                if fh and fh not in ("0", "None", "null"):
                    favicon_to_roots.setdefault(fh, set()).add(root)

                raw_sans = r["tls_sans_json"]
                if raw_sans and raw_sans not in ("[]", "null"):
                    import json

                    try:
                        parsed_sans = json.loads(raw_sans)
                    except Exception:
                        parsed_sans = []
                    if isinstance(parsed_sans, list) and len(parsed_sans) <= 50:
                        for san in parsed_sans:
                            san_root = normalize_root_domain(str(san).lstrip("*."))
                            if san_root and san_root not in EXCLUDED_SHARED_ROOTS and san_root != root:
                                san_to_roots.setdefault(san_root, set()).add(root)

                snip = str(r["evidence_snippet"] or "")
                m_out = _outbound_re.search(snip)
                if m_out:
                    parent_root = normalize_root_domain(m_out.group(1))
                    if parent_root and parent_root != root:
                        outbound_edges.setdefault(parent_root, set()).add(root)

    fav_multi_clusters = sum(1 for roots in favicon_to_roots.values() if len(roots) >= 2)
    san_multi_clusters = sum(1 for roots in san_to_roots.values() if len(roots) >= 2)
    mirror_multi_clusters = sum(1 for roots in outbound_edges.values() if len(roots) >= 2)

    sorted_seeds = sorted(
        root_best_row.values(),
        key=lambda x: (-int(x["heuristic_score"]), x["root_domain"]),
    )[:max_seed_examples]

    return {
        "total_rows": total_rows,
        "status_counts": status_counts,
        "verify_grade_counts": grade_counts,
        "category_counts": category_counts,
        "verified_count": verified_count,
        "bounty_locked_3x_count": bounty_locked_3x_count,
        "verified_and_locked_count": verified_and_locked_count,
        "non_locked_verified_count": non_locked_verified_count,
        "candidate_count": candidate_count,
        "excluded_counts": excluded_counts,
        "distinct_valid_roots_locked": {k: len(v) for k, v in locked_roots_by_cat.items()},
        "distinct_valid_roots_all": {k: len(v) for k, v in all_roots_by_cat.items()},
        "detectable_vault_clusters": {
            "favicon_multi_root_groups": fav_multi_clusters,
            "tls_san_multi_root_groups": san_multi_clusters,
            "outbound_mirror_hub_groups": mirror_multi_clusters,
        },
        "eligible_seed_count": len(root_best_row),
        "eligible_seeds": sorted_seeds,
        "defacement_targets": list(defacement_targets.values()),
    }


@dataclass(slots=True)
class RootProbeResult:
    root_domain: str
    probe_url: str
    live_status: int | None
    is_live_200: bool
    is_parked: bool = False
    parked_reason: str | None = None
    final_url: str = ""
    final_canonical_root: str | None = None
    canonical_link_root: str | None = None
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    resolved_ips: list[str] = field(default_factory=list)
    nameservers: list[str] = field(default_factory=list)
    title: str = ""
    favicon_mmh3: str | None = None
    tracker_ids: list[str] = field(default_factory=list)
    has_deposit_page: bool = False
    has_link_alternatif: bool = False
    has_rtp_page: bool = False
    link_alternatif_targets: list[str] = field(default_factory=list)
    raw_html_excerpt: str = ""
    raw_html_bytes: int = 0
    raw_html_judol_verified: bool = False
    raw_html_matched_terms: list[str] = field(default_factory=list)
    js_challenge_only: bool = False
    is_trustpositif_blocked: bool = False
    tls_sans: list[str] = field(default_factory=list)
    cert_sha256: str = ""
    cert_is_shared_cdn: bool = False
    asn: str = ""
    cdn_name: str = ""
    is_cdn: bool = False
    livechat_ids: list[str] = field(default_factory=list)
    apk_packages: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_tracker_ids(html_text: str) -> list[str]:
    """Passively extract analytics, ad, and livechat tracker IDs from HTML."""
    if not html_text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for regex in (_GA4_RE, _UA_RE, _GTM_RE, _ADSENSE_RE):
        for m in regex.findall(html_text):
            tok = str(m).strip()
            if tok and tok not in seen:
                seen.add(tok)
                found.append(tok)
    for m in _META_PIXEL_RE.findall(html_text):
        pid = m[0] or m[1]
        if pid:
            tok = f"pixel:{pid}"
            if tok not in seen:
                seen.add(tok)
                found.append(tok)
    for m in _LIVECHAT_LICENSE_RE.findall(html_text):
        lic = next((g for g in m if g), "")
        if lic:
            tok = f"lc:{lic}"
            if tok not in seen:
                seen.add(tok)
                found.append(tok)
    for m in _TAWK_WIDGET_RE.findall(html_text):
        tok = f"tawk:{str(m).lower()}"
        if tok not in seen:
            seen.add(tok)
            found.append(tok)
    for m in _JIVO_WIDGET_RE.findall(html_text):
        tok = f"jivo:{str(m)}"
        if tok not in seen:
            seen.add(tok)
            found.append(tok)
    for m in _CRISP_WIDGET_RE.findall(html_text):
        tok = f"crisp:{str(m).lower()}"
        if tok not in seen:
            seen.add(tok)
            found.append(tok)
    return found


def extract_livechat_and_apk(html_text: str) -> tuple[list[str], list[str]]:
    """Extract LiveChat widget IDs and APK / Play Store package identifiers passively."""
    if not html_text:
        return [], []
    chat_ids: list[str] = []
    for tid in extract_tracker_ids(html_text):
        if tid.startswith(("lc:", "tawk:", "jivo:", "crisp:")):
            chat_ids.append(tid)
    apk_pkgs: list[str] = []
    seen_apk: set[str] = set()
    for pkg in _PLAY_STORE_PKG_RE.findall(html_text):
        clean = str(pkg).strip().lower()
        if clean and clean not in seen_apk:
            seen_apk.add(clean)
            apk_pkgs.append(clean)
    for apk_name in _APK_FILE_RE.findall(html_text):
        clean = str(apk_name).strip().lower()
        if clean and clean not in seen_apk:
            seen_apk.add(clean)
            apk_pkgs.append(clean)
    return chat_ids, apk_pkgs


def verify_protocol3_raw_html(
    *,
    title: str,
    body_text: str,
    raw_html: str,
    root_domain: str,
    final_url: str,
) -> dict[str, Any]:
    """Verify Protocol #3: raw HTTP HTML directly contains judol/illegal evidence (not JS-challenge only)."""
    if not raw_html:
        return {
            "verified": False,
            "js_challenge_only": False,
            "score": 0,
            "category": "UNKNOWN",
            "matched_terms": [],
        }

    ps = score_page(
        root_domain,
        "/",
        title=title,
        body=body_text,
        final_url=final_url or f"https://{root_domain}/",
        root_domain=root_domain,
    )
    has_marker = bool(
        _DEPOSIT_HINT_RE.search(raw_html)
        or _RTP_HINT_RE.search(raw_html)
        or _LINK_ALT_HINT_RE.search(raw_html)
    )
    challenge = is_cloudflare_challenge(200, title=title, body=body_text or raw_html[:3000])
    non_block_cat = ps.category in ("JUDOL", "PHISHING_ID", "PINJOL_ILEGAL", "DEFACEMENT_JUDOL")
    raw_terms = list(ps.matched_terms)
    if has_marker and not raw_terms:
        raw_terms.append("raw_html_judol_marker")

    # JS-challenge-only if challenge interstitial detected and no meaningful judol signals in raw HTML.
    js_only = bool(challenge and ps.score < 20 and not has_marker)
    verified = bool(
        not js_only
        and ps.blocked_or_parked is None
        and (
            (non_block_cat and ps.score >= 20)
            or (has_marker and ps.score >= 10)
            or len(ps.matched_terms) >= 2
        )
    )
    return {
        "verified": verified,
        "js_challenge_only": js_only,
        "score": ps.score,
        "category": ps.category,
        "matched_terms": raw_terms,
    }


def _default_ns_lookup(root_domain: str) -> list[str]:
    try:
        import dns.resolver

        answers = dns.resolver.resolve(root_domain, "NS", lifetime=3.0)
        return sorted({str(rdata.target).rstrip(".").lower() for rdata in answers})
    except Exception:
        return []


async def probe_single_root(
    client: httpx.AsyncClient,
    raw_domain_or_url: str,
    *,
    max_redirects: int = 5,
    resolve_dns: bool = True,
    ns_lookup_fn: Callable[[str], list[str]] | None = None,
    min_body_bytes: int = 0,
    reject_js_challenge: bool = False,
    pre_resolved_ips: list[str] | None = None,
    pre_nameservers: list[str] | None = None,
) -> RootProbeResult:
    """Passively probe a single root domain via GET/HEAD with SSRF per-hop validation."""
    root = normalize_root_domain(raw_domain_or_url)
    if not root:
        return RootProbeResult(
            root_domain=str(raw_domain_or_url),
            probe_url="",
            live_status=None,
            is_live_200=False,
            error="INVALID_DOMAIN",
        )

    start_url = f"https://{root}/"
    redirect_chain: list[dict[str, Any]] = []
    resolved_ips: list[str] = list(pre_resolved_ips or [])

    try:
        current_url = validate_target_url(start_url, resolve_dns=resolve_dns)
        if resolve_dns and not resolved_ips:
            resolved_ips = validate_host(root, resolve_dns=True)
    except SSRFBlockedError as exc:
        return RootProbeResult(
            root_domain=root,
            probe_url=start_url,
            live_status=None,
            is_live_200=False,
            error=f"SSRF_BLOCKED: {exc}",
        )

    final_resp: httpx.Response | None = None
    try:
        for hop in range(max_redirects + 1):
            resp = await client.get(current_url, follow_redirects=False)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                redirect_chain.append({
                    "hop": hop + 1,
                    "url": str(resp.url),
                    "status_code": resp.status_code,
                    "location": loc or "",
                })
                if not loc or hop >= max_redirects:
                    final_resp = resp
                    break
                next_url = urljoin(str(resp.url), loc.strip())
                current_url = validate_target_url(next_url, resolve_dns=resolve_dns)
                continue
            final_resp = resp
            break
    except SSRFBlockedError as exc:
        return RootProbeResult(
            root_domain=root,
            probe_url=start_url,
            live_status=None,
            is_live_200=False,
            redirect_chain=redirect_chain,
            resolved_ips=resolved_ips,
            error=f"SSRF_REDIRECT_BLOCKED: {exc}",
        )
    except Exception as exc:
        return RootProbeResult(
            root_domain=root,
            probe_url=start_url,
            live_status=None,
            is_live_200=False,
            redirect_chain=redirect_chain,
            resolved_ips=resolved_ips,
            error=str(exc)[:200],
        )

    if final_resp is None:
        return RootProbeResult(
            root_domain=root,
            probe_url=start_url,
            live_status=None,
            is_live_200=False,
            redirect_chain=redirect_chain,
            resolved_ips=resolved_ips,
            error="NO_RESPONSE",
        )

    final_url = str(final_resp.url)
    final_root = normalize_root_domain(final_url)
    status_code = int(final_resp.status_code)
    html_text = final_resp.text if status_code < 400 else ""

    safe_headers = {
        k.lower(): v
        for k, v in final_resp.headers.items()
        if k.lower() in ("server", "x-powered-by", "cf-ray", "content-type", "location")
    }

    title = ""
    canonical_link_root: str | None = None
    favicon_href = "/favicon.ico"
    body_text = ""

    if html_text:
        try:
            soup = BeautifulSoup(html_text[:200_000], "lxml")
        except Exception:
            soup = BeautifulSoup(html_text[:200_000], "html.parser")
        if soup.title and soup.title.get_text(strip=True):
            title = soup.title.get_text(" ", strip=True)[:220]
        canon_tag = soup.find("link", rel=lambda v: v and "canonical" in str(v).lower())
        if canon_tag and canon_tag.get("href"):
            canonical_link_root = normalize_root_domain(str(canon_tag.get("href")))
        icon_tag = soup.find("link", rel=lambda v: v and "icon" in str(v).lower())
        if icon_tag and icon_tag.get("href"):
            favicon_href = str(icon_tag.get("href")).strip()
        for s in soup(["script", "style", "noscript"]):
            s.decompose()
        body_text = soup.get_text(" ", strip=True)[:10000]

    raw_html_bytes = len(html_text.encode("utf-8", errors="ignore")) if html_text else 0
    p3 = verify_protocol3_raw_html(
        title=title,
        body_text=body_text,
        raw_html=html_text,
        root_domain=root,
        final_url=final_url,
    )

    parked_reason = detect_block_or_parked(title=title, body=body_text, final_url=final_url)
    if not parked_reason and _EXTRA_PARKED_RE.search(f"{title} {body_text[:2000]}"):
        parked_reason = "PARKED_OR_SUSPENDED"
    if not parked_reason and title and _SOFT_404_TITLE_RE.search(title):
        parked_reason = "SOFT_404_OR_DEFAULT_PAGE"
    if not parked_reason and reject_js_challenge and p3["js_challenge_only"]:
        parked_reason = "JS_CHALLENGE_ONLY"
    if (
        not parked_reason
        and min_body_bytes > 0
        and status_code == 200
        and raw_html_bytes < min_body_bytes
        and not p3["verified"]
    ):
        parked_reason = f"THIN_BODY_LT_{min_body_bytes}B"

    is_parked = parked_reason is not None
    is_live_200 = status_code == 200 and not is_parked

    # Passive favicon fetch for mmh3 fingerprint.
    favicon_mmh3: str | None = None
    if is_live_200:
        fav_url = urljoin(final_url, favicon_href)
        try:
            fav_resp = await safe_async_get(client, fav_url, max_redirects=3, resolve_dns=resolve_dns)
            if fav_resp.status_code == 200 and 16 <= len(fav_resp.content) <= 524_288:
                ctype = fav_resp.headers.get("content-type", "").lower()
                if "html" not in ctype:
                    favicon_mmh3 = str(mmh3.hash(base64.encodebytes(fav_resp.content)))
        except Exception:
            favicon_mmh3 = None

    tracker_ids = extract_tracker_ids(html_text)
    livechat_ids, apk_packages = extract_livechat_and_apk(html_text)
    raw_mirrors = extract_link_alternatif_urls(html_text, final_url, aggressive=False, max_links=20)
    mirror_roots = sorted({
        mr for mr in (normalize_root_domain(u) for u in raw_mirrors)
        if mr and mr != root and mr not in EXCLUDED_SHARED_ROOTS and mr not in SAFE_ROOT_DOMAINS
    })

    if pre_nameservers is not None:
        nameservers = list(pre_nameservers)
    elif ns_lookup_fn is not None:
        nameservers = ns_lookup_fn(root)
    elif resolve_dns:
        nameservers = await asyncio.to_thread(_default_ns_lookup, root)
    else:
        nameservers = []

    return RootProbeResult(
        root_domain=root,
        probe_url=start_url,
        live_status=status_code,
        is_live_200=is_live_200,
        is_parked=is_parked,
        parked_reason=parked_reason,
        final_url=final_url,
        final_canonical_root=final_root,
        canonical_link_root=canonical_link_root,
        redirect_chain=redirect_chain,
        headers=safe_headers,
        resolved_ips=resolved_ips,
        nameservers=nameservers,
        title=title,
        favicon_mmh3=favicon_mmh3,
        tracker_ids=tracker_ids,
        has_deposit_page=bool(_DEPOSIT_HINT_RE.search(html_text)),
        has_link_alternatif=bool(_LINK_ALT_HINT_RE.search(html_text)),
        has_rtp_page=bool(_RTP_HINT_RE.search(html_text)),
        link_alternatif_targets=mirror_roots,
        raw_html_excerpt=html_text[:8000],
        raw_html_bytes=raw_html_bytes,
        raw_html_judol_verified=bool(p3["verified"] and is_live_200),
        raw_html_matched_terms=list(p3["matched_terms"]),
        js_challenge_only=bool(p3["js_challenge_only"]),
        livechat_ids=livechat_ids,
        apk_packages=apk_packages,
    )


async def verify_root_candidates(
    domains: list[str],
    *,
    concurrency: int = 10,
    timeout_sec: float = 8.0,
    max_redirects: int = 5,
    resolve_dns: bool = True,
    async_transport: httpx.AsyncBaseTransport | None = None,
    ns_lookup_fn: Callable[[str], list[str]] | None = None,
    probe_fn: Callable[[httpx.AsyncClient, str], Awaitable[RootProbeResult]] | None = None,
) -> list[RootProbeResult]:
    """Run passive async live re-verification across normalized unique eTLD+1 roots."""
    unique_roots: list[str] = []
    seen: set[str] = set()
    for raw in domains:
        root = normalize_root_domain(raw)
        if root and root not in seen:
            seen.add(root)
            unique_roots.append(root)

    if not unique_roots:
        return []

    sem = asyncio.Semaphore(max(1, int(concurrency)))
    client_kwargs: dict[str, Any] = {
        "timeout": float(timeout_sec),
        "follow_redirects": False,
        "headers": {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
        },
    }
    if async_transport is not None:
        client_kwargs["transport"] = async_transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        async def _worker(root_dom: str) -> RootProbeResult:
            async with sem:
                if probe_fn is not None:
                    return await probe_fn(client, root_dom)
                return await probe_single_root(
                    client,
                    root_dom,
                    max_redirects=max_redirects,
                    resolve_dns=resolve_dns,
                    ns_lookup_fn=ns_lookup_fn,
                )

        return list(await asyncio.gather(*(_worker(r) for r in unique_roots)))


@dataclass(slots=True)
class PrimaryRootSelection:
    seed_domain: str | None
    score: float
    score_breakdown: dict[str, float]
    candidates_ranked: list[dict[str, Any]]
    alternate_mirrors: list[str]
    excluded_members: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def select_primary_roots(
    candidates: list[dict[str, Any] | RootProbeResult],
    *,
    require_bounty_locked: bool = False,
) -> PrimaryRootSelection:
    """Deterministically select the single primary `seed_domain` from a related group.

    Scoring priority:
    1. Live HTTP 200 OK on root `/` (non-parked, non-dead)
    2. Canonical target of HTTP 301/302 redirects and `<link rel="canonical">`
    3. Hub centrality (incoming mirror references, /link-alternatif, /deposit, /rtp)
    4. Evidence richness (BOUNTY_LOCKED_3X, title, favicon hash, trackers, deposit page)
    """
    normalized_items: dict[str, dict[str, Any]] = {}
    excluded: list[dict[str, str]] = []

    for entry in candidates:
        rec = entry.to_dict() if isinstance(entry, RootProbeResult) else dict(entry)
        raw = str(rec.get("root_domain") or rec.get("host") or rec.get("canonical_key") or rec.get("raw_url") or "")
        elig = classify_root_eligibility(
            raw,
            path=str(rec.get("path") or ""),
            title=str(rec.get("title") or ""),
            body=str(rec.get("evidence_snippet") or rec.get("raw_html_excerpt") or ""),
            final_url=str(rec.get("final_url") or ""),
            category=str(rec.get("category") or ""),
            status=rec.get("status"),
            verify_grade=rec.get("verify_grade"),
            require_bounty_locked=require_bounty_locked,
        )
        if not elig.eligible_as_seed or not elig.root_domain:
            excluded.append({"input": raw, "root_domain": elig.root_domain or "", "reason": elig.reason})
            continue

        root = elig.root_domain
        existing = normalized_items.get(root)
        if existing is None:
            normalized_items[root] = {
                **rec,
                "root_domain": root,
                "tracker_ids": list(rec.get("tracker_ids") or []),
                "link_alternatif_targets": list(rec.get("link_alternatif_targets") or []),
            }
        else:
            # Merge richer attributes when multiple subdomains/paths map to the same eTLD+1.
            if rec.get("is_live_200") or rec.get("live_status") == 200:
                existing["is_live_200"] = True
                existing["live_status"] = 200
            if rec.get("verify_grade") == "BOUNTY_LOCKED_3X" and rec.get("status") == "VERIFIED":
                existing["status"] = "VERIFIED"
                existing["verify_grade"] = "BOUNTY_LOCKED_3X"
            if not existing.get("title") and rec.get("title"):
                existing["title"] = rec["title"]
            if not (existing.get("favicon_mmh3") or existing.get("favicon_hash")):
                existing["favicon_mmh3"] = rec.get("favicon_mmh3") or rec.get("favicon_hash")
            if rec.get("final_canonical_root"):
                existing["final_canonical_root"] = rec["final_canonical_root"]
            if rec.get("canonical_link_root"):
                existing["canonical_link_root"] = rec["canonical_link_root"]
            existing["has_deposit_page"] = bool(existing.get("has_deposit_page") or rec.get("has_deposit_page"))
            existing["has_link_alternatif"] = bool(existing.get("has_link_alternatif") or rec.get("has_link_alternatif"))
            existing["has_rtp_page"] = bool(existing.get("has_rtp_page") or rec.get("has_rtp_page"))
            existing["tracker_ids"] = sorted(set(existing["tracker_ids"]) | set(rec.get("tracker_ids") or []))
            existing["link_alternatif_targets"] = sorted(
                set(existing["link_alternatif_targets"]) | set(rec.get("link_alternatif_targets") or [])
            )
            existing["heuristic_score"] = max(
                int(existing.get("heuristic_score") or 0),
                int(rec.get("heuristic_score") or 0),
            )

    if not normalized_items:
        return PrimaryRootSelection(
            seed_domain=None,
            score=0.0,
            score_breakdown={},
            candidates_ranked=[],
            alternate_mirrors=[],
            excluded_members=excluded,
        )

    # Compute incoming canonical/redirect references and mirror-graph in-degree across the group.
    canonical_in_refs: dict[str, int] = {r: 0 for r in normalized_items}
    mirror_in_degree: dict[str, int] = {r: 0 for r in normalized_items}

    for src_root, item in normalized_items.items():
        fin_canon = normalize_root_domain(str(item.get("final_canonical_root") or item.get("final_url") or ""))
        if fin_canon and fin_canon != src_root and fin_canon in canonical_in_refs:
            canonical_in_refs[fin_canon] += 1
        link_canon = normalize_root_domain(str(item.get("canonical_link_root") or ""))
        if link_canon and link_canon != src_root and link_canon in canonical_in_refs:
            canonical_in_refs[link_canon] += 1
        for tgt in item.get("link_alternatif_targets") or []:
            tgt_root = normalize_root_domain(str(tgt))
            if tgt_root and tgt_root != src_root and tgt_root in mirror_in_degree:
                mirror_in_degree[tgt_root] += 1

    ranked: list[dict[str, Any]] = []
    for root, item in normalized_items.items():
        live_status = item.get("live_status")
        if live_status is None:
            live_status = item.get("http_status")
        is_parked = bool(item.get("is_parked"))
        is_live_200 = bool(item.get("is_live_200") or (live_status == 200 and not is_parked))

        live_pts = 100.0 if is_live_200 else (-80.0 if (live_status in (404, 410) or is_parked) else 0.0)

        in_canon = canonical_in_refs.get(root, 0)
        fin_canon = normalize_root_domain(str(item.get("final_canonical_root") or item.get("final_url") or ""))
        link_canon = normalize_root_domain(str(item.get("canonical_link_root") or ""))
        redirects_away = bool(fin_canon and fin_canon != root) or bool(link_canon and link_canon != root)
        canonical_pts = min(180.0, in_canon * 60.0) + (-40.0 if redirects_away else 0.0)

        in_deg = mirror_in_degree.get(root, 0)
        hub_routes = sum([
            15.0 if item.get("has_link_alternatif") else 0.0,
            10.0 if item.get("has_deposit_page") else 0.0,
            5.0 if item.get("has_rtp_page") else 0.0,
        ])
        hub_pts = min(60.0, in_deg * 12.0) + hub_routes

        is_locked = (
            str(item.get("status") or "").upper() == "VERIFIED"
            and str(item.get("verify_grade") or "").upper() == "BOUNTY_LOCKED_3X"
        )
        has_title = bool(str(item.get("title") or "").strip())
        has_fav = bool(str(item.get("favicon_mmh3") or item.get("favicon_hash") or "").strip())
        has_trackers = bool(item.get("tracker_ids"))
        has_deposit = bool(item.get("has_deposit_page"))
        hscore = int(item.get("heuristic_score") or 0)
        evidence_pts = (
            (25.0 if is_locked else 0.0)
            + (8.0 if has_title else 0.0)
            + (8.0 if has_fav else 0.0)
            + (8.0 if has_trackers else 0.0)
            + (8.0 if has_deposit else 0.0)
            + min(10.0, max(0.0, hscore / 10.0))
        )

        total_score = round(live_pts + canonical_pts + hub_pts + evidence_pts, 2)
        breakdown = {
            "live_200_pts": live_pts,
            "canonical_redirect_pts": canonical_pts,
            "hub_centrality_pts": hub_pts,
            "evidence_richness_pts": evidence_pts,
        }
        ranked.append({
            "root_domain": root,
            "score": total_score,
            "is_live_200": is_live_200,
            "incoming_canonical_refs": in_canon,
            "bounty_locked_3x": is_locked,
            "score_breakdown": breakdown,
        })

    ranked.sort(
        key=lambda x: (
            -x["score"],
            -int(x["is_live_200"]),
            -x["incoming_canonical_refs"],
            -int(x["bounty_locked_3x"]),
            x["root_domain"],
        )
    )
    winner = ranked[0]
    alternates = [r["root_domain"] for r in ranked[1:]]
    return PrimaryRootSelection(
        seed_domain=winner["root_domain"],
        score=winner["score"],
        score_breakdown=winner["score_breakdown"],
        candidates_ranked=ranked,
        alternate_mirrors=alternates,
        excluded_members=excluded,
    )
