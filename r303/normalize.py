"""IMPHNEN-strict URL canonicalization, Indonesian TLD classification, and passive redirect unwrapping."""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

import tldextract

# Offline-safe TLD extractor using bundled Public Suffix List snapshot.
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BASE64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/_-]{12,}={0,3}$")

MAX_CANONICAL_LEN = 300
GOV_EDU_SUFFIXES = (
    ".ac.id",
    ".go.id",
    ".sch.id",
    ".desa.id",
    ".or.id",
    ".ponpes.id",
    ".mil.id",
)
ID_DEFACEMENT_SUFFIXES = (
    *GOV_EDU_SUFFIXES,
    ".co.id",
    ".net.id",
    ".web.id",
    ".my.id",
    ".biz.id",
    ".id",
)
BLOCKED_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".arpa", ".home")

REDIRECT_PARAM_KEYS: tuple[str, ...] = (
    "url",
    "u",
    "to",
    "target",
    "dest",
    "destination",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "redir",
    "next",
    "link",
    "out",
    "goto",
    "go",
    "q",
    "href",
    "uri",
    "r",
    "ref_url",
)


@dataclass(frozen=True, slots=True)
class NormalizedURL:
    canonical_key: str
    fetch_url: str
    host: str
    root_domain: str
    path: str
    is_gov_edu: bool


def _is_ip_literal(host: str) -> bool:
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _is_valid_fqdn(host: str) -> bool:
    if not host or len(host) > 253 or "." not in host:
        return False
    if host == "localhost" or any(host.endswith(suf) for suf in BLOCKED_LOCAL_SUFFIXES):
        return False
    if _is_ip_literal(host):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not _HOST_LABEL_RE.match(label):
            return False
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return False
    return True


def is_gov_edu_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return any(h.endswith(suf) and len(h) > len(suf) for suf in GOV_EDU_SUFFIXES)


def is_id_domain_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return any(h.endswith(suf) and len(h) > len(suf) for suf in ID_DEFACEMENT_SUFFIXES)


def registrable_domain(host: str) -> str:
    """Return the eTLD+1 registrable domain for `host` using the offline PSL snapshot."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or _is_ip_literal(h):
        return ""
    ext = _TLD_EXTRACTOR(h)
    root = (
        ext.top_domain_under_public_suffix.lower()
        if hasattr(ext, "top_domain_under_public_suffix")
        else ""
    )
    if not root:
        registered = getattr(ext, "registered_domain", "")
        root = registered.lower() if registered else ""
    if not root or not ext.suffix:
        return ""
    return root


def _try_decode_redirect_value(raw_val: str) -> str | None:
    """Decode URL-encoded or Base64-encoded redirect target if it resolves to http(s) URL."""
    val = (raw_val or "").strip()
    if not val:
        return None

    for _ in range(2):
        val_unquoted = unquote(val).strip()
        if val_unquoted == val:
            break
        val = val_unquoted

    low = val.lower()
    if low.startswith(("http://", "https://")):
        return val
    if val.startswith("//") and len(val) > 5:
        return f"https:{val}"

    # Check Base64 / URL-safe Base64 encoded http(s):// target
    if _BASE64_CANDIDATE_RE.match(val) and len(val) <= 1024:
        padded = val + ("=" * ((4 - len(val) % 4) % 4))
        try:
            decoded_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            decoded = decoded_bytes.decode("utf-8", errors="strict").strip()
            for _ in range(2):
                decoded_unq = unquote(decoded).strip()
                if decoded_unq == decoded:
                    break
                decoded = decoded_unq
            if decoded.lower().startswith(("http://", "https://")):
                return decoded
            if decoded.startswith("//") and len(decoded) > 5:
                return f"https:{decoded}"
        except Exception:
            pass

    return None


def unwrap_redirect_url(raw_url: str, max_depth: int = 3) -> str:
    """Passively unwrap common redirector query parameters (?url=, ?to=, ?target=, /go?u=, base64)."""
    if not raw_url or not isinstance(raw_url, str):
        return ""
    current = raw_url.strip()

    for _ in range(max_depth):
        try:
            parts = urlsplit(current)
        except ValueError:
            break

        query_str = parts.query
        if not query_str and "?" in parts.fragment:
            query_str = parts.fragment.split("?", 1)[1]
        if not query_str:
            break

        qs = parse_qs(query_str, keep_blank_values=False)
        lower_qs = {k.lower(): v for k, v in qs.items()}

        unwrapped: str | None = None
        for key in REDIRECT_PARAM_KEYS:
            values = lower_qs.get(key)
            if not values:
                continue
            for candidate in values:
                decoded = _try_decode_redirect_value(candidate)
                if decoded and decoded != current:
                    unwrapped = decoded
                    break
            if unwrapped:
                break

        if not unwrapped:
            break
        current = unwrapped

    return current


def canonicalize_url(raw: str) -> NormalizedURL | None:
    """Canonicalize a candidate URL/domain strictly following IMPHNEN hackathon rules.

    Rules enforced:
    1. Strip http:// or https:// (reject any other scheme).
    2. Strip leading www. ONLY (preserve other subdomains like m., vip., link., rtp.).
    3. Lowercase hostname ONLY.
    4. Strip ?query, #fragment, and trailing /.
    5. Preserve path case sensitivity.
    6. Reject explicit ports, embedded credentials (user:pass@), IPv4/IPv6,
       localhost/.local, non-FQDN hostnames, and canonical length > 300 chars.
    """
    if not raw or not isinstance(raw, str):
        return None
    if "\\" in raw:
        return None

    cleaned = _ZERO_WIDTH_RE.sub("", raw).strip().strip("<>\"'`,;")
    if not cleaned or "\\" in cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None

    # Check scheme explicitly so host:8080 isn't misparsed as a scheme.
    scheme_match = _SCHEME_RE.match(cleaned)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        rest = scheme_match.group(2)
        if scheme not in ("http", "https") or not rest.startswith("//"):
            return None
        to_parse = f"{scheme}:{rest}"
    else:
        if cleaned.startswith("//"):
            to_parse = f"https:{cleaned}"
        else:
            to_parse = f"https://{cleaned}"

    try:
        parts = urlsplit(to_parse)
    except ValueError:
        return None

    netloc = parts.netloc
    if not netloc:
        return None

    # Reject embedded credentials or explicit ports (and raw IPv6 brackets).
    if "@" in netloc or parts.username is not None or parts.password is not None:
        return None
    if ":" in netloc or "[" in netloc or "]" in netloc:
        return None

    host = netloc.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]

    if not _is_valid_fqdn(host):
        return None

    root_domain = registrable_domain(host)
    if not root_domain:
        return None

    # Preserve path case sensitivity; strip trailing slashes; normalize empty/root to "".
    raw_path = parts.path or ""
    if "\\" in raw_path:
        return None
    if raw_path == "/":
        path = ""
    else:
        path = raw_path.rstrip("/")
        if path and not path.startswith("/"):
            path = f"/{path}"

    canonical_key = f"{host}{path}"
    if len(canonical_key) > MAX_CANONICAL_LEN:
        return None

    return NormalizedURL(
        canonical_key=canonical_key,
        fetch_url=f"https://{canonical_key}",
        host=host,
        root_domain=root_domain,
        path=path,
        is_gov_edu=is_gov_edu_host(host),
    )
