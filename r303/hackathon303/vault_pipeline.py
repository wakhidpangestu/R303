"""Hackathon 303 Strict Full-Vault Root Verifier & Passive Multi-Class Cluster Expander.

Safety & Compliance Rules:
- 100% passive OSINT & read-only GET/HEAD public evidence only.
- Strictly opens data/r303.db read-only (PRAGMA query_only = ON, mode=ro); never mutates DB.
- Preserves r303/ssrf.py (verify=True, follow_redirects=False + manual per-hop public-IP checks).
- Preserves SAFE_ROOT_DOMAINS, shared-host exclusions, .go.id/.ac.id root protection, and BOUNTY_LOCKED_3X.
- Zero em-dash characters anywhere in code, docstrings, comments, or outputs.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import socket
import ssl
import tempfile
from typing import Any, Callable

import dns.exception
import dns.resolver
import httpx

from r303.config import resolve_binary, run_bounded_subprocess, settings
from r303.hackathon303.cluster_correlator import (
    MAX_SHARED_CERT_SANS,
    _is_shared_cdn_san,
    correlate_clusters,
    export_cluster_manifest,
    is_cdn_or_shared_ip,
)
from r303.hackathon303.root_verifier import (
    EXCLUDED_SHARED_ROOTS,
    RootProbeResult,
    load_candidates_from_file,
    normalize_root_domain,
    open_readonly_sqlite,
    probe_single_root,
    verify_root_candidates,
)
from r303.lexicon import SAFE_ROOT_DOMAINS, detect_block_or_parked
from r303.normalize import is_gov_edu_host
from r303.ssrf import SSRFBlockedError, safe_async_get, validate_host
from r303.trustpositif import TrustPositifCache

logger = logging.getLogger(__name__)

DEFAULT_VERIFIED_VAULT_PATH = settings.data_dir / "h303_verified_vault.json"
DEFAULT_EXPANDED_CLUSTERS_PATH = settings.data_dir / "h303_expanded_clusters.json"

_SHARED_CERT_ISSUER_HINTS: tuple[str, ...] = (
    "cloudflare",
    "sni.cloudflaressl.com",
    "ssl.fastly.net",
    "cloudfront.net",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _atomic_write_json(target: Path | str, payload: dict[str, Any]) -> Path:
    path = Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise
    return path


def _parse_json_field(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str):
        s = raw.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except json.JSONDecodeError:
                pass
        return [p.strip() for p in s.split(",") if p.strip()]
    return []


# --------------------------------------------------------------------------- Stage 1: Strict Vault Root Extraction


def extract_stage1_vault_roots(
    *,
    db_path: Path | str | None = None,
    domains_file: Path | str | None = None,
    require_bounty_locked: bool = True,
    limit: int | None = None,
) -> dict[str, Any]:
    """Stage 1: Extract deduplicated eTLD+1 standalone seed candidates strictly read-only.

    - Filters VERIFIED + BOUNTY_LOCKED_3X (when reading SQLite DB and require_bounty_locked=True).
    - Normalizes to lowercase eTLD+1 (no www, no path, no port).
    - Excludes SAFE_ROOT_DOMAINS and shared/biolink/shortener hosts.
    - Separates .go.id/.ac.id/.sch.id/.desa.id defacements from standalone seed_domain roots.
    """
    standalone_by_root: dict[str, dict[str, Any]] = {}
    defacement_by_root: dict[str, dict[str, Any]] = {}
    excluded_counts: dict[str, int] = {
        "INVALID_DOMAIN": 0,
        "SAFE_ALLOWLIST": 0,
        "SHARED_HOST_OR_BIOLINK": 0,
        "INSTITUTIONAL_ROOT_PROTECTED": 0,
        "INSTITUTIONAL_DEFACEMENT_TARGET": 0,
        "PARKED_OR_BLOCKED": 0,
        "NOT_VERIFIED_LOCKED": 0,
    }
    total_rows_scanned = 0

    if domains_file is not None:
        raw_rows = load_candidates_from_file(domains_file)
        row_iter = (
            {
                "canonical_key": r.get("raw_url") or r.get("root_domain"),
                "raw_url": r.get("raw_url") or r.get("root_domain"),
                "host": r.get("root_domain"),
                "path": "",
                "category": r.get("category") or "JUDOL",
                "status": r.get("status") or "VERIFIED",
                "verify_grade": r.get("verify_grade") or "BOUNTY_LOCKED_3X",
                "http_status": None,
                "final_url": "",
                "title": "",
                "favicon_hash": "",
                "heuristic_score": 80,
                "evidence_snippet": "",
                "tls_sans_json": "",
            }
            for r in raw_rows
        )
        source_label = str(domains_file)
    else:
        resolved_db = Path(db_path or settings.db_path)
        source_label = str(resolved_db)
        rows_list: list[dict[str, Any]] = []
        with open_readonly_sqlite(resolved_db) as conn:
            if require_bounty_locked:
                sql = """
                    SELECT canonical_key, raw_url, host, path, category, http_status,
                           final_url, title, favicon_hash, heuristic_score,
                           evidence_snippet, status, verify_grade, tls_sans_json
                    FROM urls
                    WHERE UPPER(COALESCE(status, '')) = 'VERIFIED'
                      AND UPPER(COALESCE(verify_grade, '')) = 'BOUNTY_LOCKED_3X'
                """
            else:
                sql = """
                    SELECT canonical_key, raw_url, host, path, category, http_status,
                           final_url, title, favicon_hash, heuristic_score,
                           evidence_snippet, status, verify_grade, tls_sans_json
                    FROM urls
                    WHERE UPPER(COALESCE(status, '')) = 'VERIFIED'
                """
            cur = conn.execute(sql)
            while True:
                batch = cur.fetchmany(5000)
                if not batch:
                    break
                for r in batch:
                    rows_list.append(dict(r))
        row_iter = iter(rows_list)

    root_cache: dict[str, str | None] = {}

    def _cached_root(val: str) -> str | None:
        if val in root_cache:
            return root_cache[val]
        res = normalize_root_domain(val)
        if len(root_cache) < 200_000:
            root_cache[val] = res
        return res

    for row in row_iter:
        total_rows_scanned += 1
        st = str(row.get("status") or "").upper()
        gr = str(row.get("verify_grade") or "").upper()
        cat = str(row.get("category") or "JUDOL").upper()

        if require_bounty_locked and (st != "VERIFIED" or gr != "BOUNTY_LOCKED_3X"):
            excluded_counts["NOT_VERIFIED_LOCKED"] += 1
            continue

        raw_host = str(row.get("host") or row.get("canonical_key") or row.get("raw_url") or "")
        root = _cached_root(raw_host)
        if not root:
            excluded_counts["INVALID_DOMAIN"] += 1
            continue

        if root in SAFE_ROOT_DOMAINS:
            excluded_counts["SAFE_ALLOWLIST"] += 1
            continue

        if root in EXCLUDED_SHARED_ROOTS:
            excluded_counts["SHARED_HOST_OR_BIOLINK"] += 1
            continue

        path_val = str(row.get("path") or "").strip()
        title_val = str(row.get("title") or "")
        snip_val = str(row.get("evidence_snippet") or "")
        final_val = str(row.get("final_url") or "")

        if is_gov_edu_host(root):
            is_deface = cat == "DEFACEMENT_JUDOL" and bool(path_val and path_val != "/")
            if is_deface:
                excluded_counts["INSTITUTIONAL_DEFACEMENT_TARGET"] += 1
                defacement_by_root.setdefault(
                    root,
                    {
                        "root_domain": root,
                        "canonical_key": row.get("canonical_key") or "",
                        "path": path_val,
                        "category": cat,
                        "status": st,
                        "verify_grade": gr,
                        "title": title_val,
                    },
                )
            else:
                excluded_counts["INSTITUTIONAL_ROOT_PROTECTED"] += 1
            continue

        if (title_val or snip_val or final_val) and detect_block_or_parked(
            title=title_val,
            body=snip_val,
            final_url=final_val,
        ):
            excluded_counts["PARKED_OR_BLOCKED"] += 1
            continue

        hscore = int(row.get("heuristic_score") or 0)
        is_root_path = not path_val.strip("/")
        prev = standalone_by_root.get(root)
        if prev is None:
            standalone_by_root[root] = {
                "root_domain": root,
                "canonical_key": str(row.get("canonical_key") or root),
                "category": cat,
                "status": st,
                "verify_grade": gr,
                "heuristic_score": hscore,
                "is_root_path": is_root_path,
                "title": title_val,
                "favicon_hash": str(row.get("favicon_hash") or ""),
                "tls_sans": _parse_json_field(row.get("tls_sans_json")),
                "evidence_snippet": snip_val,
                "final_url": final_val,
            }
        else:
            if (is_root_path and not prev["is_root_path"]) or hscore > prev["heuristic_score"]:
                prev["heuristic_score"] = max(prev["heuristic_score"], hscore)
                prev["is_root_path"] = prev["is_root_path"] or is_root_path
                if title_val:
                    prev["title"] = title_val
                if final_val:
                    prev["final_url"] = final_val
            if not prev["favicon_hash"] and row.get("favicon_hash"):
                prev["favicon_hash"] = str(row.get("favicon_hash") or "")
            if not prev["tls_sans"] and row.get("tls_sans_json"):
                prev["tls_sans"] = _parse_json_field(row.get("tls_sans_json"))
            if not prev["evidence_snippet"] and snip_val:
                prev["evidence_snippet"] = snip_val

    ordered_seeds = sorted(
        standalone_by_root.values(),
        key=lambda x: (-int(x["is_root_path"]), -int(x["heuristic_score"]), x["root_domain"]),
    )
    if limit is not None and limit > 0:
        ordered_seeds = ordered_seeds[: int(limit)]

    return {
        "source": source_label,
        "require_bounty_locked": require_bounty_locked,
        "total_rows_scanned": total_rows_scanned,
        "standalone_root_count": len(standalone_by_root),
        "selected_seed_count": len(ordered_seeds),
        "defacement_target_count": len(defacement_by_root),
        "excluded_counts": excluded_counts,
        "seeds": ordered_seeds,
        "defacement_targets": list(defacement_by_root.values()),
    }


# --------------------------------------------------------------------------- Go Binary Parsers & Wrappers


def parse_dnsx_jsonl(lines: list[str]) -> dict[str, dict[str, Any]]:
    """Parse JSONL lines emitted by `dnsx -a -ns -re -cdn -asn -j`."""
    parsed: dict[str, dict[str, Any]] = {}
    for ln in lines:
        s = (ln or "").strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        host = normalize_root_domain(str(obj.get("host") or ""))
        if not host:
            continue
        a_recs = [str(x).strip() for x in (obj.get("a") or []) if str(x).strip()]
        ns_recs = sorted({str(x).strip().rstrip(".").lower() for x in (obj.get("ns") or []) if str(x).strip()})
        asn_info = obj.get("asn")
        asn_str = ""
        if isinstance(asn_info, dict):
            asn_str = str(asn_info.get("as-number") or asn_info.get("asn") or "").strip().upper()
        elif isinstance(asn_info, str):
            asn_str = asn_info.strip().upper()
        parsed[host] = {
            "a": a_recs,
            "ns": ns_recs,
            "status_code": str(obj.get("status_code") or "").upper(),
            "cdn": bool(obj.get("cdn")),
            "cdn_name": str(obj.get("cdn-name") or obj.get("cdn_name") or "").strip(),
            "asn": asn_str,
        }
    return parsed


def parse_cdncheck_jsonl(lines: list[str]) -> dict[str, dict[str, Any]]:
    """Parse JSONL lines emitted by `cdncheck -resp -j`."""
    parsed: dict[str, dict[str, Any]] = {}
    for ln in lines:
        s = (ln or "").strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        ip = str(obj.get("ip") or obj.get("input") or "").strip()
        if not ip:
            continue
        is_cdn = bool(obj.get("cdn") or obj.get("waf") or obj.get("cloud"))
        provider = str(
            obj.get("cdn_name") or obj.get("waf_name") or obj.get("cloud_name") or ""
        ).strip()
        parsed[ip] = {
            "ip": ip,
            "is_cdn": is_cdn,
            "cdn_name": provider,
            "waf": bool(obj.get("waf")),
            "cloud": bool(obj.get("cloud")),
        }
    return parsed


def parse_asnmap_jsonl(lines: list[str]) -> dict[str, dict[str, Any]]:
    """Parse JSONL lines emitted by `asnmap -j`."""
    parsed: dict[str, dict[str, Any]] = {}
    for ln in lines:
        s = (ln or "").strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        ip = str(obj.get("input") or obj.get("ip") or "").strip()
        if not ip:
            continue
        as_num = str(obj.get("as_number") or obj.get("asn") or "").strip().upper()
        if as_num and not as_num.startswith("AS") and as_num.isdigit():
            as_num = f"AS{as_num}"
        parsed[ip] = {
            "ip": ip,
            "asn": as_num,
            "as_name": str(obj.get("as_name") or obj.get("org") or "").strip(),
            "as_country": str(obj.get("as_country") or "").strip(),
        }
    return parsed


def is_shared_cdn_certificate(
    *,
    subject_cn: str = "",
    issuer_cn: str = "",
    issuer_org: list[str] | None = None,
    subject_an: list[str] | None = None,
) -> bool:
    """Detect shared multi-tenant Cloudflare Universal SSL / CDN certs to prevent false clustering."""
    sans = [str(s).strip().lower() for s in (subject_an or []) if str(s).strip()]
    if len(sans) > MAX_SHARED_CERT_SANS:
        return True
    cn_low = (subject_cn or "").strip().lower()
    if cn_low.endswith("cloudflaressl.com") or _is_shared_cdn_san(cn_low):
        return True
    if any(_is_shared_cdn_san(s) for s in sans):
        # If SAN explicitly lists a shared CDN suffix like *.pages.dev or sni.cloudflaressl.com
        if any(
            s.endswith((".cloudflaressl.com", ".pages.dev", ".workers.dev", ".vercel.app", ".ssl.fastly.net"))
            for s in sans
        ):
            return True
    iss_blob = f"{issuer_cn} {' '.join(issuer_org or [])}".lower()
    if "cloudflare" in iss_blob and (not sans or cn_low.startswith("sni.") or len(sans) > 15):
        return True
    return False


def parse_tlsx_jsonl(lines: list[str]) -> dict[str, dict[str, Any]]:
    """Parse JSONL lines emitted by `tlsx -p 443 -j` and filter shared CDN Universal SSL certs."""
    parsed: dict[str, dict[str, Any]] = {}
    for ln in lines:
        s = (ln or "").strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        host = normalize_root_domain(str(obj.get("host") or obj.get("sni") or ""))
        if not host:
            continue
        subject_cn = str(obj.get("subject_cn") or "").strip()
        issuer_cn = str(obj.get("issuer_cn") or "").strip()
        issuer_org = [str(x) for x in (obj.get("issuer_org") or [])]
        raw_sans = [str(x).strip() for x in (obj.get("subject_an") or []) if str(x).strip()]
        fhash = obj.get("fingerprint_hash") or {}
        sha256 = str(fhash.get("sha256") or obj.get("cert_sha256") or "").strip().lower()

        shared_cdn = is_shared_cdn_certificate(
            subject_cn=subject_cn,
            issuer_cn=issuer_cn,
            issuer_org=issuer_org,
            subject_an=raw_sans,
        )
        clean_sans: list[str] = []
        if not shared_cdn:
            seen_san: set[str] = set()
            for san in raw_sans:
                if _is_shared_cdn_san(san):
                    continue
                sr = normalize_root_domain(san.lstrip("*."))
                if sr and sr not in EXCLUDED_SHARED_ROOTS and sr not in SAFE_ROOT_DOMAINS and sr not in seen_san:
                    seen_san.add(sr)
                    clean_sans.append(sr)
        parsed[host] = {
            "host": host,
            "ip": str(obj.get("ip") or "").strip(),
            "subject_cn": subject_cn,
            "issuer_cn": issuer_cn,
            "tls_sans": clean_sans,
            "cert_sha256": "" if shared_cdn else sha256,
            "cert_is_shared_cdn": shared_cdn,
        }
    return parsed


def _python_dns_fallback(domains: list[str]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    for dom in domains:
        a_recs: list[str] = []
        ns_recs: list[str] = []
        status_code = "NOERROR"
        try:
            ans_a = resolver.resolve(dom, "A")
            a_recs = [str(r).strip() for r in ans_a if str(r).strip()]
        except dns.resolver.NXDOMAIN:
            status_code = "NXDOMAIN"
        except dns.exception.DNSException:
            try:
                infos = socket.getaddrinfo(dom, None, type=socket.SOCK_STREAM)
                a_recs = sorted({str(i[4][0]) for i in infos if i[4]})
            except OSError:
                status_code = "ERROR"
        try:
            ans_ns = resolver.resolve(dom, "NS")
            ns_recs = sorted({str(r.target).rstrip(".").lower() for r in ans_ns})
        except dns.exception.DNSException:
            ns_recs = []
        out[dom] = {
            "a": a_recs,
            "ns": ns_recs,
            "status_code": status_code,
            "cdn": any(is_cdn_or_shared_ip(ip) for ip in a_recs),
            "cdn_name": "Cloudflare/CDN" if any(is_cdn_or_shared_ip(ip) for ip in a_recs) else "",
            "asn": "",
        }
    return out


def run_batch_dnsx(
    domains: list[str],
    *,
    threads: int = 50,
    timeout_sec: float = 30.0,
    use_binary: bool = True,
) -> dict[str, dict[str, Any]]:
    """Run batch passive DNS resolution via installed dnsx binary with dnspython fallback."""
    if not domains:
        return {}
    results: dict[str, dict[str, Any]] = {}
    dnsx_bin = resolve_binary("dnsx", settings.go_bin_dir) if use_binary else None
    if dnsx_bin:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                tmp_path = Path(tf.name)
                tf.write("\n".join(domains) + "\n")
            res = run_bounded_subprocess(
                [
                    dnsx_bin,
                    "-l",
                    str(tmp_path),
                    "-a",
                    "-ns",
                    "-re",
                    "-cdn",
                    "-asn",
                    "-j",
                    "-silent",
                    "-duc",
                    "-t",
                    str(max(1, int(threads))),
                ],
                timeout_sec=max(5.0, float(timeout_sec)),
                max_lines=max(500, len(domains) * 2),
                cancellable=True,
            )
            results = parse_dnsx_jsonl(res.lines)
        except Exception as exc:
            logger.debug("dnsx batch failed (%s); using Python DNS fallback", exc)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    missing = [d for d in domains if d not in results]
    if missing and not dnsx_bin:
        results.update(_python_dns_fallback(missing))
    return results


def run_batch_cdncheck(
    ips: list[str],
    *,
    threads: int = 40,
    timeout_sec: float = 25.0,
    use_binary: bool = True,
) -> dict[str, dict[str, Any]]:
    """Run passive CDN/WAF/Cloud classification via cdncheck binary with IP-CIDR fallback."""
    clean_ips = sorted({str(ip).strip() for ip in ips if str(ip).strip()})
    if not clean_ips:
        return {}
    results: dict[str, dict[str, Any]] = {}
    cdn_bin = resolve_binary("cdncheck", settings.go_bin_dir) if use_binary else None
    if cdn_bin:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                tmp_path = Path(tf.name)
                tf.write("\n".join(clean_ips) + "\n")
            res = run_bounded_subprocess(
                [
                    cdn_bin,
                    "-i",
                    str(tmp_path),
                    "-resp",
                    "-j",
                    "-silent",
                    "-duc",
                    "-t",
                    str(max(1, int(threads))),
                ],
                timeout_sec=max(5.0, float(timeout_sec)),
                max_lines=max(500, len(clean_ips) * 2),
                cancellable=True,
            )
            results = parse_cdncheck_jsonl(res.lines)
        except Exception as exc:
            logger.debug("cdncheck batch failed (%s); using local CIDR fallback", exc)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    for ip in clean_ips:
        if ip not in results:
            cf = is_cdn_or_shared_ip(ip)
            results[ip] = {
                "ip": ip,
                "is_cdn": cf,
                "cdn_name": "Cloudflare/Shared" if cf else "",
                "waf": cf,
                "cloud": False,
            }
    return results


def run_batch_asnmap(
    ips: list[str],
    *,
    threads: int = 10,
    timeout_sec: float = 15.0,
    use_binary: bool = True,
) -> dict[str, dict[str, Any]]:
    """Run passive ASN lookup via asnmap (when PDCP_API_KEY is configured), else graceful empty."""
    clean_ips = sorted({str(ip).strip() for ip in ips if str(ip).strip()})
    if not clean_ips:
        return {}
    asn_bin = resolve_binary("asnmap", settings.go_bin_dir) if use_binary else None
    pdcp_key = os.getenv("PDCP_API_KEY", "").strip()
    if not asn_bin or not pdcp_key:
        return {}
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as tf:
            tmp_path = Path(tf.name)
            tf.write("\n".join(clean_ips) + "\n")
        res = run_bounded_subprocess(
            [
                asn_bin,
                "-f",
                str(tmp_path),
                "-j",
                "-silent",
                "-duc",
                "-t",
                str(max(1, int(threads))),
            ],
            timeout_sec=max(5.0, float(timeout_sec)),
            max_lines=max(500, len(clean_ips) * 2),
            cancellable=True,
        )
        return parse_asnmap_jsonl(res.lines)
    except Exception as exc:
        logger.debug("asnmap batch skipped (%s)", exc)
        return {}
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _python_tls_probe(host: str, *, timeout_sec: float = 4.0) -> dict[str, Any] | None:
    """SSRF-validated passive TLS port-443 certificate fallback using Python ssl."""
    try:
        validate_host(host, resolve_dns=True)
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout_sec) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                der = ssock.getpeercert(binary_form=True)
    except (SSRFBlockedError, OSError, ssl.SSLError, ValueError):
        return None

    import hashlib

    sha256 = hashlib.sha256(der).hexdigest().lower() if der else ""
    subject_cn = ""
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                subject_cn = str(v)
    issuer_cn = ""
    issuer_org: list[str] = []
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            if k == "commonName":
                issuer_cn = str(v)
            elif k == "organizationName":
                issuer_org.append(str(v))
    raw_sans = [str(val) for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]
    shared = is_shared_cdn_certificate(
        subject_cn=subject_cn,
        issuer_cn=issuer_cn,
        issuer_org=issuer_org,
        subject_an=raw_sans,
    )
    clean_sans: list[str] = []
    if not shared:
        for san in raw_sans:
            if _is_shared_cdn_san(san):
                continue
            sr = normalize_root_domain(san.lstrip("*."))
            if sr and sr not in EXCLUDED_SHARED_ROOTS and sr not in SAFE_ROOT_DOMAINS and sr not in clean_sans:
                clean_sans.append(sr)
    return {
        "host": host,
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "tls_sans": clean_sans,
        "cert_sha256": "" if shared else sha256,
        "cert_is_shared_cdn": shared,
    }


def run_batch_tlsx(
    domains: list[str],
    *,
    concurrency: int = 80,
    timeout_sec: float = 35.0,
    use_binary: bool = True,
) -> dict[str, dict[str, Any]]:
    """Run passive TLS port-443 certificate/SAN inspection via tlsx with Python ssl fallback."""
    clean_hosts = sorted({d for d in (normalize_root_domain(x) for x in domains) if d})
    if not clean_hosts:
        return {}
    results: dict[str, dict[str, Any]] = {}
    tlsx_bin = resolve_binary("tlsx", settings.go_bin_dir) if use_binary else None
    if tlsx_bin:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                tmp_path = Path(tf.name)
                tf.write("\n".join(clean_hosts) + "\n")
            res = run_bounded_subprocess(
                [
                    tlsx_bin,
                    "-l",
                    str(tmp_path),
                    "-p",
                    "443",
                    "-j",
                    "-silent",
                    "-duc",
                    "-c",
                    str(max(1, int(concurrency))),
                    "-timeout",
                    "5",
                ],
                timeout_sec=max(5.0, float(timeout_sec)),
                max_lines=max(500, len(clean_hosts) * 2),
                cancellable=True,
            )
            results = parse_tlsx_jsonl(res.lines)
        except Exception as exc:
            logger.debug("tlsx batch failed (%s); falling back to Python ssl", exc)
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    # Only fall back to Python ssl if tlsx binary was missing
    if not tlsx_bin:
        for host in clean_hosts[:100]:
            info = _python_tls_probe(host)
            if info:
                results[host] = info
    return results


# --------------------------------------------------------------------------- Stage 2: Resumable Vault Verification


def _summarize_verified_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    live_200 = sum(1 for r in records if r.get("is_live_200"))
    raw_p3 = sum(1 for r in records if r.get("raw_html_judol_verified"))
    parked = sum(1 for r in records if r.get("is_parked"))
    tp_blocked = sum(1 for r in records if r.get("is_trustpositif_blocked"))
    dead_or_err = sum(1 for r in records if not r.get("is_live_200") and not r.get("is_parked"))
    return {
        "total_processed": len(records),
        "live_200_count": live_200,
        "raw_html_protocol3_verified_count": raw_p3,
        "parked_or_blocked_count": parked,
        "trustpositif_blocked_count": tp_blocked,
        "dead_or_error_count": dead_or_err,
    }


def run_vault_verification_pipeline(
    *,
    db_path: Path | str | None = None,
    domains_file: Path | str | None = None,
    limit: int | None = 500,
    batch_size: int = 50,
    concurrency: int = 30,
    timeout_sec: float = 8.0,
    resume: bool = True,
    out_path: Path | str = DEFAULT_VERIFIED_VAULT_PATH,
    require_bounty_locked: bool = True,
    use_dnsx: bool = True,
    use_cdncheck: bool = True,
    use_asnmap: bool = False,
    resolve_dns: bool = True,
    async_transport: httpx.AsyncBaseTransport | None = None,
    dnsx_fn: Callable[[list[str]], dict[str, dict[str, Any]]] | None = None,
    cdncheck_fn: Callable[[list[str]], dict[str, dict[str, Any]]] | None = None,
    asnmap_fn: Callable[[list[str]], dict[str, dict[str, Any]]] | None = None,
    trustpositif_cache: TrustPositifCache | None = None,
) -> dict[str, Any]:
    """Run Stage 1 + Stage 2 resumable passive verification across locked vault roots."""
    out_file = Path(out_path)
    stage1 = extract_stage1_vault_roots(
        db_path=db_path,
        domains_file=domains_file,
        require_bounty_locked=require_bounty_locked,
        limit=limit,
    )
    seeds: list[dict[str, Any]] = list(stage1["seeds"])

    existing_by_root: dict[str, dict[str, Any]] = {}
    if resume and out_file.is_file():
        try:
            prev_payload = json.loads(out_file.read_text(encoding="utf-8"))
            for item in prev_payload.get("results") or []:
                rd = normalize_root_domain(str(item.get("root_domain") or ""))
                if rd:
                    existing_by_root[rd] = item
        except Exception:
            existing_by_root = {}

    pending = [s for s in seeds if s["root_domain"] not in existing_by_root]
    tp_cache = trustpositif_cache
    if tp_cache is None:
        try:
            tp_cache = TrustPositifCache()
            tp_cache.load()
        except Exception:
            tp_cache = None

    b_size = max(1, int(batch_size))
    conc = max(1, int(concurrency))

    for idx in range(0, len(pending), b_size):
        chunk = pending[idx : idx + b_size]
        chunk_domains = [c["root_domain"] for c in chunk]
        seed_meta = {c["root_domain"]: c for c in chunk}

        # Batch passive DNS resolution (dnsx or fallback)
        dns_map: dict[str, dict[str, Any]] = {}
        if resolve_dns:
            if dnsx_fn is not None:
                dns_map = dnsx_fn(chunk_domains)
            elif use_dnsx:
                dns_map = run_batch_dnsx(chunk_domains, threads=max(10, conc))

        # Batch CDN + ASN check on resolved IPs
        all_ips = sorted({ip for d in dns_map.values() for ip in (d.get("a") or [])})
        cdn_map: dict[str, dict[str, Any]] = {}
        asn_map: dict[str, dict[str, Any]] = {}
        if all_ips:
            if cdncheck_fn is not None:
                cdn_map = cdncheck_fn(all_ips)
            elif use_cdncheck:
                cdn_map = run_batch_cdncheck(all_ips, threads=max(10, conc))
            if asnmap_fn is not None:
                asn_map = asnmap_fn(all_ips)
            elif use_asnmap:
                asn_map = run_batch_asnmap(all_ips)

        # Partition unresolvable NXDOMAIN / SERVFAIL vs resolvable hosts
        to_probe: list[str] = []
        for dom in chunk_domains:
            d_info = dns_map.get(dom)
            if (
                resolve_dns
                and dns_map
                and d_info is not None
                and not d_info.get("a")
                and d_info.get("status_code") in ("NXDOMAIN", "SERVFAIL", "REFUSED")
            ):
                meta = seed_meta[dom]
                tp_hit = bool(tp_cache and tp_cache.is_blocked(dom, dom))
                existing_by_root[dom] = {
                    **RootProbeResult(
                        root_domain=dom,
                        probe_url=f"https://{dom}/",
                        live_status=None,
                        is_live_200=False,
                        nameservers=list(d_info.get("ns") or []),
                        is_trustpositif_blocked=tp_hit,
                        error=f"DNS_{d_info.get('status_code')}",
                    ).to_dict(),
                    "status": meta.get("status"),
                    "verify_grade": meta.get("verify_grade"),
                    "category": meta.get("category"),
                    "heuristic_score": meta.get("heuristic_score", 0),
                    "vault_favicon_hash": meta.get("favicon_hash", ""),
                    "vault_tls_sans": meta.get("tls_sans", []),
                }
            else:
                to_probe.append(dom)

        if to_probe:
            async def _probe_batch() -> list[RootProbeResult]:
                sem = asyncio.Semaphore(conc)
                client_kwargs: dict[str, Any] = {
                    "timeout": float(timeout_sec),
                    "follow_redirects": False,
                    "headers": {
                        "User-Agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
                        ),
                        "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
                    },
                }
                if async_transport is not None:
                    client_kwargs["transport"] = async_transport
                async with httpx.AsyncClient(**client_kwargs) as client:
                    async def _one(dom_name: str) -> RootProbeResult:
                        async with sem:
                            d_info = dns_map.get(dom_name) or {}
                            pre_ips = list(d_info.get("a") or []) or None
                            pre_ns = list(d_info.get("ns") or []) if dom_name in dns_map else None
                            return await probe_single_root(
                                client,
                                dom_name,
                                resolve_dns=resolve_dns,
                                min_body_bytes=1024,
                                reject_js_challenge=True,
                                pre_resolved_ips=pre_ips,
                                pre_nameservers=pre_ns,
                            )

                    return list(await asyncio.gather(*(_one(d) for d in to_probe)))

            probed_results = asyncio.run(_probe_batch())
            for pr in probed_results:
                dom = pr.root_domain
                meta = seed_meta.get(dom, {})
                d_info = dns_map.get(dom) or {}
                ips = pr.resolved_ips or list(d_info.get("a") or [])

                cdn_hit = bool(d_info.get("cdn"))
                cdn_label = str(d_info.get("cdn_name") or "")
                asn_val = str(d_info.get("asn") or "")
                for ip in ips:
                    c_info = cdn_map.get(ip)
                    if c_info and c_info.get("is_cdn"):
                        cdn_hit = True
                        cdn_label = cdn_label or str(c_info.get("cdn_name") or "CDN")
                    elif is_cdn_or_shared_ip(ip):
                        cdn_hit = True
                        cdn_label = cdn_label or "Cloudflare/Shared"
                    a_info = asn_map.get(ip)
                    if a_info and a_info.get("asn") and not asn_val:
                        asn_val = str(a_info.get("asn"))

                tp_hit = bool(tp_cache and tp_cache.is_blocked(dom, dom))
                pr.is_cdn = cdn_hit
                pr.cdn_name = cdn_label
                pr.asn = asn_val
                pr.is_trustpositif_blocked = tp_hit
                if tp_hit and not pr.is_parked and pr.is_live_200 is False:
                    pr.parked_reason = pr.parked_reason or "TRUSTPOSITIF_BLOCKLIST"

                rec = pr.to_dict()
                rec["status"] = meta.get("status")
                rec["verify_grade"] = meta.get("verify_grade")
                rec["category"] = meta.get("category")
                rec["heuristic_score"] = meta.get("heuristic_score", 0)
                if not rec.get("favicon_mmh3") and meta.get("favicon_hash"):
                    rec["favicon_mmh3"] = meta.get("favicon_hash")
                if meta.get("tls_sans"):
                    rec["vault_tls_sans"] = list(meta.get("tls_sans") or [])
                if meta.get("evidence_snippet"):
                    rec["evidence_snippet"] = meta.get("evidence_snippet")
                existing_by_root[dom] = rec

        # Checkpoint after each batch
        ordered_records = [
            existing_by_root[s["root_domain"]]
            for s in seeds
            if s["root_domain"] in existing_by_root
        ]
        checkpoint_payload = {
            "generated_at": _utc_now_iso(),
            "stage1": {k: v for k, v in stage1.items() if k not in ("seeds", "defacement_targets")},
            "summary": _summarize_verified_records(ordered_records),
            "results": ordered_records,
        }
        _atomic_write_json(out_file, checkpoint_payload)

    ordered_records = [
        existing_by_root[s["root_domain"]]
        for s in seeds
        if s["root_domain"] in existing_by_root
    ]
    final_payload = {
        "generated_at": _utc_now_iso(),
        "stage1": {k: v for k, v in stage1.items() if k not in ("seeds", "defacement_targets")},
        "summary": _summarize_verified_records(ordered_records),
        "results": ordered_records,
    }
    _atomic_write_json(out_file, final_payload)
    return final_payload


# --------------------------------------------------------------------------- Stage 3: Passive Multi-Class Cluster Expander


async def _query_passive_osint_async(
    domains: list[str],
    *,
    max_queries: int = 20,
    timeout_sec: float = 6.0,
    async_transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, dict[str, Any]]:
    """Optional passive crt.sh / urlscan.io lookup on top roots (strictly graceful on rate-limit/offline)."""
    if not domains:
        return {}
    out: dict[str, dict[str, Any]] = {}
    client_kwargs: dict[str, Any] = {
        "timeout": float(timeout_sec),
        "follow_redirects": False,
        "headers": {"User-Agent": "R303-Passive-OSINT/1.0"},
    }
    if async_transport is not None:
        client_kwargs["transport"] = async_transport

    sem = asyncio.Semaphore(4)
    async with httpx.AsyncClient(**client_kwargs) as client:
        async def _one(dom: str) -> None:
            async with sem:
                sans: set[str] = set()
                ips: set[str] = set()
                try:
                    resp = await safe_async_get(
                        client,
                        f"https://crt.sh/?q={dom}&output=json",
                        max_redirects=2,
                        resolve_dns=async_transport is None,
                    )
                    if resp.status_code == 200 and resp.text.strip().startswith("["):
                        rows = resp.json()
                        if isinstance(rows, list):
                            for r in rows[:25]:
                                nv = str(r.get("name_value") or "")
                                for part in nv.splitlines():
                                    clean = normalize_root_domain(part.lstrip("*."))
                                    if clean and clean not in EXCLUDED_SHARED_ROOTS and clean not in SAFE_ROOT_DOMAINS:
                                        sans.add(clean)
                except Exception:
                    pass

                try:
                    u_headers = {}
                    if settings.urlscan_api_key:
                        u_headers["API-Key"] = settings.urlscan_api_key
                    resp_u = await safe_async_get(
                        client,
                        f"https://urlscan.io/api/v1/search/?q=domain:{dom}&size=3",
                        max_redirects=2,
                        resolve_dns=async_transport is None,
                        headers=u_headers,
                    )
                    if resp_u.status_code == 200:
                        for item in (resp_u.json().get("results") or [])[:3]:
                            page = item.get("page") or {}
                            ip = str(page.get("ip") or "").strip()
                            if ip and not is_cdn_or_shared_ip(ip):
                                ips.add(ip)
                except Exception:
                    pass

                if sans or ips:
                    out[dom] = {
                        "tls_sans": sorted(sans)[:MAX_SHARED_CERT_SANS],
                        "origin_ips": sorted(ips),
                    }

        await asyncio.gather(*(_one(d) for d in domains[:max_queries]))
    return out


def expand_clusters_passively(
    *,
    verified_json_path: Path | str | None = None,
    verified_records: list[dict[str, Any]] | None = None,
    out_path: Path | str = DEFAULT_EXPANDED_CLUSTERS_PATH,
    use_tlsx: bool = True,
    use_osint: bool = False,
    concurrency: int = 40,
    only_live_200: bool = True,
    require_bounty_locked: bool = True,
    tlsx_fn: Callable[[list[str]], dict[str, dict[str, Any]]] | None = None,
    osint_transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Stage 3: Enrich verified roots with passive TLS SANs, favicons, trackers, and mirrors, then correlate."""
    if verified_records is not None:
        raw_records = list(verified_records)
    else:
        src = Path(verified_json_path or DEFAULT_VERIFIED_VAULT_PATH)
        if not src.is_file():
            raise FileNotFoundError(f"Verified vault JSON not found: {src}")
        payload = json.loads(src.read_text(encoding="utf-8"))
        raw_records = list(payload.get("results") or [])

    if only_live_200:
        working = [dict(r) for r in raw_records if r.get("is_live_200") and not r.get("is_parked")]
    else:
        working = [dict(r) for r in raw_records if not r.get("is_parked")]

    live_domains = [
        d for d in (normalize_root_domain(str(r.get("root_domain") or "")) for r in working) if d
    ]

    # 1. Passive TLS SAN + cert sha256 enrichment via tlsx (with shared Cloudflare SSL filter)
    tls_map: dict[str, dict[str, Any]] = {}
    if live_domains:
        if tlsx_fn is not None:
            tls_map = tlsx_fn(live_domains)
        elif use_tlsx:
            tls_map = run_batch_tlsx(live_domains, concurrency=max(10, int(concurrency)))

    # 2. Optional passive crt.sh / urlscan.io OSINT enrichment
    osint_map: dict[str, dict[str, Any]] = {}
    if use_osint and live_domains:
        try:
            osint_map = asyncio.run(
                _query_passive_osint_async(live_domains, async_transport=osint_transport)
            )
        except Exception as exc:
            logger.debug("Optional passive OSINT enrichment skipped: %s", exc)

    enriched_records: list[dict[str, Any]] = []
    for rec in working:
        dom = normalize_root_domain(str(rec.get("root_domain") or ""))
        if not dom:
            continue
        item = dict(rec)
        merged_sans: set[str] = set(_parse_json_field(item.get("tls_sans") or item.get("vault_tls_sans")))
        t_info = tls_map.get(dom)
        if t_info:
            if t_info.get("cert_is_shared_cdn"):
                item["cert_is_shared_cdn"] = True
                item["cert_sha256"] = ""
            else:
                if t_info.get("cert_sha256"):
                    item["cert_sha256"] = t_info["cert_sha256"]
                merged_sans.update(t_info.get("tls_sans") or [])

        o_info = osint_map.get(dom)
        if o_info:
            if not item.get("cert_is_shared_cdn"):
                merged_sans.update(o_info.get("tls_sans") or [])
            cur_ips = list(item.get("resolved_ips") or [])
            for ip in o_info.get("origin_ips") or []:
                if ip not in cur_ips:
                    cur_ips.append(ip)
            item["resolved_ips"] = cur_ips

        if not item.get("cert_is_shared_cdn") and len(merged_sans) <= MAX_SHARED_CERT_SANS:
            item["tls_sans"] = sorted(merged_sans)
        else:
            item["tls_sans"] = []
        enriched_records.append(item)

    manifest = correlate_clusters(enriched_records, require_bounty_locked=require_bounty_locked)
    manifest["pipeline_meta"] = {
        "input_records": len(raw_records),
        "live_candidates_fed": len(enriched_records),
        "tlsx_enriched": len(tls_map),
        "osint_enriched": len(osint_map),
    }
    export_cluster_manifest(manifest, out_path)
    return manifest
