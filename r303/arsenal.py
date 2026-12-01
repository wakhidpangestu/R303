"""Plug-and-Play 12-Tool Cybersecurity & Passive OSINT Arsenal for R303 OS v3.1 (All < 15s, Windows-Safe)."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import importlib.util
import json
import logging
import os
import re
import socket
import ssl
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from r303.config import (
    ensure_windows_utf8_and_proactor,
    run_bounded_subprocess,
    settings,
)
from r303.db import VaultDB
from r303.engines.certstream_hunter import run_certstream_burst
from r303.engines.goldmine_pivots import run_goldmine_pivots
from r303.engines.mirror_expander import generate_mirror_permutations
from r303.lexicon import (
    BIOLINK_HUB_DOMAINS,
    SUBDOMAIN_SHARED_ROOTS,
    explain_page_signals,
    extract_link_alternatif_urls,
    is_allowlisted,
    is_cloudflare_challenge,
    score_domain,
)
from r303.normalize import canonicalize_url, unwrap_redirect_url
from r303.ssrf import SSRFBlockedError, safe_sync_get, validate_host, validate_target_url
from r303.telemetry import emit_log
from r303.trustpositif import TrustPositifCache

ensure_windows_utf8_and_proactor()
logger = logging.getLogger(__name__)

_SAFE_TARGET_RE = re.compile(r"^[a-zA-Z0-9._:/?=&%#\-]{3,300}$")

# Accept both UI catalog IDs and short CLI/API aliases seamlessly
TOOL_ID_ALIASES: dict[str, str] = {
    "subfinder": "subfinder",
    "pd_httpx": "pd_httpx",
    "pd-httpx": "pd_httpx",
    "httpx": "pd_httpx",
    "katana": "katana",
    "dnsx": "dnsx",
    "gau": "gau",
    "xurlfind3r": "xurlfind3r",
    "certstream": "certstream",
    "scrapling_stealth": "scrapling_stealth",
    "scrapling": "scrapling_stealth",
    "camoufox": "scrapling_stealth",
    "dnstwist_permuter": "dnstwist_permuter",
    "dnstwist": "dnstwist_permuter",
    "crawl4ai_extract": "crawl4ai_extract",
    "crawl4ai": "crawl4ai_extract",
    "deep_osint_dossier": "deep_osint_dossier",
    "osint_xray": "deep_osint_dossier",
    "xray": "deep_osint_dossier",
    "goldmine_pivots": "goldmine_pivots",
}

_SHARED_MULTI_TENANT_ROOTS: frozenset[str] = frozenset({
    *SUBDOMAIN_SHARED_ROOTS,
    *BIOLINK_HUB_DOMAINS,
    "it.com",
    "imgclck.it.com",
    "myredirects.site",
    "rebrand.ly",
    "t.ly",
    "cutt.ly",
    "s.id",
    "bit.ly",
    "tinyurl.com",
    "t2m.io",
    "ln.run",
    "is.gd",
    "shorturl.at",
})


def _module_available(mod_name: str) -> bool:
    try:
        return importlib.util.find_spec(mod_name) is not None
    except Exception:
        return False


def sanitize_target_lines(raw_target: str, max_items: int = 25) -> list[str]:
    """Strictly sanitize user-provided domains/URLs to prevent any CLI argument or shell injection."""
    items: list[str] = []
    for raw_line in (raw_target or "").replace(",", "\n").splitlines():
        s = raw_line.strip()
        if not s or s.startswith("-") or not _SAFE_TARGET_RE.match(s):
            continue
        norm = canonicalize_url(s)
        if norm:
            items.append(norm.canonical_key)
    return list(dict.fromkeys(items))[:max_items]


def get_arsenal_catalog() -> list[dict[str, Any]]:
    """Return live readiness & metadata for all 12 cybersecurity OSINT tools."""
    return [
        {
            "id": "subfinder",
            "name": "Subfinder",
            "binary": settings.subfinder_bin,
            "ready": bool(settings.subfinder_bin),
            "category": "Passive Recon",
            "subtitle_id": "Enumerasi subdomain pasif dari sertifikat & arsip DNS tanpa menyentuh server target.",
            "preset": "sigacor.vip",
            "placeholder": "Masukkan root domain (contoh: sigacor.vip)",
        },
        {
            "id": "pd_httpx",
            "name": "pd-httpx Prober",
            "binary": settings.pd_httpx_bin,
            "ready": bool(settings.pd_httpx_bin),
            "category": "HTTP & TLS Probe",
            "subtitle_id": "Pemeriksa HTTP berkecepatan tinggi: status, judul halaman, header CDN, TLS SAN, dan MurmurHash3 favicon.",
            "preset": "semoga-naik-google.pages.dev",
            "placeholder": "Masukkan 1 atau beberapa URL/domain (1 per baris)",
        },
        {
            "id": "katana",
            "name": "Katana JS Spider",
            "binary": settings.katana_bin,
            "ready": bool(settings.katana_bin),
            "category": "Link Unwrap",
            "subtitle_id": "Perayap sadar-JavaScript (-jc) untuk memanen domain Link Alternatif & endpoint tersembunyi.",
            "preset": "semoga-naik-google.pages.dev",
            "placeholder": "Masukkan URL target untuk ekstraksi tautan keluar",
        },
        {
            "id": "dnsx",
            "name": "DNSx Resolver",
            "binary": settings.dnsx_bin,
            "ready": bool(settings.dnsx_bin),
            "category": "DNS Telemetry",
            "subtitle_id": "Resolusi massal A, AAAA, CNAME, NS, MX, dan TXT melalui 1.1.1.1 & 8.8.8.8.",
            "preset": "semoga-naik-google.pages.dev",
            "placeholder": "Masukkan domain (1 per baris)",
        },
        {
            "id": "gau",
            "name": "GAU Archive",
            "binary": settings.gau_bin,
            "ready": bool(settings.gau_bin),
            "category": "Archive Recon",
            "subtitle_id": "GetAllUrls: tarik riwayat URL pasif dari Wayback, CommonCrawl, OTX, dan URLScan (ideal untuk .ac.id/.go.id).",
            "preset": "heylink.me",
            "placeholder": "Masukkan domain target arsip pasif",
        },
        {
            "id": "xurlfind3r",
            "name": "xurlfind3r",
            "binary": settings.xurlfind3r_bin,
            "ready": bool(settings.xurlfind3r_bin),
            "category": "Archive Recon",
            "subtitle_id": "Penemuan URL lintas sumber arsip pasif tanpa trafik langsung ke server sasaran.",
            "preset": "linktr.ee",
            "placeholder": "Masukkan domain untuk penemuan URL pasif",
        },
        {
            "id": "certstream",
            "name": "CertStream Go CT",
            "binary": settings.certstream_bin,
            "ready": bool(settings.certstream_bin),
            "category": "Real-Time CT",
            "subtitle_id": "Pemantau aliran Certificate Transparency SSL waktu-nyata & burst CT log untuk menangkap domain judol baru.",
            "preset": "6",
            "placeholder": "Durasi sampel CT dalam detik (contoh: 6)",
        },
        {
            "id": "scrapling_stealth",
            "name": "Scrapling + Camoufox",
            "binary": "python:scrapling",
            "ready": _module_available("scrapling"),
            "category": "Anti-Cloudflare",
            "subtitle_id": "Inspektor anti-bot & Cloudflare WAF untuk membaca DOM asli, judul halaman, Link Alternatif, dan skor leksikon.",
            "preset": "semoga-naik-google.pages.dev",
            "placeholder": "Masukkan URL yang dilindungi Cloudflare / WAF",
        },
        {
            "id": "dnstwist_permuter",
            "name": "DNStwist + Judol Permuter",
            "binary": "python:dnstwist+dnsx",
            "ready": _module_available("dnstwist") and bool(settings.dnsx_bin),
            "category": "Mirror Multiplier",
            "subtitle_id": "Generator mutasi angka sindikat (77/88/99/138/168/288/303/777/888 + .vip/.xyz/.site) & uji DNS aktif.",
            "preset": "situsgacor288.com",
            "placeholder": "Masukkan domain brand judol untuk mutasi mirror",
        },
        {
            "id": "crawl4ai_extract",
            "name": "Crawl4AI Markdown",
            "binary": "python:crawl4ai",
            "ready": _module_available("crawl4ai"),
            "category": "Forensic Extract",
            "subtitle_id": "Ekstraktor konten halaman menjadi Markdown bersih siap-LLM beserta daftar tautan keluar & sinyal leksikon.",
            "preset": "semoga-naik-google.pages.dev",
            "placeholder": "Masukkan URL halaman untuk ekstraksi Markdown forensik",
        },
        {
            "id": "deep_osint_dossier",
            "name": "Deep OSINT X-Ray",
            "binary": "python:whois+dns+ssl+mmh3",
            "ready": all(_module_available(m) for m in ("whois", "dns", "mmh3")),
            "category": "Full X-Ray",
            "subtitle_id": "Rontgen lengkap 1-klik: Kunci IMPHNEN, TrustPositif, DNS (A/NS/TXT), WHOIS, Sertifikat TLS SAN, Favicon Hash & Leksikon.",
            "preset": "situsgacor288.com",
            "placeholder": "Masukkan domain/URL untuk X-Ray forensik menyeluruh",
        },
        {
            "id": "goldmine_pivots",
            "name": "Goldmine Pivots Sweep",
            "binary": "engine:goldmine_pivots",
            "ready": True,
            "category": "Goldmine Sweep",
            "subtitle_id": "Sapu bersih pasif BioLink (Heylink/Linktree/Mez.ink), Serverless AMP (pages.dev/vercel), dan Klaster White-Label.",
            "preset": "80",
            "placeholder": "Batas kandidat panen (contoh: 80)",
        },
    ]


def get_arsenal_status() -> dict[str, Any]:
    catalog = get_arsenal_catalog()
    ready_cnt = sum(1 for t in catalog if t["ready"])
    return {
        "ready_count": ready_cnt,
        "total_count": len(catalog),
        "all_ready": ready_cnt == len(catalog),
        "tools": catalog,
    }


def _wayback_cdx_fast_urls(domain_or_host: str, limit: int = 60, timeout: float = 5.5) -> list[str]:
    """Fast reliable passive archive URL retrieval via Wayback CDX JSON API + URLScan search fallback."""
    urls: list[str] = []
    pat = f"{domain_or_host}/*slot*" if domain_or_host in BIOLINK_HUB_DOMAINS else f"*.{domain_or_host}/*"
    wb_url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={quote(pat, safe='*/.')}&output=json&filter=statuscode:200&limit={limit}&collapse=urlkey"
    )
    try:
        with httpx.Client(verify=True, timeout=timeout, follow_redirects=False, headers={"User-Agent": "R303/3.1"}) as cl:
            resp = safe_sync_get(cl, wb_url)
            if resp.status_code == 200:
                rows = resp.json()
                if isinstance(rows, list) and len(rows) > 1:
                    orig_idx = rows[0].index("original") if "original" in rows[0] else 2
                    for r in rows[1:]:
                        if len(r) > orig_idx:
                            urls.append(str(r[orig_idx]))
            if len(urls) < 10:
                q = f'domain:{domain_or_host} AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.url:slot)'
                r2 = safe_sync_get(cl, "https://urlscan.io/api/v1/search/", params={"q": q, "size": 40})
                if r2.status_code == 200:
                    for hit in r2.json().get("results", []):
                        u = (hit.get("page") or {}).get("url") or (hit.get("task") or {}).get("url")
                        if u:
                            urls.append(str(u))
    except Exception:
        pass
    return urls


def _crtsh_fast_subdomains(domain: str, timeout: float = 5.0) -> list[str]:
    subs: list[str] = []
    try:
        with httpx.Client(verify=True, timeout=timeout, follow_redirects=False, headers={"User-Agent": "R303/3.1"}) as cl:
            resp = safe_sync_get(cl, "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
            if resp.status_code == 200 and isinstance(resp.json(), list):
                for row in resp.json()[:100]:
                    for nm in str(row.get("name_value") or "").splitlines():
                        cleaned = nm.strip().lower().lstrip("*.")
                        if cleaned.endswith(domain):
                            subs.append(cleaned)
    except Exception:
        pass
    return list(dict.fromkeys(subs))


def build_deep_osint_dossier(raw_target: str, db: VaultDB | None = None) -> dict[str, Any]:
    """Perform fast parallel single-target Deep OSINT X-Ray (< 8s: DNS + TLS + bounded WHOIS + HTTP/Scrapling + Favicon + Lexicon)."""
    import dns.resolver
    import mmh3
    import whois

    t0 = time.perf_counter()
    norm = canonicalize_url(raw_target)
    if not norm:
        raise ValueError("Target bukan URL/domain FQDN yang valid menurut aturan IMPHNEN.")
    validate_host(norm.host)

    emit_log("arsenal", f"[Deep X-Ray] Running parallel OSINT dossier on {norm.canonical_key}", "INFO")
    tp_cache = TrustPositifCache()
    tp_cache.load()
    tp_blocked = tp_cache.is_blocked(norm.host, norm.root_domain)

    def _task_dns() -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        resolver.lifetime = 2.5
        for rtype in ("A", "AAAA", "CNAME", "NS", "MX", "TXT"):
            try:
                ans = resolver.resolve(norm.host if rtype in ("A", "AAAA", "CNAME") else norm.root_domain, rtype)
                out[rtype] = [str(r).rstrip(".") for r in ans][:8]
            except Exception:
                out[rtype] = []
        return out

    def _task_tls() -> dict[str, Any]:
        try:
            validate_host(norm.host)
            ctx = ssl.create_default_context()
            with socket.create_connection((norm.host, 443), timeout=3.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=norm.host) as ssock:
                    cert = ssock.getpeercert() or {}
                    issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
                    subject = dict(x[0] for x in cert.get("subject", ()) if x)
                    sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]
                    return {
                        "subject_cn": subject.get("commonName", ""),
                        "issuer_org": issuer.get("organizationName", ""),
                        "issuer_cn": issuer.get("commonName", ""),
                        "not_before": cert.get("notBefore", ""),
                        "not_after": cert.get("notAfter", ""),
                        "sans": sans[:20],
                    }
        except Exception as exc:
            return {"error": str(exc)[:120], "sans": []}

    def _task_whois() -> dict[str, Any]:
        if norm.root_domain in _SHARED_MULTI_TENANT_ROOTS:
            return {"registrar": "Shared Multi-Tenant Cloud Platform", "note": f"Hosted under {norm.root_domain}"}
        try:
            w = whois.whois(norm.root_domain)
            c_date = getattr(w, "creation_date", None)
            if isinstance(c_date, list) and c_date:
                c_date = c_date[0]
            e_date = getattr(w, "expiration_date", None)
            if isinstance(e_date, list) and e_date:
                e_date = e_date[0]
            return {
                "registrar": str(getattr(w, "registrar", "") or "")[:120],
                "creation_date": str(c_date or "")[:40],
                "expiration_date": str(e_date or "")[:40],
                "org": str(getattr(w, "org", "") or "")[:100],
                "country": str(getattr(w, "country", "") or "")[:40],
            }
        except Exception as exc:
            return {"error": str(exc)[:120]}

    def _task_http() -> dict[str, Any]:
        http_chain: list[str] = []
        http_status: int | None = None
        final_url = norm.fetch_url
        title = ""
        body_text = ""
        favicon_mmh3: str | None = None
        outbound_links: list[str] = []
        server_header = ""
        html_doc = ""

        ssrf_blocked = False
        try:
            with httpx.Client(
                verify=True,
                timeout=5.5,
                follow_redirects=False,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"},
            ) as client:
                resp = safe_sync_get(client, norm.fetch_url)
                http_status = resp.status_code
                final_url = str(resp.url)
                server_header = resp.headers.get("server", "")
                http_chain = [f"{r.status_code} {r.url}" for r in resp.history] + [f"{resp.status_code} {resp.url}"]
                if 200 <= resp.status_code < 400 and resp.text:
                    html_doc = resp.text
                try:
                    fav_resp = safe_sync_get(client, f"https://{norm.host}/favicon.ico", timeout=3.0)
                    if fav_resp.status_code == 200 and fav_resp.content:
                        favicon_mmh3 = str(mmh3.hash(base64.encodebytes(fav_resp.content)))
                except Exception:
                    pass
        except SSRFBlockedError as exc:
            ssrf_blocked = True
            logger.warning("SSRF blocked HTTP dossier probe (%s): %s", norm.fetch_url, exc)
        except Exception:
            pass

        if not ssrf_blocked and not html_doc and http_status in (403, 503, None):
            try:
                safe_url = validate_target_url(norm.fetch_url)
                from scrapling.fetchers import Fetcher

                s_resp = Fetcher.get(safe_url, stealthy_headers=True, timeout=6, follow_redirects=False, retries=0)
                http_status = getattr(s_resp, "status", http_status)
                cand_final = str(getattr(s_resp, "url", final_url) or final_url)
                validate_target_url(cand_final)
                final_url = cand_final
                raw_b = getattr(s_resp, "html_content", None) or getattr(s_resp, "body", b"")
                html_doc = raw_b.decode("utf-8", errors="replace") if isinstance(raw_b, bytes) else str(raw_b or "")
            except SSRFBlockedError as exc:
                logger.warning("SSRF blocked Scrapling dossier probe (%s): %s", norm.fetch_url, exc)
            except Exception:
                pass

        if html_doc:
            from bs4 import BeautifulSoup

            soup = BeautifulSoup(html_doc[:100000], "lxml")
            title = soup.title.get_text(" ", strip=True)[:200] if soup.title else ""
            for t in soup(["script", "style", "noscript"]):
                t.decompose()
            body_text = soup.get_text(" ", strip=True)[:15000]
            outbound_links = extract_link_alternatif_urls(html_doc[:100000], final_url, aggressive=True, max_links=15)

        return {
            "http_status": http_status,
            "final_url": final_url,
            "server_header": server_header,
            "http_chain": http_chain,
            "title": title,
            "body_text": body_text,
            "favicon_mmh3": favicon_mmh3,
            "outbound_links": outbound_links,
        }

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
    try:
        f_dns = pool.submit(_task_dns)
        f_tls = pool.submit(_task_tls)
        f_whois = pool.submit(_task_whois)
        f_http = pool.submit(_task_http)

        try:
            dns_records = f_dns.result(timeout=5.5)
        except Exception:
            dns_records = {}
        try:
            tls_info = f_tls.result(timeout=4.5)
        except Exception:
            tls_info = {"sans": [], "error": "TLS handshake timeout"}
        try:
            whois_info = f_whois.result(timeout=3.8)
        except Exception:
            whois_info = {"note": "WHOIS port 43 timed out (3.8s cap)"}
        try:
            http_info = f_http.result(timeout=8.0)
        except Exception:
            http_info = {
                "http_status": None,
                "final_url": norm.fetch_url,
                "server_header": "",
                "http_chain": [],
                "title": "",
                "body_text": "",
                "favicon_mmh3": None,
                "outbound_links": [],
            }
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    lexicon_detail = explain_page_signals(
        norm.host,
        norm.path,
        title=http_info["title"],
        body=http_info["body_text"],
        final_url=http_info["final_url"],
        root_domain=norm.root_domain,
    )

    related_vault: list[dict[str, Any]] = []
    if db is not None:
        detail = db.get_target_detail(norm.canonical_key)
        if detail:
            related_vault = detail.get("related_targets") or []
            if http_info["http_status"] is not None:
                db.update_verification(
                    norm.canonical_key,
                    status=detail["status"],
                    server_header=http_info["server_header"] or None,
                    tls_sans_json=json.dumps(tls_info.get("sans") or []) if tls_info.get("sans") else None,
                    favicon_hash=http_info["favicon_mmh3"] or detail.get("favicon_hash"),
                )

    return {
        "ok": True,
        "elapsed_ms": int((time.perf_counter() - t0) * 1000),
        "canonical_key": norm.canonical_key,
        "host": norm.host,
        "root_domain": norm.root_domain,
        "path": norm.path or "/",
        "allowlisted": is_allowlisted(norm.host, norm.root_domain, norm.path),
        "trustpositif_blocked": tp_blocked,
        "recommended_tier": 2 if tp_blocked else 1,
        "http_status": http_info["http_status"],
        "server_header": http_info["server_header"],
        "final_url": http_info["final_url"],
        "redirect_chain": http_info["http_chain"],
        "title": http_info["title"],
        "favicon_hash": http_info["favicon_mmh3"],
        "dns": dns_records,
        "tls": tls_info,
        "whois": whois_info,
        "lexicon": lexicon_detail,
        "outbound_links": http_info["outbound_links"],
        "related_vault": related_vault,
    }


def _finalize_tool_response(
    *,
    tool_id: str,
    requested_tool_id: str,
    target: str,
    t0: float,
    discovered_count: int,
    inserted_count: int,
    discovered_targets: list[str],
    items: Any,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    clean_chips = [
        canonicalize_url(x).canonical_key
        for x in discovered_targets
        if x and canonicalize_url(x) is not None
    ]
    unique_chips = list(dict.fromkeys(clean_chips))[:24]
    payload: dict[str, Any] = {
        "ok": True,
        "exit_status": "OK",
        "tool_id": tool_id,
        "requested_tool_id": requested_tool_id,
        "target": target,
        "elapsed_ms": int((time.perf_counter() - t0) * 1000),
        "discovered_count": int(discovered_count),
        "inserted_count": int(inserted_count),
        "discovered_targets": unique_chips,
        "items": items,
    }
    if extra:
        payload.update(extra)
    return payload


def run_arsenal_tool(
    db: VaultDB,
    *,
    tool_id: str,
    target: str = "",
    ingest_to_vault: bool = True,
) -> dict[str, Any]:
    """Execute any of the 12 Arsenal tools safely (< 15s) and optionally ingest discovered URLs into VaultDB."""
    t0 = time.perf_counter()
    raw_tid = (tool_id or "").strip().lower()
    tid = TOOL_ID_ALIASES.get(raw_tid, raw_tid)
    if tid not in {t["id"] for t in get_arsenal_catalog()}:
        raise ValueError(f"Unsupported arsenal tool: {tool_id}")

    # Default to tool preset when target is omitted
    catalog_entry = next(t for t in get_arsenal_catalog() if t["id"] == tid)
    effective_target = (target or "").strip() or str(catalog_entry.get("preset") or "")
    discovered_candidates: list[dict[str, Any]] = []

    # 12. Goldmine Pivots (Fast Concurrent Mode)
    if tid == "goldmine_pivots":
        try:
            lim = max(20, min(200, int(effective_target)))
        except ValueError:
            lim = 80
        emit_log("goldmine", f"Running Goldmine Pivots fast sweep (limit={lim})...", "INFO")
        res = run_goldmine_pivots(db, limit=lim, fast_mode=True, ingest=ingest_to_vault)
        emit_log("goldmine", f"Goldmine sweep done: found={res['found']}, inserted={res['inserted']}", "HIT")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=str(lim),
            t0=t0,
            discovered_count=res["found"],
            inserted_count=res["inserted"],
            discovered_targets=res.get("sample_targets", []),
            items=[res],
            extra={"summary": res},
        )

    # 7. CertStream Go CT (Bounded Live CT Stream + Concurrent Passive CT Burst)
    if tid == "certstream":
        try:
            val = float(effective_target)
            # If user passed "1" (legacy 1-min preset) or > 8, cap interactive burst to 6.5s so HTTP never times out
            secs = 6.0 if val <= 1.5 else min(8.0, val)
        except ValueError:
            secs = 6.0
        emit_log("certstream", f"Sampling live Certificate Transparency stream + CT logs ({secs:.1f}s window)...", "INFO")
        res = run_certstream_burst(db, seconds=secs, ingest_to_vault=ingest_to_vault)
        emit_log(
            "certstream",
            f"CertStream burst complete: certs_seen={res['certs_inspected']}, found={res['found']}, inserted={res['inserted']}",
            "HIT",
        )
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=f"{secs:.1f}s",
            t0=t0,
            discovered_count=res["found"],
            inserted_count=res["inserted"],
            discovered_targets=res.get("discovered_domains", []),
            items=[res],
            extra={"summary": res},
        )

    clean_targets = sanitize_target_lines(effective_target)
    if not clean_targets:
        raise ValueError("Masukkan minimal 1 domain atau URL yang valid (tanpa karakter shell berbahaya).")

    primary = clean_targets[0]
    norm_primary = canonicalize_url(primary)
    assert norm_primary is not None

    # 11. Single-Target Deep OSINT X-Ray
    if tid == "deep_osint_dossier":
        dossier = build_deep_osint_dossier(primary, db=db)
        for out_u in dossier.get("outbound_links", []):
            nu = canonicalize_url(unwrap_redirect_url(out_u))
            if nu and not is_allowlisted(nu.host, nu.root_domain, nu.path):
                ds = score_domain(nu.host, nu.path, nu.root_domain)
                discovered_candidates.append({
                    "raw_url": out_u,
                    "normalized": nu,
                    "source": "xray_outbound",
                    "category": "JUDOL",
                    "heuristic_score": max(32, ds.score),
                    "evidence_snippet": f"outbound_from={norm_primary.canonical_key}",
                })
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        chips = [norm_primary.canonical_key, *[c["normalized"].canonical_key for c in discovered_candidates]]
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=norm_primary.canonical_key,
            t0=t0,
            discovered_count=max(1, len(discovered_candidates)),
            inserted_count=ins,
            discovered_targets=chips,
            items=[dossier],
            extra={"dossier": dossier},
        )

    # 1. Subfinder
    if tid == "subfinder":
        if not settings.subfinder_bin:
            raise RuntimeError("subfinder.exe not found")
        # Avoid enumerating all of pages.dev / it.com if user entered a shared multi-tenant host
        enum_domain = norm_primary.host if norm_primary.root_domain in _SHARED_MULTI_TENANT_ROOTS else norm_primary.root_domain
        emit_log("subfinder", f"Enumerating passive subdomains for {enum_domain}...", "INFO")

        pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        try:
            f_cli = pool.submit(
                run_bounded_subprocess,
                [settings.subfinder_bin, "-d", enum_domain, "-silent", "-timeout", "5", "-max-time", "1"],
                timeout_sec=9.5,
                max_lines=150,
            )
            f_crt = pool.submit(_crtsh_fast_subdomains, enum_domain, 5.0)
            try:
                cli_lines = f_cli.result(timeout=11.0).lines
            except Exception:
                cli_lines = []
            try:
                crt_subs = f_crt.result(timeout=6.0)
            except Exception:
                crt_subs = []
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        subs = list(dict.fromkeys([*cli_lines, *crt_subs, norm_primary.host]))
        for s in subs:
            ns = canonicalize_url(s)
            if ns and not is_allowlisted(ns.host, ns.root_domain, ns.path):
                ds = score_domain(ns.host, ns.path, ns.root_domain)
                discovered_candidates.append({
                    "raw_url": s,
                    "normalized": ns,
                    "source": "subfinder_arsenal",
                    "category": "DEFACEMENT_JUDOL" if ns.is_gov_edu else "JUDOL",
                    "heuristic_score": max(32, ds.score),
                    "evidence_snippet": f"passive_subdomain_of={enum_domain}",
                })
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        emit_log("subfinder", f"Found {len(subs)} subdomains for {enum_domain} (ingested={ins})", "HIT")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=enum_domain,
            t0=t0,
            discovered_count=len(subs),
            inserted_count=ins,
            discovered_targets=subs[:30],
            items=subs[:100],
        )

    # 2. pd-httpx Prober
    if tid == "pd_httpx":
        if not settings.pd_httpx_bin:
            raise RuntimeError("pd-httpx.exe not found")
        probe_urls: list[str] = []
        for t in clean_targets:
            probe_urls.append(validate_target_url(f"https://{t}"))
        emit_log("pd-httpx", f"Probing {len(probe_urls)} URLs via pd-httpx...", "INFO")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tmp:
            tmp.write("\n".join(probe_urls) + "\n")
            tmp_path = Path(tmp.name)
        records: list[dict[str, Any]] = []
        try:
            proc_res = run_bounded_subprocess(
                [
                    settings.pd_httpx_bin,
                    "-l",
                    str(tmp_path),
                    "-json",
                    "-silent",
                    "-duc",
                    "-status-code",
                    "-title",
                    "-server",
                    "-tls-grab",
                    "-location",
                    "-favicon",
                    "-resolvers",
                    "1.1.1.1,8.8.8.8",
                    "-timeout",
                    "6",
                    "-retries",
                    "0",
                ],
                timeout_sec=14.0,
                max_lines=100,
            )
            for ln in proc_res.lines:
                try:
                    rec = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                tls_d = rec.get("tls") or {}
                records.append({
                    "url": rec.get("url"),
                    "final_url": rec.get("final_url") or rec.get("url"),
                    "status_code": rec.get("status_code"),
                    "title": rec.get("title"),
                    "server": rec.get("webserver") or rec.get("server"),
                    "favicon_hash": rec.get("favicon"),
                    "tls_sans": (tls_d.get("subject_an") or [])[:10] if isinstance(tls_d, dict) else [],
                })
                nu = canonicalize_url(str(rec.get("final_url") or rec.get("url") or ""))
                if nu and not is_allowlisted(nu.host, nu.root_domain, nu.path):
                    ds = score_domain(nu.host, str(rec.get("title") or ""), nu.root_domain)
                    if ds.score >= 25:
                        discovered_candidates.append({
                            "raw_url": nu.fetch_url,
                            "normalized": nu,
                            "source": "pd_httpx_arsenal",
                            "category": ds.category if ds.category not in ("UNKNOWN", "SAFE") else "JUDOL",
                            "heuristic_score": ds.score,
                            "evidence_snippet": f"title={str(rec.get('title') or '')[:90]}",
                        })
        finally:
            tmp_path.unlink(missing_ok=True)
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        emit_log("pd-httpx", f"Probed {len(records)} live endpoints (ingested={ins})", "INFO")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=norm_primary.canonical_key,
            t0=t0,
            discovered_count=len(records),
            inserted_count=ins,
            discovered_targets=[str(r.get("final_url") or r.get("url") or "") for r in records],
            items=records,
        )

    # 3. Katana JS Spider
    if tid == "katana":
        if not settings.katana_bin:
            raise RuntimeError("katana.exe not found")
        safe_katana_url = validate_target_url(norm_primary.fetch_url)
        emit_log("katana", f"Crawling JS & outbound mirrors on {safe_katana_url}...", "INFO")
        kat_res = run_bounded_subprocess(
            [
                settings.katana_bin,
                "-u",
                safe_katana_url,
                "-silent",
                "-d",
                "1",
                "-ct",
                "10s",
                "-jc",
                "-timeout",
                "7",
                "-rl",
                "25",
            ],
            timeout_sec=12.5,
            max_lines=140,
        )
        raw_discovered = list(kat_res.lines)
        # Augment with direct outbound Link Alternatif extraction so single-page landing hubs always yield mirrors
        try:
            with httpx.Client(verify=True, timeout=4.5, follow_redirects=False) as cl:
                r = safe_sync_get(cl, safe_katana_url)
                if 200 <= r.status_code < 400 and r.text:
                    raw_discovered.extend(extract_link_alternatif_urls(r.text[:100000], str(r.url), aggressive=True, max_links=25))
        except Exception:
            pass

        urls_out: list[str] = []
        for ln in raw_discovered:
            unwrapped = unwrap_redirect_url(ln.strip())
            nu = canonicalize_url(unwrapped)
            if not nu or is_allowlisted(nu.host, nu.root_domain, nu.path):
                continue
            urls_out.append(nu.canonical_key)
            ds = score_domain(nu.host, nu.path, nu.root_domain)
            discovered_candidates.append({
                "raw_url": unwrapped,
                "normalized": nu,
                "source": "katana_mirror",
                "category": "JUDOL",
                "heuristic_score": max(32, ds.score),
                "evidence_snippet": f"outbound_from={norm_primary.canonical_key}",
            })
        unique_out = list(dict.fromkeys(urls_out))
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        emit_log("katana", f"Katana extracted {len(unique_out)} canonical URLs (ingested={ins})", "HIT")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=norm_primary.canonical_key,
            t0=t0,
            discovered_count=len(unique_out),
            inserted_count=ins,
            discovered_targets=unique_out[:30],
            items=unique_out[:100],
        )

    # 4. DNSx Resolver
    if tid == "dnsx":
        if not settings.dnsx_bin:
            raise RuntimeError("dnsx.exe not found")
        hosts = list(dict.fromkeys(canonicalize_url(t).host for t in clean_targets if canonicalize_url(t)))
        if not hosts:
            return _finalize_tool_response(
                tool_id=tid,
                requested_tool_id=raw_tid,
                target=effective_target,
                t0=t0,
                discovered_count=0,
                inserted_count=0,
                discovered_targets=[],
                items=[],
            )
        emit_log("dnsx", f"Resolving A/AAAA/CNAME/NS/MX/TXT on {len(hosts)} hosts via 1.1.1.1,8.8.8.8...", "INFO")
        dns_res = run_bounded_subprocess(
            [
                settings.dnsx_bin,
                "-silent",
                "-json",
                "-resp",
                "-a",
                "-aaaa",
                "-cname",
                "-ns",
                "-mx",
                "-txt",
                "-r",
                "1.1.1.1,8.8.8.8",
                "-timeout",
                "3s",
                "-retry",
                "1",
            ],
            stdin_text="\n".join(hosts) + "\n",
            timeout_sec=10.0,
            max_lines=100,
        )
        dns_items = []
        for ln in dns_res.lines:
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError:
                continue
            dns_items.append({
                "host": rec.get("host"),
                "status_code": rec.get("status_code"),
                "a": rec.get("a") or [],
                "aaaa": rec.get("aaaa") or [],
                "cname": rec.get("cname") or [],
                "ns": rec.get("ns") or [],
                "mx": rec.get("mx") or [],
                "txt": rec.get("txt") or [],
            })
        emit_log("dnsx", f"Resolved DNS records for {len(dns_items)} hosts", "INFO")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=",".join(hosts[:3]),
            t0=t0,
            discovered_count=len(dns_items),
            inserted_count=0,
            discovered_targets=hosts,
            items=dns_items,
        )

    # 5 & 6. GAU Archive & xurlfind3r (Bounded Streaming + Concurrent Wayback/URLScan CDX Fallback)
    if tid in ("gau", "xurlfind3r"):
        bin_path = settings.gau_bin if tid == "gau" else settings.xurlfind3r_bin
        if not bin_path:
            raise RuntimeError(f"{tid} binary not found")

        query_domain = norm_primary.host
        if tid == "gau":
            cmd = [bin_path, "--providers", "wayback,urlscan", "--timeout", "7", "--threads", "4", "--subs", query_domain]
        else:
            cmd = [bin_path, "-d", query_domain, "-u", "wayback,urlscan", "-s", "--include-subdomains"]

        emit_log(tid, f"Querying passive historical archives for {query_domain} (bounded <10s)...", "INFO")
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        try:
            f_cli = pool.submit(run_bounded_subprocess, cmd, timeout_sec=8.5, max_lines=160)
            f_cdx = pool.submit(_wayback_cdx_fast_urls, query_domain, 60, 5.5)
            try:
                cli_out = f_cli.result(timeout=10.0)
                cli_lines = cli_out.lines
                cli_timed_out = cli_out.timed_out
            except Exception:
                cli_lines = []
                cli_timed_out = True
            try:
                cdx_urls = f_cdx.result(timeout=6.5)
            except Exception:
                cdx_urls = []
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        raw_lines = [*cli_lines, *cdx_urls]
        hits: list[str] = []
        for ln in raw_lines[:600]:
            nu = canonicalize_url(unwrap_redirect_url(ln.strip()))
            if not nu or is_allowlisted(nu.host, nu.root_domain, nu.path):
                continue
            ds = score_domain(nu.host, nu.path, nu.root_domain)
            if ds.score >= 24 or len(hits) < 40:
                hits.append(nu.canonical_key)
                if ds.score >= 24:
                    discovered_candidates.append({
                        "raw_url": nu.fetch_url,
                        "normalized": nu,
                        "source": f"{tid}_archive",
                        "category": ds.category if ds.category not in ("SAFE", "UNKNOWN") else "JUDOL",
                        "heuristic_score": ds.score,
                        "evidence_snippet": f"archive_terms={','.join(ds.matched_terms)}",
                    })
        unique_hits = list(dict.fromkeys(hits))
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        emit_log(tid, f"Archive discovery returned {len(unique_hits)} URLs (judol_ingested={ins})", "HIT")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=query_domain,
            t0=t0,
            discovered_count=len(unique_hits),
            inserted_count=ins,
            discovered_targets=unique_hits[:24],
            items=unique_hits[:100],
            extra={"source_mode": "cli+cdx_hybrid" if cli_timed_out else "cli_direct"},
        )

    # 8. Scrapling + Camoufox Stealth
    if tid == "scrapling_stealth":
        from bs4 import BeautifulSoup
        from scrapling.fetchers import Fetcher, StealthyFetcher

        safe_scrapling_url = validate_target_url(norm_primary.fetch_url)
        emit_log("scrapling", f"Inspecting {safe_scrapling_url} via Scrapling engine...", "INFO")
        st: int | None = None
        html = ""
        final_u = safe_scrapling_url
        mode_used = "Fetcher (Fast TLS Impersonation)"
        cf_bypassed = False

        try:
            resp = Fetcher.get(safe_scrapling_url, stealthy_headers=True, timeout=8, follow_redirects=False, retries=0)
            st = getattr(resp, "status", None)
            cand_final = str(getattr(resp, "url", safe_scrapling_url) or safe_scrapling_url)
            validate_target_url(cand_final)
            final_u = cand_final
            body_raw = getattr(resp, "html_content", None) or getattr(resp, "body", b"")
            html = body_raw.decode("utf-8", errors="replace") if isinstance(body_raw, bytes) else str(body_raw or "")
        except SSRFBlockedError:
            raise
        except Exception as exc:
            logger.debug("Scrapling Fetcher warning: %s", exc)

        if st in (403, 503, None) or is_cloudflare_challenge(st, "", html[:2500]):
            try:
                resp = StealthyFetcher.fetch(
                    safe_scrapling_url,
                    headless=True,
                    solve_cloudflare=False,
                    timeout=11000,
                    network_idle=False,
                )
                st = getattr(resp, "status", st)
                cand_final = str(getattr(resp, "url", final_u) or final_u)
                validate_target_url(cand_final)
                final_u = cand_final
                body_raw = getattr(resp, "html_content", None) or getattr(resp, "body", b"")
                html = body_raw.decode("utf-8", errors="replace") if isinstance(body_raw, bytes) else str(body_raw or "")
                mode_used = "StealthyFetcher (Camoufox)"
                cf_bypassed = False
            except SSRFBlockedError:
                raise
            except Exception as exc:
                logger.debug("StealthyFetcher fallback warning: %s", exc)

        soup = BeautifulSoup(html[:120000], "lxml")
        title = soup.title.get_text(" ", strip=True)[:200] if soup.title else ""
        for t in soup(["script", "style", "noscript"]):
            t.decompose()
        body_txt = soup.get_text(" ", strip=True)[:15000]

        lex = explain_page_signals(
            norm_primary.host,
            norm_primary.path,
            title=title,
            body=body_txt,
            final_url=final_u,
            root_domain=norm_primary.root_domain,
        )
        out_links = extract_link_alternatif_urls(html[:120000], final_u, aggressive=True, max_links=25)
        for ol in out_links:
            nu = canonicalize_url(unwrap_redirect_url(ol))
            if nu and not is_allowlisted(nu.host, nu.root_domain, nu.path):
                ds = score_domain(nu.host, nu.path, nu.root_domain)
                discovered_candidates.append({
                    "raw_url": ol,
                    "normalized": nu,
                    "source": "scrapling_link_alt",
                    "category": "JUDOL",
                    "heuristic_score": max(35, ds.score),
                    "evidence_snippet": f"outbound_from={norm_primary.canonical_key}",
                })
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        if ingest_to_vault and st and 200 <= st < 400 and lex["page_score"] >= 65:
            tp = TrustPositifCache()
            tp.load()
            blocked = tp.is_blocked(norm_primary.host, norm_primary.root_domain)
            db.upsert_candidates([{
                "raw_url": norm_primary.fetch_url,
                "normalized": norm_primary,
                "source": "scrapling_inspect",
                "category": lex["category"],
                "heuristic_score": lex["page_score"],
            }])
            db.update_verification(
                norm_primary.canonical_key,
                status="VERIFIED",
                category=lex["category"],
                tier=2 if blocked else 1,
                http_status=st,
                final_url=final_u,
                title=title or None,
                trustpositif_blocked=blocked,
                heuristic_score=lex["page_score"],
                evidence_snippet=f"Scrapling {mode_used} | score={lex['page_score']}",
            )
        result_card = {
            "canonical_key": norm_primary.canonical_key,
            "engine_mode": mode_used,
            "anti_cf_bypass": cf_bypassed,
            "http_status": st,
            "final_url": final_u,
            "title": title,
            "score": lex["page_score"],
            "category": lex["category"],
            "cta_hits": lex["cta_hits"],
            "signals": lex["breakdown"],
            "outbound_mirrors": out_links,
            "snippet": body_txt[:320],
        }
        emit_log("scrapling", f"Inspected {norm_primary.canonical_key}: HTTP {st}, score={lex['page_score']}, mirrors={len(out_links)}", "HIT")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=norm_primary.canonical_key,
            t0=t0,
            discovered_count=max(1 if st else 0, len(out_links)),
            inserted_count=ins,
            discovered_targets=[norm_primary.canonical_key, *out_links],
            items=[result_card],
        )

    # 9. DNStwist + Judol Permuter (Fast Targeted Fuzzing < 12s)
    if tid == "dnstwist_permuter":
        import dnstwist

        fuzz_seed = (
            f"{norm_primary.host.split('.')[0]}.com"
            if norm_primary.root_domain in _SHARED_MULTI_TENANT_ROOTS
            else norm_primary.root_domain
        )
        emit_log("dnstwist", f"Generating fast typosquatting + Indonesian judol permutations for {fuzz_seed}...", "INFO")
        fuzzer = dnstwist.Fuzzer(fuzz_seed)
        fuzzer.generate(fuzzers="addition,bitsquatting,hyphenation,omission,replacement,tld-swap")
        twist_domains = [
            d["domain"] for d in fuzzer.domains if d.get("domain") and d["domain"] != fuzz_seed
        ][:65]
        judol_perms = generate_mirror_permutations(
            norm_primary.host if norm_primary.root_domain in _SHARED_MULTI_TENANT_ROOTS else norm_primary.root_domain,
            max_per_domain=55,
        )
        combined_perms = list(dict.fromkeys([fuzz_seed, *judol_perms, *twist_domains]))[:120]

        resolved_records: list[dict[str, Any]] = []
        live_domains: list[str] = []
        if settings.dnsx_bin and combined_perms:
            dns_res = run_bounded_subprocess(
                [
                    settings.dnsx_bin,
                    "-silent",
                    "-json",
                    "-a",
                    "-resp",
                    "-r",
                    "1.1.1.1,8.8.8.8",
                    "-t",
                    "40",
                    "-timeout",
                    "2s",
                    "-retry",
                    "1",
                ],
                stdin_text="\n".join(combined_perms) + "\n",
                timeout_sec=10.0,
                max_lines=100,
            )
            for ln in dns_res.lines:
                try:
                    rec = json.loads(ln)
                    h = str(rec.get("host") or "").strip()
                    if h:
                        live_domains.append(h)
                        resolved_records.append({"domain": h, "a": rec.get("a") or []})
                except json.JSONDecodeError:
                    if ln.strip():
                        live_domains.append(ln.strip())

        for dom in live_domains:
            nu = canonicalize_url(dom)
            if nu and not is_allowlisted(nu.host, nu.root_domain, nu.path):
                ds = score_domain(nu.host, nu.path, nu.root_domain)
                discovered_candidates.append({
                    "raw_url": dom,
                    "normalized": nu,
                    "source": "dnstwist_permuter",
                    "category": "JUDOL",
                    "heuristic_score": max(36, ds.score),
                    "evidence_snippet": f"live_perm_of={fuzz_seed}",
                })
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        emit_log("dnstwist", f"Generated {len(combined_perms)} permutations -> {len(live_domains)} live DNS hits (ingested={ins})", "HIT")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=fuzz_seed,
            t0=t0,
            discovered_count=len(live_domains),
            inserted_count=ins,
            discovered_targets=live_domains[:24],
            items={
                "seed": fuzz_seed,
                "generated_permutations": len(combined_perms),
                "live_resolved_count": len(live_domains),
                "live_resolved": resolved_records,
                "sample_permutations": combined_perms[:25],
            },
            extra={"generated_permutations": len(combined_perms)},
        )

    # 10. Crawl4AI Markdown Extractor (Windows Proactor + Rich UTF-8 Safe + < 14s Cap)
    if tid == "crawl4ai_extract":
        safe_c4a_url = validate_target_url(norm_primary.fetch_url)
        emit_log("crawl4ai", f"Extracting clean Markdown, links & judol signals from {safe_c4a_url}...", "INFO")

        def _run_c4a_in_proactor_thread() -> dict[str, Any]:
            ensure_windows_utf8_and_proactor()
            loop = asyncio.WindowsProactorEventLoopPolicy().new_event_loop() if os.name == "nt" else asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                async def _coro() -> dict[str, Any]:
                    from crawl4ai import AsyncWebCrawler, BrowserConfig, CrawlerRunConfig

                    b_cfg = BrowserConfig(headless=True, verbose=False)
                    r_cfg = CrawlerRunConfig(page_timeout=9500, wait_until="domcontentloaded", verbose=False)
                    async with AsyncWebCrawler(config=b_cfg) as crawler:
                        res = await crawler.arun(url=safe_c4a_url, config=r_cfg)
                        md_obj = getattr(res, "markdown", "")
                        md = str(getattr(md_obj, "raw_markdown", md_obj) or "")[:4500]
                        title_str = str((getattr(res, "metadata", None) or {}).get("title") or "")[:200]
                        links_dict = getattr(res, "links", {}) or {}
                        ext_links = [
                            str(x.get("href") or "")
                            for x in (links_dict.get("external") or [])
                            if isinstance(x, dict) and x.get("href")
                        ]
                        return {"engine": "Crawl4AI AsyncWebCrawler (Playwright)", "title": title_str, "markdown": md, "external_links": ext_links[:30]}

                return loop.run_until_complete(asyncio.wait_for(_coro(), timeout=11.5))
            finally:
                try:
                    loop.close()
                except Exception:
                    pass

        ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            c4a_out = ex.submit(_run_c4a_in_proactor_thread).result(timeout=12.0)
        except Exception as exc:
            ex.shutdown(wait=False, cancel_futures=True)
            emit_log("crawl4ai", f"Using fast HTML-to-Markdown fallback ({type(exc).__name__})", "WARN")
            from bs4 import BeautifulSoup

            with httpx.Client(verify=True, timeout=6.5, follow_redirects=False) as cl:
                r = safe_sync_get(cl, safe_c4a_url)
                outs = extract_link_alternatif_urls(r.text, str(r.url), aggressive=True, max_links=25)
                soup = BeautifulSoup(r.text[:100000], "lxml")
                t_str = soup.title.get_text(" ", strip=True)[:200] if soup.title else ""
                for tg in soup(["script", "style", "noscript"]):
                    tg.decompose()
                md_txt = f"# {t_str}\n\n" + soup.get_text("\n", strip=True)[:4000]
                c4a_out = {"engine": "Fast HTTP Markdown Fallback", "title": t_str, "markdown": md_txt, "external_links": outs}
        else:
            ex.shutdown(wait=False, cancel_futures=True)

        lex = explain_page_signals(
            norm_primary.host,
            norm_primary.path,
            title=c4a_out.get("title", ""),
            body=c4a_out.get("markdown", ""),
            final_url=norm_primary.fetch_url,
            root_domain=norm_primary.root_domain,
        )
        c4a_out["lexicon_score"] = lex["page_score"]
        c4a_out["category"] = lex["category"]
        c4a_out["matched_signals"] = lex["matched_terms"][:10]

        for el in c4a_out["external_links"]:
            nu = canonicalize_url(unwrap_redirect_url(el))
            if nu and not is_allowlisted(nu.host, nu.root_domain, nu.path):
                ds = score_domain(nu.host, nu.path, nu.root_domain)
                discovered_candidates.append({
                    "raw_url": el,
                    "normalized": nu,
                    "source": "crawl4ai_outbound",
                    "category": "JUDOL",
                    "heuristic_score": max(30, ds.score),
                    "evidence_snippet": f"outbound_from={norm_primary.canonical_key}",
                })
        ins = db.upsert_candidates(discovered_candidates)[1] if (ingest_to_vault and discovered_candidates) else 0
        emit_log("crawl4ai", f"Extracted Markdown ({len(c4a_out['markdown'])} chars) & {len(c4a_out['external_links'])} external links", "INFO")
        return _finalize_tool_response(
            tool_id=tid,
            requested_tool_id=raw_tid,
            target=norm_primary.canonical_key,
            t0=t0,
            discovered_count=max(1, len(c4a_out["external_links"])),
            inserted_count=ins,
            discovered_targets=[norm_primary.canonical_key, *c4a_out["external_links"]],
            items=[c4a_out],
        )

    raise ValueError(f"Unsupported arsenal tool: {tool_id}")
