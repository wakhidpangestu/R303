"""R303 v2 Strategic Passive Goldmine Pivots (Bio-Link Hubs, Cloud/AMP Clones, Syndicate Clusters)."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import logging
import re
import time
from typing import Any
from urllib.parse import quote

import httpx
from bs4 import BeautifulSoup

from r303.config import settings
from r303.db import VaultDB
from r303.lexicon import (
    BIOLINK_HUB_DOMAINS,
    extract_link_alternatif_urls,
    is_allowlisted,
    is_biolink_hub_host,
    score_domain,
    score_page,
)
from r303.normalize import canonicalize_url, unwrap_redirect_url
from r303.ssrf import SSRFBlockedError, safe_async_get, safe_sync_get, validate_target_url

logger = logging.getLogger(__name__)

BIOLINK_TARGETS: tuple[str, ...] = (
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
)

CLOUD_AMP_SUFFIXES: tuple[str, ...] = (
    ".pages.dev",
    ".workers.dev",
    ".vercel.app",
    ".netlify.app",
    ".web.app",
    ".firebaseapp.com",
    ".github.io",
    ".gitlab.io",
    ".surge.sh",
    ".blogspot.com",
    ".wordpress.com",
    ".webflow.io",
    ".my.canva.site",
    ".canva.site",
    "sites.google.com",
)

JUDOL_HUB_TOKENS: tuple[str, ...] = (
    "slot",
    "gacor",
    "maxwin",
    "rtp",
    "togel",
    "toto",
    "zeus",
    "mahjong",
    "vip",
    "4d",
    "88",
    "77",
    "138",
    "168",
    "303",
    "777",
    "888",
    "sbobet",
    "login",
    "alternatif",
)

_BRAND_PREFIX_RE = re.compile(r"^\s*([A-Za-z0-9]{4,16})\s*(?:[:|\-‡•⭐🀄🔥⚡]|—)")
_GENERIC_BRAND_STOPWORDS: frozenset[str] = frozenset({
    "HTTPS",
    "HTTP",
    "HOME",
    "LOGIN",
    "DAFTAR",
    "SITUS",
    "LINK",
    "SLOT",
    "RESMI",
    "PORTAL",
    "HEYLINK",
    "LINKTREE",
    "WELCOME",
    "BERANDA",
    "INDEX",
})


def _is_cloud_amp_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return h == "sites.google.com" or any(h.endswith(suf) for suf in CLOUD_AMP_SUFFIXES if suf.startswith("."))


def _has_judol_token(text: str) -> bool:
    low = (text or "").lower()
    return any(tok in low for tok in JUDOL_HUB_TOKENS)


def _urlscan_headers() -> dict[str, str]:
    headers = {"User-Agent": "R303/2.0"}
    if settings.urlscan_api_key:
        headers["API-Key"] = settings.urlscan_api_key
    return headers


def _run_coro_sync(coro_factory: Any, *, timeout: float | None = None) -> Any:
    """Run an async coroutine safely whether or not an event loop is already running in this thread."""
    async def _runner() -> Any:
        coro = coro_factory()
        if timeout is not None:
            return await asyncio.wait_for(coro, timeout=timeout)
        return await coro

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_runner())

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(asyncio.run, _runner())
        return fut.result(timeout=(timeout + 2.0) if timeout is not None else None)


def _get_commoncrawl_cdx_apis(client: httpx.Client, max_indexes: int = 1) -> list[str]:
    apis: list[str] = []
    try:
        resp = safe_sync_get(client, "https://index.commoncrawl.org/collinfo.json", timeout=8.0)
        if resp.status_code == 200:
            colls = resp.json()
            if isinstance(colls, list):
                for item in colls[:max_indexes]:
                    api = item.get("cdx-api")
                    if api:
                        try:
                            apis.append(validate_target_url(str(api)))
                        except SSRFBlockedError:
                            continue
    except Exception as exc:
        logger.debug("CommonCrawl collinfo lookup skipped: %s", exc)
    return apis


def _extract_title_and_text_fast(html: str) -> tuple[str, str]:
    if not html:
        return "", ""
    try:
        soup = BeautifulSoup(html[:120000], "lxml")
    except Exception:
        soup = BeautifulSoup(html[:120000], "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    return title[:260], soup.get_text(" ", strip=True)[:15000]


async def _fetch_biolink_hubs_and_extract(hub_urls: list[str], max_hubs: int = 45) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Passively fetch live bio-link hub pages and extract all outbound mirrors + live judol hubs."""
    live_hubs: list[dict[str, Any]] = []
    outbound_candidates: list[dict[str, Any]] = []
    if not hub_urls:
        return live_hubs, outbound_candidates

    unique_hubs = list(dict.fromkeys(hub_urls))[:max_hubs]
    sem = asyncio.Semaphore(10)

    async with httpx.AsyncClient(
        timeout=8.5,
        follow_redirects=False,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
        },
    ) as aclient:

        async def _inspect_one(hub_url: str) -> None:
            async with sem:
                norm_hub = canonicalize_url(hub_url)
                if not norm_hub or is_allowlisted(norm_hub.host, norm_hub.root_domain, norm_hub.path):
                    return

                status_code: int | None = None
                final_u = norm_hub.fetch_url
                html = ""
                try:
                    resp = await safe_async_get(aclient, norm_hub.fetch_url)
                    status_code = resp.status_code
                    final_u = str(resp.url)
                    if 200 <= resp.status_code < 400:
                        html = resp.text or ""
                except SSRFBlockedError as exc:
                    logger.warning("SSRF blocked biolink hub fetch (%s): %s", norm_hub.fetch_url, exc)
                    return
                except Exception:
                    pass

                # Fallback to Scrapling Fetcher if blocked by basic TLS fingerprint
                if not html and status_code in (403, 503, None):
                    try:
                        safe_hub_url = validate_target_url(norm_hub.fetch_url)
                        from scrapling.fetchers import Fetcher

                        s_resp = await asyncio.to_thread(
                            Fetcher.get,
                            safe_hub_url,
                            stealthy_headers=True,
                            timeout=8,
                            follow_redirects=False,
                            retries=0,
                        )
                        status_code = getattr(s_resp, "status", status_code)
                        final_u = str(getattr(s_resp, "url", final_u) or final_u)
                        validate_target_url(final_u)
                        raw_body = getattr(s_resp, "html_content", None) or getattr(s_resp, "body", b"")
                        html = raw_body.decode("utf-8", errors="ignore") if isinstance(raw_body, bytes) else str(raw_body or "")
                    except SSRFBlockedError as exc:
                        logger.warning("SSRF blocked Scrapling biolink fetch (%s): %s", norm_hub.fetch_url, exc)
                        return
                    except Exception:
                        pass

                if not html or status_code is None or status_code >= 400:
                    return

                title, body_text = _extract_title_and_text_fast(html)
                pscore = score_page(
                    norm_hub.host,
                    norm_hub.path,
                    title=title,
                    body=body_text,
                    final_url=final_u,
                    root_domain=norm_hub.root_domain,
                )

                # Never extract outbound links from blocked/parked, SAFE, or non-biolink allowlisted pages
                # solely because URL/title contains a generic token like "88" or "slot".
                if pscore.blocked_or_parked or pscore.category == "SAFE":
                    return
                final_norm = canonicalize_url(final_u)
                if final_norm and not is_biolink_hub_host(final_norm.host, final_norm.root_domain):
                    if is_allowlisted(final_norm.host, final_norm.root_domain, final_norm.path):
                        return

                hub_is_judol = pscore.category in ("JUDOL", "DEFACEMENT_JUDOL") and pscore.score >= 28
                if not hub_is_judol:
                    return

                out_links = extract_link_alternatif_urls(html, final_u, aggressive=True, max_links=35)
                for raw_out in out_links:
                    unwrapped = unwrap_redirect_url(raw_out)
                    norm_out = canonicalize_url(unwrapped)
                    if not norm_out or is_allowlisted(norm_out.host, norm_out.root_domain, norm_out.path):
                        continue
                    if norm_out.canonical_key == norm_hub.canonical_key:
                        continue
                    d_out = score_domain(norm_out.host, norm_out.path, norm_out.root_domain)
                    outbound_candidates.append({
                        "raw_url": unwrapped,
                        "normalized": norm_out,
                        "source": "biolink_out",
                        "category": d_out.category if d_out.category in ("JUDOL", "DEFACEMENT_JUDOL", "PHISHING_ID") else "JUDOL",
                        "heuristic_score": max(42 if pscore.score >= 50 else 35, d_out.score),
                        "evidence_snippet": f"biolink_hub={norm_hub.canonical_key} | hub_title={title[:70]}",
                    })

                if pscore.score >= 30 and not pscore.blocked_or_parked and pscore.category != "SAFE":
                    live_hubs.append({
                        "raw_url": norm_hub.fetch_url,
                        "normalized": norm_hub,
                        "source": "biolink_hub",
                        "category": "JUDOL",
                        "heuristic_score": max(40, pscore.score),
                        "evidence_snippet": f"live_biolink_hub | out_links={len(out_links)} | title={title[:80]}",
                    })

        await asyncio.gather(*(_inspect_one(u) for u in unique_hubs))

    return live_hubs, outbound_candidates


def harvest_biolink_pivots(
    client: httpx.Client,
    db: VaultDB,
    limit: int = 120,
    cdx_apis: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Pivot A: Bio-Link & Link-Rotator Hub Extractor (biolink_hub + biolink_out)."""
    discovered_hub_urls: list[str] = []
    seen_hubs: set[str] = set()

    def _add_hub(raw_u: str, hint_title: str = "") -> None:
        norm = canonicalize_url(raw_u)
        if not norm or norm.canonical_key in seen_hubs:
            return
        if not is_biolink_hub_host(norm.host, norm.root_domain):
            return
        if is_allowlisted(norm.host, norm.root_domain, norm.path):
            return
        if _has_judol_token(f"{norm.canonical_key} {hint_title}"):
            seen_hubs.add(norm.canonical_key)
            discovered_hub_urls.append(norm.fetch_url)

    # Seed from any bio-link URLs already sitting in Vault
    for existing in db.query_urls(limit=300):
        if is_biolink_hub_host(existing["host"], existing["root_domain"]):
            _add_hub(existing["raw_url"], existing.get("title") or "")

    # 1. URLScan.io passive search on bio-link domains
    urlscan_queries = [
        'page.url:"heylink.me/" AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.title:Maxwin OR page.title:88 OR page.title:RTP OR page.title:4D)',
        'page.url:"heylink.me/" AND (page.title:777 OR page.title:138 OR page.title:168 OR page.title:303 OR page.title:VIP OR page.title:Alternatif OR page.title:Togel)',
        'domain:(linktr.ee OR mez.ink OR bio.site OR lynk.id) AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.title:88 OR page.title:RTP OR page.title:Login OR page.title:Maxwin)',
        'domain:(beacons.ai OR taplink.cc OR campsite.bio OR lit.link OR carrd.co) AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.title:88 OR page.title:RTP OR page.title:Maxwin)',
    ]
    headers = _urlscan_headers()
    for q in urlscan_queries:
        if len(discovered_hub_urls) >= 60:
            break
        try:
            resp = safe_sync_get(client, "https://urlscan.io/api/v1/search/", params={"q": q, "size": 50}, headers=headers, timeout=12.0)
            if resp.status_code == 200:
                for hit in resp.json().get("results", []):
                    page = hit.get("page") or {}
                    task = hit.get("task") or {}
                    title = str(page.get("title") or "")
                    for u in (page.get("url"), task.get("url")):
                        if u:
                            _add_hub(str(u), title)
        except Exception as exc:
            logger.debug("URLScan biolink query failed: %s", exc)
        time.sleep(0.35)

    # 2. Wayback CDX passive index on bio-link paths
    wb_patterns = [
        "heylink.me/*slot*",
        "heylink.me/*gacor*",
        "heylink.me/*toto*",
        "heylink.me/*88*",
        "linktr.ee/*slot*",
        "linktr.ee/*gacor*",
        "linktr.ee/*toto*",
        "mez.ink/*slot*",
        "bio.site/*slot*",
        "lynk.id/*slot*",
        "beacons.ai/*slot*",
    ]
    for pat in wb_patterns:
        if len(discovered_hub_urls) >= 75:
            break
        try:
            wb_url = (
                "https://web.archive.org/cdx/search/cdx"
                f"?url={quote(pat, safe='*/.')}&output=json&filter=statuscode:200&from=20250101&limit=25&collapse=urlkey"
            )
            resp = safe_sync_get(client, wb_url, timeout=7.0)
            if resp.status_code == 200:
                rows = resp.json()
                if isinstance(rows, list) and len(rows) > 1:
                    orig_idx = rows[0].index("original") if "original" in rows[0] else 2
                    for r in rows[1:]:
                        if len(r) > orig_idx:
                            _add_hub(str(r[orig_idx]))
        except Exception as exc:
            logger.debug("Wayback biolink CDX skipped (%s): %s", pat, exc)
        time.sleep(0.2)

    # 3. CommonCrawl CDX passive index
    for api in (cdx_apis or []):
        for pat in ("heylink.me/*slot*", "linktr.ee/*slot*", "mez.ink/*"):
            if len(discovered_hub_urls) >= 85:
                break
            try:
                resp = safe_sync_get(client, api, params={"url": pat, "output": "json", "limit": 25, "filter": "status:200"}, timeout=7.0)
                if resp.status_code == 200:
                    for line in resp.text.splitlines():
                        if not line.strip():
                            continue
                        rec = json.loads(line)
                        _add_hub(str(rec.get("url") or ""))
            except Exception:
                pass

    # Passively inspect live hubs and extract outbound syndicate mirrors
    live_hubs, outbound_mirrors = _run_coro_sync(
        lambda: _fetch_biolink_hubs_and_extract(discovered_hub_urls, max_hubs=45)
    )

    # Also keep unprobed high-signal hub candidates if we still have room
    probed_keys = {c["normalized"].canonical_key for c in live_hubs}
    fallback_hubs: list[dict[str, Any]] = []
    for raw_u in discovered_hub_urls[45:]:
        norm = canonicalize_url(raw_u)
        if not norm or norm.canonical_key in probed_keys:
            continue
        dscore = score_domain(norm.host, norm.path, norm.root_domain)
        if dscore.score >= 26:
            fallback_hubs.append({
                "raw_url": raw_u,
                "normalized": norm,
                "source": "biolink_hub",
                "category": "JUDOL",
                "heuristic_score": dscore.score,
                "evidence_snippet": f"passive_biolink_slug={','.join(dscore.matched_terms)}",
            })

    combined = [*outbound_mirrors, *live_hubs, *fallback_hubs]
    return combined[:limit]


def harvest_cloud_amp_pivots(
    client: httpx.Client,
    limit: int = 140,
    cdx_apis: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Pivot B: Serverless, Cloud-Pages & AMP Landing Clones Hunter (source='cloud_amp')."""
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    headers = _urlscan_headers()

    def _add_cloud_cand(raw_u: str, title: str = "", via: str = "urlscan") -> None:
        if len(candidates) >= limit or not raw_u:
            return
        norm = canonicalize_url(raw_u)
        if not norm or norm.canonical_key in seen:
            return
        if is_allowlisted(norm.host, norm.root_domain, norm.path):
            return
        dscore = score_domain(norm.host, norm.path, norm.root_domain)
        tscore = score_domain(norm.host, title, norm.root_domain) if title else dscore
        best = max(dscore.score, tscore.score)
        if _is_cloud_amp_host(norm.host):
            if best < 24 and not _has_judol_token(f"{norm.canonical_key} {title}"):
                return
            seen.add(norm.canonical_key)
            candidates.append({
                "raw_url": raw_u,
                "normalized": norm,
                "source": "cloud_amp",
                "category": "JUDOL",
                "heuristic_score": max(38, best),
                "evidence_snippet": f"{via}_cloud_amp | title={title[:90]}",
            })
        elif best >= 35 and (dscore.category == "JUDOL" or tscore.category == "JUDOL"):
            # Bonus judol mirror uncovered alongside cloud/AMP scan
            seen.add(norm.canonical_key)
            candidates.append({
                "raw_url": raw_u,
                "normalized": norm,
                "source": "cloud_amp",
                "category": "JUDOL",
                "heuristic_score": best,
                "evidence_snippet": f"{via}_amp_pair | title={title[:90]}",
            })

    # 1. URLScan.io targeted Cloud/AMP queries (verified 200 OK without leading wildcard)
    queries = [
        'domain:pages.dev AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"RTP Live" OR page.title:"Toto Slot")',
        'domain:pages.dev AND (page.title:"Slot88" OR page.title:"Togel" OR page.title:"Link Alternatif" OR page.title:"Depo 5K" OR page.title:"4D")',
        'domain:pages.dev AND (page.title:"Scatter Hitam" OR page.title:"Mahjong Ways" OR page.title:"Pragmatic Play" OR page.title:"Situs Toto")',
        'domain:(vercel.app OR netlify.app OR workers.dev) AND (page.title:Slot OR page.title:Gacor OR page.title:Maxwin OR page.title:Toto OR page.title:RTP OR page.title:Togel)',
        'domain:(web.app OR firebaseapp.com OR github.io OR gitlab.io OR surge.sh) AND (page.title:Slot OR page.title:Gacor OR page.title:Maxwin OR page.title:Toto OR page.title:RTP)',
        'domain:(webflow.io OR blogspot.com OR wordpress.com OR canva.site OR sites.google.com) AND (page.title:"Slot Gacor" OR page.title:Maxwin OR page.title:"RTP Live" OR page.title:"Toto" OR page.title:"Link Alternatif")',
    ]
    for q in queries:
        if len(candidates) >= limit:
            break
        try:
            resp = safe_sync_get(client, "https://urlscan.io/api/v1/search/", params={"q": q, "size": 60}, headers=headers, timeout=12.0)
            if resp.status_code == 200:
                for hit in resp.json().get("results", []):
                    page = hit.get("page") or {}
                    task = hit.get("task") or {}
                    title = str(page.get("title") or "")
                    for u in (page.get("url"), task.get("url")):
                        if u:
                            _add_cloud_cand(str(u), title, via="urlscan")
        except Exception as exc:
            logger.debug("URLScan cloud_amp query failed: %s", exc)
        time.sleep(0.35)

    # 2. crt.sh CT log search for cloud subdomains with Indonesian judol keywords
    crt_patterns = [
        "%slotgacor%.pages.dev",
        "%maxwin%.pages.dev",
        "%toto%.pages.dev",
        "%slot%.vercel.app",
        "%slot%.netlify.app",
        "%gacor%.web.app",
    ]
    for pat in crt_patterns:
        if len(candidates) >= limit:
            break
        try:
            resp = safe_sync_get(client, "https://crt.sh/", params={"q": pat, "output": "json"}, timeout=9.0)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, list):
                    for row in data[:40]:
                        for raw_name in str(row.get("name_value") or "").splitlines():
                            cleaned = raw_name.strip().lstrip("*.")
                            _add_cloud_cand(cleaned, via="crtsh")
        except Exception as exc:
            logger.debug("crt.sh cloud_amp query skipped (%s): %s", pat, exc)
        time.sleep(0.35)

    # 3. Wayback & CommonCrawl CDX for sites.google.com / blogspot / pages.dev
    wb_cloud_patterns = [
        "sites.google.com/view/*slot*",
        "sites.google.com/view/*gacor*",
        "sites.google.com/view/*toto*",
        "*.pages.dev/*slot*",
        "*.vercel.app/*slot*",
    ]
    for pat in wb_cloud_patterns:
        if len(candidates) >= limit:
            break
        try:
            wb_url = (
                "https://web.archive.org/cdx/search/cdx"
                f"?url={quote(pat, safe='*/.')}&output=json&filter=statuscode:200&from=20250101&limit=25&collapse=urlkey"
            )
            resp = safe_sync_get(client, wb_url, timeout=7.0)
            if resp.status_code == 200:
                rows = resp.json()
                if isinstance(rows, list) and len(rows) > 1:
                    orig_idx = rows[0].index("original") if "original" in rows[0] else 2
                    for r in rows[1:]:
                        if len(r) > orig_idx:
                            _add_cloud_cand(str(r[orig_idx]), via="wayback")
        except Exception:
            pass

    for api in (cdx_apis or []):
        if len(candidates) >= limit:
            break
        try:
            resp = safe_sync_get(
                client,
                api,
                params={"url": "sites.google.com/view/*slot*", "output": "json", "limit": 25, "filter": "status:200"},
                timeout=7.0,
            )
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    if line.strip():
                        rec = json.loads(line)
                        _add_cloud_cand(str(rec.get("url") or ""), via="commoncrawl")
        except Exception:
            pass

    return candidates[:limit]


def harvest_cluster_pivots(client: httpx.Client, db: VaultDB, limit: int = 100) -> list[dict[str, Any]]:
    """Pivot C: White-Label Engine & Syndicate Brand / Favicon Cluster Pivot (source='cluster_pivot')."""
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()
    headers = _urlscan_headers()

    # Collect verified JUDOL entries from Vault to extract syndicate brand tokens & favicon clusters
    verified_rows = db.query_urls(status="VERIFIED", category="JUDOL", limit=80)
    submitted_rows = db.query_urls(status="SUBMITTED", category="JUDOL", limit=40)
    seed_rows = [*verified_rows, *submitted_rows]

    existing_keys = {r["canonical_key"] for r in seed_rows}
    brand_tokens: list[str] = []
    favicon_clusters: set[str] = set()

    for r in seed_rows:
        fav = str(r.get("favicon_hash") or "").strip()
        if fav and fav not in ("0", "None", "null"):
            favicon_clusters.add(fav)
        title = str(r.get("title") or "")
        m = _BRAND_PREFIX_RE.match(title)
        if m:
            tok = m.group(1).upper()
            if tok not in _GENERIC_BRAND_STOPWORDS and tok not in brand_tokens and len(tok) >= 4:
                brand_tokens.append(tok)

    # Build syndicate brand cluster queries + Indonesian white-label engine fingerprint queries
    queries: list[tuple[str, str]] = []
    for idx in range(0, min(len(brand_tokens), 18), 6):
        chunk = brand_tokens[idx : idx + 6]
        or_clause = " OR ".join(f'page.title:"{b}"' for b in chunk)
        queries.append((f"({or_clause}) AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.title:Login OR page.title:4D OR page.title:Maxwin)", f"brand_cluster={','.join(chunk[:3])}"))

    # White-label gambling engine DOM/URL/title fingerprints (Nexus Engine, Pay4D, IDNPlay, MPO, Infini88, UG)
    queries.extend([
        (
            '(page.title:"PAY4D" OR page.title:"NEXUS ENGINE" OR page.title:"INFINI88" OR page.title:"IDNPOKER" OR page.title:"IDNSLOT" OR page.title:"MPOSLOT") AND (page.title:Slot OR page.title:Toto OR page.title:Gacor OR page.title:Login)',
            "whitelabel_engine_title",
        ),
        (
            '(page.url:"/desktop/home" OR page.url:"/mobile/register" OR page.url:"/m/index.php") AND (page.title:"Slot Gacor" OR page.title:"Toto" OR page.title:"Link Alternatif" OR page.title:"Maxwin")',
            "nexus_pay4d_path",
        ),
        (
            'page.country:ID AND (page.title:"Slot Gacor" OR page.title:"Link Alternatif Resmi" OR page.title:"RTP Live" OR page.title:"Deposit QRIS" OR page.title:"Situs Toto")',
            "country_id_cluster",
        ),
        (
            '(page.title:"Link Alternatif Resmi" OR page.title:"Daftar & Login") AND (page.title:Slot OR page.title:Toto OR page.title:88 OR page.title:4D OR page.title:777)',
            "link_alt_portal_cluster",
        ),
    ])

    for q, tag in queries:
        if len(candidates) >= limit:
            break
        try:
            resp = safe_sync_get(client, "https://urlscan.io/api/v1/search/", params={"q": q, "size": 50}, headers=headers, timeout=12.0)
            if resp.status_code != 200:
                continue
            for hit in resp.json().get("results", []):
                page = hit.get("page") or {}
                task = hit.get("task") or {}
                title = str(page.get("title") or "")
                for raw_u in (page.get("url"), task.get("url")):
                    if not raw_u or len(candidates) >= limit:
                        continue
                    norm = canonicalize_url(str(raw_u))
                    if not norm or norm.canonical_key in seen or norm.canonical_key in existing_keys:
                        continue
                    if is_allowlisted(norm.host, norm.root_domain, norm.path):
                        continue
                    dscore = score_domain(norm.host, norm.path, norm.root_domain)
                    tscore = score_domain(norm.host, title, norm.root_domain)
                    best = max(dscore.score, tscore.score)
                    if best < 24 and not _has_judol_token(f"{norm.canonical_key} {title}"):
                        continue
                    seen.add(norm.canonical_key)
                    fav_note = f", fav_seeds={len(favicon_clusters)}" if favicon_clusters else ""
                    candidates.append({
                        "raw_url": str(raw_u),
                        "normalized": norm,
                        "source": "cluster_pivot",
                        "category": "DEFACEMENT_JUDOL" if norm.is_gov_edu else "JUDOL",
                        "heuristic_score": max(38, best),
                        "evidence_snippet": f"{tag}{fav_note} | title={title[:85]}",
                    })
        except Exception as exc:
            logger.debug("Cluster pivot query failed (%s): %s", tag, exc)
        time.sleep(0.35)

    return candidates[:limit]


def run_goldmine_pivots(
    db: VaultDB,
    limit: int = 300,
    *,
    fast_mode: bool = False,
    ingest: bool = True,
) -> dict[str, Any]:
    """Execute Strategic Passive Goldmine Pivots (BioLink + Cloud/AMP + Clusters), with concurrent fast_mode (< 12s) for Arsenal UI."""
    import concurrent.futures

    run_id = db.start_run("goldmine_pivots", notes=f"limit={limit}, fast={fast_mode}")

    if fast_mode:
        # Fast bounded concurrent passive sweep (< 12s guaranteed)
        headers = _urlscan_headers()
        fast_queries = [
            ("biolink_hub", 'page.url:"heylink.me/" AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.title:Maxwin OR page.title:88)'),
            ("biolink_hub", 'domain:(linktr.ee OR mez.ink OR bio.site OR lynk.id) AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.title:Maxwin)'),
            ("cloud_amp", 'domain:pages.dev AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"RTP Live" OR page.title:"Situs Toto")'),
            ("cloud_amp", 'domain:(vercel.app OR netlify.app OR workers.dev OR web.app) AND (page.title:Slot OR page.title:Gacor OR page.title:Maxwin OR page.title:Toto)'),
            ("cluster_pivot", 'page.country:ID AND (page.title:"Slot Gacor" OR page.title:"Link Alternatif Resmi" OR page.title:"Deposit QRIS" OR page.title:"Situs Toto")'),
            ("cluster_pivot", '(page.title:"PAY4D" OR page.title:"NEXUS ENGINE" OR page.title:"INFINI88" OR page.title:"IDNSLOT") AND (page.title:Slot OR page.title:Toto OR page.title:Gacor)'),
        ]

        def _fetch_q(src_tag: str, q_str: str) -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            try:
                with httpx.Client(timeout=5.5, follow_redirects=False, headers=headers) as cl:
                    r = safe_sync_get(cl, "https://urlscan.io/api/v1/search/", params={"q": q_str, "size": 40})
                    if r.status_code == 200:
                        for hit in r.json().get("results", []):
                            page = hit.get("page") or {}
                            task = hit.get("task") or {}
                            title = str(page.get("title") or "")
                            for raw_u in (page.get("url"), task.get("url")):
                                if not raw_u:
                                    continue
                                norm = canonicalize_url(str(raw_u))
                                if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
                                    continue
                                dscore = score_domain(norm.host, norm.path, norm.root_domain)
                                tscore = score_domain(norm.host, title, norm.root_domain) if title else dscore
                                best = max(dscore.score, tscore.score)
                                if best < 24 and not _has_judol_token(f"{norm.canonical_key} {title}"):
                                    continue
                                out.append({
                                    "raw_url": str(raw_u),
                                    "normalized": norm,
                                    "source": src_tag,
                                    "category": "DEFACEMENT_JUDOL" if norm.is_gov_edu else "JUDOL",
                                    "heuristic_score": max(38, best),
                                    "evidence_snippet": f"{src_tag} | title={title[:85]}",
                                })
            except Exception as exc:
                logger.debug("Fast goldmine query skipped (%s): %s", src_tag, exc)
            return out

        gathered: list[dict[str, Any]] = []
        seen_fast: set[str] = set()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=6)
        try:
            futs = [pool.submit(_fetch_q, st, qs) for st, qs in fast_queries]
            done, _ = concurrent.futures.wait(futs, timeout=6.5)
            for f in done:
                try:
                    for item in f.result():
                        ck = item["normalized"].canonical_key
                        if ck not in seen_fast:
                            seen_fast.add(ck)
                            gathered.append(item)
                except Exception:
                    pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        # Quick async unwrap of up to 8 live biolink hubs within 4.0s budget
        hub_urls = [c["normalized"].fetch_url for c in gathered if c["source"] == "biolink_hub"][:8]
        biolink_out_cands: list[dict[str, Any]] = []
        if hub_urls:
            try:
                _, biolink_out_cands = _run_coro_sync(
                    lambda: _fetch_biolink_hubs_and_extract(hub_urls, max_hubs=8),
                    timeout=4.2,
                )
            except Exception as exc:
                logger.warning("Fast biolink hub unwrap failed: %s", exc)
                biolink_out_cands = []

        all_fast = [*biolink_out_cands, *gathered][:limit]
        valid_count, inserted_count = db.upsert_candidates(all_fast) if ingest else (len(all_fast), 0)
        biolink_out_cnt = sum(1 for c in all_fast if c.get("source") == "biolink_out")
        biolink_hub_cnt = sum(1 for c in all_fast if c.get("source") == "biolink_hub")
        cloud_cnt = sum(1 for c in all_fast if c.get("source") == "cloud_amp")
        cluster_cnt = sum(1 for c in all_fast if c.get("source") == "cluster_pivot")
        notes = f"fast_mode: biolink_out={biolink_out_cnt}, biolink_hub={biolink_hub_cnt}, cloud_amp={cloud_cnt}, cluster={cluster_cnt}"
        db.finish_run(run_id, valid_count, inserted_count, notes=notes)
        return {
            "found": valid_count,
            "inserted": inserted_count,
            "biolink_out": biolink_out_cnt,
            "biolink_hub": biolink_hub_cnt,
            "cloud_amp": cloud_cnt,
            "cluster_pivot": cluster_cnt,
            "sample_targets": [c["normalized"].canonical_key for c in all_fast[:35]],
        }

    biolink_cap = max(30, int(limit * 0.40))
    cloud_cap = max(40, int(limit * 0.38))
    cluster_cap = max(25, limit - biolink_cap - cloud_cap + 30)

    with httpx.Client(timeout=12.0, follow_redirects=False, headers={"User-Agent": "R303/3.1"}) as client:
        cdx_apis = _get_commoncrawl_cdx_apis(client, max_indexes=1)
        biolink_cands = harvest_biolink_pivots(client, db, limit=biolink_cap, cdx_apis=cdx_apis)
        cloud_cands = harvest_cloud_amp_pivots(client, limit=cloud_cap, cdx_apis=cdx_apis)
        cluster_cands = harvest_cluster_pivots(client, db, limit=cluster_cap)

    all_candidates = [*biolink_cands, *cloud_cands, *cluster_cands]
    valid_count, inserted_count = db.upsert_candidates(all_candidates[:limit]) if ingest else (len(all_candidates[:limit]), 0)

    biolink_out_cnt = sum(1 for c in biolink_cands if c.get("source") == "biolink_out")
    biolink_hub_cnt = sum(1 for c in biolink_cands if c.get("source") == "biolink_hub")
    notes = (
        f"biolink_out={biolink_out_cnt}, biolink_hub={biolink_hub_cnt}, "
        f"cloud_amp={len(cloud_cands)}, cluster={len(cluster_cands)}"
    )
    db.finish_run(run_id, valid_count, inserted_count, notes=notes)
    return {
        "found": valid_count,
        "inserted": inserted_count,
        "biolink_out": biolink_out_cnt,
        "biolink_hub": biolink_hub_cnt,
        "cloud_amp": len(cloud_cands),
        "cluster_pivot": len(cluster_cands),
        "sample_targets": [c["normalized"].canonical_key for c in all_candidates[:35]],
    }
