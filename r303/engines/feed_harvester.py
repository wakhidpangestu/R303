"""Engine 3 (v3.1): Public Passive Feeds & CT Wildcard Batch Harvester with Fast Concurrent Mode & Instant Stop."""

from __future__ import annotations

import concurrent.futures
import logging
import threading
import time
from typing import Any
from urllib.parse import urljoin

import httpx

from r303.config import settings
from r303.db import VaultDB
from r303.lexicon import is_allowlisted, score_domain
from r303.normalize import canonicalize_url
from r303.ssrf import SSRFBlockedError, safe_sync_get, validate_target_url

logger = logging.getLogger(__name__)

OPENPHISH_FEED = "https://openphish.com/feed.txt"
URLHAUS_FEED = "https://urlhaus.abuse.ch/downloads/text_online/"
PHISHING_DB_FEED = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"

ID_FEED_KEYWORDS = (
    "slot", "gacor", "togel", "toto", "maxwin", "rtplive", "zeus", "mahjong",
    "bri", "bca", "mandiri", "bni", "dana", "ovo", "gopay", "bpjs", "etilang", "bansos",
    "pinjol", "pinjaman", "danakilat", "caircepat", "kreditcepat", "uanginstan", "modalkilat", "tunaicepat",
)

URLSCAN_QUERIES = (
    'page.title:"slot gacor" OR page.title:"maxwin" OR page.title:"rtp live"',
    'page.title:"situs toto" OR page.title:"togel online" OR page.title:"link alternatif resmi" OR page.title:"bandar togel"',
    'page.title:"deposit qris" OR page.title:"depo 5k" OR page.title:"scatter hitam" OR page.title:"mahjong ways"',
    'page.title:"brimo" OR page.title:"dana kaget" OR page.title:"klikbca" OR page.title:"livin mandiri" OR page.title:"e-tilang"',
    'page.title:"pinjaman online" OR page.title:"pinjol" OR page.title:"dana kilat" OR page.title:"cair cepat" OR page.title:"tanpa bi checking"',
)


def _parse_urlscan_hits(results_json: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for hit in results_json:
        page = hit.get("page") or {}
        task = hit.get("task") or {}
        title = str(page.get("title") or "")
        for raw_url in (page.get("url"), task.get("url")):
            if not raw_url or len(out) >= limit:
                continue
            norm = canonicalize_url(str(raw_url))
            if not norm or norm.canonical_key in seen:
                continue
            if is_allowlisted(norm.host, norm.root_domain, norm.path):
                continue
            dscore = score_domain(norm.host, norm.path, norm.root_domain)
            title_score = score_domain(norm.host, title, norm.root_domain)
            best_score = max(dscore.score, title_score.score)
            category = dscore.category if dscore.score >= title_score.score else title_score.category
            if best_score < 20 or category in ("SAFE", "UNKNOWN"):
                continue
            seen.add(norm.canonical_key)
            out.append({
                "raw_url": str(raw_url),
                "normalized": norm,
                "source": "urlscan_feed",
                "category": category,
                "heuristic_score": best_score,
                "evidence_snippet": f"urlscan_title={title[:100]}",
            })
    return out


def _harvest_urlscan(
    client: httpx.Client,
    limit: int,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    headers: dict[str, str] = {"User-Agent": "R303/3.1"}
    if settings.urlscan_api_key:
        headers["API-Key"] = settings.urlscan_api_key

    for q in URLSCAN_QUERIES:
        if len(items) >= limit or (stop_event and stop_event.is_set()):
            break
        try:
            resp = safe_sync_get(
                client,
                "https://urlscan.io/api/v1/search/",
                params={"q": q, "size": min(80, max(40, limit))},
                headers=headers,
                timeout=8.0,
            )
            if resp.status_code == 200:
                for cand in _parse_urlscan_hits(resp.json().get("results", []), limit):
                    ck = cand["normalized"].canonical_key
                    if ck not in seen:
                        seen.add(ck)
                        items.append(cand)
                        if len(items) >= limit:
                            break
        except Exception as exc:
            logger.warning("URLScan feed query failed: %s", exc)
        time.sleep(0.2)
    return items


def _harvest_crtsh(
    client: httpx.Client,
    limit: int,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    patterns = [
        "%slotgacor%",
        "%gacor88%",
        "%maxwin%",
        "%togel%",
        "%rtplive%",
        "%danakaget%",
        "%pinjol%",
        "%danakilat%",
        "%pinjamanonline%",
        "%caircepat%",
        "%brimo%",
    ]
    for pat in patterns:
        if len(items) >= limit or (stop_event and stop_event.is_set()):
            break
        try:
            resp = safe_sync_get(client, "https://crt.sh/", params={"q": pat, "output": "json"}, timeout=6.5)
            if resp.status_code != 200:
                continue
            data = resp.json()
            if not isinstance(data, list):
                continue
            for row in data[:50]:
                names = str(row.get("name_value") or "").splitlines()
                for raw_name in names:
                    cleaned = raw_name.strip().lstrip("*.")
                    norm = canonicalize_url(cleaned)
                    if not norm or norm.canonical_key in seen or is_allowlisted(norm.host, norm.root_domain, norm.path):
                        continue
                    dscore = score_domain(norm.host, norm.path, norm.root_domain)
                    if dscore.score < 25 or dscore.category in ("SAFE", "UNKNOWN"):
                        continue
                    seen.add(norm.canonical_key)
                    items.append({
                        "raw_url": cleaned,
                        "normalized": norm,
                        "source": "crtsh_batch",
                        "category": dscore.category,
                        "heuristic_score": dscore.score,
                        "evidence_snippet": f"ct_terms={','.join(dscore.matched_terms)}",
                    })
                    if len(items) >= limit:
                        break
        except Exception as exc:
            logger.debug("crt.sh batch query skipped (%s): %s", pat, exc)
    return items


def _harvest_threat_feeds(
    client: httpx.Client,
    limit: int,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    feeds = [
        ("openphish", OPENPHISH_FEED, 3500),
        ("urlhaus", URLHAUS_FEED, 3500),
        ("phishing_db", PHISHING_DB_FEED, 4500),
    ]
    for source_name, url, max_lines in feeds:
        if len(items) >= limit or (stop_event and stop_event.is_set()):
            break
        try:
            current_url = validate_target_url(url)
            for _hop in range(5):
                with client.stream("GET", current_url, timeout=7.5, follow_redirects=False) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            break
                        current_url = validate_target_url(urljoin(str(resp.url), loc.strip()))
                        continue
                    if resp.status_code != 200:
                        break
                    line_count = 0
                    for line in resp.iter_lines():
                        if stop_event and stop_event.is_set():
                            break
                        line_count += 1
                        if line_count > max_lines or len(items) >= limit:
                            break
                        raw = line.strip()
                        if not raw or raw.startswith("#"):
                            continue
                        low = raw.lower()
                        if not (".id/" in low or low.endswith(".id") or any(kw in low for kw in ID_FEED_KEYWORDS)):
                            continue
                        norm = canonicalize_url(raw)
                        if not norm or norm.canonical_key in seen or is_allowlisted(norm.host, norm.root_domain, norm.path):
                            continue
                        dscore = score_domain(norm.host, norm.path, norm.root_domain)
                        if dscore.score < 25 or dscore.category in ("SAFE", "UNKNOWN"):
                            continue
                        seen.add(norm.canonical_key)
                        items.append({
                            "raw_url": raw,
                            "normalized": norm,
                            "source": source_name,
                            "category": dscore.category,
                            "heuristic_score": dscore.score,
                            "evidence_snippet": f"feed_terms={','.join(dscore.matched_terms)}",
                        })
                    break
        except SSRFBlockedError as exc:
            logger.warning("Threat feed %s blocked by SSRF guard: %s", source_name, exc)
        except Exception as exc:
            logger.warning("Threat feed %s failed: %s", source_name, exc)
    return items


def run_feed_harvester(
    db: VaultDB,
    limit: int = 150,
    *,
    fast_mode: bool = False,
    stop_event: threading.Event | None = None,
) -> dict[str, int]:
    """Harvest Indonesian illegal web candidates from URLScan, crt.sh, and threat feeds (<6s in fast_mode)."""
    if stop_event and stop_event.is_set():
        return {"found": 0, "inserted": 0}

    run_id = db.start_run("feed_harvester", notes=f"limit={limit}, fast={fast_mode}")
    candidates: list[dict[str, Any]] = []

    if fast_mode:
        headers: dict[str, str] = {"User-Agent": "R303/3.1"}
        if settings.urlscan_api_key:
            headers["API-Key"] = settings.urlscan_api_key

        def _one_urlscan(q_str: str) -> list[dict[str, Any]]:
            if stop_event and stop_event.is_set():
                return []
            try:
                with httpx.Client(timeout=4.8, follow_redirects=False, headers=headers) as cl:
                    r = safe_sync_get(cl, "https://urlscan.io/api/v1/search/", params={"q": q_str, "size": 45})
                    if r.status_code == 200:
                        return _parse_urlscan_hits(r.json().get("results", []), limit)
            except Exception:
                pass
            return []

        def _one_crtsh(pat: str) -> list[dict[str, Any]]:
            if stop_event and stop_event.is_set():
                return []
            out: list[dict[str, Any]] = []
            try:
                with httpx.Client(timeout=4.5, follow_redirects=False, headers={"User-Agent": "R303/3.1"}) as cl:
                    r = safe_sync_get(cl, "https://crt.sh/", params={"q": pat, "output": "json"})
                    if r.status_code == 200 and isinstance(r.json(), list):
                        for row in r.json()[:40]:
                            for raw_name in str(row.get("name_value") or "").splitlines():
                                cleaned = raw_name.strip().lstrip("*.")
                                norm = canonicalize_url(cleaned)
                                if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
                                    continue
                                dscore = score_domain(norm.host, norm.path, norm.root_domain)
                                if dscore.score >= 25 and dscore.category not in ("SAFE", "UNKNOWN"):
                                    out.append({
                                        "raw_url": cleaned,
                                        "normalized": norm,
                                        "source": "crtsh_batch",
                                        "category": dscore.category,
                                        "heuristic_score": dscore.score,
                                        "evidence_snippet": f"ct_terms={','.join(dscore.matched_terms)}",
                                    })
            except Exception:
                pass
            return out

        seen_fast: set[str] = set()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=6)
        try:
            futs = [pool.submit(_one_urlscan, q) for q in URLSCAN_QUERIES[:3]]
            futs.extend(pool.submit(_one_crtsh, p) for p in ("%slotgacor%", "%maxwin%", "%rtplive%"))
            done, _ = concurrent.futures.wait(futs, timeout=5.5)
            for f in done:
                try:
                    for item in f.result():
                        ck = item["normalized"].canonical_key
                        if ck not in seen_fast:
                            seen_fast.add(ck)
                            candidates.append(item)
                except Exception:
                    pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        if stop_event and stop_event.is_set():
            db.finish_run(run_id, 0, 0, notes="cancelled")
            return {"found": 0, "inserted": 0}

        valid_count, inserted_count = db.upsert_candidates(candidates[:limit])
        db.finish_run(run_id, valid_count, inserted_count, notes=f"fast_mode raw_hits={len(candidates)}")
        return {"found": valid_count, "inserted": inserted_count}

    with httpx.Client(timeout=10.0, follow_redirects=False, headers={"User-Agent": "R303/3.1"}) as client:
        urlscan_cap = max(30, int(limit * 0.65))
        candidates.extend(_harvest_urlscan(client, urlscan_cap, stop_event=stop_event))
        if len(candidates) < limit and not (stop_event and stop_event.is_set()):
            crt_cap = max(15, int((limit - len(candidates)) * 0.6))
            candidates.extend(_harvest_crtsh(client, crt_cap, stop_event=stop_event))
        if len(candidates) < limit and not (stop_event and stop_event.is_set()):
            candidates.extend(_harvest_threat_feeds(client, limit - len(candidates), stop_event=stop_event))

    if stop_event and stop_event.is_set():
        db.finish_run(run_id, 0, 0, notes="cancelled")
        return {"found": 0, "inserted": 0}

    valid_count, inserted_count = db.upsert_candidates(candidates[:limit])
    db.finish_run(run_id, valid_count, inserted_count, notes=f"raw_hits={len(candidates)}")
    return {"found": valid_count, "inserted": inserted_count}
