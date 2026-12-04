"""Engine 2 (v3.1): Expanded .ac.id / .go.id / .sch.id / .desa.id / .or.id / .ponpes.id / .mil.id / .id Defacement Sweep."""

from __future__ import annotations

import concurrent.futures
import json
import logging
import threading
import time
from typing import Any
from urllib.parse import quote

import httpx

from r303.config import settings
from r303.db import VaultDB
from r303.lexicon import is_allowlisted, score_domain
from r303.normalize import ID_DEFACEMENT_SUFFIXES, canonicalize_url, is_id_domain_host

logger = logging.getLogger(__name__)

GOV_EDU_TLDS = ID_DEFACEMENT_SUFFIXES
JUDOL_KEYWORDS = ("slot", "gacor", "togel", "maxwin", "rtp", "thai", "mahjong", "zeus", "pkv", "sbobet", "toto")


def _accept_defacement_candidate(raw_url: str, source: str, extra_hint: str = "") -> dict[str, Any] | None:
    norm = canonicalize_url(raw_url)
    if not norm or not is_id_domain_host(norm.host) or not norm.path:
        return None
    if is_allowlisted(norm.host, norm.root_domain, norm.path):
        return None

    dscore = score_domain(norm.host, norm.path, norm.root_domain)
    tscore = score_domain(norm.host, f"{norm.path} {extra_hint}", norm.root_domain) if extra_hint else dscore
    best_score = max(dscore.score, tscore.score)
    best_cat = dscore.category if dscore.score >= tscore.score else tscore.category
    if best_score < 25 or best_cat == "SAFE":
        return None

    host_only_score = score_domain(norm.host, "", norm.root_domain).score
    category = "DEFACEMENT_JUDOL" if (norm.is_gov_edu or host_only_score == 0) else "JUDOL"

    terms = list(dict.fromkeys([*dscore.matched_terms, *tscore.matched_terms]))
    snippet = f"slug_terms={','.join(terms[:6])}"
    if extra_hint:
        snippet = f"{snippet} | {extra_hint[:100]}"
    return {
        "raw_url": raw_url,
        "normalized": norm,
        "source": source,
        "category": category,
        "heuristic_score": best_score,
        "evidence_snippet": snippet,
    }


def _query_urlscan_gov_edu(
    client: httpx.Client,
    limit: int,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    headers: dict[str, str] = {"User-Agent": "R303/3.1"}
    if settings.urlscan_api_key:
        headers["API-Key"] = settings.urlscan_api_key

    queries = [
        'page.status:200 AND page.country:ID AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"Situs Toto" OR page.title:"Bandar Togel" OR page.title:"RTP Live")',
        'sch.id AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"Toto" OR page.title:"Slot")',
        'ac.id AND (page.url:slot OR page.url:gacor OR page.url:maxwin OR page.url:togel)',
        'go.id AND (page.url:slot OR page.url:gacor OR page.url:maxwin OR page.url:togel)',
        'desa.id AND (page.title:Slot OR page.title:Gacor OR page.title:Toto OR page.url:slot)',
        'or.id AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"Toto" OR page.url:slot)',
        'co.id AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"Togel" OR page.url:slot)',
    ]
    for q in queries:
        if len(results) >= limit or (stop_event and stop_event.is_set()):
            break
        try:
            resp = client.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": q, "size": min(80, max(40, limit))},
                headers=headers,
                timeout=8.0,
            )
            if resp.status_code != 200:
                continue
            for hit in resp.json().get("results", []):
                page = hit.get("page") or {}
                task = hit.get("task") or {}
                title = str(page.get("title") or "")
                for raw_u in (task.get("url"), page.get("url")):
                    if not raw_u:
                        continue
                    cand = _accept_defacement_candidate(str(raw_u), "urlscan_gov_edu", title)
                    if cand and cand["normalized"].canonical_key not in seen:
                        seen.add(cand["normalized"].canonical_key)
                        results.append(cand)
                        if len(results) >= limit:
                            break
                if len(results) >= limit:
                    break
        except Exception as exc:
            logger.warning("URLScan gov/edu search failed: %s", exc)
        time.sleep(0.2)
    return results


def _query_commoncrawl_gov_edu(
    client: httpx.Client,
    limit: int,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    cdx_apis: list[str] = []
    try:
        coll_resp = client.get("https://index.commoncrawl.org/collinfo.json", timeout=5.5)
        if coll_resp.status_code == 200:
            colls = coll_resp.json()
            if isinstance(colls, list):
                cdx_apis = [str(c["cdx-api"]) for c in colls[:1] if c.get("cdx-api")]
    except Exception as exc:
        logger.warning("CommonCrawl collinfo lookup failed: %s", exc)

    if not cdx_apis:
        return results

    patterns = [
        "*.ac.id/*slot*",
        "*.go.id/*slot*",
        "*.sch.id/*slot*",
        "*.desa.id/*slot*",
        "*.or.id/*slot*",
        "*.co.id/*slot-gacor*",
    ]
    cdx_api = cdx_apis[0]
    for pat in patterns:
        if len(results) >= limit or (stop_event and stop_event.is_set()):
            break
        try:
            resp = client.get(
                cdx_api,
                params={"url": pat, "output": "json", "limit": 30, "filter": "status:200"},
                timeout=6.0,
            )
            if resp.status_code != 200:
                continue
            for line in resp.text.splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                cand = _accept_defacement_candidate(str(rec.get("url") or ""), "commoncrawl_cdx")
                if cand and cand["normalized"].canonical_key not in seen:
                    seen.add(cand["normalized"].canonical_key)
                    results.append(cand)
                    if len(results) >= limit:
                        break
        except Exception as exc:
            logger.debug("CommonCrawl CDX query skipped (%s): %s", pat, exc)
    return results


def _query_wayback_gov_edu(
    client: httpx.Client,
    limit: int,
    stop_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen: set[str] = set()
    patterns = [
        "*.ac.id/*slot*",
        "*.ac.id/*gacor*",
        "*.go.id/*slot*",
        "*.go.id/*gacor*",
        "*.sch.id/*slot*",
        "*.desa.id/*slot*",
        "*.or.id/*slot*",
        "*.ponpes.id/*slot*",
        "*.co.id/*slot-gacor*",
        "*.web.id/*slot*",
    ]
    for pat in patterns:
        if len(results) >= limit or (stop_event and stop_event.is_set()):
            break
        try:
            url = (
                "https://web.archive.org/cdx/search/cdx"
                f"?url={quote(pat, safe='*/.')}&output=json&filter=statuscode:200&from=20250101&limit=30&collapse=urlkey"
            )
            resp = client.get(url, timeout=5.5)
            if resp.status_code != 200:
                continue
            rows = resp.json()
            if not isinstance(rows, list) or len(rows) <= 1:
                continue
            header = rows[0]
            orig_idx = header.index("original") if "original" in header else 2
            for row in rows[1:]:
                if len(row) <= orig_idx:
                    continue
                cand = _accept_defacement_candidate(str(row[orig_idx]), "wayback_cdx")
                if cand and cand["normalized"].canonical_key not in seen:
                    seen.add(cand["normalized"].canonical_key)
                    results.append(cand)
                    if len(results) >= limit:
                        break
        except Exception as exc:
            logger.debug("Wayback CDX query skipped (%s): %s", pat, exc)
    return results


def run_gov_edu_hunter(
    db: VaultDB,
    limit: int = 150,
    *,
    fast_mode: bool = False,
    stop_event: threading.Event | None = None,
) -> dict[str, int]:
    """Passively hunt compromised Indonesian institutional & .id defacement URLs (<6.5s in fast_mode)."""
    if stop_event and stop_event.is_set():
        return {"found": 0, "inserted": 0}

    run_id = db.start_run("gov_edu_hunter", notes=f"limit={limit}, fast={fast_mode}")
    candidates: list[dict[str, Any]] = []

    if fast_mode:
        headers: dict[str, str] = {"User-Agent": "R303/3.1"}
        if settings.urlscan_api_key:
            headers["API-Key"] = settings.urlscan_api_key

        fast_urlscan = [
            'page.status:200 AND page.country:ID AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"Situs Toto" OR page.title:"RTP Live")',
            'ac.id AND (page.url:slot OR page.url:gacor OR page.url:maxwin OR page.url:togel)',
            'go.id AND (page.url:slot OR page.url:gacor OR page.url:maxwin OR page.url:togel)',
            '(sch.id OR desa.id OR or.id) AND (page.title:Slot OR page.title:Gacor OR page.url:slot)',
        ]
        fast_wb = ["*.ac.id/*slot*", "*.go.id/*slot*", "*.sch.id/*slot*", "*.desa.id/*slot*"]

        def _u_job(q_str: str) -> list[dict[str, Any]]:
            if stop_event and stop_event.is_set():
                return []
            out: list[dict[str, Any]] = []
            try:
                with httpx.Client(timeout=4.8, follow_redirects=True, headers=headers) as cl:
                    r = cl.get("https://urlscan.io/api/v1/search/", params={"q": q_str, "size": 50})
                    if r.status_code == 200:
                        for hit in r.json().get("results", []):
                            page = hit.get("page") or {}
                            task = hit.get("task") or {}
                            title = str(page.get("title") or "")
                            for raw_u in (task.get("url"), page.get("url")):
                                if raw_u:
                                    cand = _accept_defacement_candidate(str(raw_u), "urlscan_gov_edu", title)
                                    if cand:
                                        out.append(cand)
            except Exception:
                pass
            return out

        def _wb_job(pat: str) -> list[dict[str, Any]]:
            if stop_event and stop_event.is_set():
                return []
            out: list[dict[str, Any]] = []
            try:
                url = (
                    "https://web.archive.org/cdx/search/cdx"
                    f"?url={quote(pat, safe='*/.')}&output=json&filter=statuscode:200&from=20250101&limit=25&collapse=urlkey"
                )
                with httpx.Client(timeout=4.5, follow_redirects=True, headers={"User-Agent": "R303/3.1"}) as cl:
                    r = cl.get(url)
                    if r.status_code == 200 and isinstance(r.json(), list) and len(r.json()) > 1:
                        rows = r.json()
                        orig_idx = rows[0].index("original") if "original" in rows[0] else 2
                        for row in rows[1:]:
                            if len(row) > orig_idx:
                                cand = _accept_defacement_candidate(str(row[orig_idx]), "wayback_cdx")
                                if cand:
                                    out.append(cand)
            except Exception:
                pass
            return out

        seen_fast: set[str] = set()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
        try:
            futs = [pool.submit(_u_job, q) for q in fast_urlscan]
            futs.extend(pool.submit(_wb_job, p) for p in fast_wb)
            done, _ = concurrent.futures.wait(futs, timeout=5.8)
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

    urlscan_cap = max(30, int(limit * 0.45))
    wb_cap = max(30, int(limit * 0.40))

    with httpx.Client(timeout=10.0, follow_redirects=True, headers={"User-Agent": "R303/3.1"}) as client:
        candidates.extend(_query_urlscan_gov_edu(client, urlscan_cap, stop_event=stop_event))
        if len(candidates) < limit and not (stop_event and stop_event.is_set()):
            candidates.extend(_query_wayback_gov_edu(client, min(wb_cap, limit - len(candidates)), stop_event=stop_event))
        if len(candidates) < limit and not (stop_event and stop_event.is_set()):
            candidates.extend(_query_commoncrawl_gov_edu(client, limit - len(candidates), stop_event=stop_event))

    if stop_event and stop_event.is_set():
        db.finish_run(run_id, 0, 0, notes="cancelled")
        return {"found": 0, "inserted": 0}

    valid_count, inserted_count = db.upsert_candidates(candidates[:limit])
    db.finish_run(run_id, valid_count, inserted_count, notes=f"raw_hits={len(candidates)}")
    return {"found": valid_count, "inserted": inserted_count}
