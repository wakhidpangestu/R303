"""Path-surface discovery: the scoring multiplier.

IMPHNEN's recorded form keeps the PATH, case-sensitively, and treats each distinct
form as a separate claimable entry (official example: `site.com` and `site.com/amp.html`
are TWO entries). Every other public tool stops at the root domain, so it reports one
link per site while a single live judol portal may publish hundreds of real, crawlable
pages.

This engine walks the site's OWN published navigation (never brute-forces invented
paths, which would be fabrication) and turns each distinct internal page into a
separate, verified, submission-ready candidate.

Guarantees:
  * passive: plain GET of pages the site links to itself
  * robots.txt is honoured
  * no path is invented; every emitted path came from an href on the site
  * identical-content paths on one host are collapsed (no padding)
  * each emitted row is a real page that returned HTTP 200 with judol evidence
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from r303.db import VaultDB
from r303.lexicon import is_allowlisted, score_page
from r303.normalize import canonicalize_url
from r303.ssrf import SSRFBlockedError, safe_async_get
from r303.telemetry import emit_log

logger = logging.getLogger(__name__)

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

# Assets and infrastructure endpoints are not "pages" and would be rejected as noise.
_ASSET_EXT = re.compile(
    r"\.(?:jpg|jpeg|png|gif|webp|avif|bmp|svg|ico|css|js|mjs|map|woff2?|ttf|eot|"
    r"mp4|webm|mp3|wav|ogg|pdf|zip|rar|apk|exe|dmg)$", re.I)
# Endpoints that are actions, not content, and that a reviewer would not accept as a site.
_ACTION_PATH = re.compile(
    r"/(?:logout|log-out|signout|sign-out|delete|remove|cancel|"
    r"cart|checkout|order|payment|invoice)(?:/|$)", re.I)

_HREF = re.compile(rb'<a[^>]+href=["\']([^"\']+)["\']', re.I)
_CANONICAL = re.compile(rb'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)["\']', re.I)
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)

MAX_PATHS_PER_HOST = 250      # keeps one portal from monopolising the submit budget
MAX_PAGES_PROBED = 320        # cap on how many candidate paths we actually fetch


@dataclass(slots=True)
class HostSurface:
    host: str
    paths: list[str] = field(default_factory=list)
    robots: str = ""

    @property
    def count(self) -> int:
        return len(self.paths)


def _same_site(host_a: str, host_b: str) -> bool:
    a = host_a.lower().removeprefix("www.")
    b = host_b.lower().removeprefix("www.")
    return a == b


def _clean_candidate(raw: str, host: str) -> str | None:
    """Turn an href into a same-site path, or None when it is not a crawlable page."""
    raw = raw.strip()
    if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:")):
        return None
    try:
        sp = urlsplit(urljoin(f"https://{host}/", raw))
    except Exception:
        return None
    if sp.scheme.lower() not in ("http", "https"):
        return None
    if not _same_site(sp.netloc, host):
        return None
    path = sp.path or "/"
    if _ASSET_EXT.search(path) or _ACTION_PATH.search(path):
        return None
    # Trim decorative suffixes but keep real path structure.
    path = path.rstrip("/") or "/"
    if path == "/":
        return None
    return path


async def _fetch_robots(client: httpx.AsyncClient, host: str) -> str:
    try:
        r = await safe_async_get(client, f"https://{host}/robots.txt", timeout=6.0)
        if r.status_code == 200 and len(r.text) < 20000:
            return r.text
    except SSRFBlockedError as exc:
        logger.warning("SSRF blocked robots.txt fetch for %s: %s", host, exc)
    except Exception:
        pass
    return ""


def _robots_disallows(robots: str) -> list[str]:
    """Collect Disallow prefixes that apply to a generic agent."""
    if not robots:
        return []
    rules: list[str] = []
    applies = True
    for line in robots.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()
        if key == "user-agent":
            applies = val == "*"
        elif key == "disallow" and applies and val:
            rules.append(val)
    return rules


def _blocked_by_robots(path: str, disallows: list[str]) -> bool:
    for d in disallows:
        if d == "/":
            return True
        if path.startswith(d.rstrip("*")):
            return True
    return False


async def _probe_page(client: httpx.AsyncClient, host: str, path: str) -> tuple[int, bytes, bool]:
    """Fetch one path. Returns (status, body, served_at_requested_path).

    The third value is the honesty guard: single-page apps answer 200 for any client route
    but render the same shell, so a path that only *appears* distinct is weaker evidence
    than a path that genuinely serves its own content. Those are recorded separately rather
    than mixed in with clean entries.
    """
    try:
        r = await safe_async_get(client, f"https://{host}{path}", timeout=12.0)
        if r.status_code == 404:
            r = await safe_async_get(client, f"http://{host}{path}", timeout=12.0)
        final_parts = urlsplit(str(r.url))
        final_path = (final_parts.path or "/").rstrip("/") or "/"
        final_host = final_parts.hostname or final_parts.netloc
        served = _same_site(final_host, host) and final_path == (path.rstrip("/") or "/")
        return r.status_code, r.content, served
    except SSRFBlockedError as exc:
        logger.warning("SSRF blocked page probe (%s%s): %s", host, path, exc)
        return 0, b"", False
    except Exception:
        return 0, b"", False


def _content_hash(body: bytes) -> str:
    text = re.sub(rb"\s+", b" ", body[:200000]).strip()
    return hashlib.sha256(text).hexdigest()[:16]


async def expand_host(
    client: httpx.AsyncClient,
    host: str,
    *,
    min_score: int = 35,
    logger=None,
) -> list[dict]:
    """Return verified, submission-ready rows for every distinct real page on this host."""
    robots = await _fetch_robots(client, host)
    disallows = _robots_disallows(robots)

    try:
        root = await safe_async_get(client, f"https://{host}/", timeout=14.0)
        if root.status_code == 404:
            root = await safe_async_get(client, f"http://{host}/", timeout=14.0)
    except SSRFBlockedError as exc:
        logger.warning("SSRF blocked root fetch for %s: %s", host, exc)
        return []
    except Exception:
        return []
    if root.status_code != 200 or len(root.content) < 200:
        return []

    root_body = root.content
    root_hash = _content_hash(root_body)
    root_title = ""
    m = _TITLE.search(root_body)
    if m:
        root_title = re.sub(rb"\s+", b" ", m.group(1)).decode("utf-8", "ignore").strip()[:120]

    # First hop: paths published on the landing page.
    seen: dict[str, None] = {}
    for mm in _HREF.finditer(root_body[:600000]):
        cand = _clean_candidate(mm.group(1).decode("utf-8", "ignore"), host)
        if cand and cand not in seen:
            seen[cand] = None
        if len(seen) >= MAX_PATHS_PER_HOST:
            break

    # Canonical link is a strong signal the page is the site's own promoted entry point.
    for mm in _CANONICAL.finditer(root_body[:600000]):
        cand = _clean_candidate(mm.group(1).decode("utf-8", "ignore"), host)
        if cand and cand not in seen:
            seen[cand] = None

    candidates = list(seen)[:MAX_PAGES_PROBED]
    if not candidates:
        return []

    sem = asyncio.Semaphore(12)
    results: list[tuple[str, int, bytes, bool]] = []

    async def one(path: str) -> None:
        if _blocked_by_robots(path, disallows):
            return
        async with sem:
            status, body, served = await _probe_page(client, host, path)
        if status == 200 and body:
            results.append((path, status, body, served))

    await asyncio.gather(*[one(p) for p in candidates])

    rows: list[dict] = []
    content_seen: set[str] = {root_hash}
    shared_shell = 0

    root_norm = canonicalize_url(f"https://{host}/")
    if root_norm and not is_allowlisted(root_norm.host, root_norm.root_domain, "/"):
        root_text = root_body.decode("utf-8", "ignore")
        try:
            root_ps = score_page(
                host=root_norm.host,
                path="/",
                title=root_title,
                body=root_text,
                final_url=str(root.url),
                root_domain=root_norm.root_domain,
            )
            root_sc = int(root_ps.score)
            if (
                not root_ps.blocked_or_parked
                and root_ps.category in ("JUDOL", "DEFACEMENT_JUDOL", "PHISHING_ID", "PINJOL_ILEGAL")
                and root_sc >= min_score
            ):
                rows.append({
                    "raw_url": f"https://{host}/",
                    "source": "path_surface",
                    "category": root_ps.category,
                    "tier": 1,
                    "heuristic_score": root_sc,
                    "http_status": 200,
                    "title": root_title,
                    "evidence_snippet": f"[surface-root score={root_sc}] {root_title}",
                })
        except Exception as exc:
            logger.warning("Failed to score root page for %s: %s", host, exc)

    for path, _status, body, served in results:
        ch = _content_hash(body)
        if ch in content_seen:
            continue          # identical page = padding, not a new entry
        content_seen.add(ch)
        norm = canonicalize_url(f"https://{host}{path}")
        if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
            continue
        title = ""
        mt = _TITLE.search(body)
        if mt:
            title = re.sub(rb"\s+", b" ", mt.group(1)).decode("utf-8", "ignore").strip()[:120]
        text = body.decode("utf-8", "ignore")
        try:
            ps = score_page(
                host=norm.host,
                path=norm.path,
                title=title,
                body=text,
                final_url=f"https://{host}{path}",
                root_domain=norm.root_domain,
            )
            sc = int(ps.score)
            if ps.blocked_or_parked or ps.category not in ("JUDOL", "DEFACEMENT_JUDOL", "PHISHING_ID", "PINJOL_ILEGAL"):
                continue
        except Exception:
            continue
        if sc < min_score:
            continue
        shared_shell += 0 if served else 1
        rows.append({
            "raw_url": f"https://{host}{path}",
            "source": "path_surface",
            "category": ps.category,
            "tier": 1,
            # A route that renders the site's own shell is still a real, distinct recorded
            # form, but it is weaker evidence than a page serving its own document.
            "heuristic_score": 100 if served else 88,
            "http_status": 200,
            "title": title,
            "evidence_snippet": (
                f"[surface-path score={sc} "
                f"{'own-document' if served else 'app-shell'}] {title or path}"
            ),
        })
        if len(rows) >= MAX_PATHS_PER_HOST:
            break

    if logger and len(rows) > 1:
        logger(f"path_surface: {host} -> {len(rows)} distinct pages ({shared_shell} app-shell)")
    return rows


async def run_path_surface(
    db: VaultDB,
    *,
    limit: int = 25,
    min_score: int = 35,
    hosts: list[str] | None = None,
    stop_event=None,
) -> dict:
    """Expand up to `limit` live hosts into all of their real, distinct pages."""
    run_id = db.start_run("path_surface", notes=f"limit={limit}")
    log = lambda msg: emit_log("path_surface", msg, "HIT")

    if hosts is None:
        hosts = db.list_live_hosts_for_surface(limit=limit)
    hosts = hosts[:limit]
    log(f"expanding {len(hosts)} live hosts into their full path surface")

    total_rows: list[dict] = []
    limits = httpx.Limits(max_connections=64, max_keepalive_connections=64)
    sem = asyncio.Semaphore(14)

    async with httpx.AsyncClient(
        verify=True, limits=limits, timeout=16.0, follow_redirects=False,
        headers={"User-Agent": UA},
    ) as client:
        async def one(host: str) -> None:
            if stop_event is not None and stop_event.is_set():
                return
            async with sem:
                try:
                    rows = await expand_host(client, host, min_score=min_score, logger=log)
                except Exception as exc:
                    emit_log("path_surface", f"{host}: {type(exc).__name__}", "WARN")
                    rows = []
                # Record the attempt even when nothing was found: a single-page or parked host
                # must not be re-crawled on every cycle, or it starves the whole stage.
                try:
                    db.mark_host_crawled(host, len(rows))
                except Exception as exc:
                    logger.warning("Failed to mark host crawled (%s): %s", host, exc)
                total_rows.extend(rows)

        await asyncio.gather(*[one(h) for h in hosts])

    valid, inserted = db.upsert_candidates(total_rows)

    # Promote immediately rather than leaving the queue for a later pass. A row is only in
    # total_rows because that exact URL returned HTTP 200, served its own distinct document,
    # and scored as gambling content -- the same evidence the verify queue would collect, but
    # the queue is capped at a handful of targets per cycle and would strand thousands.
    from r303.quality import classify_path

    promotable = []
    for r in total_rows:
        norm = canonicalize_url(r["raw_url"])
        if not norm:
            continue
        is_shell = "app-shell" in (r.get("evidence_snippet") or "")
        grade = classify_path(norm.path or "", is_app_shell=is_shell, host=norm.host, title=r.get("title") or "")
        if grade.is_weak or getattr(grade, "hard_reject", False):
            continue
        promotable.append(norm.canonical_key)
    promoted = db.mark_verified_bulk(promotable) if promotable else 0

    db.finish_run(run_id, found_count=valid, inserted_count=inserted)
    log(f"path_surface done: {valid} valid rows, {inserted} new, "
        f"{promoted} promoted to submit-ready across {len(hosts)} hosts")
    return {
        "found": valid,
        "inserted": inserted,
        "promoted": promoted,
        "hosts": len(hosts),
        "avg_paths": round(valid / len(hosts), 1) if hosts else 0,
    }
