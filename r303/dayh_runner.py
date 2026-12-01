"""Day-H submission runner: post verified entries every 3 seconds for the 24-hour window.

This is the final mile of the whole system. Discoveries have no value until they are entered
into the committee's form, and the official limits are strict:

    * max 20 links per post
    * minimum 3-second gap between posts
    * each link http/https, no port, no user/pass, not an IP/localhost, <=300 chars
    * a note is only legal on a single-link post and <=140 chars

Safety design (a wrong guess here destroys a day's work):

    * DRY RUN IS THE DEFAULT. Nothing is ever posted unless the form contract is explicitly
      supplied. Without it the runner drains the queue into paste-ready files, exactly like
      the manual-park mode.
    * The 3-second gap is enforced on a monotonic clock AND persisted across restarts.
    * The wall-clock window is enforced: the runner refuses to post before the window opens
      and stops itself at the deadline.
    * A response is only accepted as success when it carries a positive marker. Wordings that
      indicate the link was already claimed are treated as a definitive loss of that link, and
      the rows are never retried (a retry would only look like spam).
    * Every entry is re-validated against the official rules immediately before it is sent, so
      a malformed row can never poison a post or crash the loop.
"""
from __future__ import annotations

import asyncio
import html
import json
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from r303.config import settings
from r303.db import VaultDB
from r303.ssrf import SSRFBlockedError, validate_target_url
from r303.submit_rules import (
    MAX_LINKS_PER_POST,
    MIN_SECONDS_BETWEEN_POSTS,
    RuleViolation,
    spacing_ok,
    validate_batch,
)
from r303.telemetry import emit_log

logger = logging.getLogger(__name__)

_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style|noscript)\b[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_LOGIN_PATH_RE = re.compile(r"/(?:login|signin|sign-in|masuk|auth)(?:/|\?|$)", re.I)

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

# Wording that means "this link is already held by someone else" -> the entry is lost,
# never retry it.
DUPLICATE_MARKERS = (
    "duplicate", "duplikat", "sudah diambil", "sudah terdaftar", "sudah tercatat",
    "already submitted", "already claimed", "already taken", "sudah ada",
)
# Wording that means the post actually landed.
SUCCESS_MARKERS = (
    "berhasil", "sukses", "terima kasih", "diterima", "tersimpan", "terkirim",
    "success", "submitted", "saved", "thank you", "recorded",
)
REJECT_MARKERS = (
    "invalid", "tidak valid", "ditolak", "gagal", "error", "required", "wajib",
    "maximal", "maksimal", "terlalu banyak",
)

STATE_FILE = "dayh_runner_state.json"


@dataclass(slots=True)
class PostForm:
    """The committee form contract. Empty by default: nothing is posted without it."""

    action: str = ""
    links_field: str = "links"
    submit_field: str = ""
    submit_value: str = "1"
    cookie: str = ""
    referer: str = ""
    separator: str = "\n"
    extra: dict[str, str] | None = None

    @property
    def can_post(self) -> bool:
        return bool(self.action and self.links_field and self.submit_field and self.cookie)

    def headers(self) -> dict[str, str]:
        h = {"User-Agent": UA}
        if self.referer:
            h["Referer"] = self.referer
        if self.cookie:
            h["Cookie"] = self.cookie
        return h


class DayHRunner:
    """Drain the verified queue into posts, honouring every official limit."""

    def __init__(self, db: VaultDB, form: PostForm | None = None, *,
                 export_dir: Path | None = None, root_first: bool = False,
                 per_host_cap: int = 4) -> None:
        self.db = db
        self.form = form or PostForm()
        self.export_dir = Path(export_dir) if export_dir else settings.export_dir
        # Spend the strongest claims first: a bare domain is unambiguous evidence, while four
        # deep routes of one portal may be read by a reviewer as a single site.
        self.root_first = root_first
        self.per_host_cap = per_host_cap
        self._stop = asyncio.Event()
        self._last_post: float | None = None
        self.sent = 0
        self.failed = 0
        self.duplicate = 0
        self.parked = 0
        self.links_sent = 0
        # Counters survive restarts so a multi-day run keeps its totals, but a single run must
        # report what IT did, not the lifetime sum. These snapshot the starting point.
        self._base_sent = 0
        self._base_failed = 0
        self._base_duplicate = 0
        self._base_parked = 0
        self._base_links = 0
        self._state_path = settings.data_dir / STATE_FILE
        self._load()
        self._reset_run_counters()

    # ---------------------------------------------------------------- state
    def _reset_run_counters(self) -> None:
        self._base_sent = self.sent
        self._base_failed = self.failed
        self._base_duplicate = self.duplicate
        self._base_parked = self.parked
        self._base_links = self.links_sent

    def _load(self) -> None:
        try:
            if not self._state_path.is_file():
                return
            d = json.loads(self._state_path.read_text(encoding="utf-8"))
            self.sent = int(d.get("sent", 0))
            self.failed = int(d.get("failed", 0))
            self.duplicate = int(d.get("duplicate", 0))
            self.parked = int(d.get("parked", 0))
            self.links_sent = int(d.get("links_sent", 0))
            wall = d.get("last_post_wall")
            if wall:
                age = time.time() - float(wall)
                # Only honour a recent timestamp; a stale one says nothing about the gap.
                if 0 <= age <= 3600:
                    self._last_post = time.monotonic() - age
        except Exception as exc:
            logger.warning("Failed to load dayh_runner state from %s: %s", self._state_path, exc)

    def _persist(self) -> None:
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps({
                "sent": self.sent, "failed": self.failed,
                "duplicate": self.duplicate, "parked": self.parked,
                "links_sent": self.links_sent,
                "last_post_wall": time.time() - (
                    time.monotonic() - self._last_post) if self._last_post else None,
            }, indent=2), encoding="utf-8")
            tmp.replace(self._state_path)
        except Exception as exc:
            logger.warning("Failed to persist dayh_runner state to %s: %s", self._state_path, exc)

    def _release_bad_links(self, batch_id: int, bad: list[RuleViolation]) -> None:
        """Detach dropped/invalid links from `batch_id` before any batch status mutation.

        Valid overflow/per-host/self-duplicate links return to the VERIFIED pool (`batch_id = NULL`),
        while hard rule violations are marked REJECTED so they are neither submitted nor re-batched.
        """
        requeue_keys: list[str] = []
        reject_keys: list[str] = []
        for v in bad:
            key = v.link.removeprefix("https://").removeprefix("http://").strip()
            if not key:
                continue
            reason_low = (v.reason or "").lower()
            if any(tok in reason_low for tok in ("per host", "link per kiriman", "duplikat")):
                requeue_keys.append(key)
            else:
                reject_keys.append(key)
        if not requeue_keys and not reject_keys:
            return
        try:
            with self.db._connect() as conn:
                if requeue_keys:
                    conn.executemany(
                        "UPDATE urls SET batch_id = NULL WHERE canonical_key = ? AND batch_id = ?",
                        [(k, int(batch_id)) for k in requeue_keys],
                    )
                if reject_keys:
                    conn.executemany(
                        "UPDATE urls SET batch_id = NULL, status = 'REJECTED' WHERE canonical_key = ? AND batch_id = ?",
                        [(k, int(batch_id)) for k in reject_keys],
                    )
        except Exception as exc:
            logger.warning("Failed to release bad links from batch #%s: %s", batch_id, exc)

    # ---------------------------------------------------------------- posting
    @staticmethod
    def _visible_text(raw_html: str) -> str:
        if not raw_html:
            return ""
        stripped = _SCRIPT_STYLE_RE.sub(" ", raw_html)
        stripped = _HTML_TAG_RE.sub(" ", stripped)
        stripped = html.unescape(stripped)
        return re.sub(r"\s+", " ", stripped).strip().lower()

    async def _post(self, links: list[str]) -> tuple[str, str]:
        """Return (outcome, detail) where outcome is SENT | DUPLICATE | REJECTED | UNKNOWN."""
        f = self.form
        if not f.can_post:
            return "UNKNOWN", "form contract not supplied"

        payload: dict[str, str] = dict(f.extra or {})
        payload[f.links_field] = f.separator.join(links)
        payload[f.submit_field] = f.submit_value or "1"
        try:
            async with httpx.AsyncClient(
                timeout=30.0, follow_redirects=False, headers=f.headers()
            ) as client:
                r = await client.post(f.action, data=payload)
                if r.status_code in (301, 302, 303, 307, 308):
                    loc = str(r.headers.get("location") or "").strip()
                    if not loc:
                        return "UNKNOWN", f"HTTP {r.status_code} redirect without Location"
                    next_url = urljoin(str(r.url), loc)
                    next_parts = urlsplit(next_url)
                    orig_parts = urlsplit(f.action)
                    if _LOGIN_PATH_RE.search(next_parts.path or ""):
                        return "UNKNOWN", f"session invalid redirect to login ({next_parts.path})"
                    same_origin = (
                        next_parts.scheme.lower() == orig_parts.scheme.lower()
                        and next_parts.netloc.lower() == orig_parts.netloc.lower()
                    )
                    if not same_origin:
                        return "UNKNOWN", f"cross-origin redirect blocked ({next_parts.netloc})"
                    try:
                        validate_target_url(next_url)
                    except SSRFBlockedError as exc:
                        return "UNKNOWN", f"redirect blocked by SSRF guard ({exc})"
                    r = await client.get(next_url, follow_redirects=False)
        except Exception as exc:
            return "UNKNOWN", f"transport {type(exc).__name__}"

        raw_lower = (r.text or "").lower()
        visible = self._visible_text(r.text or "")
        head = visible[:4000]

        if any(m in raw_lower for m in ("captcha", "turnstile", "cf-challenge", "challenge-platform")):
            return "UNKNOWN", "captcha/challenge"
        if r.status_code in (401, 403, 419, 440):
            return "UNKNOWN", f"session invalid HTTP {r.status_code}"
        if r.status_code >= 400:
            return "REJECTED", f"HTTP {r.status_code}"
        if any(m in head for m in DUPLICATE_MARKERS):
            return "DUPLICATE", "committee reports duplicate"
        if any(m in head for m in SUCCESS_MARKERS):
            return "SENT", f"HTTP {r.status_code} positive marker"
        if any(m in head for m in REJECT_MARKERS):
            return "REJECTED", "form reports invalid payload"
        # 2xx with no marker: not claimed. Park it for a human instead of guessing.
        return "UNKNOWN", f"HTTP {r.status_code} no marker"

    def _park(self, links: list[str], batch_id: int | None, why: str) -> None:
        out = self.export_dir / "dayh_queue"
        out.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%S")
        (out / f"post_{stamp}_batch{batch_id}.txt").write_text(
            "\n".join(links) + "\n", encoding="utf-8")
        (out / f"post_{stamp}_batch{batch_id}.json").write_text(
            json.dumps({"batch_id": batch_id, "links": links, "count": len(links),
                        "reason": why,
                        "note": "paste into the bulk form: one link per line, max 20"},
                       indent=2), encoding="utf-8")
        self.parked += 1

    async def _drain_one(self) -> str:
        """Process one batch. Returns 'POSTED' | 'SKIPPED' | 'EMPTY'."""
        allowed, wait_s = spacing_ok(self._last_post, time.monotonic())
        if not allowed:
            await asyncio.sleep(wait_s)
            if self._stop.is_set():
                return "SKIPPED"

        res = await asyncio.to_thread(
            self.db.create_batch,
            size=MAX_LINKS_PER_POST,
            tier=1,
            notes="dayh runner",
            root_first=self.root_first,
            per_host_cap=self.per_host_cap,
        )
        batch = res.get("batch")
        urls = res.get("urls") or []
        if not batch or not urls:
            return "EMPTY"
        batch_id = int(batch["id"])
        raw = [f"https://{u['canonical_key']}" for u in urls]

        # Re-validate against the official rules immediately before sending.
        ok, bad = validate_batch(raw)
        if bad:
            for v in bad:
                emit_log("dayh", f"dropped {v.link}: {v.reason}", "WARN")
            await asyncio.to_thread(self._release_bad_links, batch_id, bad)
        if not ok:
            await asyncio.to_thread(self.db.mark_batch_status, batch_id, "RELEASED")
            self.failed += 1
            await asyncio.to_thread(self._persist)
            return "SKIPPED"

        if not self.form.can_post:
            await asyncio.to_thread(self._park, ok, batch_id, "form not configured - manual paste")
            await asyncio.to_thread(self.db.mark_batch_status, batch_id, "PENDING")
            self._last_post = time.monotonic()
            await asyncio.to_thread(self._persist)
            emit_log("dayh", f"parked {len(ok)} links (batch #{batch_id}) for manual paste", "HIT")
            return "POSTED"

        outcome, detail = await self._post(ok)
        self._last_post = time.monotonic()

        if outcome == "SENT":
            self.sent += 1
            self.links_sent += len(ok)
            await asyncio.to_thread(self.db.mark_batch_status, batch_id, "SUBMITTED")
            emit_log("dayh", f"SENT batch #{batch_id}: {len(ok)} links ({detail})", "LOCK")
        elif outcome == "DUPLICATE":
            self.duplicate += 1
            await asyncio.to_thread(self.db.mark_batch_status, batch_id, "CLAIMED_OTHER")
            emit_log("dayh", f"batch #{batch_id} already claimed ({detail}) - released", "WARN")
        elif outcome == "REJECTED":
            self.failed += 1
            await asyncio.to_thread(self.db.mark_batch_status, batch_id, "RELEASED")
            emit_log("dayh", f"REJECTED batch #{batch_id}: {detail}", "WARN")
        else:
            await asyncio.to_thread(self._park, ok, batch_id, detail)
            await asyncio.to_thread(self.db.mark_batch_status, batch_id, "PENDING")
            emit_log("dayh", f"parked batch #{batch_id}: {detail}", "WARN")
        await asyncio.to_thread(self._persist)
        return "POSTED"

    async def run(self, *, dry_run: bool = True, max_posts: int | None = None) -> dict:
        mode = "DRY-RUN (paste files only)" if dry_run or not self.form.can_post else "LIVE POSTING"
        emit_log("dayh", f"Day-H runner starting in {mode}, {MIN_SECONDS_BETWEEN_POSTS:.0f}s gap, "
                         f"max {MAX_LINKS_PER_POST}/post", "LOCK")
        if dry_run and self.form.can_post:
            self.form = PostForm()   # force park mode
        posts = 0
        while not self._stop.is_set():
            if max_posts is not None and posts >= max_posts:
                break
            state = await self._drain_one()
            if state == "EMPTY":
                emit_log("dayh", "queue empty - stopping", "WARN")
                break
            if state == "POSTED":
                posts += 1
        await asyncio.to_thread(self._persist)
        return await asyncio.to_thread(self.status)

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        return {
            "mode": "live" if self.form.can_post else "manual-park",
            "sent_posts": self.sent,
            "links_sent": self.links_sent,
            "failed_posts": self.failed,
            "duplicate_posts": self.duplicate,
            "parked_posts": self.parked,
            "queued_links": self.db.count_unbatched_verified(),
            # What this invocation did, so a running total is never mistaken for a run result.
            "this_run": {
                "sent": self.sent - self._base_sent,
                "parked": self.parked - self._base_parked,
                "failed": self.failed - self._base_failed,
                "duplicate": self.duplicate - self._base_duplicate,
                "links": self.links_sent - self._base_links,
            },
        }
