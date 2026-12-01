"""24-hour autonomous submit loop for the IMPHNEN Anti-Judol hackathon.

The system owns discovery, verification, and queueing. This module owns *submission*, in two layers:

1. ``AutosubmitController`` — always safe. It drains the verified queue into 20-link payloads, enforces
   the official spacing/format limits, and parks each payload for a human to paste into the form.
2. ``HttpFormDriver`` — optional. Posts the payload automatically once the organiser's form has been
   mapped (see ``SubmitFormConfig``). Every payload goes through the same limit checks, and it refuses to
   act unless the form URL, the link field, the submit field, and optionally the note field are configured
   and a live login session cookie has been captured from ``.env``.

Nothing here detects its way around a protection: if the form presents a CAPTCHA/Cloudflare challenge, the
driver fails that payload and parks it for manual submission instead.

Day-H hardening (highest-stakes code in the project — one bug here silently zeroes the score):

* **Never raise.** One malformed URL must not kill the 24-hour loop: ``validate_batch``/``violated_rules``
  are exception-free (see ``submit_rules``) and every loop step is additionally guarded.
* **Restart-safe.** Counters, queued payloads (batch id + links + state + attempts), and the wall-clock
  time of the last post are persisted, so a restart neither leaks reserved rows nor breaks the 3s gap.
* **Stop-safe.** Every non-terminal payload (QUEUED / MANUAL / FAILED) returns its links to the verified
  pool on ``stop()``.
* **No status mutation on park.** Parking a payload never writes ``urls.status``: rows stay ``VERIFIED``
  with ``batch_id`` set, and park state lives on the ``batches`` row only. (Writing ``STAGED`` used to
  strand links outside the ``status='VERIFIED'`` submit pool forever.)
* **Success must be proven.** A 2xx response is only a submission when it carries a positive success
  marker; "duplicate"/"invalid" wording is a definitive failure whose rows are released and marked
  ``CLAIMED_OTHER`` so they are never re-posted as a cross-post duplicate.
"""

from __future__ import annotations

import asyncio
import html
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from r303.config import settings
from r303.db import VaultDB
from r303.ssrf import SSRFBlockedError, validate_target_url
from r303.submit_rules import (
    MAX_LINKS_PER_POST,
    MAX_PER_HOST_PER_POST,
    MIN_SECONDS_BETWEEN_POSTS,
    note_violation,
    spacing_ok,
    validate_batch,
)
from r303.telemetry import emit_log

logger = logging.getLogger(__name__)

STATE_FILENAME = "autosubmit_state.json"
STATE_VERSION = 2

# Payload states. TERMINAL_STATES are never released back to the pool (they are honestly finished
# or already exported for manual operator submission).
STATE_QUEUED = "QUEUED"
STATE_SENT = "SENT"
STATE_MANUAL = "MANUAL"
STATE_FAILED = "FAILED"
STATE_DUPLICATE = "DUPLICATE"
STATE_RELEASED = "RELEASED"
TERMINAL_STATES: frozenset[str] = frozenset({STATE_SENT, STATE_MANUAL, STATE_DUPLICATE, STATE_RELEASED})

_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style|noscript)\b[^>]*>.*?</(?:script|style|noscript)>", re.I | re.S)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*type\s*=\s*[\"']?password\b", re.I)
_LOGIN_PATH_RE = re.compile(r"/(?:login|signin|sign-in|masuk|auth)(?:/|\?|$)", re.I)
_SESSION_EXPIRED_RE = re.compile(
    r"(?:sesi\s+(?:anda\s+)?(?:telah\s+)?(?:habis|berakhir|kedaluwarsa)|"
    r"session\s+(?:has\s+)?expired|silakan\s+(?:login|masuk)|"
    r"please\s+log\s*in|harus\s+(?:login|masuk)|unauthorized)",
    re.I,
)

# A payload is retried (staying QUEUED) up to this many delivery attempts before it is parked as FAILED.
MAX_PAYLOAD_ATTEMPTS = 2

# Batch phases written on the ``batches`` row only (never mirrored into ``urls.status``).
BATCH_PENDING_PHASES: frozenset[str] = frozenset({"PENDING", "STAGED", "PARKED", "MANUAL"})

# Positive-success and definitive-failure wording on the organiser's response page. A submission is only
# credited when a success marker is present; duplicate/invalid wording always wins over it (never claim a
# burn as a win).
_SUCCESS_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bberhasil\b",
        r"\bsukses\b",
        r"terima\s+kasih",
        r"\bditerima\b",
        r"\btersimpan\b",
        r"\bdisimpan\b",
        r"\bsuccess\b",
        r"\bsubmitted\b",
        r"thank\s+you",
        r"\bsaved\b",
    )
)
_DUPLICATE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bduplicate\b",
        r"\bduplikat\b",
        r"sudah\s+diambil",
        r"sudah\s+pernah",
        r"sudah\s+terdaftar",
        r"sudah\s+diklaim",
        r"telah\s+diambil",
        r"link\s+sudah\s+ada",
        r"already\s+submitted",
        r"already\s+taken",
        r"already\s+claimed",
        r"\binvalid\b",
        r"tidak\s+valid",
        r"link\s+invalid",
        r"format\s+salah",
        r"\bgagal\b",
        r"\bditolak\b",
    )
)


@dataclass(slots=True)
class SubmitFormConfig:
    """Everything that must be mapped before an automatic POST is allowed."""

    form_action: str = ""
    links_field: str = "links"
    submit_field: str = ""
    submit_value: str = ""
    link_separator: str = "\n"
    note_field: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookie: str = ""          # session cookie captured by the human after logging in
    referer: str = ""         # the page the form lives on, e.g. the submit page URL
    extra_fields: dict[str, str] = field(default_factory=dict)
    # A note is only legal on a single-link post (max 140 chars). Empty by default: R303 never
    # attaches notes automatically, but an operator may configure one per post here.
    default_note: str = ""

    @property
    def is_mapped(self) -> bool:
        return bool(self.form_action and self.links_field and self.submit_field)

    @property
    def can_post(self) -> bool:
        """Mapped form *and* a captured logged-in session. Without both, stay in manual mode."""
        return self.is_mapped and bool(self.cookie)

    def build_headers(self) -> dict[str, str]:
        merged = {"User-Agent": "R303/3.2 (+IMPHNEN Anti-Judol hackathon submission)"}
        if self.referer:
            merged["Referer"] = self.referer
        merged.update(self.headers)
        if self.cookie:
            merged["Cookie"] = self.cookie
        return merged

    def public_view(self) -> dict[str, Any]:
        return {
            "form_action": self.form_action,
            "links_field": self.links_field,
            "submit_field": self.submit_field,
            "submit_value": self.submit_value,
            "note_field": self.note_field,
            "mapped": self.is_mapped,
            "session_captured": bool(self.cookie),
            "extra_field_count": len(self.extra_fields),
            "note_configured": bool(self.default_note),
        }


@dataclass(slots=True)
class Payload:
    batch_id: int
    links: list[str]
    created_at: float
    attempted: int = 0
    last_error: str = ""
    state: str = STATE_QUEUED  # QUEUED | SENT | MANUAL | FAILED | DUPLICATE | RELEASED

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def to_state_dict(self) -> dict[str, Any]:
        return {
            "batch_id": int(self.batch_id),
            "links": list(self.links),
            "created_at": float(self.created_at),
            "attempted": int(self.attempted),
            "last_error": self.last_error,
            "state": self.state,
        }

    @classmethod
    def from_state_dict(cls, data: dict[str, Any]) -> "Payload | None":
        try:
            batch_id = int(data["batch_id"])
        except Exception:
            return None
        raw_links = data.get("links") or []
        if not isinstance(raw_links, list):
            return None
        links = [str(x) for x in raw_links if isinstance(x, str) and x.strip()]
        try:
            created_at = float(data.get("created_at") or time.time())
        except Exception:
            created_at = time.time()
        try:
            attempted = int(data.get("attempted") or 0)
        except Exception:
            attempted = 0
        state = str(data.get("state") or STATE_QUEUED).upper()
        if state not in {STATE_QUEUED, STATE_SENT, STATE_MANUAL, STATE_FAILED, STATE_DUPLICATE, STATE_RELEASED}:
            state = STATE_QUEUED
        return cls(
            batch_id=batch_id,
            links=links,
            created_at=created_at,
            attempted=attempted,
            last_error=str(data.get("last_error") or ""),
            state=state,
        )


class AutosubmitController:
    """Stateful, restart-safe submit loop. One instance per running app."""

    def __init__(self, db: VaultDB, *, state_dir: Path | None = None, export_dir: Path | None = None) -> None:
        self.db = db
        self.export_dir = Path(export_dir) if export_dir else settings.export_dir
        self._lock = threading.RLock()
        self._task: asyncio.Task[Any] | None = None
        self._stop = threading.Event()
        self._last_post_monotonic: float | None = None
        self._last_post_wall: float | None = None
        self._sent = 0
        self._manual = 0
        self._failed = 0
        self._duplicate = 0
        self._started_at: str = ""
        self._deadline: float | None = None
        self._driver: "HttpFormDriver | None" = None
        self._state_path = (state_dir or settings.data_dir) / STATE_FILENAME
        self._payloads: list[Payload] = []
        self._load_state()
        self._reconcile_with_db()

    # ---------------------------------------------------------------- lifecycle
    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def start(self, *, duration_minutes: float = 24 * 60, form: SubmitFormConfig | None = None) -> dict[str, Any]:
        with self._lock:
            if self.running:
                return self.status()
            self._stop.clear()
            self._started_at = _utc_iso()
            self._deadline = time.time() + max(1.0, duration_minutes) * 60
            self._driver = HttpFormDriver(form) if form and form.can_post else None
            loop = asyncio.get_running_loop()
            self._task = loop.create_task(self._run())
            mode = "AUTO-POST (form mapped + session captured)" if self._driver else "MANUAL-PARK (form unmapped)"
            pending = sum(1 for p in self._payloads if p.state == STATE_QUEUED)
            emit_log(
                "autosubmit",
                f"Autosubmit started ({mode}) for {duration_minutes:.0f} min — "
                f"max {MAX_LINKS_PER_POST} links/post, {MIN_SECONDS_BETWEEN_POSTS:.0f}s gap enforced"
                + (f", {pending} recovered payload(s) queued." if pending else "."),
                "INFO",
            )
            return self.status()

    async def stop(self, *, release_manual: bool = False) -> dict[str, Any]:
        with self._lock:
            self._stop.set()
            task = self._task
            self._task = None
        if task and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        released = await asyncio.to_thread(self._release_unsent_payloads, include_manual=release_manual)
        if released:
            emit_log("autosubmit", f"Released {released} reserved link(s) back to the verified queue.", "INFO")
        emit_log("autosubmit", "Autosubmit stopped by operator.", "WARN")
        await asyncio.to_thread(self._persist_state)
        return self.status()

    def _release_unsent_payloads(self, *, include_manual: bool = False) -> int:
        """Return links of non-terminal payloads (QUEUED / FAILED) to the verified pool.

        Already-exported MANUAL batches stay reserved by default so stop() never re-queues
        links that were already written to manual paste files; pass `include_manual=True`
        to explicitly release them as well.
        """
        released = 0
        with self._lock:
            for p in self._payloads:
                if p.is_terminal and not (include_manual and p.state == STATE_MANUAL):
                    continue
                try:
                    released += int(self.db.mark_batch_status(p.batch_id, "RELEASED") or 0)
                except Exception as exc:
                    logger.warning("Failed to release batch #%s on stop: %s", p.batch_id, exc)
                p.state = STATE_RELEASED
                if not p.last_error:
                    p.last_error = "released on stop"
        return released

    def status(self) -> dict[str, Any]:
        with self._lock:
            remaining = None
            if self.running and self._deadline:
                remaining = max(0, int(self._deadline - time.time()))
            queued = self._count_queued()
            return {
                "running": self.running,
                "mode": "auto" if self._driver else "manual",
                "started_at": self._started_at,
                "seconds_remaining": remaining,
                "sent_posts": self._sent,
                "manual_pending": self._manual,
                "failed_posts": self._failed,
                "duplicate_posts": self._duplicate,
                "queued_links_available": queued,
                "form": self._driver.config.public_view() if self._driver else None,
                "next_post_in_seconds": self._seconds_until_next_post(),
                "recent_payloads": [self._payload_view(p) for p in self._payloads[-8:]],
            }

    # ------------------------------------------------------------------- loop
    async def _run(self) -> None:
        try:
            while not self._stop.is_set():
                if self._deadline and time.time() >= self._deadline:
                    emit_log("autosubmit", "Submit window duration reached; stopping.", "WARN")
                    break
                try:
                    payload = await asyncio.to_thread(self._reserve_next_payload)
                    if payload is None:
                        await asyncio.sleep(2.0)
                        continue
                    allowed, wait_s = spacing_ok(self._last_post_monotonic, time.monotonic())
                    if not allowed:
                        emit_log("autosubmit", f"Rate limit: holding {wait_s:.1f}s before next post.", "INFO")
                        await asyncio.sleep(max(wait_s, 0.05))
                        continue  # payload is still QUEUED, nothing was sent
                    await self._deliver(payload)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # never let one bad iteration end the 24h window
                    emit_log("autosubmit", f"Loop iteration recovered from {type(exc).__name__}: {exc}", "WARN")
                    await asyncio.sleep(1.0)
        except asyncio.CancelledError:
            raise
        finally:
            await asyncio.to_thread(self._persist_state)

    async def _deliver(self, payload: Payload) -> None:
        """Deliver one payload. Exception-free by construction: a failure parks/fails the payload only."""
        try:
            payload.attempted += 1
            ok, bad = validate_batch(payload.links)
            if bad:
                for violation in bad:
                    emit_log("autosubmit", f"Rule violation, dropped: {violation.link} ({violation.reason})", "WARN")
                # Rows that are valid but did not fit this post (e.g. per-host cap) go back to the pool so a
                # later batch can carry them; they must never stay reserved and invisible.
                await self._release_dropped_async(payload, [v.link for v in bad])
                if not ok:
                    self._fail_payload(payload, "semua link melanggar aturan")
                    await asyncio.to_thread(self._persist_state)
                    return
                ok = self._drop_duplicate_links(ok)

            if self._driver is None:
                self._manual += 1
                payload.state = STATE_MANUAL
                emit_log(
                    "autosubmit",
                    f"POST #{self._sent + self._manual} parked for manual paste — {len(ok)} links "
                    f"(batch #{payload.batch_id}) → data/exports/autosubmit_queue/",
                    "HIT",
                )
                self._note_post_time()
                await asyncio.to_thread(self._write_manual_payload, payload, ok)
            else:
                note = self._driver.config.default_note
                result = await self._driver.post(ok, note=note)
                self._note_post_time()
                if result.ok:
                    self._sent += 1
                    payload.state = STATE_SENT
                    await asyncio.to_thread(self.db.mark_batch_status, payload.batch_id, "SUBMITTED")
                    emit_log(
                        "autosubmit",
                        f"POST #{self._sent} accepted — {len(ok)} links (batch #{payload.batch_id}) "
                        f"HTTP {result.status_code}",
                        "LOCK",
                    )
                elif result.duplicate:
                    await asyncio.to_thread(self._abandon_payload, payload, result.reason, phase="DUPLICATE")
                    self._duplicate += 1
                    emit_log(
                        "autosubmit",
                        f"Form reported duplicate/invalid (batch #{payload.batch_id}): {result.reason} — "
                        f"{len(ok)} link(s) marked CLAIMED_OTHER, NOT re-sent.",
                        "WARN",
                    )
                elif result.needs_human:
                    self._manual += 1
                    payload.state = STATE_MANUAL
                    payload.last_error = result.reason
                    emit_log("autosubmit", f"Challenge/login required, parked for manual: {result.reason}", "WARN")
                    await asyncio.to_thread(self._write_manual_payload, payload, ok)
                else:
                    self._fail_payload(payload, result.reason)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._fail_payload(payload, f"{type(exc).__name__}: {exc}")
        finally:
            await asyncio.to_thread(self._persist_state)

    def _drop_duplicate_links(self, links: list[str]) -> list[str]:
        """De-duplicate the post body itself (same canonical key twice would be an instant self-duplicate)."""
        out: list[str] = []
        seen: set[str] = set()
        for link in links:
            if link in seen:
                continue
            seen.add(link)
            out.append(link)
        return out

    def _release_dropped(self, payload: Payload, raw_links: list[str]) -> None:
        """Return links that were valid but did not fit this post to the pool (clear batch_id, keep VERIFIED)."""
        keys = [x.removeprefix("https://").removeprefix("http://") for x in raw_links]
        keys = [k for k in keys if k]
        if not keys:
            return
        try:
            with self.db._connect() as conn:
                conn.executemany(
                    "UPDATE urls SET batch_id = NULL WHERE canonical_key = ?",
                    [(k,) for k in keys],
                )
            emit_log("autosubmit", f"Returned {len(keys)} link(s) from batch #{payload.batch_id} to the pool.", "INFO")
        except Exception as exc:
            logger.warning("Failed to release dropped links for batch #%s: %s", payload.batch_id, exc)

    async def _release_dropped_async(self, payload: Payload, raw_links: list[str]) -> None:
        """Async wrapper running the synchronous DB release in a worker thread."""
        await asyncio.to_thread(self._release_dropped, payload, raw_links)

    # ------------------------------------------------------------- queue/state
    def _reserve_next_payload(self) -> Payload | None:
        with self._lock:
            for p in self._payloads:
                if p.state == STATE_QUEUED:
                    return p
            try:
                res = self.db.create_batch(size=MAX_LINKS_PER_POST, tier=1)
            except Exception as exc:
                emit_log("autosubmit", f"Could not reserve a batch: {type(exc).__name__}: {exc}", "WARN")
                return None
            batch = res.get("batch")
            urls = res.get("urls") or []
            if not batch or not urls:
                return None
            payload = Payload(
                batch_id=int(batch["id"]),
                links=[f"https://{u['canonical_key']}" for u in urls],
                created_at=time.time(),
            )
            self._payloads.append(payload)
            emit_log("autosubmit", f"Reserved batch #{payload.batch_id} with {len(payload.links)} verified links.", "INFO")
            self._persist_state()
            return payload

    def _fail_payload(self, payload: Payload, reason: str) -> None:
        payload.last_error = reason
        if payload.attempted < MAX_PAYLOAD_ATTEMPTS:
            # Stay QUEUED so the next tick retries after the mandatory gap; rows stay reserved.
            payload.state = STATE_QUEUED
            emit_log("autosubmit", f"Post attempt failed (batch #{payload.batch_id}), will retry: {reason}", "WARN")
            return
        payload.state = STATE_FAILED
        self._failed += 1
        emit_log("autosubmit", f"Post failed (batch #{payload.batch_id}): {reason}", "WARN")

    def _count_queued(self) -> int:
        try:
            with self.db._connect() as conn:
                return int(
                    conn.execute(
                        "SELECT COUNT(*) FROM urls WHERE status = 'VERIFIED' AND batch_id IS NULL"
                    ).fetchone()[0]
                )
        except Exception as exc:
            logger.warning("Failed to count queued verified links: %s", exc)
            return 0

    def _seconds_until_next_post(self) -> float:
        allowed, wait = spacing_ok(self._last_post_monotonic, time.monotonic())
        return 0.0 if allowed else wait

    def _note_post_time(self) -> None:
        """Record a post attempt in BOTH clocks; the wall clock is what survives a restart."""
        self._last_post_monotonic = time.monotonic()
        self._last_post_wall = time.time()

    def _write_manual_payload(self, payload: Payload, links: list[str]) -> None:
        out_dir = self.export_dir / "autosubmit_queue"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%S")
        body = "\n".join(links)
        (out_dir / f"post_{stamp}_batch{payload.batch_id}.txt").write_text(body + "\n", encoding="utf-8")
        (out_dir / f"post_{stamp}_batch{payload.batch_id}.json").write_text(
            json.dumps(
                {
                    "batch_id": payload.batch_id,
                    "links": links,
                    "count": len(links),
                    "note": "Paste into the IMPHNEN bulk form (one link per line, max 20).",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        # Park state is tracked on the batches row ONLY. Never write urls.status here: a 'STAGED' row is
        # invisible to the status='VERIFIED' submit pool and would be leaked forever.
        self._mark_batch_phase(payload.batch_id, "PARKED")

    def _abandon_payload(self, payload: Payload, reason: str, *, phase: str) -> None:
        """Definitive failure (duplicate/invalid): release the reservation, never re-send those links."""
        keys = [link.removeprefix("https://").removeprefix("http://") for link in payload.links]
        keys = [k for k in keys if k]
        try:
            # Clear batch_id for every row of this batch, then take them out of the VERIFIED pool so they
            # can never be posted again as a cross-post duplicate.
            with self.db._connect() as conn:
                conn.execute("UPDATE urls SET batch_id = NULL WHERE batch_id = ?", (payload.batch_id,))
            if keys:
                self.db.bulk_mark_status(keys, "CLAIMED_OTHER")
        except Exception as exc:
            logger.warning("Failed to abandon duplicate batch #%s: %s", payload.batch_id, exc)
        self._mark_batch_phase(payload.batch_id, phase)
        payload.state = STATE_DUPLICATE
        payload.last_error = reason

    def _mark_batch_phase(self, batch_id: int, phase: str) -> None:
        """Write the phase on the ``batches`` row only (never mirrors into ``urls.status``)."""
        phase = phase.upper()
        helper = getattr(self.db, "mark_batch_phase", None)
        try:
            if callable(helper):
                helper(batch_id, phase)
                return
        except Exception as exc:
            logger.warning("mark_batch_phase helper failed for batch #%s: %s", batch_id, exc)
        try:
            with self.db._connect() as conn:
                conn.execute("UPDATE batches SET status = ? WHERE id = ?", (phase, int(batch_id)))
        except Exception as exc:
            logger.warning("Failed to update batch phase for batch #%s: %s", batch_id, exc)

    def _payload_view(self, p: Payload) -> dict[str, Any]:
        return {
            "batch_id": p.batch_id,
            "count": len(p.links),
            "state": p.state,
            "attempted": p.attempted,
            "error": p.last_error,
            "links": p.links[:MAX_LINKS_PER_POST],
        }

    def _persist_state(self) -> None:
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            payloads = [p.to_state_dict() for p in self._payloads[-200:]]
            data = {
                "version": STATE_VERSION,
                "sent": self._sent,
                "manual": self._manual,
                "failed": self._failed,
                "duplicate": self._duplicate,
                "started_at": self._started_at,
                "last_post_wall": self._last_post_wall,
                "payloads": payloads,
            }
            tmp = self._state_path.with_suffix(self._state_path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.replace(tmp, self._state_path)  # atomic: a crash never leaves half a state file
        except Exception as exc:
            logger.warning("Failed to persist autosubmit state to %s: %s", self._state_path, exc)

    def _load_state(self) -> None:
        try:
            if not self._state_path.is_file():
                return
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            self._sent = _as_int(data.get("sent"))
            self._manual = _as_int(data.get("manual"))
            self._failed = _as_int(data.get("failed"))
            self._duplicate = _as_int(data.get("duplicate"))
            self._started_at = str(data.get("started_at") or "")
            self._last_post_wall = _as_float(data.get("last_post_wall"))
            self._restore_last_post_monotonic()
            restored: list[Payload] = []
            for raw in data.get("payloads") or []:
                if isinstance(raw, dict):
                    payload = Payload.from_state_dict(raw)
                    if payload is not None:
                        restored.append(payload)
            self._payloads = restored
        except Exception:
            # A corrupt state file must never stop the controller from coming up.
            self._payloads = []

    def _restore_last_post_monotonic(self) -> None:
        """Convert the persisted wall-clock post time into the monotonic clock of THIS process.

        Without this, a restart reset the gap to "no previous post" and two posts could land <3s apart,
        which violates the official rule.
        """
        self._last_post_monotonic = None
        wall = self._last_post_wall
        if not wall:
            return
        elapsed = time.time() - wall
        if elapsed < 0:
            # Wall clock moved backwards (clock sync / DST / manual change): be conservative and assume a
            # post just happened, so the full gap is still enforced.
            self._last_post_monotonic = time.monotonic()
            return
        if elapsed >= 3600:
            return  # stale state from a previous day: the gap is long satisfied
        if elapsed >= MIN_SECONDS_BETWEEN_POSTS:
            return
        self._last_post_monotonic = time.monotonic() - elapsed

    # ------------------------------------------------------------ reconciliation
    def _reconcile_with_db(self) -> None:
        """Make memory and Vault agree after a restart: no reserved row may become invisible.

        * Refresh links/state of restored payloads from the DB (a batch may have been posted or released
          by another process while we were down).
        * Adopt batches that are still PENDING/STAGED/PARKED and still hold reserved VERIFIED rows: those
          are pending work, not lost work (covers a crash before the state file was written).
        * Recover legacy rows stranded at ``urls.status='STAGED'`` by the old park bug back into the pool.
        """
        try:
            self._recover_legacy_staged_rows()
            self._refresh_restored_payloads()
            self._adopt_orphan_batches()
        except Exception as exc:  # reconciliation is best-effort, never fatal
            emit_log("autosubmit", f"State reconciliation skipped: {type(exc).__name__}: {exc}", "WARN")

    def _recover_legacy_staged_rows(self) -> None:
        """Un-leak rows parked by the old bug, which set ``urls.status='STAGED'`` and left them invisible."""
        try:
            with self.db._connect() as conn:
                rows = conn.execute("SELECT canonical_key FROM urls WHERE status = 'STAGED'").fetchall()
            keys = [r[0] for r in rows]
            if not keys:
                return
            self.db.bulk_mark_status(keys, "VERIFIED")
            emit_log(
                "autosubmit",
                f"Recovered {len(keys)} link(s) stranded at urls.status='STAGED' back to VERIFIED.",
                "WARN",
            )
        except Exception as exc:
            logger.warning("Failed to recover legacy STAGED rows: %s", exc)

    def _batch_rows(self, batch_id: int) -> list[dict[str, Any]]:
        try:
            with self.db._connect() as conn:
                return [
                    dict(r)
                    for r in conn.execute(
                        "SELECT canonical_key, status FROM urls WHERE batch_id = ? ORDER BY canonical_key",
                        (int(batch_id),),
                    ).fetchall()
                ]
        except Exception as exc:
            logger.warning("Failed to read rows for batch #%s: %s", batch_id, exc)
            return []

    def _batch_phase(self, batch_id: int) -> str:
        try:
            with self.db._connect() as conn:
                row = conn.execute("SELECT status FROM batches WHERE id = ?", (int(batch_id),)).fetchone()
                return str(row[0]).upper() if row else ""
        except Exception as exc:
            logger.warning("Failed to read phase for batch #%s: %s", batch_id, exc)
            return ""

    def _refresh_restored_payloads(self) -> None:
        kept: list[Payload] = []
        for p in self._payloads:
            if p.is_terminal:
                kept.append(p)  # keep for status display; terminal payloads own nothing
                continue
            phase = self._batch_phase(p.batch_id)
            rows = self._batch_rows(p.batch_id)
            if phase in ("SUBMITTED",) and p.state != STATE_SENT:
                p.state = STATE_SENT
                kept.append(p)
                continue
            if phase in ("RELEASED", "DUPLICATE") or not rows:
                # Nothing is reserved for this batch anymore: there is no work to recover.
                if p.state != STATE_MANUAL:
                    p.state = STATE_RELEASED
                kept.append(p)
                continue
            p.links = [f"https://{r['canonical_key']}" for r in rows]
            if p.state == STATE_QUEUED:
                p.state = STATE_QUEUED  # still pending work, will be delivered after the gap
            elif p.state in (STATE_MANUAL, STATE_FAILED):
                # Parked or failed but still holding rows: keep it non-terminal so stop() releases it and a
                # subsequent start() can retry it rather than leaking the reservation.
                p.state = STATE_QUEUED if p.state == STATE_FAILED else STATE_MANUAL
            kept.append(p)
        self._payloads = kept

    def _adopt_orphan_batches(self) -> None:
        """Adopt DB batches that are still pending but have no in-memory payload (crash before persist)."""
        known = {p.batch_id for p in self._payloads}
        try:
            with self.db._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT b.id AS id, b.status AS status, COUNT(u.canonical_key) AS n
                    FROM batches b
                    JOIN urls u ON u.batch_id = b.id
                    WHERE b.status IN ('PENDING', 'STAGED', 'PARKED', 'MANUAL')
                      AND u.status = 'VERIFIED'
                    GROUP BY b.id
                    ORDER BY b.id
                    """
                ).fetchall()
        except Exception as exc:
            logger.warning("Failed to query orphan batches during reconciliation: %s", exc)
            return
        adopted = 0
        for r in rows:
            batch_id = int(r["id"])
            if batch_id in known:
                continue
            links = [f"https://{x['canonical_key']}" for x in self._batch_rows(batch_id)]
            if not links:
                continue
            self._payloads.append(
                Payload(batch_id=batch_id, links=links, created_at=time.time(), state=STATE_QUEUED)
            )
            adopted += 1
        if adopted:
            emit_log(
                "autosubmit",
                f"Recovered {adopted} pending batch(es) from the Vault after restart (links were reserved, not lost).",
                "INFO",
            )
            self._persist_state()


@dataclass(slots=True)
class PostResult:
    ok: bool
    status_code: int = 0
    reason: str = ""
    needs_human: bool = False
    duplicate: bool = False   # definitive "already taken / invalid" answer: release, never re-send


class HttpFormDriver:
    """Optional auto-POST driver. Refuses to run unless the form contract is fully mapped."""

    def __init__(self, config: SubmitFormConfig, client_factory: Any | None = None) -> None:
        self.config = config
        # Injection seam for tests / alternative transports; defaults to httpx.AsyncClient.
        self._client_factory = client_factory

    async def post(self, links: list[str], note: str = "") -> PostResult:
        cfg = self.config
        if not cfg.can_post:
            return PostResult(False, reason="form belum dipetakan atau sesi login belum diambil", needs_human=True)
        if not cfg.link_separator:
            return PostResult(False, reason="pemisah link kosong", needs_human=True)
        if not links:
            return PostResult(False, reason="tidak ada link untuk dikirim", needs_human=True)

        # A note is only legal on a single-link post, max 140 chars. Never let a bad note block the post:
        # drop it instead.
        clean_note = (note or "").strip()
        if clean_note:
            violation = note_violation(clean_note, len(links))
            if violation or not cfg.note_field:
                emit_log(
                    "autosubmit",
                    f"Note dropped before post ({violation or 'note_field belum dipetakan'}).",
                    "WARN",
                )
                clean_note = ""

        payload: dict[str, str] = dict(cfg.extra_fields)
        payload[cfg.links_field] = cfg.link_separator.join(links)
        payload[cfg.submit_field] = cfg.submit_value or "1"
        if clean_note and cfg.note_field:
            payload[cfg.note_field] = clean_note

        if self._client_factory is not None:
            client_cm = self._client_factory()
        else:
            import httpx

            client_cm = httpx.AsyncClient(
                timeout=30.0, follow_redirects=False, headers=cfg.build_headers()
            )
        try:
            async with client_cm as client:
                resp = await client.post(cfg.form_action, data=payload)
                if resp.status_code in (301, 302, 303, 307, 308):
                    headers = getattr(resp, "headers", None) or {}
                    loc = str(headers.get("location") or headers.get("Location") or "").strip()
                    if not loc:
                        return PostResult(
                            False,
                            resp.status_code,
                            f"HTTP {resp.status_code} redirect tanpa header Location",
                            needs_human=True,
                        )
                    base_url = str(getattr(resp, "url", cfg.form_action) or cfg.form_action)
                    next_url = urljoin(base_url, loc)
                    next_parts = urlsplit(next_url)
                    orig_parts = urlsplit(cfg.form_action)
                    if _LOGIN_PATH_RE.search(next_parts.path or ""):
                        return PostResult(
                            False,
                            resp.status_code,
                            "sesi login kedaluwarsa (redirect ke halaman login)",
                            needs_human=True,
                        )
                    same_origin = (
                        next_parts.scheme.lower() == orig_parts.scheme.lower()
                        and next_parts.netloc.lower() == orig_parts.netloc.lower()
                    )
                    if not same_origin:
                        return PostResult(
                            False,
                            resp.status_code,
                            f"redirect lintas domain tidak diikuti ({next_parts.netloc})",
                            needs_human=True,
                        )
                    try:
                        validate_target_url(next_url)
                    except SSRFBlockedError as exc:
                        return PostResult(
                            False,
                            resp.status_code,
                            f"redirect diblokir SSRF guard: {exc}",
                            needs_human=True,
                        )
                    if hasattr(client, "get"):
                        resp = await client.get(next_url)
        except Exception as exc:  # transport-level: park instead of retrying blindly
            return PostResult(False, reason=f"transport: {type(exc).__name__}", needs_human=True)

        raw_html = resp.text or ""
        raw_lower = raw_html.lower()
        visible_text = _extract_visible_text(raw_html)
        visible_head = visible_text[:2500]

        if resp.status_code in (401, 403, 419, 440):
            return PostResult(False, resp.status_code, "sesi login kedaluwarsa / tidak valid", needs_human=True)
        if _PASSWORD_INPUT_RE.search(raw_html) and _SESSION_EXPIRED_RE.search(visible_head):
            return PostResult(False, resp.status_code, "sesi login kedaluwarsa / halaman login terdeteksi", needs_human=True)
        if _SESSION_EXPIRED_RE.search(visible_head) and not _first_match(visible_text, _SUCCESS_PATTERNS):
            return PostResult(False, resp.status_code, "sesi login kedaluwarsa / tidak valid", needs_human=True)
        if any(marker in raw_lower for marker in ("cf-challenge", "challenge-platform", "captcha", "turnstile")):
            return PostResult(False, resp.status_code, "CAPTCHA/Cloudflare challenge terdeteksi", needs_human=True)
        if resp.status_code >= 400:
            return PostResult(False, resp.status_code, f"HTTP {resp.status_code}", needs_human=False)

        # Success must be PROVEN by a positive marker on visible text (HTML tags/scripts/styles stripped
        # to eliminate class="btn-success" and navbar false positives). Duplicate/invalid wording always wins.
        duplicate_reason = _first_match(visible_text, _DUPLICATE_PATTERNS)
        if duplicate_reason:
            return PostResult(
                False,
                resp.status_code,
                f"form menolak: '{duplicate_reason}'",
                needs_human=False,
                duplicate=True,
            )
        success_marker = _first_match(visible_text, _SUCCESS_PATTERNS)
        if success_marker:
            return PostResult(True, resp.status_code, f"success marker '{success_marker}'")
        return PostResult(
            False,
            resp.status_code,
            "respons HTTP 2xx tanpa penanda sukses yang jelas — tidak diklaim terkirim",
            needs_human=True,
        )


def _extract_visible_text(raw_html: str) -> str:
    """Strip <script>/<style>/<noscript> blocks and HTML tags before matching response markers."""
    if not raw_html:
        return ""
    stripped = _SCRIPT_STYLE_RE.sub(" ", raw_html)
    stripped = _HTML_TAG_RE.sub(" ", stripped)
    stripped = html.unescape(stripped)
    return re.sub(r"\s+", " ", stripped).strip()


def _first_match(body: str, patterns: tuple[re.Pattern[str], ...]) -> str:
    for pat in patterns:
        found = pat.search(body or "")
        if found:
            return found.group(0).strip()
    return ""


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except Exception:
        return 0


def _as_float(value: Any) -> float | None:
    try:
        if value is None:
            return None
        return float(value)
    except Exception:
        return None


def _utc_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
