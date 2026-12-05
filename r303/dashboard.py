"""FastAPI R303 Anti-Judol Workbench for R303 OS // v3.2 (WebGL Three.js 3D Unified Network + Asyncio Instant-Cancel)."""

from __future__ import annotations

import asyncio
import csv
import importlib.util
import io
import json
import os
import secrets
import threading
import time
from collections.abc import Awaitable, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from r303 import pipeline
from r303.ai_verifier import run_deep_forensic_second_opinion, test_second_opinion_health
from r303.arsenal import (
    build_deep_osint_dossier,
    get_arsenal_status,
    run_arsenal_tool,
)
from r303.autosubmitter import AutosubmitController, SubmitFormConfig
from r303.config import (
    ensure_windows_utf8_and_proactor,
    kill_active_job_subprocesses,
    resolve_binary,
    settings,
)
from r303.hackathon303.dossier_builder import (
    calculate_submission_score,
    validate_submission,
)
from r303.hackathon303.netra_client import (
    DEFAULT_NETRA_RPM,
    NETRA_ENDPOINT,
    NETRA_MODEL,
    NetraClient,
    TokenBucketRateLimiter,
)
from r303.deepseek_chat_ui import DEEPSEEK_CHAT_HTML
from r303.db import VaultDB
from r303.engines.feed_harvester import run_feed_harvester
from r303.engines.goldmine_pivots import run_goldmine_pivots
from r303.engines.gov_edu_hunter import run_gov_edu_hunter
from r303.engines.mirror_expander import run_mirror_expander
from r303.engines.verifier import run_multipass_verification, run_verifier
from r303.telemetry import clear_logs, emit_log, get_logs_since
from r303.trustpositif import TrustPositifCache
from r303.workbench_ui import WORKBENCH_HTML

ensure_windows_utf8_and_proactor()


class BatchCreateRequest(BaseModel):
    size: int = 20
    tier: int | None = None
    category: str | None = "ALL"
    only_bounty_locked: bool = False


class BatchStatusRequest(BaseModel):
    status: str


class UrlStatusRequest(BaseModel):
    canonical_key: str
    status: str


class BulkUrlsRequest(BaseModel):
    action: str
    canonical_keys: list[str]


class TargetPivotRequest(BaseModel):
    canonical_key: str
    action: str


class EngineRunRequest(BaseModel):
    limit: int = 120
    use_stealth: bool = False
    use_ai: bool = True


class ArsenalRunRequest(BaseModel):
    tool_id: str
    target: str = ""
    ingest_to_vault: bool = True


class ValidateUrlsRequest(BaseModel):
    raw_text: str
    auto_verify_3x: bool = True


class SettingsUpdateRequest(BaseModel):
    updates: dict[str, str]


class AutosubmitStartRequest(BaseModel):
    duration_minutes: float = 24 * 60
    form_action: str = ""
    links_field: str = "links"
    submit_field: str = ""
    submit_value: str = ""
    link_separator: str = "\n"
    note_field: str = ""
    cookie: str = ""
    referer: str = ""


class DeepSeekChatMessage(BaseModel):
    role: str
    content: str


class DeepSeekChatRequest(BaseModel):
    messages: list[DeepSeekChatMessage]
    with_context: bool = True
    temperature: float = 0.3
    max_tokens: int = 2048


_DEEPSEEK_CHAT_ALLOWED_ROLES = frozenset({"user", "assistant"})
_DEEPSEEK_CHAT_MAX_MESSAGES = 50
_DEEPSEEK_CHAT_MAX_MSG_CHARS = 16000
_DEEPSEEK_CHAT_MAX_TOTAL_CHARS = 64000


_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ALLOWED_SEC_FETCH_SITES = frozenset({"same-origin", "same-site", "none"})
_ALLOWED_LLM_BASE_HOSTS = frozenset({
    "api.deepseek.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
})
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_H303_GO_BINARIES: tuple[str, ...] = (
    "subfinder",
    "dnsx",
    "pd-httpx",
    "katana",
    "gau",
    "xurlfind3r",
    "certstream-server-go",
    "uncover",
    "tlsx",
    "cdncheck",
    "asnmap",
    "gowitness",
)


def _read_json_safe(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


_H303_OPTIONAL_TOOLS: tuple[tuple[str, str], ...] = (
    ("urlscan", "binary"),
    ("gitleaks", "binary"),
    ("androguard", "python"),
)


def _h303_go_binaries_status() -> list[dict[str, Any]]:
    statuses: list[dict[str, Any]] = []
    for name in _H303_GO_BINARIES:
        resolved = settings.pd_httpx_bin if name == "pd-httpx" else resolve_binary(name, settings.go_bin_dir)
        statuses.append({"name": name, "installed": bool(resolved)})
    return statuses


def _h303_optional_tools_status() -> list[dict[str, Any]]:
    statuses: list[dict[str, Any]] = []
    for name, kind in _H303_OPTIONAL_TOOLS:
        if kind == "binary":
            installed = bool(resolve_binary(name, settings.go_bin_dir, allow_path_fallback=True))
        else:
            installed = importlib.util.find_spec(name) is not None
        statuses.append({"name": name, "kind": kind, "installed": installed})
    return statuses


def _h303_scan_submissions(submissions_dir: Path) -> list[dict[str, Any]]:
    if not submissions_dir.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for sub_dir in sorted(submissions_dir.iterdir(), key=lambda p: p.name):
        if not sub_dir.is_dir():
            continue
        claims_path = sub_dir / "claims.json"
        pdf_path = sub_dir / "dossier.pdf"
        ledger_path = sub_dir / "abuse_ledger.json"
        if not claims_path.is_file() and not pdf_path.is_file():
            continue

        claims_obj = _read_json_safe(claims_path) if claims_path.is_file() else None
        claims_dict = claims_obj if isinstance(claims_obj, dict) else {}
        claims_list = claims_dict.get("claims") if isinstance(claims_dict.get("claims"), list) else []

        score_obj = calculate_submission_score(claims_list)
        if claims_path.is_file():
            try:
                val = validate_submission(claims_path, pdf_path if pdf_path.is_file() else None)
                valid = val.valid
                errors = val.errors
                warnings = val.warnings
            except Exception as exc:
                valid = False
                errors = [f"Validation error: {exc}"]
                warnings = []
        else:
            valid = False
            errors = ["Missing claims.json"]
            warnings = []

        ledger = _read_json_safe(ledger_path) if ledger_path.is_file() else None
        ledger_dict = ledger if isinstance(ledger, dict) else {}
        ledger_tickets = ledger_dict.get("tickets") if isinstance(ledger_dict.get("tickets"), list) else []
        claim_refs = [
            {"rail": c.get("item_code"), "ref_id": c.get("ref_id"), "status": "claimed"}
            for c in claims_list
            if isinstance(c, dict) and str(c.get("ref_id") or "").strip()
        ]
        seen_refs: set[str] = set()
        tickets: list[dict[str, Any]] = []
        for t in ledger_tickets + claim_refs:
            if not isinstance(t, dict):
                continue
            rid = str(t.get("ref_id") or "").strip()
            if not rid or rid in seen_refs:
                continue
            seen_refs.add(rid)
            tickets.append({
                "rail": str(t.get("rail") or "-"),
                "ref_id": rid,
                "status": str(t.get("status") or "recorded"),
            })

        pdf_size = pdf_path.stat().st_size if pdf_path.is_file() else 0
        entries.append({
            "bundle_dir": sub_dir.name,
            "submission_id": str(claims_dict.get("submission_id") or sub_dir.name),
            "seed_domain": str(claims_dict.get("seed_domain") or ""),
            "category_claim": str(claims_dict.get("category_claim") or ""),
            "found_at": str(claims_dict.get("found_at") or ""),
            "cluster_domains_count": len(claims_dict.get("cluster_claim") or []) + (1 if claims_dict.get("seed_domain") else 0),
            "has_pdf": pdf_path.is_file(),
            "pdf_size_bytes": pdf_size,
            "has_claims": claims_path.is_file(),
            "lampiran_c_valid": valid,
            "validation_errors": errors,
            "validation_warnings": warnings,
            "raw_score": score_obj.raw_total,
            "capped_score": score_obj.capped_total,
            "highest_act_item": score_obj.highest_act_item,
            "ticket_count": len(tickets),
            "tickets": tickets,
            "free_updates_used": int(ledger_dict.get("free_updates_used") or 0),
            "max_free_updates": int(ledger_dict.get("max_free_updates") or 5),
        })
    return entries


def _extract_hostname(raw: str, *, is_url: bool = False) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    try:
        parsed = urlparse(val if is_url else f"http://{val}")
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


def _csv_safe(val: Any) -> Any:
    if isinstance(val, str) and val:
        stripped = val.lstrip(" ")
        if val[0] in _CSV_FORMULA_PREFIXES or (stripped and stripped[0] in _CSV_FORMULA_PREFIXES):
            return "'" + val
    return val


_JOB_LOCK = threading.Lock()
_JOB_SEQ = 0
_CURRENT_STOP: threading.Event | None = None
_BG_TASKS_LOCK = threading.Lock()
_BG_TASKS: set[Future[Any]] = set()
_JOB_STATE: dict[str, Any] = {
    "job_id": 0,
    "task": None,
    "running": False,
    "engine": None,
    "stage": 5,
    "started_at": None,
    "finished_at": None,
    "last_result": None,
    "error": None,
}


def _has_active_bg_threads() -> bool:
    with _BG_TASKS_LOCK:
        done_futs = [f for f in _BG_TASKS if f.done()]
        for f in done_futs:
            _BG_TASKS.discard(f)
        return bool(_BG_TASKS)

DASHBOARD_HTML = WORKBENCH_HTML


def _public_job_view() -> dict[str, Any]:
    with _JOB_LOCK:
        return {
            "running": _JOB_STATE["running"],
            "engine": _JOB_STATE["engine"],
            "stage": _JOB_STATE["stage"],
            "started_at": _JOB_STATE["started_at"],
            "finished_at": _JOB_STATE["finished_at"],
            "last_result": _JOB_STATE["last_result"],
            "error": _JOB_STATE["error"],
        }


def _set_job_stage(job_id: int, stage: int) -> None:
    with _JOB_LOCK:
        if _JOB_STATE.get("job_id") == job_id and _JOB_STATE["running"]:
            _JOB_STATE["stage"] = stage


async def _run_bounded_step(
    step_label: str,
    step_stop: threading.Event,
    step_timeout_sec: float,
    step_fn: Callable[..., Any],
    /,
    *args: Any,
    **kwargs: Any,
) -> Any:
    """Run a sync engine function in a worker thread with strict asyncio.wait_for timeout and instant cancellation."""
    if step_stop.is_set():
        raise asyncio.CancelledError()
    bg_fut: Future[Any] = Future()
    with _BG_TASKS_LOCK:
        _BG_TASKS.add(bg_fut)

    def _tracked_step() -> Any:
        try:
            return step_fn(*args, **kwargs)
        finally:
            if not bg_fut.done():
                bg_fut.set_result(None)
            with _BG_TASKS_LOCK:
                _BG_TASKS.discard(bg_fut)

    try:
        return await asyncio.wait_for(asyncio.to_thread(_tracked_step), timeout=step_timeout_sec)
    except asyncio.TimeoutError:
        emit_log("system", f"Step '{step_label}' reached {step_timeout_sec:.0f}s time budget; advancing cleanly.", "WARN")
        return {"found": 0, "inserted": 0, "timed_out": True}


def _start_async_job(
    name: str,
    initial_stage: int,
    coro_builder: Callable[[int, threading.Event], Awaitable[Any]],
) -> dict[str, Any]:
    global _JOB_SEQ, _CURRENT_STOP
    with _JOB_LOCK:
        if _JOB_STATE["running"]:
            raise HTTPException(status_code=409, detail=f"Task sedang berjalan: {_JOB_STATE['engine']}")
        if _has_active_bg_threads():
            raise HTTPException(
                status_code=409,
                detail="Previous engine thread is still finishing; retry shortly",
            )
        _JOB_SEQ += 1
        my_job_id = _JOB_SEQ
        stop_ev = threading.Event()
        _CURRENT_STOP = stop_ev
        _JOB_STATE.update({
            "job_id": my_job_id,
            "task": None,
            "running": True,
            "engine": name,
            "stage": initial_stage,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "last_result": None,
            "error": None,
        })

    async def _runner() -> None:
        ensure_windows_utf8_and_proactor()
        try:
            res = await coro_builder(my_job_id, stop_ev)
            with _JOB_LOCK:
                if _JOB_STATE.get("job_id") == my_job_id:
                    _JOB_STATE["last_result"] = res
                    _JOB_STATE["stage"] = 5
            emit_log("system", f"Task '{name}' selesai dengan sukses.", "LOCK")
        except asyncio.CancelledError:
            stop_ev.set()
            kill_active_job_subprocesses()
            emit_cancel = False
            with _JOB_LOCK:
                if _JOB_STATE.get("job_id") == my_job_id and _JOB_STATE["running"]:
                    _JOB_STATE["running"] = False
                    _JOB_STATE["stage"] = 0
                    _JOB_STATE["finished_at"] = datetime.now(timezone.utc).isoformat()
                    emit_cancel = True
            if emit_cancel:
                emit_log("autopilot", "[autopilot] Task cancelled immediately by user.", "WARN")
            raise
        except Exception as exc:
            emit_log("system", f"Background task {name} error: {exc}", "WARN")
            with _JOB_LOCK:
                if _JOB_STATE.get("job_id") == my_job_id:
                    _JOB_STATE["error"] = str(exc)
        finally:
            with _JOB_LOCK:
                if _JOB_STATE.get("job_id") == my_job_id and _JOB_STATE["running"]:
                    _JOB_STATE["running"] = False
                    _JOB_STATE["stage"] = 5
                    _JOB_STATE["finished_at"] = datetime.now(timezone.utc).isoformat()

    task = asyncio.get_running_loop().create_task(_runner())
    with _JOB_LOCK:
        if _JOB_STATE.get("job_id") == my_job_id:
            _JOB_STATE["task"] = task

    return {"ok": True, "started": True, "engine": name}


# ---------------------------------------------------------------------------
# Realtime server-push plumbing for /ws/live
#
# The dashboard used to poll /api/stats, /api/logs and /api/jobs on short timers.
# /api/stats alone rebuilds the whole 3D graph (1.6-2.0s on the demo vault), so the
# requests queued up during a live demo. The socket below pushes one compact frame
# per tick instead, and the expensive stats build is cached so REST clients rarely
# pay for it either.
# ---------------------------------------------------------------------------

_LIVE_TICK_SECONDS = 1.75
_LIVE_FRAME_NODE_LIMIT = 80
_STATS_CACHE_TTL_SECONDS = 10.0

# Dedicated pool for the ~10ms live-counter queries. Kept separate from the
# default executor, which the discovery pipeline saturates with scrapers.
_LIVE_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="r303-live")

_STATS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_STATS_CACHE_LOCK = threading.Lock()
_STATS_BUILD_LOCK = threading.Lock()


def _cached_full_stats(vault: VaultDB, ttl: float = _STATS_CACHE_TTL_SECONDS) -> dict[str, Any]:
    """Full ``vault.get_stats()`` payload, re-used for ``ttl`` seconds.

    A single build lock means N simultaneous callers trigger ONE expensive graph
    rebuild (and the rest are served from cache), which is what removes the
    request pile-up during the demo moment.
    """
    key = str(vault.db_path)
    now = time.monotonic()
    with _STATS_CACHE_LOCK:
        hit = _STATS_CACHE.get(key)
        if hit is not None and (now - hit[0]) < ttl:
            return hit[1]

    with _STATS_BUILD_LOCK:
        with _STATS_CACHE_LOCK:
            hit = _STATS_CACHE.get(key)
            if hit is not None and (time.monotonic() - hit[0]) < ttl:
                return hit[1]
        value = vault.get_stats()
        with _STATS_CACHE_LOCK:
            _STATS_CACHE[key] = (time.monotonic(), value)
        return value


def _cheap_stats(vault: VaultDB) -> dict[str, Any]:
    """Compact, indexed-only vault counters (~10ms) for the live socket.

    Deliberately avoids ``get_stats()``: no graph rebuild, no favicon/TLS scans,
    no TrustPositif file read. Every query below is a COUNT / GROUP BY over
    indexed columns, safe to run every ~2s.
    """
    with vault._connect() as conn:
        total = int(conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0])
        by_status = {
            str(r[0]): int(r[1])
            for r in conn.execute("SELECT status, COUNT(*) FROM urls GROUP BY status").fetchall()
        }
        by_grade = {
            str(r[0]): int(r[1])
            for r in conn.execute("SELECT verify_grade, COUNT(*) FROM urls GROUP BY verify_grade").fetchall()
        }
        by_category = {
            str(r[0]): int(r[1])
            for r in conn.execute("SELECT category, COUNT(*) FROM urls GROUP BY category").fetchall()
        }
        tier1_ready = int(
            conn.execute(
                "SELECT COUNT(*) FROM urls WHERE status = 'VERIFIED' AND tier = 1 AND batch_id IS NULL"
            ).fetchone()[0]
        )
        tier2_ready = int(
            conn.execute(
                "SELECT COUNT(*) FROM urls WHERE status = 'VERIFIED' AND tier = 2 AND batch_id IS NULL"
            ).fetchone()[0]
        )
        bounty_locked_ready = int(
            conn.execute(
                "SELECT COUNT(*) FROM urls WHERE status = 'VERIFIED' "
                "AND verify_grade = 'BOUNTY_LOCKED_3X' AND batch_id IS NULL"
            ).fetchone()[0]
        )

    verified_total = by_status.get("VERIFIED", 0)
    submitted_total = by_status.get("SUBMITTED", 0)
    return {
        "total": total,
        "verified_total": verified_total,
        "bounty_locked_ready": bounty_locked_ready,
        "bounty_locked_total": by_grade.get("BOUNTY_LOCKED_3X", 0),
        "tier1_ready": tier1_ready,
        "tier2_ready": tier2_ready,
        "candidate": by_status.get("CANDIDATE", 0),
        "submitted": submitted_total,
        "submitted_total": submitted_total,
        "dead_or_rejected": by_status.get("DEAD", 0) + by_status.get("REJECTED", 0),
        "by_status": by_status,
        "by_grade": by_grade,
        "by_category": by_category,
    }


def _recent_discovered(vault: VaultDB, after_rowid: int, limit: int = _LIVE_FRAME_NODE_LIMIT) -> list[dict[str, Any]]:
    """Newest rows above ``after_rowid`` (rowid = insertion order), oldest first.

    New rows always get a higher rowid (``INSERT ... ON CONFLICT DO NOTHING``),
    so this is an index-ordered range probe, not a sort.
    """
    with vault._connect() as conn:
        rows = conn.execute(
            """
            SELECT rowid AS row_id, canonical_key, host, root_domain, category,
                   heuristic_score, discovered_at, status, tier, verify_grade
            FROM urls
            WHERE rowid > ?
            ORDER BY rowid DESC
            LIMIT ?
            """,
            (int(after_rowid), int(limit)),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def _max_rowid(vault: VaultDB) -> int:
    with vault._connect() as conn:
        return int(conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM urls").fetchone()[0])


class _PipelineStatusCache:
    """Loop-independent snapshot of ``pipeline.status()``.

    The orchestrator's engine coroutines (hundreds of concurrent httpx/DNS
    tasks) saturate the event loop during a cycle, so even a pure in-memory
    ``pipeline.status()`` call from a route can wait ~5s. This daemon thread
    refreshes the dict once a second and routes read the snapshot instead, so
    the HUD's Start/Stop button and live pill stay responsive during discovery.
    """

    def __init__(self, refresh_seconds: float = 1.0) -> None:
        self._refresh = refresh_seconds
        self._lock = threading.Lock()
        self._snapshot: dict[str, Any] = pipeline.status()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    def get(self) -> dict[str, Any]:
        self._ensure_thread()
        with self._lock:
            return dict(self._snapshot)

    def refresh_now(self) -> dict[str, Any]:
        """Force a fresh snapshot (used right after start/stop actions)."""
        try:
            snap = pipeline.status()
            with self._lock:
                self._snapshot = snap
                return dict(snap)
        except Exception:
            return self.get()

    def _ensure_thread(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._run, name="r303-pipeline-status", daemon=True
        )
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                snap = pipeline.status()
                with self._lock:
                    self._snapshot = snap
            except Exception:
                pass
            self._stop.wait(self._refresh)


_PIPELINE_STATUS = _PipelineStatusCache()


class _LiveBroadcastHub:
    """One DB poll per tick, shared by every connected /ws/live client.

    The producer builds a frame ~every 1.75s and stores it as ``latest``. Each
    connection only awaits its own loop and forwards the frame when ``seq``
    advances. DB cost is flat no matter how many tabs watch the 3D view.

    The producer runs on its OWN dedicated thread, not ``asyncio.to_thread``:
    the default executor is shared with every engine/verification step the
    pipeline runs, so during a heavy discovery cycle a queued tick could wait
    seconds behind scrapers. The live view must keep ticking through that.
    """

    def __init__(self, vault: VaultDB) -> None:
        self._vault = vault
        self._lock = threading.Lock()
        self._clients = 0
        self._task: asyncio.Task[Any] | None = None
        self._thread: threading.Thread | None = None
        self._thread_stop = threading.Event()
        self._seq = 0
        self._latest: dict[str, Any] | None = None
        self._log_cursor = 0
        self._node_cursor = 0

    # -- subscription lifecycle -------------------------------------------------
    def open_client(self) -> None:
        should_start = False
        with self._lock:
            self._clients += 1
            if self._clients == 1:
                should_start = True
        if should_start:
            self._reset_cursors()
            task = asyncio.get_running_loop().create_task(self._run())
            with self._lock:
                self._task = task
            emit_log("live", "Realtime 3D WebSocket bridge armed: server-push live frames", "LOCK")

    def close_client(self) -> None:
        task_to_cancel: asyncio.Task[Any] | None = None
        became_idle = False
        with self._lock:
            self._clients = max(0, self._clients - 1)
            if self._clients == 0:
                self._thread_stop.set()
                task_to_cancel, self._task = self._task, None
                became_idle = True
        if task_to_cancel is not None and not task_to_cancel.done():
            task_to_cancel.cancel()
        if became_idle:
            emit_log("live", "Realtime 3D WebSocket bridge idle: no viewers connected", "WARN")

    @property
    def client_count(self) -> int:
        with self._lock:
            return self._clients

    @property
    def seq(self) -> int:
        return self._seq

    @property
    def latest(self) -> dict[str, Any] | None:
        return self._latest

    def _reset_cursors(self) -> None:
        logs = get_logs_since(since_id=0, limit=1)
        self._log_cursor = int(logs[-1]["id"]) if logs else 0
        self._node_cursor = _max_rowid(self._vault)

    # -- frame assembly ---------------------------------------------------------
    def _tick_frame(self) -> dict[str, Any]:
        """Runs on the hub's dedicated thread (SQLite work stays off the loop)."""
        events = get_logs_since(since_id=self._log_cursor, limit=200)
        if events:
            self._log_cursor = int(events[-1]["id"])

        new_nodes = _recent_discovered(self._vault, self._node_cursor)
        if new_nodes:
            # Jump the cursor to the newest rowid so a burst of discoveries is
            # not replayed frame-by-frame for minutes.
            self._node_cursor = max(int(n["row_id"]) for n in new_nodes)

        self._seq += 1
        return {
            "type": "frame",
            "seq": self._seq,
            "server_time": round(time.time(), 3),
            "pipeline": _PIPELINE_STATUS.get(),
            "job": _public_job_view(),
            "stats": _cheap_stats(self._vault),
            "events": events,
            "new_nodes": new_nodes,
        }

    def hello_frame(self) -> dict[str, Any]:
        """First frame for a freshly connected tab: full state, no animation backlog."""
        return {
            "type": "hello",
            "seq": self._seq,
            "server_time": round(time.time(), 3),
            "pipeline": _PIPELINE_STATUS.get(),
            "job": _public_job_view(),
            "stats": _cheap_stats(self._vault),
            "events": get_logs_since(since_id=0, limit=120),
            "new_nodes": [],
        }

    def _producer_thread(self, stop_ev: threading.Event) -> None:
        try:
            while not stop_ev.is_set():
                t0 = time.monotonic()
                try:
                    self._latest = self._tick_frame()
                except Exception as exc:  # keep the socket alive on transient DB hiccups
                    emit_log("live", f"Live frame build failed: {type(exc).__name__}: {exc}", "WARN")
                elapsed = time.monotonic() - t0
                stop_ev.wait(max(0.05, _LIVE_TICK_SECONDS - elapsed))
        finally:
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None

    async def _run(self) -> None:
        stop_ev = threading.Event()
        thread = threading.Thread(
            target=self._producer_thread,
            args=(stop_ev,),
            name="r303-live-hub",
            daemon=True,
        )
        with self._lock:
            if self._clients <= 0:
                return
            self._thread_stop.set()
            self._thread_stop = stop_ev
            self._thread = thread
        thread.start()
        try:
            # The async task only supervises the thread's lifetime.
            while True:
                with self._lock:
                    if self._clients <= 0 or self._thread is not thread:
                        break
                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            raise
        finally:
            stop_ev.set()
            with self._lock:
                if self._thread is thread:
                    self._thread = None
                if self._task is asyncio.current_task():
                    self._task = None


def create_app(db: VaultDB | None = None) -> FastAPI:
    vault = db or VaultDB()
    # Keep the submit ledger beside whichever vault this app serves (prod DB or a test tmp DB).
    autosubmit = AutosubmitController(vault, state_dir=vault.db_path.parent)
    csrf_token = secrets.token_urlsafe(24)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        autostart = os.environ.get("R303_AUTOSTART_PIPELINE") == "1"
        if autostart:
            pipeline.start()
            emit_log("pipeline", "Continuous discovery pipeline autostarted via R303_AUTOSTART_PIPELINE=1", "LOCK")
        try:
            yield
        finally:
            if autostart:
                await pipeline.stop()

    app = FastAPI(title="R303 OS // v3.2 Workbench", version="3.2.0", lifespan=_lifespan)
    app.state.csrf_token = csrf_token
    hub = _LiveBroadcastHub(vault)
    netra_chat_limiter = TokenBucketRateLimiter(rpm=DEFAULT_NETRA_RPM)
    static_dir = Path(__file__).resolve().parent / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.middleware("http")
    async def _local_security_guard(request: Request, call_next: Any) -> Response:
        host_hdr = request.headers.get("host", "")
        if _extract_hostname(host_hdr, is_url=False) not in _LOCAL_HOSTS:
            return JSONResponse({"detail": "Forbidden host header"}, status_code=403)

        if request.method.upper() in _MUTATING_METHODS:
            sfs = request.headers.get("sec-fetch-site")
            if sfs is not None and sfs.strip().lower() not in _ALLOWED_SEC_FETCH_SITES:
                return JSONResponse({"detail": "Cross-site request blocked"}, status_code=403)

            origin = request.headers.get("origin")
            referer = request.headers.get("referer")
            if origin is not None:
                if _extract_hostname(origin, is_url=True) not in _LOCAL_HOSTS:
                    return JSONResponse({"detail": "Forbidden origin"}, status_code=403)
                supplied = request.headers.get("x-r303-token", "")
                if not secrets.compare_digest(supplied, csrf_token):
                    return JSONResponse({"detail": "Missing or invalid CSRF token"}, status_code=403)
            if referer is not None:
                if _extract_hostname(referer, is_url=True) not in _LOCAL_HOSTS:
                    return JSONResponse({"detail": "Forbidden referer"}, status_code=403)

        return await call_next(request)

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return WORKBENCH_HTML.replace("__R303_CSRF_TOKEN__", csrf_token)

    @app.get("/deepseek-chat", response_class=HTMLResponse)
    def deepseek_chat_page() -> str:
        netra_configured = bool(os.environ.get("NETRA_API_KEY", "").strip())
        key_status = "SET" if netra_configured else "UNSET"
        key_class = "status-set" if netra_configured else "status-unset"
        return (
            DEEPSEEK_CHAT_HTML
            .replace("__R303_CSRF_TOKEN__", csrf_token)
            .replace("__NETRA_KEY_STATUS__", key_status)
            .replace("__NETRA_KEY_CLASS__", key_class)
        )

    @app.get("/favicon.ico")
    def favicon() -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="6" fill="#090B0E"/>'
            '<circle cx="16" cy="16" r="9" fill="none" stroke="#10B981" stroke-width="2.5"/>'
            '<circle cx="16" cy="16" r="3" fill="#10B981"/></svg>'
        )
        return Response(content=svg, media_type="image/svg+xml")

    @app.get("/api/stats")
    def api_stats() -> dict[str, Any]:
        return _cached_full_stats(vault)

    @app.get("/api/stats/live")
    async def api_stats_live() -> dict[str, Any]:
        """Compact counters for the realtime HUD (~10ms, no graph rebuild).

        Dispatched to a private executor so it can never queue behind the
        pipeline's scrapers in the shared default threadpool.
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(_LIVE_EXECUTOR, _cheap_stats, vault)

    # ------------------------------------------------------------------
    # Continuous discovery orchestrator control (r303.pipeline)
    # ------------------------------------------------------------------
    @app.get("/api/pipeline/status")
    async def api_pipeline_status() -> dict[str, Any]:
        # Snapshot served from a daemon thread, NOT a live pipeline.status() call:
        # the orchestrator saturates the event loop during a cycle, which used to
        # stall this route for ~5-7s right when the demo needs the HUD.
        return _PIPELINE_STATUS.get()

    @app.post("/api/pipeline/start")
    async def api_pipeline_start() -> dict[str, Any]:
        # pipeline.start() needs a running loop -> must be called from the async handler.
        state = pipeline.start()
        emit_log("pipeline", "Continuous discovery pipeline start requested from Workbench UI", "LOCK")
        return {"ok": True, **_PIPELINE_STATUS.refresh_now()}

    @app.post("/api/pipeline/stop")
    async def api_pipeline_stop() -> dict[str, Any]:
        await pipeline.stop()
        # Refresh the cached snapshot immediately so the HUD flips without waiting
        # for the next background poll to notice.
        return {"ok": True, **_PIPELINE_STATUS.refresh_now()}

    # ------------------------------------------------------------------
    # Realtime server-push: one frame ~every 1.75s (stats + logs + new nodes)
    # ------------------------------------------------------------------
    @app.websocket("/ws/live")
    async def ws_live(ws: WebSocket) -> None:
        origin = ws.headers.get("origin")
        if origin is not None and _extract_hostname(origin, is_url=True) not in _LOCAL_HOSTS:
            await ws.close(code=1008)
            return
        await ws.accept()
        hub.open_client()
        disconnected = asyncio.Event()
        last_seq = -1

        async def _drain_client() -> None:
            # Never cancel ws.receive() from the outside: Starlette's ASGI receive
            # stream is not safe to interrupt mid-await, so let it finish and signal.
            try:
                while True:
                    await ws.receive()
            except (WebSocketDisconnect, RuntimeError, ConnectionError):
                pass
            except Exception:
                pass
            finally:
                disconnected.set()

        reader = asyncio.create_task(_drain_client())
        try:
            await ws.send_json(hub.hello_frame())
            while True:
                frame = hub.latest
                if frame is not None and int(frame["seq"]) > last_seq:
                    last_seq = int(frame["seq"])
                    await ws.send_json(frame)
                    continue
                try:
                    await asyncio.wait_for(disconnected.wait(), timeout=0.25)
                    break
                except asyncio.TimeoutError:
                    continue
        except (WebSocketDisconnect, RuntimeError, ConnectionError):
            pass
        finally:
            reader.cancel()
            try:
                await reader
            except (asyncio.CancelledError, Exception):
                pass
            hub.close_client()
            try:
                await ws.close()
            except (RuntimeError, ConnectionError):
                pass

    @app.get("/api/logs")
    def api_logs(since: int = Query(default=0, ge=0), limit: int = Query(default=150, ge=1, le=500)) -> list[dict[str, Any]]:
        return get_logs_since(since_id=since, limit=limit)

    @app.get("/api/logs/stream")
    async def api_logs_stream(since: int = Query(default=0, ge=0)) -> StreamingResponse:
        async def _event_gen() -> Any:
            cursor = since
            for _ in range(120):
                batch = get_logs_since(since_id=cursor, limit=100)
                if batch:
                    cursor = batch[-1]["id"]
                    yield f"data: {json.dumps(batch)}\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(_event_gen(), media_type="text/event-stream")

    @app.post("/api/logs/clear")
    def api_logs_clear() -> dict[str, int]:
        return {"cleared": clear_logs()}

    @app.get("/api/urls")
    def api_urls(
        status: str | None = Query(default=None),
        tier: int | None = Query(default=None),
        category: str | None = Query(default=None),
        source: str | None = Query(default=None),
        favicon_hash: str | None = Query(default=None),
        root_domain: str | None = Query(default=None),
        gov_edu_only: bool = Query(default=False),
        cluster_id: str | None = Query(default=None),
        verify_grade: str | None = Query(default=None),
        search: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> list[dict[str, Any]]:
        return vault.query_urls(
            status=status,
            tier=tier,
            category=category,
            source=source,
            favicon_hash=favicon_hash,
            root_domain=root_domain,
            gov_edu_only=gov_edu_only,
            cluster_id=cluster_id,
            verify_grade=verify_grade,
            search=search,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/urls/detail")
    def api_url_detail(
        canonical_key: str = Query(...),
        allow_missing: bool = Query(default=False),
    ) -> dict[str, Any]:
        detail = vault.get_target_detail(canonical_key)
        if not detail:
            if allow_missing:
                return {"found": False, "canonical_key": canonical_key}
            raise HTTPException(status_code=404, detail="Target not found in Vault")
        detail["found"] = True
        return detail

    @app.post("/api/urls/status")
    def api_mark_url(req: UrlStatusRequest) -> dict[str, Any]:
        ok = vault.mark_url_status(req.canonical_key, req.status)
        if not ok:
            raise HTTPException(status_code=404, detail="URL not found")
        return {"ok": True, "canonical_key": req.canonical_key, "status": req.status.upper()}

    @app.post("/api/urls/bulk")
    async def api_bulk_urls(req: BulkUrlsRequest) -> dict[str, Any]:
        act = req.action.lower().strip()
        keys = [k.strip() for k in req.canonical_keys if k.strip()][:200]
        if not keys:
            return {"ok": True, "updated": 0}

        if act == "reject":
            cnt = await asyncio.to_thread(vault.bulk_mark_status, keys, "REJECTED")
            emit_log("vault", f"Bulk rejected {cnt} targets", "INFO")
            return {"ok": True, "action": act, "updated": cnt}
        if act == "claimed":
            cnt = await asyncio.to_thread(vault.bulk_mark_status, keys, "CLAIMED_OTHER")
            return {"ok": True, "action": act, "updated": cnt}
        if act == "verify_3x":
            capped = keys[:20]
            return _start_async_job(
                "bulk_verify_3x",
                3,
                lambda _jid, sev: _run_bounded_step(
                    "bulk_verify_3x",
                    sev,
                    20.0,
                    run_multipass_verification,
                    vault,
                    canonical_keys=capped,
                    limit=len(capped),
                    jitter_seconds=0.3,
                    use_stealth=False,
                    stop_event=sev,
                ),
            )
        if act == "expand_mirrors":
            capped = keys[:20]
            return _start_async_job(
                "bulk_mirror_expander",
                2,
                lambda _jid, sev: _run_bounded_step(
                    "bulk_mirror_expander",
                    sev,
                    15.0,
                    run_mirror_expander,
                    vault,
                    limit=len(capped),
                    seed_keys=capped,
                    stop_event=sev,
                ),
            )
        raise HTTPException(status_code=400, detail=f"Unsupported bulk action: {req.action}")

    @app.post("/api/urls/pivot")
    def api_url_pivot(req: TargetPivotRequest) -> dict[str, Any]:
        t0 = time.perf_counter()
        ckey = req.canonical_key.strip()
        act = req.action.lower().strip()
        detail = vault.get_target_detail(ckey)
        if not detail:
            raise HTTPException(status_code=404, detail="Target not found")

        if act == "reverify_3x":
            res = run_multipass_verification(vault, canonical_keys=[ckey], limit=1, jitter_seconds=0.3)
            updated = vault.get_target_detail(ckey) or detail
            return {
                "ok": True,
                "action": act,
                "elapsed_ms": int((time.perf_counter() - t0) * 1000),
                "summary": res,
                "verify_grade": updated.get("verify_grade"),
                "verify_passes": updated.get("verify_passes"),
                "status": updated.get("status"),
                "http_status": updated.get("http_status"),
                "score": updated.get("heuristic_score"),
            }
        if act == "inspect_scrapling":
            res = run_arsenal_tool(vault, tool_id="scrapling_stealth", target=ckey, ingest_to_vault=True)
            res["action"] = act
            return res
        if act == "full_xray":
            dossier = build_deep_osint_dossier(ckey, db=vault)
            dossier["action"] = act
            return dossier
        if act == "pivot_subfinder":
            res = run_arsenal_tool(vault, tool_id="subfinder", target=ckey, ingest_to_vault=True)
            res["action"] = act
            return res
        if act == "ai_opinion":
            opinion = run_deep_forensic_second_opinion(detail, fetch_live=True)
            opinion["action"] = act
            vault.update_verification(
                ckey,
                status=detail["status"],
                ai_confidence=opinion["confidence"],
                ai_reason=f"[{opinion['provider']}] {opinion['summary_id']}"[:300],
            )
            emit_log(
                "second-opinion",
                f"{ckey} -> {opinion['verdict']} (conf={opinion['confidence']:.2f}, mode={opinion['mode']})",
                "HIT",
            )
            return opinion

        raise HTTPException(status_code=400, detail=f"Unsupported pivot action: {req.action}")

    @app.get("/api/arsenal/status")
    def api_arsenal_status() -> dict[str, Any]:
        return get_arsenal_status()

    @app.post("/api/arsenal/run")
    def api_arsenal_run(req: ArsenalRunRequest) -> dict[str, Any]:
        try:
            return run_arsenal_tool(
                vault,
                tool_id=req.tool_id,
                target=req.target,
                ingest_to_vault=req.ingest_to_vault,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/api/clusters")
    def api_clusters() -> dict[str, Any]:
        return vault.get_clusters()

    @app.get("/api/graph")
    def api_graph(
        limit: int = Query(default=360, ge=20, le=500),
        include_singletons: bool = Query(default=False),
    ) -> dict[str, Any]:
        return vault.get_network_graph(limit_targets=limit, include_singletons=include_singletons)

    @app.post("/api/validate-urls")
    def api_validate_urls(req: ValidateUrlsRequest) -> dict[str, Any]:
        return vault.validate_and_preview_urls(req.raw_text.splitlines())

    @app.post("/api/ingest-validated")
    async def api_ingest_validated(req: ValidateUrlsRequest) -> dict[str, Any]:
        preview = await asyncio.to_thread(vault.validate_and_preview_urls, req.raw_text.splitlines())
        cands = [
            {
                "raw_url": item["raw"],
                "source": "manual_validator",
                "category": item["category"],
                "heuristic_score": max(35, item["domain_score"]),
            }
            for item in preview["valid"]
            if not item["duplicate_in_input"]
        ]
        valid_cnt, ins_cnt = await asyncio.to_thread(vault.upsert_candidates, cands)
        keys = [item["canonical_key"] for item in preview["valid"] if not item["duplicate_in_input"]][:15]
        if req.auto_verify_3x and keys and not _JOB_STATE["running"] and not _has_active_bg_threads():
            _start_async_job(
                "validator_verify_3x",
                3,
                lambda _jid, sev: _run_bounded_step(
                    "validator_verify_3x",
                    sev,
                    18.0,
                    run_multipass_verification,
                    vault,
                    canonical_keys=keys,
                    limit=len(keys),
                    jitter_seconds=0.3,
                    use_stealth=False,
                    stop_event=sev,
                ),
            )
        return {"ok": True, "valid": valid_cnt, "inserted": ins_cnt}

    @app.get("/api/autosubmit/status")
    def api_autosubmit_status() -> dict[str, Any]:
        return autosubmit.status()

    @app.get("/api/autosubmit/rules")
    def api_autosubmit_rules() -> dict[str, Any]:
        from r303.submit_rules import MAX_CHARS_PER_LINK, MAX_LINKS_PER_POST, MIN_SECONDS_BETWEEN_POSTS

        return {
            "max_links_per_post": MAX_LINKS_PER_POST,
            "min_seconds_between_posts": MIN_SECONDS_BETWEEN_POSTS,
            "max_chars_per_link": MAX_CHARS_PER_LINK,
            "note_rule": "opsional, maks 140 karakter, hanya untuk kiriman satu link",
            "source": "https://imphnen.dev/hackaton-anti-judol/info",
        }

    @app.post("/api/autosubmit/start")
    async def api_autosubmit_start(req: AutosubmitStartRequest) -> dict[str, Any]:
        form = SubmitFormConfig(
            form_action=req.form_action.strip(),
            links_field=req.links_field.strip() or "links",
            submit_field=req.submit_field.strip(),
            submit_value=req.submit_value.strip(),
            link_separator=req.link_separator,
            note_field=req.note_field.strip(),
            cookie=req.cookie.strip(),
            referer=req.referer.strip(),
        )
        return autosubmit.start(duration_minutes=req.duration_minutes, form=form)

    @app.post("/api/autosubmit/stop")
    async def api_autosubmit_stop() -> dict[str, Any]:
        return await autosubmit.stop()

    @app.get("/api/batches")
    def api_list_batches() -> list[dict[str, Any]]:
        return vault.list_batches_with_urls(limit=12)

    @app.post("/api/batches")
    def api_create_batch(req: BatchCreateRequest) -> dict[str, Any]:
        return vault.create_batch(
            size=req.size,
            tier=req.tier,
            category=req.category,
            only_bounty_locked=req.only_bounty_locked,
        )

    @app.post("/api/batches/{batch_id}/status")
    def api_mark_batch(batch_id: int, req: BatchStatusRequest) -> dict[str, Any]:
        updated = vault.mark_batch_status(batch_id, req.status)
        emit_log("submit", f"Batch #{batch_id} marked {req.status.upper()} ({updated} URLs)", "INFO")
        return {"ok": True, "batch_id": batch_id, "status": req.status.upper(), "updated_urls": updated}

    @app.get("/api/jobs")
    def api_jobs() -> dict[str, Any]:
        return _public_job_view()

    @app.post("/api/autopilot/start")
    async def api_autopilot_start() -> dict[str, Any]:
        async def _autopilot_pipeline(jid: int, sev: threading.Event) -> dict[str, Any]:
            summary: dict[str, Any] = {}
            emit_log("autopilot", "Stage 1/5: Passive Recon (Concurrent Feeds + Gov/Edu Sweep)...", "INFO")
            _set_job_stage(jid, 1)
            f_feeds, f_gov = await asyncio.gather(
                _run_bounded_step("autopilot_feeds", sev, 9.0, run_feed_harvester, vault, limit=80, fast_mode=True, stop_event=sev),
                _run_bounded_step("autopilot_gov_edu", sev, 9.0, run_gov_edu_hunter, vault, limit=80, fast_mode=True, stop_event=sev),
            )
            summary["feeds"] = f_feeds
            summary["gov_edu"] = f_gov

            emit_log("autopilot", "Stage 2/5: Link Unwrap & Goldmine Pivots...", "INFO")
            _set_job_stage(jid, 2)
            summary["goldmines"] = await _run_bounded_step(
                "autopilot_goldmines", sev, 10.0, run_goldmine_pivots, vault, limit=80, fast_mode=True
            )

            emit_log("autopilot", "Stage 3/5: Fast HTTP Probe & Outbound Snowball...", "INFO")
            _set_job_stage(jid, 3)
            summary["verify_pass1"] = await _run_bounded_step(
                "autopilot_verify", sev, 10.0, run_verifier, vault, limit=12, use_stealth=False, use_ai=False, stop_event=sev
            )

            emit_log("autopilot", "Stage 4/5: 3-Pass Bug-Bounty Consistency & DOM Verdict Lock...", "INFO")
            _set_job_stage(jid, 4)
            summary["bounty_3x"] = await _run_bounded_step(
                "autopilot_bounty_3x",
                sev,
                11.0,
                run_multipass_verification,
                vault,
                limit=6,
                jitter_seconds=0.2,
                use_stealth=False,
                use_ai=True,
                stop_event=sev,
            )

            _set_job_stage(jid, 5)
            emit_log("autopilot", "Stage 5/5: End-to-End Autopilot complete. Ready Queue updated.", "LOCK")
            await asyncio.sleep(0.15)
            return summary

        return _start_async_job("end_to_end_autopilot", 1, _autopilot_pipeline)

    @app.post("/api/autopilot/stop")
    async def api_autopilot_stop() -> dict[str, Any]:
        with _JOB_LOCK:
            task: asyncio.Task[Any] | None = _JOB_STATE.get("task")
            was_running = bool(_JOB_STATE.get("running"))
        if _CURRENT_STOP is not None:
            _CURRENT_STOP.set()
        killed = kill_active_job_subprocesses()

        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=0.35)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass

        with _JOB_LOCK:
            if _JOB_STATE["running"]:
                _JOB_STATE["running"] = False
                _JOB_STATE["stage"] = 0
                _JOB_STATE["finished_at"] = datetime.now(timezone.utc).isoformat()
                if was_running:
                    emit_log("autopilot", "[autopilot] Task cancelled immediately by user.", "WARN")

        return {"ok": True, "stopping": False, "stopped": True, "killed_subprocesses": killed}

    @app.post("/api/engines/{engine}")
    async def api_run_engine(engine: str, req: EngineRunRequest) -> dict[str, Any]:
        valid_engines = {
            "goldmine_pivots",
            "feed_harvester",
            "gov_edu_hunter",
            "mirror_expander",
            "verifier",
            "verifier_3x",
            "reverify_all",
            "sync_trustpositif",
            "playbook_rapid_judol",
            "playbook_gov_edu",
            "playbook_syndicate_mult",
        }
        if engine not in valid_engines:
            raise HTTPException(status_code=400, detail=f"Unsupported engine: {engine}")

        async def _exec(jid: int, sev: threading.Event) -> Any:
            emit_log("engine", f"Launching {engine} (limit={req.limit})...", "INFO")
            if engine == "goldmine_pivots":
                return await _run_bounded_step("goldmine_pivots", sev, 15.0, run_goldmine_pivots, vault, limit=min(req.limit, 120), fast_mode=True)
            if engine == "feed_harvester":
                return await _run_bounded_step("feed_harvester", sev, 12.0, run_feed_harvester, vault, limit=min(req.limit, 120), fast_mode=True, stop_event=sev)
            if engine == "gov_edu_hunter":
                return await _run_bounded_step("gov_edu_hunter", sev, 12.0, run_gov_edu_hunter, vault, limit=min(req.limit, 120), fast_mode=True, stop_event=sev)
            if engine == "mirror_expander":
                return await _run_bounded_step("mirror_expander", sev, 14.0, run_mirror_expander, vault, limit=min(req.limit, 12), stop_event=sev)
            if engine == "verifier":
                return await _run_bounded_step("verifier", sev, 16.0, run_verifier, vault, limit=min(req.limit, 25), use_stealth=False, use_ai=req.use_ai, stop_event=sev)
            if engine == "verifier_3x":
                capped_lim = min(req.limit, 8)
                return await _run_bounded_step(
                    "verifier_3x",
                    sev,
                    16.0,
                    run_multipass_verification,
                    vault,
                    limit=capped_lim,
                    jitter_seconds=0.2,
                    use_stealth=False,
                    use_ai=req.use_ai,
                    stop_event=sev,
                )
            if engine == "reverify_all":
                return await _run_bounded_step("reverify_all", sev, 18.0, run_verifier, vault, limit=min(req.limit, 30), use_stealth=False, use_ai=req.use_ai, include_verified=True, stop_event=sev)
            if engine == "playbook_rapid_judol":
                _set_job_stage(jid, 1)
                r1, r2 = await asyncio.gather(
                    _run_bounded_step("pb1_feeds", sev, 8.5, run_feed_harvester, vault, limit=min(req.limit, 80), fast_mode=True, stop_event=sev),
                    _run_bounded_step("pb1_goldmines", sev, 9.5, run_goldmine_pivots, vault, limit=min(req.limit, 80), fast_mode=True),
                )
                _set_job_stage(jid, 4)
                r3 = await _run_bounded_step("pb1_bounty3x", sev, 11.0, run_multipass_verification, vault, limit=5, jitter_seconds=0.2, use_stealth=False, stop_event=sev)
                return {"feeds": r1, "goldmines": r2, "bounty_3x": r3}
            if engine == "playbook_gov_edu":
                _set_job_stage(jid, 1)
                r1 = await _run_bounded_step("pb2_gov_edu", sev, 9.0, run_gov_edu_hunter, vault, limit=min(req.limit, 80), fast_mode=True, stop_event=sev)
                _set_job_stage(jid, 4)
                r2 = await _run_bounded_step("pb2_bounty3x", sev, 11.0, run_multipass_verification, vault, limit=5, jitter_seconds=0.2, use_stealth=False, stop_event=sev)
                return {"gov_edu": r1, "bounty_3x": r2}
            if engine == "playbook_syndicate_mult":
                _set_job_stage(jid, 2)
                r1 = await _run_bounded_step("pb3_mirrors", sev, 10.5, run_mirror_expander, vault, limit=min(req.limit, 8), stop_event=sev)
                _set_job_stage(jid, 4)
                r2 = await _run_bounded_step("pb3_bounty3x", sev, 10.5, run_multipass_verification, vault, limit=4, jitter_seconds=0.2, use_stealth=False, stop_event=sev)
                return {"mirrors": r1, "bounty_3x": r2}
            return await _run_bounded_step("sync_tp", sev, 18.0, TrustPositifCache().sync, 12.0)

        stage = 1 if "hunter" in engine or "feed" in engine or "goldmine" in engine or "rapid" in engine else (4 if "3x" in engine else 2)
        return _start_async_job(engine, stage, _exec)

    @app.get("/api/settings")
    def api_get_settings() -> dict[str, Any]:
        return settings.get_public_view()

    @app.post("/api/settings")
    def api_save_settings(req: SettingsUpdateRequest) -> dict[str, Any]:
        if "DEEPSEEK_BASE_URL" in req.updates:
            raw_base = (req.updates.get("DEEPSEEK_BASE_URL") or "").strip()
            if raw_base:
                parsed_base = urlparse(raw_base)
                if (
                    parsed_base.scheme.lower() != "https"
                    or (parsed_base.hostname or "").lower() not in _ALLOWED_LLM_BASE_HOSTS
                ):
                    raise HTTPException(
                        status_code=400,
                        detail=(
                            "DEEPSEEK_BASE_URL must use https:// with an allowlisted LLM provider host "
                            "(api.deepseek.com, api.openai.com, generativelanguage.googleapis.com, openrouter.ai)."
                        ),
                    )
        emit_log("settings", "Updated .env configuration & reloaded in-memory settings", "INFO")
        return settings.update_env_file(req.updates)

    @app.post("/api/settings/test-ai")
    def api_test_ai() -> dict[str, Any]:
        res = test_second_opinion_health()
        emit_log("settings", f"Second-Opinion Verifier Self-Test: {res['status']} ({res['active_mode']})", "INFO")
        return res

    @app.get("/api/writeup/preview")
    def api_writeup_preview(regen: int = Query(default=0)) -> dict[str, Any]:
        out_path = settings.data_dir / "writeup_report.md"
        if regen or not out_path.is_file():
            vault.export_writeup_report(out_path)
        return {"ok": True, "markdown": out_path.read_text(encoding="utf-8"), "path": str(out_path)}

    @app.get("/api/export/csv")
    def api_export_csv(
        status: str | None = Query(default=None),
        category: str | None = Query(default=None),
        limit: int = Query(default=0, ge=0),
    ) -> StreamingResponse:
        fieldnames = [
            "canonical_key", "category", "tier", "status", "verify_grade", "verify_passes",
            "http_status", "heuristic_score", "trustpositif_blocked", "source",
            "favicon_hash", "content_hash", "title", "evidence_snippet",
        ]

        def _iter_csv():
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=fieldnames)
            writer.writeheader()
            yield buf.getvalue()

            chunk_size = 5000
            offset = 0
            remaining = limit if limit > 0 else None
            while True:
                batch_limit = min(chunk_size, remaining) if remaining is not None else chunk_size
                if batch_limit <= 0:
                    break
                rows = vault.query_urls(
                    status=status,
                    category=category,
                    limit=batch_limit,
                    offset=offset,
                )
                if not rows:
                    break
                buf.seek(0)
                buf.truncate(0)
                for r in rows:
                    writer.writerow({k: _csv_safe(r.get(k)) for k in fieldnames})
                yield buf.getvalue()
                fetched = len(rows)
                offset += fetched
                if remaining is not None:
                    remaining -= fetched
                if fetched < batch_limit:
                    break

        return StreamingResponse(
            _iter_csv(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="r303_v3_vault.csv"'},
        )

    @app.get("/api/export/json")
    def api_export_json() -> Response:
        rows = vault.query_urls(limit=5000)
        return Response(
            content=json.dumps(rows, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="r303_v3_vault.json"'},
        )

    @app.get("/api/export/writeup", response_class=PlainTextResponse)
    def api_export_writeup() -> Response:
        out_path = vault.export_writeup_report(settings.export_dir / "writeup_report.md")
        return Response(
            content=out_path.read_text(encoding="utf-8"),
            media_type="text/markdown",
            headers={"Content-Disposition": 'attachment; filename="writeup_report.md"'},
        )

    # ------------------------------------------------------------------
    # Hackathon 303 Readiness, Cluster Scoreboard & Submission Bundles
    # ------------------------------------------------------------------
    @app.get("/api/h303/overview")
    def api_h303_overview() -> dict[str, Any]:
        data_dir = vault.db_path.parent
        root_clusters = _read_json_safe(data_dir / "h303_root_clusters.json")
        expanded_clusters = _read_json_safe(data_dir / "h303_expanded_clusters.json")
        verified_vault = _read_json_safe(data_dir / "h303_verified_vault.json")
        autopilot_state = _read_json_safe(data_dir / "h303_autopilot_state.json")
        submissions = _h303_scan_submissions(data_dir / "h303_submissions")
        outbox_dir = data_dir / "h303_outbox"
        if outbox_dir.is_dir():
            from r303.hackathon303.orca_submitter import list_queue as _h303_list_queue

            outbox_q = _h303_list_queue(outbox_dir)
        else:
            outbox_q = {"pending": [], "updates": [], "submitted": [], "failed": []}
        outbox_counts = {k: len(outbox_q.get(k) or []) for k in ("pending", "updates", "submitted", "failed")}

        active_manifest = expanded_clusters if isinstance(expanded_clusters, dict) else (
            root_clusters if isinstance(root_clusters, dict) else {}
        )
        cluster_summary = active_manifest.get("summary") if isinstance(active_manifest.get("summary"), dict) else {}
        vault_audit = active_manifest.get("vault_audit") if isinstance(active_manifest.get("vault_audit"), dict) else {}
        verified_summary = verified_vault if isinstance(verified_vault, dict) else {}
        verified_stats = verified_summary.get("summary") if isinstance(verified_summary.get("summary"), dict) else verified_summary
        autopilot_summary = autopilot_state if isinstance(autopilot_state, dict) else {}
        autopilot_subs = autopilot_summary.get("submissions") if isinstance(autopilot_summary.get("submissions"), dict) else {}

        go_bins = _h303_go_binaries_status()
        go_ready = sum(1 for item in go_bins if item["installed"])
        opt_tools = _h303_optional_tools_status()
        opt_ready = sum(1 for item in opt_tools if item["installed"])
        netra_configured = bool(os.environ.get("NETRA_API_KEY", "").strip() or settings.netra_api_key)

        has_any_data = bool(
            active_manifest
            or verified_summary
            or autopilot_summary
            or submissions
            or any(outbox_counts.values())
        )
        sorted_scores = sorted((int(s.get("capped_score") or 0) for s in submissions), reverse=True)
        projected_top4 = sum(sorted_scores[:4])
        projected_scaled = projected_top4 + round(sum(sorted_scores[4:60]) * 0.5, 1)

        return {
            "ok": True,
            "has_data": has_any_data,
            "status": str(autopilot_summary.get("status") or ("active" if autopilot_subs else ("ready" if has_any_data else "not_run"))),
            "team_name": settings.h303_team_name,
            "netra_configured": netra_configured,
            "netra_model": "deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)",
            "go_binaries": go_bins,
            "go_binaries_ready": go_ready,
            "go_binaries_total": len(go_bins),
            "optional_tools": opt_tools,
            "optional_tools_ready": opt_ready,
            "optional_tools_total": len(opt_tools),
            "vault_audit": vault_audit,
            "cluster_summary": cluster_summary,
            "verified_vault": {
                "has_data": bool(verified_summary),
                "total_probed": int(verified_stats.get("total_probed") or verified_stats.get("total_processed") or 0),
                "live_200_count": int(verified_stats.get("live_200_count") or 0),
                "parked_count": int(verified_stats.get("parked_count") or verified_stats.get("parked_or_blocked_count") or 0),
                "updated_at": str(verified_summary.get("updated_at") or verified_summary.get("generated_at") or ""),
            },
            "autopilot": {
                "has_data": bool(autopilot_summary),
                "status": str(autopilot_summary.get("status") or ("active" if autopilot_subs else "not_run")),
                "stage": str(autopilot_summary.get("stage") or ("lock-first" if autopilot_subs else "")),
                "started_at": str(autopilot_summary.get("started_at") or ""),
                "updated_at": str(autopilot_summary.get("updated_at") or autopilot_summary.get("last_submission_at_wib") or ""),
                "submissions_built": int(autopilot_summary.get("submissions_built") or len(autopilot_subs) or len(submissions)),
            },
            "submissions_count": len(submissions),
            "submissions_valid_count": sum(1 for s in submissions if s.get("lampiran_c_valid")),
            "projected_top4_score": projected_top4,
            "projected_scaled_score": projected_scaled,
            "outbox_queue": {
                **outbox_counts,
                "submitted_count": int(autopilot_summary.get("submitted_count") or outbox_counts["submitted"]),
                "last_submit_at": str(autopilot_summary.get("last_submit_at") or ""),
            },
        }

    @app.get("/api/h303/clusters")
    def api_h303_clusters(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        data_dir = vault.db_path.parent
        expanded = _read_json_safe(data_dir / "h303_expanded_clusters.json")
        root_cl = _read_json_safe(data_dir / "h303_root_clusters.json")
        if isinstance(expanded, dict) and isinstance(expanded.get("clusters"), list):
            source = "h303_expanded_clusters.json"
            manifest = expanded
        elif isinstance(root_cl, dict) and isinstance(root_cl.get("clusters"), list):
            source = "h303_root_clusters.json"
            manifest = root_cl
        else:
            return {"ok": True, "has_data": False, "source": "", "summary": {}, "clusters": []}

        raw_clusters = manifest.get("clusters") or []
        out_clusters: list[dict[str, Any]] = []
        for idx, cl in enumerate(raw_clusters[:limit], start=1):
            if not isinstance(cl, dict):
                continue
            out_clusters.append({
                "rank": int(cl.get("rank") or idx),
                "cluster_id": str(cl.get("cluster_id") or f"CL-{idx:04d}"),
                "seed_domain": str(cl.get("seed_domain") or ""),
                "domain_count": int(cl.get("domain_count") or len(cl.get("domains") or cl.get("cluster_claim") or [])),
                "cluster_valid_multi_class": bool(cl.get("cluster_valid_multi_class")),
                "strong_signal_classes": list(cl.get("strong_signal_classes") or []),
                "projected_score": int(cl.get("projected_score") or 0),
                "slot_tier": str(cl.get("slot_tier") or ("FULL_1X" if idx <= 4 else "SCALED_0_5X")),
                "sample_domains": list(cl.get("domains") or cl.get("cluster_claim") or [])[:10],
            })
        return {
            "ok": True,
            "has_data": bool(out_clusters),
            "source": source,
            "summary": manifest.get("summary") or {},
            "clusters": out_clusters,
        }

    @app.get("/api/h303/submissions")
    def api_h303_submissions() -> dict[str, Any]:
        data_dir = vault.db_path.parent
        submissions = _h303_scan_submissions(data_dir / "h303_submissions")
        sorted_scores = sorted((int(s.get("capped_score") or 0) for s in submissions), reverse=True)
        projected_total = sum(sorted_scores[:4]) + round(sum(sorted_scores[4:60]) * 0.5, 1)
        return {
            "ok": True,
            "has_data": bool(submissions),
            "count": len(submissions),
            "valid_count": sum(1 for s in submissions if s.get("lampiran_c_valid")),
            "total_tickets": sum(int(s.get("ticket_count") or 0) for s in submissions),
            "projected_total_score": projected_total,
            "submissions": submissions,
        }

    @app.get("/api/h303/queue")
    def api_h303_queue() -> dict[str, Any]:
        data_dir = vault.db_path.parent
        outbox_dir = data_dir / "h303_outbox"
        autopilot_state = _read_json_safe(data_dir / "h303_autopilot_state.json")
        ap = autopilot_state if isinstance(autopilot_state, dict) else {}
        if outbox_dir.is_dir():
            from r303.hackathon303.orca_submitter import list_queue as _h303_list_queue

            q = _h303_list_queue(outbox_dir)
        else:
            q = {"pending": [], "updates": [], "submitted": [], "failed": []}
        counts = {k: len(q.get(k) or []) for k in ("pending", "updates", "submitted", "failed")}
        return {
            "ok": True,
            "has_data": any(counts.values()),
            "outbox_root": str(outbox_dir),
            "counts": counts,
            "submitted_count": int(ap.get("submitted_count") or counts["submitted"]),
            "last_submit_at": str(ap.get("last_submit_at") or ""),
            "queue": q,
        }

    @app.post("/api/h303/deepseek-chat")
    async def api_h303_deepseek_chat(req: DeepSeekChatRequest) -> dict[str, Any]:
        if not req.messages:
            raise HTTPException(status_code=400, detail="messages must be a non-empty list")
        if len(req.messages) > _DEEPSEEK_CHAT_MAX_MESSAGES:
            raise HTTPException(
                status_code=400,
                detail=f"messages exceeds maximum length of {_DEEPSEEK_CHAT_MAX_MESSAGES} turns",
            )
        if not (0.0 <= float(req.temperature) <= 2.0):
            raise HTTPException(status_code=400, detail="temperature must be between 0.0 and 2.0")
        if not (1 <= int(req.max_tokens) <= 8192):
            raise HTTPException(status_code=400, detail="max_tokens must be between 1 and 8192")

        clean_messages: list[dict[str, str]] = []
        total_chars = 0
        for idx, msg in enumerate(req.messages):
            role = (msg.role or "").strip().lower()
            if role not in _DEEPSEEK_CHAT_ALLOWED_ROLES:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid role at messages[{idx}]: only 'user' and 'assistant' are allowed",
                )
            content = (msg.content or "").strip()
            if not content:
                raise HTTPException(status_code=400, detail=f"Empty content at messages[{idx}]")
            if len(content) > _DEEPSEEK_CHAT_MAX_MSG_CHARS:
                raise HTTPException(
                    status_code=400,
                    detail=f"Message at messages[{idx}] exceeds {_DEEPSEEK_CHAT_MAX_MSG_CHARS} characters",
                )
            total_chars += len(content)
            if total_chars > _DEEPSEEK_CHAT_MAX_TOTAL_CHARS:
                raise HTTPException(
                    status_code=400,
                    detail=f"Total conversation exceeds {_DEEPSEEK_CHAT_MAX_TOTAL_CHARS} characters",
                )
            clean_messages.append({"role": role, "content": content})

        env_key = os.environ.get("NETRA_API_KEY", "").strip()
        client = NetraClient(timeout_sec=60.0, rate_limiter=netra_chat_limiter)

        try:
            res = await asyncio.to_thread(
                client.chat_messages,
                clean_messages,
                with_context=bool(req.with_context),
                temperature=float(req.temperature),
                max_tokens=int(req.max_tokens),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            err_msg = str(exc)
            if env_key and env_key in err_msg:
                err_msg = err_msg.replace(env_key, "[REDACTED]")
            raise HTTPException(status_code=502, detail=f"Netra API request failed: {err_msg}") from exc

        if not res.get("ok"):
            raise HTTPException(
                status_code=503,
                detail=str(res.get("reply") or "NETRA_API_KEY is not configured on the server"),
            )

        usage = res.get("usage") or {}
        return {
            "ok": True,
            "model": str(res.get("model") or NETRA_MODEL),
            "endpoint": str(res.get("endpoint") or f"{NETRA_ENDPOINT}/chat/completions"),
            "reply": str(res.get("reply") or ""),
            "usage": {
                "prompt_tokens": int(usage.get("prompt_tokens") or 0),
                "completion_tokens": int(usage.get("completion_tokens") or 0),
                "total_tokens": int(usage.get("total_tokens") or 0),
            },
        }

    return app
