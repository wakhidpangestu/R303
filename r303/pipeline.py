"""Continuous discovery orchestrator: keeps the submit-ready vault growing 24/7.

The hackathon awards points per valid submitted link, so the objective is not "run a scan"
but "maximise verified entries per wall-clock hour and never idle". This orchestrator is a
single always-on loop that keeps the highest-yield stages saturated:

    blocklist differential   (unbounded seed corpus, regulator-adjudicated)
        -> path surface      (x12-80 multiplier: one live host -> many real pages)
        -> verify / lock     (promote evidence-backed rows straight to submit-ready)
        -> restock batches   (keep the submit queue non-empty before the window opens)

Every stage is measured; a stage that stops producing is logged loudly rather than
spinning silently.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

from r303.db import VaultDB
from r303.engines.blocklist_discovery import run_blocklist_discovery
from r303.engines.feed_harvester import run_feed_harvester
from r303.engines.path_surface import run_path_surface
from r303.telemetry import emit_log


@dataclass(slots=True)
class StageStat:
    name: str
    runs: int = 0
    found: int = 0
    inserted: int = 0
    last_seconds: float = 0.0
    last_error: str = ""


@dataclass(slots=True)
class PipelineState:
    running: bool = False
    started_at: float = 0.0
    cycle: int = 0
    vault_total: int = 0
    submit_ready: int = 0
    targets_ready: int = 0
    stages: dict[str, StageStat] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "running": self.running,
            "uptime_seconds": int(time.time() - self.started_at) if self.started_at else 0,
            "cycle": self.cycle,
            "vault_total": self.vault_total,
            "submit_ready": self.submit_ready,
            "targets_ready": self.targets_ready,
            "stages": {
                k: {
                    "runs": v.runs, "found": v.found, "inserted": v.inserted,
                    "last_seconds": round(v.last_seconds, 1), "last_error": v.last_error,
                }
                for k, v in self.stages.items()
            },
        }


STATE = PipelineState()
_TASK: asyncio.Task | None = None
_STOP: asyncio.Event | None = None
_LOOP: asyncio.AbstractEventLoop | None = None

# Each path_surface round expands up to 45 hosts (~25 entries each). Ten rounds per cycle
# keeps a cycle to a few minutes so promotion and batch restock stay responsive.
SURFACE_ROUNDS_PER_CYCLE = 10
# Host discovery must stay ahead of page expansion, or the surface stage starves (observed:
# it drained the whole live-host pool and then produced nothing for several cycles).
MINE_CHUNKS_PER_CYCLE = 4


def _stat(name: str) -> StageStat:
    if name not in STATE.stages:
        STATE.stages[name] = StageStat(name=name)
    return STATE.stages[name]


async def _run_stage(name: str, coro_factory) -> dict:
    st = _stat(name)
    t0 = time.time()
    try:
        res = await coro_factory()
        st.runs += 1
        st.found += int(res.get("found", 0))
        st.inserted += int(res.get("inserted", 0))
        st.last_error = ""
        return res
    except Exception as exc:
        st.last_error = f"{type(exc).__name__}: {exc}"
        emit_log("pipeline", f"stage {name} failed: {st.last_error}", "WARN")
        return {}
    finally:
        st.last_seconds = time.time() - t0


async def _refresh_state(db: VaultDB) -> None:
    """Update the counters shown on the dashboard using cheap indexed queries.

    `get_stats()` rebuilds the whole 3D network graph and takes ~1.6 s, so calling it at the
    end of a multi-minute cycle left the dashboard reporting 0 for most of the run. These four
    COUNTs are milliseconds and keep the live counters truthful at all times.
    """
    try:
        counts = await asyncio.to_thread(db.quick_counts)
        STATE.vault_total = counts["total"]
        STATE.submit_ready = counts["ready"]
        STATE.targets_ready = counts["verified"]
    except Exception:
        pass


async def _stats_ticker(db: VaultDB, stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        await _refresh_state(db)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            pass


async def _cycle(db: VaultDB, stop_event: asyncio.Event) -> None:
    STATE.cycle += 1
    await _refresh_state(db)

    # The two discovery stages are independent and both network-bound, so running them
    # concurrently instead of back-to-back nearly doubles entries per hour. Stage 1 keeps
    # replenishing the pool of live hosts; stage 2 multiplies whatever is already in it.
    async def _mine() -> None:
        # Measured capacity: 2,400 domains resolve in ~10s (26% alive) and the HTTP probe
        # sustains ~53 hosts/second, so a chunk of 2,400 yields roughly 600 resolved hosts
        # and ~280 live gambling portals. Mining several chunks per cycle keeps host discovery
        # ahead of page expansion instead of letting the surface stage starve.
        for _ in range(MINE_CHUNKS_PER_CYCLE):
            if stop_event.is_set():
                break
            await _run_stage(
                "blocklist",
                lambda: run_blocklist_discovery(
                    db, batch=2400, rounds=1, min_score=40, stop_event=stop_event
                ),
            )

    async def _expand() -> None:
        # ~25 entries per host, so this stage dominates while live hosts remain. Bounded so
        # the cycle can finish and the promotion/restock stages below actually run.
        rounds = 0
        while not stop_event.is_set() and rounds < SURFACE_ROUNDS_PER_CYCLE:
            rounds += 1
            await _run_stage(
                "path_surface",
                lambda: run_path_surface(db, limit=45, stop_event=stop_event),
            )

    async def _feeds() -> None:
        # Lightweight multi-category sweep (PHISHING_ID, PINJOL_ILEGAL, JUDOL) from URLScan/crt.sh/feeds
        if stop_event.is_set():
            return
        await _run_stage(
            "feeds_multi",
            lambda: asyncio.to_thread(run_feed_harvester, db, limit=60, fast_mode=True),
        )

    await asyncio.gather(_mine(), _expand(), _feeds())

    # Stage 3: convert already-proven rows into submit-ready entries. The verify queue is
    # capped at a handful of targets per run, so without this thousands of rows that already
    # returned HTTP 200 with distinct gambling content would sit in CANDIDATE forever.
    try:
        promoted, strong = await asyncio.to_thread(db.promote_fully_observed, 6000)
        if promoted:
            emit_log(
                "pipeline",
                f"promoted {promoted} fully-observed rows to submit-ready ({strong} own-document)",
                "LOCK",
            )
    except Exception as exc:
        emit_log("pipeline", f"promotion failed: {type(exc).__name__}: {exc}", "WARN")

    # Stage 4: restock the submit queue so a batch is always ready (off event loop).
    try:
        def _restock() -> int:
            pending = db.count_pending_batches()
            if pending >= 8:
                return 0
            made = 0
            for _ in range(8 - pending):
                res = db.create_batch(size=20, tier=1, notes="pipeline restock")
                if not res.get("batch"):
                    break
                db.mark_batch_status(int(res["batch"]["id"]), "PENDING")
                made += 1
            return made

        made = await asyncio.to_thread(_restock)
        if made:
            emit_log("pipeline", f"restocked {made} submit batch(es)", "LOCK")
    except Exception as exc:
        emit_log("pipeline", f"restock failed: {type(exc).__name__}: {exc}", "WARN")

    await _refresh_state(db)


async def _loop(stop_event: asyncio.Event) -> None:
    db = VaultDB()
    STATE.running = True
    STATE.started_at = time.time()
    emit_log("pipeline", "Continuous discovery pipeline started", "LOCK")
    # Keep the dashboard counters truthful throughout a long cycle, not just at its end.
    ticker = asyncio.get_running_loop().create_task(_stats_ticker(db, stop_event))
    try:
        while not stop_event.is_set():
            await _cycle(db, stop_event)
            emit_log(
                "pipeline",
                f"cycle {STATE.cycle} done: vault={STATE.vault_total} "
                f"submit_ready={STATE.submit_ready}",
                "INFO",
            )
            # Nudge the next cycle; short wait keeps a human stop responsive.
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
    finally:
        ticker.cancel()
        try:
            await ticker
        except (asyncio.CancelledError, Exception):
            pass
        STATE.running = False
        emit_log("pipeline", "Continuous discovery pipeline stopped", "WARN")


def start() -> dict:
    global _TASK, _STOP, _LOOP
    if _TASK is not None and not _TASK.done():
        return STATE.as_dict()
    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()
    _LOOP = loop
    _STOP = stop_event
    # Mark running before the task is scheduled so callers never observe a false
    # "not running" immediately after a successful start.
    STATE.running = True
    STATE.started_at = time.time()
    _TASK = loop.create_task(_loop(stop_event))
    return STATE.as_dict()


async def stop() -> dict:
    global _TASK, _STOP, _LOOP
    task = _TASK
    stop_event = _STOP
    task_loop = _LOOP
    _TASK = None
    _STOP = None
    _LOOP = None

    try:
        current_loop = asyncio.get_running_loop()
    except RuntimeError:
        current_loop = None

    if task_loop is not None and task_loop is not current_loop and not task_loop.is_closed():
        # Signal and cancel safely on the loop that owns the pipeline task; never await across loops.
        if stop_event is not None:
            task_loop.call_soon_threadsafe(stop_event.set)
        if task is not None and not task.done():
            async def _cancel_and_drain() -> None:
                if not task.done():
                    task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

            fut = asyncio.run_coroutine_threadsafe(_cancel_and_drain(), task_loop)
            try:
                await asyncio.to_thread(fut.result, 5.0)
            except Exception:
                pass
    else:
        if stop_event is not None:
            stop_event.set()
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    STATE.running = False
    return STATE.as_dict()


def status() -> dict:
    return STATE.as_dict()
