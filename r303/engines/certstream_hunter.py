"""Engine 1: Real-Time Certificate Transparency (CertStream Go + Public WS + Concurrent crt.sh/URLScan CT) Hunter."""

from __future__ import annotations

import asyncio
from collections import OrderedDict, deque
import concurrent.futures
import json
import logging
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import websockets

from r303.config import ensure_windows_utf8_and_proactor, settings, utf8_subprocess_env
from r303.db import VaultDB
from r303.lexicon import is_allowlisted, score_domain
from r303.normalize import canonicalize_url
from r303.telemetry import emit_log

ensure_windows_utf8_and_proactor()
logger = logging.getLogger(__name__)

PUBLIC_CERTSTREAM_FALLBACK = "wss://certstream.calidog.io/"
MAX_SESSION_SEEN = 50_000
MAX_MATCHED_DOMAINS = 50_000


def _write_local_certstream_config(config_path: Path) -> None:
    config_path.write_text(
        "\n".join([
            "webserver:",
            '  listen_addr: "127.0.0.1"',
            "  listen_port: 8080",
            '  full_stream_url: "/full-stream"',
            '  lite_stream_url: "/"',
            '  domains_only_url: "/domains-only"',
            "general:",
            "  drop_old_logs: true",
            "  buffer_sizes:",
            "    websocket: 100",
            "    ctlog: 1000",
        ])
        + "\n",
        encoding="utf-8",
    )


def _is_local_port_open(host: str = "127.0.0.1", port: int = 8080) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.6):
            return True
    except OSError:
        return False


def _extract_domains_from_cert_msg(payload: dict[str, Any]) -> list[str]:
    if payload.get("message_type") != "certificate_update":
        return []
    data = payload.get("data") or {}
    leaf = data.get("leaf_cert") or {}
    all_domains = list(leaf.get("all_domains") or [])
    subject = leaf.get("subject") or {}
    cn = subject.get("CN")
    if cn and cn not in all_domains:
        all_domains.append(cn)
    return [d for d in all_domains if isinstance(d, str)]


def _query_single_crtsh_pattern(pat: str, timeout: float = 6.5) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "R303/3.1"}) as client:
            resp = client.get("https://crt.sh/", params={"q": pat, "output": "json"})
            if resp.status_code != 200:
                return hits
            rows = resp.json()
            if not isinstance(rows, list):
                return hits
            for row in rows[:60]:
                names = str(row.get("name_value") or "").splitlines()
                common = str(row.get("common_name") or "")
                issuer = str(row.get("issuer_name") or "")[:80]
                for raw_name in [*names, common]:
                    raw_clean = raw_name.strip().lstrip("*.")
                    norm = canonicalize_url(raw_clean)
                    if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
                        continue
                    dscore = score_domain(norm.host, norm.path, norm.root_domain)
                    if dscore.score >= 25 and dscore.category not in ("SAFE", "UNKNOWN"):
                        hits.append({
                            "raw_url": norm.canonical_key,
                            "normalized": norm,
                            "source": "crt.sh",
                            "category": dscore.category,
                            "heuristic_score": dscore.score,
                            "evidence_snippet": f"ct_terms={','.join(dscore.matched_terms)} | issuer={issuer[:40]}",
                        })
    except Exception as exc:
        logger.debug("crt.sh query skipped for %s: %s", pat, exc)
    return hits


def _query_urlscan_ct_fallback(limit: int = 40, timeout: float = 5.5) -> list[dict[str, Any]]:
    """Fast passive Certificate/TLS discovery via URLScan search if crt.sh is rate-limited."""
    hits: list[dict[str, Any]] = []
    headers = {"User-Agent": "R303/3.1"}
    if settings.urlscan_api_key:
        headers["API-Key"] = settings.urlscan_api_key
    q = 'page.status:200 AND (page.title:"Slot Gacor" OR page.title:"Maxwin" OR page.title:"Situs Toto" OR page.title:"RTP Live")'
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, headers=headers) as client:
            resp = client.get("https://urlscan.io/api/v1/search/", params={"q": q, "size": min(60, limit * 2)})
            if resp.status_code == 200:
                for item in resp.json().get("results", []):
                    page = item.get("page") or {}
                    raw_u = str(page.get("url") or "")
                    title = str(page.get("title") or "")
                    tls_issuer = str(page.get("tlsIssuer") or "Let's Encrypt / Google Trust")
                    norm = canonicalize_url(raw_u)
                    if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
                        continue
                    ds = score_domain(norm.host, f"{norm.path} {title}", norm.root_domain)
                    if ds.score >= 25 and ds.category not in ("SAFE", "UNKNOWN"):
                        hits.append({
                            "raw_url": norm.canonical_key,
                            "normalized": norm,
                            "source": "certstream_ct",
                            "category": ds.category,
                            "heuristic_score": ds.score,
                            "evidence_snippet": f"tls_issuer={tls_issuer[:40]} | title={title[:70]}",
                        })
                        if len(hits) >= limit:
                            break
    except Exception as exc:
        logger.debug("URLScan CT fallback skipped: %s", exc)
    return hits


def run_crtsh_recent(db: VaultDB, patterns: list[str] | None = None, limit: int = 80) -> dict[str, Any]:
    """Query crt.sh JSON API concurrently for recent Indonesian judol/phishing certificates."""
    query_patterns = patterns or [
        "%slotgacor%",
        "%maxwin%",
        "%rtplive%",
        "%togel%",
        "%linkalternatif%",
        "%danakaget%",
        "%pinjol%",
        "%danakilat%",
        "%pinjamanonline%",
        "%caircepat%",
    ]
    run_id = db.start_run("certstream_crtsh", notes=f"patterns={len(query_patterns)}")
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(query_patterns))) as pool:
        futs = [pool.submit(_query_single_crtsh_pattern, p, 6.0) for p in query_patterns]
        done, _ = concurrent.futures.wait(futs, timeout=7.5)
        for f in done:
            try:
                for item in f.result():
                    ck = item["normalized"].canonical_key
                    if ck not in seen:
                        seen.add(ck)
                        candidates.append(item)
            except Exception:
                pass

    if len(candidates) < 8:
        for item in _query_urlscan_ct_fallback(limit=max(20, limit - len(candidates)), timeout=5.0):
            ck = item["normalized"].canonical_key
            if ck not in seen:
                seen.add(ck)
                candidates.append(item)

    capped = candidates[:limit]
    valid_count, inserted_count = db.upsert_candidates(capped)
    db.finish_run(run_id, valid_count, inserted_count, notes="concurrent crt.sh + CT burst")
    return {
        "found": valid_count,
        "inserted": inserted_count,
        "domains": [c["normalized"].canonical_key for c in capped[:40]],
    }


async def _sleep_with_stop(delay: float, stop_event: threading.Event | None) -> bool:
    """Sleep up to `delay` seconds in short increments, returning True if stop_event fired."""
    end = time.monotonic() + max(0.0, delay)
    while True:
        if stop_event and stop_event.is_set():
            return True
        rem = end - time.monotonic()
        if rem <= 0:
            return False
        await asyncio.sleep(min(0.5, rem))


async def _consume_certstream(
    ws_url: str,
    db: VaultDB | None,
    seconds: float,
    min_score: int = 26,
    ingest: bool = True,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + seconds if seconds > 0 else None
    found_total = 0
    inserted_total = 0
    certs_inspected = 0
    seen_session: OrderedDict[str, None] = OrderedDict()
    sample_certs: list[str] = []
    matched_domains: deque[str] = deque(maxlen=MAX_MATCHED_DOMAINS)
    batch_buffer: list[dict[str, Any]] = []

    open_to = 5.0 if seconds <= 0 else min(3.5, max(1.5, seconds * 0.5))
    backoff = 1.0
    ever_connected = False

    while True:
        if stop_event and stop_event.is_set():
            break
        if deadline is not None and time.monotonic() >= deadline:
            break

        try:
            async with websockets.connect(ws_url, ping_interval=15, ping_timeout=15, open_timeout=open_to) as ws:
                ever_connected = True
                backoff = 1.0
                emit_log("certstream", f"Connected to live CT stream: {ws_url}", "INFO")
                while True:
                    if stop_event and stop_event.is_set():
                        break
                    rem = (deadline - time.monotonic()) if deadline else 5.0
                    if deadline is not None and rem <= 0:
                        break
                    try:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=min(1.5, max(0.25, rem)))
                    except asyncio.TimeoutError:
                        continue

                    try:
                        payload = json.loads(raw_msg)
                    except json.JSONDecodeError:
                        continue

                    domains = _extract_domains_from_cert_msg(payload)
                    if domains:
                        certs_inspected += 1
                        if len(sample_certs) < 10:
                            sample_certs.append(domains[0].lstrip("*."))

                    for raw_domain in domains:
                        cleaned = raw_domain.strip().lstrip("*.")
                        norm = canonicalize_url(cleaned)
                        if not norm or norm.canonical_key in seen_session:
                            continue
                        if is_allowlisted(norm.host, norm.root_domain, norm.path):
                            continue
                        dscore = score_domain(norm.host, norm.path, norm.root_domain)
                        if dscore.score < min_score or dscore.category in ("SAFE", "UNKNOWN"):
                            continue

                        seen_session[norm.canonical_key] = None
                        if len(seen_session) > MAX_SESSION_SEEN:
                            seen_session.popitem(last=False)
                        found_total += 1
                        matched_domains.append(norm.canonical_key)
                        emit_log(
                            "certstream",
                            f"[CT HIT] {norm.canonical_key} ({dscore.category} score={dscore.score})",
                            "HIT",
                        )
                        batch_buffer.append({
                            "raw_url": norm.canonical_key,
                            "normalized": norm,
                            "source": "certstream",
                            "category": dscore.category,
                            "heuristic_score": dscore.score,
                            "evidence_snippet": f"ct_terms={','.join(dscore.matched_terms)}",
                        })
                        if ingest and db is not None and len(batch_buffer) >= 10:
                            _, ins = db.upsert_candidates(batch_buffer)
                            inserted_total += ins
                            batch_buffer.clear()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if ingest and db is not None and batch_buffer:
                _, ins = db.upsert_candidates(batch_buffer)
                inserted_total += ins
                batch_buffer.clear()
            if stop_event and stop_event.is_set():
                break
            # In short bounded bursts where the initial connect fails immediately, let caller try fallback WS
            if deadline is not None and not ever_connected and seconds <= 10.0:
                raise
            if deadline is not None:
                rem_after = deadline - time.monotonic()
                if rem_after <= 0.5:
                    break
                wait_sec = min(backoff, rem_after)
            else:
                wait_sec = backoff
            logger.warning("CertStream WS %s disconnected (%s); reconnecting in %.1fs", ws_url, exc, wait_sec)
            emit_log("certstream", f"WS disconnected ({type(exc).__name__}); reconnecting in {wait_sec:.1f}s", "WARN")
            if await _sleep_with_stop(wait_sec, stop_event):
                break
            backoff = min(backoff * 2.0, 60.0)
            continue

        # Exited inner loop normally (stop_event or deadline reached)
        break

    if ingest and db is not None and batch_buffer:
        _, ins = db.upsert_candidates(batch_buffer)
        inserted_total += ins

    return {
        "ws_url": ws_url,
        "certs_inspected": certs_inspected,
        "sample_live_certs": sample_certs,
        "found": found_total,
        "inserted": inserted_total,
        "matched_domains": list(matched_domains),
    }


def run_certstream_burst(
    db: VaultDB,
    *,
    seconds: float = 6.5,
    ingest_to_vault: bool = True,
) -> dict[str, Any]:
    """Fast bounded CertStream Go + Passive CT burst (< 10s) for interactive Arsenal UI execution."""
    bounded_sec = max(2.5, min(8.0, float(seconds)))
    run_id = db.start_run("certstream_burst", notes=f"window={bounded_sec:.1f}s")
    proc: subprocess.Popen[Any] | None = None
    daemon_status = "external_stream"

    try:
        if _is_local_port_open("127.0.0.1", 8080):
            daemon_status = "local_daemon_active (127.0.0.1:8080)"
        elif settings.certstream_bin:
            cfg_path = settings.data_dir / "certstream_config.yaml"
            if not cfg_path.exists():
                _write_local_certstream_config(cfg_path)
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            proc = subprocess.Popen(
                [settings.certstream_bin, "-c", str(cfg_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=utf8_subprocess_env(),
                creationflags=creationflags,
            )
            for _ in range(8):
                if _is_local_port_open("127.0.0.1", 8080):
                    daemon_status = f"spawned_local_daemon (pid={proc.pid})"
                    break
                time.sleep(0.2)

        def _ws_sample() -> dict[str, Any]:
            ws_deadline = time.monotonic() + min(4.8, bounded_sec)
            for ws_candidate in ("ws://127.0.0.1:8080/full-stream", PUBLIC_CERTSTREAM_FALLBACK):
                rem_ws = ws_deadline - time.monotonic()
                if rem_ws <= 0.6:
                    break
                slot_sec = min(2.4, rem_ws) if "127.0.0.1" in ws_candidate else rem_ws
                try:
                    res = asyncio.run(
                        _consume_certstream(ws_candidate, db, seconds=slot_sec, ingest=ingest_to_vault)
                    )
                    if res["certs_inspected"] > 0 or ws_candidate == PUBLIC_CERTSTREAM_FALLBACK:
                        return res
                except Exception:
                    continue
            return {"ws_url": "passive_ct_only", "certs_inspected": 0, "sample_live_certs": [], "found": 0, "inserted": 0, "matched_domains": []}

        def _passive_ct_burst() -> list[dict[str, Any]]:
            cands: list[dict[str, Any]] = []
            seen: set[str] = set()
            fast_patterns = ["%slotgacor%", "%maxwin%", "%toto%", "%rtplive%"]
            sub_pool = concurrent.futures.ThreadPoolExecutor(max_workers=5)
            try:
                futs = [sub_pool.submit(_query_single_crtsh_pattern, p, 4.5) for p in fast_patterns]
                futs.append(sub_pool.submit(_query_urlscan_ct_fallback, 30, 4.5))
                done, _ = concurrent.futures.wait(futs, timeout=5.5)
                for f in done:
                    try:
                        for item in f.result():
                            ck = item["normalized"].canonical_key
                            if ck not in seen:
                                seen.add(ck)
                                cands.append(item)
                    except Exception:
                        pass
            finally:
                sub_pool.shutdown(wait=False, cancel_futures=True)
            return cands[:45]

        ex = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        try:
            f_ws = ex.submit(_ws_sample)
            f_ct = ex.submit(_passive_ct_burst)
            try:
                ws_res = f_ws.result(timeout=6.5)
            except Exception:
                ws_res = {"ws_url": "passive_ct_only", "certs_inspected": 0, "sample_live_certs": [], "found": 0, "inserted": 0, "matched_domains": []}
            try:
                ct_cands = f_ct.result(timeout=6.5)
            except Exception:
                ct_cands = []
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

        ct_ins = db.upsert_candidates(ct_cands)[1] if (ingest_to_vault and ct_cands) else 0
        all_domains = list(dict.fromkeys([*ws_res.get("matched_domains", []), *(c["normalized"].canonical_key for c in ct_cands)]))
        total_found = len(all_domains)
        total_inserted = int(ws_res.get("inserted", 0)) + ct_ins

        db.finish_run(run_id, total_found, total_inserted, notes=f"{daemon_status}, certs_seen={ws_res.get('certs_inspected', 0)}")
        return {
            "found": total_found,
            "inserted": total_inserted,
            "daemon_status": daemon_status,
            "ws_stream": ws_res.get("ws_url"),
            "certs_inspected": ws_res.get("certs_inspected", 0),
            "sample_live_certs": ws_res.get("sample_live_certs", [])[:8],
            "discovered_domains": all_domains[:40],
        }
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


def run_certstream_hunter(
    db: VaultDB,
    minutes: float = 5.0,
    spawn_local: bool = False,
    ws_url: str | None = None,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Listen to real-time CertStream CT logs; falls back to concurrent crt.sh recent mode if WS is unavailable."""
    run_id = db.start_run("certstream_hunter", notes=f"minutes={minutes}, spawn_local={spawn_local}")
    proc: subprocess.Popen[Any] | None = None
    target_ws = ws_url or settings.certstream_ws_url

    try:
        if spawn_local and settings.certstream_bin and not _is_local_port_open("127.0.0.1", 8080):
            cfg_path = settings.data_dir / "certstream_config.yaml"
            if not cfg_path.exists():
                _write_local_certstream_config(cfg_path)
            emit_log("certstream", f"Starting local certstream-server-go ({settings.certstream_bin})", "INFO")
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            proc = subprocess.Popen(
                [settings.certstream_bin, "-c", str(cfg_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=utf8_subprocess_env(),
                creationflags=creationflags,
            )
            time.sleep(1.5)
            target_ws = "ws://127.0.0.1:8080/full-stream"

        urls_to_try = [target_ws]
        if target_ws != PUBLIC_CERTSTREAM_FALLBACK:
            urls_to_try.append(PUBLIC_CERTSTREAM_FALLBACK)

        sec_budget = max(5.0, minutes * 60.0) if minutes > 0 else 0.0
        for candidate_ws in urls_to_try:
            if stop_event and stop_event.is_set():
                break
            try:
                ws_out = asyncio.run(
                    _consume_certstream(
                        candidate_ws,
                        db,
                        seconds=sec_budget,
                        ingest=True,
                        stop_event=stop_event,
                    )
                )
                if ws_out["found"] > 0 or ws_out["certs_inspected"] > 0 or (stop_event and stop_event.is_set()):
                    db.finish_run(run_id, ws_out["found"], ws_out["inserted"], notes=f"ws={candidate_ws}")
                    return {"found": ws_out["found"], "inserted": ws_out["inserted"], "domains": ws_out["matched_domains"][:40]}
            except Exception as exc:
                logger.warning("CertStream WS %s failed: %s", candidate_ws, exc)

        emit_log("certstream", "CertStream WS idle/unreachable; running concurrent passive CT burst...", "WARN")
        fallback_res = run_crtsh_recent(db, limit=80)
        db.finish_run(run_id, fallback_res["found"], fallback_res["inserted"], notes="fallback=crt.sh")
        return fallback_res
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
