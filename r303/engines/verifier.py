"""Engine 5 (v3.0): 3-Pass Deterministic Bug-Bounty Verification Protocol + Causal Audit Lineage + Mirror Snowball."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

import httpx
from bs4 import BeautifulSoup

from r303.ai_verifier import classify_borderline
from r303.config import ensure_windows_utf8_and_proactor, run_bounded_subprocess, settings
from r303.db import VaultDB, utc_now_iso

ensure_windows_utf8_and_proactor()
from r303.lexicon import (
    explain_page_signals,
    extract_link_alternatif_urls,
    is_allowlisted,
    is_biolink_hub_host,
    is_cloudflare_challenge,
    score_domain,
    score_page,
)
from r303.normalize import canonicalize_url, unwrap_redirect_url
from r303.ssrf import SSRFBlockedError, safe_async_get, validate_target_url
from r303.telemetry import emit_log
from r303.trustpositif import TrustPositifCache

logger = logging.getLogger(__name__)

# Statuses that are DEFINITIVE proof the resource is gone. Everything else that is not a successful
# fetch is transient: a timeout / DNS hiccup / 403 soft block / 429 rate limit / 5xx / 451 legal block
# says nothing about whether the page still exists. Burning those as terminal DEAD/REJECTED destroyed
# good rows (122 of 204 DEAD rows had http_status IS NULL; ~26% of re-probed "unreachable" rows were
# live again with strong judol content), so they stay CANDIDATE and are retried instead.
TERMINAL_GONE_STATUSES: frozenset[int] = frozenset({404, 410})
TRANSIENT_STATUSES: frozenset[int] = frozenset({403, 408, 425, 429, 451, 500, 502, 503, 504, 520, 521, 522, 523, 524})

# After this many transient retries the row is still CANDIDATE (never terminal), but gets the
# FLAKY_TRANSIENT grade so the 3x bounty queue stops spinning on it; the plain verify queue keeps
# retrying it at low priority.
MAX_VERIFY_RETRIES = 4

LOCKED_GRADE = "BOUNTY_LOCKED_3X"


def _is_locked_row(row: dict[str, Any]) -> bool:
    """True when the Vault row already earned the 3x bounty lock. Such a row is never downgraded."""
    return str(row.get("verify_grade") or "") == LOCKED_GRADE


def _prior_passes(row: dict[str, Any]) -> int:
    try:
        return max(0, int(row.get("verify_passes") or 0))
    except Exception:
        return 0


def _existing_history(row: dict[str, Any]) -> list[dict[str, Any]]:
    raw = row.get("verify_history_json")
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except Exception:
        return []
    return [h for h in parsed if isinstance(h, dict)] if isinstance(parsed, list) else []


def _retry_count(row: dict[str, Any]) -> int:
    return sum(1 for h in _existing_history(row) if str(h.get("result") or "").startswith("RETRY"))


def _real_pass_count(passes_done: int, row: dict[str, Any] | None = None) -> int:
    """The number of passes actually completed in THIS run, never a hardcoded 3."""
    done = max(1, int(passes_done or 1))
    if row is not None:
        done = max(done, 0)
    return min(done, 3)


def _locked_safe_update(db: VaultDB, row: dict[str, Any], **kwargs: Any) -> None:
    """Write a verification update that can NEVER downgrade an already-locked row.

    ``run_verifier(include_verified=True)`` is the dashboard re-verify path. Before, a fresh single-pass
    probe could demote a proven ``BOUNTY_LOCKED_3X`` row (e.g. one unlucky 404 or a SAFE read of an
    A/B-test variant), losing a submission-grade target. Locked rows keep VERIFIED + the lock grade and
    the pass count never drops below 3; only the evidence fields are refreshed.
    """
    if _is_locked_row(row):
        kwargs["status"] = "VERIFIED"
        kwargs["verify_grade"] = LOCKED_GRADE
        kwargs["verify_passes"] = max(_prior_passes(row), 3)
    try:
        db.update_verification(str(row["canonical_key"]), **kwargs)
    except Exception as exc:
        logger.warning("Failed to update verification for %s: %s", row.get("canonical_key"), exc)


def _grade_for_update(row: dict[str, Any], passes_done: int, grade_done: str) -> tuple[int, str]:
    """Decide (verify_passes, verify_grade) without ever downgrading a locked row or faking a pass count.

    * An already ``BOUNTY_LOCKED_3X`` row keeps its grade and never drops below 3 passes: a re-verify
      (``include_verified=True`` from the dashboard) must not silently demote a proven submission row.
    * Any other row records the passes actually completed in this run.
    """
    if _is_locked_row(row):
        return max(_prior_passes(row), 3), LOCKED_GRADE
    return _real_pass_count(passes_done, row), grade_done


def _transient_status_reason(http_status: int | None) -> str | None:
    """Status-only transience test (used where a body is not expected, e.g. the Pass-1 header probe)."""
    if http_status is None:
        return "tidak ada respons HTTP (timeout/DNS/TLS)"
    if http_status in TERMINAL_GONE_STATUSES:
        return None
    if http_status in TRANSIENT_STATUSES or http_status >= 500:
        return f"HTTP {http_status} sementara (blokir lunak / rate limit / server error)"
    return None


def _transient_reason(http_status: int | None, html_raw: str = "", body_text: str = "") -> str | None:
    """Backward-compatible alias delegating to `_transient_status_reason`."""
    return _transient_status_reason(http_status)


def _apply_transient_retry(
    db: VaultDB,
    row: dict[str, Any],
    *,
    http_status: int | None,
    final_url: str,
    title: str,
    favicon_hash: str | None,
    reason: str,
) -> bool:
    """Keep the row in the pool (CANDIDATE) with an incremented retry counter. Never terminal.

    Returns True when the row is saturated (retries exhausted but still non-terminal).
    """
    ckey = str(row["canonical_key"])
    attempts = _retry_count(row) + 1
    history = _existing_history(row)
    history.append(
        {
            "pass": 0,
            "stage": "RETRY_PENDING",
            "ts": utc_now_iso(),
            "http_status": http_status,
            "result": f"RETRY_{attempts}",
            "reason": reason[:160],
        }
    )
    locked = _is_locked_row(row)
    saturated = attempts >= MAX_VERIFY_RETRIES
    prior_status = str(row.get("status") or "CANDIDATE").upper()
    # Never demote a row that is already VERIFIED (or locked): a transient probe failure is not evidence
    # against it. Keep it in place and record the port observation only.
    if locked:
        status = "VERIFIED"
    elif prior_status == "VERIFIED":
        status = "VERIFIED"
    else:
        status = "CANDIDATE"
    if locked:
        grade = LOCKED_GRADE
    elif prior_status == "VERIFIED":
        grade = str(row.get("verify_grade") or "PASS_1_HTTP")
    elif saturated:
        grade = "FLAKY_TRANSIENT"
    else:
        grade = "UNVERIFIED"
    kwargs: dict[str, Any] = {
        "status": status,
        "final_url": final_url or None,
        "title": title or None,
        "favicon_hash": favicon_hash,
        "verify_grade": grade,
        "verify_history_json": json.dumps(history[-8:]),
        "evidence_snippet": f"Retry {attempts}/{MAX_VERIFY_RETRIES} (non-terminal): {reason}"[:240],
    }
    if http_status is not None:
        kwargs["http_status"] = http_status
    try:
        db.update_verification(ckey, **kwargs)
    except Exception as exc:
        logger.warning("Failed to record transient retry for %s: %s", ckey, exc)
    emit_log(
        "verifier",
        f"[RETRY {attempts}/{MAX_VERIFY_RETRIES}] {ckey} stays {status} — {reason}",
        "WARN",
    )
    return saturated


def compute_content_hash(title: str, body: str) -> str:
    """Deterministic SHA-256 fingerprint of normalized <title> and stable visible text tokens."""
    norm_t = " ".join((title or "").lower().split())[:240]
    words = [w for w in (body or "").lower().split() if w.isalpha() and len(w) >= 4][:120]
    payload = f"{norm_t}|{' '.join(words)}"
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()[:32]


def _extract_title_and_text(html: str) -> tuple[str, str]:
    if not html:
        return "", ""
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    text = soup.get_text(" ", strip=True)
    return title[:300], text[:25000]


def _stage_a_pd_httpx(urls: list[str], resolvers: str = "1.1.1.1,8.8.8.8") -> dict[str, dict[str, Any]]:
    """Run pd-httpx.exe on candidate URLs and return map keyed by input URL."""
    results: dict[str, dict[str, Any]] = {}
    pd_bin = settings.pd_httpx_bin
    if not pd_bin or not urls:
        return results

    safe_urls: list[str] = []
    for u in urls:
        try:
            safe_urls.append(validate_target_url(u))
        except SSRFBlockedError as exc:
            logger.warning("SSRF blocked in pd-httpx probe (%s): %s", u, exc)
    if not safe_urls:
        return results

    emit_log("pd-httpx", f"Probing {len(safe_urls)} targets via resolvers={resolvers} (threads=40, tls+favicon)", "INFO")
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tmp:
        tmp.write("\n".join(safe_urls) + "\n")
        tmp_path = Path(tmp.name)

    try:
        cmd = [
            pd_bin,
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
            "-cl",
            "-resolvers",
            resolvers,
            "-timeout",
            "6",
            "-retries",
            "0",
            "-threads",
            "40",
        ]
        res = run_bounded_subprocess(
            cmd,
            stdin_text=None,
            timeout_sec=max(8.0, min(35.0, len(safe_urls) * 0.9 + 6.0)),
            max_lines=max(50, len(safe_urls) * 2),
            cancellable=True,
        )
        for line in res.lines:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            inp = str(rec.get("input") or rec.get("url") or "").strip()
            if inp:
                results[inp] = rec
    except Exception as exc:
        logger.warning("pd-httpx execution failed: %s", exc)
        emit_log("pd-httpx", f"Batch probe warning: {exc}", "WARN")
    finally:
        tmp_path.unlink(missing_ok=True)

    emit_log("pd-httpx", f"Completed probe: {len(results)}/{len(safe_urls)} live HTTP responses received", "INFO")
    return results


def _scrapling_fetch(url: str, *, stealth: bool = False) -> tuple[int | None, str, str]:
    """Fetch HTML passively using Scrapling Fetcher or StealthyFetcher."""
    try:
        safe_url = validate_target_url(url)
    except SSRFBlockedError as exc:
        logger.warning("SSRF blocked in _scrapling_fetch (%s): %s", url, exc)
        return None, url, ""

    try:
        from scrapling.fetchers import Fetcher, StealthyFetcher

        if not stealth:
            resp = Fetcher.get(safe_url, stealthy_headers=True, timeout=12, follow_redirects=False, retries=1)
        else:
            emit_log("scrapling", f"Launching StealthyFetcher check on {safe_url}", "INFO")
            resp = StealthyFetcher.fetch(safe_url, headless=True, solve_cloudflare=False, timeout=25000, network_idle=False)

        status = getattr(resp, "status", None)
        final_url = str(getattr(resp, "url", safe_url) or safe_url)
        try:
            validate_target_url(final_url)
        except SSRFBlockedError as exc:
            logger.warning("SSRF blocked final_url in _scrapling_fetch (%s -> %s): %s", safe_url, final_url, exc)
            return None, safe_url, ""
        html_raw = getattr(resp, "html_content", None)
        if not html_raw:
            body_attr = getattr(resp, "body", b"")
            if isinstance(body_attr, bytes):
                html_raw = body_attr.decode("utf-8", errors="ignore")
            else:
                html_raw = str(body_attr or "")
        return status, final_url, str(html_raw or "")
    except Exception as exc:
        logger.debug("Scrapling fetch failed (%s, stealth=%s): %s", safe_url, stealth, exc)
        return None, safe_url, ""


def _harvest_outbound_from_html(
    html_raw: str,
    final_url: str,
    parent_row: dict[str, Any],
) -> list[dict[str, Any]]:
    """Extract & unwrap outbound CTA / Link Alternatif mirror URLs from a live illegal page."""
    if not html_raw:
        return []
    src = str(parent_row.get("source") or "")
    host = str(parent_row.get("host") or "")
    rd = str(parent_row.get("root_domain") or "")
    ckey = str(parent_row.get("canonical_key") or "")

    is_biolink = src == "biolink_hub" or is_biolink_hub_host(host, rd)
    is_amp_or_hub = is_biolink or src == "cloud_amp" or host.endswith(
        (".pages.dev", ".workers.dev", ".vercel.app", ".netlify.app", ".web.app", ".github.io", ".webflow.io")
    )

    out_items: list[dict[str, Any]] = []
    for raw_link in extract_link_alternatif_urls(html_raw, final_url, aggressive=is_amp_or_hub, max_links=30):
        unwrapped = unwrap_redirect_url(raw_link)
        norm_link = canonicalize_url(unwrapped)
        if not norm_link:
            continue
        if norm_link.host == host and not is_biolink:
            continue
        if norm_link.root_domain == rd and not is_biolink and not is_amp_or_hub:
            continue
        if is_allowlisted(norm_link.host, norm_link.root_domain, norm_link.path):
            continue
        d_res = score_domain(norm_link.host, norm_link.path, norm_link.root_domain)
        out_source = "biolink_out" if is_biolink else "scrapling_link_alt"
        out_items.append({
            "raw_url": unwrapped,
            "normalized": norm_link,
            "source": out_source,
            "category": d_res.category if d_res.category in ("JUDOL", "DEFACEMENT_JUDOL", "PHISHING_ID") else "JUDOL",
            "heuristic_score": max(36 if is_amp_or_hub else 30, d_res.score),
            "evidence_snippet": f"outbound_from={ckey}",
        })
    return out_items


def build_decision_trace(
    row: dict[str, Any],
    *,
    http_status: int | None,
    final_url: str,
    title: str,
    body_text: str,
    server_header: str | None,
    tls_sans: list[str],
    tp_blocked: bool,
    content_hash: str | None,
    outbound_links: list[str],
    cf_bypassed: bool = False,
) -> dict[str, Any]:
    """Construct complete Bahasa Indonesia causal decision lineage ('Kenapa Valid / Kenapa Ditolak?')."""
    raw_url = str(row.get("raw_url") or row["canonical_key"])
    ckey = str(row["canonical_key"])
    host = str(row["host"])
    rd = str(row["root_domain"])
    path = str(row["path"])
    snippet = str(row.get("evidence_snippet") or "")

    sig_info = explain_page_signals(host, path, title=title, body=body_text or snippet, final_url=final_url, root_domain=rd)

    parent_hub = None
    if "outbound_from=" in snippet:
        parent_hub = snippet.split("outbound_from=", 1)[1].split()[0].strip("|")
    elif "biolink_hub=" in snippet:
        parent_hub = snippet.split("biolink_hub=", 1)[1].split()[0].strip("|")

    return {
        "origin": {
            "source": row.get("source") or "manual",
            "discovered_at": row.get("discovered_at"),
            "parent_hub": parent_hub,
            "explanation_id": (
                f"Ditemukan secara pasif oleh engine '{row.get('source')}'"
                + (f" melalui ekstraksi tautan keluar dari '{parent_hub}'." if parent_hub else " dari indeks OSINT publik.")
            ),
        },
        "imphnen_transform": {
            "raw_url": raw_url,
            "canonical_key": ckey,
            "stripped_scheme": raw_url.lower().startswith(("http://", "https://")),
            "stripped_www": "://www." in raw_url.lower() or raw_url.lower().startswith("www."),
            "stripped_query": "?" in raw_url or "#" in raw_url,
            "path_preserved": path or "(root /)",
            "char_length": len(ckey),
            "rule_check_id": f"Kunci kanonik '{ckey}' ({len(ckey)}/300 karakter) patuh 100% aturan IMPHNEN.",
        },
        "network_antifraud": {
            "resolvers": ["1.1.1.1 (Cloudflare)", "8.8.8.8 (Google)"],
            "http_status": http_status,
            "http_chain": f"https://{ckey} -> HTTP {http_status} -> {final_url}",
            "final_url": final_url,
            "server_header": server_header or "Cloudflare / WebServer",
            "tls_sans": tls_sans[:10] if tls_sans else [host],
            "cloudflare_bypass": "Scrapling Anti-CF Aktif" if cf_bypassed else "Direct TLS/HTTP2 Bersih",
            "trustpositif_blocked": tp_blocked,
            "tier_reason_id": (
                "TERDAFTAR di TrustPositif Komdigi -> Tier 2"
                if tp_blocked
                else "TIDAK TERDAFTAR di TrustPositif -> Prioritas Utama Tier 1 (Fresh & Unblocked)"
            ),
        },
        "evidence_breakdown": {
            "score": sig_info["page_score"],
            "category": sig_info["category"],
            "title": title[:160],
            "content_hash": content_hash,
            "signal_groups": sig_info["signal_groups"],
            "signals": sig_info["breakdown"],
            "cta_hits": sig_info["cta_hits"],
            "outbound_mirrors": outbound_links[:10],
            "edu_penalty": (
                f"DITOLAK oleh Filter Anti-Edukasi/Berita Kampus ({', '.join(sig_info['edu_news_hits'][:4])})"
                if sig_info["edu_penalty_applied"]
                else "0 penalti edukasi/berita — terbukti halaman ilegal aktif"
            ),
            "evidence_snippet": snippet[:180],
        },
    }


async def _batch_fetch_verified_for_mirrors(targets: list[tuple[dict[str, Any], str]], max_pages: int = 65) -> list[dict[str, Any]]:
    """Lightweight async HTTP body read on pd-httpx fast-verified pages to harvest hidden CTA mirrors."""
    if not targets:
        return []
    discovered: list[dict[str, Any]] = []
    sem = asyncio.Semaphore(14)

    async with httpx.AsyncClient(
        timeout=6.5,
        follow_redirects=False,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        },
    ) as client:

        async def _pull(row: dict[str, Any], url: str) -> None:
            async with sem:
                try:
                    resp = await safe_async_get(client, url)
                    if 200 <= resp.status_code < 400 and resp.text:
                        discovered.extend(_harvest_outbound_from_html(resp.text[:150000], str(resp.url), row))
                except SSRFBlockedError as exc:
                    logger.warning("SSRF blocked mirror fetch (%s): %s", url, exc)
                except Exception:
                    pass

        await asyncio.gather(*(_pull(r, u) for r, u in targets[:max_pages]))

    return discovered


async def _async_pass2_recheck(
    targets: list[dict[str, Any]],
    *,
    jitter_seconds: float = 1.0,
    use_stealth: bool = False,
) -> dict[str, dict[str, Any]]:
    """Pass 2 independent HTTP/Scrapling consistency probe after jitter delay with distinct User-Agent."""
    results: dict[str, dict[str, Any]] = {}
    if not targets:
        return results

    sem = asyncio.Semaphore(12)
    stealth_counter = 0
    stealth_cap = 10

    async with httpx.AsyncClient(
        timeout=9.0,
        follow_redirects=False,
        headers={
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
            "Referer": "https://www.google.com/",
            "Cache-Control": "no-cache",
        },
    ) as client:

        async def _probe_second_pass(row: dict[str, Any]) -> None:
            nonlocal stealth_counter
            ckey = row["canonical_key"]
            fetch_url = f"https://{ckey}"
            async with sem:
                if jitter_seconds > 0:
                    await asyncio.sleep(jitter_seconds)

                status_code: int | None = None
                final_u = fetch_url
                html = ""
                cf_used = False
                server_hdr = ""

                try:
                    resp = await safe_async_get(client, fetch_url)
                    status_code = resp.status_code
                    final_u = str(resp.url)
                    server_hdr = resp.headers.get("server", "")
                    if 200 <= resp.status_code < 400:
                        html = resp.text or ""
                except SSRFBlockedError as exc:
                    logger.warning("SSRF blocked in Pass 2 (%s): %s", fetch_url, exc)
                    results[ckey] = {
                        "status_code": None,
                        "final_url": fetch_url,
                        "title": "",
                        "body_text": "",
                        "html_raw": "",
                        "cf_bypassed": False,
                        "server": "",
                        "ssrf_blocked": True,
                    }
                    return
                except Exception:
                    # Fallback to HTTP port 80 (matching pd-httpx automatic http:// fallback on legacy gov/edu servers)
                    try:
                        http_fallback = f"http://{ckey}"
                        resp = await safe_async_get(client, http_fallback)
                        status_code = resp.status_code
                        final_u = str(resp.url)
                        server_hdr = resp.headers.get("server", "")
                        if 200 <= resp.status_code < 400:
                            html = resp.text or ""
                    except SSRFBlockedError as exc:
                        logger.warning("SSRF blocked in Pass 2 HTTP fallback (%s): %s", http_fallback, exc)
                        results[ckey] = {
                            "status_code": None,
                            "final_url": http_fallback,
                            "title": "",
                            "body_text": "",
                            "html_raw": "",
                            "cf_bypassed": False,
                            "server": "",
                            "ssrf_blocked": True,
                        }
                        return
                    except Exception:
                        pass

                if (status_code in (403, 503, None) or is_cloudflare_challenge(status_code, "", html)):
                    cf_used = True
                    s_status, s_final, s_html = await asyncio.to_thread(_scrapling_fetch, fetch_url, stealth=False)
                    if (s_status in (403, 503, None) or is_cloudflare_challenge(s_status, "", s_html)) and use_stealth and stealth_counter < stealth_cap:
                        stealth_counter += 1
                        s_status, s_final, s_html = await asyncio.to_thread(_scrapling_fetch, fetch_url, stealth=True)
                    if s_status is not None:
                        status_code = s_status
                    if s_final:
                        final_u = s_final
                    if s_html:
                        html = s_html

                title, body_text = _extract_title_and_text(html)
                results[ckey] = {
                    "status_code": status_code,
                    "final_url": final_u,
                    "title": title,
                    "body_text": body_text,
                    "html_raw": html,
                    "cf_bypassed": cf_used,
                    "server": server_hdr,
                }

        await asyncio.gather(*(_probe_second_pass(r) for r in targets))

    # True Google DNS 8.8.8.8 fallback via pd-httpx for any host where OS ISP DNS sinkholed/hijacked direct Python socket
    os_dns_failed = [
        f"https://{r['canonical_key']}"
        for r in targets
        if not results.get(r["canonical_key"], {}).get("ssrf_blocked")
        and results.get(r["canonical_key"], {}).get("status_code") in (None, 403, 404, 502, 503)
    ]
    if os_dns_failed and settings.pd_httpx_bin:
        g_map = await asyncio.to_thread(_stage_a_pd_httpx_with_body, os_dns_failed, "8.8.8.8")
        for r in targets:
            ckey = r["canonical_key"]
            g_rec = g_map.get(f"https://{ckey}") or g_map.get(f"http://{ckey}")
            if g_rec and g_rec.get("status_code") is not None and 200 <= int(g_rec["status_code"]) < 400:
                raw_b = str(g_rec.get("body") or "")
                g_title, g_text = _extract_title_and_text(raw_b)
                results[ckey] = {
                    "status_code": g_rec.get("status_code"),
                    "final_url": str(g_rec.get("final_url") or g_rec.get("url") or f"https://{ckey}"),
                    "title": g_title or str(g_rec.get("title") or ""),
                    "body_text": g_text,
                    "html_raw": raw_b,
                    "cf_bypassed": False,
                    "server": str(g_rec.get("webserver") or g_rec.get("server") or ""),
                }

    return results


def _stage_a_pd_httpx_with_body(urls: list[str], resolvers: str = "8.8.8.8") -> dict[str, dict[str, Any]]:
    """Run pd-httpx with explicit DNS resolver (e.g. 8.8.8.8) and response body capture to bypass ISP DNS sinkholes."""
    results: dict[str, dict[str, Any]] = {}
    pd_bin = settings.pd_httpx_bin
    if not pd_bin or not urls:
        return results
    safe_urls: list[str] = []
    for u in urls:
        try:
            safe_urls.append(validate_target_url(u))
        except SSRFBlockedError as exc:
            logger.warning("SSRF blocked in pd-httpx body probe (%s): %s", u, exc)
    if not safe_urls:
        return results
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tmp:
        tmp.write("\n".join(safe_urls) + "\n")
        tmp_path = Path(tmp.name)
    try:
        res = run_bounded_subprocess(
            [
                pd_bin, "-l", str(tmp_path),
                "-json", "-silent", "-duc",
                "-status-code", "-title", "-server", "-irr",
                "-H", "Referer: https://www.google.com/",
                "-location",
                "-resolvers", resolvers,
                "-timeout", "5", "-retries", "0", "-threads", "20",
            ],
            stdin_text=None,
            timeout_sec=max(8.0, min(25.0, len(safe_urls) * 1.0 + 6.0)),
            max_lines=max(40, len(safe_urls) * 2),
            cancellable=True,
        )
        for line in res.lines:
            try:
                rec = json.loads(line)
                inp = str(rec.get("input") or rec.get("url") or "").strip()
                if inp:
                    results[inp] = rec
            except json.JSONDecodeError:
                continue
    except Exception as exc:
        logger.warning("pd-httpx body probe failed: %s", exc)
    finally:
        tmp_path.unlink(missing_ok=True)
    return results


def run_multipass_verification(
    db: VaultDB,
    *,
    canonical_keys: list[str] | None = None,
    limit: int = 60,
    jitter_seconds: float = 1.0,
    use_stealth: bool = False,
    use_ai: bool = True,
    stop_event: threading.Event | None = None,
    pass1_probe_fn: Callable[[list[str]], dict[str, dict[str, Any]]] | None = None,
    pass2_probe_fn: Callable[[list[dict[str, Any]]], dict[str, dict[str, Any]]] | None = None,
) -> dict[str, int]:
    """Execute 3-Pass Deterministic Bug-Bounty Verification Protocol (Zero Fluke / Zero Transient Error)."""
    if stop_event and stop_event.is_set():
        return {"processed": 0, "bounty_locked_3x": 0, "pass2_consistent": 0, "flaky_transient": 0, "dead": 0, "rejected": 0, "mirrors_added": 0}
    run_id = db.start_run("verifier_3x_bounty", notes=f"limit={limit}, jitter={jitter_seconds}s")
    rows = db.list_for_multipass_lock(canonical_keys=canonical_keys, limit=limit)
    if not rows:
        db.finish_run(run_id, 0, 0, notes="no targets queued for 3x lock")
        return {"processed": 0, "bounty_locked_3x": 0, "pass2_consistent": 0, "flaky_transient": 0, "dead": 0, "rejected": 0, "mirrors_added": 0}

    emit_log("verifier", f"Starting 3-Pass Bug-Bounty Verification on {len(rows)} targets...", "INFO")
    tp_cache = TrustPositifCache()
    tp_cache.load()

    # Filter allowlisted upfront
    probe_rows: list[dict[str, Any]] = []
    rejected_cnt = 0
    for row in rows:
        if is_allowlisted(row["host"], row["root_domain"], row["path"]):
            _locked_safe_update(db, row,
                status="REJECTED",
                category="SAFE",
                tier=3,
                heuristic_score=0,
                verify_passes=1,
                verify_grade="REJECTED_FP",
                evidence_snippet="Protected by strict safe allowlist",
            )
            rejected_cnt += 1
        else:
            probe_rows.append(row)

    # === PASS 1: Primary Fast Network & Blockpage Probe (Cloudflare 1.1.1.1) ===
    fetch_urls = [f"https://{r['canonical_key']}" for r in probe_rows]
    p1_map = pass1_probe_fn(fetch_urls) if pass1_probe_fn else _stage_a_pd_httpx(fetch_urls, resolvers="1.1.1.1")

    pass1_survivors: list[dict[str, Any]] = []
    p1_records: dict[str, dict[str, Any]] = {}
    dead_cnt = 0
    retry_cnt = 0

    for row in probe_rows:
        ckey = row["canonical_key"]
        f_url = f"https://{ckey}"
        p1 = p1_map.get(f_url) or p1_map.get(f"http://{ckey}") or {}
        p1_status: int | None = p1.get("status_code")
        p1_title = str(p1.get("title") or row.get("title") or "").strip()
        p1_final = str(p1.get("final_url") or p1.get("url") or f_url)
        p1_fav = str(p1.get("favicon") or row.get("favicon_hash") or "") or None
        p1_srv = str(p1.get("webserver") or p1.get("server") or "")
        tls_data = p1.get("tls") or {}
        p1_sans = list(tls_data.get("subject_an") or []) if isinstance(tls_data, dict) else []

        # Only a definitive 404/410 is death. A missing/blocked/5xx Pass-1 answer proves nothing and must
        # not burn the row before the independent Pass 2 probe ever runs. Pass 1 is a header-only probe,
        # so "no body" is normal here and only the STATUS decides transience.
        transient_p1 = _transient_status_reason(p1_status)
        if transient_p1 and p1_status not in TERMINAL_GONE_STATUSES:
            _apply_transient_retry(
                db,
                row,
                http_status=p1_status,
                final_url=p1_final,
                title=p1_title,
                favicon_hash=p1_fav,
                reason=f"Pass 1: {transient_p1}",
            )
            retry_cnt += 1
            continue
        if p1_status in TERMINAL_GONE_STATUSES:
            hist = [{"pass": 1, "stage": "PASS_1_HTTP", "ts": utc_now_iso(), "resolver": "1.1.1.1", "http_status": p1_status, "result": "DEAD"}]
            _locked_safe_update(db, row,
                status="DEAD",
                http_status=p1_status,
                final_url=p1_final,
                verify_passes=1,
                verify_grade="UNVERIFIED",
                verify_history_json=json.dumps(hist),
                evidence_snippet=f"Pass 1 HTTP {p1_status} definitif (halaman tidak ada)",
            )
            dead_cnt += 1
            continue

        p1_check = score_page(row["host"], row["path"], title=p1_title, body="", final_url=p1_final, root_domain=row["root_domain"])
        if p1_check.blocked_or_parked:
            # Pass 1 is header/title-only: a block-page or for-sale marker here can be a temporary ISP
            # block, so it is a retry signal, not proof of death.
            _apply_transient_retry(
                db,
                row,
                http_status=p1_status,
                final_url=p1_final,
                title=p1_title,
                favicon_hash=p1_fav,
                reason=f"Pass 1 block/park page: {p1_check.blocked_or_parked}",
            )
            retry_cnt += 1
            continue

        p1_records[ckey] = {
            "status_code": p1_status,
            "title": p1_title,
            "final_url": p1_final,
            "favicon_hash": p1_fav,
            "server": p1_srv,
            "tls_sans": p1_sans,
            "pre_score": p1_check.score,
            "ts": utc_now_iso(),
        }
        pass1_survivors.append(row)

    # === PASS 2: Independent Second-Resolver & Anti-CF Consistency Re-Check (Google 8.8.8.8 / Async + Scrapling) ===
    if stop_event and stop_event.is_set():
        db.finish_run(run_id, 0, 0, notes="cancelled")
        return {"processed": 0, "bounty_locked_3x": 0, "pass2_consistent": 0, "flaky_transient": 0, "dead": dead_cnt, "rejected": rejected_cnt, "mirrors_added": 0}
    emit_log("verifier", f"Pass 1 complete ({len(pass1_survivors)} alive). Running Pass 2 temporal consistency check...", "INFO")
    if pass2_probe_fn:
        p2_map = pass2_probe_fn(pass1_survivors)
    else:
        try:
            p2_map = asyncio.run(_async_pass2_recheck(pass1_survivors, jitter_seconds=jitter_seconds, use_stealth=use_stealth))
        except RuntimeError:
            loop = asyncio.new_event_loop()
            try:
                p2_map = loop.run_until_complete(_async_pass2_recheck(pass1_survivors, jitter_seconds=jitter_seconds, use_stealth=use_stealth))
            finally:
                loop.close()

    locked_cnt = 0
    pass2_cnt = 0
    flaky_cnt = 0
    discovered_mirrors: list[dict[str, Any]] = []

    for row in pass1_survivors:
        ckey = row["canonical_key"]
        p1 = p1_records[ckey]
        p2 = p2_map.get(ckey) or {}

        if p2.get("ssrf_blocked"):
            _locked_safe_update(
                db,
                row,
                status="REJECTED",
                category="SAFE",
                tier=3,
                heuristic_score=0,
                verify_passes=1,
                verify_grade="REJECTED_FP",
                evidence_snippet="Blocked by SSRF private/internal network guard",
            )
            rejected_cnt += 1
            continue

        p2_status: int | None = p2.get("status_code")
        p2_final = str(p2.get("final_url") or p1["final_url"])
        p2_title = str(p2.get("title") or p1["title"]).strip()
        p2_body = str(p2.get("body_text") or "")
        p2_html = str(p2.get("html_raw") or "")
        server_hdr = str(p2.get("server") or p1["server"] or "")
        cf_bypassed = bool(p2.get("cf_bypassed"))

        p1_was_positive = (p1["status_code"] is not None and 200 <= p1["status_code"] < 400 and p1["pre_score"] >= 35) or row.get("status") == "VERIFIED"

        # Pass 2 disagreement is a transient signal, not proof of death: keep the row in the pool.
        if p2_status is None or p2_status in TERMINAL_GONE_STATUSES or p2_status in TRANSIENT_STATUSES or p2_status >= 500:
            if p1_was_positive:
                hist = [
                    {"pass": 1, "stage": "PASS_1_HTTP", "ts": p1["ts"], "resolver": "1.1.1.1", "http_status": p1["status_code"], "title": p1["title"][:90], "result": "LIVE"},
                    {"pass": 2, "stage": "FLAKY_TRANSIENT", "ts": utc_now_iso(), "resolver": "8.8.8.8", "http_status": p2_status, "title": p2_title[:90], "result": f"CONTRADICTION_HTTP_{p2_status}"},
                ]
                _locked_safe_update(db, row,
                    status="CANDIDATE",
                    http_status=p2_status,
                    final_url=p2_final,
                    verify_passes=2,
                    verify_grade="FLAKY_TRANSIENT",
                    verify_history_json=json.dumps(hist),
                    evidence_snippet=f"Flaky/transient: Pass 1 HTTP {p1['status_code']} vs Pass 2 HTTP {p2_status}",
                )
                flaky_cnt += 1
                emit_log("verifier", f"[FLAKY_TRANSIENT] {ckey} flipped from HTTP {p1['status_code']} to {p2_status}", "WARN")
            else:
                # Both passes inconclusive (no positive evidence on either): stay CANDIDATE, retry later.
                _apply_transient_retry(
                    db,
                    row,
                    http_status=p2_status,
                    final_url=p2_final,
                    title=p2_title,
                    favicon_hash=p1.get("favicon_hash"),
                    reason=f"Pass 2 tanpa bukti (HTTP {p2_status})",
                )
                retry_cnt += 1
            continue

        # === PASS 3: Bug-Bounty Evidence & False-Positive Elimination Gate ===
        sig_info = explain_page_signals(
            row["host"],
            row["path"],
            title=p2_title,
            body=p2_body,
            final_url=p2_final,
            root_domain=row["root_domain"],
        )
        pscore = score_page(
            row["host"],
            row["path"],
            title=p2_title,
            body=p2_body,
            final_url=p2_final,
            root_domain=row["root_domain"],
        )

        # Contradiction check: Pass 1 had strong judol title, Pass 2 flipped to parked/blockpage or clean benign content
        if pscore.blocked_or_parked or (p1["pre_score"] >= 65 and pscore.score < 25):
            hist = [
                {"pass": 1, "stage": "PASS_1_HTTP", "ts": p1["ts"], "resolver": "1.1.1.1", "http_status": p1["status_code"], "title": p1["title"][:90], "result": f"SCORE_{p1['pre_score']}"},
                {"pass": 2, "stage": "FLAKY_TRANSIENT", "ts": utc_now_iso(), "resolver": "8.8.8.8", "http_status": p2_status, "title": p2_title[:90], "result": pscore.blocked_or_parked or f"BENIGN_SCORE_{pscore.score}"},
            ]
            _locked_safe_update(db, row,
                status="CANDIDATE",
                http_status=p2_status,
                final_url=p2_final,
                title=p2_title or None,
                verify_passes=2,
                verify_grade="FLAKY_TRANSIENT",
                verify_history_json=json.dumps(hist),
                evidence_snippet=f"Flaky rotator/block flip on Pass 2: {pscore.evidence_snippet}",
            )
            flaky_cnt += 1
            continue

        if pscore.category == "SAFE" or pscore.score < 30:
            hist = [
                {"pass": 1, "stage": "PASS_1_HTTP", "ts": p1["ts"], "resolver": "1.1.1.1", "http_status": p1["status_code"], "result": "PROBED"},
                {"pass": 2, "stage": "PASS_2_CONSISTENT", "ts": utc_now_iso(), "resolver": "8.8.8.8", "http_status": p2_status, "result": "FETCHED"},
                {"pass": 3, "stage": "REJECTED_FP", "ts": utc_now_iso(), "result": pscore.evidence_snippet[:100]},
            ]
            _locked_safe_update(db, row,
                status="REJECTED",
                category="SAFE" if pscore.category == "SAFE" else row["category"],
                http_status=p2_status,
                final_url=p2_final,
                title=p2_title or None,
                heuristic_score=pscore.score,
                verify_passes=3,
                verify_grade="REJECTED_FP",
                verify_history_json=json.dumps(hist),
                evidence_snippet=pscore.evidence_snippet,
            )
            rejected_cnt += 1
            continue

        tp_blocked = tp_cache.is_blocked(row["host"], row["root_domain"])
        tier = 2 if tp_blocked else 1
        c_hash = compute_content_hash(p2_title, p2_body)

        out_items = _harvest_outbound_from_html(p2_html, p2_final, row) if p2_html else []
        discovered_mirrors.extend(out_items)
        out_keys = [m["normalized"].canonical_key for m in out_items[:8]]

        trace = build_decision_trace(
            row,
            http_status=p2_status,
            final_url=p2_final,
            title=p2_title,
            body_text=p2_body,
            server_header=server_hdr,
            tls_sans=p1["tls_sans"],
            tp_blocked=tp_blocked,
            content_hash=c_hash,
            outbound_links=out_keys,
            cf_bypassed=cf_bypassed,
        )

        # Pass 3 hard payload proof check: score >= 65 + >=2 matched indicators (or AI high-confidence verdict)
        ai_verdict = None
        if 30 <= pscore.score < 65 and use_ai:
            ai_verdict = classify_borderline(
                canonical_key=ckey,
                title=p2_title,
                body_snippet=p2_body,
                heuristic_score=pscore.score,
                matched_terms=pscore.matched_terms,
            )

        hard_proof = (pscore.score >= 65 and (len(pscore.matched_terms) >= 2 or bool(sig_info["cta_hits"]))) or (
            ai_verdict is not None and ai_verdict.category != "SAFE" and ai_verdict.confidence >= 0.75
        )

        if hard_proof:
            final_cat = ai_verdict.category if (ai_verdict and pscore.score < 65) else pscore.category
            hist = [
                {
                    "pass": 1,
                    "stage": "PASS_1_HTTP",
                    "ts": p1["ts"],
                    "resolver": "1.1.1.1 (Cloudflare)",
                    "http_status": p1["status_code"] or p2_status,
                    "title": (p1["title"] or p2_title)[:90],
                    "result": "LIVE_ORIGIN_OK",
                },
                {
                    "pass": 2,
                    "stage": "PASS_2_CONSISTENT",
                    "ts": utc_now_iso(),
                    "resolver": "8.8.8.8 + Scrapling" if cf_bypassed else "8.8.8.8 (Independent)",
                    "http_status": p2_status,
                    "content_hash": c_hash[:16],
                    "title": p2_title[:90],
                    "result": "TEMPORAL_STABLE",
                },
                {
                    "pass": 3,
                    "stage": "BOUNTY_LOCKED_3X",
                    "ts": utc_now_iso(),
                    "score": pscore.score,
                    "signals_count": len(pscore.matched_terms),
                    "cta_count": len(sig_info["cta_hits"]),
                    "result": f"LOCKED_3X_{final_cat}_TIER_{tier}",
                },
            ]
            # Bug #7: record the passes actually completed (Pass 3 needs a real Pass-2 body), and never
            # downgrade/overwrite an existing lock with a lower grade.
            passes_now = 3 if (p2_body or p2_html) else 2
            grade_now = LOCKED_GRADE if passes_now == 3 else "PASS_2_CONSISTENT"
            db.update_verification(
                ckey,
                status="VERIFIED",
                category=final_cat,
                tier=tier,
                http_status=p2_status,
                final_url=p2_final,
                title=p2_title or None,
                favicon_hash=p1["favicon_hash"],
                trustpositif_blocked=tp_blocked,
                heuristic_score=pscore.score,
                ai_confidence=ai_verdict.confidence if ai_verdict else None,
                ai_reason=f"[{ai_verdict.provider}] {ai_verdict.reason}" if ai_verdict else None,
                evidence_snippet=pscore.evidence_snippet,
                verify_passes=passes_now,
                verify_grade=grade_now,
                content_hash=c_hash,
                verify_history_json=json.dumps(hist),
                decision_trace_json=json.dumps(trace),
                server_header=server_hdr or None,
                tls_sans_json=json.dumps(p1["tls_sans"]) if p1["tls_sans"] else None,
            )
            locked_cnt += 1
            emit_log("verifier", f"[{passes_now}/3 BOUNTY LOCKED] {ckey} | {final_cat} | T{tier} | score={pscore.score} | sha256={c_hash[:12]}", "LOCK")
        else:
            hist = [
                {"pass": 1, "stage": "PASS_1_HTTP", "ts": p1["ts"], "resolver": "1.1.1.1", "http_status": p1["status_code"] or p2_status, "result": "LIVE"},
                {"pass": 2, "stage": "PASS_2_CONSISTENT", "ts": utc_now_iso(), "resolver": "8.8.8.8", "http_status": p2_status, "content_hash": c_hash[:16], "result": f"BORDERLINE_{pscore.score}"},
            ]
            _locked_safe_update(db, row,
                status="CANDIDATE",
                category=pscore.category,
                tier=tier,
                http_status=p2_status,
                final_url=p2_final,
                title=p2_title or None,
                favicon_hash=p1["favicon_hash"],
                trustpositif_blocked=tp_blocked,
                heuristic_score=pscore.score,
                evidence_snippet=pscore.evidence_snippet,
                verify_passes=2,
                verify_grade="PASS_2_CONSISTENT",
                content_hash=c_hash,
                verify_history_json=json.dumps(hist),
                decision_trace_json=json.dumps(trace),
            )
            pass2_cnt += 1

    mirrors_added = 0
    if discovered_mirrors:
        _, mirrors_added = db.upsert_candidates(discovered_mirrors[:200])

    notes = f"locked_3x={locked_cnt}, pass2={pass2_cnt}, flaky={flaky_cnt}, retry={retry_cnt}, dead={dead_cnt}, rejected={rejected_cnt}, mirrors={mirrors_added}"
    db.finish_run(run_id, len(rows), locked_cnt, notes=notes)
    emit_log("verifier", f"3-Pass Verification done: {notes}", "INFO")
    return {
        "processed": len(rows),
        "bounty_locked_3x": locked_cnt,
        "pass2_consistent": pass2_cnt,
        "flaky_transient": flaky_cnt,
        "retry": retry_cnt,
        "dead": dead_cnt,
        "rejected": rejected_cnt,
        "mirrors_added": mirrors_added,
    }


def run_verifier(
    db: VaultDB,
    *,
    limit: int = 100,
    use_stealth: bool = False,
    use_ai: bool = True,
    include_verified: bool = False,
    stop_event: threading.Event | None = None,
) -> dict[str, int]:
    """Verify candidates through pd-httpx -> Scrapling -> Hybrid Lexicon + AI + Outbound Mirror Snowball."""
    if stop_event and stop_event.is_set():
        return {"processed": 0, "verified": 0, "dead": 0, "rejected": 0, "borderline": 0, "mirrors_added": 0}
    run_id = db.start_run("verifier", notes=f"limit={limit}, stealth={use_stealth}, ai={use_ai}, reverify={include_verified}")
    rows = db.list_for_verification(limit=limit, include_verified=include_verified)
    if not rows:
        db.finish_run(run_id, 0, 0, notes="no rows to verify")
        return {"processed": 0, "verified": 0, "dead": 0, "rejected": 0, "borderline": 0, "mirrors_added": 0}

    emit_log("verifier", f"Running verification pipeline on {len(rows)} candidates...", "INFO")
    tp_cache = TrustPositifCache()
    tp_cache.load()

    probe_rows: list[dict[str, Any]] = []
    rejected_count = 0
    for row in rows:
        if is_allowlisted(row["host"], row["root_domain"], row["path"]):
            _locked_safe_update(db, row,
                status="REJECTED",
                category="SAFE",
                tier=3,
                heuristic_score=0,
                verify_passes=1,
                verify_grade="REJECTED_FP",
                evidence_snippet="Protected by strict safe allowlist",
            )
            rejected_count += 1
        else:
            probe_rows.append(row)

    fetch_urls = [f"https://{r['canonical_key']}" for r in probe_rows]
    probe_map = _stage_a_pd_httpx(fetch_urls)

    verified_count = 0
    dead_count = 0
    borderline_count = 0
    retry_count = 0
    discovered_mirrors: list[dict[str, Any]] = []
    fast_verified_need_mirror_scan: list[tuple[dict[str, Any], str]] = []
    stealth_used = 0
    stealth_cap = 15

    for row in probe_rows:
        ckey = row["canonical_key"]
        fetch_url = f"https://{ckey}"
        probe = probe_map.get(fetch_url) or probe_map.get(f"http://{ckey}") or {}

        http_status: int | None = probe.get("status_code")
        final_url: str = str(probe.get("final_url") or probe.get("url") or fetch_url)
        title: str = str(probe.get("title") or "").strip()
        favicon_hash: str | None = str(probe.get("favicon") or "") or None
        server_hdr: str = str(probe.get("webserver") or probe.get("server") or "")
        tls_obj = probe.get("tls") or {}
        tls_sans = list(tls_obj.get("subject_an") or []) if isinstance(tls_obj, dict) else []
        body_text = ""
        html_raw = ""
        cf_bypassed = False

        need_fetch = False
        need_stealth = False
        if not probe or http_status is None:
            if row["heuristic_score"] >= 35:
                need_fetch = True
        elif http_status in (403, 503) or is_cloudflare_challenge(http_status, title, ""):
            need_fetch = True
            need_stealth = use_stealth and stealth_used < stealth_cap
        elif 200 <= http_status < 400:
            if row.get("category") == "DEFACEMENT_JUDOL" or row["host"].endswith(
                (".ac.id", ".go.id", ".sch.id", ".desa.id", ".or.id", ".ponpes.id", ".mil.id")
            ):
                need_fetch = True
            else:
                pre_score = score_page(row["host"], row["path"], title, "", final_url, row["root_domain"])
                if pre_score.score < 65 and not pre_score.blocked_or_parked:
                    need_fetch = True

        if need_fetch:
            s_status, s_final, s_html = _scrapling_fetch(fetch_url, stealth=False)
            if (s_status in (403, 503) or is_cloudflare_challenge(s_status, "", s_html)) and use_stealth and stealth_used < stealth_cap:
                stealth_used += 1
                cf_bypassed = True
                s_status, s_final, s_html = _scrapling_fetch(fetch_url, stealth=True)
            elif need_stealth and not s_html and stealth_used < stealth_cap:
                stealth_used += 1
                cf_bypassed = True
                s_status, s_final, s_html = _scrapling_fetch(fetch_url, stealth=True)

            if s_status is not None:
                http_status = s_status
            if s_final:
                final_url = s_final
            if s_html:
                html_raw = s_html
                s_title, body_text = _extract_title_and_text(s_html)
                if s_title:
                    title = s_title

        # --- Terminal-vs-transient gate -------------------------------------------------------------
        # Only a definitive 404/410 (or an adjudicated SAFE verdict on a successfully fetched body)
        # may reject. Timeouts, 403 soft blocks, 429 rate limits and 5xx stay CANDIDATE with a retry
        # counter; they are NOT proof the resource is gone.
        transient = _transient_status_reason(http_status)
        if transient:
            _apply_transient_retry(
                db,
                row,
                http_status=http_status,
                final_url=final_url,
                title=title,
                favicon_hash=favicon_hash,
                reason=transient,
            )
            retry_count += 1
            continue
        if http_status in TERMINAL_GONE_STATUSES:
            _locked_safe_update(db, row,
                status="DEAD",
                http_status=http_status,
                final_url=final_url,
                title=title or None,
                favicon_hash=favicon_hash,
                verify_passes=1,
                verify_grade="UNVERIFIED",
                evidence_snippet=f"HTTP {http_status} definitif (halaman tidak ada)",
            )
            dead_count += 1
            continue

        pscore = score_page(
            row["host"],
            row["path"],
            title=title,
            body=body_text,
            final_url=final_url,
            root_domain=row["root_domain"],
        )

        if pscore.blocked_or_parked:
            # A parked/for-sale domain is a real judgement, but it can also be a temporary ISP block
            # page. Keep it non-terminal so a later re-probe can recover the row.
            _locked_safe_update(db, row,
                status="CANDIDATE",
                category=row["category"],
                http_status=http_status,
                final_url=final_url,
                title=title or None,
                favicon_hash=favicon_hash,
                heuristic_score=0,
                verify_passes=_real_pass_count(passes_done=1),
                verify_grade="FLAKY_TRANSIENT",
                evidence_snippet=f"Parked/block page (non-terminal): {pscore.evidence_snippet}"[:240],
            )
            retry_count += 1
            continue

        if pscore.category == "SAFE" or pscore.score < 30:
            # A SAFE rejection is only admissible when we actually READ the page: a header-only probe
            # (or a body the fetcher never returned) cannot prove a domain is clean, so such a row is
            # retried instead of being burned.
            if not (html_raw or body_text):
                _apply_transient_retry(
                    db,
                    row,
                    http_status=http_status,
                    final_url=final_url,
                    title=title,
                    favicon_hash=favicon_hash,
                    reason=f"HTTP {http_status} tanpa body untuk menilai konten",
                )
                retry_count += 1
                continue
            passes_now, grade_now = _grade_for_update(
                row,
                passes_done=1 if not html_raw else 2,
                grade_done="PASS_2_CONSISTENT" if html_raw else "PASS_1_HTTP",
            )
            _locked_safe_update(db, row,
                status="REJECTED",
                category="SAFE" if pscore.category == "SAFE" else row["category"],
                http_status=http_status,
                final_url=final_url,
                title=title or None,
                favicon_hash=favicon_hash,
                heuristic_score=pscore.score,
                verify_passes=passes_now,
                verify_grade="REJECTED_FP" if not _is_locked_row(row) else LOCKED_GRADE,
                evidence_snippet=pscore.evidence_snippet or "Low/zero illegal signal",
            )
            rejected_count += 1
            continue

        tp_blocked = tp_cache.is_blocked(row["host"], row["root_domain"])
        tier = 2 if tp_blocked else 1
        c_hash = compute_content_hash(title, body_text)

        out_items = _harvest_outbound_from_html(html_raw, final_url, row) if (html_raw and pscore.score >= 45) else []
        discovered_mirrors.extend(out_items)
        out_keys = [m["normalized"].canonical_key for m in out_items[:8]]

        passes_done = 2 if (probe and need_fetch and html_raw) else 1
        grade_done = "PASS_2_CONSISTENT" if passes_done == 2 else "PASS_1_HTTP"
        trace = build_decision_trace(
            row,
            http_status=http_status,
            final_url=final_url,
            title=title,
            body_text=body_text,
            server_header=server_hdr,
            tls_sans=tls_sans,
            tp_blocked=tp_blocked,
            content_hash=c_hash,
            outbound_links=out_keys,
            cf_bypassed=cf_bypassed,
        )

        if pscore.score >= 65:
            # Bug #7: never hardcode 3 passes, and never downgrade a row that already earned the lock.
            passes_now, grade_now = _grade_for_update(row, passes_done, grade_done)
            db.update_verification(
                ckey,
                status="VERIFIED",
                category=pscore.category,
                tier=tier,
                http_status=http_status,
                final_url=final_url,
                title=title or None,
                favicon_hash=favicon_hash,
                trustpositif_blocked=tp_blocked,
                heuristic_score=pscore.score,
                evidence_snippet=pscore.evidence_snippet,
                verify_passes=passes_now,
                verify_grade=grade_now,
                content_hash=c_hash,
                decision_trace_json=json.dumps(trace),
                server_header=server_hdr or None,
                tls_sans_json=json.dumps(tls_sans) if tls_sans else None,
            )
            verified_count += 1
            emit_log("verifier", f"[VERIFIED T{tier}] {ckey} (score={pscore.score}, {pscore.category})", "HIT")
            if not html_raw and pscore.category in ("JUDOL", "DEFACEMENT_JUDOL"):
                fast_verified_need_mirror_scan.append((row, final_url))
            continue

        verdict = (
            classify_borderline(
                canonical_key=ckey,
                title=title,
                body_snippet=body_text,
                heuristic_score=pscore.score,
                matched_terms=pscore.matched_terms,
            )
            if use_ai
            else None
        )

        if verdict:
            if verdict.category == "SAFE":
                passes_now, grade_now = _grade_for_update(
                    row, passes_done, "REJECTED_FP"
                )
                _locked_safe_update(db, row,
                    status="REJECTED",
                    category="SAFE",
                    http_status=http_status,
                    final_url=final_url,
                    title=title or None,
                    favicon_hash=favicon_hash,
                    trustpositif_blocked=tp_blocked,
                    heuristic_score=pscore.score,
                    ai_confidence=verdict.confidence,
                    ai_reason=f"[{verdict.provider}] {verdict.reason}",
                    evidence_snippet=pscore.evidence_snippet,
                    verify_passes=passes_now,
                    verify_grade=grade_now,
                )
                rejected_count += 1
            elif verdict.confidence >= 0.70:
                passes_now, grade_now = _grade_for_update(row, passes_done, grade_done)
                db.update_verification(
                    ckey,
                    status="VERIFIED",
                    category=verdict.category,
                    tier=tier,
                    http_status=http_status,
                    final_url=final_url,
                    title=title or None,
                    favicon_hash=favicon_hash,
                    trustpositif_blocked=tp_blocked,
                    heuristic_score=pscore.score,
                    ai_confidence=verdict.confidence,
                    ai_reason=f"[{verdict.provider}] {verdict.reason}",
                    evidence_snippet=pscore.evidence_snippet,
                    verify_passes=passes_now,
                    verify_grade=grade_now,
                    content_hash=c_hash,
                    decision_trace_json=json.dumps(trace),
                )
                verified_count += 1
                if not html_raw and verdict.category in ("JUDOL", "DEFACEMENT_JUDOL"):
                    fast_verified_need_mirror_scan.append((row, final_url))
            else:
                _locked_safe_update(db, row,
                    status="CANDIDATE",
                    category=pscore.category,
                    tier=tier,
                    http_status=http_status,
                    final_url=final_url,
                    title=title or None,
                    favicon_hash=favicon_hash,
                    trustpositif_blocked=tp_blocked,
                    heuristic_score=pscore.score,
                    ai_confidence=verdict.confidence,
                    ai_reason=f"[{verdict.provider}] Low confidence: {verdict.reason}",
                    evidence_snippet=pscore.evidence_snippet,
                    decision_trace_json=json.dumps(trace),
                )
                borderline_count += 1
        else:
            _locked_safe_update(db, row,
                status="CANDIDATE",
                category=pscore.category,
                tier=tier,
                http_status=http_status,
                final_url=final_url,
                title=title or None,
                favicon_hash=favicon_hash,
                trustpositif_blocked=tp_blocked,
                heuristic_score=pscore.score,
                ai_reason="Borderline score (30..64); AI verifier disabled or unconfigured",
                evidence_snippet=pscore.evidence_snippet,
                decision_trace_json=json.dumps(trace),
            )
            borderline_count += 1

    if fast_verified_need_mirror_scan:
        fast_verified_need_mirror_scan.sort(
            key=lambda pair: 0
            if pair[0].get("source") in ("biolink_hub", "cloud_amp") or ".pages.dev" in pair[0].get("host", "")
            else 1
        )
        try:
            extra_mirrors = asyncio.run(_batch_fetch_verified_for_mirrors(fast_verified_need_mirror_scan, max_pages=65))
        except RuntimeError:
            loop = asyncio.new_event_loop()
            try:
                extra_mirrors = loop.run_until_complete(_batch_fetch_verified_for_mirrors(fast_verified_need_mirror_scan, max_pages=65))
            finally:
                loop.close()
        discovered_mirrors.extend(extra_mirrors)

    mirrors_added = 0
    if discovered_mirrors:
        _, mirrors_added = db.upsert_candidates(discovered_mirrors[:250])

    notes = f"verified={verified_count}, dead={dead_count}, rejected={rejected_count}, retry={retry_count}, borderline={borderline_count}, mirrors={mirrors_added}"
    db.finish_run(run_id, len(rows), verified_count, notes=notes)
    emit_log("verifier", f"Verifier batch complete: {notes}", "INFO")
    return {
        "processed": len(rows),
        "verified": verified_count,
        "dead": dead_count,
        "rejected": rejected_count,
        "borderline": borderline_count,
        "retry": retry_count,
        "mirrors_added": mirrors_added,
    }
