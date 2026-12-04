"""Engine 4: Mirror Expander (concurrent subfinder + katana + smart Indonesian permuter + dnsx, <10s in fast mode)."""

from __future__ import annotations

import concurrent.futures
import logging
import re
import threading
from typing import Any

from r303.config import run_bounded_subprocess, settings
from r303.db import VaultDB
from r303.lexicon import BIOLINK_HUB_DOMAINS, SUBDOMAIN_SHARED_ROOTS, is_allowlisted, score_domain
from r303.normalize import canonicalize_url, unwrap_redirect_url

logger = logging.getLogger(__name__)

MIRROR_NUMERIC_SUFFIXES = ("77", "88", "99", "123", "138", "168", "288", "303", "777", "888")
MIRROR_TLDS = ("xyz", "vip", "site", "online", "club", "win", "pro", "live", "top", "click")

_NON_SUBFINDER_SHARED = frozenset({
    *SUBDOMAIN_SHARED_ROOTS,
    *BIOLINK_HUB_DOMAINS,
    "it.com",
    "myredirects.site",
    "rebrand.ly",
    "t.ly",
    "cutt.ly",
    "s.id",
    "bit.ly",
})


def _run_tool_lines(
    cmd: list[str],
    stdin_text: str | None = None,
    timeout: float = 9.0,
    max_lines: int = 200,
) -> list[str]:
    try:
        res = run_bounded_subprocess(
            cmd,
            stdin_text=stdin_text,
            timeout_sec=timeout,
            max_lines=max_lines,
            cancellable=True,
        )
        return res.lines
    except Exception as exc:
        logger.warning("Command %s failed: %s", cmd[0], exc)
        return []


def generate_mirror_permutations(domain_or_host: str, max_per_domain: int = 36) -> list[str]:
    """Generate smart Indonesian mirror domain permutations (numeric suffix + TLD swaps), handling shared roots cleanly."""
    low = domain_or_host.lower().strip(".")
    parts = low.split(".")
    if len(parts) < 2:
        return []

    two_level = ".".join(parts[-2:])
    label = re.sub(r"[^a-z0-9-]", "", parts[0]).strip("-")
    if len(label) < 3:
        return []

    base_stem = re.sub(r"\d+$", "", label).rstrip("-")
    if len(base_stem) < 3:
        base_stem = label

    perms: list[str] = []
    seen: set[str] = {low}

    for tld in MIRROR_TLDS:
        cand = f"{label}.{tld}"
        if cand not in seen:
            seen.add(cand)
            perms.append(cand)

    orig_tld = "com" if two_level in _NON_SUBFINDER_SHARED else ".".join(parts[1:])
    for num in MIRROR_NUMERIC_SUFFIXES:
        for tld in (orig_tld, "xyz", "vip", "site", "live", "pro"):
            cand = f"{base_stem}{num}.{tld}"
            if cand not in seen:
                seen.add(cand)
                perms.append(cand)
            if len(perms) >= max_per_domain:
                return perms
    return perms[:max_per_domain]


def run_mirror_expander(
    db: VaultDB,
    limit: int = 20,
    *,
    seed_keys: list[str] | None = None,
    stop_event: threading.Event | None = None,
) -> dict[str, int]:
    """Passively multiply JUDOL domains via concurrent subfinder, katana, and dnsx-verified permutations (<10s)."""
    if stop_event and stop_event.is_set():
        return {"found": 0, "inserted": 0}

    run_id = db.start_run("mirror_expander", notes=f"seed_limit={limit}, explicit_seeds={len(seed_keys or [])}")

    seeds: list[dict[str, Any]] = []
    if seed_keys:
        for k in seed_keys[:limit]:
            norm = canonicalize_url(k)
            if norm:
                seeds.append({
                    "canonical_key": norm.canonical_key,
                    "host": norm.host,
                    "root_domain": norm.root_domain,
                })
    else:
        seeds = db.list_verified_domains(category="JUDOL", limit=limit)

    if not seeds:
        db.finish_run(run_id, 0, 0, notes="no JUDOL seeds in vault")
        return {"found": 0, "inserted": 0}

    dedicated_roots = list(
        dict.fromkeys(
            row["root_domain"]
            for row in seeds
            if row.get("root_domain") and row["root_domain"] not in _NON_SUBFINDER_SHARED
        )
    )[:6]
    perm_bases = list(
        dict.fromkeys(
            (row["host"] if row.get("root_domain") in _NON_SUBFINDER_SHARED else row["root_domain"])
            for row in seeds
            if row.get("host")
        )
    )[:8]
    seed_urls = [f"https://{row['canonical_key']}" for row in seeds[:4]]

    def _job_subfinder() -> list[dict[str, Any]]:
        if not settings.subfinder_bin or not dedicated_roots or (stop_event and stop_event.is_set()):
            return []
        out: list[dict[str, Any]] = []
        sub_lines = _run_tool_lines(
            [settings.subfinder_bin, "-silent", "-timeout", "4", "-max-time", "1"],
            stdin_text="\n".join(dedicated_roots) + "\n",
            timeout=6.5,
            max_lines=120,
        )
        for sub in sub_lines:
            norm = canonicalize_url(sub)
            if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
                continue
            dscore = score_domain(norm.host, norm.path, norm.root_domain)
            out.append({
                "raw_url": sub,
                "normalized": norm,
                "source": "subfinder_mirror",
                "category": "JUDOL",
                "heuristic_score": max(32, dscore.score),
                "evidence_snippet": f"passive_subdomain_of={norm.root_domain}",
            })
        return out

    def _job_katana() -> list[dict[str, Any]]:
        if not settings.katana_bin or not seed_urls or (stop_event and stop_event.is_set()):
            return []
        out: list[dict[str, Any]] = []
        kat_lines = _run_tool_lines(
            [settings.katana_bin, "-silent", "-d", "1", "-ct", "6s", "-jc", "-c", "6", "-rl", "25", "-timeout", "5"],
            stdin_text="\n".join(seed_urls) + "\n",
            timeout=7.5,
            max_lines=120,
        )
        for raw_url in kat_lines:
            unwrapped = unwrap_redirect_url(raw_url)
            norm = canonicalize_url(unwrapped)
            if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
                continue
            dscore = score_domain(norm.host, norm.path, norm.root_domain)
            if dscore.score >= 22 or norm.root_domain in dedicated_roots:
                out.append({
                    "raw_url": unwrapped,
                    "normalized": norm,
                    "source": "katana_mirror",
                    "category": "JUDOL",
                    "heuristic_score": max(32, dscore.score),
                    "evidence_snippet": "katana_link_alternatif",
                })
        return out

    def _job_dnsx_perms() -> list[dict[str, Any]]:
        if not settings.dnsx_bin or not perm_bases or (stop_event and stop_event.is_set()):
            return []
        perm_domains: list[str] = []
        for base in perm_bases:
            perm_domains.extend(generate_mirror_permutations(base, max_per_domain=24))
        unique_perms = list(dict.fromkeys(perm_domains))[:180]
        if not unique_perms:
            return []
        live_perms = _run_tool_lines(
            [settings.dnsx_bin, "-silent", "-r", "1.1.1.1,8.8.8.8", "-t", "35", "-timeout", "2s", "-retry", "1"],
            stdin_text="\n".join(unique_perms) + "\n",
            timeout=6.5,
            max_lines=100,
        )
        out: list[dict[str, Any]] = []
        for dom in live_perms:
            norm = canonicalize_url(dom)
            if not norm or is_allowlisted(norm.host, norm.root_domain, norm.path):
                continue
            dscore = score_domain(norm.host, norm.path, norm.root_domain)
            out.append({
                "raw_url": dom,
                "normalized": norm,
                "source": "dnsx_permuter",
                "category": "JUDOL",
                "heuristic_score": max(35, dscore.score),
                "evidence_snippet": "live_dns_mirror_permutation",
            })
        return out

    candidates: list[dict[str, Any]] = []
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=3)
    try:
        futs = [pool.submit(_job_subfinder), pool.submit(_job_katana), pool.submit(_job_dnsx_perms)]
        done, _ = concurrent.futures.wait(futs, timeout=9.0)
        for f in done:
            try:
                candidates.extend(f.result())
            except Exception:
                pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if stop_event and stop_event.is_set():
        db.finish_run(run_id, 0, 0, notes="cancelled")
        return {"found": 0, "inserted": 0}

    valid_count, inserted_count = db.upsert_candidates(candidates)
    db.finish_run(run_id, valid_count, inserted_count, notes=f"seeds={len(seeds)}")
    return {"found": valid_count, "inserted": inserted_count}
