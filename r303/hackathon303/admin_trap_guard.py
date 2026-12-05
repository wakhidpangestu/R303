"""Hackathon 303 Admin-Broadcasted Brand Trap & Collision Guard.

Playbook p.14 penalizes subsequent reporters on the same operator cluster to 10%
credit (max 5 pts). Any brand publicly broadcast by hackathon organizers is an
instant collision trap. This module provides deterministic offline auditing,
blocklist generation, and runtime exclusion guards for autopilot and run-24h.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Iterable

from r303.config import settings
from r303.hackathon303.evidence_collector import now_wib_iso
from r303.hackathon303.root_verifier import normalize_root_domain, open_readonly_sqlite

ADMIN_BROADCASTED_TRAP_BRANDS: tuple[str, ...] = (
    "BET2SLOT",
    "NUSABET",
    "HOKBET",
    "ORIBET",
    "SUPRASLOT",
    "TOYOSLOT",
    "EZEBET",
    "PURISLOT",
    "ASTONBET",
    "AGENT855",
    "ALADINCASH",
    "AON888",
    "AONCASH",
    "GOODBOLA",
    "LIGA855",
    "Slotking69",
    "Bandar55",
    "INTERWIN",
    "IDOLA188",
    "IBET44",
    "MABOSBET",
    "MAHA168",
    "BETBERRY",
    "DEPO168",
    "DEPOXITO",
    "MABOSWAY",
    "USERSLOT",
    "VIRTUSPLAY",
    "HOBI188",
    "ICONWIN",
    "BOLA99",
    "ROYALSLOT",
    "TOGEL86",
)

DEFAULT_TRAP_AUDIT_PATH = settings.data_dir / "h303_admin_trap_audit.json"
DEFAULT_TRAP_BLOCKLIST_PATH = settings.data_dir / "h303_admin_trap_blocklist.json"
DEFAULT_PRIORITY_TARGETS_PATH = settings.data_dir / "h303_priority_targets.json"
DEFAULT_PRIORITY_TARGETS_MD_PATH = settings.data_dir / "h303_priority_targets.md"

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def normalize_trap_token(value: str) -> str:
    """Normalize a brand or domain token to lowercase ASCII alphanumeric characters."""
    return _NON_ALNUM_RE.sub("", str(value or "").strip().lower())


NORMALIZED_TRAP_TOKENS: tuple[str, ...] = tuple(
    dict.fromkeys(normalize_trap_token(b) for b in ADMIN_BROADCASTED_TRAP_BRANDS if normalize_trap_token(b))
)
_TOKEN_TO_CANONICAL: dict[str, str] = {
    normalize_trap_token(b): b for b in ADMIN_BROADCASTED_TRAP_BRANDS if normalize_trap_token(b)
}


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise
    return path


def load_admin_trap_blocklist(path: Path | str | None = None) -> dict[str, Any]:
    """Load admin trap blocklist JSON if available, always retaining the 33 built-in tokens."""
    target = Path(path) if path is not None else DEFAULT_TRAP_BLOCKLIST_PATH
    tokens: list[str] = list(NORMALIZED_TRAP_TOKENS)
    blocked_cluster_ids: set[str] = set()
    blocked_domains: set[str] = set()

    if target.is_file():
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for tok in raw.get("normalized_tokens") or raw.get("tokens") or []:
                    norm = normalize_trap_token(str(tok))
                    if norm and norm not in tokens:
                        tokens.append(norm)
                for cid in raw.get("blocked_cluster_ids") or raw.get("matched_cluster_ids") or []:
                    c_str = str(cid or "").strip().lower()
                    if c_str:
                        blocked_cluster_ids.add(c_str)
                for dom in raw.get("blocked_domains") or raw.get("matched_domains") or []:
                    d_norm = normalize_root_domain(str(dom or "")) or str(dom or "").strip().lower()
                    if d_norm:
                        blocked_domains.add(d_norm)
        except Exception:
            pass

    return {
        "brands": list(ADMIN_BROADCASTED_TRAP_BRANDS),
        "normalized_tokens": tokens,
        "blocked_cluster_ids": sorted(blocked_cluster_ids),
        "blocked_domains": sorted(blocked_domains),
        "source_path": str(target),
    }


def match_admin_trap_brands(
    text: str,
    *,
    tokens: Iterable[str] | None = None,
) -> list[str]:
    """Return canonical trap brand names matched in `text` via case-insensitive & normalized token match."""
    raw = str(text or "").strip()
    if not raw:
        return []
    low = raw.lower()
    norm = normalize_trap_token(low)
    tok_list = list(tokens) if tokens is not None else list(NORMALIZED_TRAP_TOKENS)
    hits: list[str] = []
    for tok in tok_list:
        clean_tok = normalize_trap_token(tok)
        if not clean_tok:
            continue
        if clean_tok in low or clean_tok in norm:
            label = _TOKEN_TO_CANONICAL.get(clean_tok, clean_tok.upper())
            if label not in hits:
                hits.append(label)
    return hits


def _iter_nested_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        if value.strip():
            yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _iter_nested_strings(v)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _iter_nested_strings(item)


def check_cluster_for_admin_traps(
    cluster: dict[str, Any],
    *,
    blocklist: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Inspect a cluster dict against the 33 admin-broadcasted brand tokens and blocklist IDs/domains."""
    bl = blocklist or load_admin_trap_blocklist()
    tokens = bl.get("normalized_tokens") or NORMALIZED_TRAP_TOKENS
    blocked_cids = {str(c).strip().lower() for c in (bl.get("blocked_cluster_ids") or [])}
    blocked_doms = {
        normalize_root_domain(str(d)) or str(d).strip().lower()
        for d in (bl.get("blocked_domains") or [])
    }

    cid = str(cluster.get("cluster_id") or "").strip()
    seed = normalize_root_domain(str(cluster.get("seed_domain") or "")) or str(cluster.get("seed_domain") or "").strip().lower()
    title = str(cluster.get("seed_title") or "").strip()

    matched_brands: set[str] = set()
    matched_fields: dict[str, list[str]] = {}
    matched_domains: set[str] = set()

    if cid and cid.lower() in blocked_cids:
        matched_fields.setdefault("blocked_cluster_id", []).append(cid)

    for fname, val in (("cluster_id", cid), ("seed_domain", seed), ("seed_title", title)):
        if not val:
            continue
        hits = match_admin_trap_brands(val, tokens=tokens)
        if hits:
            matched_brands.update(hits)
            matched_fields[fname] = hits
            if fname == "seed_domain":
                matched_domains.add(seed)

    if seed and seed in blocked_doms:
        matched_fields.setdefault("blocked_domain", []).append(seed)
        matched_domains.add(seed)

    # Collect member domains across all known manifest layouts
    member_candidates: list[str] = []
    for key in ("cluster_claim", "cluster_members_sample", "cluster_members", "domains"):
        vals = cluster.get(key)
        if isinstance(vals, list):
            for entry in vals:
                if isinstance(entry, dict):
                    dom = str(entry.get("domain") or entry.get("root_domain") or "").strip()
                else:
                    dom = str(entry or "").strip()
                if dom:
                    member_candidates.append(dom)

    for dom in member_candidates:
        d_norm = normalize_root_domain(dom) or dom.lower()
        if d_norm in blocked_doms:
            matched_fields.setdefault("blocked_member_domain", []).append(d_norm)
            matched_domains.add(d_norm)
        hits = match_admin_trap_brands(dom, tokens=tokens)
        if hits:
            matched_brands.update(hits)
            matched_domains.add(d_norm)
            matched_fields.setdefault("member_domains", []).append(f"{d_norm} ({','.join(hits)})")

    # Inspect signals_by_class (e.g. mirror_graph/content_tracker strings) for hidden brand tokens
    if isinstance(cluster.get("signals_by_class"), dict):
        for s in _iter_nested_strings(cluster["signals_by_class"]):
            hits = match_admin_trap_brands(s, tokens=tokens)
            if hits:
                matched_brands.update(hits)
                matched_fields.setdefault("signals_by_class", []).append(f"{s[:80]} ({','.join(hits)})")

    is_trap = bool(matched_brands or matched_fields)
    return {
        "is_trap": is_trap,
        "cluster_id": cid,
        "seed_domain": seed,
        "matched_brands": sorted(matched_brands),
        "matched_domains": sorted(matched_domains),
        "matched_fields": matched_fields,
    }


def is_admin_trap_domain(domain: str, *, blocklist: dict[str, Any] | None = None) -> tuple[bool, list[str]]:
    """Quick helper to check a single domain string against the 33 admin trap brands."""
    bl = blocklist or load_admin_trap_blocklist()
    tokens = bl.get("normalized_tokens") or NORMALIZED_TRAP_TOKENS
    norm = normalize_root_domain(domain) or str(domain or "").strip().lower()
    blocked_doms = {
        normalize_root_domain(str(d)) or str(d).strip().lower()
        for d in (bl.get("blocked_domains") or [])
    }
    hits = match_admin_trap_brands(norm, tokens=tokens)
    if norm and norm in blocked_doms and "BLOCKLISTED_DOMAIN" not in hits:
        hits.append("BLOCKLISTED_DOMAIN")
    return bool(hits), hits


def audit_admin_brand_traps(
    *,
    priority_targets_path: Path | str = DEFAULT_PRIORITY_TARGETS_PATH,
    expanded_clusters_path: Path | str | None = None,
    db_path: Path | str = settings.db_path,
    audit_out_path: Path | str = DEFAULT_TRAP_AUDIT_PATH,
    blocklist_out_path: Path | str = DEFAULT_TRAP_BLOCKLIST_PATH,
    write_outputs: bool = True,
) -> dict[str, Any]:
    """Run offline collision audit of all 33 admin-broadcasted brands against Top-60, expanded clusters, and Vault DB."""
    pt_path = Path(priority_targets_path)
    exp_path = Path(expanded_clusters_path) if expanded_clusters_path is not None else (settings.data_dir / "h303_expanded_clusters.json")
    resolved_db = Path(db_path)

    # 1. Vault SQLite read-only audit first so DB-matched roots enrich cluster cross-checks too
    per_brand_vault: dict[str, dict[str, Any]] = {
        b: {
            "brand": b,
            "normalized_token": normalize_trap_token(b),
            "matching_rows": 0,
            "matching_distinct_roots": 0,
            "matching_locked_3x_rows": 0,
            "sample_roots": [],
        }
        for b in ADMIN_BROADCASTED_TRAP_BRANDS
    }
    vault_total_rows_scanned = 0
    vault_total_distinct_roots = 0
    vault_matched_roots_union: set[str] = set()
    vault_matched_rows_union = 0

    if resolved_db.is_file():
        with open_readonly_sqlite(resolved_db) as conn:
            vault_total_rows_scanned = int(conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0])
            vault_total_distinct_roots = int(
                conn.execute("SELECT COUNT(DISTINCT root_domain) FROM urls WHERE COALESCE(root_domain, '') != ''").fetchone()[0]
            )
            # Scan all rows once in Python to guarantee normalized hyphen/underscore stripping matches too.
            cursor = conn.execute(
                "SELECT host, root_domain, title, status, verify_grade FROM urls"
            )
            brand_roots_sets: dict[str, set[str]] = {b: set() for b in ADMIN_BROADCASTED_TRAP_BRANDS}
            for host, root_dom, title, status, grade in cursor:
                hay_raw = f"{host or ''} {root_dom or ''} {title or ''}"
                hits = match_admin_trap_brands(hay_raw, tokens=NORMALIZED_TRAP_TOKENS)
                if not hits:
                    continue
                vault_matched_rows_union += 1
                is_locked = (
                    str(status or "").upper() == "VERIFIED"
                    and str(grade or "").upper() == "BOUNTY_LOCKED_3X"
                )
                r_norm = normalize_root_domain(str(root_dom or host or "")) or str(root_dom or host or "").strip().lower()
                if r_norm:
                    vault_matched_roots_union.add(r_norm)
                for brand in hits:
                    st = per_brand_vault[brand]
                    st["matching_rows"] += 1
                    if is_locked:
                        st["matching_locked_3x_rows"] += 1
                    if r_norm:
                        brand_roots_sets[brand].add(r_norm)

            for brand, rset in brand_roots_sets.items():
                sorted_roots = sorted(rset)
                per_brand_vault[brand]["matching_distinct_roots"] = len(sorted_roots)
                per_brand_vault[brand]["sample_roots"] = sorted_roots[:10]

    enriched_blocklist = {
        "brands": list(ADMIN_BROADCASTED_TRAP_BRANDS),
        "normalized_tokens": list(NORMALIZED_TRAP_TOKENS),
        "blocked_cluster_ids": [],
        "blocked_domains": sorted(vault_matched_roots_union),
    }

    # 2. Priority targets audit (Top-4 + Slots #5-#60) against tokens + DB-matched roots
    priority_collisions: list[dict[str, Any]] = []
    top4_collisions: list[dict[str, Any]] = []
    slot5_60_collisions: list[dict[str, Any]] = []
    priority_checked = 0

    if pt_path.is_file():
        pt_data = json.loads(pt_path.read_text(encoding="utf-8"))
        queue_items = list(pt_data.get("priority_queue") or [])
        if not queue_items:
            queue_items = list(pt_data.get("top_4_full_weight") or []) + list(pt_data.get("slots_5_to_60_half_weight") or [])
        priority_checked = len(queue_items)
        for item in queue_items:
            res = check_cluster_for_admin_traps(item, blocklist=enriched_blocklist)
            if res["is_trap"]:
                entry = {
                    "queue_slot": item.get("queue_slot"),
                    "slot_tier": item.get("slot_tier", ""),
                    **res,
                }
                priority_collisions.append(entry)
                slot_num = int(item.get("queue_slot") or 0)
                if 1 <= slot_num <= 4 or "TOP_4" in str(item.get("slot_tier") or "").upper():
                    top4_collisions.append(entry)
                else:
                    slot5_60_collisions.append(entry)

    # 3. Expanded clusters audit against tokens + DB-matched roots
    expanded_collisions: list[dict[str, Any]] = []
    expanded_checked = 0
    if exp_path.is_file():
        exp_data = json.loads(exp_path.read_text(encoding="utf-8"))
        clusters = list(exp_data.get("clusters") or [])
        expanded_checked = len(clusters)
        for cl in clusters:
            res = check_cluster_for_admin_traps(cl, blocklist=enriched_blocklist)
            if res["is_trap"]:
                expanded_collisions.append(res)

    matched_cluster_ids = sorted({
        c["cluster_id"]
        for c in (priority_collisions + expanded_collisions)
        if c.get("cluster_id")
    })
    matched_domains = sorted(
        vault_matched_roots_union
        | {d for c in (priority_collisions + expanded_collisions) for d in (c.get("matched_domains") or [])}
    )

    brands_found_in_vault = [
        b for b, info in per_brand_vault.items() if int(info["matching_rows"]) > 0
    ]

    audit_payload: dict[str, Any] = {
        "generated_at_wib": now_wib_iso(),
        "playbook_rule": "Playbook p.14: subsequent reporters on same cluster receive 10% credit (max 5 pts).",
        "admin_brands_count": len(ADMIN_BROADCASTED_TRAP_BRANDS),
        "admin_brands": list(ADMIN_BROADCASTED_TRAP_BRANDS),
        "normalized_tokens": list(NORMALIZED_TRAP_TOKENS),
        "priority_targets_audit": {
            "source_path": str(pt_path),
            "total_slots_checked": priority_checked,
            "total_collisions": len(priority_collisions),
            "top_4_collisions": len(top4_collisions),
            "slots_5_to_60_collisions": len(slot5_60_collisions),
            "colliding_entries": priority_collisions,
            "slots_1_to_4_zero_collision": len(top4_collisions) == 0,
        },
        "expanded_clusters_audit": {
            "source_path": str(exp_path),
            "total_clusters_checked": expanded_checked,
            "total_collisions": len(expanded_collisions),
            "colliding_entries": expanded_collisions,
        },
        "vault_db_audit": {
            "source_path": str(resolved_db),
            "total_rows_scanned": vault_total_rows_scanned,
            "total_distinct_roots_scanned": vault_total_distinct_roots,
            "brands_with_matches_count": len(brands_found_in_vault),
            "brands_with_matches": brands_found_in_vault,
            "total_matching_rows_union": vault_matched_rows_union,
            "total_matching_distinct_roots_union": len(vault_matched_roots_union),
            "per_brand": list(per_brand_vault.values()),
        },
        "summary": {
            "priority_top60_collisions": len(priority_collisions),
            "priority_top4_collisions": len(top4_collisions),
            "expanded_clusters_collisions": len(expanded_collisions),
            "vault_matching_rows": vault_matched_rows_union,
            "vault_matching_distinct_roots": len(vault_matched_roots_union),
            "vault_brands_matched": len(brands_found_in_vault),
            "top60_replacement_required": len(priority_collisions) > 0,
        },
    }

    blocklist_payload: dict[str, Any] = {
        "generated_at_wib": now_wib_iso(),
        "description": "Blocklist of 33 admin-broadcasted judol trap brands and matched Vault roots/clusters to avoid 0.1x collision penalty.",
        "brands": list(ADMIN_BROADCASTED_TRAP_BRANDS),
        "normalized_tokens": list(NORMALIZED_TRAP_TOKENS),
        "blocked_cluster_ids": matched_cluster_ids,
        "blocked_domains": matched_domains,
        "blocked_domain_count": len(matched_domains),
    }

    if write_outputs:
        _atomic_write_json(Path(audit_out_path), audit_payload)
        _atomic_write_json(Path(blocklist_out_path), blocklist_payload)

    return {
        "audit": audit_payload,
        "blocklist": blocklist_payload,
        "audit_path": str(audit_out_path),
        "blocklist_path": str(blocklist_out_path),
    }
