"""Hackathon 303 24-Hour Solo 'Lock First, Deepen Later' Automation Engine.

Safety & Compliance Rules:
- 100% passive OSINT & read-only GET/HEAD public evidence only.
- Preserves r303/ssrf.py, robots.txt, SAFE_ROOT_DOMAINS, .go.id/.ac.id root protection,
  and BOUNTY_LOCKED_3X immutability.
- Enforces Submit-v1-First timing rule: multi-rail abuse packages (ACT_TICKET, ACT_ADUAN,
  ACT_MULTIRAIL) are ONLY unlocked for dispatch after v1_submitted=True is recorded.
- Enforces exact 300-second (5-minute) cooldown between new submissions, 60-submission cap,
  1-submission-per-operator-cluster anti-0.1x collision guard, and 5x Free Update cap.
- Never fabricates ticket/aduan ref_id values and never leaks API keys.
- Zero em-dash characters anywhere in code, comments, docstrings, or CLI outputs.
"""

from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import importlib.util
import json
import logging
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Callable

from PIL import Image

from r303.config import mask_secret, resolve_binary, run_bounded_subprocess, settings
from r303.hackathon303.abuse_kit import (
    MAX_FREE_UPDATES,
    SUBMIT_V1_FIRST_ADVISORY,
    AbuseTracker,
    check_takedown_effect,
    generate_abuse_kit,
)
from r303.hackathon303.dossier_builder import (
    build_dossier,
    capture_evidence_screenshot,
    validate_submission,
)
from r303.hackathon303.evidence_collector import (
    BaselineSnapshot,
    EvidenceBundle,
    collect_passive_evidence,
    now_wib_iso,
)
from r303.hackathon303.netra_client import NetraClient
from r303.hackathon303.root_verifier import normalize_root_domain, open_readonly_sqlite, verify_root_candidates
from r303.hackathon303.vault_pipeline import DEFAULT_EXPANDED_CLUSTERS_PATH

logger = logging.getLogger(__name__)

SUBMISSION_COOLDOWN_SEC = 300
MAX_SUBMISSIONS_CAP = 60

DEFAULT_AUTOPILOT_STATE_PATH = settings.data_dir / "h303_autopilot_state.json"
DEFAULT_SUBMISSIONS_DIR = settings.data_dir / "h303_submissions"

REQUIRED_GO_BINARIES: tuple[str, ...] = (
    "subfinder",
    "pd-httpx",
    "dnsx",
    "katana",
    "gau",
    "xurlfind3r",
    "certstream-server-go",
    "tlsx",
    "cdncheck",
    "asnmap",
    "gowitness",
    "uncover",
)

REQUIRED_PYTHON_PACKAGES: tuple[tuple[str, str], ...] = (
    ("httpx", "httpx"),
    ("bs4", "beautifulsoup4"),
    ("lxml", "lxml"),
    ("dns", "dnspython"),
    ("mmh3", "mmh3"),
    ("reportlab", "reportlab"),
    ("pypdf", "pypdf"),
    ("playwright", "playwright"),
    ("typer", "typer"),
    ("rich", "rich"),
    ("tldextract", "tldextract"),
    ("abuse_whois", "abuse_whois"),
    ("scrapling", "scrapling"),
)

OPTIONAL_PASSIVE_TOOLS: tuple[tuple[str, str, str], ...] = (
    ("urlscan", "binary", "urlscan-cli passive search/archive"),
    ("gitleaks", "binary", "gitleaks secret/OpSec scanner"),
    ("androguard", "python", "static offline APK inspector"),
)


def _atomic_write_json(target: Path | str, payload: dict[str, Any]) -> Path:
    path = Path(target)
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


def _sanitize_dir_token(domain: str) -> str:
    return "".join(ch if ch.isalnum() or ch in (".", "-", "_") else "_" for ch in domain.lower())


def _resolve_go_binary(name: str) -> str | None:
    if name == "pd-httpx":
        return settings.pd_httpx_bin
    return resolve_binary(name, settings.go_bin_dir, allow_path_fallback=True)


# --------------------------------------------------------------------------- Preflight Checker


@dataclass(slots=True)
class PreflightReport:
    go_no_go: str  # GO | CONDITIONAL_GO | NO_GO
    checked_at_wib: str
    go_binaries: dict[str, str | None]
    go_binaries_found: int
    go_binaries_total: int
    python_packages: dict[str, bool]
    python_packages_found: int
    python_packages_total: int
    netra_api_key_set: bool
    netra_api_key_masked: str
    team_name: str
    contact_email: str
    contact_is_placeholder: bool
    db_path: str
    db_exists: bool
    db_total_rows: int
    db_locked_3x_rows: int
    trustpositif_exists: bool
    warnings: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    optional_tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    optional_tools_found: int = 0
    optional_tools_total: int = len(OPTIONAL_PASSIVE_TOOLS)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_preflight_checks(
    *,
    db_path: Path | str | None = None,
    trustpositif_path: Path | str | None = None,
) -> PreflightReport:
    """Inspect all 12 Go binaries, Python deps, Netra key, team config, and read-only vault DB."""
    go_map: dict[str, str | None] = {name: _resolve_go_binary(name) for name in REQUIRED_GO_BINARIES}
    go_found = sum(1 for v in go_map.values() if v)

    py_map: dict[str, bool] = {
        pkg_label: importlib.util.find_spec(mod_name) is not None
        for mod_name, pkg_label in REQUIRED_PYTHON_PACKAGES
    }
    py_found = sum(1 for ok in py_map.values() if ok)

    opt_map: dict[str, dict[str, Any]] = {}
    for tool_name, kind, role in OPTIONAL_PASSIVE_TOOLS:
        if kind == "binary":
            resolved = resolve_binary(tool_name, settings.go_bin_dir, allow_path_fallback=True)
            opt_map[tool_name] = {
                "kind": kind,
                "role": role,
                "installed": bool(resolved),
                "path": resolved,
            }
        else:
            installed = importlib.util.find_spec(tool_name) is not None
            opt_map[tool_name] = {
                "kind": kind,
                "role": role,
                "installed": installed,
                "path": "python-pkg" if installed else None,
            }
    opt_found = sum(1 for info in opt_map.values() if info["installed"])

    netra_key = os.getenv("NETRA_API_KEY", "").strip() or settings.netra_api_key
    netra_set = bool(netra_key)
    netra_masked = mask_secret(netra_key) if netra_set else ""

    team_name = os.getenv("H303_TEAM_NAME", "").strip() or settings.h303_team_name
    contact_email = os.getenv("H303_CONTACT_EMAIL", "").strip() or settings.h303_contact_email
    contact_placeholder = (not contact_email) or contact_email.lower() == "ketua@example.com"

    resolved_db = Path(db_path or settings.db_path)
    db_exists = resolved_db.is_file()
    db_total = 0
    db_locked = 0
    warnings: list[str] = []
    blockers: list[str] = []

    if db_exists:
        try:
            with open_readonly_sqlite(resolved_db) as conn:
                db_total = int(conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0])
                db_locked = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM urls "
                        "WHERE UPPER(COALESCE(status, '')) = 'VERIFIED' "
                        "AND UPPER(COALESCE(verify_grade, '')) = 'BOUNTY_LOCKED_3X'"
                    ).fetchone()[0]
                )
        except Exception as exc:
            blockers.append(f"Failed to read vault DB {resolved_db}: {exc}")
    else:
        warnings.append(f"Vault database not found at {resolved_db} (use --db or R303_DB_PATH)")

    tp_path = Path(trustpositif_path or settings.trustpositif_path)
    tp_exists = tp_path.is_file()
    if not tp_exists:
        warnings.append(f"TrustPositif cache not found at {tp_path} (run r303 sync-trustpositif)")

    if not netra_set:
        warnings.append(
            "NETRA_API_KEY is unset in environment/.env (mandatory for live DeepSeek Uncensored competition calls; dry-run fallback active)"
        )
    if contact_placeholder:
        warnings.append("H303_CONTACT_EMAIL is still default/placeholder (set real team leader email before submit)")

    missing_py = [pkg for pkg, ok in py_map.items() if not ok]
    if missing_py:
        blockers.append(f"Missing Python packages: {', '.join(missing_py)}")

    missing_go = [b for b, p in go_map.items() if not p]
    if missing_go:
        warnings.append(f"Missing Go binaries in {settings.go_bin_dir}: {', '.join(missing_go)}")

    if blockers:
        status = "NO_GO"
    elif not db_exists or not netra_set or contact_placeholder or missing_go:
        status = "CONDITIONAL_GO"
    else:
        status = "GO"

    return PreflightReport(
        go_no_go=status,
        checked_at_wib=now_wib_iso(),
        go_binaries=go_map,
        go_binaries_found=go_found,
        go_binaries_total=len(REQUIRED_GO_BINARIES),
        python_packages=py_map,
        python_packages_found=py_found,
        python_packages_total=len(REQUIRED_PYTHON_PACKAGES),
        netra_api_key_set=netra_set,
        netra_api_key_masked=netra_masked,
        team_name=team_name,
        contact_email=contact_email,
        contact_is_placeholder=contact_placeholder,
        db_path=str(resolved_db),
        db_exists=db_exists,
        db_total_rows=db_total,
        db_locked_3x_rows=db_locked,
        trustpositif_exists=tp_exists,
        warnings=warnings,
        blockers=blockers,
        optional_tools=opt_map,
        optional_tools_found=opt_found,
        optional_tools_total=len(OPTIONAL_PASSIVE_TOOLS),
    )


# --------------------------------------------------------------------------- Stateful Quota & Cooldown Guard


class AutopilotState:
    """Persistent state enforcing 300s cooldown, 60-submission cap, cluster dedup, and 5x updates."""

    def __init__(
        self,
        state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
        *,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self.state_path = Path(state_path)
        self._clock = clock_fn or time.time
        self.data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        if self.state_path.is_file():
            try:
                raw = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    raw.setdefault("cooldown_sec", SUBMISSION_COOLDOWN_SEC)
                    raw.setdefault("max_submissions_cap", MAX_SUBMISSIONS_CAP)
                    raw.setdefault("last_submission_epoch", None)
                    raw.setdefault("last_submission_at_wib", "")
                    raw.setdefault("next_seq", 1)
                    raw.setdefault("submitted_domains", [])
                    raw.setdefault("submitted_clusters", [])
                    raw.setdefault("submissions", {})
                    return raw
            except Exception:
                pass
        return {
            "cooldown_sec": SUBMISSION_COOLDOWN_SEC,
            "max_submissions_cap": MAX_SUBMISSIONS_CAP,
            "last_submission_epoch": None,
            "last_submission_at_wib": "",
            "next_seq": 1,
            "submitted_domains": [],
            "submitted_clusters": [],
            "submissions": {},
        }

    def save(self) -> Path:
        return _atomic_write_json(self.state_path, self.data)

    def next_submission_id(self) -> str:
        seq = int(self.data.get("next_seq") or 1)
        return f"SUB-{seq:06d}"

    def cooldown_remaining_sec(self, *, now_epoch: float | None = None) -> float:
        last_ep = self.data.get("last_submission_epoch")
        if last_ep is None:
            return 0.0
        cur = float(now_epoch if now_epoch is not None else self._clock())
        elapsed = max(0.0, cur - float(last_ep))
        rem = float(SUBMISSION_COOLDOWN_SEC) - elapsed
        return round(rem, 2) if rem > 0.0 else 0.0

    def can_submit_cluster(
        self,
        cluster: dict[str, Any],
        *,
        now_epoch: float | None = None,
        ignore_cooldown: bool = False,
    ) -> tuple[bool, str]:
        subs: dict[str, Any] = self.data.get("submissions") or {}
        if len(subs) >= MAX_SUBMISSIONS_CAP:
            return False, f"SUBMISSION_CAP_REACHED:{len(subs)}/{MAX_SUBMISSIONS_CAP}"

        cid = str(cluster.get("cluster_id") or "").strip()
        seed = normalize_root_domain(str(cluster.get("seed_domain") or ""))
        if not seed:
            return False, "NO_ELIGIBLE_SEED_DOMAIN"

        submitted_clusters = set(self.data.get("submitted_clusters") or [])
        if cid and cid in submitted_clusters:
            return False, f"DUPLICATE_CLUSTER:{cid}"

        submitted_domains = set(self.data.get("submitted_domains") or [])
        if seed in submitted_domains:
            return False, f"DUPLICATE_DOMAIN:{seed}"

        cluster_members = {
            d
            for d in (normalize_root_domain(str(m)) for m in (cluster.get("cluster_claim") or []))
            if d
        }
        overlap = sorted(cluster_members & submitted_domains)
        if overlap:
            return False, f"CLUSTER_DOMAIN_OVERLAP:{overlap[0]}"

        if not ignore_cooldown:
            rem = self.cooldown_remaining_sec(now_epoch=now_epoch)
            if rem > 0.0:
                return False, f"COOLDOWN_ACTIVE:{rem:.1f}s"

        return True, "ELIGIBLE"

    def record_submission(
        self,
        *,
        submission_id: str,
        seed_domain: str,
        cluster_id: str,
        cluster_domains: list[str],
        out_dir: str,
        found_at: str,
        score_capped: int,
        slot_tier: str,
        v1_submitted: bool = False,
        dry_run: bool = False,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        ts_epoch = float(now_epoch if now_epoch is not None else self._clock())
        ts_wib = now_wib_iso()
        clean_seed = normalize_root_domain(seed_domain) or seed_domain.lower()
        all_members = sorted({
            d
            for d in [clean_seed, *(normalize_root_domain(str(x)) for x in cluster_domains)]
            if d
        })

        entry = {
            "submission_id": submission_id,
            "seed_domain": clean_seed,
            "cluster_id": cluster_id,
            "cluster_domains": all_members,
            "out_dir": str(out_dir),
            "found_at": found_at,
            "created_at_wib": ts_wib,
            "score_capped": int(score_capped),
            "slot_tier": slot_tier,
            "v1_submitted": bool(v1_submitted),
            "v1_submitted_at_wib": ts_wib if v1_submitted else "",
            "free_updates_used": 0,
            "max_free_updates": MAX_FREE_UPDATES,
            "dry_run": bool(dry_run),
            "last_effect_check": None,
        }
        self.data.setdefault("submissions", {})[submission_id] = entry
        if cluster_id and cluster_id not in self.data["submitted_clusters"]:
            self.data["submitted_clusters"].append(cluster_id)
        seen_doms = set(self.data.get("submitted_domains") or [])
        for dom in all_members:
            if dom not in seen_doms:
                seen_doms.add(dom)
                self.data["submitted_domains"].append(dom)

        self.data["last_submission_epoch"] = ts_epoch
        self.data["last_submission_at_wib"] = ts_wib
        self.data["next_seq"] = max(int(self.data.get("next_seq") or 1) + 1, len(self.data["submissions"]) + 1)
        self.save()
        return entry

    def mark_v1_submitted(self, submission_id_or_seed: str) -> dict[str, Any]:
        """Mark a prepared bundle as actually submitted (v1) to unlock post-v1 abuse kit dispatch."""
        subs: dict[str, Any] = self.data.get("submissions") or {}
        target_entry: dict[str, Any] | None = subs.get(submission_id_or_seed)
        if target_entry is None:
            for entry in subs.values():
                if entry.get("seed_domain") == submission_id_or_seed:
                    target_entry = entry
                    break
        if target_entry is None:
            raise KeyError(f"Submission {submission_id_or_seed!r} not found in autopilot state")

        ts = now_wib_iso()
        target_entry["v1_submitted"] = True
        target_entry["v1_submitted_at_wib"] = ts
        out_dir = Path(str(target_entry.get("out_dir") or ""))
        if out_dir.is_dir():
            tracker = AbuseTracker(out_dir / "abuse_ledger.json")
            tracker.mark_v1_submitted(
                seed_domain=str(target_entry.get("seed_domain") or ""),
                submission_id=str(target_entry.get("submission_id") or ""),
                submitted_at_wib=ts,
            )
        self.save()
        return target_entry


# --------------------------------------------------------------------------- Helpers for Lock-First & Deepen


def _build_dry_run_bundle(
    cluster: dict[str, Any],
    out_dir: Path,
    *,
    category: str = "judol",
) -> EvidenceBundle:
    """Create a deterministic offline EvidenceBundle with valid local image for --dry-run."""
    seed = normalize_root_domain(str(cluster.get("seed_domain") or "")) or str(cluster.get("seed_domain") or "")
    ts = now_wib_iso()
    shot_dir = out_dir / "screenshots"
    shot_dir.mkdir(parents=True, exist_ok=True)
    shot_path = shot_dir / "screenshot_01.jpg"
    Image.new("RGB", (1280, 720), color=(15, 23, 42)).save(shot_path, format="JPEG", quality=80)

    members = [m for m in (cluster.get("cluster_claim") or []) if m != seed]
    sig_classes = list(cluster.get("strong_signal_classes") or ["content_tracker", "certificate"])
    claims = ["EVID_BASIC", "EVID_ACTIVE", "EVID_KEYWORD", "EVID_FINGERPRINT"]
    for code in cluster.get("eligible_klaster_items") or []:
        if code not in claims:
            claims.append(code)

    return EvidenceBundle(
        seed_domain=seed,
        root_domain=seed,
        category_claim=category,
        found_at=ts,
        captured_at_wib=ts,
        robots_txt_fetched=True,
        robots_txt_allows_root=True,
        http_status=200,
        final_url=f"https://{seed}/",
        page_title=f"{seed.upper()} | Dry-Run Passive Verification",
        http_headers={"server": "nginx", "content-type": "text/html"},
        raw_html_sha256="0" * 64,
        dns_records={"A": ["93.184.216.34"], "NS": ["ns1.example-dns.net", "ns2.example-dns.net"]},
        origin_attribution={"behind_cdn": False, "primary_origin_ip": "93.184.216.34", "primary_origin_asn": "AS15133"},
        fingerprint={"frameworks": ["HTML5"], "cdn": "Direct"},
        keyword_evidence={
            "page_score": 85,
            "category": "JUDOL",
            "matched_terms": ["slot gacor", "deposit qris"],
            "promo_quotes": ["Slot Gacor Hari Ini (Dry-Run)"],
        },
        cluster_id=str(cluster.get("cluster_id") or ""),
        cluster_signal_classes=sig_classes,
        cluster_domains=[{"domain": d} for d in members],
        screenshots=[
            {
                "url": f"https://{seed}/",
                "label": "Screenshot 01 | Halaman Utama (Dry-Run)",
                "raw_path": str(shot_path),
                "bannered_path": str(shot_path),
                "raw_sha256": "0" * 64,
                "http_status": 200,
                "captured_at_wib": ts,
                "width": 1280,
                "height": 720,
            }
        ],
        baseline=BaselineSnapshot(
            domain=seed,
            dns_a=["93.184.216.34"],
            dns_ns=["ns1.example-dns.net", "ns2.example-dns.net"],
            http_status=200,
            final_url=f"https://{seed}/",
            is_active=True,
            is_blocked_id=False,
            raw_sha256="0" * 64,
            captured_at_wib=ts,
        ),
        suggested_claims=claims,
    )


def _capture_screenshot_with_fallback(
    url: str,
    shot_dir: Path,
    *,
    stem: str,
    label: str,
) -> dict[str, Any] | None:
    try:
        cap = capture_evidence_screenshot(url, shot_dir, filename_stem=stem, label=label)
        return cap.to_dict()
    except Exception as exc:
        logger.debug("Playwright screenshot failed for %s (%s); checking gowitness", url, exc)
        gw_bin = resolve_binary("gowitness", settings.go_bin_dir)
        if gw_bin:
            shot_dir.mkdir(parents=True, exist_ok=True)
            try:
                run_bounded_subprocess(
                    [gw_bin, "scan", "single", "-u", url, "-s", str(shot_dir), "--no-log-color"],
                    timeout_sec=20.0,
                    max_lines=40,
                    cancellable=True,
                )
            except Exception:
                pass
        return None


def _build_netra_context_blob(bundle: EvidenceBundle) -> str:
    parts = [
        f"Seed Domain: {bundle.seed_domain}",
        f"Final URL: {bundle.final_url}",
        f"Page Title: {bundle.page_title}",
        f"Matched Terms: {', '.join((bundle.keyword_evidence or {}).get('matched_terms') or [])}",
        f"Promo Quotes: {' | '.join((bundle.keyword_evidence or {}).get('promo_quotes') or [])}",
        f"Payment Evidence: {json.dumps(bundle.payment_evidence or {}, ensure_ascii=False)}",
        f"Ads Trackers: {json.dumps(bundle.ads_trackers or {}, ensure_ascii=False)}",
        f"Legal Claims: {json.dumps(bundle.legal_claims or {}, ensure_ascii=False)}",
    ]
    return "\n".join(parts)


# --------------------------------------------------------------------------- Phase 1: Lock-First


def run_lock_first(
    *,
    clusters_json_path: Path | str = DEFAULT_EXPANDED_CLUSTERS_PATH,
    clusters_manifest: dict[str, Any] | None = None,
    submissions_dir: Path | str = DEFAULT_SUBMISSIONS_DIR,
    state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
    top: int = 5,
    category: str = "judol",
    team: str | None = None,
    contact: str | None = None,
    screenshots: bool = True,
    dry_run: bool = False,
    wait_cooldown: bool = True,
    mark_v1_submitted: bool = False,
    enqueue: bool = True,
    outbox_root: Path | str | None = None,
    clock_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Phase 1 (Lock First): build validated v1 dossiers for Top N ranked clusters with strict guards."""
    if clusters_manifest is not None:
        manifest = clusters_manifest
    else:
        cpath = Path(clusters_json_path)
        if not cpath.is_file():
            raise FileNotFoundError(f"Expanded clusters JSON not found: {cpath}")
        manifest = json.loads(cpath.read_text(encoding="utf-8"))

    # Support virtual clock progression in dry-run when no custom clock/sleep is injected
    sim_offset = [0.0]
    base_clock = clock_fn or time.time

    def _effective_clock() -> float:
        return float(base_clock()) + sim_offset[0]

    def _effective_sleep(sec: float) -> None:
        if sleep_fn is not None:
            sleep_fn(sec)
        elif dry_run:
            sim_offset[0] += float(sec)
        else:
            time.sleep(sec)

    state = AutopilotState(state_path, clock_fn=_effective_clock)
    subs_root = Path(submissions_dir)
    subs_root.mkdir(parents=True, exist_ok=True)

    team_val = (team or "").strip() or os.getenv("H303_TEAM_NAME", "").strip() or settings.h303_team_name
    contact_val = (contact or "").strip() or os.getenv("H303_CONTACT_EMAIL", "").strip() or settings.h303_contact_email
    netra_key = os.getenv("NETRA_API_KEY", "").strip() or settings.netra_api_key

    eligible_clusters = [
        cl
        for cl in (manifest.get("clusters") or [])
        if cl.get("submission_eligible") and cl.get("seed_domain")
    ]
    selected = eligible_clusters[: max(1, int(top))]

    results: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    warnings: list[str] = []

    if not netra_key:
        warnings.append(
            "NETRA_API_KEY is unset; running deterministic local extraction (set NETRA_API_KEY before real competition submissions)."
        )

    for cl in selected:
        ok, reason = state.can_submit_cluster(cl, ignore_cooldown=wait_cooldown)
        if not ok:
            skipped.append({
                "cluster_id": cl.get("cluster_id"),
                "seed_domain": cl.get("seed_domain"),
                "reason": reason,
            })
            continue

        rem = state.cooldown_remaining_sec()
        cooldown_waited = 0.0
        if rem > 0.0:
            if wait_cooldown:
                _effective_sleep(rem)
                cooldown_waited = rem
            else:
                skipped.append({
                    "cluster_id": cl.get("cluster_id"),
                    "seed_domain": cl.get("seed_domain"),
                    "reason": f"COOLDOWN_ACTIVE:{rem:.1f}s",
                })
                continue

        seed = normalize_root_domain(str(cl.get("seed_domain") or ""))
        if not seed:
            continue

        # Live HTTP 200 OK freshness check before locking found_at
        if not dry_run:
            probes = asyncio.run(verify_root_candidates([seed], concurrency=1, timeout_sec=10.0))
            if not probes or not probes[0].is_live_200:
                err_msg = probes[0].parked_reason or probes[0].error if probes else "PROBE_FAILED"
                skipped.append({
                    "cluster_id": cl.get("cluster_id"),
                    "seed_domain": seed,
                    "reason": f"NOT_LIVE_200:{err_msg}",
                })
                continue

        sub_id = state.next_submission_id()
        out_dir = subs_root / f"{sub_id}_{_sanitize_dir_token(seed)}"
        out_dir.mkdir(parents=True, exist_ok=True)

        if dry_run:
            bundle = _build_dry_run_bundle(cl, out_dir, category=category)
        else:
            cluster_domain_dicts = [
                {"domain": d} for d in (cl.get("cluster_claim") or []) if d != seed
            ]
            bundle = collect_passive_evidence(
                seed,
                category_claim=category,
                cluster_domains=cluster_domain_dicts,
            )
            bundle.cluster_id = str(cl.get("cluster_id") or "")
            bundle.cluster_signal_classes = list(cl.get("strong_signal_classes") or [])
            for code in cl.get("eligible_klaster_items") or []:
                if code not in bundle.suggested_claims:
                    bundle.suggested_claims.append(code)

            if netra_key:
                try:
                    netra = NetraClient(api_key=netra_key)
                    netra.extract_verified_evidence(
                        _build_netra_context_blob(bundle),
                        url=bundle.final_url or f"https://{seed}/",
                        headers=bundle.http_headers,
                        task_type="autopilot_lock_first",
                    )
                    audit_sum = netra.get_audit_summary()
                    bundle.ai_used = list(audit_sum.get("ai_used") or bundle.ai_used)
                    note = str(audit_sum.get("metode_summary_id") or "")
                    if note and note not in bundle.ai_summary_notes:
                        bundle.ai_summary_notes = (bundle.ai_summary_notes + "\n" + note).strip()
                except Exception as exc:
                    warnings.append(f"Netra call failed for {seed}: {exc}")

            if screenshots:
                shot_dir = out_dir / "screenshots"
                target_main = bundle.final_url or f"https://{seed}/"
                cap1 = _capture_screenshot_with_fallback(
                    target_main,
                    shot_dir,
                    stem="screenshot_01",
                    label="Screenshot 01 | Halaman Utama",
                )
                if cap1:
                    bundle.screenshots.append(cap1)

        ev_path = out_dir / "evidence.json"
        _atomic_write_json(ev_path, bundle.to_dict())

        build_res = build_dossier(
            bundle,
            out_dir,
            submission_id=sub_id,
            team=team_val,
            contact=contact_val,
        )
        val = validate_submission(Path(build_res.claims_path), Path(build_res.pdf_path))

        tracker = AbuseTracker(out_dir / "abuse_ledger.json")
        tracker.data["seed_domain"] = seed
        tracker.data["submission_id"] = sub_id
        if mark_v1_submitted:
            tracker.mark_v1_submitted(seed_domain=seed, submission_id=sub_id)
        else:
            tracker.save()

        rec_entry = state.record_submission(
            submission_id=sub_id,
            seed_domain=seed,
            cluster_id=str(cl.get("cluster_id") or ""),
            cluster_domains=list(cl.get("cluster_claim") or [seed]),
            out_dir=str(out_dir),
            found_at=bundle.found_at,
            score_capped=build_res.score.capped_total,
            slot_tier=str(cl.get("slot_tier") or "TOP_4_FULL_WEIGHT"),
            v1_submitted=mark_v1_submitted,
            dry_run=dry_run,
        )

        enqueued_entry: dict[str, Any] | None = None
        if enqueue and val.valid:
            from r303.hackathon303.orca_submitter import OutboxError, enqueue_bundle

            resolved_outbox = Path(outbox_root) if outbox_root is not None else (subs_root.parent / "h303_outbox")
            try:
                enqueued_entry = enqueue_bundle(
                    out_dir,
                    outbox_root=resolved_outbox,
                    mode="v1",
                    require_valid=True,
                    cluster_id=str(cl.get("cluster_id") or ""),
                )
            except OutboxError as exc:
                warnings.append(f"Outbox enqueue skipped for {seed}: {exc}")

        results.append({
            "submission_id": sub_id,
            "seed_domain": seed,
            "cluster_id": rec_entry["cluster_id"],
            "out_dir": str(out_dir),
            "pdf_path": build_res.pdf_path,
            "claims_path": build_res.claims_path,
            "score_capped": build_res.score.capped_total,
            "lampiran_c_valid": val.valid,
            "validation_errors": val.errors,
            "v1_submitted": mark_v1_submitted,
            "cooldown_waited_sec": cooldown_waited,
            "enqueued": enqueued_entry is not None,
            "outbox_entry": enqueued_entry,
        })

    resolved_outbox_display = str(Path(outbox_root) if outbox_root is not None else (subs_root.parent / "h303_outbox"))
    return {
        "mode": "lock-first",
        "dry_run": dry_run,
        "generated_at_wib": now_wib_iso(),
        "total_selected": len(selected),
        "prepared_count": len(results),
        "enqueued_count": sum(1 for r in results if r.get("enqueued")),
        "outbox_root": resolved_outbox_display if enqueue else "",
        "skipped_count": len(skipped),
        "warnings": list(dict.fromkeys(warnings)),
        "results": results,
        "skipped": skipped,
        "state_path": str(state.state_path),
    }


# --------------------------------------------------------------------------- Phase 2: Deepen


def run_deepen(
    *,
    state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
    team: str | None = None,
    contact: str | None = None,
    dry_run: bool = False,
    allow_unsubmitted_abuse: bool = False,
    enqueue: bool = True,
    outbox_root: Path | str | None = None,
) -> dict[str, Any]:
    """Phase 2 (Deepen): enrich submitted bundles with abuse kits and Free Updates (max 5)."""
    state = AutopilotState(state_path)
    team_val = (team or "").strip() or os.getenv("H303_TEAM_NAME", "").strip() or settings.h303_team_name
    contact_val = (contact or "").strip() or os.getenv("H303_CONTACT_EMAIL", "").strip() or settings.h303_contact_email

    updated: list[dict[str, Any]] = []
    held: list[dict[str, Any]] = []

    subs: dict[str, Any] = state.data.get("submissions") or {}
    for sub_id, entry in subs.items():
        seed = str(entry.get("seed_domain") or "")
        out_dir = Path(str(entry.get("out_dir") or ""))
        ev_path = out_dir / "evidence.json"
        if not ev_path.is_file():
            held.append({"submission_id": sub_id, "seed_domain": seed, "reason": "MISSING_EVIDENCE_JSON"})
            continue

        tracker = AbuseTracker(out_dir / "abuse_ledger.json")
        v1_done = bool(entry.get("v1_submitted") or tracker.data.get("v1_submitted"))
        if not v1_done and not allow_unsubmitted_abuse:
            held.append({
                "submission_id": sub_id,
                "seed_domain": seed,
                "reason": "SUBMIT_V1_FIRST_GATE",
                "advisory": SUBMIT_V1_FIRST_ADVISORY,
            })
            continue

        used = int(tracker.data.get("free_updates_used") or 0)
        if used >= MAX_FREE_UPDATES:
            held.append({
                "submission_id": sub_id,
                "seed_domain": seed,
                "reason": f"FREE_UPDATE_CAP_REACHED:{used}/{MAX_FREE_UPDATES}",
            })
            continue

        bundle = EvidenceBundle.from_dict(json.loads(ev_path.read_text(encoding="utf-8")))
        if not dry_run:
            # Re-collect passive evidence to pick up deeper /deposit, ADS_*, or mirrors without mutating prior claims
            fresh = collect_passive_evidence(
                seed,
                category_claim=bundle.category_claim,
                cluster_domains=bundle.cluster_domains,
            )
            if fresh.payment_evidence:
                bundle.payment_evidence = fresh.payment_evidence
            if fresh.ads_trackers:
                bundle.ads_trackers = fresh.ads_trackers
            for sc in fresh.suggested_claims:
                if sc not in bundle.suggested_claims:
                    bundle.suggested_claims.append(sc)

        kit = generate_abuse_kit(
            bundle,
            out_dir,
            v1_submitted=v1_done,
            reporter_team=team_val,
            reporter_contact=contact_val,
        )

        # Apply free update if real tickets or effect changes exist; otherwise rebuild if new claims added
        claims_path = out_dir / "claims.json"
        existing_codes: list[str] = []
        if claims_path.is_file():
            old_claims = json.loads(claims_path.read_text(encoding="utf-8"))
            existing_codes = [str(c.get("item_code") or "") for c in (old_claims.get("claims") or [])]

        tickets = tracker.data.get("tickets") or []
        if tickets:
            res = tracker.apply_free_update(
                bundle,
                out_dir,
                submission_id=sub_id,
                team=team_val,
                contact=contact_val,
                existing_claims=existing_codes,
            )
        else:
            merged_claims = list(dict.fromkeys([*existing_codes, *(bundle.suggested_claims or [])]))
            res = build_dossier(
                bundle,
                out_dir,
                submission_id=sub_id,
                team=team_val,
                contact=contact_val,
                claim_codes=merged_claims,
            )
            tracker.data["free_updates_used"] = used + 1
            tracker.data.setdefault("update_history", []).append({
                "update_number": used + 1,
                "updated_at_wib": now_wib_iso(),
                "act_claims": [],
                "capped_score": res.score.capped_total,
                "pdf_path": res.pdf_path,
            })
            tracker.save()

        _atomic_write_json(ev_path, bundle.to_dict())
        entry["free_updates_used"] = int(tracker.data.get("free_updates_used") or 0)
        entry["score_capped"] = res.score.capped_total

        enqueued_entry: dict[str, Any] | None = None
        if enqueue:
            val_upd = validate_submission(Path(res.claims_path), Path(res.pdf_path))
            if val_upd.valid:
                from r303.hackathon303.orca_submitter import OutboxError, enqueue_bundle

                resolved_outbox = Path(outbox_root) if outbox_root is not None else (Path(state_path).parent / "h303_outbox")
                try:
                    enqueued_entry = enqueue_bundle(
                        out_dir,
                        outbox_root=resolved_outbox,
                        mode="update",
                        require_valid=True,
                        cluster_id=str(entry.get("cluster_id") or ""),
                    )
                except OutboxError:
                    pass

        updated.append({
            "submission_id": sub_id,
            "seed_domain": seed,
            "free_updates_used": entry["free_updates_used"],
            "max_free_updates": MAX_FREE_UPDATES,
            "score_capped": res.score.capped_total,
            "abuse_kit_ready": kit.ready_to_send_immediately,
            "abuse_manifest": kit.manifest_path,
            "pdf_path": res.pdf_path,
            "enqueued": enqueued_entry is not None,
            "outbox_entry": enqueued_entry,
        })

    state.save()
    resolved_outbox_display = str(Path(outbox_root) if outbox_root is not None else (Path(state_path).parent / "h303_outbox"))
    return {
        "mode": "deepen",
        "dry_run": dry_run,
        "generated_at_wib": now_wib_iso(),
        "updated_count": len(updated),
        "enqueued_count": sum(1 for u in updated if u.get("enqueued")),
        "outbox_root": resolved_outbox_display if enqueue else "",
        "held_count": len(held),
        "updated": updated,
        "held": held,
    }


# --------------------------------------------------------------------------- Phase 3: Monitor Effects


def run_monitor_effects(
    *,
    state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Phase 3 (Monitor Effects): passively compare live DNS/HTTP/TrustPositif vs T0 baseline."""
    state = AutopilotState(state_path)
    subs: dict[str, Any] = state.data.get("submissions") or {}
    checks: list[dict[str, Any]] = []

    for sub_id, entry in subs.items():
        seed = str(entry.get("seed_domain") or "")
        out_dir = Path(str(entry.get("out_dir") or ""))
        ev_path = out_dir / "evidence.json"
        if not ev_path.is_file():
            continue

        bundle = EvidenceBundle.from_dict(json.loads(ev_path.read_text(encoding="utf-8")))
        baseline = bundle.baseline or BaselineSnapshot(domain=bundle.seed_domain)
        if dry_run:
            effect_dict = {
                "domain": baseline.domain,
                "checked_at_wib": now_wib_iso(),
                "baseline_dns_a": list(baseline.dns_a),
                "current_dns_a": list(baseline.dns_a),
                "dns_nxdomain": False,
                "baseline_http_status": baseline.http_status,
                "current_http_status": baseline.http_status,
                "http_5xx_detected": False,
                "block_id_detected": False,
                "block_reason": "",
                "recommended_act_claims": [],
            }
        else:
            effect_dict = check_takedown_effect(baseline).to_dict()

        entry["last_effect_check"] = effect_dict
        checks.append({"submission_id": sub_id, **effect_dict})

    state.save()
    return {
        "mode": "monitor-effects",
        "dry_run": dry_run,
        "checked_at_wib": now_wib_iso(),
        "total_checked": len(checks),
        "nxdomain_or_5xx_count": sum(1 for c in checks if c.get("dns_nxdomain") or c.get("http_5xx_detected")),
        "block_detected_count": sum(1 for c in checks if c.get("block_id_detected")),
        "checks": checks,
    }
