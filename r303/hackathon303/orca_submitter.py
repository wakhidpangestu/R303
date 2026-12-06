"""Orca Embedded Browser Sequential Auto-Submitter & Folder Outbox Queue for Hackathon 303.

Safety & Compliance Rules:
- 100% passive OSINT submission automation only. Zero cyber attacks, zero exploitation,
  zero DDoS, zero CAPTCHA/Turnstile/anti-bot bypass.
- Hard CAPTCHA & Auth Guard: inspects live interactive snapshots before every fill/click;
  immediately aborts cleanly with human-action-needed status on any CAPTCHA, Turnstile,
  reCAPTCHA, hCaptcha, Cloudflare challenge, or unauthenticated login screen.
- Strict Anti-DQ Pre-Submit Gate: enforces Lampiran C validation, live HTTP 200 OK non-parked
  check via r303.ssrf, found_at <= 24h freshness, ai_used Netra DeepSeek Uncensored, 310s
  cooldown between all submissions (both new v1 and updates), duplicate domain/cluster guard,
  preview Diabaikan warning guard, and <= 5 Free Updates per submission_id.
- Zero em-dash characters anywhere in code, docstrings, comments, or output.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable

import httpx

from r303.config import settings, utf8_subprocess_env
from r303.hackathon303.abuse_kit import MAX_FREE_UPDATES, AbuseTracker
from r303.hackathon303.autopilot import (
    DEFAULT_AUTOPILOT_STATE_PATH,
    AutopilotState,
    _atomic_write_json,
    _sanitize_dir_token,
)
from r303.hackathon303.dossier_builder import validate_submission
from r303.hackathon303.evidence_collector import WIB_TZ, now_wib, now_wib_iso
from r303.hackathon303.root_verifier import normalize_root_domain
from r303.lexicon import detect_block_or_parked
from r303.ssrf import SSRFBlockedError, safe_sync_get

logger = logging.getLogger(__name__)

DEFAULT_OUTBOX_ROOT = settings.data_dir / "h303_outbox"
DEFAULT_SUBMIT_PROFILE_PATH = settings.data_dir / "h303_submit_profile.json"
DEFAULT_PORTAL_SUBMIT_URL = "https://imphnen.dev/hackaton-anti-judol/submit"

MIN_COOLDOWN_SEC = 300
DEFAULT_COOLDOWN_SEC = 310
DEFAULT_MAX_PREVIEW_POLLS = 45
DEFAULT_PREVIEW_POLL_SEC = 1.0
DEFAULT_POST_SUBMIT_CONFIRM_POLLS = 45
MAX_FULL_WEIGHT_SUBMISSIONS = 60
MAX_FREE_UPDATES_PER_SUBMISSION = MAX_FREE_UPDATES
MAX_FOUND_AT_AGE_HOURS = 24
MAX_PORTAL_NOTES_CHARS = 140

OUTBOX_BUCKETS: tuple[str, ...] = ("pending", "submitted", "updates", "failed")


def get_default_portal_submit_url() -> str:
    """Return configured Hackathon 303 portal submit URL (env override or official default)."""
    return (
        os.getenv("H303_PORTAL_SUBMIT_URL", "").strip()
        or getattr(settings, "h303_portal_submit_url", "")
        or DEFAULT_PORTAL_SUBMIT_URL
    )


# --------------------------------------------------------------------------- Custom Errors


class OutboxError(ValueError):
    """Base error for folder outbox queue operations."""


class OutboxValidationError(OutboxError):
    """Raised when a bundle fails Lampiran C / anti-DQ pre-enqueue checks."""

    def __init__(self, message: str, errors: list[str] | None = None) -> None:
        super().__init__(message)
        self.errors = list(errors or [])


class DuplicateSubmissionError(OutboxError):
    """Raised when a duplicate seed_domain or cluster_id is already queued or submitted."""


class UpdateCapExceededError(OutboxError):
    """Raised when a submission_id exceeds the 5 Free Update limit."""


class OrcaCLINotFoundError(FileNotFoundError):
    """Raised when the Orca CLI binary cannot be resolved."""


class OrcaBrowserError(RuntimeError):
    """Raised when an Orca browser CLI invocation fails."""

    def __init__(self, message: str, *, code: str = "", returncode: int | None = None, stderr: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.returncode = returncode
        self.stderr = stderr

    @property
    def is_stale_ref(self) -> bool:
        hay = f"{self.code} {self.stderr} {self}".lower()
        return "browser_stale_ref" in hay or "stale_ref" in hay or "stale ref" in hay

    @property
    def is_click_occluded(self) -> bool:
        hay = f"{self.code} {self.stderr} {self}".lower()
        return (
            "is covered by" in hay
            or "sticky header" in hay
            or "at its click point" in hay
            or "covered_by" in hay
            or "click_occluded" in hay
        )


# --------------------------------------------------------------------------- Helpers


def _read_json_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _extract_seq_prefix(name: str) -> int:
    m = re.match(r"^(\d+)_", name)
    return int(m.group(1)) if m else 0


def _infer_cluster_id(bundle_dir: Path, claims_obj: dict[str, Any]) -> str:
    ev = _read_json_file(bundle_dir / "evidence.json")
    cid = str(ev.get("cluster_id") or claims_obj.get("cluster_id") or "").strip()
    return cid


def _check_found_at_freshness(found_at_raw: str, *, ref_now: datetime | None = None) -> tuple[bool, str]:
    if not found_at_raw:
        return False, "Missing found_at timestamp"
    now_dt = ref_now or now_wib()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=WIB_TZ)
    try:
        dt = datetime.fromisoformat(found_at_raw.replace("Z", "+00:00"))
    except ValueError:
        return False, f"Invalid ISO-8601 found_at: {found_at_raw!r}"
    if dt.tzinfo is None:
        return False, "found_at must include timezone offset (e.g. +07:00)"
    age = now_dt - dt
    if age > timedelta(hours=MAX_FOUND_AT_AGE_HOURS):
        return False, f"found_at is older than {MAX_FOUND_AT_AGE_HOURS}h ({age})"
    if age < timedelta(minutes=-15):
        return False, f"found_at is in the future ({found_at_raw})"
    return True, "FRESH"


def _check_netra_ai_used(claims_obj: dict[str, Any]) -> tuple[bool, str]:
    ai_used = claims_obj.get("ai_used") or []
    joined = " ".join(str(x).lower() for x in ai_used) if isinstance(ai_used, list) else str(ai_used).lower()
    if "deepseek" not in joined or "netra" not in joined:
        return False, "ai_used must document Netra DeepSeek Uncensored"
    return True, "OK"


_HTML_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def check_seed_domain_live(
    seed_domain: str,
    *,
    timeout_sec: float = 8.0,
    resolve_dns: bool = True,
    client: httpx.Client | None = None,
) -> tuple[bool, str]:
    """Perform one fast passive HTTP 200 OK & anti-parked liveness check via r303.ssrf."""
    clean = normalize_root_domain(seed_domain)
    if not clean:
        return False, f"INVALID_SEED_DOMAIN:{seed_domain}"

    own_client = client is None
    http_client = client or httpx.Client(
        timeout=httpx.Timeout(timeout_sec, connect=min(5.0, timeout_sec)),
        verify=True,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
    )
    try:
        last_err = ""
        for scheme in ("https", "http"):
            url = f"{scheme}://{clean}/"
            try:
                resp = safe_sync_get(http_client, url, max_redirects=5, resolve_dns=resolve_dns)
            except SSRFBlockedError as exc:
                return False, f"SSRF_BLOCKED:{exc}"
            except Exception as exc:
                last_err = f"{type(exc).__name__}:{exc}"
                continue

            if resp.status_code != 200:
                return False, f"HTTP_{resp.status_code}"

            body = (resp.text or "")[:120_000]
            if len(body.strip()) < 100:
                return False, "EMPTY_OR_THIN_BODY"
            m_title = _HTML_TITLE_RE.search(body[:8192])
            page_title = re.sub(r"\s+", " ", m_title.group(1)).strip() if m_title else ""
            block_result = detect_block_or_parked(title=page_title, body=body, final_url=str(resp.url))
            if isinstance(block_result, tuple):
                blocked = bool(block_result[0]) if len(block_result) >= 1 else False
                reason = str(block_result[1]) if len(block_result) >= 2 and block_result[1] else "blocked"
            else:
                blocked = bool(block_result)
                reason = str(block_result) if block_result else ""
            if blocked:
                return False, f"PARKED_OR_BLOCKED:{reason}"
            return True, f"LIVE_200:{resp.url}"
        return False, f"UNREACHABLE:{last_err or 'no_response'}"
    finally:
        if own_client:
            http_client.close()


# --------------------------------------------------------------------------- A. Folder-Based Outbox Queue


class OutboxQueue:
    """Deterministic FIFO folder-based outbox queue for Hackathon 303 submission bundles."""

    def __init__(self, root: Path | str = DEFAULT_OUTBOX_ROOT) -> None:
        self.root = Path(root)

    @property
    def pending_dir(self) -> Path:
        return self.root / "pending"

    @property
    def submitted_dir(self) -> Path:
        return self.root / "submitted"

    @property
    def updates_dir(self) -> Path:
        return self.root / "updates"

    @property
    def failed_dir(self) -> Path:
        return self.root / "failed"

    def ensure_dirs(self) -> None:
        for bucket in OUTBOX_BUCKETS:
            (self.root / bucket).mkdir(parents=True, exist_ok=True)

    def _iter_bucket_dirs(self, bucket: str) -> list[Path]:
        bdir = self.root / bucket
        if not bdir.is_dir():
            return []
        entries = [
            p
            for p in bdir.iterdir()
            if p.is_dir() and not p.name.startswith(".") and not (p / ".moved").exists()
        ]
        entries.sort(key=lambda p: p.name)
        return entries

    def _read_entry(self, bundle_dir: Path, bucket: str) -> dict[str, Any]:
        meta = _read_json_file(bundle_dir / "queue_meta.json")
        claims = _read_json_file(bundle_dir / "claims.json")
        receipt = _read_json_file(bundle_dir / "receipt.json") if bucket == "submitted" else {}
        error = _read_json_file(bundle_dir / "error.json") if bucket == "failed" else {}
        seed = str(meta.get("seed_domain") or claims.get("seed_domain") or "").strip().lower()
        sub_id = str(meta.get("submission_id") or claims.get("submission_id") or "").strip()
        cid = str(meta.get("cluster_id") or _infer_cluster_id(bundle_dir, claims)).strip()
        cat = str(meta.get("category_claim") or claims.get("category_claim") or "").strip()
        mode = str(meta.get("mode") or receipt.get("mode") or ("update" if bucket == "updates" else "v1")).strip().lower()

        item: dict[str, Any] = {
            "bucket": bucket,
            "queue_name": bundle_dir.name,
            "path": str(bundle_dir),
            "submission_id": sub_id,
            "seed_domain": seed,
            "cluster_id": cid,
            "category_claim": cat,
            "enqueued_at": str(meta.get("enqueued_at") or ""),
            "mode": mode,
            "source_dir": str(meta.get("source_dir") or ""),
            "has_claims": (bundle_dir / "claims.json").is_file(),
            "has_pdf": (bundle_dir / "dossier.pdf").is_file(),
        }
        if receipt:
            item["receipt"] = receipt
        if error:
            item["error"] = error
        return item

    def list_queue(self) -> dict[str, list[dict[str, Any]]]:
        """Return ordered FIFO lists of pending, submitted, updates, and failed bundles."""
        self.ensure_dirs()
        return {
            bucket: [self._read_entry(p, bucket) for p in self._iter_bucket_dirs(bucket)]
            for bucket in OUTBOX_BUCKETS
        }

    def count_submitted_updates(self, submission_id: str, *, seed_domain: str = "") -> int:
        norm_seed = normalize_root_domain(seed_domain) or str(seed_domain or "").strip().lower()
        if not submission_id and not norm_seed:
            return 0
        count = 0
        for p in self._iter_bucket_dirs("submitted"):
            entry = self._read_entry(p, "submitted")
            if entry["mode"] != "update":
                continue
            entry_seed = normalize_root_domain(str(entry.get("seed_domain") or "")) or str(entry.get("seed_domain") or "").strip().lower()
            if (submission_id and entry["submission_id"] == submission_id) or (norm_seed and entry_seed == norm_seed):
                count += 1
        return count

    def count_queued_updates(self, submission_id: str, *, seed_domain: str = "") -> int:
        norm_seed = normalize_root_domain(seed_domain) or str(seed_domain or "").strip().lower()
        if not submission_id and not norm_seed:
            return 0
        count = 0
        for p in self._iter_bucket_dirs("updates"):
            entry = self._read_entry(p, "updates")
            entry_seed = normalize_root_domain(str(entry.get("seed_domain") or "")) or str(entry.get("seed_domain") or "").strip().lower()
            if (submission_id and entry["submission_id"] == submission_id) or (norm_seed and entry_seed == norm_seed):
                count += 1
        return count

    def _next_sequence_number(self, mode: str) -> int:
        max_seq = 0
        scan_buckets = ("pending", "submitted", "failed") if mode == "v1" else ("updates", "submitted", "failed")
        for bucket in scan_buckets:
            for p in self._iter_bucket_dirs(bucket):
                max_seq = max(max_seq, _extract_seq_prefix(p.name))
        return max_seq + 1

    def enqueue(
        self,
        bundle_dir: Path | str,
        *,
        mode: str = "v1",
        require_valid: bool = True,
        cluster_id: str = "",
        submit_time: datetime | None = None,
    ) -> dict[str, Any]:
        """Validate and atomically copy a submission bundle into pending/ or updates/."""
        norm_mode = (mode or "v1").strip().lower()
        if norm_mode not in ("v1", "update"):
            raise OutboxError(f"Unsupported queue mode {mode!r}; expected 'v1' or 'update'")

        src_dir = Path(bundle_dir)
        claims_src = src_dir / "claims.json"
        pdf_src = src_dir / "dossier.pdf"
        if not claims_src.is_file():
            raise OutboxValidationError(f"Missing claims.json in {src_dir}", [f"Missing claims.json in {src_dir}"])
        if not pdf_src.is_file():
            raise OutboxValidationError(f"Missing dossier.pdf in {src_dir}", [f"Missing dossier.pdf in {src_dir}"])

        claims_obj = _read_json_file(claims_src)
        if not claims_obj:
            raise OutboxValidationError(f"Unreadable claims.json in {src_dir}", ["Invalid JSON in claims.json"])

        if require_valid:
            report = validate_submission(claims_src, pdf_src, submit_time=submit_time)
            if not report.valid:
                raise OutboxValidationError(
                    f"Bundle failed Lampiran C validation ({len(report.errors)} errors): {'; '.join(report.errors)}",
                    report.errors,
                )

        seed_domain = str(claims_obj.get("seed_domain") or "").strip().lower()
        norm_seed = normalize_root_domain(seed_domain) or seed_domain
        sub_id = str(claims_obj.get("submission_id") or "").strip() or "SUB-000001"
        cat = str(claims_obj.get("category_claim") or "judol").strip()
        resolved_cid = (cluster_id or "").strip() or _infer_cluster_id(src_dir, claims_obj)

        self.ensure_dirs()
        snapshot = self.list_queue()

        if norm_mode == "v1":
            existing_v1 = [
                e for e in (snapshot["pending"] + snapshot["submitted"])
                if e.get("mode", "v1") == "v1"
            ]
            for e in existing_v1:
                existing_seed = normalize_root_domain(str(e.get("seed_domain") or "")) or str(e.get("seed_domain") or "").lower()
                if norm_seed and existing_seed == norm_seed:
                    raise DuplicateSubmissionError(
                        f"Duplicate seed_domain {norm_seed!r} already in {e['bucket']}/{e['queue_name']}"
                    )
                existing_cid = str(e.get("cluster_id") or "").strip()
                if resolved_cid and existing_cid and existing_cid == resolved_cid:
                    raise DuplicateSubmissionError(
                        f"Duplicate cluster_id {resolved_cid!r} already in {e['bucket']}/{e['queue_name']}"
                    )
        else:
            used_updates = self.count_submitted_updates(sub_id, seed_domain=norm_seed) + self.count_queued_updates(
                sub_id,
                seed_domain=norm_seed,
            )
            if used_updates >= MAX_FREE_UPDATES_PER_SUBMISSION:
                raise UpdateCapExceededError(
                    f"Free update cap reached for {sub_id} ({norm_seed}): {used_updates}/{MAX_FREE_UPDATES_PER_SUBMISSION}"
                )

        target_bucket = "pending" if norm_mode == "v1" else "updates"
        target_parent = self.root / target_bucket
        seq = self._next_sequence_number(norm_mode)
        token = _sanitize_dir_token(norm_seed or sub_id)
        queue_name = f"{seq:03d}_{token}"
        dest_dir = target_parent / queue_name
        while dest_dir.exists():
            seq += 1
            queue_name = f"{seq:03d}_{token}"
            dest_dir = target_parent / queue_name

        meta = {
            "submission_id": sub_id,
            "seed_domain": norm_seed,
            "cluster_id": resolved_cid,
            "category_claim": cat,
            "enqueued_at": now_wib_iso(),
            "mode": norm_mode,
            "queue_name": queue_name,
            "source_dir": str(src_dir.resolve()),
        }

        # Atomic staging directory rename inside the same target parent
        staging_dir = Path(tempfile.mkdtemp(prefix=".stage_", dir=target_parent))
        try:
            shutil.copy2(claims_src, staging_dir / "claims.json")
            shutil.copy2(pdf_src, staging_dir / "dossier.pdf")
            for opt_name in ("evidence.json", "abuse_ledger.json"):
                opt_src = src_dir / opt_name
                if opt_src.is_file():
                    shutil.copy2(opt_src, staging_dir / opt_name)
            _atomic_write_json(staging_dir / "queue_meta.json", meta)
            os.replace(staging_dir, dest_dir)
        except Exception:
            shutil.rmtree(staging_dir, ignore_errors=True)
            raise

        return self._read_entry(dest_dir, target_bucket)

    def next_item(self, *, prefer_updates: bool = True) -> dict[str, Any] | None:
        self.ensure_dirs()
        buckets = ("updates", "pending") if prefer_updates else ("pending", "updates")
        for bucket in buckets:
            dirs = self._iter_bucket_dirs(bucket)
            if dirs:
                return self._read_entry(dirs[0], bucket)
        return None

    def _unique_dest_dir(self, bucket_dir: Path, base_name: str, suffix: str = "") -> Path:
        candidate_name = f"{base_name}{suffix}"
        dest = bucket_dir / candidate_name
        idx = 2
        while dest.exists():
            dest = bucket_dir / f"{candidate_name}_{idx:02d}"
            idx += 1
        return dest

    def _move_bundle_dir(self, src: Path, dest: Path) -> Path:
        try:
            os.replace(src, dest)
            return dest
        except OSError as exc:
            if not isinstance(exc, PermissionError) and getattr(exc, "winerror", None) not in (5, 32):
                raise
            # Windows fallback: Orca Browser (Chromium) can keep an open handle on uploaded dossier.pdf.
            shutil.copytree(src, dest, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".moved"))
            shutil.rmtree(src, ignore_errors=True)
            if src.exists():
                try:
                    (src / ".moved").write_bytes(b"")
                except OSError as marker_exc:
                    logger.warning("Could not write .moved marker in %s: %s", src, marker_exc)
            return dest

    def move_to_submitted(self, bundle_path: Path | str, receipt: dict[str, Any]) -> Path:
        self.ensure_dirs()
        src = Path(bundle_path)
        mode = str(receipt.get("mode") or "v1").lower()
        suffix = "_upd" if mode == "update" else ""
        dest = self._unique_dest_dir(self.submitted_dir, src.name, suffix=suffix)
        dest = self._move_bundle_dir(src, dest)
        _atomic_write_json(dest / "receipt.json", receipt)
        return dest

    def move_to_failed(self, bundle_path: Path | str, error_payload: dict[str, Any]) -> Path:
        self.ensure_dirs()
        src = Path(bundle_path)
        dest = self._unique_dest_dir(self.failed_dir, src.name)
        dest = self._move_bundle_dir(src, dest)
        for stale_receipt in (dest / "receipt.json", src / "receipt.json"):
            if stale_receipt.exists():
                try:
                    stale_receipt.unlink()
                except OSError:
                    pass
        _atomic_write_json(dest / "error.json", error_payload)
        return dest


def enqueue_bundle(
    bundle_dir: Path | str,
    outbox_root: Path | str = DEFAULT_OUTBOX_ROOT,
    *,
    mode: str = "v1",
    require_valid: bool = True,
    cluster_id: str = "",
    submit_time: datetime | None = None,
) -> dict[str, Any]:
    """Validate and enqueue a report bundle into the deterministic folder outbox queue."""
    return OutboxQueue(outbox_root).enqueue(
        bundle_dir,
        mode=mode,
        require_valid=require_valid,
        cluster_id=cluster_id,
        submit_time=submit_time,
    )


def list_queue(outbox_root: Path | str = DEFAULT_OUTBOX_ROOT) -> dict[str, list[dict[str, Any]]]:
    """Return ordered FIFO lists of pending, submitted, updates, and failed bundles."""
    return OutboxQueue(outbox_root).list_queue()


# --------------------------------------------------------------------------- B. Orca Browser CLI Driver & Blocker Guard


def resolve_orca_cli(explicit_bin: str | None = None) -> str:
    """Resolve the Orca CLI executable via explicit path, ORCA_CLI_COMMAND, or PATH."""
    if explicit_bin:
        cand = explicit_bin.strip()
        if Path(cand).is_file():
            return str(Path(cand).resolve())
        found = shutil.which(cand)
        if found:
            return found
        raise OrcaCLINotFoundError(f"Configured Orca CLI executable not found: {cand!r}")

    env_val = os.getenv("ORCA_CLI_COMMAND", "").strip()
    if env_val:
        if Path(env_val).is_file():
            return str(Path(env_val).resolve())
        found = shutil.which(env_val)
        if found:
            return found
        raise OrcaCLINotFoundError(f"ORCA_CLI_COMMAND executable not found: {env_val!r}")

    found = shutil.which("orca")
    if found:
        return found
    raise OrcaCLINotFoundError(
        "Orca CLI binary 'orca' not found on PATH and ORCA_CLI_COMMAND is unset."
    )


def _default_subprocess_runner(cmd: list[str], timeout_sec: float = 30.0) -> tuple[int, str, str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        env=utf8_subprocess_env(),
        creationflags=creationflags,
        check=False,
    )
    return int(proc.returncode), proc.stdout or "", proc.stderr or ""


def _parse_json_output(raw: str) -> Any:
    text = (raw or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Handle occasional leading log lines before a JSON object/array
        for idx, ch in enumerate(text):
            if ch in "{[":
                try:
                    return json.loads(text[idx:])
                except json.JSONDecodeError:
                    continue
        return {"raw_output": text}


def extract_tab_page_id(tab_obj: Any) -> str:
    """Extract stable Orca browserPageId from a tab object or Orca CLI JSON envelope."""
    if not isinstance(tab_obj, dict):
        return ""
    # Unwrap Orca CLI JSON envelope: {"id": <rpc_id>, "ok": true, "result": {...}}
    result = tab_obj.get("result")
    if isinstance(result, dict):
        inner_tab = result.get("tab")
        if isinstance(inner_tab, dict):
            found = extract_tab_page_id(inner_tab)
            if found:
                return found
        for key in ("browserPageId", "pageId", "page_id"):
            val = str(result.get(key) or "").strip()
            if val:
                return val
        if "ok" not in result:
            val = str(result.get("id") or "").strip()
            if val:
                return val
    for key in ("browserPageId", "pageId", "page_id"):
        val = str(tab_obj.get(key) or "").strip()
        if val:
            return val
    # Only fall back to 'id' on plain tab dicts, never on JSON-RPC envelope {"id": ..., "ok": ...}
    if "ok" not in tab_obj and "result" not in tab_obj:
        val = str(tab_obj.get("id") or "").strip()
        if val:
            return val
    return ""


def _normalize_url_match_key(url: str) -> str:
    raw = (url or "").strip().lower()
    for prefix in ("https://", "http://"):
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
            break
    raw = raw.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    return raw


def ensure_portal_page(
    driver: "OrcaBrowserDriver",
    *,
    page_id: str = "",
    portal_url: str = "",
    profile_path: Path | str | None = None,
    open_if_missing: bool = True,
    focus: bool = True,
) -> tuple[str, str]:
    """Resolve an active Orca browser tab for the submit portal, opening one visibly if missing.

    Returns (resolved_page_id, resolution_source).
    """
    explicit = (page_id or "").strip()
    if explicit:
        return explicit, "explicit"

    target_url = (portal_url or "").strip() or get_default_portal_submit_url()
    target_key = _normalize_url_match_key(target_url)

    try:
        tabs = driver.tab_list(all_worktrees=True)
    except OrcaBrowserError:
        tabs = driver.tab_list()

    tabs_by_id: dict[str, dict[str, Any]] = {}
    for tab in tabs:
        tid = extract_tab_page_id(tab)
        if tid:
            tabs_by_id[tid] = tab

    # 1. Preferred env H303_ORCA_PAGE_ID if still open
    env_page = os.getenv("H303_ORCA_PAGE_ID", "").strip()
    if env_page and env_page in tabs_by_id:
        return env_page, "env_h303_orca_page_id"

    # 2. Saved profile page_id if still open
    if profile_path is not None:
        prof = _read_json_file(Path(profile_path))
        prof_page = str(prof.get("page_id") or "").strip()
        if prof_page and prof_page in tabs_by_id:
            return prof_page, "profile"

    # 3. Existing open tab matching the portal URL (prefer loaded + active tabs)
    if target_key and tabs:
        matches: list[tuple[int, str]] = []
        for tab in tabs:
            tid = extract_tab_page_id(tab)
            if not tid:
                continue
            tab_key = _normalize_url_match_key(str(tab.get("url") or ""))
            if tab_key == target_key or (tab_key and target_key in tab_key):
                score = (2 if tab.get("loaded") else 0) + (1 if tab.get("active") else 0)
                matches.append((score, tid))
        if matches:
            matches.sort(key=lambda pair: pair[0], reverse=True)
            return matches[0][1], "existing_portal_tab"

    # 4. Open a visible Orca browser tab for the portal URL
    if open_if_missing and target_url:
        created = driver.tab_create(target_url, focus=focus)
        created_id = extract_tab_page_id(created)
        if created_id:
            return created_id, "created_portal_tab"

    # 5. Fallback to active or first available tab
    if tabs:
        first = next((t for t in tabs if t.get("active")), tabs[0])
        tid = extract_tab_page_id(first)
        if tid:
            return tid, "active_tab_fallback"

    raise OrcaBrowserError(
        f"No Orca browser tab available and could not open {target_url!r}. "
        "Open the submit portal in Orca Browser or pass --page <browserPageId>."
    )


class OrcaBrowserDriver:
    """Thin deterministic wrapper around verified Orca embedded browser CLI commands."""

    def __init__(
        self,
        *,
        orca_bin: str | None = None,
        runner: Callable[[list[str]], tuple[int, str, str]] | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        self._explicit_bin = orca_bin
        self._runner = runner
        self.timeout_sec = float(timeout_sec)

    @property
    def orca_bin(self) -> str:
        if self._runner is not None and not self._explicit_bin and not os.getenv("ORCA_CLI_COMMAND"):
            return shutil.which("orca") or "orca"
        return resolve_orca_cli(self._explicit_bin)

    def _run(self, args: list[str], *, expect_json: bool = False) -> Any:
        cmd = [self.orca_bin, *args]
        try:
            if self._runner is not None:
                rc, stdout, stderr = self._runner(cmd)
            else:
                rc, stdout, stderr = _default_subprocess_runner(cmd, timeout_sec=self.timeout_sec)
        except subprocess.TimeoutExpired as exc:
            subcmd = args[0] if args else "orca"
            raise OrcaBrowserError(
                f"Orca CLI '{subcmd}' timed out after {self.timeout_sec:.1f}s",
                code="browser_timeout",
            ) from exc

        if rc != 0:
            err_code = ""
            parsed_err = _parse_json_output(stdout or stderr)
            if isinstance(parsed_err, dict):
                err_code = str(parsed_err.get("code") or parsed_err.get("error") or "")
            msg = (stderr or stdout or f"Orca CLI failed with exit code {rc}").strip()
            raise OrcaBrowserError(msg, code=err_code, returncode=rc, stderr=stderr)

        if expect_json:
            return _parse_json_output(stdout)
        return stdout

    def tab_list(self, *, all_worktrees: bool = False) -> list[dict[str, Any]]:
        args = ["tab", "list"]
        if all_worktrees:
            args.extend(["--worktree", "all"])
        args.append("--json")
        data = self._run(args, expect_json=True)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            res = data.get("result")
            if isinstance(res, list):
                return res
            if isinstance(res, dict):
                for key in ("tabs", "pages", "items", "data"):
                    if isinstance(res.get(key), list):
                        return res[key]
            for key in ("tabs", "pages", "items", "data"):
                if isinstance(data.get(key), list):
                    return data[key]
        return []

    def tab_create(self, url: str, *, focus: bool = False) -> dict[str, Any]:
        args = ["tab", "create", "--url", str(url)]
        if focus:
            args.append("--focus")
        args.append("--json")
        data = self._run(args, expect_json=True)
        return data if isinstance(data, dict) else {"result": data}

    def goto(self, page_id: str, url: str) -> dict[str, Any]:
        data = self._run(["goto", "--page", str(page_id), "--url", str(url), "--json"], expect_json=True)
        return data if isinstance(data, dict) else {"result": data}

    def snapshot_interactive(self, page_id: str) -> str:
        out = self._run(["snapshot", "--page", str(page_id), "--interactive"], expect_json=False)
        return str(out)

    def snapshot_full(self, page_id: str) -> str:
        out = self._run(["snapshot", "--page", str(page_id)], expect_json=False)
        return str(out)

    def fill(self, page_id: str, ref: str, value: str) -> dict[str, Any]:
        data = self._run(
            ["fill", "--page", str(page_id), "--element", str(ref), "--value", str(value), "--json"],
            expect_json=True,
        )
        return data if isinstance(data, dict) else {"result": data}

    def select(self, page_id: str, ref: str, value: str) -> dict[str, Any]:
        data = self._run(
            ["select", "--page", str(page_id), "--element", str(ref), "--value", str(value), "--json"],
            expect_json=True,
        )
        return data if isinstance(data, dict) else {"result": data}

    def upload(self, page_id: str, ref: str, file_path: Path | str) -> dict[str, Any]:
        abs_path = str(Path(file_path).resolve())
        data = self._run(
            ["upload", "--page", str(page_id), "--element", str(ref), "--files", abs_path, "--json"],
            expect_json=True,
        )
        return data if isinstance(data, dict) else {"result": data}

    def click(self, page_id: str, ref: str) -> dict[str, Any]:
        data = self._run(
            ["click", "--page", str(page_id), "--element", str(ref), "--json"],
            expect_json=True,
        )
        return data if isinstance(data, dict) else {"result": data}

    def eval(self, page_id: str, expression: str) -> dict[str, Any]:
        data = self._run(
            ["eval", "--page", str(page_id), "--expression", str(expression), "--json"],
            expect_json=True,
        )
        return data if isinstance(data, dict) else {"result": data}

    def scroll(self, page_id: str, direction: str = "down", amount: int = 320) -> dict[str, Any]:
        norm_dir = str(direction or "down").strip().lower()
        if norm_dir not in ("up", "down", "left", "right"):
            norm_dir = "down"
        px = max(1, int(amount))
        try:
            data = self._run(
                [
                    "scroll",
                    "--page",
                    str(page_id),
                    "--direction",
                    norm_dir,
                    "--amount",
                    str(px),
                    "--json",
                ],
                expect_json=True,
            )
            return data if isinstance(data, dict) else {"result": data}
        except OrcaBrowserError:
            dx = px if norm_dir == "right" else (-px if norm_dir == "left" else 0)
            dy = px if norm_dir == "down" else (-px if norm_dir == "up" else 0)
            return self.eval(page_id, f"window.scrollBy({dx}, {dy})")

    def screenshot(self, page_id: str) -> str:
        out = str(self._run(["screenshot", "--page", str(page_id)], expect_json=False)).strip()
        if not out:
            return ""
        if out.startswith("{"):
            parsed = _parse_json_output(out)
            if isinstance(parsed, dict):
                return str(parsed.get("path") or parsed.get("file") or parsed.get("screenshot") or "")
        # Extract last non-empty line or path token
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        return lines[-1] if lines else ""

    def wait_text(self, page_id: str, text: str, *, timeout_ms: int | None = None) -> dict[str, Any]:
        args = ["wait", "--page", str(page_id), "--text", str(text)]
        if timeout_ms is not None:
            args.extend(["--timeout", str(int(timeout_ms))])
        args.append("--json")
        data = self._run(args, expect_json=True)
        return data if isinstance(data, dict) else {"result": data}


# Hard CAPTCHA / Anti-Bot / Login Blocker Detector

_CAPTCHA_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:cf-?turnstile|turnstile)\b", re.IGNORECASE), "Cloudflare Turnstile challenge detected"),
    (re.compile(r"\b(?:g-?recaptcha|recaptcha)\b", re.IGNORECASE), "reCAPTCHA challenge detected"),
    (re.compile(r"\bhcaptcha\b", re.IGNORECASE), "hCaptcha challenge detected"),
    (re.compile(r"\b(?:captcha|altcha|funcaptcha|arkose)\b", re.IGNORECASE), "CAPTCHA challenge detected"),
    (re.compile(r"verify\s+you\s+are\s+human|are\s+you\s+human|i[' ]?m\s+not\s+a\s+robot|i\s+am\s+not\s+a\s+robot", re.IGNORECASE), "Human verification gate detected"),
    (re.compile(r"cloudflare\s+challenge|checking\s+your\s+browser|just\s+a\s+moment|attention\s+required", re.IGNORECASE), "Cloudflare anti-bot challenge detected"),
)

_TRANSIENT_GATEWAY_RE = re.compile(
    r"(?:502:?\s*Bad\s+gateway|504:?\s*Gateway\s+time-?out|Error\s+code\s+50[24]|"
    r"web\s+server\s+reported\s+a\s+(?:bad\s+gateway|gateway\s+time-?out)|"
    r"The\s+browser\s+page\s+did\s+not\s+finish\s+loading)",
    re.IGNORECASE,
)

_PASSWORD_FIELD_RE = re.compile(r"\b(?:password|kata\s+sandi|passcode)\b", re.IGNORECASE)
_LOGIN_BUTTON_RE = re.compile(r"\b(?:sign\s*in|log\s*in|login|masuk)\b", re.IGNORECASE)
_SUBMISSION_FIELD_HINT_RE = re.compile(
    r"\b(?:seed_domain|seed\s+domain|link\s+atau\s+domain|submit\s+entri|tambah\s+bukti|"
    r"pilih\s+claims\.json|pilih\s+dossier\s+pdf|tempel\s+isi|kirim\s+submission|kirim\s+update|"
    r"dossier|claims\.json|category_claim|kategori|found_at|waktu\s+temuan)\b",
    re.IGNORECASE,
)

_PORTAL_COOLDOWN_MMSS_RE = re.compile(
    r"(?:bisa\s+dikirim\s+dalam|submit\s+berikutnya[^\n]{0,60}?dalam|"
    r"jeda[^\n]{0,40}?dalam|tunggu[^\n]{0,40}?dalam)\s*(\d{1,2})\s*:\s*(\d{2})",
    re.IGNORECASE,
)
_PORTAL_COOLDOWN_SEC_RE = re.compile(
    r"(?:bisa\s+dikirim\s+dalam|jeda|tunggu|cooldown)[^\n]{0,40}?(\d{1,3})\s*(?:detik|sec|s\b)",
    re.IGNORECASE,
)
_PORTAL_COOLDOWN_LOCK_RE = re.compile(
    r"(?:pilih\s+file\s+dan\s+tombol\s+kirim\s+dikunci\s+sampai\s+jeda\s+selesai|"
    r"dikunci\s+sampai\s+jeda\s+selesai|hitung\s+mundur\s+jeda)",
    re.IGNORECASE,
)
_PRE_OPEN_LOCK_RE = re.compile(r"\bsubmit\s+dibuka\s+dalam\b", re.IGNORECASE)
_PREVIEW_IGNORED_RE = re.compile(
    r"(?:\bdiabaikan\b|\bitem\s+diabaikan\b|\bignored\s+items?\b|\bskipped\s+items?\b|"
    r"tidak\s+memuat\s+screenshot\s+atau\s+gambar|dapat\s+0\s+poin|bukti\s+wajib\s+bergambar)",
    re.IGNORECASE,
)
_ACTIVE_SUBMIT_LABEL_RE = re.compile(
    r"\bkirim\s+(?:submission\s+baru|update(?:\s+ke-\d+(?:\s+dari\s+\d+)?)?)\b",
    re.IGNORECASE,
)
_PREVIEW_CHECKING_RE = re.compile(
    r"\b(?:lagi|sedang)\s+mengecek\b",
    re.IGNORECASE,
)
_PREVIEW_TRANSIENT_ERROR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bcek\s+claims\.json\s+belum\s+bisa\s+jalan\b", re.IGNORECASE), "cek_claims_belum_bisa_jalan"),
    (re.compile(r"\bcek\s+dossier(?:\.pdf)?\s+belum\s+bisa\s+jalan\b", re.IGNORECASE), "cek_dossier_belum_bisa_jalan"),
    (re.compile(r"\bcoba\s+cek\s+lagi\b", re.IGNORECASE), "coba_cek_lagi"),
    (re.compile(r"\bgagal\s+memeriksa\b", re.IGNORECASE), "gagal_memeriksa"),
    (re.compile(r"\bgagal\s+(?:mengecek|memvalidasi|memuat\s+preview)\b", re.IGNORECASE), "gagal_mengecek"),
    (re.compile(r"\bpreview\s+belum\s+bisa\s+jalan\b", re.IGNORECASE), "preview_belum_bisa_jalan"),
)
_EXACT_DUPLICATE_SAVED_RE = re.compile(
    r"(?:sama\s+persis\s+dengan\s+versi\s+terakhir|"
    r"tidak\s+ada\s+yang\s+dikirim\s*,?\s*jatah\s+update\s+tidak\s+terpakai)",
    re.IGNORECASE,
)
_CLICK_RESP_CONFIRMED_RE = re.compile(
    r"\b(?:accepted|submission\s+(?:[^\n]{0,60}\s+)?masuk|update\s+(?:[^\n]{0,60}\s+)?masuk|"
    r"berhasil\s+dikirim|submission\s+diterima|skor\s+sementara)\b",
    re.IGNORECASE,
)
_TEAM_SUBMISSION_HEADER_RE = re.compile(r"\bsubmission\s+tim\b", re.IGNORECASE)
_TEAM_SUBMISSION_COUNT_RE = re.compile(r"\bsubmission\s+tim\s*:\s*(\d+)\b", re.IGNORECASE)
_POST_SUBMIT_TRANSIENT_ERROR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsubmission\s+belum\s+terkirim\b", re.IGNORECASE), "submission_belum_terkirim"),
    (re.compile(r"\bcek\s+koneksi\s*,?\s*lalu\s+kirim\s+lagi\b", re.IGNORECASE), "cek_koneksi_kirim_lagi"),
    (re.compile(r"\bbelum\s+ada\s+yang\s+tersimpan\b", re.IGNORECASE), "belum_ada_yang_tersimpan"),
    (re.compile(r"\bperbaiki\s+claims\.json\s+dulu\b", re.IGNORECASE), "perbaiki_claims_json"),
    (re.compile(r"\bcek\s+claims\.json\s+belum\s+bisa\s+jalan\b", re.IGNORECASE), "cek_claims_belum_bisa_jalan"),
    (re.compile(r"\bcoba\s+cek\s+lagi\b", re.IGNORECASE), "coba_cek_lagi"),
    (re.compile(r"\bgagal\s+memeriksa\b", re.IGNORECASE), "gagal_memeriksa"),
    (re.compile(r"\bgagal\s+mengirim\b", re.IGNORECASE), "gagal_mengirim"),
    (re.compile(r"\bditolak\b", re.IGNORECASE), "submission_ditolak"),
)
_POST_SUBMIT_ACCEPTED_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsubmission\b[^\n]{0,80}\b(?:masuk|diterima|berhasil|tercatat)\b", re.IGNORECASE), "submission_masuk"),
    (re.compile(r"\bupdate\b[^\n]{0,80}\b(?:masuk|diterima|berhasil|tercatat)\b", re.IGNORECASE), "update_masuk"),
    (re.compile(r"\bskor\s+sementara\b", re.IGNORECASE), "skor_sementara"),
    (re.compile(r"\bkirim\s+submission\s+lain\b", re.IGNORECASE), "kirim_submission_lain"),
    (re.compile(r"\b(?:berhasil\s+dikirim|submission\s+berhasil|terima\s+kasih[^\n]{0,40}submission)\b", re.IGNORECASE), "berhasil_dikirim"),
)
_POST_SUBMIT_UPLOADING_RE = re.compile(
    r"(?:\bmengunggah\s+dossier\b|\bmengunggah\b[^\n]{0,40}\b(?:pdf|file|claims)\b|\bprogressbar\b|"
    r"\bsedang\s+(?:mengunggah|mengirim|memvalidasi)\b|\blagi\s+(?:mengunggah|mengirim|mengecek)\b)",
    re.IGNORECASE,
)
_TEAM_SECTION_BREAK_RE = re.compile(r"^(?:-\s*)?(?:region|heading|alert|button)\b", re.IGNORECASE)


def _extract_team_submission_count(snapshot_text: str) -> int | None:
    """Parse team submission count from 'Submission tim: N, skor sementara X' if present."""
    if not snapshot_text:
        return None
    for raw_ln in snapshot_text.splitlines():
        m = _TEAM_SUBMISSION_COUNT_RE.search(raw_ln)
        if m:
            try:
                return int(m.group(1))
            except ValueError:
                return None
    return None


def _split_team_submission_section(snapshot_text: str) -> tuple[list[str], list[str]]:
    """Split snapshot lines into (non_team_lines, team_section_lines) using region/heading indentation."""
    non_team: list[str] = []
    team_section: list[str] = []
    in_team = False
    header_is_region = False
    base_indent = 0

    for raw_ln in snapshot_text.splitlines():
        stripped = raw_ln.strip()
        if not stripped:
            continue
        clean_ln = stripped.replace("\u2014", "-")
        indent = len(raw_ln) - len(raw_ln.lstrip(" "))

        if in_team:
            if indent > base_indent:
                team_section.append(clean_ln)
                continue
            if not header_is_region and indent == base_indent and not _TEAM_SECTION_BREAK_RE.search(clean_ln):
                team_section.append(clean_ln)
                continue
            in_team = False

        if _TEAM_SUBMISSION_HEADER_RE.search(clean_ln):
            in_team = True
            header_is_region = bool(re.match(r"^(?:-\s*)?region\b", clean_ln, re.IGNORECASE))
            base_indent = indent
            team_section.append(clean_ln)
            continue

        non_team.append(clean_ln)

    return non_team, team_section


def _detect_click_response_confirmation(click_resp: Any) -> dict[str, Any] | None:
    text = json.dumps(click_resp, ensure_ascii=False) if isinstance(click_resp, (dict, list)) else str(click_resp or "")
    if not text:
        return None
    m = _CLICK_RESP_CONFIRMED_RE.search(text)
    if not m:
        return None
    return {
        "confirmed": True,
        "source": "click_response",
        "signal": m.group(0).strip(),
        "matched_line": text.replace("\u2014", "-")[:240],
    }


def detect_transient_gateway_error(snapshot_text: str) -> dict[str, Any] | None:
    """Detect Cloudflare/origin 502/504 gateway outages or incomplete page loads."""
    if not snapshot_text:
        return None
    for raw_ln in snapshot_text.splitlines():
        clean_ln = raw_ln.strip().replace("\u2014", "-")
        if not clean_ln:
            continue
        m = _TRANSIENT_GATEWAY_RE.search(clean_ln)
        if m:
            return {
                "transient_gateway_error": True,
                "source": "portal_gateway_error",
                "signal": m.group(0).strip(),
                "matched_line": clean_ln[:240],
                "reason": f"Transient portal gateway error detected: {clean_ln[:200]}",
            }
    return None


def detect_exact_duplicate_saved(snapshot_text: str) -> str | None:
    """Detect imphnen.dev preview notice when claims.json and PDF match the last saved version."""
    if not snapshot_text:
        return None
    for raw_ln in snapshot_text.splitlines():
        clean_ln = raw_ln.strip().replace("\u2014", "-")
        if not clean_ln:
            continue
        if _EXACT_DUPLICATE_SAVED_RE.search(clean_ln):
            return clean_ln[:240]
    collapsed = re.sub(r"\s+", " ", snapshot_text).strip().replace("\u2014", "-")
    m = _EXACT_DUPLICATE_SAVED_RE.search(collapsed)
    if m:
        start = max(0, m.start() - 60)
        end = min(len(collapsed), m.end() + 120)
        return collapsed[start:end].strip()[:240]
    # Handle accessibility trees that split a sentence across sibling StaticText quoted nodes
    quoted_text = " ".join(
        (qm.group(1) or qm.group(2) or "").strip()
        for qm in _QUOTED_RE.finditer(snapshot_text)
        if (qm.group(1) or qm.group(2) or "").strip()
    )
    if quoted_text:
        quoted_clean = re.sub(r"\s+", " ", quoted_text).strip().replace("\u2014", "-")
        mq = _EXACT_DUPLICATE_SAVED_RE.search(quoted_clean)
        if mq:
            start = max(0, mq.start() - 60)
            end = min(len(quoted_clean), mq.end() + 120)
            return quoted_clean[start:end].strip()[:240]
    return None


def detect_preview_transient_error(snapshot_text: str) -> dict[str, Any] | None:
    """Detect transient imphnen.dev preview validation failures (e.g. 'Cek claims.json belum bisa jalan. Coba lagi.')."""
    if not snapshot_text:
        return None
    gw_err = detect_transient_gateway_error(snapshot_text)
    if gw_err is not None:
        return gw_err
    for raw_ln in snapshot_text.splitlines():
        clean_ln = raw_ln.strip().replace("\u2014", "-")
        if not clean_ln:
            continue
        for pat, signal in _PREVIEW_TRANSIENT_ERROR_PATTERNS:
            if pat.search(clean_ln):
                return {
                    "transient_preview_error": True,
                    "source": "portal_preview_error",
                    "signal": signal,
                    "matched_line": clean_ln[:240],
                    "reason": f"Transient portal preview check error: {clean_ln[:200]}",
                }
    return None


def detect_post_submit_confirmation(
    snapshot_text: str,
    seed_domain: str = "",
    prev_submission_count: int | None = None,
    *,
    mode: str = "v1",
) -> dict[str, Any] | None:
    """Detect portal acceptance confirmation or transient error alert after clicking Submit."""
    if not snapshot_text:
        return None
    lines = [ln.strip().replace("\u2014", "-") for ln in snapshot_text.splitlines() if ln.strip()]

    # 1. Always check transient/rejection alerts and gateway outages FIRST so pre-existing regions never mask an error.
    gw_err = detect_transient_gateway_error(snapshot_text)
    if gw_err is not None:
        return {
            "confirmed": False,
            "retryable_error": True,
            "source": "portal_gateway_error",
            "signal": str(gw_err.get("signal") or "transient_gateway_error"),
            "matched_line": str(gw_err.get("matched_line") or "")[:240],
            "reason": str(gw_err.get("reason") or "")[:240],
        }

    for clean_ln in lines:
        for pat, signal in _POST_SUBMIT_TRANSIENT_ERROR_PATTERNS:
            if pat.search(clean_ln):
                return {
                    "confirmed": False,
                    "retryable_error": True,
                    "source": "portal_error_alert",
                    "signal": signal,
                    "matched_line": clean_ln[:240],
                    "reason": clean_ln[:240],
                }

    # 1b. While dossier upload / validation progressbar is still active, keep polling (never return early).
    for clean_ln in lines:
        if _POST_SUBMIT_UPLOADING_RE.search(clean_ln):
            return None

    # 2. Check explicit post-submit acceptance signals outside the pre-existing 'Submission tim' summary region.
    non_team_lines, team_lines = _split_team_submission_section(snapshot_text)
    for clean_ln in non_team_lines:
        for pat, signal in _POST_SUBMIT_ACCEPTED_PATTERNS:
            if pat.search(clean_ln):
                return {
                    "confirmed": True,
                    "source": "portal_snapshot",
                    "signal": signal,
                    "matched_line": clean_ln[:240],
                }

    # 3. Within 'Submission tim', confirm ONLY if seed_domain appears in the list (for v1; updates already exist)
    #    or the count strictly increased.
    norm_seed = (normalize_root_domain(seed_domain) or seed_domain or "").strip().lower()
    if norm_seed and team_lines and str(mode or "v1").strip().lower() != "update":
        seed_re = re.compile(rf"(?<![a-z0-9-]){re.escape(norm_seed)}(?![a-z0-9-])", re.IGNORECASE)
        for clean_ln in team_lines:
            if seed_re.search(clean_ln):
                return {
                    "confirmed": True,
                    "source": "portal_team_list",
                    "signal": "seed_domain_in_team_list",
                    "matched_line": clean_ln[:240],
                }

    if prev_submission_count is not None:
        current_count = _extract_team_submission_count(snapshot_text)
        if current_count is not None and current_count > int(prev_submission_count):
            matched_count_line = next(
                (ln for ln in team_lines if _TEAM_SUBMISSION_COUNT_RE.search(ln)),
                f"Submission tim: {current_count}",
            )
            return {
                "confirmed": True,
                "source": "portal_team_list",
                "signal": "team_submission_count_increased",
                "matched_line": matched_count_line[:240],
                "prev_submission_count": int(prev_submission_count),
                "submission_count": current_count,
            }

    # 4. Detect the 5-minute post-submit cooldown banner.
    cd = detect_portal_cooldown(snapshot_text)
    if cd is not None:
        return {
            "confirmed": True,
            "source": "portal_cooldown_banner",
            "signal": "cooldown_banner",
            "matched_line": str(cd.get("matched_line") or "")[:240],
            "remaining_sec": cd.get("remaining_sec"),
            "countdown_text": cd.get("countdown_text", ""),
        }
    return None


def detect_portal_cooldown(snapshot_text: str) -> dict[str, Any] | None:
    """Detect the Playbook 5-minute yellow cooldown banner and parse remaining seconds if visible."""
    if not snapshot_text:
        return None
    lines = [ln.strip() for ln in snapshot_text.splitlines() if ln.strip()]
    for ln in lines:
        m_mmss = _PORTAL_COOLDOWN_MMSS_RE.search(ln)
        if m_mmss:
            mins = int(m_mmss.group(1))
            secs = int(m_mmss.group(2))
            rem = max(1, (mins * 60) + secs)
            return {
                "cooldown_active": True,
                "remaining_sec": rem,
                "countdown_text": f"{mins:02d}:{secs:02d}",
                "matched_line": ln.replace("\u2014", "-")[:240],
                "reason": f"Portal 5-minute cooldown active ({mins:02d}:{secs:02d} remaining): {ln.replace(chr(0x2014), '-')[:160]}",
            }
        m_sec = _PORTAL_COOLDOWN_SEC_RE.search(ln)
        if m_sec and ("jeda" in ln.lower() or "bisa dikirim" in ln.lower() or "cooldown" in ln.lower()):
            rem = max(1, int(m_sec.group(1)))
            return {
                "cooldown_active": True,
                "remaining_sec": rem,
                "countdown_text": f"{rem}s",
                "matched_line": ln.replace("\u2014", "-")[:240],
                "reason": f"Portal cooldown active ({rem}s remaining): {ln.replace(chr(0x2014), '-')[:160]}",
            }
        if _PORTAL_COOLDOWN_LOCK_RE.search(ln):
            return {
                "cooldown_active": True,
                "remaining_sec": None,
                "countdown_text": "",
                "matched_line": ln.replace("\u2014", "-")[:240],
                "reason": f"Portal cooldown lock active: {ln.replace(chr(0x2014), '-')[:160]}",
            }
    return None


def detect_preview_ignored_items(snapshot_text: str) -> dict[str, Any] | None:
    """Detect a Playbook preview 'Diabaikan' warning box so malformed/zero-point claims are never submitted blindly."""
    if not snapshot_text:
        return None
    raw_lines = [ln.rstrip() for ln in snapshot_text.splitlines() if ln.strip()]
    matched_lines: list[str] = []
    for idx, raw_ln in enumerate(raw_lines):
        clean_ln = raw_ln.strip().replace("\u2014", "-")
        if _PREVIEW_IGNORED_RE.search(clean_ln):
            matched_lines.append(clean_ln[:240])
            base_indent = len(raw_ln) - len(raw_ln.lstrip(" "))
            for nxt in raw_lines[idx + 1 : idx + 6]:
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                nxt_clean = nxt.strip().replace("\u2014", "-")
                if nxt_indent > base_indent or re.match(r"^(?:[-*]|\w+_[A-Z0-9_]+)\b", nxt_clean):
                    if re.search(r"\bkirim\s+(?:submission|update)\b", nxt_clean, re.IGNORECASE):
                        break
                    matched_lines.append(nxt_clean[:240])
                else:
                    break
            break
    if not matched_lines:
        return None
    deduped = list(dict.fromkeys(matched_lines))
    return {
        "has_ignored_items": True,
        "matched_lines": deduped,
        "summary": " | ".join(deduped)[:500],
    }


def detect_portal_blocker(snapshot_text: str) -> dict[str, Any] | None:
    """Detect CAPTCHA/Turnstile/anti-bot challenges or unauthenticated login forms.

    Returns a structured blocker dict when human action is required, or None if clear.
    Never attempts to solve, wait out, or bypass any challenge.
    """
    if not snapshot_text:
        return None

    is_gateway_outage = detect_transient_gateway_error(snapshot_text) is not None
    lines = [ln.strip() for ln in snapshot_text.splitlines() if ln.strip()]
    for ln in lines:
        for pat, reason in _CAPTCHA_PATTERNS:
            if is_gateway_outage and "Cloudflare anti-bot" in reason:
                continue
            if pat.search(ln):
                return {
                    "blocked": True,
                    "blocker_type": "CAPTCHA",
                    "reason": reason,
                    "matched_line": ln[:240],
                    "action_required": "Resolve CAPTCHA / human verification manually in the Orca Browser tab, then re-run.",
                }

    has_password = any(_PASSWORD_FIELD_RE.search(ln) for ln in lines)
    has_login_btn = any(_LOGIN_BUTTON_RE.search(ln) for ln in lines)
    has_submit_form = any(_SUBMISSION_FIELD_HINT_RE.search(ln) for ln in lines)

    if has_password and has_login_btn and not has_submit_form:
        matched = next((ln for ln in lines if _PASSWORD_FIELD_RE.search(ln)), lines[0])
        return {
            "blocked": True,
            "blocker_type": "AUTH_LOGIN_REQUIRED",
            "reason": "Unauthenticated login form detected (password input + sign in button, no submission fields)",
            "matched_line": matched[:240],
            "action_required": "Sign in to the Hackathon 303 portal manually in the Orca Browser tab, navigate to the submit page, then re-run.",
        }

    return None


# --------------------------------------------------------------------------- C. Live Form Auto-Inspector & Profile


_REF_AT_RE = re.compile(r"(@e\d+)\b")
_REF_BRACKET_RE = re.compile(r"\[[^\]]*?\b(?:ref=)?@?(e\d+)\b[^\]]*\]")
_REF_LEADING_RE = re.compile(r"^(?:[-*]\s*)?@?(e\d+)\b[:\s]")
_BRACKET_DISABLED_RE = re.compile(r"\[[^\]]*\bdisabled\b[^\]]*\]", re.IGNORECASE)
_BRACKET_CHECKED_RE = re.compile(r"\[[^\]]*\bchecked\s*=\s*(true|false)\b[^\]]*\]", re.IGNORECASE)
_BRACKET_EXPANDED_RE = re.compile(r"\[[^\]]*\bexpanded\s*=\s*(true|false)\b[^\]]*\]", re.IGNORECASE)
_QUOTED_RE = re.compile(r'"([^"]+)"|\'([^\']+)\'')

_NON_INPUT_ROLES: tuple[str, ...] = (
    "region",
    "heading",
    "navigation",
    "group",
    "radiogroup",
    "cell",
    "row",
    "columnheader",
    "rowheader",
    "term",
    "definition",
    "table",
    "rowgroup",
    "descriptionlist",
    "paragraph",
    "statictext",
    "generic",
)

_KNOWN_ROLES: tuple[str, ...] = (
    "textbox",
    "textarea",
    "combobox",
    "listbox",
    "select",
    "tab",
    "button",
    "file",
    "checkbox",
    "radio",
    "link",
    "input",
    "searchbox",
    *_NON_INPUT_ROLES,
)


def parse_interactive_snapshot(snapshot_text: str) -> list[dict[str, Any]]:
    """Parse `orca snapshot --interactive` lines into structured @eN interactive element records."""
    elements: list[dict[str, Any]] = []
    seen_refs: set[str] = set()

    for raw_line in (snapshot_text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue

        ref = ""
        m_at = _REF_AT_RE.search(line)
        if m_at:
            ref = m_at.group(1)
        else:
            m_br = _REF_BRACKET_RE.search(line)
            if m_br:
                ref = f"@{m_br.group(1)}"
            else:
                m_lead = _REF_LEADING_RE.search(line)
                if m_lead:
                    ref = f"@{m_lead.group(1)}"
        if not ref or ref in seen_refs:
            continue
        seen_refs.add(ref)

        lower = line.lower()
        # Inspect unquoted structural portion for role tokens so label words do not shadow roles
        unquoted_lower = _QUOTED_RE.sub(" ", line).lower()
        role = "unknown"
        if (
            'type="file"' in lower
            or "type='file'" in lower
            or "file input" in unquoted_lower
            or re.search(r"\bfile\b", unquoted_lower)
        ):
            role = "file"
        if role == "unknown":
            for r in _KNOWN_ROLES:
                if re.search(rf"\b{r}\b", unquoted_lower):
                    role = r
                    break
        if role == "unknown" and ("choose file" in lower or "browse file" in lower):
            role = "file"

        quoted_parts = [m.group(1) or m.group(2) for m in _QUOTED_RE.finditer(line)]
        if quoted_parts:
            label = " | ".join(p.strip() for p in quoted_parts if p and p.strip())
        else:
            # Strip ref and role tokens to keep descriptive text
            cleaned = _REF_AT_RE.sub("", line)
            cleaned = _REF_BRACKET_RE.sub("", cleaned)
            cleaned = re.sub(r"^[-*:\s\[\]]+", "", cleaned).strip()
            label = cleaned

        disabled = bool(_BRACKET_DISABLED_RE.search(line))
        m_chk = _BRACKET_CHECKED_RE.search(line)
        checked = (m_chk.group(1).lower() == "true") if m_chk else None
        m_exp = _BRACKET_EXPANDED_RE.search(line)
        expanded = (m_exp.group(1).lower() == "true") if m_exp else None

        elements.append({
            "ref": ref,
            "role": role,
            "label": label.replace("\u2014", "-"),
            "raw_line": line.replace("\u2014", "-"),
            "disabled": disabled,
            "checked": checked,
            "expanded": expanded,
        })

    return elements


@dataclass(frozen=True, slots=True)
class _FieldSpec:
    name: str
    keywords: tuple[str, ...]
    preferred_roles: tuple[str, ...]
    default_action: str
    disallowed_roles: tuple[str, ...] = ()


_FIELD_SPECS: tuple[_FieldSpec, ...] = (
    _FieldSpec(
        name="mode_single",
        keywords=("satu link", "single link", "single"),
        preferred_roles=("radio",),
        disallowed_roles=("textbox", "textarea", "combobox", "select", "file", "link", *_NON_INPUT_ROLES),
        default_action="click",
    ),
    _FieldSpec(
        name="mode_bulk",
        keywords=("banyak sekaligus", "bulk", "batch"),
        preferred_roles=("radio",),
        disallowed_roles=("textbox", "textarea", "combobox", "select", "file", "link", *_NON_INPUT_ROLES),
        default_action="click",
    ),
    _FieldSpec(
        name="seed_domain",
        keywords=("seed_domain", "seed domain", "link atau domain", "domain", "url"),
        preferred_roles=("textbox", "input", "searchbox"),
        disallowed_roles=(
            "unknown",
            "button",
            "file",
            "link",
            "radio",
            "tab",
            "checkbox",
            "combobox",
            "select",
            "listbox",
            *_NON_INPUT_ROLES,
        ),
        default_action="fill",
    ),
    _FieldSpec(
        name="notes",
        keywords=("catatan (opsional)", "catatan", "notes", "keterangan"),
        preferred_roles=("textbox", "textarea", "input"),
        disallowed_roles=("button", "file", "link", "radio", *_NON_INPUT_ROLES),
        default_action="fill",
    ),
    _FieldSpec(
        name="category_claim",
        keywords=("category_claim", "category", "kategori"),
        preferred_roles=("combobox", "select", "listbox", "textbox", "input"),
        disallowed_roles=("button", "file", "link", "radio", *_NON_INPUT_ROLES),
        default_action="select",
    ),
    _FieldSpec(
        name="found_at",
        keywords=("found_at", "found at", "waktu temuan", "timestamp"),
        preferred_roles=("textbox", "input", "textarea"),
        disallowed_roles=("button", "file", "link", "radio", *_NON_INPUT_ROLES),
        default_action="fill",
    ),
    _FieldSpec(
        name="add_evidence_button",
        keywords=("tambah bukti", "add evidence", "tambah lampiran"),
        preferred_roles=("button",),
        disallowed_roles=("file", "textbox", "textarea", "combobox", "select", "link", "radio", *_NON_INPUT_ROLES),
        default_action="click",
    ),
    _FieldSpec(
        name="claims_file_tab",
        keywords=("pilih file",),
        preferred_roles=("radio", "tab", "button"),
        disallowed_roles=("textbox", "textarea", "combobox", "select", "file", "link", *_NON_INPUT_ROLES),
        default_action="click",
    ),
    _FieldSpec(
        name="claims_paste_tab",
        keywords=("tempel isi", "paste json", "paste isi"),
        preferred_roles=("radio", "tab", "button"),
        disallowed_roles=("textbox", "textarea", "combobox", "select", "file", "link", *_NON_INPUT_ROLES),
        default_action="click",
    ),
    _FieldSpec(
        name="claims_file",
        keywords=(
            "pilih claims.json",
            "ganti claims.json",
            "claims.json",
            "claims_file",
            "claims file",
            "file claims",
            "upload claims",
            "claims",
            "json",
        ),
        preferred_roles=("file", "button", "input"),
        disallowed_roles=("textbox", "textarea", "combobox", "select", "link", "radio", "tab", *_NON_INPUT_ROLES),
        default_action="upload",
    ),
    _FieldSpec(
        name="claims_json_textarea",
        keywords=("claims_json", "claims json", "tempel isi", "claims", "json"),
        preferred_roles=("textarea", "textbox", "input"),
        disallowed_roles=("button", "file", "link", "radio", "tab", *_NON_INPUT_ROLES),
        default_action="fill",
    ),
    _FieldSpec(
        name="dossier_pdf",
        keywords=(
            "pilih dossier pdf",
            "ganti dossier.pdf",
            "ganti dossier pdf",
            "dossier_pdf",
            "dossier.pdf",
            "dossier pdf",
            "upload dossier",
            "dossier",
            "pdf",
            "bukti",
            "file",
        ),
        preferred_roles=("file", "button", "input"),
        disallowed_roles=("combobox", "select", "link", "radio", "tab", *_NON_INPUT_ROLES),
        default_action="upload",
    ),
    _FieldSpec(
        name="submit_button",
        keywords=(
            "kirim submission baru",
            "kirim update ke-",
            "kirim update",
            "kirim submission",
            "submit entri",
            "submit laporan",
            "submit",
            "kirim",
            "unggah",
            "upload",
        ),
        preferred_roles=("button",),
        disallowed_roles=("file", "textbox", "textarea", "combobox", "select", "link", "radio", "tab", *_NON_INPUT_ROLES),
        default_action="click",
    ),
)


def _score_element_for_field(el: dict[str, Any], spec: _FieldSpec, custom_keywords: list[str] | None = None) -> int:
    role = str(el.get("role") or "unknown").lower()
    if role in spec.disallowed_roles:
        return 0

    hay = f"{el.get('label', '')} {el.get('raw_line', '')}".lower()
    keywords = tuple(custom_keywords) if custom_keywords else spec.keywords

    best_kw_score = 0
    for idx, kw in enumerate(keywords):
        kw_low = kw.lower().strip()
        if not kw_low:
            continue
        if kw_low in hay:
            # Earlier (more specific) keywords score higher
            weight = 100 - (idx * 10)
            best_kw_score = max(best_kw_score, max(20, weight))

    if best_kw_score == 0:
        return 0

    role_bonus = 0
    if role in spec.preferred_roles:
        role_bonus = 40 - (spec.preferred_roles.index(role) * 5)
    elif role == "unknown":
        role_bonus = 5
    else:
        role_bonus = 10

    # Extra disambiguation for Playbook dual-upload UI, downloadable templates, and active submit buttons
    if spec.name == "submit_button":
        if (
            "kirim submission lain" in hay
            or "contoh-" in hay
            or "unduh" in hay
            or "download" in hay
            or "pilih claims" in hay
            or "ganti claims" in hay
            or "hapus claims" in hay
            or "pilih dossier" in hay
            or "ganti dossier" in hay
            or "hapus dossier" in hay
            or "simpan salinan" in hay
        ):
            return 0
        if ("dossier" in hay or "pdf" in hay or "claims" in hay) and "submit" not in hay and "kirim" not in hay:
            return 0
        if _ACTIVE_SUBMIT_LABEL_RE.search(hay):
            role_bonus += 60
    if spec.name == "claims_file":
        if "contoh-claims" in hay or "contoh claims" in hay or "unduh" in hay or "download" in hay or "hapus" in hay:
            return 0
        is_file_like = (
            role == "file"
            or "pilih claims" in hay
            or "ganti claims" in hay
            or "file" in hay
            or "upload" in hay
            or "unggah" in hay
            or ".json" in hay
        )
        if not is_file_like:
            return 0
    if spec.name == "dossier_pdf":
        if (
            "contoh-submission" in hay
            or "contoh submission" in hay
            or "unduh" in hay
            or "download" in hay
            or "simpan salinan" in hay
            or "hapus" in hay
        ):
            return 0
        is_file_or_pdf = (
            role == "file"
            or "pilih dossier" in hay
            or "ganti dossier" in hay
            or "pdf" in hay
            or "dossier" in hay
            or "bukti" in hay
        )
        if not is_file_or_pdf:
            return 0

    return best_kw_score + role_bonus


def _infer_action_for_field(field_name: str, role: str, default_action: str) -> str:
    r = (role or "").lower()
    if field_name == "category_claim":
        return "select" if r in ("combobox", "select", "listbox") else "fill"
    if field_name in ("claims_file", "dossier_pdf"):
        return "upload"
    if field_name in (
        "submit_button",
        "add_evidence_button",
        "mode_single",
        "mode_bulk",
        "claims_file_tab",
        "claims_paste_tab",
    ):
        return "click"
    return default_action


def _find_submit_another_button(snapshot_text: str) -> dict[str, Any] | None:
    """Return parsed button element for 'Kirim submission lain' if present and enabled."""
    for el in parse_interactive_snapshot(snapshot_text):
        if str(el.get("role") or "").lower() != "button":
            continue
        if el.get("disabled"):
            continue
        hay = f"{el.get('label', '')} {el.get('raw_line', '')}".lower()
        if "kirim submission lain" in hay:
            return el
    return None


def match_elements_to_fields(elements: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Heuristically map parsed interactive snapshot elements to canonical H303 portal fields."""
    mapped: dict[str, dict[str, Any]] = {}
    used_refs: set[str] = set()

    for spec in _FIELD_SPECS:
        best_el: dict[str, Any] | None = None
        best_score = 0
        for el in elements:
            if el["ref"] in used_refs:
                continue
            sc = _score_element_for_field(el, spec)
            if sc > best_score:
                best_score = sc
                best_el = el
        if best_el is not None and best_score > 0:
            used_refs.add(best_el["ref"])
            entry: dict[str, Any] = {
                "ref": best_el["ref"],
                "role": best_el["role"],
                "label": best_el["label"],
                "keywords": list(spec.keywords),
                "action": _infer_action_for_field(spec.name, best_el["role"], spec.default_action),
                "disabled": bool(best_el.get("disabled")),
            }
            if best_el.get("checked") is not None:
                entry["checked"] = best_el["checked"]
            if best_el.get("expanded") is not None:
                entry["expanded"] = best_el["expanded"]
            mapped[spec.name] = entry

    return mapped


def inspect_submit_form(
    driver: OrcaBrowserDriver,
    page_id: str,
    profile_path: Path | str = DEFAULT_SUBMIT_PROFILE_PATH,
    *,
    portal_url: str = "",
) -> dict[str, Any]:
    """Capture interactive snapshot, guard against blockers, map portal fields, and save profile JSON."""
    if portal_url:
        driver.goto(page_id, portal_url)

    snapshot_text = driver.snapshot_interactive(page_id)
    blocker = detect_portal_blocker(snapshot_text)
    if blocker is not None:
        return {
            "ok": False,
            "blocked": True,
            "blocker": blocker,
            "page_id": page_id,
            "portal_url": portal_url,
            "profile_path": str(profile_path),
            "fields": {},
        }

    elements = parse_interactive_snapshot(snapshot_text)
    fields = match_elements_to_fields(elements)
    portal_cooldown = detect_portal_cooldown(snapshot_text)
    disabled_fields = sorted(fname for fname, cfg in fields.items() if cfg.get("disabled"))
    dual_upload_ui = ("claims_file" in fields or "dossier_pdf" in fields) and "seed_domain" not in fields
    pre_open_locked = bool(_PRE_OPEN_LOCK_RE.search(snapshot_text))
    if portal_cooldown is not None:
        form_locked = True
    elif dual_upload_ui:
        upload_keys = [k for k in ("claims_file", "dossier_pdf") if k in fields]
        all_uploads_disabled = bool(upload_keys) and all(fields[k].get("disabled") for k in upload_keys)
        form_locked = pre_open_locked or all_uploads_disabled
    else:
        form_locked = bool(
            pre_open_locked
            or (fields.get("submit_button") or {}).get("disabled")
            or (fields.get("seed_domain") or {}).get("disabled")
        )
    resolved_portal_url = str(portal_url or "").strip()
    if not resolved_portal_url:
        # Try to pick URL from the leading snapshot header lines (e.g. "... - https://imphnen.dev/...")
        for hdr_line in [ln.strip() for ln in snapshot_text.splitlines() if ln.strip()][:3]:
            url_m = re.search(r"https?://[^\s]+", hdr_line)
            if url_m:
                resolved_portal_url = url_m.group(0).strip()
                break

    unlock_note = ""
    if portal_cooldown is not None:
        unlock_note = portal_cooldown["reason"]
    elif form_locked:
        unlock_note = (
            "Form controls are currently disabled before the submission window opens (00:00 WIB). "
            "Re-run 'r303 h303 orca-inspect' once unlocked at 00:00 WIB."
        )
    elif dual_upload_ui and (fields.get("submit_button") or {}).get("disabled"):
        unlock_note = (
            "Playbook dual-upload UI ready: submit button stays disabled until claims.json and dossier.pdf are selected."
        )
    elif "add_evidence_button" in fields and not fields.get("add_evidence_button", {}).get("expanded"):
        unlock_note = (
            "Expand 'Tambah bukti' in the portal and re-run 'r303 h303 orca-inspect' if evidence sub-controls should be mapped."
        )

    profile = {
        "version": 2,
        "inspected_at_wib": now_wib_iso(),
        "page_id": str(page_id),
        "portal_url": resolved_portal_url,
        "ui_mode": "dual_upload" if dual_upload_ui else "legacy_form",
        "elements_count": len(elements),
        "form_locked": form_locked,
        "portal_cooldown": portal_cooldown,
        "disabled_fields": disabled_fields,
        "re_inspect_required_after_unlock": bool(form_locked or "add_evidence_button" in fields),
        "unlock_note": unlock_note,
        "fields": fields,
        "raw_elements": elements,
    }
    saved_path = _atomic_write_json(Path(profile_path), profile)
    return {
        "ok": True,
        "blocked": False,
        "page_id": str(page_id),
        "portal_url": resolved_portal_url,
        "ui_mode": profile["ui_mode"],
        "profile_path": str(saved_path),
        "elements_count": len(elements),
        "form_locked": form_locked,
        "portal_cooldown": portal_cooldown,
        "disabled_fields": disabled_fields,
        "unlock_note": unlock_note,
        "fields": fields,
        "profile": profile,
    }


def resolve_live_refs(profile: dict[str, Any], snapshot_text: str) -> dict[str, dict[str, Any]]:
    """Refresh live @eN element refs from a fresh snapshot using saved profile labels & keywords."""
    live_elements = parse_interactive_snapshot(snapshot_text)
    by_ref = {el["ref"]: el for el in live_elements}
    spec_by_name = {s.name: s for s in _FIELD_SPECS}

    profile_fields = profile.get("fields") if isinstance(profile.get("fields"), dict) else {}
    if not profile_fields:
        return match_elements_to_fields(live_elements)

    resolved: dict[str, dict[str, Any]] = {}
    used_refs: set[str] = set()

    for field_name, cfg in profile_fields.items():
        if not isinstance(cfg, dict):
            continue
        target_label = str(cfg.get("label") or "").strip().lower()
        target_role = str(cfg.get("role") or "").strip().lower()
        saved_ref = str(cfg.get("ref") or "").strip()
        custom_kws = [str(k) for k in (cfg.get("keywords") or []) if str(k).strip()]
        spec = spec_by_name.get(field_name)

        matched: dict[str, Any] | None = None

        # 0. For submit_button, prefer newly activated Playbook submit labels
        #    ("Kirim submission baru" / "Kirim update ke-N dari 5") over a generic navbar/empty label.
        if field_name == "submit_button" and spec is not None:
            best_active: dict[str, Any] | None = None
            best_active_sc = 0
            for el in live_elements:
                if el["ref"] in used_refs:
                    continue
                if _ACTIVE_SUBMIT_LABEL_RE.search(f"{el.get('label', '')} {el.get('raw_line', '')}"):
                    sc = _score_element_for_field(el, spec)
                    if sc > best_active_sc:
                        best_active_sc = sc
                        best_active = el
            if best_active is not None:
                matched = best_active

        # 1. Exact label + compatible role match (handles dynamic re-numbering cleanly!)
        if matched is None and target_label:
            for el in live_elements:
                if el["ref"] in used_refs:
                    continue
                if spec is not None and el["role"] in spec.disallowed_roles:
                    continue
                if el["label"].strip().lower() == target_label:
                    if not target_role or target_role == "unknown" or el["role"] == target_role:
                        matched = el
                        break

        # 2. Substring / keyword match via field spec (merge canonical spec keywords with saved custom keywords)
        if matched is None and spec is not None:
            merged_kws = list(dict.fromkeys([*spec.keywords, *custom_kws]))
            best_sc = 0
            for el in live_elements:
                if el["ref"] in used_refs:
                    continue
                if el["role"] in spec.disallowed_roles:
                    continue
                sc = _score_element_for_field(el, spec, custom_keywords=merged_kws)
                if sc > 0 and target_label and target_label in el["label"].strip().lower():
                    sc += 50
                if sc > best_sc:
                    best_sc = sc
                    matched = el

        # 3. Fallback to saved ref only if still present in live snapshot with compatible allowed role
        if matched is None and saved_ref and saved_ref in by_ref and saved_ref not in used_refs:
            cand = by_ref[saved_ref]
            if spec is None or cand["role"] not in spec.disallowed_roles:
                if not target_role or target_role == "unknown" or cand["role"] == target_role:
                    matched = cand

        if matched is not None:
            used_refs.add(matched["ref"])
            default_action = str(cfg.get("action") or (spec.default_action if spec else "fill"))
            entry: dict[str, Any] = {
                "ref": matched["ref"],
                "role": matched["role"],
                "label": matched["label"],
                "action": _infer_action_for_field(field_name, matched["role"], default_action),
                "disabled": bool(matched.get("disabled")),
            }
            if matched.get("checked") is not None:
                entry["checked"] = matched["checked"]
            if matched.get("expanded") is not None:
                entry["expanded"] = matched["expanded"]
            resolved[field_name] = entry

    # Merge any newly visible canonical fields (e.g. when portal transitions from countdown to dual-upload UI)
    auto_matched = match_elements_to_fields(live_elements)
    for fname, fcfg in auto_matched.items():
        if fname not in resolved and fcfg["ref"] not in used_refs:
            used_refs.add(fcfg["ref"])
            resolved[fname] = fcfg

    return resolved


def _build_portal_notes(sub_id: str, claims_obj: dict[str, Any], cluster_id: str) -> str:
    """Build a compact <= 140 char factual note for portals with a Catatan (opsional) 0/140 field."""
    cat = str(claims_obj.get("category_claim") or "judol").strip()
    claim_codes = [
        str(c.get("item_code") or "").strip()
        for c in (claims_obj.get("claims") or [])
        if isinstance(c, dict) and c.get("item_code")
    ]
    parts = [p for p in (sub_id, cat, cluster_id) if p]
    if claim_codes:
        parts.append(",".join(claim_codes[:6]))
    note = " | ".join(parts).replace("\u2014", "-")
    return note[:MAX_PORTAL_NOTES_CHARS]


def _extract_portal_submission_id(payload: Any) -> str:
    text = json.dumps(payload, ensure_ascii=False) if isinstance(payload, (dict, list)) else str(payload or "")
    for pat in (
        re.compile(r"\b(H303-[A-Z0-9-]{4,})\b", re.IGNORECASE),
        re.compile(r"\b(SUB-\d{3,})\b", re.IGNORECASE),
        re.compile(r"(?:submission[_\s-]?id|ticket[_\s-]?id|receipt[_\s-]?id)\s*[:=#\"]+\s*([A-Z0-9_-]{4,})", re.IGNORECASE),
    ):
        m = pat.search(text)
        if m:
            return m.group(1)
    return ""


# --------------------------------------------------------------------------- D. Sequential Cooldown-Safe Submitter


class OrcaQueueSubmitter:
    """Sequential cooldown-safe Hackathon 303 submitter backed by OutboxQueue & OrcaBrowserDriver."""

    def __init__(
        self,
        driver: OrcaBrowserDriver,
        *,
        clock_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        live_check_fn: Callable[[str], tuple[bool, str]] | None = None,
        cooldown_sec: int = DEFAULT_COOLDOWN_SEC,
        max_submissions: int = MAX_FULL_WEIGHT_SUBMISSIONS,
        max_preview_polls: int = DEFAULT_MAX_PREVIEW_POLLS,
        preview_poll_sec: float = DEFAULT_PREVIEW_POLL_SEC,
        post_submit_confirm_polls: int = DEFAULT_POST_SUBMIT_CONFIRM_POLLS,
    ) -> None:
        self.driver = driver
        self._clock = clock_fn or time.time
        self._sleep = sleep_fn or time.sleep
        self._live_check = live_check_fn or check_seed_domain_live
        self.cooldown_sec = max(MIN_COOLDOWN_SEC, int(cooldown_sec))
        self.max_submissions = max(0, int(max_submissions))
        self.max_preview_polls = max(1, int(max_preview_polls))
        self.preview_poll_sec = max(0.0, float(preview_poll_sec))
        self.post_submit_confirm_polls = max(1, int(post_submit_confirm_polls))

    def _cooldown_remaining(self, state: AutopilotState, eff_cooldown: int) -> float:
        last_ep = state.data.get("last_submit_epoch")
        if last_ep is None:
            return 0.0
        now_ep = float(self._clock())
        elapsed = max(0.0, now_ep - float(last_ep))
        rem = float(eff_cooldown) - elapsed
        return round(rem, 2) if rem > 0.0 else 0.0

    def _submitted_updates_for_id(
        self,
        queue: OutboxQueue,
        state: AutopilotState,
        sub_id: str,
        seed_domain: str = "",
    ) -> int:
        norm_seed = normalize_root_domain(seed_domain) or str(seed_domain or "").strip().lower()
        from_disk = queue.count_submitted_updates(sub_id, seed_domain=norm_seed)
        by_sub = state.data.get("orca_updates_submitted") or {}
        from_state = int(by_sub.get(sub_id) or 0) if isinstance(by_sub, dict) else 0
        by_seed = state.data.get("orca_updates_by_seed") or {}
        from_seed_state = int(by_seed.get(norm_seed) or 0) if (norm_seed and isinstance(by_seed, dict)) else 0
        return max(from_disk, from_state, from_seed_state)

    def _capture_portal_snapshot_with_gateway_recovery(
        self,
        page_id: str,
        portal_url: str,
        *,
        initial_error: Exception | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Capture interactive snapshot; on 502/504 gateway outage, empty snapshot, or browser error,
        attempt one clean reload via driver.goto(page_id, portal_url) before returning a retryable error.
        """
        snapshot_text = ""
        err_info: dict[str, Any] | None = None

        if initial_error is not None:
            if isinstance(initial_error, OrcaBrowserError) and str(initial_error.code or "").upper() in (
                "CAPTCHA",
                "AUTH_LOGIN_REQUIRED",
            ):
                raise initial_error
            err_info = {
                "transient_gateway_error": True,
                "source": "portal_navigation",
                "signal": str(getattr(initial_error, "code", "") or "navigation_error"),
                "reason": f"Transient browser navigation error: {initial_error}",
            }
        else:
            try:
                snapshot_text = self.driver.snapshot_interactive(page_id)
            except (OrcaBrowserError, subprocess.TimeoutExpired) as exc:
                if isinstance(exc, OrcaBrowserError) and str(exc.code or "").upper() in (
                    "CAPTCHA",
                    "AUTH_LOGIN_REQUIRED",
                ):
                    raise
                err_info = {
                    "transient_gateway_error": True,
                    "source": "portal_snapshot",
                    "signal": str(getattr(exc, "code", "") or "snapshot_error"),
                    "reason": f"Transient browser snapshot error: {exc}",
                }
                snapshot_text = ""

            if err_info is None:
                gw_err = detect_preview_transient_error(snapshot_text)
                if gw_err is not None:
                    err_info = gw_err
                elif not (snapshot_text or "").strip():
                    err_info = {
                        "transient_gateway_error": True,
                        "source": "portal_snapshot",
                        "signal": "empty_snapshot",
                        "reason": "Portal interactive snapshot was empty; attempting clean reload.",
                    }

        if err_info is None:
            return snapshot_text, None

        logger.warning(
            "Transient portal outage on page %s (%s); reloading %s once",
            page_id,
            err_info.get("signal", "gateway_error"),
            portal_url,
        )
        try:
            self.driver.goto(page_id, portal_url)
        except (OrcaBrowserError, subprocess.TimeoutExpired) as goto_exc:
            return "", {
                "transient_gateway_error": True,
                "source": "portal_gateway_reload",
                "signal": "reload_failed",
                "reloaded": True,
                "initial_error": err_info,
                "reason": f"Portal reload failed after transient outage ({portal_url}): {goto_exc}",
            }

        try:
            reloaded_snap = self.driver.snapshot_interactive(page_id)
        except (OrcaBrowserError, subprocess.TimeoutExpired) as snap_exc:
            return "", {
                "transient_gateway_error": True,
                "source": "portal_gateway_reload",
                "signal": "reload_snapshot_failed",
                "reloaded": True,
                "initial_error": err_info,
                "reason": f"Portal snapshot failed after reload ({portal_url}): {snap_exc}",
            }

        gw_after = detect_preview_transient_error(reloaded_snap)
        if gw_after is not None:
            gw_after["reloaded"] = True
            return reloaded_snap, gw_after
        if not (reloaded_snap or "").strip():
            return "", {
                "transient_gateway_error": True,
                "source": "portal_gateway_reload",
                "signal": "empty_snapshot_after_reload",
                "reloaded": True,
                "reason": f"Portal snapshot remained empty after reload ({portal_url}).",
            }
        return reloaded_snap, None

    def _execute_step_with_stale_retry(
        self,
        page_id: str,
        field_name: str,
        action: str,
        ref: str,
        value: str,
        profile: dict[str, Any],
    ) -> tuple[dict[str, Any], str]:
        """Run one browser action; recover from browser_stale_ref and sticky-header click occlusion."""
        def _invoke(target_ref: str) -> dict[str, Any]:
            if action == "fill":
                return self.driver.fill(page_id, target_ref, value)
            if action == "select":
                return self.driver.select(page_id, target_ref, value)
            if action == "upload":
                return self.driver.upload(page_id, target_ref, value)
            if action == "click":
                return self.driver.click(page_id, target_ref)
            raise OrcaBrowserError(f"Unsupported browser action: {action!r}")

        def _refresh_target_ref(fallback_ref: str, cause: OrcaBrowserError, *, require_match: bool) -> str:
            fresh_snap = self.driver.snapshot_interactive(page_id)
            blocker = detect_portal_blocker(fresh_snap)
            if blocker is not None:
                raise OrcaBrowserError(
                    f"Portal blocker appeared during retry: {blocker['reason']}",
                    code=blocker["blocker_type"],
                ) from cause
            refreshed = resolve_live_refs(profile, fresh_snap)
            new_cfg = refreshed.get(field_name)
            if not new_cfg or not new_cfg.get("ref"):
                if require_match:
                    raise cause
                return fallback_ref
            return str(new_cfg["ref"])

        current_ref = ref
        stale_retried = False
        occlusion_scroll_plan: tuple[tuple[str, int], ...] = (("down", 320), ("up", 320))
        occlusion_attempt = 0

        while True:
            try:
                return _invoke(current_ref), current_ref
            except OrcaBrowserError as exc:
                if exc.is_stale_ref and not stale_retried:
                    stale_retried = True
                    current_ref = _refresh_target_ref(current_ref, exc, require_match=True)
                    continue
                if exc.is_click_occluded and occlusion_attempt < len(occlusion_scroll_plan):
                    direction, amount = occlusion_scroll_plan[occlusion_attempt]
                    occlusion_attempt += 1
                    logger.warning(
                        "Click occluded on field %s (%s) on page %s; scrolling %s %dpx (%d/%d): %s",
                        field_name,
                        current_ref,
                        page_id,
                        direction,
                        amount,
                        occlusion_attempt,
                        len(occlusion_scroll_plan),
                        exc,
                    )
                    if hasattr(self.driver, "scroll"):
                        try:
                            self.driver.scroll(page_id, direction=direction, amount=amount)
                        except (OrcaBrowserError, subprocess.TimeoutExpired) as scroll_exc:
                            logger.warning(
                                "Viewport scroll recovery (%s %dpx) failed on page %s: %s",
                                direction,
                                amount,
                                page_id,
                                scroll_exc,
                            )
                    current_ref = _refresh_target_ref(current_ref, exc, require_match=False)
                    continue
                raise

    def submit_next(
        self,
        page_id: str,
        outbox_root: Path | str = DEFAULT_OUTBOX_ROOT,
        profile_path: Path | str = DEFAULT_SUBMIT_PROFILE_PATH,
        state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
        *,
        dry_run: bool = False,
        check_live_http: bool = True,
        cooldown_sec: int | None = None,
        max_submissions: int | None = None,
        prefer_updates: bool = True,
        allow_ignored: bool = False,
        submit_time: datetime | None = None,
    ) -> dict[str, Any]:
        """Validate and submit the next FIFO bundle from updates/ or pending/ via Orca Browser."""
        queue = OutboxQueue(outbox_root)
        queue.ensure_dirs()
        item = queue.next_item(prefer_updates=prefer_updates)
        if item is None:
            return {
                "ok": True,
                "status": "queue_empty",
                "dry_run": dry_run,
                "outbox_root": str(queue.root),
            }

        bundle_path = Path(item["path"])
        claims_path = bundle_path / "claims.json"
        pdf_path = bundle_path / "dossier.pdf"
        mode = str(item.get("mode") or ("update" if item["bucket"] == "updates" else "v1")).lower()
        sub_id = str(item.get("submission_id") or "")
        seed_domain = normalize_root_domain(str(item.get("seed_domain") or "")) or str(item.get("seed_domain") or "").lower()
        cluster_id = str(item.get("cluster_id") or "")

        state = AutopilotState(state_path, clock_fn=self._clock)
        eff_cooldown = max(MIN_COOLDOWN_SEC, int(cooldown_sec if cooldown_sec is not None else self.cooldown_sec))
        eff_max_subs = max(0, int(max_submissions if max_submissions is not None else self.max_submissions))
        warnings: list[str] = []

        # 0. Both claims.json and dossier.pdf are mandatory for BOTH new submissions and updates (Playbook p.13)
        missing_files: list[str] = []
        if not claims_path.is_file():
            missing_files.append("claims.json")
        if not pdf_path.is_file():
            missing_files.append("dossier.pdf")
        if missing_files:
            err_payload = {
                "error_code": "MISSING_REQUIRED_FILES",
                "error_message": f"Both claims.json and dossier.pdf are required for {mode} submission; missing: {', '.join(missing_files)}",
                "missing_files": missing_files,
                "failed_at_wib": now_wib_iso(),
                "submission_id": sub_id,
                "seed_domain": seed_domain,
            }
            failed_path = str(bundle_path)
            if not dry_run:
                failed_path = str(queue.move_to_failed(bundle_path, err_payload))
            return {
                "ok": False,
                "status": "validation_failed",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "errors": [err_payload["error_message"]],
                "failed_path": failed_path,
            }

        # 1. Free-Update cap (updates), 310s cooldown (BOTH v1 and updates per Playbook p.10 & p.13),
        #    configurable submission cap (60 full-weight 1.0x; #61+ at 0.5x) & duplicate-cluster guard (v1)
        if mode == "update":
            used_updates = self._submitted_updates_for_id(queue, state, sub_id, seed_domain=seed_domain)
            if used_updates >= MAX_FREE_UPDATES_PER_SUBMISSION:
                err_payload = {
                    "error_code": "FREE_UPDATE_CAP_REACHED",
                    "error_message": f"Free update limit reached for {sub_id} ({seed_domain}): {used_updates}/{MAX_FREE_UPDATES_PER_SUBMISSION}",
                    "failed_at_wib": now_wib_iso(),
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                }
                failed_path = str(bundle_path)
                if not dry_run:
                    failed_path = str(queue.move_to_failed(bundle_path, err_payload))
                return {
                    "ok": False,
                    "status": "update_cap_reached",
                    "dry_run": dry_run,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "updates_used": used_updates,
                    "max_free_updates": MAX_FREE_UPDATES_PER_SUBMISSION,
                    "failed_path": failed_path,
                    "reason": err_payload["error_message"],
                }

        rem = self._cooldown_remaining(state, eff_cooldown)
        if rem > 0.0:
            return {
                "ok": False,
                "status": "cooldown_wait",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "remaining_sec": rem,
                "cooldown_sec": eff_cooldown,
                "cooldown_source": "local_state",
                "reason": f"Cooldown active: wait {rem:.1f}s before next {mode} submission (Playbook 5-minute rule applies to new and update)",
            }

        if mode != "update":
            submitted_count = int(state.data.get("submitted_count") or 0)
            if eff_max_subs > 0 and submitted_count >= eff_max_subs:
                warnings.append(
                    f"SUBMISSION_CAP_WARNING: submitted_count={submitted_count} >= {eff_max_subs}; "
                    "configured submission cap reached."
                )
            elif submitted_count >= MAX_FULL_WEIGHT_SUBMISSIONS:
                warnings.append(
                    f"OVERFLOW_HALF_WEIGHT_INFO: submitted_count={submitted_count} >= {MAX_FULL_WEIGHT_SUBMISSIONS}; "
                    f"submission #{submitted_count + 1} scores at 0.5x weight (no hard maximum cap)."
                )

            submitted_domains = set(state.data.get("orca_submitted_domains") or [])
            submitted_clusters = set(state.data.get("orca_submitted_clusters") or [])
            if seed_domain and seed_domain in submitted_domains:
                err_payload = {
                    "error_code": "DUPLICATE_DOMAIN",
                    "error_message": f"Domain {seed_domain!r} already submitted as v1",
                    "failed_at_wib": now_wib_iso(),
                }
                failed_path = str(bundle_path)
                if not dry_run:
                    failed_path = str(queue.move_to_failed(bundle_path, err_payload))
                return {
                    "ok": False,
                    "status": "duplicate_blocked",
                    "dry_run": dry_run,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "failed_path": failed_path,
                    "reason": err_payload["error_message"],
                }
            if cluster_id and cluster_id in submitted_clusters:
                err_payload = {
                    "error_code": "DUPLICATE_CLUSTER",
                    "error_message": f"Cluster {cluster_id!r} already submitted as v1",
                    "failed_at_wib": now_wib_iso(),
                }
                failed_path = str(bundle_path)
                if not dry_run:
                    failed_path = str(queue.move_to_failed(bundle_path, err_payload))
                return {
                    "ok": False,
                    "status": "duplicate_blocked",
                    "dry_run": dry_run,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "cluster_id": cluster_id,
                    "failed_path": failed_path,
                    "reason": err_payload["error_message"],
                }

        # 2. Strict Anti-DQ Pre-Submit Validation Gate (Lampiran C + found_at <= 24h + Netra ai_used)
        claims_obj = _read_json_file(claims_path)
        val = validate_submission(claims_path, pdf_path, submit_time=submit_time)
        gate_errors = list(val.errors)
        if mode == "update" and seed_domain:
            claims_seed = normalize_root_domain(str(claims_obj.get("seed_domain") or "")) or str(claims_obj.get("seed_domain") or "").strip().lower()
            if claims_seed and claims_seed != seed_domain:
                gate_errors.append(
                    f"Update seed_domain mismatch: claims.json has {claims_seed!r}, expected {seed_domain!r}"
                )
        fresh_ok, fresh_msg = _check_found_at_freshness(str(claims_obj.get("found_at") or ""), ref_now=submit_time)
        if not fresh_ok and fresh_msg not in gate_errors:
            gate_errors.append(fresh_msg)
        ai_ok, ai_msg = _check_netra_ai_used(claims_obj)
        if not ai_ok and ai_msg not in gate_errors:
            gate_errors.append(ai_msg)

        if gate_errors:
            err_payload = {
                "error_code": "PRE_SUBMIT_VALIDATION_FAILED",
                "error_message": "; ".join(gate_errors),
                "errors": gate_errors,
                "failed_at_wib": now_wib_iso(),
                "submission_id": sub_id,
                "seed_domain": seed_domain,
            }
            failed_path = str(bundle_path)
            if not dry_run:
                failed_path = str(queue.move_to_failed(bundle_path, err_payload))
            return {
                "ok": False,
                "status": "validation_failed",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "errors": gate_errors,
                "failed_path": failed_path,
            }

        # 3. Optional fast passive HTTP 200 OK liveness check on seed_domain
        if check_live_http:
            live_ok, live_reason = self._live_check(seed_domain)
            if not live_ok:
                err_payload = {
                    "error_code": "TARGET_NOT_LIVE_200",
                    "error_message": f"Seed domain {seed_domain} failed live HTTP 200 OK check: {live_reason}",
                    "reason": live_reason,
                    "failed_at_wib": now_wib_iso(),
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                }
                failed_path = str(bundle_path)
                if not dry_run:
                    failed_path = str(queue.move_to_failed(bundle_path, err_payload))
                return {
                    "ok": False,
                    "status": "target_not_live",
                    "dry_run": dry_run,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "reason": live_reason,
                    "failed_path": failed_path,
                }

        profile_p = Path(profile_path)
        profile = _read_json_file(profile_p) if profile_p.is_file() else {}
        portal_url = str(profile.get("portal_url") or "").strip() or get_default_portal_submit_url()

        def _transient_gateway_result(gw_err: dict[str, Any], *, clicked_submit: bool = False) -> dict[str, Any]:
            err_reason = str(
                gw_err.get("reason")
                or gw_err.get("matched_line")
                or "Transient portal gateway error (502/504); bundle kept in queue for retry."
            )
            warnings.append(f"Transient portal gateway error (bundle kept in queue): {err_reason}")
            return {
                "ok": False,
                "status": "transient_submit_error",
                "retryable": True,
                "dry_run": dry_run,
                "clicked_submit": clicked_submit,
                "confirmed": False,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "cluster_id": cluster_id,
                "page_id": str(page_id),
                "error": err_reason,
                "reason": err_reason,
                "portal_error": gw_err,
                "warnings": warnings,
            }

        def _recover_preview_transient_error(preview_err: dict[str, Any]) -> dict[str, Any]:
            err_copy = dict(preview_err)
            if portal_url:
                try:
                    self.driver.goto(page_id, portal_url)
                    err_copy["reloaded"] = True
                except (OrcaBrowserError, subprocess.TimeoutExpired) as reload_exc:
                    err_copy["reloaded"] = False
                    err_copy["reload_error"] = str(reload_exc)
            return _transient_gateway_result(err_copy, clicked_submit=False)

        def _reconcile_exact_duplicate_saved(notice_text: str) -> dict[str, Any]:
            ts_wib = now_wib_iso()
            clean_notice = str(notice_text or "").strip().replace("\u2014", "-")[:240]
            confirmation_payload = {
                "confirmed": True,
                "source": "portal_exact_duplicate_preview",
                "signal": "exact_duplicate_already_saved",
                "matched_line": clean_notice,
            }
            receipt = {
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "cluster_id": cluster_id,
                "category_claim": str(claims_obj.get("category_claim") or ""),
                "mode": mode,
                "timestamp_wib": ts_wib,
                "submitted_at_wib": ts_wib,
                "page_id": str(page_id),
                "portal_url": portal_url,
                "portal_submission_id": "",
                "receipt_screenshot": "",
                "v1_submitted": True,
                "confirmed": True,
                "reconciled_duplicate": True,
                "status": "reconciled_already_submitted",
                "portal_notice": clean_notice,
                "confirmation": confirmation_payload,
                "actions": [
                    {"field": a["field"], "action": a["action"], "ref": a["ref"]}
                    for a in executed_actions
                ],
            }
            submitted_dest = queue.move_to_submitted(bundle_path, receipt)

            # Do NOT advance last_submit_epoch/last_submit_at forward so run_daemon continues
            # immediately to the next bundle and defers to live portal cooldown detection if needed.
            if mode == "v1":
                sub_doms = list(state.data.get("orca_submitted_domains") or [])
                already_counted = bool(seed_domain and seed_domain in sub_doms)
                if not already_counted and sub_id and isinstance(state.data.get("submissions"), dict):
                    existing_sub = state.data["submissions"].get(sub_id)
                    if isinstance(existing_sub, dict) and existing_sub.get("v1_submitted") is True:
                        already_counted = True
                if not already_counted:
                    state.data["submitted_count"] = int(state.data.get("submitted_count") or 0) + 1
                if seed_domain and seed_domain not in sub_doms:
                    sub_doms.append(seed_domain)
                state.data["orca_submitted_domains"] = sub_doms
                sub_cls = list(state.data.get("orca_submitted_clusters") or [])
                if cluster_id and cluster_id not in sub_cls:
                    sub_cls.append(cluster_id)
                state.data["orca_submitted_clusters"] = sub_cls

                if sub_id:
                    subs_map = state.data.setdefault("submissions", {})
                    if sub_id in subs_map and isinstance(subs_map[sub_id], dict):
                        subs_map[sub_id]["v1_submitted"] = True
                        subs_map[sub_id]["v1_submitted_at_wib"] = (
                            subs_map[sub_id].get("v1_submitted_at_wib") or ts_wib
                        )
                        subs_map[sub_id]["submitted_bundle_dir"] = str(submitted_dest)
                        subs_map[sub_id]["reconciled_duplicate"] = True
                    else:
                        subs_map[sub_id] = {
                            "submission_id": sub_id,
                            "seed_domain": seed_domain,
                            "cluster_id": cluster_id,
                            "cluster_domains": [seed_domain],
                            "out_dir": str(item.get("source_dir") or submitted_dest),
                            "submitted_bundle_dir": str(submitted_dest),
                            "found_at": str(claims_obj.get("found_at") or ""),
                            "created_at_wib": ts_wib,
                            "v1_submitted": True,
                            "v1_submitted_at_wib": ts_wib,
                            "portal_submission_id": "",
                            "reconciled_duplicate": True,
                            "free_updates_used": 0,
                            "max_free_updates": MAX_FREE_UPDATES_PER_SUBMISSION,
                        }

                src_dir_str = str(item.get("source_dir") or "")
                if src_dir_str and Path(src_dir_str).is_dir():
                    tracker = AbuseTracker(Path(src_dir_str) / "abuse_ledger.json")
                    tracker.mark_v1_submitted(
                        seed_domain=seed_domain,
                        submission_id=sub_id,
                        submitted_at_wib=ts_wib,
                    )
            else:
                upd_count = self._submitted_updates_for_id(queue, state, sub_id, seed_domain=seed_domain)
                upd_map = state.data.setdefault("orca_updates_submitted", {})
                if sub_id:
                    upd_map[sub_id] = upd_count
                if seed_domain:
                    upd_seed_map = state.data.setdefault("orca_updates_by_seed", {})
                    upd_seed_map[seed_domain] = upd_count
                if sub_id and sub_id in state.data.get("submissions", {}):
                    state.data["submissions"][sub_id]["orca_updates_submitted"] = upd_count
                    state.data["submissions"][sub_id]["last_update_submitted_at_wib"] = ts_wib

            state.save()

            reloaded_portal = False
            if portal_url:
                try:
                    self.driver.goto(page_id, portal_url)
                    reloaded_portal = True
                except Exception as reload_exc:
                    warnings.append(
                        f"Best-effort portal reload after exact-duplicate reconciliation failed: {reload_exc}"
                    )

            warnings.append(
                f"Auto-reconciled already-submitted bundle from portal exact-duplicate notice: {clean_notice}"
            )
            return {
                "ok": True,
                "status": "submitted",
                "reconciled_duplicate": True,
                "portal_notice": clean_notice,
                "reloaded_portal": reloaded_portal,
                "dry_run": False,
                "clicked_submit": False,
                "confirmed": True,
                "confirmation": confirmation_payload,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "cluster_id": cluster_id,
                "page_id": str(page_id),
                "submitted_path": str(submitted_dest),
                "receipt_path": str(submitted_dest / "receipt.json"),
                "receipt": receipt,
                "submitted_count": int(state.data.get("submitted_count") or 0),
                "warnings": warnings,
            }

        # 4. Live Orca Browser snapshot + Transient 502/504 Gateway Recovery
        #    + Hard CAPTCHA/Auth Guard + Portal Cooldown Banner + fresh @eN ref resolution
        snapshot_text, gw_err = self._capture_portal_snapshot_with_gateway_recovery(page_id, portal_url)
        if gw_err is not None:
            return _transient_gateway_result(gw_err, clicked_submit=False)

        prev_submission_count = _extract_team_submission_count(snapshot_text)
        blocker = detect_portal_blocker(snapshot_text)
        if blocker is not None:
            # Never move bundle to failed/ on human-action blockers; keep in queue for safe resume
            return {
                "ok": False,
                "status": "human_action_required",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "page_id": page_id,
                "blocker": blocker,
                "warnings": warnings,
            }

        portal_cd = detect_portal_cooldown(snapshot_text)
        if portal_cd is not None:
            rem_portal = (
                float(portal_cd["remaining_sec"])
                if portal_cd.get("remaining_sec") is not None
                else float(eff_cooldown)
            )
            return {
                "ok": False,
                "status": "cooldown_wait",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "page_id": page_id,
                "remaining_sec": rem_portal,
                "cooldown_sec": eff_cooldown,
                "cooldown_source": "portal_banner",
                "portal_cooldown": portal_cd,
                "reason": portal_cd["reason"],
                "warnings": warnings,
            }

        # 4a. Post-submit transition: after a prior submission finishes and cooldown expires,
        #     imphnen.dev shows button "Kirim submission lain" without claims_file until clicked.
        submit_another_btn = _find_submit_another_button(snapshot_text)
        if submit_another_btn is not None:
            initial_fields = match_elements_to_fields(parse_interactive_snapshot(snapshot_text))
            if "claims_file" not in initial_fields and "dossier_pdf" not in initial_fields:
                click_err: Exception | None = None
                target_another_ref = str(submit_another_btn["ref"])
                another_scroll_plan: tuple[tuple[str, int], ...] = (("down", 320), ("up", 320))
                for occ_idx in range(len(another_scroll_plan) + 1):
                    try:
                        self.driver.click(page_id, target_another_ref)
                        click_err = None
                        break
                    except OrcaBrowserError as exc:
                        click_err = exc
                        if not exc.is_click_occluded or occ_idx >= len(another_scroll_plan):
                            break
                        direction, amount = another_scroll_plan[occ_idx]
                        if hasattr(self.driver, "scroll"):
                            try:
                                self.driver.scroll(page_id, direction=direction, amount=amount)
                            except (OrcaBrowserError, subprocess.TimeoutExpired):
                                pass
                        try:
                            refreshed_another_snap = self.driver.snapshot_interactive(page_id)
                            refreshed_btn = _find_submit_another_button(refreshed_another_snap)
                            if refreshed_btn is not None and refreshed_btn.get("ref"):
                                target_another_ref = str(refreshed_btn["ref"])
                        except (OrcaBrowserError, subprocess.TimeoutExpired):
                            pass
                    except subprocess.TimeoutExpired as exc:
                        click_err = exc
                        break
                snapshot_text, gw_err = self._capture_portal_snapshot_with_gateway_recovery(
                    page_id,
                    portal_url,
                    initial_error=click_err,
                )
                if gw_err is not None:
                    return _transient_gateway_result(gw_err, clicked_submit=False)
                refreshed_team_count = _extract_team_submission_count(snapshot_text)
                if refreshed_team_count is not None:
                    prev_submission_count = refreshed_team_count
                blocker = detect_portal_blocker(snapshot_text)
                if blocker is not None:
                    return {
                        "ok": False,
                        "status": "human_action_required",
                        "dry_run": dry_run,
                        "mode": mode,
                        "submission_id": sub_id,
                        "seed_domain": seed_domain,
                        "page_id": page_id,
                        "blocker": blocker,
                        "warnings": warnings,
                    }
                portal_cd = detect_portal_cooldown(snapshot_text)
                if portal_cd is not None:
                    rem_portal = (
                        float(portal_cd["remaining_sec"])
                        if portal_cd.get("remaining_sec") is not None
                        else float(eff_cooldown)
                    )
                    return {
                        "ok": False,
                        "status": "cooldown_wait",
                        "dry_run": dry_run,
                        "mode": mode,
                        "submission_id": sub_id,
                        "seed_domain": seed_domain,
                        "page_id": page_id,
                        "remaining_sec": rem_portal,
                        "cooldown_sec": eff_cooldown,
                        "cooldown_source": "portal_banner",
                        "portal_cooldown": portal_cd,
                        "reason": portal_cd["reason"],
                        "warnings": warnings,
                    }

        live_refs = resolve_live_refs(profile, snapshot_text)

        if "submit_button" not in live_refs:
            return {
                "ok": False,
                "status": "profile_mismatch",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "page_id": page_id,
                "reason": "Could not resolve submit_button ref in live snapshot; run 'r303 h303 orca-inspect' first.",
                "resolved_fields": sorted(live_refs.keys()),
                "warnings": warnings,
            }

        dual_upload_ui = ("claims_file" in live_refs or "dossier_pdf" in live_refs) and "seed_domain" not in live_refs
        pre_open_locked = bool(_PRE_OPEN_LOCK_RE.search(snapshot_text))

        # Guard against disabled/locked portal form before the submission window opens.
        # Once the competition window is open (no "Submit dibuka dalam" countdown), disabled upload/form
        # inputs indicate an active 5-minute cooldown rather than pre-open form_locked.
        if dual_upload_ui:
            upload_keys = [fname for fname in ("claims_file", "dossier_pdf") if fname in live_refs]
            locked_fields = [fname for fname in upload_keys if live_refs.get(fname, {}).get("disabled")]
            inputs_disabled = bool(upload_keys) and len(locked_fields) == len(upload_keys)
        else:
            locked_fields = [
                fname
                for fname in ("submit_button", "seed_domain")
                if live_refs.get(fname, {}).get("disabled")
            ]
            inputs_disabled = bool(locked_fields)

        if inputs_disabled and not pre_open_locked:
            full_snap = ""
            if hasattr(self.driver, "snapshot_full"):
                try:
                    full_snap = self.driver.snapshot_full(page_id)
                except Exception:
                    full_snap = ""
            if full_snap and _PRE_OPEN_LOCK_RE.search(full_snap):
                pre_open_locked = True
            else:
                full_cd = detect_portal_cooldown(full_snap) if full_snap else None
                parsed_rem = (
                    float(full_cd["remaining_sec"])
                    if (full_cd is not None and full_cd.get("remaining_sec") is not None)
                    else None
                )
                rem_wait = parsed_rem or min(60.0, float(eff_cooldown))
                reason = (
                    full_cd["reason"]
                    if full_cd is not None
                    else (
                        f"Portal form inputs are disabled without pre-open countdown ({', '.join(locked_fields)}); "
                        f"treating as active cooldown and retrying in {rem_wait:.1f}s."
                    )
                )
                return {
                    "ok": False,
                    "status": "cooldown_wait",
                    "dry_run": dry_run,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "page_id": page_id,
                    "remaining_sec": rem_wait,
                    "cooldown_sec": eff_cooldown,
                    "cooldown_source": "portal_disabled_inputs",
                    "locked_fields": locked_fields,
                    "portal_cooldown": full_cd,
                    "reason": reason,
                    "warnings": warnings,
                }

        if pre_open_locked:
            return {
                "ok": False,
                "status": "form_locked",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "page_id": page_id,
                "locked_fields": locked_fields,
                "reason": (
                    f"Portal form controls are currently disabled ({', '.join(locked_fields) or 'pre-open countdown'}). "
                    "Wait until the submission window opens (00:00 WIB), re-run 'r303 h303 orca-inspect', then retry."
                ),
                "warnings": warnings,
            }

        if dual_upload_ui:
            has_claims_input = any(k in live_refs for k in ("claims_file", "claims_json_textarea"))
            has_pdf_input = "dossier_pdf" in live_refs
            if not has_claims_input or not has_pdf_input:
                missing_ui = []
                if not has_claims_input:
                    missing_ui.append("claims_file")
                if not has_pdf_input:
                    missing_ui.append("dossier_pdf")
                return {
                    "ok": False,
                    "status": "profile_mismatch",
                    "dry_run": dry_run,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "page_id": page_id,
                    "reason": (
                        f"Dual-upload portal requires both claims.json and dossier.pdf inputs (missing: {', '.join(missing_ui)}). "
                        "Re-run 'r303 h303 orca-inspect' on the unlocked submit page."
                    ),
                    "resolved_fields": sorted(live_refs.keys()),
                    "warnings": warnings,
                }

        # Build deterministic action plan
        claims_compact = json.dumps(claims_obj, ensure_ascii=False, separators=(",", ":"))
        planned_steps: list[dict[str, Any]] = []

        if "mode_single" in live_refs and live_refs["mode_single"].get("checked") is False:
            planned_steps.append({
                "field": "mode_single",
                "action": "click",
                "ref": live_refs["mode_single"]["ref"],
                "value": "",
            })
        if "seed_domain" in live_refs:
            planned_steps.append({
                "field": "seed_domain",
                "action": live_refs["seed_domain"]["action"],
                "ref": live_refs["seed_domain"]["ref"],
                "value": seed_domain,
            })
        if "notes" in live_refs:
            note_val = _build_portal_notes(sub_id, claims_obj, cluster_id)
            if note_val:
                planned_steps.append({
                    "field": "notes",
                    "action": live_refs["notes"]["action"],
                    "ref": live_refs["notes"]["ref"],
                    "value": note_val,
                })
        if "category_claim" in live_refs:
            planned_steps.append({
                "field": "category_claim",
                "action": live_refs["category_claim"]["action"],
                "ref": live_refs["category_claim"]["ref"],
                "value": str(claims_obj.get("category_claim") or "judol"),
            })
        if "found_at" in live_refs:
            planned_steps.append({
                "field": "found_at",
                "action": live_refs["found_at"]["action"],
                "ref": live_refs["found_at"]["ref"],
                "value": str(claims_obj.get("found_at") or ""),
            })
        if "claims_file" in live_refs:
            if "claims_file_tab" in live_refs and live_refs["claims_file_tab"].get("checked") is False:
                planned_steps.append({
                    "field": "claims_file_tab",
                    "action": "click",
                    "ref": live_refs["claims_file_tab"]["ref"],
                    "value": "",
                })
            planned_steps.append({
                "field": "claims_file",
                "action": "upload",
                "ref": live_refs["claims_file"]["ref"],
                "value": str(claims_path.resolve()),
            })
        elif "claims_json_textarea" in live_refs:
            planned_steps.append({
                "field": "claims_json_textarea",
                "action": "fill",
                "ref": live_refs["claims_json_textarea"]["ref"],
                "value": claims_compact,
            })
        if "dossier_pdf" in live_refs:
            planned_steps.append({
                "field": "dossier_pdf",
                "action": "upload",
                "ref": live_refs["dossier_pdf"]["ref"],
                "value": str(pdf_path.resolve()),
            })
        elif "add_evidence_button" in live_refs and "claims_file" not in live_refs:
            warnings.append(
                "Portal shows expandable 'Tambah bukti' button without mapped file upload inputs yet; "
                "re-run 'r303 h303 orca-inspect' after expanding 'Tambah bukti' at 00:00 WIB to verify evidence attachments."
            )

        submit_step: dict[str, Any] = {
            "field": "submit_button",
            "action": "click",
            "ref": live_refs["submit_button"]["ref"],
            "label": str(live_refs["submit_button"].get("label") or ""),
            "value": "",
        }

        executed_actions: list[dict[str, Any]] = []
        uploaded_any_file = any(s["action"] == "upload" for s in planned_steps)
        try:
            for step in planned_steps:
                resp, used_ref = self._execute_step_with_stale_retry(
                    page_id,
                    step["field"],
                    step["action"],
                    step["ref"],
                    step["value"],
                    profile,
                )
                executed_actions.append({
                    "field": step["field"],
                    "action": step["action"],
                    "ref": used_ref,
                    "executed": True,
                    "response": resp,
                })

            # 4b. Pre-submit Playbook preview check: re-snapshot after file uploads to catch
            #     'Diabaikan' / 0-point missing-screenshot warnings (including StaticText in full snapshot),
            #     exact-duplicate already-saved notices, and refresh the active submit button ref
            #     ("Kirim submission baru" / "Kirim update ke-N dari 5").
            ignored_warning: dict[str, Any] | None = None
            submit_disabled_in_preview = False
            exact_duplicate_notice: str | None = None
            last_full_preview_snap = ""
            if uploaded_any_file:
                preview_snap = ""
                preview_refs: dict[str, dict[str, Any]] = {}
                max_preview_polls = self.max_preview_polls
                for poll_idx in range(max_preview_polls):
                    preview_snap = self.driver.snapshot_interactive(page_id)
                    preview_transient = detect_preview_transient_error(preview_snap)
                    if preview_transient is not None:
                        if preview_transient.get("transient_gateway_error"):
                            return _transient_gateway_result(preview_transient, clicked_submit=False)
                        return _recover_preview_transient_error(preview_transient)
                    exact_duplicate_notice = detect_exact_duplicate_saved(preview_snap)
                    if exact_duplicate_notice is not None:
                        break
                    snap_team_count = _extract_team_submission_count(preview_snap)
                    if snap_team_count is not None:
                        prev_submission_count = snap_team_count
                    preview_blocker = detect_portal_blocker(preview_snap)
                    if preview_blocker is not None:
                        return {
                            "ok": False,
                            "status": "human_action_required",
                            "dry_run": dry_run,
                            "clicked_submit": False,
                            "mode": mode,
                            "submission_id": sub_id,
                            "seed_domain": seed_domain,
                            "page_id": page_id,
                            "blocker": preview_blocker,
                            "warnings": warnings,
                        }
                    preview_cd = detect_portal_cooldown(preview_snap)
                    if preview_cd is not None:
                        rem_portal = (
                            float(preview_cd["remaining_sec"])
                            if preview_cd.get("remaining_sec") is not None
                            else float(eff_cooldown)
                        )
                        return {
                            "ok": False,
                            "status": "cooldown_wait",
                            "dry_run": dry_run,
                            "clicked_submit": False,
                            "mode": mode,
                            "submission_id": sub_id,
                            "seed_domain": seed_domain,
                            "page_id": page_id,
                            "remaining_sec": rem_portal,
                            "cooldown_sec": eff_cooldown,
                            "cooldown_source": "portal_banner",
                            "portal_cooldown": preview_cd,
                            "reason": preview_cd["reason"],
                            "warnings": warnings,
                        }
                    ignored_warning = detect_preview_ignored_items(preview_snap)
                    preview_refs = resolve_live_refs(profile, preview_snap)
                    checking_in_preview = bool(_PREVIEW_CHECKING_RE.search(preview_snap))
                    if "submit_button" in preview_refs:
                        submit_step["ref"] = preview_refs["submit_button"]["ref"]
                        submit_step["label"] = str(preview_refs["submit_button"].get("label") or submit_step["label"])
                        submit_disabled_in_preview = (
                            bool(preview_refs["submit_button"].get("disabled")) or checking_in_preview
                        )
                    else:
                        # Submit button may temporarily disappear during "Lagi mengecek claims.json..." transition;
                        # keep polling rather than breaking early.
                        submit_disabled_in_preview = True

                    if ignored_warning is not None:
                        break

                    if not submit_disabled_in_preview and not checking_in_preview:
                        # Inspect full accessibility snapshot too so non-interactive StaticText warnings
                        # (e.g. "Catatan: Halaman 7, 9 tidak memuat screenshot atau gambar ... dapat 0 poin"),
                        # exact-duplicate notices, and StaticText "Lagi mengecek claims.json..." states are caught!
                        full_still_checking = False
                        if hasattr(self.driver, "snapshot_full"):
                            try:
                                full_preview_snap = self.driver.snapshot_full(page_id)
                            except Exception:
                                full_preview_snap = ""
                            if full_preview_snap:
                                last_full_preview_snap = full_preview_snap
                                full_team_count = _extract_team_submission_count(full_preview_snap)
                                if full_team_count is not None:
                                    prev_submission_count = full_team_count
                                full_blocker = detect_portal_blocker(full_preview_snap)
                                if full_blocker is not None:
                                    return {
                                        "ok": False,
                                        "status": "human_action_required",
                                        "dry_run": dry_run,
                                        "clicked_submit": False,
                                        "mode": mode,
                                        "submission_id": sub_id,
                                        "seed_domain": seed_domain,
                                        "page_id": page_id,
                                        "blocker": full_blocker,
                                        "warnings": warnings,
                                    }
                                full_cd = detect_portal_cooldown(full_preview_snap)
                                if full_cd is not None:
                                    rem_portal = (
                                        float(full_cd["remaining_sec"])
                                        if full_cd.get("remaining_sec") is not None
                                        else float(eff_cooldown)
                                    )
                                    return {
                                        "ok": False,
                                        "status": "cooldown_wait",
                                        "dry_run": dry_run,
                                        "clicked_submit": False,
                                        "mode": mode,
                                        "submission_id": sub_id,
                                        "seed_domain": seed_domain,
                                        "page_id": page_id,
                                        "remaining_sec": rem_portal,
                                        "cooldown_sec": eff_cooldown,
                                        "cooldown_source": "portal_banner",
                                        "portal_cooldown": full_cd,
                                        "reason": full_cd["reason"],
                                        "warnings": warnings,
                                    }
                                full_preview_transient = detect_preview_transient_error(full_preview_snap)
                                if full_preview_transient is not None:
                                    if full_preview_transient.get("transient_gateway_error"):
                                        return _transient_gateway_result(full_preview_transient, clicked_submit=False)
                                    return _recover_preview_transient_error(full_preview_transient)
                                exact_duplicate_notice = detect_exact_duplicate_saved(full_preview_snap)
                                if exact_duplicate_notice is not None:
                                    break
                                ignored_warning = detect_preview_ignored_items(full_preview_snap)
                                if ignored_warning is not None:
                                    break
                                if _PREVIEW_CHECKING_RE.search(full_preview_snap):
                                    full_still_checking = True
                                    submit_disabled_in_preview = True
                        if not full_still_checking:
                            break
                    elif (
                        submit_disabled_in_preview
                        and not checking_in_preview
                        and hasattr(self.driver, "snapshot_full")
                        and "ganti claims" in preview_snap.lower()
                        and "ganti dossier" in preview_snap.lower()
                    ):
                        # Both files are uploaded and preview is not checking while Submit stays disabled;
                        # check full snapshot immediately so StaticText exact-duplicate notices reconcile fast.
                        try:
                            full_preview_snap = self.driver.snapshot_full(page_id)
                        except Exception:
                            full_preview_snap = ""
                        if full_preview_snap:
                            last_full_preview_snap = full_preview_snap
                            full_preview_transient = detect_preview_transient_error(full_preview_snap)
                            if full_preview_transient is not None:
                                if full_preview_transient.get("transient_gateway_error"):
                                    return _transient_gateway_result(full_preview_transient, clicked_submit=False)
                                return _recover_preview_transient_error(full_preview_transient)
                            exact_duplicate_notice = detect_exact_duplicate_saved(full_preview_snap)
                            if exact_duplicate_notice is not None:
                                break
                            full_cd = detect_portal_cooldown(full_preview_snap)
                            if full_cd is not None:
                                rem_portal = (
                                    float(full_cd["remaining_sec"])
                                    if full_cd.get("remaining_sec") is not None
                                    else min(60.0, float(eff_cooldown))
                                )
                                return {
                                    "ok": False,
                                    "status": "cooldown_wait",
                                    "dry_run": dry_run,
                                    "clicked_submit": False,
                                    "mode": mode,
                                    "submission_id": sub_id,
                                    "seed_domain": seed_domain,
                                    "page_id": page_id,
                                    "remaining_sec": rem_portal,
                                    "cooldown_sec": eff_cooldown,
                                    "cooldown_source": "portal_banner",
                                    "portal_cooldown": full_cd,
                                    "reason": full_cd["reason"],
                                    "warnings": warnings,
                                }
                            ignored_warning = detect_preview_ignored_items(full_preview_snap)
                            if ignored_warning is not None:
                                break

                    if poll_idx + 1 < max_preview_polls:
                        self._sleep(self.preview_poll_sec)

                # If polling timed out with submit still disabled, do one final full-snapshot check
                # so StaticText 'Diabaikan' / 0-point warnings and exact-duplicate notices are surfaced clearly.
                if (
                    ignored_warning is None
                    and exact_duplicate_notice is None
                    and submit_disabled_in_preview
                    and hasattr(self.driver, "snapshot_full")
                ):
                    try:
                        full_preview_snap = self.driver.snapshot_full(page_id)
                    except Exception:
                        full_preview_snap = ""
                    if full_preview_snap:
                        last_full_preview_snap = full_preview_snap
                        full_preview_transient = detect_preview_transient_error(full_preview_snap)
                        if full_preview_transient is not None:
                            if full_preview_transient.get("transient_gateway_error"):
                                return _transient_gateway_result(full_preview_transient, clicked_submit=False)
                            return _recover_preview_transient_error(full_preview_transient)
                        exact_duplicate_notice = detect_exact_duplicate_saved(full_preview_snap)
                        if exact_duplicate_notice is None:
                            full_cd = detect_portal_cooldown(full_preview_snap)
                            if full_cd is not None:
                                rem_portal = (
                                    float(full_cd["remaining_sec"])
                                    if full_cd.get("remaining_sec") is not None
                                    else min(60.0, float(eff_cooldown))
                                )
                                return {
                                    "ok": False,
                                    "status": "cooldown_wait",
                                    "dry_run": dry_run,
                                    "clicked_submit": False,
                                    "mode": mode,
                                    "submission_id": sub_id,
                                    "seed_domain": seed_domain,
                                    "page_id": page_id,
                                    "remaining_sec": rem_portal,
                                    "cooldown_sec": eff_cooldown,
                                    "cooldown_source": "portal_banner",
                                    "portal_cooldown": full_cd,
                                    "reason": full_cd["reason"],
                                    "warnings": warnings,
                                }
                            ignored_warning = detect_preview_ignored_items(full_preview_snap)

                if exact_duplicate_notice is not None:
                    if not dry_run:
                        return _reconcile_exact_duplicate_saved(exact_duplicate_notice)
                    warnings.append(
                        f"Portal preview indicates exact duplicate already saved (dry-run, queue untouched): {exact_duplicate_notice}"
                    )

                if ignored_warning is not None:
                    if not allow_ignored:
                        return {
                            "ok": False,
                            "status": "preview_has_ignored_items",
                            "dry_run": dry_run,
                            "clicked_submit": False,
                            "mode": mode,
                            "submission_id": sub_id,
                            "seed_domain": seed_domain,
                            "cluster_id": cluster_id,
                            "page_id": page_id,
                            "ignored_warning": ignored_warning,
                            "reason": f"Portal preview flagged Diabaikan / 0-point items (halted to protect score): {ignored_warning['summary']}",
                            "planned_actions": executed_actions,
                            "warnings": warnings,
                        }
                    warnings.append(f"Proceeding with --allow-ignored despite preview warning: {ignored_warning['summary']}")

            if dry_run:
                planned_trace = [
                    *executed_actions,
                    {
                        "field": "submit_button",
                        "action": "click",
                        "ref": submit_step["ref"],
                        "label": submit_step["label"],
                        "executed": False,
                        "skipped_dry_run": True,
                    },
                ]
                return {
                    "ok": True,
                    "status": "dry_run_ready",
                    "dry_run": True,
                    "clicked_submit": False,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "cluster_id": cluster_id,
                    "page_id": page_id,
                    "submit_button_label": submit_step["label"],
                    "planned_actions": planned_trace,
                    "warnings": warnings,
                }

            if submit_disabled_in_preview:
                if exact_duplicate_notice is None:
                    if last_full_preview_snap:
                        exact_duplicate_notice = detect_exact_duplicate_saved(last_full_preview_snap)
                    elif hasattr(self.driver, "snapshot_full"):
                        try:
                            final_full_snap = self.driver.snapshot_full(page_id)
                        except Exception:
                            final_full_snap = ""
                        if final_full_snap:
                            exact_duplicate_notice = detect_exact_duplicate_saved(final_full_snap)
                if exact_duplicate_notice is not None:
                    return _reconcile_exact_duplicate_saved(exact_duplicate_notice)
                return {
                    "ok": False,
                    "status": "form_locked",
                    "dry_run": False,
                    "clicked_submit": False,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "page_id": page_id,
                    "locked_fields": ["submit_button"],
                    "reason": (
                        "Submit button remained disabled after uploading claims.json and dossier.pdf; "
                        "check portal preview for rejected seed_domain or file errors."
                    ),
                    "warnings": warnings,
                }

            # 5. Real submit: click Submit -> confirm acceptance -> screenshot receipt -> update state -> atomic move to submitted/
            click_resp, submit_ref_used = self._execute_step_with_stale_retry(
                page_id,
                "submit_button",
                "click",
                submit_step["ref"],
                "",
                profile,
            )
            executed_actions.append({
                "field": "submit_button",
                "action": "click",
                "ref": submit_ref_used,
                "executed": True,
                "response": click_resp,
            })

            post_submit_confirmation = _detect_click_response_confirmation(click_resp)
            post_submit_snap = ""
            if post_submit_confirmation is None:
                for confirm_idx in range(self.post_submit_confirm_polls):
                    if confirm_idx > 0:
                        self._sleep(self.preview_poll_sec)
                    try:
                        post_submit_snap = self.driver.snapshot_interactive(page_id)
                    except Exception:
                        post_submit_snap = ""
                    post_submit_confirmation = detect_post_submit_confirmation(
                        post_submit_snap,
                        seed_domain=seed_domain,
                        prev_submission_count=prev_submission_count,
                        mode=mode,
                    )
                    if post_submit_confirmation is None and hasattr(self.driver, "snapshot_full"):
                        try:
                            full_post_snap = self.driver.snapshot_full(page_id)
                        except Exception:
                            full_post_snap = ""
                        if full_post_snap:
                            post_submit_confirmation = detect_post_submit_confirmation(
                                full_post_snap,
                                seed_domain=seed_domain,
                                prev_submission_count=prev_submission_count,
                                mode=mode,
                            )
                            if post_submit_confirmation is not None:
                                post_submit_snap = full_post_snap
                    if post_submit_confirmation is not None:
                        break

            # Strict post-submit confirmation gate: NEVER call move_to_submitted() or increment
            # submitted_count unless portal acceptance is strictly confirmed=True.
            if (
                post_submit_confirmation is None
                or post_submit_confirmation.get("retryable_error")
                or post_submit_confirmation.get("confirmed") is not True
            ):
                if post_submit_confirmation is None:
                    err_reason = (
                        f"Post-submit portal confirmation was not detected after "
                        f"{self.post_submit_confirm_polls} polls; bundle kept in queue for retry."
                    )
                    portal_err_payload: dict[str, Any] = {
                        "confirmed": False,
                        "retryable_error": True,
                        "source": "post_submit_timeout",
                        "signal": "confirmation_timeout",
                        "polls": self.post_submit_confirm_polls,
                        "reason": err_reason,
                    }
                else:
                    err_reason = str(
                        post_submit_confirmation.get("reason")
                        or post_submit_confirmation.get("matched_line")
                        or "Portal reported transient submission error; bundle kept in queue for retry."
                    )
                    portal_err_payload = post_submit_confirmation
                warnings.append(f"Transient portal submit error (bundle kept in queue): {err_reason}")
                return {
                    "ok": False,
                    "status": "transient_submit_error",
                    "retryable": True,
                    "dry_run": False,
                    "clicked_submit": True,
                    "confirmed": False,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "cluster_id": cluster_id,
                    "page_id": str(page_id),
                    "error": err_reason,
                    "reason": err_reason,
                    "portal_error": portal_err_payload,
                    "warnings": warnings,
                }

            raw_shot_path = ""
            try:
                raw_shot_path = self.driver.screenshot(page_id)
            except Exception as shot_exc:
                warnings.append(f"Receipt screenshot capture failed: {shot_exc}")

            local_receipt_shot = raw_shot_path
            if raw_shot_path and Path(raw_shot_path).is_file():
                ext = Path(raw_shot_path).suffix or ".png"
                copied_shot = bundle_path / f"receipt_screenshot{ext}"
                shutil.copy2(raw_shot_path, copied_shot)
                local_receipt_shot = str(copied_shot)

            portal_sub_id = _extract_portal_submission_id(click_resp) or _extract_portal_submission_id(post_submit_snap)
            ts_wib = now_wib_iso()
            now_ep = float(self._clock())
            portal_url = str(profile.get("portal_url") or "")

            receipt = {
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "cluster_id": cluster_id,
                "category_claim": str(claims_obj.get("category_claim") or ""),
                "mode": mode,
                "timestamp_wib": ts_wib,
                "submitted_at_wib": ts_wib,
                "page_id": str(page_id),
                "portal_url": portal_url,
                "portal_submission_id": portal_sub_id,
                "receipt_screenshot": local_receipt_shot,
                "v1_submitted": True,
                "confirmed": bool(post_submit_confirmation and post_submit_confirmation.get("confirmed")),
                "confirmation": post_submit_confirmation,
                "actions": [
                    {"field": a["field"], "action": a["action"], "ref": a["ref"]}
                    for a in executed_actions
                ],
            }
            submitted_dest = queue.move_to_submitted(bundle_path, receipt)
            if local_receipt_shot and Path(local_receipt_shot).parent == bundle_path:
                receipt["receipt_screenshot"] = str(submitted_dest / Path(local_receipt_shot).name)
                _atomic_write_json(submitted_dest / "receipt.json", receipt)

            # Update h303_autopilot_state.json atomically
            # Playbook p.10 & p.13: 5-minute cooldown starts after EVERY submission (both v1 and update).
            state.data["last_submit_at"] = ts_wib
            state.data["last_submit_epoch"] = now_ep

            if mode == "v1":
                state.data["submitted_count"] = int(state.data.get("submitted_count") or 0) + 1
                sub_doms = list(state.data.get("orca_submitted_domains") or [])
                if seed_domain and seed_domain not in sub_doms:
                    sub_doms.append(seed_domain)
                state.data["orca_submitted_domains"] = sub_doms
                sub_cls = list(state.data.get("orca_submitted_clusters") or [])
                if cluster_id and cluster_id not in sub_cls:
                    sub_cls.append(cluster_id)
                state.data["orca_submitted_clusters"] = sub_cls

                subs_map = state.data.setdefault("submissions", {})
                if sub_id in subs_map:
                    subs_map[sub_id]["v1_submitted"] = True
                    subs_map[sub_id]["v1_submitted_at_wib"] = ts_wib
                    subs_map[sub_id]["portal_submission_id"] = portal_sub_id
                    subs_map[sub_id]["submitted_bundle_dir"] = str(submitted_dest)
                else:
                    subs_map[sub_id] = {
                        "submission_id": sub_id,
                        "seed_domain": seed_domain,
                        "cluster_id": cluster_id,
                        "cluster_domains": [seed_domain],
                        "out_dir": str(item.get("source_dir") or submitted_dest),
                        "submitted_bundle_dir": str(submitted_dest),
                        "found_at": str(claims_obj.get("found_at") or ""),
                        "created_at_wib": ts_wib,
                        "v1_submitted": True,
                        "v1_submitted_at_wib": ts_wib,
                        "portal_submission_id": portal_sub_id,
                        "free_updates_used": 0,
                        "max_free_updates": MAX_FREE_UPDATES_PER_SUBMISSION,
                    }
                # Unlock Submit-v1-First ledger in original source_dir if present
                src_dir_str = str(item.get("source_dir") or "")
                if src_dir_str and Path(src_dir_str).is_dir():
                    tracker = AbuseTracker(Path(src_dir_str) / "abuse_ledger.json")
                    tracker.mark_v1_submitted(
                        seed_domain=seed_domain,
                        submission_id=sub_id,
                        submitted_at_wib=ts_wib,
                    )
            else:
                upd_count = self._submitted_updates_for_id(queue, state, sub_id, seed_domain=seed_domain)
                upd_map = state.data.setdefault("orca_updates_submitted", {})
                upd_map[sub_id] = upd_count
                if seed_domain:
                    upd_seed_map = state.data.setdefault("orca_updates_by_seed", {})
                    upd_seed_map[seed_domain] = upd_count
                if sub_id in state.data.get("submissions", {}):
                    state.data["submissions"][sub_id]["orca_updates_submitted"] = upd_count
                    state.data["submissions"][sub_id]["last_update_submitted_at_wib"] = ts_wib
                state.data["last_update_submit_at"] = ts_wib

            state.save()

            return {
                "ok": True,
                "status": "submitted",
                "dry_run": False,
                "clicked_submit": True,
                "confirmed": bool(post_submit_confirmation and post_submit_confirmation.get("confirmed")),
                "confirmation": post_submit_confirmation,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "cluster_id": cluster_id,
                "page_id": str(page_id),
                "submitted_path": str(submitted_dest),
                "receipt_path": str(submitted_dest / "receipt.json"),
                "receipt": receipt,
                "submitted_count": int(state.data.get("submitted_count") or 0),
                "warnings": warnings,
            }

        except Exception as exc:
            if isinstance(exc, OrcaBrowserError) and exc.is_click_occluded:
                err_reason = str(exc).replace("\u2014", "-")
                warnings.append(
                    f"Transient click occlusion error after scroll recovery (bundle kept in queue): {err_reason}"
                )
                return {
                    "ok": False,
                    "status": "transient_submit_error",
                    "retryable": True,
                    "dry_run": dry_run,
                    "clicked_submit": False,
                    "confirmed": False,
                    "mode": mode,
                    "submission_id": sub_id,
                    "seed_domain": seed_domain,
                    "cluster_id": cluster_id,
                    "page_id": str(page_id),
                    "error": err_reason,
                    "reason": err_reason,
                    "portal_error": {
                        "occluded_click": True,
                        "retryable_error": True,
                        "source": "click_occlusion",
                        "signal": "element_covered_by_overlay",
                        "reason": err_reason,
                    },
                    "warnings": warnings,
                }
            err_shot = ""
            try:
                err_shot = self.driver.screenshot(page_id)
            except Exception:
                pass
            if err_shot and Path(err_shot).is_file():
                ext = Path(err_shot).suffix or ".png"
                try:
                    shutil.copy2(err_shot, bundle_path / f"error_screenshot{ext}")
                    err_shot = str(bundle_path / f"error_screenshot{ext}")
                except Exception:
                    pass
            err_payload = {
                "error_code": "BROWSER_SUBMIT_ERROR",
                "error_message": str(exc),
                "failed_at_wib": now_wib_iso(),
                "page_id": str(page_id),
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "screenshot": err_shot,
                "actions_completed": [
                    {"field": a["field"], "action": a["action"], "ref": a["ref"]}
                    for a in executed_actions
                ],
            }
            failed_dest = str(bundle_path)
            if not dry_run and bundle_path.is_dir():
                moved = queue.move_to_failed(bundle_path, err_payload)
                if err_shot and Path(err_shot).parent == bundle_path:
                    err_payload["screenshot"] = str(moved / Path(err_shot).name)
                    _atomic_write_json(moved / "error.json", err_payload)
                failed_dest = str(moved)
            return {
                "ok": False,
                "status": "submit_error",
                "dry_run": dry_run,
                "mode": mode,
                "submission_id": sub_id,
                "seed_domain": seed_domain,
                "error": str(exc),
                "screenshot": err_payload["screenshot"],
                "failed_path": failed_dest,
                "warnings": warnings,
            }

    def run_daemon(
        self,
        page_id: str,
        outbox_root: Path | str = DEFAULT_OUTBOX_ROOT,
        profile_path: Path | str = DEFAULT_SUBMIT_PROFILE_PATH,
        state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
        *,
        interval_sec: int = DEFAULT_COOLDOWN_SEC,
        max_submissions: int | None = None,
        dry_run: bool = False,
        check_live_http: bool = True,
        allow_ignored: bool = False,
        max_cycles: int = 0,
        poll_sec: float = 5.0,
        max_transient_retries_per_bundle: int = 2,
        on_cycle: Callable[[int, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Continuously watch outbox pending/ & updates/ and submit 1 validated bundle per cooldown."""
        eff_interval = max(MIN_COOLDOWN_SEC, int(interval_sec))
        eff_max_subs = max(0, int(max_submissions if max_submissions is not None else self.max_submissions))
        eff_max_transient = max(1, int(max_transient_retries_per_bundle))
        cycles = 0
        submitted_v1 = 0
        submitted_updates = 0
        history: list[dict[str, Any]] = []
        transient_streak: dict[str, int] = {}
        stopped_reason = "completed"

        try:
            while True:
                if max_cycles > 0 and cycles >= max_cycles:
                    stopped_reason = "max_cycles_reached"
                    break

                state = AutopilotState(state_path, clock_fn=self._clock)
                current_v1_count = int(state.data.get("submitted_count") or 0)
                queue = OutboxQueue(outbox_root)
                next_q = queue.next_item(prefer_updates=True)
                if (
                    next_q is not None
                    and next_q.get("mode", "v1") == "v1"
                    and eff_max_subs > 0
                    and current_v1_count >= eff_max_subs
                ):
                    stopped_reason = f"max_submissions_reached:{current_v1_count}/{eff_max_subs}"
                    break

                cycles += 1
                try:
                    res = self.submit_next(
                        page_id,
                        outbox_root=outbox_root,
                        profile_path=profile_path,
                        state_path=state_path,
                        dry_run=dry_run,
                        check_live_http=check_live_http,
                        cooldown_sec=eff_interval,
                        max_submissions=eff_max_subs,
                        allow_ignored=allow_ignored,
                    )
                except (OrcaBrowserError, subprocess.TimeoutExpired) as exc:
                    err_code = str(getattr(exc, "code", "") or "").upper()
                    err_msg = str(exc)
                    if err_code in ("CAPTCHA", "AUTH_LOGIN_REQUIRED") or detect_portal_blocker(err_msg) is not None:
                        res = {
                            "ok": False,
                            "status": "human_action_required",
                            "dry_run": dry_run,
                            "page_id": str(page_id),
                            "blocker": {
                                "blocked": True,
                                "blocker_type": err_code or "CAPTCHA",
                                "reason": err_msg,
                                "action_required": "Resolve portal blocker manually in the Orca Browser tab, then re-run.",
                            },
                            "reason": err_msg,
                        }
                    else:
                        logger.warning(
                            "Transient Orca browser/navigation error on daemon cycle %d: %s",
                            cycles,
                            err_msg,
                        )
                        res = {
                            "ok": False,
                            "status": "transient_submit_error",
                            "retryable": True,
                            "dry_run": dry_run,
                            "page_id": str(page_id),
                            "error": err_msg,
                            "reason": f"Transient browser/navigation error: {err_msg}",
                        }
                history.append(res)
                st = res.get("status")
                bundle_key = str(next_q.get("path") or "") if next_q else ""

                if st == "transient_submit_error":
                    portal_err = res.get("portal_error") if isinstance(res.get("portal_error"), dict) else {}
                    is_gateway_outage = bool(portal_err.get("transient_gateway_error"))
                    if not dry_run and bundle_key and not is_gateway_outage:
                        attempts = transient_streak.get(bundle_key, 0) + 1
                        transient_streak[bundle_key] = attempts
                        if attempts >= eff_max_transient:
                            diag_snap = ""
                            try:
                                if hasattr(self.driver, "snapshot_full"):
                                    diag_snap = str(self.driver.snapshot_full(page_id) or "")
                                else:
                                    diag_snap = str(self.driver.snapshot_interactive(page_id) or "")
                            except Exception as snap_exc:
                                diag_snap = f"<snapshot_error: {snap_exc}>"
                            diag_clean = diag_snap.replace("\u2014", "-")[:4000]
                            err_reason = str(res.get("reason") or res.get("error") or "Repeated transient_submit_error")
                            logger.error(
                                "Jam guard triggered for %s (%s) after %d consecutive transient_submit_error hits; "
                                "moving bundle to failed/ and advancing. reason=%s",
                                next_q.get("queue_name") or bundle_key,
                                next_q.get("seed_domain") or "",
                                attempts,
                                err_reason,
                            )
                            bundle_dir = Path(bundle_key)
                            moved_dest = bundle_key
                            if bundle_dir.is_dir():
                                err_payload = {
                                    "error_code": "TRANSIENT_SUBMIT_RETRY_EXHAUSTED",
                                    "error_message": err_reason.replace("\u2014", "-"),
                                    "attempts": attempts,
                                    "failed_at_wib": now_wib_iso(),
                                    "page_id": str(page_id),
                                    "mode": str(next_q.get("mode") or "v1"),
                                    "submission_id": str(next_q.get("submission_id") or ""),
                                    "seed_domain": str(next_q.get("seed_domain") or ""),
                                    "portal_error": portal_err,
                                    "diagnostic_snapshot": diag_clean,
                                }
                                moved_dest = str(queue.move_to_failed(bundle_dir, err_payload))
                            res["moved_to_failed"] = moved_dest
                            res["jam_guard_triggered"] = True
                            res["transient_attempts"] = attempts
                            transient_streak.pop(bundle_key, None)
                elif st != "cooldown_wait":
                    transient_streak.clear()

                if on_cycle is not None:
                    on_cycle(cycles, res)

                if st == "submitted":
                    if res.get("mode") == "update":
                        submitted_updates += 1
                    else:
                        submitted_v1 += 1
                elif st == "human_action_required":
                    stopped_reason = "human_action_required"
                    break
                elif st == "profile_mismatch":
                    stopped_reason = "profile_mismatch"
                    break
                elif st == "form_locked":
                    stopped_reason = "form_locked"
                    break
                elif st == "preview_has_ignored_items":
                    stopped_reason = "preview_has_ignored_items"
                    break
                elif st == "dry_run_ready":
                    stopped_reason = "dry_run_preview_complete"
                    break
                elif st == "cooldown_wait":
                    if max_cycles > 0 and cycles >= max_cycles:
                        stopped_reason = "max_cycles_reached"
                        break
                    wait_s = max(0.1, min(float(res.get("remaining_sec") or poll_sec), float(eff_interval)))
                    logger.info(
                        "Cooldown wait on daemon cycle %d (source=%s): sleeping %.1fs (%s)",
                        cycles,
                        res.get("cooldown_source") or "cooldown",
                        wait_s,
                        res.get("reason") or "",
                    )
                    self._sleep(wait_s)
                elif st == "transient_submit_error":
                    if max_cycles > 0 and cycles >= max_cycles:
                        stopped_reason = "max_cycles_reached"
                        break
                    if res.get("jam_guard_triggered"):
                        continue
                    self._sleep(max(0.1, float(poll_sec)))
                elif st == "queue_empty":
                    if max_cycles > 0 and cycles >= max_cycles:
                        stopped_reason = "max_cycles_reached"
                        break
                    self._sleep(max(0.1, float(poll_sec)))
        except KeyboardInterrupt:
            stopped_reason = "keyboard_interrupt"

        return {
            "ok": stopped_reason not in (
                "human_action_required",
                "profile_mismatch",
                "form_locked",
                "preview_has_ignored_items",
            ),
            "stopped_reason": stopped_reason,
            "cycles_run": cycles,
            "submitted_v1": submitted_v1,
            "submitted_updates": submitted_updates,
            "dry_run": dry_run,
            "history": history,
        }


def submit_next(
    page_id: str,
    outbox_root: Path | str = DEFAULT_OUTBOX_ROOT,
    profile_path: Path | str = DEFAULT_SUBMIT_PROFILE_PATH,
    state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
    *,
    driver: OrcaBrowserDriver | None = None,
    dry_run: bool = False,
    check_live_http: bool = True,
    cooldown_sec: int = DEFAULT_COOLDOWN_SEC,
    max_submissions: int = MAX_FULL_WEIGHT_SUBMISSIONS,
    allow_ignored: bool = False,
    max_preview_polls: int = DEFAULT_MAX_PREVIEW_POLLS,
    preview_poll_sec: float = DEFAULT_PREVIEW_POLL_SEC,
    post_submit_confirm_polls: int = DEFAULT_POST_SUBMIT_CONFIRM_POLLS,
    clock_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    live_check_fn: Callable[[str], tuple[bool, str]] | None = None,
    submit_time: datetime | None = None,
) -> dict[str, Any]:
    """Convenience wrapper around OrcaQueueSubmitter.submit_next()."""
    submitter = OrcaQueueSubmitter(
        driver or OrcaBrowserDriver(),
        clock_fn=clock_fn,
        sleep_fn=sleep_fn,
        live_check_fn=live_check_fn,
        cooldown_sec=cooldown_sec,
        max_submissions=max_submissions,
        max_preview_polls=max_preview_polls,
        preview_poll_sec=preview_poll_sec,
        post_submit_confirm_polls=post_submit_confirm_polls,
    )
    return submitter.submit_next(
        page_id,
        outbox_root=outbox_root,
        profile_path=profile_path,
        state_path=state_path,
        dry_run=dry_run,
        check_live_http=check_live_http,
        cooldown_sec=cooldown_sec,
        max_submissions=max_submissions,
        allow_ignored=allow_ignored,
        submit_time=submit_time,
    )


def run_daemon(
    page_id: str,
    outbox_root: Path | str = DEFAULT_OUTBOX_ROOT,
    profile_path: Path | str = DEFAULT_SUBMIT_PROFILE_PATH,
    state_path: Path | str = DEFAULT_AUTOPILOT_STATE_PATH,
    *,
    driver: OrcaBrowserDriver | None = None,
    interval_sec: int = DEFAULT_COOLDOWN_SEC,
    max_submissions: int = MAX_FULL_WEIGHT_SUBMISSIONS,
    dry_run: bool = False,
    check_live_http: bool = True,
    allow_ignored: bool = False,
    max_cycles: int = 0,
    poll_sec: float = 5.0,
    max_preview_polls: int = DEFAULT_MAX_PREVIEW_POLLS,
    preview_poll_sec: float = DEFAULT_PREVIEW_POLL_SEC,
    post_submit_confirm_polls: int = DEFAULT_POST_SUBMIT_CONFIRM_POLLS,
    clock_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    live_check_fn: Callable[[str], tuple[bool, str]] | None = None,
    on_cycle: Callable[[int, dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Convenience wrapper around OrcaQueueSubmitter.run_daemon()."""
    submitter = OrcaQueueSubmitter(
        driver or OrcaBrowserDriver(),
        clock_fn=clock_fn,
        sleep_fn=sleep_fn,
        live_check_fn=live_check_fn,
        cooldown_sec=interval_sec,
        max_submissions=max_submissions,
        max_preview_polls=max_preview_polls,
        preview_poll_sec=preview_poll_sec,
        post_submit_confirm_polls=post_submit_confirm_polls,
    )
    return submitter.run_daemon(
        page_id,
        outbox_root=outbox_root,
        profile_path=profile_path,
        state_path=state_path,
        interval_sec=interval_sec,
        max_submissions=max_submissions,
        dry_run=dry_run,
        check_live_http=check_live_http,
        allow_ignored=allow_ignored,
        max_cycles=max_cycles,
        poll_sec=poll_sec,
        on_cycle=on_cycle,
    )
