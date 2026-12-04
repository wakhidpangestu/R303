"""Orca Embedded Browser Sequential Auto-Submitter & Folder Outbox Queue for Hackathon 303.

Safety & Compliance Rules:
- 100% passive OSINT submission automation only. Zero cyber attacks, zero exploitation,
  zero DDoS, zero CAPTCHA/Turnstile/anti-bot bypass.
- Hard CAPTCHA & Auth Guard: inspects live interactive snapshots before every fill/click;
  immediately aborts cleanly with human-action-needed status on any CAPTCHA, Turnstile,
  reCAPTCHA, hCaptcha, Cloudflare challenge, or unauthenticated login screen.
- Strict Anti-DQ Pre-Submit Gate: enforces Lampiran C validation, live HTTP 200 OK non-parked
  check via r303.ssrf, found_at <= 24h freshness, ai_used Netra DeepSeek Uncensored, 310s
  cooldown between new v1 submissions, duplicate domain/cluster guard, and <= 5 Free Updates
  per submission_id.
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

DEFAULT_COOLDOWN_SEC = 310
MAX_FULL_WEIGHT_SUBMISSIONS = 60
MAX_FREE_UPDATES_PER_SUBMISSION = MAX_FREE_UPDATES
MAX_FOUND_AT_AGE_HOURS = 24

OUTBOX_BUCKETS: tuple[str, ...] = ("pending", "submitted", "updates", "failed")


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
            blocked, reason = detect_block_or_parked(body, str(resp.url))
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
        entries = [p for p in bdir.iterdir() if p.is_dir() and not p.name.startswith(".")]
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

    def count_submitted_updates(self, submission_id: str) -> int:
        if not submission_id:
            return 0
        count = 0
        for p in self._iter_bucket_dirs("submitted"):
            entry = self._read_entry(p, "submitted")
            if entry["submission_id"] == submission_id and entry["mode"] == "update":
                count += 1
        return count

    def count_queued_updates(self, submission_id: str) -> int:
        if not submission_id:
            return 0
        count = 0
        for p in self._iter_bucket_dirs("updates"):
            entry = self._read_entry(p, "updates")
            if entry["submission_id"] == submission_id:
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
            used_updates = self.count_submitted_updates(sub_id) + self.count_queued_updates(sub_id)
            if used_updates >= MAX_FREE_UPDATES_PER_SUBMISSION:
                raise UpdateCapExceededError(
                    f"Free update cap reached for {sub_id}: {used_updates}/{MAX_FREE_UPDATES_PER_SUBMISSION}"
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

    def move_to_submitted(self, bundle_path: Path | str, receipt: dict[str, Any]) -> Path:
        self.ensure_dirs()
        src = Path(bundle_path)
        _atomic_write_json(src / "receipt.json", receipt)
        mode = str(receipt.get("mode") or "v1").lower()
        suffix = "_upd" if mode == "update" else ""
        dest = self._unique_dest_dir(self.submitted_dir, src.name, suffix=suffix)
        os.replace(src, dest)
        return dest

    def move_to_failed(self, bundle_path: Path | str, error_payload: dict[str, Any]) -> Path:
        self.ensure_dirs()
        src = Path(bundle_path)
        _atomic_write_json(src / "error.json", error_payload)
        dest = self._unique_dest_dir(self.failed_dir, src.name)
        os.replace(src, dest)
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
        if self._runner is not None:
            rc, stdout, stderr = self._runner(cmd)
        else:
            rc, stdout, stderr = _default_subprocess_runner(cmd, timeout_sec=self.timeout_sec)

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

    def tab_list(self) -> list[dict[str, Any]]:
        data = self._run(["tab", "list", "--json"], expect_json=True)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("tabs", "pages", "items", "data"):
                if isinstance(data.get(key), list):
                    return data[key]
        return []

    def tab_create(self, url: str) -> dict[str, Any]:
        data = self._run(["tab", "create", "--url", str(url), "--json"], expect_json=True)
        return data if isinstance(data, dict) else {"result": data}

    def goto(self, page_id: str, url: str) -> dict[str, Any]:
        data = self._run(["goto", "--page", str(page_id), "--url", str(url), "--json"], expect_json=True)
        return data if isinstance(data, dict) else {"result": data}

    def snapshot_interactive(self, page_id: str) -> str:
        out = self._run(["snapshot", "--page", str(page_id), "--interactive"], expect_json=False)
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

_PASSWORD_FIELD_RE = re.compile(r"\b(?:password|kata\s+sandi|passcode)\b", re.IGNORECASE)
_LOGIN_BUTTON_RE = re.compile(r"\b(?:sign\s*in|log\s*in|login|masuk)\b", re.IGNORECASE)
_SUBMISSION_FIELD_HINT_RE = re.compile(
    r"\b(?:seed_domain|seed\s+domain|dossier|claims\.json|category_claim|kategori|found_at|waktu\s+temuan)\b",
    re.IGNORECASE,
)


def detect_portal_blocker(snapshot_text: str) -> dict[str, Any] | None:
    """Detect CAPTCHA/Turnstile/anti-bot challenges or unauthenticated login forms.

    Returns a structured blocker dict when human action is required, or None if clear.
    Never attempts to solve, wait out, or bypass any challenge.
    """
    if not snapshot_text:
        return None

    lines = [ln.strip() for ln in snapshot_text.splitlines() if ln.strip()]
    for ln in lines:
        for pat, reason in _CAPTCHA_PATTERNS:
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
_REF_BRACKET_RE = re.compile(r"\[(?:ref=)?@?(e\d+)\]")
_REF_LEADING_RE = re.compile(r"^(?:[-*]\s*)?@?(e\d+)\b[:\s]")
_QUOTED_RE = re.compile(r'"([^"]+)"|\'([^\']+)\'')

_KNOWN_ROLES = (
    "textbox",
    "textarea",
    "combobox",
    "listbox",
    "select",
    "button",
    "file",
    "checkbox",
    "radio",
    "link",
    "input",
    "searchbox",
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

        elements.append({
            "ref": ref,
            "role": role,
            "label": label,
            "raw_line": line,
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
        name="seed_domain",
        keywords=("seed_domain", "seed domain", "domain", "url"),
        preferred_roles=("textbox", "input", "searchbox", "textarea"),
        disallowed_roles=("button", "file", "link"),
        default_action="fill",
    ),
    _FieldSpec(
        name="category_claim",
        keywords=("category_claim", "category", "kategori"),
        preferred_roles=("combobox", "select", "listbox", "textbox", "input"),
        disallowed_roles=("button", "file", "link"),
        default_action="select",
    ),
    _FieldSpec(
        name="found_at",
        keywords=("found_at", "found at", "waktu temuan", "timestamp"),
        preferred_roles=("textbox", "input", "textarea"),
        disallowed_roles=("button", "file", "link"),
        default_action="fill",
    ),
    _FieldSpec(
        name="claims_file",
        keywords=("claims.json", "claims_file", "claims file", "file claims", "claims", "json"),
        preferred_roles=("file", "button", "input"),
        disallowed_roles=("textbox", "textarea", "combobox", "select", "link"),
        default_action="upload",
    ),
    _FieldSpec(
        name="claims_json_textarea",
        keywords=("claims_json", "claims json", "claims", "json"),
        preferred_roles=("textarea", "textbox", "input"),
        disallowed_roles=("button", "file", "link"),
        default_action="fill",
    ),
    _FieldSpec(
        name="dossier_pdf",
        keywords=("dossier_pdf", "dossier.pdf", "dossier", "pdf", "bukti", "file"),
        preferred_roles=("file", "button", "input"),
        disallowed_roles=("combobox", "select", "link"),
        default_action="upload",
    ),
    _FieldSpec(
        name="submit_button",
        keywords=("submit", "kirim", "unggah", "upload"),
        preferred_roles=("button",),
        disallowed_roles=("file", "textbox", "textarea", "combobox", "select"),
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

    # Extra disambiguation: a button with "upload" and "dossier" belongs to dossier_pdf, not submit_button
    if spec.name == "submit_button" and ("dossier" in hay or "pdf" in hay or "claims" in hay) and "submit" not in hay and "kirim" not in hay:
        return 0
    if spec.name == "claims_file":
        is_file_like = role == "file" or "file" in hay or "upload" in hay or "unggah" in hay or ".json" in hay
        if not is_file_like:
            return 0
    if spec.name == "dossier_pdf":
        is_file_or_pdf = role == "file" or "pdf" in hay or "dossier" in hay or "bukti" in hay
        if not is_file_or_pdf:
            return 0

    return best_kw_score + role_bonus


def _infer_action_for_field(field_name: str, role: str, default_action: str) -> str:
    r = (role or "").lower()
    if field_name == "category_claim":
        return "select" if r in ("combobox", "select", "listbox") else "fill"
    if field_name in ("claims_file", "dossier_pdf"):
        return "upload"
    if field_name == "submit_button":
        return "click"
    return default_action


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
            mapped[spec.name] = {
                "ref": best_el["ref"],
                "role": best_el["role"],
                "label": best_el["label"],
                "keywords": list(spec.keywords),
                "action": _infer_action_for_field(spec.name, best_el["role"], spec.default_action),
            }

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
    profile = {
        "version": 1,
        "inspected_at_wib": now_wib_iso(),
        "page_id": str(page_id),
        "portal_url": str(portal_url),
        "elements_count": len(elements),
        "fields": fields,
        "raw_elements": elements,
    }
    saved_path = _atomic_write_json(Path(profile_path), profile)
    return {
        "ok": True,
        "blocked": False,
        "page_id": str(page_id),
        "portal_url": str(portal_url),
        "profile_path": str(saved_path),
        "elements_count": len(elements),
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

        # 1. Exact label + compatible role match (handles dynamic re-numbering cleanly!)
        if target_label:
            for el in live_elements:
                if el["ref"] in used_refs:
                    continue
                if el["label"].strip().lower() == target_label:
                    if not target_role or target_role == "unknown" or el["role"] == target_role:
                        matched = el
                        break

        # 2. Substring / keyword match via field spec
        if matched is None and spec is not None:
            best_sc = 0
            for el in live_elements:
                if el["ref"] in used_refs:
                    continue
                sc = _score_element_for_field(el, spec, custom_keywords=custom_kws or None)
                if target_label and target_label in el["label"].strip().lower():
                    sc += 50
                if sc > best_sc:
                    best_sc = sc
                    matched = el

        # 3. Fallback to saved ref only if still present in live snapshot with compatible role
        if matched is None and saved_ref and saved_ref in by_ref and saved_ref not in used_refs:
            cand = by_ref[saved_ref]
            if not target_role or target_role == "unknown" or cand["role"] == target_role:
                matched = cand

        if matched is not None:
            used_refs.add(matched["ref"])
            default_action = str(cfg.get("action") or (spec.default_action if spec else "fill"))
            resolved[field_name] = {
                "ref": matched["ref"],
                "role": matched["role"],
                "label": matched["label"],
                "action": _infer_action_for_field(field_name, matched["role"], default_action),
            }

    return resolved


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
    ) -> None:
        self.driver = driver
        self._clock = clock_fn or time.time
        self._sleep = sleep_fn or time.sleep
        self._live_check = live_check_fn or check_seed_domain_live
        self.cooldown_sec = max(1, int(cooldown_sec))
        self.max_submissions = max(1, int(max_submissions))

    def _cooldown_remaining(self, state: AutopilotState, eff_cooldown: int) -> float:
        last_ep = state.data.get("last_submit_epoch")
        if last_ep is None:
            return 0.0
        now_ep = float(self._clock())
        elapsed = max(0.0, now_ep - float(last_ep))
        rem = float(eff_cooldown) - elapsed
        return round(rem, 2) if rem > 0.0 else 0.0

    def _submitted_updates_for_id(self, queue: OutboxQueue, state: AutopilotState, sub_id: str) -> int:
        from_disk = queue.count_submitted_updates(sub_id)
        by_sub = state.data.get("orca_updates_submitted") or {}
        from_state = int(by_sub.get(sub_id) or 0) if isinstance(by_sub, dict) else 0
        return max(from_disk, from_state)

    def _execute_step_with_stale_retry(
        self,
        page_id: str,
        field_name: str,
        action: str,
        ref: str,
        value: str,
        profile: dict[str, Any],
    ) -> tuple[dict[str, Any], str]:
        """Run one browser action; on browser_stale_ref re-snapshot, re-guard, re-resolve once."""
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

        try:
            return _invoke(ref), ref
        except OrcaBrowserError as exc:
            if not exc.is_stale_ref:
                raise
            fresh_snap = self.driver.snapshot_interactive(page_id)
            blocker = detect_portal_blocker(fresh_snap)
            if blocker is not None:
                raise OrcaBrowserError(
                    f"Portal blocker appeared during stale-ref retry: {blocker['reason']}",
                    code=blocker["blocker_type"],
                ) from exc
            refreshed = resolve_live_refs(profile, fresh_snap)
            new_cfg = refreshed.get(field_name)
            if not new_cfg or not new_cfg.get("ref"):
                raise
            new_ref = str(new_cfg["ref"])
            return _invoke(new_ref), new_ref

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
        eff_cooldown = int(cooldown_sec if cooldown_sec is not None else self.cooldown_sec)
        eff_max_subs = int(max_submissions if max_submissions is not None else self.max_submissions)
        warnings: list[str] = []

        # 1. Cooldown, Free-Update cap, 60-submission cap & duplicate-cluster guard
        if mode == "update":
            used_updates = self._submitted_updates_for_id(queue, state, sub_id)
            if used_updates >= MAX_FREE_UPDATES_PER_SUBMISSION:
                err_payload = {
                    "error_code": "FREE_UPDATE_CAP_REACHED",
                    "error_message": f"Free update limit reached for {sub_id} ({used_updates}/{MAX_FREE_UPDATES_PER_SUBMISSION})",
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
        else:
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
                    "reason": f"Cooldown active: wait {rem:.1f}s before next new v1 submission",
                }

            submitted_count = int(state.data.get("submitted_count") or 0)
            if submitted_count >= eff_max_subs:
                warnings.append(
                    f"SUBMISSION_CAP_WARNING: submitted_count={submitted_count} >= {eff_max_subs}; "
                    "submissions beyond 60 drop multiplier / exceed configured cap."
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

        # 4. Live Orca Browser snapshot + Hard CAPTCHA/Auth Guard + fresh @eN ref resolution
        snapshot_text = self.driver.snapshot_interactive(page_id)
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

        profile_p = Path(profile_path)
        profile = _read_json_file(profile_p) if profile_p.is_file() else {}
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

        # Build deterministic action plan
        claims_compact = json.dumps(claims_obj, ensure_ascii=False, separators=(",", ":"))
        planned_steps: list[dict[str, Any]] = []

        if "seed_domain" in live_refs:
            planned_steps.append({
                "field": "seed_domain",
                "action": live_refs["seed_domain"]["action"],
                "ref": live_refs["seed_domain"]["ref"],
                "value": seed_domain,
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

        submit_step = {
            "field": "submit_button",
            "action": "click",
            "ref": live_refs["submit_button"]["ref"],
            "value": "",
        }

        executed_actions: list[dict[str, Any]] = []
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

            if dry_run:
                planned_trace = [
                    *executed_actions,
                    {
                        "field": "submit_button",
                        "action": "click",
                        "ref": submit_step["ref"],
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
                    "planned_actions": planned_trace,
                    "warnings": warnings,
                }

            # 5. Real submit: click Submit -> screenshot receipt -> update state -> atomic move to submitted/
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

            portal_sub_id = _extract_portal_submission_id(click_resp)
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
            if mode == "v1":
                state.data["last_submit_at"] = ts_wib
                state.data["last_submit_epoch"] = now_ep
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
                upd_map = state.data.setdefault("orca_updates_submitted", {})
                upd_map[sub_id] = self._submitted_updates_for_id(queue, state, sub_id)
                if sub_id in state.data.get("submissions", {}):
                    state.data["submissions"][sub_id]["orca_updates_submitted"] = upd_map[sub_id]
                    state.data["submissions"][sub_id]["last_update_submitted_at_wib"] = ts_wib
                state.data["last_update_submit_at"] = ts_wib

            state.save()

            return {
                "ok": True,
                "status": "submitted",
                "dry_run": False,
                "clicked_submit": True,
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
        max_submissions: int = MAX_FULL_WEIGHT_SUBMISSIONS,
        dry_run: bool = False,
        check_live_http: bool = True,
        max_cycles: int = 0,
        poll_sec: float = 5.0,
        on_cycle: Callable[[int, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Continuously watch outbox pending/ & updates/ and submit 1 validated bundle per cooldown."""
        cycles = 0
        submitted_v1 = 0
        submitted_updates = 0
        history: list[dict[str, Any]] = []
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
                    and max_submissions > 0
                    and current_v1_count >= max_submissions
                ):
                    stopped_reason = f"max_submissions_reached:{current_v1_count}/{max_submissions}"
                    break

                cycles += 1
                res = self.submit_next(
                    page_id,
                    outbox_root=outbox_root,
                    profile_path=profile_path,
                    state_path=state_path,
                    dry_run=dry_run,
                    check_live_http=check_live_http,
                    cooldown_sec=interval_sec,
                    max_submissions=max_submissions,
                )
                history.append(res)
                if on_cycle is not None:
                    on_cycle(cycles, res)

                st = res.get("status")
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
                elif st == "dry_run_ready":
                    stopped_reason = "dry_run_preview_complete"
                    break
                elif st == "cooldown_wait":
                    if max_cycles > 0 and cycles >= max_cycles:
                        stopped_reason = "max_cycles_reached"
                        break
                    wait_s = min(float(res.get("remaining_sec") or poll_sec), float(interval_sec))
                    self._sleep(max(0.1, wait_s))
                elif st == "queue_empty":
                    if max_cycles > 0 and cycles >= max_cycles:
                        stopped_reason = "max_cycles_reached"
                        break
                    self._sleep(max(0.1, float(poll_sec)))
        except KeyboardInterrupt:
            stopped_reason = "keyboard_interrupt"

        return {
            "ok": stopped_reason not in ("human_action_required", "profile_mismatch"),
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
    clock_fn: Callable[[], float] | None = None,
    live_check_fn: Callable[[str], tuple[bool, str]] | None = None,
    submit_time: datetime | None = None,
) -> dict[str, Any]:
    """Convenience wrapper around OrcaQueueSubmitter.submit_next()."""
    submitter = OrcaQueueSubmitter(
        driver or OrcaBrowserDriver(),
        clock_fn=clock_fn,
        live_check_fn=live_check_fn,
        cooldown_sec=cooldown_sec,
        max_submissions=max_submissions,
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
    max_cycles: int = 0,
    poll_sec: float = 5.0,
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
        max_cycles=max_cycles,
        poll_sec=poll_sec,
        on_cycle=on_cycle,
    )
