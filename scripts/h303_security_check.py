"""Defensive OpSec, Secret, PII, and Em-Dash Security Guard for Hackathon 303.

100% defensive local audit script:
- Verifies `.env` is gitignored, untracked, unstaged, and checks local ACLs cleanly.
- Prevents staging/committing `.env`, `data/`, SQLite vaults, or private key files.
- Runs `gitleaks` (if on PATH) PLUS deterministic built-in regex secret scanning for:
  `sk-`, `AIza`, `ghp_`, `glpat-`, `xoxb-`, non-empty `NETRA_API_KEY` assignments, and private keys.
- Scans submission bundles (`data/h303_submissions/`, `data/h303_outbox/`, or custom dirs)
  including PDF text layers (`pypdf`) and `claims.json` / text artifacts for:
  - Leaked API keys / `NETRA_API_KEY` values
  - 16-digit Indonesian NIK patterns / victim personal PII / leaked user credentials
  - Forbidden em-dash (`\\u2014`) characters

Exit codes:
- 0: 100% clean pass (0 violations)
- 1: One or more security / OpSec violations detected
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Built-in deterministic secret patterns (always active, even if gitleaks is unavailable)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("secret_sk_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("secret_google_aiza", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("secret_github_ghp", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b")),
    ("secret_gitlab_glpat", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("secret_slack_xoxb", re.compile(r"\bxoxb-[A-Za-z0-9-]{10,}\b")),
    ("secret_aws_akia", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "secret_netra_api_key_assignment",
        re.compile(r"\bNETRA_API_KEY[ \t]*=[ \t]*['\"]?([^#\r\n\t '\"`]{4,})['\"]?"),
    ),
    (
        "secret_private_key_block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
)

# SHA-256 hashes of known synthetic unit-test fixture literals permitted ONLY inside `tests/*.py`
_KNOWN_TEST_DUMMY_SECRET_SHA256S: frozenset[str] = frozenset({
    "740b6d24fe9ff1a60d73d2da30b88a0f92614f55b250c0c30f264e77ce2e81dc",  # test_h303_dossier_abuse
    "3631b5f17840df1cb0575b3708c982cf0ad5f89a00a1b1af1dcdf21f75b9a1cf",  # test_h303_dossier_abuse
    "c7b101edf1916d7f5b16df796480041ddf2ce611af2debb6b0aaa498a090e5b8",  # test_h303_templates_ui
})


def _is_known_test_dummy(secret_val: str) -> bool:
    return hashlib.sha256(secret_val.encode("utf-8")).hexdigest() in _KNOWN_TEST_DUMMY_SECRET_SHA256S

# Default source directories to scan with `gitleaks dir` in `--repo` mode
_REPO_SOURCE_DIRS: tuple[str, ...] = ("r303", "scripts", "docs", "templates", "skill")

# Text file extensions inspected inside submission bundles
_BUNDLE_TEXT_EXTS: frozenset[str] = frozenset({
    ".json",
    ".md",
    ".txt",
    ".csv",
    ".html",
    ".htm",
    ".xml",
    ".yaml",
    ".yml",
    ".log",
})

# Fallback NIK / PII / credential patterns if dossier_builder cannot be imported
_NIK_PROVINCE_PREFIXES = (
    "11|12|13|14|15|16|17|18|19|21|"
    "31|32|33|34|35|36|"
    "51|52|53|"
    "61|62|63|64|65|"
    "71|72|73|74|75|76|"
    "81|82|91|92|93|94|95|96"
)
_FALLBACK_EXPLICIT_NIK_RE = re.compile(
    r"\b(?:NIK|KTP|NO\.?\s*KTP|NO\.?\s*NIK)\s*[:=#]?\s*(\d{16})\b",
    re.IGNORECASE,
)
_FALLBACK_STANDALONE_NIK_RE = re.compile(
    rf"(?<![A-Za-z0-9-])((?:{_NIK_PROVINCE_PREFIXES})\d{{4}}(?:0[1-9]|[12]\d|3[01]|4[1-9]|[56]\d|7[01])(?:0[1-9]|1[0-2])\d{{2}}\d{{4}})(?![A-Za-z0-9-])"
)
_FALLBACK_DEPOSIT_CTX_RE = re.compile(
    r"(?:VA|VIRTUAL\s+ACCOUNT|NMID|QRIS|REKENING|BCA|BRI|BNI|MANDIRI|DANA|OVO|GOPAY|DEPOSIT)",
    re.IGNORECASE,
)
_FALLBACK_VICTIM_PHONE_RE = re.compile(
    r"\b(?:korban|victim|pelapor|hp\s+korban|telepon\s+korban|no\.?\s*hp\s+pribadi)\b[^\n]{0,30}(?:08|\+?628)\d{8,12}",
    re.IGNORECASE,
)
_FALLBACK_CRED_RE = re.compile(
    r"\b(?:password|passwd|kata\s+sandi|pin\s+atm|cvv|otp)\s*[:=]\s*\S{4,}",
    re.IGNORECASE,
)


@dataclass(slots=True)
class SecurityViolation:
    file: str
    rule: str
    detail: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SecurityCheckReport:
    passed: bool
    mode: str
    repo_root: str
    env_checks: dict[str, Any]
    gitleaks_available: bool
    gitleaks_path: str | None
    gitleaks_used: bool
    files_scanned: int
    violations: list[SecurityViolation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "mode": self.mode,
            "repo_root": self.repo_root,
            "env_checks": self.env_checks,
            "gitleaks_available": self.gitleaks_available,
            "gitleaks_path": self.gitleaks_path,
            "gitleaks_used": self.gitleaks_used,
            "files_scanned": self.files_scanned,
            "violations": [v.to_dict() for v in self.violations],
            "warnings": list(self.warnings),
        }


def _scan_pii_and_secrets_text(text: str) -> list[str]:
    """Scan text for Indonesian NIK, victim personal PII, and leaked user credentials."""
    try:
        from r303.hackathon303.dossier_builder import scan_text_for_pii_and_secrets

        return scan_text_for_pii_and_secrets(text)
    except Exception:
        pass

    findings: list[str] = []
    if not text:
        return findings

    for m in _FALLBACK_EXPLICIT_NIK_RE.finditer(text):
        findings.append(f"Explicit NIK/KTP pattern detected: {m.group(1)[:6]}**********")
    for m in _FALLBACK_STANDALONE_NIK_RE.finditer(text):
        ctx = text[max(0, m.start() - 45) : min(len(text), m.end() + 45)]
        if _FALLBACK_DEPOSIT_CTX_RE.search(ctx):
            continue
        findings.append(f"16-digit Indonesian NIK pattern detected: {m.group(1)[:6]}**********")
    if _FALLBACK_VICTIM_PHONE_RE.search(text):
        findings.append("Victim personal phone number detected")
    if _FALLBACK_CRED_RE.search(text):
        findings.append("Potential leaked user password/credential detected")
    return findings


def _mask_match(val: str) -> str:
    clean = val.strip()
    if len(clean) <= 10:
        return clean[:3] + "***"
    return f"{clean[:6]}...{clean[-4:]}"


def _strip_dot_slash(path_str: str) -> str:
    norm = path_str.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _is_test_source_path(rel_path: str) -> bool:
    norm = _strip_dot_slash(rel_path).lower()
    return norm.startswith("tests/") and norm.endswith(".py")


def scan_text_for_builtin_secrets(
    text: str,
    file_label: str,
    *,
    allow_test_dummies: bool = False,
) -> list[SecurityViolation]:
    """Run deterministic built-in secret regex checks line-by-line on text."""
    violations: list[SecurityViolation] = []
    if not text:
        return violations

    is_test = allow_test_dummies and _is_test_source_path(file_label)
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, rx in SECRET_PATTERNS:
            for m in rx.finditer(line):
                matched = m.group(0)
                if rule_name == "secret_netra_api_key_assignment":
                    assigned_val = (m.group(1) or "").strip()
                    low_val = assigned_val.lower()
                    if low_val in ("<your-key>", "<non-empty>", "your_api_key", "changeme", "example", "unset", "none", "null") or low_val.startswith("..."):
                        continue
                if is_test and _is_known_test_dummy(matched):
                    continue
                violations.append(
                    SecurityViolation(
                        file=file_label,
                        rule=rule_name,
                        detail=f"Matched secret pattern ({_mask_match(matched)})",
                        line=line_no,
                    )
                )
    return violations


def is_forbidden_git_path(rel_path: str) -> tuple[bool, str]:
    """Return (True, reason) if a repository-relative path must never be tracked or staged."""
    norm = _strip_dot_slash(rel_path)
    low = norm.lower()
    base = Path(norm).name.lower()

    if base == ".env":
        return True, "forbidden_env_file (.env must never be committed)"
    if base.startswith(".env.") and base != ".env.example":
        return True, f"forbidden_env_file ({base} must never be committed)"
    if low == "data" or low.startswith("data/"):
        return True, "forbidden_data_dir (data/ runtime intelligence and bundles must stay untracked)"
    if base.endswith((".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3")):
        return True, f"forbidden_database_file ({base})"
    if base.endswith((".pem", ".key", ".p12", ".pfx")) and not low.startswith("tests/"):
        return True, f"forbidden_private_key_file ({base})"
    return False, ""


def _run_git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )


def check_env_acl(env_path: Path) -> dict[str, Any]:
    """Check local `.env` existence and OS permissions/ACL cleanly without leaking contents."""
    info: dict[str, Any] = {
        "exists": env_path.is_file(),
        "acl_checked": False,
        "acl_ok": True,
        "acl_summary": "not_present",
        "warnings": [],
    }
    if not env_path.is_file():
        return info

    if os.name == "nt":
        icacls_bin = shutil.which("icacls")
        if icacls_bin:
            try:
                proc = subprocess.run(
                    [icacls_bin, str(env_path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                info["acl_checked"] = proc.returncode == 0
                out = proc.stdout or ""
                principals: list[str] = []
                broad_principals: list[str] = []
                for raw_line in out.splitlines():
                    line = raw_line.strip()
                    if not line or line.lower().startswith("successfully processed"):
                        continue
                    if ":" in line:
                        # Strip leading filename on the first line
                        cleaned = line
                        if cleaned.lower().startswith(str(env_path).lower()):
                            cleaned = cleaned[len(str(env_path)) :].strip()
                        principals.append(cleaned)
                        low = cleaned.lower()
                        if any(tok in low for tok in ("everyone:", "builtin\\users:", "authenticated users:")):
                            broad_principals.append(cleaned)
                info["acl_summary"] = "; ".join(principals[:6]) if principals else "checked"
                if broad_principals:
                    info["acl_ok"] = False
                    info["warnings"].append(
                        f".env has broad Windows ACL entries ({', '.join(broad_principals)}); restrict to current user."
                    )
            except Exception as exc:
                info["acl_summary"] = f"icacls_error: {exc}"
        else:
            info["acl_summary"] = "icacls_unavailable"
    else:
        try:
            mode = stat.S_IMODE(env_path.stat().st_mode)
            info["acl_checked"] = True
            info["acl_summary"] = oct(mode)
            if mode & 0o077:
                info["acl_ok"] = False
                info["warnings"].append(
                    f".env permissions ({oct(mode)}) are readable by group/others; recommend chmod 600 .env."
                )
        except Exception as exc:
            info["acl_summary"] = f"stat_error: {exc}"

    return info


def check_env_and_git_hygiene(
    repo_root: Path,
    *,
    staged_only: bool = False,
) -> tuple[dict[str, Any], list[SecurityViolation], list[str]]:
    """Verify `.env` gitignore/tracking status, ACLs, and forbidden staged/tracked files."""
    violations: list[SecurityViolation] = []
    warnings: list[str] = []
    env_path = repo_root / ".env"
    acl_info = check_env_acl(env_path)
    warnings.extend(acl_info.get("warnings") or [])

    in_git_repo = (repo_root / ".git").exists()
    env_gitignored = False
    env_tracked = False
    staged_files: list[str] = []
    tracked_forbidden: list[str] = []
    staged_forbidden: list[str] = []

    if in_git_repo:
        # 1. Check .env is gitignored
        ig = _run_git(repo_root, ["check-ignore", "-q", ".env"])
        env_gitignored = ig.returncode == 0
        if not env_gitignored:
            violations.append(
                SecurityViolation(
                    file=".gitignore",
                    rule="env_not_gitignored",
                    detail=".env is NOT matched by .gitignore (add '.env' to .gitignore immediately)",
                )
            )

        # 2. Check .env is NOT tracked
        ls_env = _run_git(repo_root, ["ls-files", ".env"])
        env_tracked = bool(ls_env.stdout.strip())
        if env_tracked:
            violations.append(
                SecurityViolation(
                    file=".env",
                    rule="env_tracked_in_git",
                    detail=".env is tracked in Git index; run 'git rm --cached .env' immediately",
                )
            )

        # 3. Check staged files for forbidden paths
        diff_staged = _run_git(repo_root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
        if diff_staged.returncode == 0:
            staged_files = [ln.strip() for ln in diff_staged.stdout.splitlines() if ln.strip()]
            for rel in staged_files:
                forbid, reason = is_forbidden_git_path(rel)
                if forbid:
                    staged_forbidden.append(rel)
                    violations.append(
                        SecurityViolation(
                            file=rel,
                            rule="forbidden_staged_path",
                            detail=reason,
                        )
                    )

        # 4. In --repo mode, verify no forbidden paths are tracked anywhere in index
        if not staged_only:
            ls_all = _run_git(repo_root, ["ls-files"])
            if ls_all.returncode == 0:
                for rel in (ln.strip() for ln in ls_all.stdout.splitlines() if ln.strip()):
                    forbid, reason = is_forbidden_git_path(rel)
                    if forbid:
                        tracked_forbidden.append(rel)
                        violations.append(
                            SecurityViolation(
                                file=rel,
                                rule="forbidden_tracked_path",
                                detail=reason,
                            )
                        )
    else:
        warnings.append(f"Directory {repo_root} is not a Git repository; skipped git index checks.")

    env_checks = {
        "in_git_repo": in_git_repo,
        "env_exists": acl_info["exists"],
        "env_gitignored": env_gitignored,
        "env_tracked": env_tracked,
        "acl_checked": acl_info["acl_checked"],
        "acl_ok": acl_info["acl_ok"],
        "acl_summary": acl_info["acl_summary"],
        "staged_count": len(staged_files),
        "staged_forbidden": staged_forbidden,
        "tracked_forbidden": tracked_forbidden,
    }
    return env_checks, violations, warnings


def _run_gitleaks_command(
    gitleaks_bin: str,
    args: list[str],
    *,
    cwd: Path,
    allow_test_dummies: bool = False,
) -> tuple[bool, list[SecurityViolation], list[str]]:
    """Run gitleaks with JSON report output and parse findings safely."""
    violations: list[SecurityViolation] = []
    warnings: list[str] = []
    tmp_report: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            prefix="h303_gitleaks_",
            delete=False,
        ) as fh:
            tmp_report = Path(fh.name)

        cmd = [
            gitleaks_bin,
            *args,
            "--no-banner",
            "--exit-code",
            "1",
            "--report-format",
            "json",
            "--report-path",
            str(tmp_report),
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if proc.returncode not in (0, 1):
            warnings.append(f"gitleaks exited with code {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}")
            return False, violations, warnings

        if tmp_report.is_file() and tmp_report.stat().st_size > 0:
            raw_text = tmp_report.read_text(encoding="utf-8", errors="replace").strip()
            findings = json.loads(raw_text) if raw_text else []
            if isinstance(findings, list):
                for item in findings:
                    if not isinstance(item, dict):
                        continue
                    fpath = str(item.get("File") or "")
                    rule_id = str(item.get("RuleID") or "gitleaks")
                    secret_val = str(item.get("Secret") or "")
                    line_no = item.get("StartLine")
                    if allow_test_dummies and _is_test_source_path(fpath) and _is_known_test_dummy(secret_val):
                        continue
                    # Ignore empty-value env template false positive in .env.example
                    if Path(fpath).name.lower() == ".env.example" and secret_val.endswith("="):
                        continue
                    violations.append(
                        SecurityViolation(
                            file=fpath or str(cwd),
                            rule=f"gitleaks:{rule_id}",
                            detail=f"gitleaks finding ({_mask_match(secret_val)})",
                            line=int(line_no) if isinstance(line_no, int) else None,
                        )
                    )
        return True, violations, warnings
    except Exception as exc:
        warnings.append(f"gitleaks execution failed ({exc}); built-in regex fallback active.")
        return False, violations, warnings
    finally:
        if tmp_report is not None:
            tmp_report.unlink(missing_ok=True)


def scan_staged_files(
    repo_root: Path,
    *,
    gitleaks_bin: str | None = None,
) -> tuple[int, bool, list[SecurityViolation], list[str]]:
    """Scan staged Git files using gitleaks protect --staged (if available) + built-in regex."""
    violations: list[SecurityViolation] = []
    warnings: list[str] = []
    gitleaks_used = False

    diff_proc = _run_git(repo_root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
    staged_paths = [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()] if diff_proc.returncode == 0 else []

    if gitleaks_bin and staged_paths:
        ok, gl_viols, gl_warns = _run_gitleaks_command(
            gitleaks_bin,
            ["protect", "--staged", "--source", str(repo_root)],
            cwd=repo_root,
            allow_test_dummies=True,
        )
        gitleaks_used = ok
        violations.extend(gl_viols)
        warnings.extend(gl_warns)

    files_scanned = 0
    for rel in staged_paths:
        show_proc = _run_git(repo_root, ["show", f":{rel}"])
        if show_proc.returncode != 0:
            p = repo_root / rel
            if not p.is_file():
                continue
            try:
                content = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
        else:
            content = show_proc.stdout
        files_scanned += 1
        violations.extend(
            scan_text_for_builtin_secrets(content, rel, allow_test_dummies=True)
        )

    return files_scanned, gitleaks_used, violations, warnings


def scan_repo_tracked_files(
    repo_root: Path,
    *,
    gitleaks_bin: str | None = None,
) -> tuple[int, bool, list[SecurityViolation], list[str]]:
    """Scan tracked repository files using gitleaks dir (on source dirs) + built-in regex on all tracked files."""
    violations: list[SecurityViolation] = []
    warnings: list[str] = []
    gitleaks_used = False

    if gitleaks_bin:
        for sub in _REPO_SOURCE_DIRS:
            sub_path = repo_root / sub
            if not sub_path.is_dir():
                continue
            ok, gl_viols, gl_warns = _run_gitleaks_command(
                gitleaks_bin,
                ["dir", str(sub_path)],
                cwd=repo_root,
                allow_test_dummies=True,
            )
            gitleaks_used = gitleaks_used or ok
            violations.extend(gl_viols)
            warnings.extend(gl_warns)

    ls_proc = _run_git(repo_root, ["ls-files"])
    tracked = [ln.strip() for ln in ls_proc.stdout.splitlines() if ln.strip()] if ls_proc.returncode == 0 else []

    files_scanned = 0
    for rel in tracked:
        p = repo_root / rel
        if not p.is_file():
            continue
        # Skip binary files > 2 MB
        try:
            if p.stat().st_size > 2 * 1024 * 1024:
                continue
            raw = p.read_bytes()
        except Exception:
            continue
        if b"\x00" in raw[:2048]:
            continue
        text = raw.decode("utf-8", errors="ignore")
        files_scanned += 1
        violations.extend(
            scan_text_for_builtin_secrets(text, rel, allow_test_dummies=True)
        )

    return files_scanned, gitleaks_used, violations, warnings


def _scan_single_bundle_text(text: str, file_label: str) -> list[SecurityViolation]:
    """Check one bundle text/PDF page for secrets, PII/NIK/credentials, and em-dash."""
    violations: list[SecurityViolation] = []
    if not text:
        return violations

    # 1. Built-in secret regexes (strict: zero test allowlist in bundles)
    violations.extend(scan_text_for_builtin_secrets(text, file_label, allow_test_dummies=False))

    # 2. CISO PII / 16-digit Indonesian NIK / victim phone / leaked credentials
    for hit in _scan_pii_and_secrets_text(text):
        rule = "bundle_pii_or_secret"
        low = hit.lower()
        if "nik" in low or "ktp" in low:
            rule = "bundle_nik_pii"
        elif "phone" in low or "hp" in low:
            rule = "bundle_victim_phone"
        elif "password" in low or "credential" in low:
            rule = "bundle_credential_leak"
        elif "secret" in low or "api key" in low:
            rule = "bundle_api_key_leak"
        violations.append(SecurityViolation(file=file_label, rule=rule, detail=hit))

    # 3. Forbidden em-dash (U+2014)
    if "\u2014" in text:
        em_count = text.count("\u2014")
        violations.append(
            SecurityViolation(
                file=file_label,
                rule="forbidden_em_dash",
                detail=f"Contains {em_count} forbidden em-dash (U+2014) character(s)",
            )
        )

    return violations


def scan_bundle_directories(
    bundle_dirs: Iterable[Path | str],
    *,
    gitleaks_bin: str | None = None,
) -> tuple[int, bool, list[SecurityViolation], list[str]]:
    """Scan submission and outbox bundle directories (PDF text layers, claims.json, text files)."""
    violations: list[SecurityViolation] = []
    warnings: list[str] = []
    files_scanned = 0
    gitleaks_used = False

    try:
        from pypdf import PdfReader
    except Exception:
        PdfReader = None  # type: ignore[assignment]

    for raw_dir in bundle_dirs:
        bdir = Path(raw_dir)
        if not bdir.exists():
            continue

        if gitleaks_bin and bdir.is_dir():
            ok, gl_viols, gl_warns = _run_gitleaks_command(
                gitleaks_bin,
                ["dir", str(bdir)],
                cwd=bdir,
                allow_test_dummies=False,
            )
            gitleaks_used = gitleaks_used or ok
            violations.extend(gl_viols)
            warnings.extend(gl_warns)

        targets = [bdir] if bdir.is_file() else sorted(p for p in bdir.rglob("*") if p.is_file())
        for fpath in targets:
            ext = fpath.suffix.lower()
            label = str(fpath)
            if ext == ".pdf":
                files_scanned += 1
                if PdfReader is None:
                    warnings.append(f"pypdf unavailable; could not inspect PDF text layer for {label}")
                    continue
                try:
                    reader = PdfReader(str(fpath))
                    for pg_idx, page in enumerate(reader.pages, start=1):
                        pg_text = page.extract_text() or ""
                        violations.extend(_scan_single_bundle_text(pg_text, f"{label}#page={pg_idx}"))
                except Exception as exc:
                    violations.append(
                        SecurityViolation(
                            file=label,
                            rule="pdf_read_error",
                            detail=f"Failed to read PDF text layer: {exc}",
                        )
                    )
            elif ext in _BUNDLE_TEXT_EXTS or fpath.name.lower() == "claims.json":
                files_scanned += 1
                try:
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except Exception as exc:
                    warnings.append(f"Could not read {label}: {exc}")
                    continue
                violations.extend(_scan_single_bundle_text(content, label))
                if ext == ".json":
                    try:
                        parsed = json.loads(content)
                        decoded = json.dumps(parsed, ensure_ascii=False)
                        if "\u2014" in decoded and "\u2014" not in content:
                            violations.append(
                                SecurityViolation(
                                    file=label,
                                    rule="forbidden_em_dash",
                                    detail="Contains JSON-escaped forbidden em-dash (U+2014) character(s)",
                                )
                            )
                    except Exception:
                        pass

    return files_scanned, gitleaks_used, violations, warnings


def _dedupe_violations(violations: list[SecurityViolation]) -> list[SecurityViolation]:
    seen: set[tuple[str, str, str, int | None]] = set()
    out: list[SecurityViolation] = []
    for v in violations:
        key = (v.file, v.rule, v.detail, v.line)
        if key not in seen:
            seen.add(key)
            out.append(v)
    return out


def run_security_check(
    *,
    repo_root: Path | str = REPO_ROOT,
    staged: bool = False,
    repo: bool = False,
    scan_bundles: list[Path | str] | None = None,
    use_gitleaks: bool = True,
) -> SecurityCheckReport:
    """Run defensive OpSec & secret/PII checks and return a structured SecurityCheckReport."""
    root = Path(repo_root).resolve()
    gitleaks_path = shutil.which("gitleaks") if use_gitleaks else None

    explicit_bundles = [Path(b) for b in (scan_bundles or [])]
    if not staged and not repo and not explicit_bundles:
        repo = True

    mode_parts: list[str] = []
    if staged:
        mode_parts.append("staged")
    if repo:
        mode_parts.append("repo")
    if explicit_bundles:
        mode_parts.append("bundles")
    mode = "+".join(mode_parts) or "repo"

    violations: list[SecurityViolation] = []
    warnings: list[str] = []
    files_scanned = 0
    gitleaks_used = False
    env_checks: dict[str, Any] = {}

    if staged or repo:
        env_checks, env_viols, env_warns = check_env_and_git_hygiene(root, staged_only=staged and not repo)
        violations.extend(env_viols)
        warnings.extend(env_warns)
        # Non-blocking OpSec egress proxy & metadata scrubbing advisory
        try:
            from r303.config import is_metadata_scrubbing_enabled, mask_proxy_url, settings as r303_settings

            raw_http = os.getenv("H303_HTTP_PROXY", "").strip() or r303_settings.h303_http_proxy
            raw_pw = os.getenv("H303_PLAYWRIGHT_PROXY", "").strip() or r303_settings.h303_playwright_proxy or raw_http
            scrub_on = is_metadata_scrubbing_enabled()
            env_checks["opsec_proxy"] = {
                "http_proxy_set": bool(raw_http),
                "http_proxy_masked": mask_proxy_url(raw_http) if raw_http else "",
                "playwright_proxy_set": bool(raw_pw),
                "playwright_proxy_masked": mask_proxy_url(raw_pw) if raw_pw else "",
                "scrub_metadata": scrub_on,
            }
            if not raw_http and not raw_pw:
                warnings.append(
                    "OpSec Egress Advisory (non-blocking): H303_HTTP_PROXY and H303_PLAYWRIGHT_PROXY are unset. "
                    "Enable system VPN or Cloudflare WARP before live capture to protect your egress IP."
                )
            if not scrub_on:
                warnings.append(
                    "OpSec Metadata Advisory (non-blocking): H303_SCRUB_METADATA is false; enable it to strip local OS paths and PDF Author/Creator."
                )
        except Exception:
            pass

    if staged:
        cnt, gl_used, s_viols, s_warns = scan_staged_files(root, gitleaks_bin=gitleaks_path)
        files_scanned += cnt
        gitleaks_used = gitleaks_used or gl_used
        violations.extend(s_viols)
        warnings.extend(s_warns)

    if repo:
        cnt, gl_used, r_viols, r_warns = scan_repo_tracked_files(root, gitleaks_bin=gitleaks_path)
        files_scanned += cnt
        gitleaks_used = gitleaks_used or gl_used
        violations.extend(r_viols)
        warnings.extend(r_warns)

    bundle_targets: list[Path] = list(explicit_bundles)
    if repo:
        for default_rel in ("data/h303_submissions", "data/h303_outbox"):
            cand = root / default_rel
            if cand.exists() and cand not in bundle_targets:
                bundle_targets.append(cand)

    if bundle_targets:
        cnt, gl_used, b_viols, b_warns = scan_bundle_directories(bundle_targets, gitleaks_bin=gitleaks_path)
        files_scanned += cnt
        gitleaks_used = gitleaks_used or gl_used
        violations.extend(b_viols)
        warnings.extend(b_warns)

    deduped = _dedupe_violations(violations)
    return SecurityCheckReport(
        passed=len(deduped) == 0,
        mode=mode,
        repo_root=str(root),
        env_checks=env_checks,
        gitleaks_available=bool(gitleaks_path),
        gitleaks_path=gitleaks_path,
        gitleaks_used=gitleaks_used,
        files_scanned=files_scanned,
        violations=deduped,
        warnings=list(dict.fromkeys(warnings)),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hackathon 303 defensive OpSec, secret, PII, and em-dash guard."
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan staged Git files and enforce pre-commit secret/.env/data guards.",
    )
    parser.add_argument(
        "--repo",
        action="store_true",
        help="Audit repo .env hygiene, tracked source files, and default h303 submission/outbox bundles.",
    )
    parser.add_argument(
        "--scan-bundles",
        nargs="+",
        type=Path,
        default=None,
        help="One or more bundle directories (e.g. data/h303_submissions data/h303_outbox) to scan.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help=f"Repository root path (default: {REPO_ROOT})",
    )
    parser.add_argument(
        "--no-gitleaks",
        action="store_true",
        help="Skip gitleaks binary and run built-in regex/PII scanner only.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)

    report = run_security_check(
        repo_root=args.repo_root,
        staged=args.staged,
        repo=args.repo,
        scan_bundles=args.scan_bundles,
        use_gitleaks=not args.no_gitleaks,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        status = "PASS" if report.passed else "FAIL"
        gl_state = f"active ({report.gitleaks_path})" if report.gitleaks_available else "unavailable (regex fallback)"
        print(f"[h303-security-check] RESULT: {status} | mode={report.mode} | files_scanned={report.files_scanned}")
        print(f"  gitleaks: {gl_state}")
        if report.env_checks:
            ec = report.env_checks
            print(
                f"  .env hygiene: exists={ec.get('env_exists')} | gitignored={ec.get('env_gitignored')} | "
                f"tracked={ec.get('env_tracked')} | acl_ok={ec.get('acl_ok')} ({ec.get('acl_summary')})"
            )
        for w in report.warnings:
            print(f"  WARN: {w}")
        for v in report.violations:
            loc = f"{v.file}:{v.line}" if v.line is not None else v.file
            print(f"  VIOLATION [{v.rule}] {loc} -> {v.detail}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
