"""Tamper-Evident Audit Evidence Backup Script for Hackathon 303.

Creates a timestamped ZIP archive under `data/backups/h303_evidence_<YYYYMMDD_HHMMSS>.zip`
bundling:
- `data/h303_submissions/`
- `data/h303_outbox/`
- `data/h303_priority_targets.json`
- `data/h303_priority_targets.md`
- `data/h303_autopilot_state.json`
- `data/h303_submit_profile.json`

Strictly excludes:
- `.env` and `.env.*`
- Any `*secret*` or `*key*` files (plus `.pem`, `.p12`, `.pfx`)
- `data/r303.db` and any SQLite database files (`*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite*`)

Writes a companion `data/backups/h303_evidence_<YYYYMMDD_HHMMSS>.sha256` manifest
containing the SHA-256 hash of every archived file plus the ZIP archive itself for
Handbook Section 8 #8 and Audit Phase (6-14 Dec) integrity proof.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

WIB_TZ = timezone(timedelta(hours=7))

EVIDENCE_DIRS: tuple[str, ...] = (
    "h303_submissions",
    "h303_outbox",
)

EVIDENCE_FILES: tuple[str, ...] = (
    "h303_priority_targets.json",
    "h303_priority_targets.md",
    "h303_autopilot_state.json",
    "h303_submit_profile.json",
)

_EXCLUDED_DB_SUFFIXES: tuple[str, ...] = (
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
)

_EXCLUDED_KEY_SUFFIXES: tuple[str, ...] = (
    ".pem",
    ".p12",
    ".pfx",
    ".key",
)


@dataclass(slots=True)
class BackupResult:
    ok: bool
    archive_path: str
    manifest_path: str
    archive_sha256: str
    archive_size_bytes: int
    files_archived: int
    files_excluded: int
    excluded_paths: list[str] = field(default_factory=list)
    file_hashes: dict[str, str] = field(default_factory=dict)
    created_at_wib: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_excluded_backup_file(path: Path, rel_arcname: str = "") -> tuple[bool, str]:
    """Return (True, reason) if a file must be strictly excluded from evidence backups."""
    name = path.name.lower()
    norm = (rel_arcname or path.name).replace("\\", "/").lower()
    parts = [p.lower() for p in Path(norm).parts]

    # 1. Strict .env exclusion
    if name == ".env" or name.startswith(".env."):
        return True, "excluded_env_file"
    if any(p == ".env" or p.startswith(".env.") for p in parts):
        return True, "excluded_env_path"

    # 2. Strict database exclusion (r303.db etc.)
    if name == "r303.db" or name.startswith("r303.db") or name.endswith(_EXCLUDED_DB_SUFFIXES):
        return True, "excluded_database_file"

    # 3. Strict *secret* / *key* / private key exclusion
    if "secret" in name or "key" in name or name.endswith(_EXCLUDED_KEY_SUFFIXES):
        return True, "excluded_secret_or_key_file"
    if any("secret" in p or "private_key" in p for p in parts[:-1]):
        return True, "excluded_secret_dir"

    return False, ""


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file in streaming chunks."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def create_evidence_backup(
    *,
    data_dir: Path | str | None = None,
    backup_dir: Path | str | None = None,
    timestamp: str | None = None,
) -> BackupResult:
    """Create timestamped evidence ZIP archive and companion SHA-256 integrity manifest."""
    resolved_data = Path(data_dir) if data_dir is not None else (REPO_ROOT / "data")
    resolved_data = resolved_data.resolve()
    resolved_backup_dir = Path(backup_dir).resolve() if backup_dir is not None else (resolved_data / "backups")
    resolved_backup_dir.mkdir(parents=True, exist_ok=True)

    now_dt = datetime.now(WIB_TZ)
    ts_token = (timestamp or "").strip() or now_dt.strftime("%Y%m%d_%H%M%S")
    stem = f"h303_evidence_{ts_token}"
    archive_path = resolved_backup_dir / f"{stem}.zip"
    manifest_path = resolved_backup_dir / f"{stem}.sha256"

    # Collect candidate files strictly from the allowed evidence roots
    candidates: list[tuple[Path, str]] = []
    excluded_paths: list[str] = []

    for dirname in EVIDENCE_DIRS:
        sub = resolved_data / dirname
        if not sub.is_dir():
            continue
        for fpath in sorted(p for p in sub.rglob("*") if p.is_file()):
            rel = f"data/{dirname}/{fpath.relative_to(sub).as_posix()}"
            excl, _ = is_excluded_backup_file(fpath, rel)
            if excl:
                excluded_paths.append(rel)
                continue
            candidates.append((fpath, rel))

    for fname in EVIDENCE_FILES:
        fpath = resolved_data / fname
        if not fpath.is_file():
            continue
        rel = f"data/{fname}"
        excl, _ = is_excluded_backup_file(fpath, rel)
        if excl:
            excluded_paths.append(rel)
            continue
        candidates.append((fpath, rel))

    # Also record explicitly excluded sensitive files if present in data_dir root (for audit visibility)
    if resolved_data.is_dir():
        for entry in sorted(resolved_data.iterdir(), key=lambda p: p.name):
            if not entry.is_file():
                continue
            rel = f"data/{entry.name}"
            excl, _ = is_excluded_backup_file(entry, rel)
            if excl and rel not in excluded_paths:
                excluded_paths.append(rel)

    file_hashes: dict[str, str] = {}
    with zipfile.ZipFile(archive_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fpath, arcname in candidates:
            digest = sha256_file(fpath)
            file_hashes[arcname] = digest
            zf.write(fpath, arcname=arcname)

    archive_digest = sha256_file(archive_path)
    archive_size = archive_path.stat().st_size
    created_iso = now_dt.replace(microsecond=0).isoformat()

    manifest_lines: list[str] = [
        f"# Hackathon 303 Tamper-Evident Evidence Backup Manifest ({created_iso})",
        f"# Archive: {archive_path.name} | Files: {len(file_hashes)} | Excluded: {len(excluded_paths)}",
        f"{archive_digest}  {archive_path.name}",
    ]
    for arcname in sorted(file_hashes):
        manifest_lines.append(f"{file_hashes[arcname]}  {arcname}")
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    return BackupResult(
        ok=True,
        archive_path=str(archive_path),
        manifest_path=str(manifest_path),
        archive_sha256=archive_digest,
        archive_size_bytes=archive_size,
        files_archived=len(file_hashes),
        files_excluded=len(excluded_paths),
        excluded_paths=excluded_paths,
        file_hashes=file_hashes,
        created_at_wib=created_iso,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create a tamper-evident Hackathon 303 evidence ZIP backup with SHA-256 manifest."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=REPO_ROOT / "data",
        help="Path to R303 data directory (default: data/)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output backups directory (default: <data-dir>/backups)",
    )
    parser.add_argument(
        "--timestamp",
        type=str,
        default=None,
        help="Optional timestamp token YYYYMMDD_HHMMSS for deterministic archive naming",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON summary.",
    )
    args = parser.parse_args(argv)

    res = create_evidence_backup(
        data_dir=args.data_dir,
        backup_dir=args.out_dir,
        timestamp=args.timestamp,
    )
    if args.as_json:
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"[h303-backup-evidence] OK | files={res.files_archived} | excluded={res.files_excluded}")
        print(f"  Archive : {res.archive_path} ({res.archive_size_bytes / 1024:.1f} KB)")
        print(f"  SHA-256 : {res.archive_sha256}")
        print(f"  Manifest: {res.manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
