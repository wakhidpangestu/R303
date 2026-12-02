"""Validate and package the production r303 skill into `dist/r303-skill.zip`.

Produces a clean, portable archive with top-level `r303/` folder ready to unzip into any AI
agent's skills directory. Pass `--install` to also copy a fresh real directory into the shared
skills folder (`~/.agents/skills/r303` by default).
"""
from __future__ import annotations

import argparse
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCE = ROOT / "skill" / "r303"
DIST = ROOT / "dist"
ARCHIVE = DIST / "r303-skill.zip"
DEFAULT_INSTALL_DIR = Path.home() / ".agents" / "skills" / "r303"

IGNORED_NAMES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})
IGNORED_PARTS = frozenset({"__pycache__", ".git", ".pytest_cache"})


def _is_packable(path: Path, root: Path) -> bool:
    if not path.is_file():
        return False
    if path.name in IGNORED_NAMES or path.suffix in (".pyc", ".pyo", ".tmp"):
        return False
    rel_parts = path.relative_to(root).parts
    return not any(part in IGNORED_PARTS for part in rel_parts)


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate and package the r303 skill into dist/r303-skill.zip.")
    ap.add_argument(
        "source",
        nargs="?",
        type=Path,
        default=DEFAULT_SOURCE,
        help=f"Skill directory to package (default: {DEFAULT_SOURCE})",
    )
    ap.add_argument(
        "--install",
        action="store_true",
        help=f"Also install a clean directory copy into --install-dir (default: {DEFAULT_INSTALL_DIR})",
    )
    ap.add_argument(
        "--install-dir",
        type=Path,
        default=DEFAULT_INSTALL_DIR,
        help=f"Target directory when --install is set (default: {DEFAULT_INSTALL_DIR})",
    )
    args = ap.parse_args()
    source = args.source.resolve()
    if not source.is_dir():
        print(f"skill directory not found: {source}")
        return 1

    # Always validate before packaging so broken skills cannot be shipped.
    sys.path.insert(0, str(ROOT / "scripts"))
    from validate_skill import validate_skill_dir

    errors = validate_skill_dir(source)
    if errors:
        print("Validation failed; aborting packaging:")
        for err in errors:
            print(f"  FAIL: {err}")
        return 1

    DIST.mkdir(parents=True, exist_ok=True)
    if ARCHIVE.exists():
        ARCHIVE.unlink()

    files = sorted(p for p in source.rglob("*") if _is_packable(p, source))
    with zipfile.ZipFile(ARCHIVE, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            arcname = (Path("r303") / path.relative_to(source)).as_posix()
            zf.write(path, arcname)
            print(f"  + {arcname}")

    size_kb = ARCHIVE.stat().st_size / 1024
    print(f"\nwrote {ARCHIVE} ({len(files)} files, {size_kb:.1f} KB)")

    with zipfile.ZipFile(ARCHIVE) as zf:
        names = zf.namelist()
        bad = zf.testzip()
    if bad:
        print(f"archive corrupt at: {bad}")
        return 1
    if "r303/SKILL.md" not in names:
        print("archive missing r303/SKILL.md")
        return 1
    print(f"verified: {len(names)} entries, SKILL.md present, integrity ok")

    if args.install:
        target = args.install_dir.resolve()
        if target.exists():
            shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, target)
        print(f"installed clean directory copy -> {target}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
