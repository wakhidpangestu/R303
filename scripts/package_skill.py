"""Package the r303 skill into a portable archive and install it into the shared location.

Produces `dist/r303-skill.zip` containing the skill directory with a top-level `r303/`
folder, so it can be unzipped straight into any agent's skills directory.
"""
from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCE = ROOT / "skill" / "r303"
DIST = ROOT / "dist"
ARCHIVE = DIST / "r303-skill.zip"


def main() -> int:
    ap = argparse.ArgumentParser(description="Package the r303 skill into dist/r303-skill.zip.")
    ap.add_argument(
        "source",
        nargs="?",
        type=Path,
        default=DEFAULT_SOURCE,
        help=f"Skill directory to package (default: {DEFAULT_SOURCE})",
    )
    source = ap.parse_args().source.resolve()
    if not source.is_dir():
        print(f"skill directory not found: {source}")
        return 1

    DIST.mkdir(parents=True, exist_ok=True)
    if ARCHIVE.exists():
        ARCHIVE.unlink()

    files = sorted(p for p in source.rglob("*") if p.is_file())
    with zipfile.ZipFile(ARCHIVE, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            arcname = Path("r303") / path.relative_to(source)
            zf.write(path, arcname)
            print(f"  + {arcname}")

    size_kb = ARCHIVE.stat().st_size / 1024
    print(f"\nwrote {ARCHIVE} ({len(files)} files, {size_kb:.1f} KB)")

    # Verify the archive round-trips and contains the entry point.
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
