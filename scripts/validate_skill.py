"""Validate the r303 skill package: frontmatter YAML, required fields, reference links."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_SKILL_DIR = Path(__file__).resolve().parent.parent / "skill" / "r303"

_parser = argparse.ArgumentParser(description="Validate the r303 skill package.")
_parser.add_argument(
    "skill_dir",
    nargs="?",
    type=Path,
    default=DEFAULT_SKILL_DIR,
    help=f"Path to skill directory (default: {DEFAULT_SKILL_DIR})",
)
SKILL_DIR = _parser.parse_args().skill_dir.resolve()
SKILL = SKILL_DIR / "SKILL.md"

ok = True


def fail(msg: str) -> None:
    global ok
    ok = False
    print(f"  FAIL: {msg}")


text = SKILL.read_text(encoding="utf-8")
print(f"SKILL.md: {len(text)} chars")

# 1. frontmatter fence
if not text.startswith("---\n"):
    fail("does not start with YAML frontmatter")
m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
if not m:
    fail("frontmatter block not closed")
    sys.exit(1)
fm = m.group(1)

# 2. required keys
for key in ("name", "description"):
    if not re.search(rf"^{key}:", fm, re.M):
        fail(f"missing frontmatter key: {key}")

name = re.search(r"^name:\s*(\S+)", fm, re.M)
if name:
    got = name.group(1)
    print(f"name: {got}")
    if got != "r303":
        fail(f"name must match directory (r303), got {got}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", got):
        fail("name has invalid characters")

desc = re.search(r"^description:\s*>-\n(.*?)(?=^\w+:|\Z)", fm, re.M | re.S)
if desc:
    body = " ".join(l.strip() for l in desc.group(1).splitlines()).strip()
    print(f"description: {len(body)} chars")
    if len(body) < 120:
        fail("description too short to route reliably")
    # trigger words that make the skill discoverable
    for token in ("r303", "judol", "gambling"):
        if token.lower() not in body.lower():
            fail(f"description missing trigger token: {token}")
else:
    fail("description not in folded-block form")

# 3. references declared in SKILL.md must exist
referenced = set(re.findall(r"references/([a-z0-9_]+\.md)", text))
print(f"references cited in SKILL.md: {sorted(referenced)}")
for ref in referenced:
    if not (SKILL_DIR / "references" / ref).is_file():
        fail(f"cited but missing: references/{ref}")

# 4. every reference file on disk should be cited (avoid orphan docs)
on_disk = {p.name for p in (SKILL_DIR / "references").glob("*.md")}
orphans = on_disk - referenced
if orphans:
    print(f"  note: on disk but not cited in the router: {sorted(orphans)}")

# INSTALL.md is packaging documentation, not a routed reference; just require it exists.
if not (SKILL_DIR / "INSTALL.md").is_file():
    print("  note: no INSTALL.md (packaging doc) present")

# 5. sanity: no mojibake, no unresolved placeholders
# Real double-encoding damage shows up as the specific lead-byte sequences below, not as every
# latin-1 character: '×' and '÷' are legitimate in prose and must not trip the check.
MOJIBAKE = ("\u00e2\u20ac", "\u00e2\u201a", "\u00c3\u00a2", "\u00e2\u201d", "\u00e2\u0090",
            "\u00ef\u00bf\u00bd")
if "TODO" in text or "<<<<" in text:
    fail("unresolved placeholder in SKILL.md")


def check_encoding(body: str, label: str) -> None:
    for marker in MOJIBAKE:
        if marker in body:
            fail(f"{label} contains double-encoding damage ({marker!r})")
            return
    if "\ufffd" in body:
        fail(f"{label} contains replacement characters")


check_encoding(text, "SKILL.md")
for ref in sorted(referenced):
    check_encoding((SKILL_DIR / "references" / ref).read_text(encoding="utf-8"), ref)

print(f"\nfiles: {1 + len(on_disk)}")
print("RESULT:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
