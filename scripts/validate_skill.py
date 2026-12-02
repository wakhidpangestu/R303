"""Strict validator for the production r303 agent skill package.

Checks:
1. YAML frontmatter structure, name parity, description triggers.
2. Reference router integrity (no missing references, no orphan reference files).
3. Encoding integrity (zero mojibake / replacement chars) and zero unresolved placeholders.
4. Zero em-dashes, zero hardcoded local user paths, zero Bash heredocs inside PowerShell blocks.
5. Production-neutral scope (zero hackathon/IMPHNEN/dayh/autosubmit leaks).
6. CLI parity: every `-m r303 <command>` cited in the skill must exist in `r303/cli.py`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SKILL_DIR = REPO_ROOT / "skill" / "r303"
CLI_PY = REPO_ROOT / "r303" / "cli.py"

MOJIBAKE = (
    "\u00e2\u20ac",
    "\u00e2\u201a",
    "\u00c3\u00a2",
    "\u00e2\u201d",
    "\u00e2\u0090",
    "\u00ef\u00bf\u00bd",
)

FORBIDDEN_HACKATHON_TERMS = (
    r"\bimphnen\b",
    r"\bhackathon\b",
    r"\bday-?h\b",
    r"\bautosubmit\b",
    r"\bsubmission\.md\b",
    r"\bexport-batch\b",
    r"\bautosubmit_queue\b",
    r"\bdayh_queue\b",
    r"\bsubmit\w*\b",
    r"\bcompetition\b",
    r"\borganiser\b",
)

HARDCODED_LOCAL_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\wakhid|/(?:Users|home)/wakhid)",
    re.I,
)
POWERSHELL_BLOCK_RE = re.compile(r"```powershell\s*\n(.*?)```", re.S | re.I)
CLI_CMD_DEF_RE = re.compile(r'@app\.command\(\s*["\']([a-z0-9-]+)["\']\s*\)')
CLI_INVOCATION_RE = re.compile(r"-m\s+r303\s+([a-z0-9-]+)")
SCRIPT_REF_RE = re.compile(r"scripts[/\\]([a-zA-Z0-9_]+\.py)")


def validate_skill_dir(skill_dir: Path, cli_py: Path = CLI_PY) -> list[str]:
    """Return a list of validation error strings (empty list means PASS)."""
    errors: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return [f"Missing required entry point: {skill_md}"]

    text = skill_md.read_text(encoding="utf-8")

    # 1. Frontmatter fence
    if not text.startswith("---\n"):
        errors.append("SKILL.md does not start with YAML frontmatter '---'")
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        errors.append("SKILL.md frontmatter block is not closed")
        return errors
    fm = m.group(1)

    # 2. Required keys & name matching directory
    for key in ("name", "description"):
        if not re.search(rf"^{key}:", fm, re.M):
            errors.append(f"Missing frontmatter key: {key}")

    name_m = re.search(r"^name:\s*(\S+)", fm, re.M)
    if name_m:
        got = name_m.group(1)
        if got != skill_dir.name:
            errors.append(f"name must match directory ({skill_dir.name}), got {got}")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", got):
            errors.append(f"name has invalid characters: {got}")

    desc_m = re.search(r"^description:\s*>-\n(.*?)(?=^\w+:|\Z)", fm, re.M | re.S)
    if desc_m:
        body = " ".join(line.strip() for line in desc_m.group(1).splitlines()).strip()
        if len(body) < 120:
            errors.append(f"description too short ({len(body)} chars; need >= 120)")
        for token in ("r303", "judol", "pinjol", "phishing", "threat"):
            if token not in body.lower():
                errors.append(f"description missing production trigger token: {token}")
    else:
        errors.append("description must be in folded-block ('>-') form")

    # 3. Reference router integrity (no missing files, no orphans)
    ref_dir = skill_dir / "references"
    referenced = set(re.findall(r"references/([a-z0-9_]+\.md)", text))
    for ref in sorted(referenced):
        if not (ref_dir / ref).is_file():
            errors.append(f"Cited in SKILL.md but missing on disk: references/{ref}")

    on_disk = {p.name for p in ref_dir.glob("*.md")} if ref_dir.is_dir() else set()
    orphans = sorted(on_disk - referenced)
    if orphans:
        errors.append(f"Orphan reference files not cited in SKILL.md: {orphans}")

    install_md = skill_dir / "INSTALL.md"
    if not install_md.is_file():
        errors.append("Missing INSTALL.md packaging/bootstrap guide")

    # 4. Collect known CLI commands from r303/cli.py (if available)
    known_cmds: set[str] = set()
    if cli_py.is_file():
        known_cmds = set(CLI_CMD_DEF_RE.findall(cli_py.read_text(encoding="utf-8")))

    # 5. Per-file content hygiene checks
    files_to_check: list[tuple[str, Path]] = [("SKILL.md", skill_md)]
    if install_md.is_file():
        files_to_check.append(("INSTALL.md", install_md))
    for ref in sorted(on_disk):
        files_to_check.append((f"references/{ref}", ref_dir / ref))

    for label, path in files_to_check:
        content = path.read_text(encoding="utf-8")

        for marker in MOJIBAKE:
            if marker in content:
                errors.append(f"{label} contains double-encoding mojibake ({marker!r})")
                break
        if "\ufffd" in content:
            errors.append(f"{label} contains Unicode replacement character U+FFFD")
        if "\u2014" in content:
            errors.append(f"{label} contains forbidden em-dash (U+2014)")
        if "TODO" in content or "FIXME" in content or "<<<<" in content:
            errors.append(f"{label} contains unresolved placeholder (TODO/FIXME/<<<<)")
        if HARDCODED_LOCAL_PATH_RE.search(content):
            errors.append(f"{label} contains hardcoded local user path")

        for pat in FORBIDDEN_HACKATHON_TERMS:
            if re.search(pat, content, re.I):
                errors.append(f"{label} contains hackathon/submission term matching {pat!r}")

        for ps_block in POWERSHELL_BLOCK_RE.findall(content):
            if "<<" in ps_block:
                errors.append(f"{label} contains Bash heredoc ('<<') inside a PowerShell code block")
                break

        if known_cmds:
            for cmd in CLI_INVOCATION_RE.findall(content):
                if cmd not in known_cmds:
                    errors.append(f"{label} cites unknown CLI command '-m r303 {cmd}'")

        for scr in sorted(set(SCRIPT_REF_RE.findall(content))):
            if not (REPO_ROOT / "scripts" / scr).is_file():
                errors.append(f"{label} cites missing helper script 'scripts/{scr}'")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate the production r303 skill package.")
    parser.add_argument(
        "skill_dir",
        nargs="?",
        type=Path,
        default=DEFAULT_SKILL_DIR,
        help=f"Path to skill directory (default: {DEFAULT_SKILL_DIR})",
    )
    skill_dir = parser.parse_args().skill_dir.resolve()
    errors = validate_skill_dir(skill_dir)

    skill_md = skill_dir / "SKILL.md"
    if skill_md.is_file():
        text = skill_md.read_text(encoding="utf-8")
        refs = sorted(set(re.findall(r"references/([a-z0-9_]+\.md)", text)))
        print(f"SKILL.md: {len(text)} chars | references: {len(refs)} ({refs})")

    for err in errors:
        print(f"  FAIL: {err}")

    on_disk = list((skill_dir / "references").glob("*.md")) if (skill_dir / "references").is_dir() else []
    total_files = 1 + len(on_disk) + (1 if (skill_dir / "INSTALL.md").is_file() else 0)
    print(f"files checked: {total_files} | errors: {len(errors)}")
    print("RESULT:", "PASS" if not errors else "FAIL")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
