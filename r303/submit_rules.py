"""Official IMPHNEN Anti-Judol submission rules, enforced before any link leaves this machine.

Source of truth: https://imphnen.dev/hackaton-anti-judol/info (quoted rules in the hackathon page).

* "Mode banyak sekaligus menerima satu link per baris, maksimal 20 link per kiriman,
   dengan jeda 3 detik antar kiriman."
* "Berbentuk http atau https tanpa port, tanpa nama pengguna atau kata sandi"
* "bukan alamat IP atau localhost, maksimal 300 karakter."
* "Catatan maksimal 140 karakter dan hanya berlaku untuk kiriman satu link."

These are hard limits, not tuning knobs: the driver refuses to post a payload that breaks any of them.

CRITICAL INVARIANT (Day-H lesson): ``violated_rules`` / ``validate_batch`` are called from the 24-hour
auto-post loop. They MUST NEVER raise on any input -- a single malformed URL must become a per-link
violation string, never an exception that kills the whole submit window. ``urllib.parse`` raises
``ValueError`` for ports ("Port could not be cast to integer value", "Port out of range 0-65535"),
so every ``urlsplit`` derived property is read defensively here.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit

from r303.normalize import canonicalize_url

# Verbatim limits from the official rules.
MAX_LINKS_PER_POST = 20
MIN_SECONDS_BETWEEN_POSTS = 3.0
MAX_CHARS_PER_LINK = 300
MAX_NOTE_CHARS = 140

# Defensive cap so one host cannot dominate a single post. Keep in sync with
# ``r303.db.MAX_PER_HOST_PER_BATCH`` (db.create_batch() enforces the same cap when reserving);
# the cap is re-checked here because the post path is the last line of defence before the form.
MAX_PER_HOST_PER_POST = 4


@dataclass(frozen=True, slots=True)
class RuleViolation:
    link: str
    reason: str


@dataclass(frozen=True, slots=True)
class ValidatedEntry:
    canonical_key: str          # recorded form, exactly as IMPHNEN normalizes it
    submitted_value: str        # what goes on the line: https://<canonical_key>


def _safe_urlsplit(cleaned: str) -> tuple[SplitResult | None, str | None]:
    """Parse defensively: return (parts, None) or (None, human_reason). Never raises.

    ``urlsplit``/``SplitResult.port`` raise ``ValueError`` on malformed authorities, which would
    otherwise propagate out of ``violated_rules`` and kill the submit loop.
    """
    if "\\" in cleaned:
        # Backslashes are not valid in an IMPHNEN submission and confuse the authority parser.
        return None, "mengandung karakter backslash (URL tidak valid)"

    has_scheme = cleaned.lower().startswith(("http://", "https://"))
    parse_target = cleaned if has_scheme else f"https://{cleaned}"
    try:
        parts = urlsplit(parse_target)
        # Touch every property that can raise before using the result.
        _ = parts.port
        _ = parts.hostname
        _ = parts.username
        _ = parts.password
    except ValueError:
        # Covers "Port could not be cast to integer value as 'abc'" and
        # "Port out of range 0-65535" as well as invalid IPv6 authorities.
        return None, "URL tidak valid atau ada port eksplisit"
    except Exception:
        return None, "URL tidak bisa diurai"
    return parts, None


def violated_rules(link: str) -> str | None:
    """Return the reason `link` would be rejected by the committee, or None when it is submission-safe.

    Never raises: malformed input is reported as a violation reason so one bad link can never abort
    a bulk post or the 24-hour submit loop.
    """
    if not isinstance(link, str):
        return "bukan teks"
    cleaned = link.strip()
    if not cleaned:
        return "kosong"
    if len(cleaned) > MAX_CHARS_PER_LINK:
        return f"melebihi {MAX_CHARS_PER_LINK} karakter"
    # Whitespace/control characters are always invalid in a submitted URL.
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return "mengandung spasi / karakter kontrol"

    parts, parse_reason = _safe_urlsplit(cleaned)
    if parts is None:
        return parse_reason or "URL tidak bisa diurai"

    if parts.scheme.lower() not in ("http", "https"):
        return "skema bukan http/https"
    try:
        explicit_port = parts.port is not None
    except ValueError:  # pragma: no cover - defensive, already probed in _safe_urlsplit
        return "ada port eksplisit"
    if explicit_port:
        return "ada port eksplisit"
    try:
        credentials = "@" in parts.netloc or parts.username is not None or parts.password is not None
    except ValueError:  # pragma: no cover - defensive
        credentials = "@" in (parts.netloc or "")
    if credentials:
        return "ada nama pengguna / kata sandi"
    host = (parts.hostname or "").strip(".")
    if not host:
        return "host kosong"
    if host == "localhost" or host.endswith((".local", ".localhost", ".internal", ".lan")):
        return "localhost / alamat internal"
    if _looks_like_ip(host):
        return "alamat IP, bukan domain"
    if "." not in host:
        return "bukan FQDN"

    # Final authority: the exact normalization the committee applies to the recorded form.
    try:
        norm = canonicalize_url(cleaned)
    except Exception:  # canonicalization bugs must never take the loop down either
        return "ditolak normalisasi IMPHNEN (URL tidak valid)"
    if norm is None:
        return "ditolak normalisasi IMPHNEN (bukan domain valid / > 300 karakter)"
    return None


def _looks_like_ip(host: str) -> bool:
    if host.startswith("[") and host.endswith("]"):
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:  # non-ASCII digit strings
            return True
    return ":" in host


def validate_batch(links: list[str]) -> tuple[list[str], list[RuleViolation]]:
    """Validate one bulk post. Enforces the 20-link ceiling, the per-host cap, and per-link format rules.

    Never raises: every rejected link is returned as a ``RuleViolation`` so the caller can log it,
    drop it, and keep posting the rest.
    """
    ok: list[str] = []
    bad: list[RuleViolation] = []
    seen: set[str] = set()
    per_host: dict[str, int] = {}
    try:
        candidates = list(links or [])
    except TypeError:
        return [], [RuleViolation(str(links), "daftar link tidak valid")]

    for raw in candidates:
        try:
            reason = violated_rules(raw)
        except Exception as exc:  # pragma: no cover - belt and braces, violated_rules must not raise
            bad.append(RuleViolation(str(raw), f"validasi gagal: {type(exc).__name__}"))
            continue
        if reason:
            bad.append(RuleViolation(str(raw), reason))
            continue
        try:
            norm = canonicalize_url(raw)
        except Exception:  # pragma: no cover - defensive
            norm = None
        if norm is None:
            bad.append(RuleViolation(str(raw), "ditolak normalisasi IMPHNEN"))
            continue
        if norm.canonical_key in seen:
            # Same recorded form twice in one post would be an instant self-duplicate.
            bad.append(RuleViolation(str(raw), "duplikat di dalam satu kiriman"))
            continue
        if per_host.get(norm.host, 0) >= MAX_PER_HOST_PER_POST:
            bad.append(
                RuleViolation(
                    str(raw),
                    f"melebihi batas {MAX_PER_HOST_PER_POST} entri per host dalam satu kiriman",
                )
            )
            continue
        seen.add(norm.canonical_key)
        per_host[norm.host] = per_host.get(norm.host, 0) + 1
        ok.append(f"https://{norm.canonical_key}")

    if len(ok) > MAX_LINKS_PER_POST:
        overflow = ok[MAX_LINKS_PER_POST:]
        ok = ok[:MAX_LINKS_PER_POST]
        bad.extend(RuleViolation(x, f"melebihi batas {MAX_LINKS_PER_POST} link per kiriman") for x in overflow)
    return ok, bad


def note_violation(note: str, link_count: int) -> str | None:
    """A note is only allowed on single-link posts, max 140 characters."""
    if not note:
        return None
    if not isinstance(note, str):
        return "catatan bukan teks"
    if link_count != 1:
        return f"catatan hanya berlaku untuk kiriman satu link (kiriman ini {link_count} link)"
    if len(note) > MAX_NOTE_CHARS:
        return f"catatan melebihi {MAX_NOTE_CHARS} karakter"
    return None


def spacing_ok(last_post_monotonic: float | None, now_monotonic: float) -> tuple[bool, float]:
    """Return (allowed, seconds_still_needed) for the mandatory 3-second gap between posts."""
    if last_post_monotonic is None:
        return True, 0.0
    elapsed = now_monotonic - last_post_monotonic
    if elapsed >= MIN_SECONDS_BETWEEN_POSTS:
        return True, 0.0
    return False, round(MIN_SECONDS_BETWEEN_POSTS - elapsed, 3)
