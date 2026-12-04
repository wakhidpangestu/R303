"""Thread-safe real-time terminal telemetry ring buffer for R303 OS v3.0."""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any

_LOCK = threading.Lock()
_SEQ = 0
_BUFFER: deque[dict[str, Any]] = deque(maxlen=800)


def _now_hms() -> str:
    now = datetime.now(timezone.utc).astimezone()
    return now.strftime("%H:%M:%S.") + f"{now.microsecond // 1000:03d}"


def emit_log(source: str, msg: str, level: str = "INFO") -> dict[str, Any]:
    """Append a structured real-time execution log entry for the Live Terminal Drawer."""
    global _SEQ
    clean_msg = " ".join(str(msg or "").split())[:420]
    with _LOCK:
        _SEQ += 1
        entry = {
            "id": _SEQ,
            "ts": _now_hms(),
            "source": str(source or "system").lower()[:24],
            "level": str(level or "INFO").upper()[:12],
            "msg": clean_msg,
        }
        _BUFFER.append(entry)
        return entry


def get_logs_since(since_id: int = 0, limit: int = 200) -> list[dict[str, Any]]:
    with _LOCK:
        items = [e for e in _BUFFER if e["id"] > since_id]
        return items[-limit:]


def clear_logs() -> int:
    with _LOCK:
        cnt = len(_BUFFER)
        _BUFFER.clear()
        return cnt


# Seed initial system readiness telemetry on startup
emit_log("system", "R303 OS // v3.2 Threat Intelligence Workbench initialized (100% Passive OSINT mode)", "INFO")
