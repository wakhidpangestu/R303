"""Supervisor for a multi-day discovery run.

The pipeline must keep producing entries unattended until the submission window opens on
5 Dec 2026. A single long-lived process is fragile: a transient network error, an OOM kill, or
a laptop sleep can silently end it. This supervisor restarts discovery whenever it exits and
records why, so a multi-day run survives without a human watching the terminal.

Usage:
    python scripts/supervise.py                 # discovery only
    python scripts/supervise.py --with-dashboard # dashboard + discovery (single process)

Each restart is separated by a short backoff, and every incident is appended to
data/supervisor.log with a timestamp so a silent failure leaves evidence.
"""
from __future__ import annotations

import argparse
import datetime
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / "data" / "supervisor.log"
_VENV_CANDIDATES = (
    ROOT / ".venv" / "Scripts" / "python.exe",
    ROOT / ".venv" / "bin" / "python",
)
PY = next((p for p in _VENV_CANDIDATES if p.is_file()), Path(sys.executable))

BACKOFF_START = 5
BACKOFF_MAX = 120


def log(msg: str) -> None:
    stamp = datetime.datetime.now().isoformat(timespec="seconds")
    line = f"[{stamp}] {msg}"
    print(line, flush=True)
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-dashboard", action="store_true",
                    help="run `serve` (dashboard + discovery) instead of discovery only")
    ap.add_argument("--max-restarts", type=int, default=0, help="0 = unlimited")
    args = ap.parse_args()

    cmd = [str(PY), "-m", "r303", "serve" if args.with_dashboard else "continuous"]
    backoff = BACKOFF_START
    restarts = 0
    log(f"supervisor starting: {' '.join(cmd)}")

    while True:
        t0 = time.time()
        try:
            proc = subprocess.Popen(cmd, cwd=str(ROOT))
            rc = proc.wait()
        except KeyboardInterrupt:
            log("supervisor interrupted by operator; stopping child")
            try:
                proc.terminate()
            except Exception:
                pass
            return 0
        except Exception as exc:
            rc = -1
            log(f"failed to launch child: {type(exc).__name__}: {exc}")

        ran = time.time() - t0
        log(f"child exited rc={rc} after {ran:.0f}s")

        # A child that ran for a while is healthy; reset the backoff so a rare crash does not
        # inherit a long delay from an earlier outage.
        if ran > 600:
            backoff = BACKOFF_START

        restarts += 1
        if args.max_restarts and restarts >= args.max_restarts:
            log(f"reached max restarts ({args.max_restarts}); stopping")
            return rc

        log(f"restarting in {backoff}s (restart #{restarts})")
        try:
            time.sleep(backoff)
        except KeyboardInterrupt:
            log("supervisor interrupted during backoff; stopping")
            return 0
        backoff = min(backoff * 2, BACKOFF_MAX)


if __name__ == "__main__":
    raise SystemExit(main())
