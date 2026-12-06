"""Final state check after the R303 rename and repo creation."""
from __future__ import annotations

import subprocess
import sys

from r303.db import VaultDB

c = VaultDB().quick_counts()
print(f"VAULT      total={c['total']:,}  siap_submit={c['ready']:,}  "
      f"terverifikasi={c['verified']:,}")

log = subprocess.run(["git", "log", "--oneline"], capture_output=True, text=True).stdout
print(f"GIT        commits={len(log.strip().splitlines())}")

st = subprocess.run(["git", "status", "-sb"], capture_output=True, text=True).stdout
print(f"BRANCH     {st.splitlines()[0] if st.strip() else '(clean)'}")

remote = subprocess.run(["git", "remote", "get-url", "origin"],
                        capture_output=True, text=True).stdout.strip()
print(f"REMOTE     {remote}")

print(f"PYTEST     ", end="")
r = subprocess.run([sys.executable, "-m", "pytest", "-q"], capture_output=True, text=True)
tail = [ln for ln in r.stdout.strip().splitlines() if ln.strip()]
print(tail[-1] if tail else f"rc={r.returncode}")
