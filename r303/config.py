"""Central configuration, Windows UTF-8/Proactor guards, bounded subprocess runner, and binary resolution for R303 OS v3.1."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from dotenv import dotenv_values, load_dotenv


def ensure_windows_utf8_and_proactor() -> None:
    """Enforce UTF-8 stdio so Playwright/subprocesses/emojis never crash on Windows.

    Python 3.8+ already uses ProactorEventLoop by default on Windows, so we avoid
    calling the deprecated ``asyncio.get_event_loop_policy()`` /
    ``WindowsProactorEventLoopPolicy`` APIs.
    """
    os.environ.setdefault("PYTHONUTF8", "1")
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


ensure_windows_utf8_and_proactor()

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env", override=False)

DEFAULT_GO_BIN_DIR = Path.home() / "go" / "bin"

DEFAULT_DEEPSEEK_BASE_URL = "https://api.deepseek.com/v1"
ALLOWED_LLM_BASE_HOSTS: frozenset[str] = frozenset({
    "api.deepseek.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "openrouter.ai",
})


def is_allowed_llm_base_url(url: str) -> bool:
    """Allow only HTTPS endpoints on explicitly allowlisted LLM API hosts."""
    raw = (url or "").strip()
    if not raw:
        return False
    try:
        parts = urlsplit(raw)
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if parts.port not in (None, 443):
        return False
    host = (parts.hostname or "").strip().lower().rstrip(".")
    return host in ALLOWED_LLM_BASE_HOSTS


def _resolve_deepseek_base_url() -> str:
    raw = os.getenv("DEEPSEEK_BASE_URL", DEFAULT_DEEPSEEK_BASE_URL).strip() or DEFAULT_DEEPSEEK_BASE_URL
    return raw if is_allowed_llm_base_url(raw) else DEFAULT_DEEPSEEK_BASE_URL


def utf8_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    return env


@dataclass(slots=True)
class BoundedProcResult:
    lines: list[str]
    stderr: str
    returncode: int | None
    timed_out: bool
    elapsed_ms: int


_ACTIVE_PROCS_LOCK = threading.Lock()
_ACTIVE_PROCS: set[subprocess.Popen[Any]] = set()


def _kill_process_tree(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
            return
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


def kill_active_job_subprocesses() -> int:
    """Immediately terminate all active cancellable child subprocess trees (used by instant Stop)."""
    with _ACTIVE_PROCS_LOCK:
        procs = list(_ACTIVE_PROCS)
        _ACTIVE_PROCS.clear()
    killed = 0
    for p in procs:
        if p.poll() is None:
            _kill_process_tree(p)
            killed += 1
    return killed


def run_bounded_subprocess(
    cmd: list[str],
    *,
    stdin_text: str | None = None,
    timeout_sec: float = 12.0,
    max_lines: int = 250,
    cancellable: bool = False,
) -> BoundedProcResult:
    """Run an external CLI safely on Windows with DEVNULL/UTF-8 stdin, non-blocking line capture, and hard timeout."""
    t0 = time.perf_counter()
    lines: list[str] = []
    err_chunks: list[str] = []
    done_event = threading.Event()

    stdin_arg = subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

    proc = subprocess.Popen(
        cmd,
        stdin=stdin_arg,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=utf8_subprocess_env(),
        creationflags=creationflags,
    )
    if cancellable:
        with _ACTIVE_PROCS_LOCK:
            _ACTIVE_PROCS.add(proc)

    try:
        if stdin_text is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_text)
                proc.stdin.close()
            except Exception:
                pass

        def _read_stdout() -> None:
            try:
                assert proc.stdout is not None
                for raw_ln in proc.stdout:
                    s = raw_ln.strip()
                    if s:
                        lines.append(s)
                        if len(lines) >= max_lines:
                            done_event.set()
                            break
            except Exception:
                pass
            finally:
                done_event.set()

        def _read_stderr() -> None:
            try:
                assert proc.stderr is not None
                data = proc.stderr.read(4096)
                if data:
                    err_chunks.append(data)
            except Exception:
                pass

        t_out = threading.Thread(target=_read_stdout, daemon=True)
        t_err = threading.Thread(target=_read_stderr, daemon=True)
        t_out.start()
        t_err.start()

        finished_in_time = done_event.wait(timeout=max(1.0, float(timeout_sec)))
        timed_out = not finished_in_time

        if proc.poll() is None:
            _kill_process_tree(proc)
            try:
                proc.wait(timeout=1.5)
            except Exception:
                pass

        t_out.join(timeout=0.4)
        t_err.join(timeout=0.2)
    finally:
        if cancellable:
            with _ACTIVE_PROCS_LOCK:
                _ACTIVE_PROCS.discard(proc)

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return BoundedProcResult(
        lines=lines[:max_lines],
        stderr="".join(err_chunks).strip()[:500],
        returncode=proc.returncode,
        timed_out=timed_out and len(lines) < max_lines,
        elapsed_ms=elapsed_ms,
    )


def _resolve_path(env_key: str, default: Path) -> Path:
    val = os.getenv(env_key, "").strip()
    if not val:
        return default
    p = Path(val)
    return p if p.is_absolute() else (PROJECT_ROOT / p)


def resolve_binary(name: str, go_bin_dir: Path | None = None, allow_path_fallback: bool = True) -> str | None:
    """Resolve an external CLI binary cleanly, preferring GO_BIN_DIR with shutil.which fallback."""
    search_dir = go_bin_dir or _resolve_path("GO_BIN_DIR", DEFAULT_GO_BIN_DIR)
    base_name = name[:-4] if name.lower().endswith(".exe") else name
    if os.name == "nt":
        candidates = [f"{base_name}.exe", base_name]
    else:
        candidates = [base_name]

    for candidate in candidates:
        full = search_dir / candidate
        if full.is_file():
            return str(full)

    if allow_path_fallback:
        for candidate in candidates:
            found = shutil.which(candidate)
            if found:
                return found
    return None


def mask_secret(val: str) -> str:
    """Mask API secret safely for UI display (e.g. sk-****abcd) — never return raw secret."""
    s = (val or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:3]}****{s[-4:]}"


@dataclass(slots=True)
class Settings:
    project_root: Path = PROJECT_ROOT
    data_dir: Path = field(default_factory=lambda: _resolve_path("R303_DATA_DIR", PROJECT_ROOT / "data"))
    export_dir: Path = field(default_factory=lambda: _resolve_path("R303_EXPORT_DIR", PROJECT_ROOT / "data" / "exports"))
    db_path: Path = field(default_factory=lambda: _resolve_path("R303_DB_PATH", PROJECT_ROOT / "data" / "r303.db"))
    trustpositif_path: Path = field(
        default_factory=lambda: _resolve_path("R303_TRUSTPOSITIF_PATH", PROJECT_ROOT / "data" / "trustpositif_domains.txt")
    )
    go_bin_dir: Path = field(default_factory=lambda: _resolve_path("GO_BIN_DIR", DEFAULT_GO_BIN_DIR))

    # API Keys & endpoints
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip())
    gemini_model: str = field(default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash")
    deepseek_api_key: str = field(default_factory=lambda: os.getenv("DEEPSEEK_API_KEY", "").strip())
    deepseek_base_url: str = field(default_factory=_resolve_deepseek_base_url)
    deepseek_model: str = field(default_factory=lambda: os.getenv("DEEPSEEK_MODEL", "deepseek-chat").strip() or "deepseek-chat")
    urlscan_api_key: str = field(default_factory=lambda: os.getenv("URLSCAN_API_KEY", "").strip())
    netra_api_key: str = field(default_factory=lambda: os.getenv("NETRA_API_KEY", "").strip())
    h303_team_name: str = field(default_factory=lambda: os.getenv("H303_TEAM_NAME", "Tim R303").strip() or "Tim R303")
    h303_contact_email: str = field(
        default_factory=lambda: os.getenv("H303_CONTACT_EMAIL", "ketua@example.com").strip() or "ketua@example.com"
    )
    certstream_ws_url: str = field(
        default_factory=lambda: os.getenv("CERTSTREAM_WS_URL", "ws://127.0.0.1:8080/full-stream").strip()
        or "ws://127.0.0.1:8080/full-stream"
    )

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def pd_httpx_bin(self) -> str | None:
        resolved = resolve_binary("pd-httpx", self.go_bin_dir, allow_path_fallback=True)
        if resolved:
            return resolved
        # Fallback to Go httpx in GO_BIN_DIR only (never Python Scripts/httpx.exe)
        go_httpx = self.go_bin_dir / ("httpx.exe" if os.name == "nt" else "httpx")
        if go_httpx.is_file():
            return str(go_httpx)
        return None

    @property
    def subfinder_bin(self) -> str | None:
        return resolve_binary("subfinder.exe", self.go_bin_dir)

    @property
    def katana_bin(self) -> str | None:
        return resolve_binary("katana.exe", self.go_bin_dir)

    @property
    def dnsx_bin(self) -> str | None:
        return resolve_binary("dnsx.exe", self.go_bin_dir)

    @property
    def gau_bin(self) -> str | None:
        return resolve_binary("gau.exe", self.go_bin_dir)

    @property
    def xurlfind3r_bin(self) -> str | None:
        return resolve_binary("xurlfind3r.exe", self.go_bin_dir)

    @property
    def certstream_bin(self) -> str | None:
        return resolve_binary("certstream-server-go.exe", self.go_bin_dir)

    @property
    def has_ai(self) -> bool:
        return bool(self.deepseek_api_key or self.gemini_api_key)

    def reload_from_env(self) -> None:
        env_file = self.project_root / ".env"
        if env_file.is_file():
            load_dotenv(env_file, override=True)
        self.gemini_api_key = os.getenv("GEMINI_API_KEY", "").strip()
        self.gemini_model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        self.deepseek_api_key = os.getenv("DEEPSEEK_API_KEY", "").strip()
        self.deepseek_base_url = _resolve_deepseek_base_url()
        self.deepseek_model = os.getenv("DEEPSEEK_MODEL", "deepseek-chat").strip() or "deepseek-chat"
        self.urlscan_api_key = os.getenv("URLSCAN_API_KEY", "").strip()
        self.netra_api_key = os.getenv("NETRA_API_KEY", "").strip()
        self.h303_team_name = os.getenv("H303_TEAM_NAME", "Tim R303").strip() or "Tim R303"
        self.h303_contact_email = os.getenv("H303_CONTACT_EMAIL", "ketua@example.com").strip() or "ketua@example.com"

    def get_public_view(self) -> dict[str, Any]:
        return {
            "deepseek_api_key_masked": mask_secret(self.deepseek_api_key),
            "deepseek_configured": bool(self.deepseek_api_key),
            "deepseek_base_url": self.deepseek_base_url,
            "deepseek_model": self.deepseek_model,
            "gemini_api_key_masked": mask_secret(self.gemini_api_key),
            "gemini_configured": bool(self.gemini_api_key),
            "gemini_model": self.gemini_model,
            "urlscan_api_key_masked": mask_secret(self.urlscan_api_key),
            "urlscan_configured": bool(self.urlscan_api_key),
            "netra_api_key_masked": mask_secret(self.netra_api_key),
            "netra_configured": bool(self.netra_api_key),
            "h303_team_name": self.h303_team_name,
            "h303_contact_email": self.h303_contact_email,
            "has_ai": self.has_ai,
            "active_verifier_mode": (
                "Cloud LLM + Local Deep DOM Forensic Engine"
                if self.has_ai
                else "Local Deep DOM Forensic Engine READY"
            ),
            "db_path": str(self.db_path),
            "trustpositif_path": str(self.trustpositif_path),
        }

    def update_env_file(self, updates: dict[str, str]) -> dict[str, Any]:
        allowed_keys = {
            "DEEPSEEK_API_KEY",
            "DEEPSEEK_BASE_URL",
            "DEEPSEEK_MODEL",
            "GEMINI_API_KEY",
            "GEMINI_MODEL",
            "URLSCAN_API_KEY",
            "NETRA_API_KEY",
            "H303_TEAM_NAME",
            "H303_CONTACT_EMAIL",
        }
        env_file = self.project_root / ".env"
        raw_current = dotenv_values(env_file) if env_file.is_file() else {}
        current: dict[str, str] = {
            k: ("" if val is None else str(val))
            for k, val in raw_current.items()
            if k
        }

        for k, v in updates.items():
            if k not in allowed_keys or v is None:
                continue
            clean_v = str(v).strip().replace("\r", "").replace("\n", "")
            # Ignore masked placeholders echoed back unchanged from UI
            if "****" in clean_v:
                continue
            if k == "DEEPSEEK_BASE_URL" and clean_v:
                if not is_allowed_llm_base_url(clean_v):
                    allowed_list = ", ".join(sorted(ALLOWED_LLM_BASE_HOSTS))
                    raise ValueError(
                        f"Disallowed DEEPSEEK_BASE_URL {clean_v!r}: must use HTTPS on an allowlisted host ({allowed_list})"
                    )
            current[k] = clean_v
            os.environ[k] = clean_v

        lines = [f"{k}={'' if val is None else val}" for k, val in current.items() if k]
        env_file.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        self.reload_from_env()
        return self.get_public_view()


settings = Settings()
settings.ensure_dirs()
