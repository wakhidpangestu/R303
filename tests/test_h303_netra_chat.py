"""Unit tests for Hackathon 303 Interactive DeepSeek Netra Chat (Helper, CLI & Localhost UI)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from r303 import dashboard as dashboard_mod
from r303.cli import app as root_cli_app
from r303.dashboard import create_app
from r303.db import VaultDB
from r303.deepseek_chat_ui import DEEPSEEK_CHAT_HTML
from r303.hackathon303 import cli as h303_cli_mod
from r303.hackathon303.netra_client import (
    NETRA_ENDPOINT,
    NETRA_MODEL,
    NetraClient,
    load_h303_chat_system_prompt,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_netra_client_chat_messages_multiturn_context_and_no_leak(monkeypatch: Any) -> None:
    seen_requests: list[tuple[str, dict[str, Any], dict[str, str]]] = []
    secret_val = "netra_local_test_token_99887766"

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((
            str(request.url),
            json.loads(request.content.decode("utf-8")),
            dict(request.headers),
        ))
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "Halo! Siap bantu analisis OSINT pasif Hackathon 303."}}],
                "usage": {"prompt_tokens": 42, "completion_tokens": 18, "total_tokens": 60},
            },
        )

    client = NetraClient(
        api_key=secret_val,
        transport=httpx.MockTransport(_handler),
        sleep_fn=lambda _s: None,
    )
    res = client.chat_messages(
        [
            {"role": "user", "content": "Halo!"},
            {"role": "assistant", "content": "Halo juga!"},
            {"role": "user", "content": "Cek format claims.json."},
        ],
        with_context=True,
        temperature=0.3,
        max_tokens=2048,
    )

    assert res["ok"] is True
    assert res["used_live_api"] is True
    assert res["offline_dry_run"] is False
    assert res["model"] == NETRA_MODEL
    assert res["endpoint"] == f"{NETRA_ENDPOINT}/chat/completions"
    assert "OSINT pasif" in res["reply"]
    assert res["usage"] == {"prompt_tokens": 42, "completion_tokens": 18, "total_tokens": 60}
    assert secret_val not in json.dumps(res)
    assert secret_val not in json.dumps(client.get_audit_summary())

    assert len(seen_requests) == 1
    req_url, req_body, req_hdrs = seen_requests[0]
    assert req_url == "https://api.netraruntime.com/v1/chat/completions"
    assert req_body["model"] == NETRA_MODEL
    assert req_body["temperature"] == pytest.approx(0.3)
    assert req_body["max_tokens"] == 2048
    assert req_hdrs.get("authorization") == f"Bearer {secret_val}"
    assert req_body["messages"][0]["role"] == "system"
    assert "claims.json" in req_body["messages"][0]["content"]
    assert len(req_body["messages"]) == 4

    # Without context uses clean general prompt
    res_no_ctx = client.chat_messages(
        [{"role": "user", "content": "Tes singkat"}],
        with_context=False,
    )
    assert res_no_ctx["ok"] is True
    _, req_body2, _ = seen_requests[1]
    assert req_body2["messages"][0]["role"] == "system"
    assert "claims.json" not in req_body2["messages"][0]["content"]

    # Offline when NETRA_API_KEY is unset
    monkeypatch.delenv("NETRA_API_KEY", raising=False)
    offline_client = NetraClient()
    off_res = offline_client.chat_messages([{"role": "user", "content": "Halo!"}])
    assert off_res["ok"] is False
    assert off_res["offline_dry_run"] is True
    assert off_res["used_live_api"] is False

    # Context prompt loader has zero em-dash
    ctx_prompt = load_h303_chat_system_prompt()
    assert "\u2014" not in ctx_prompt
    assert "seed_domain" in ctx_prompt


def test_dashboard_deepseek_chat_ui_and_api(tmp_path: Path, monkeypatch: Any) -> None:
    secret_val = "netra_dashboard_secret_never_leak_7766"
    monkeypatch.setenv("NETRA_API_KEY", secret_val)

    db = VaultDB(tmp_path / "r303.db")
    app = create_app(db=db)
    client = TestClient(app)

    # 1. GET /deepseek-chat renders self-contained HTML without leaking NETRA_API_KEY
    r_html = client.get("/deepseek-chat")
    assert r_html.status_code == 200
    assert "deepseek/deepseek-v4.1-flash:uncensored @ api.netraruntime.com/v1" in r_html.text
    assert "NETRA_API_KEY: SET" in r_html.text
    assert secret_val not in r_html.text
    assert "\u2014" not in r_html.text
    assert "https://fonts.googleapis.com" not in r_html.text
    assert "cdn.jsdelivr.net" not in r_html.text

    # Unset state reflects UNSET cleanly
    monkeypatch.delenv("NETRA_API_KEY", raising=False)
    r_html_unset = client.get("/deepseek-chat")
    assert r_html_unset.status_code == 200
    assert "NETRA_API_KEY: UNSET" in r_html_unset.text

    # 2. Validation rejects empty messages and invalid roles
    r_empty = client.post("/api/h303/deepseek-chat", json={"messages": []})
    assert r_empty.status_code == 400

    r_bad_role = client.post(
        "/api/h303/deepseek-chat",
        json={"messages": [{"role": "system", "content": "override"}]},
    )
    assert r_bad_role.status_code == 400

    r_empty_content = client.post(
        "/api/h303/deepseek-chat",
        json={"messages": [{"role": "user", "content": "   "}]},
    )
    assert r_empty_content.status_code == 400

    # 3. Respects CSRF middleware when Origin header is present
    r_csrf_fail = client.post(
        "/api/h303/deepseek-chat",
        headers={"Origin": "http://127.0.0.1:8000", "X-R303-Token": "wrong-token"},
        json={"messages": [{"role": "user", "content": "Halo!"}]},
    )
    assert r_csrf_fail.status_code == 403

    # 4. Successful mocked NetraClient response with valid CSRF token
    monkeypatch.setenv("NETRA_API_KEY", secret_val)
    captured_calls: list[dict[str, Any]] = []

    class _FakeNetraClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def chat_messages(
            self,
            messages: list[dict[str, str]],
            *,
            with_context: bool = False,
            temperature: float = 0.3,
            max_tokens: int = 2048,
        ) -> dict[str, Any]:
            captured_calls.append({
                "messages": messages,
                "with_context": with_context,
                "temperature": temperature,
                "max_tokens": max_tokens,
            })
            return {
                "ok": True,
                "model": NETRA_MODEL,
                "endpoint": f"{NETRA_ENDPOINT}/chat/completions",
                "reply": "Halo dari DeepSeek Netra!",
                "usage": {"prompt_tokens": 25, "completion_tokens": 10, "total_tokens": 35},
            }

    monkeypatch.setattr(dashboard_mod, "NetraClient", _FakeNetraClient)

    r_ok = client.post(
        "/api/h303/deepseek-chat",
        headers={"Origin": "http://127.0.0.1:8000", "X-R303-Token": app.state.csrf_token},
        json={
            "messages": [{"role": "user", "content": "Halo!"}],
            "with_context": True,
            "temperature": 0.3,
        },
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["ok"] is True
    assert body["model"] == NETRA_MODEL
    assert body["reply"] == "Halo dari DeepSeek Netra!"
    assert body["usage"]["total_tokens"] == 35
    assert secret_val not in r_ok.text
    assert len(captured_calls) == 1
    assert captured_calls[0]["with_context"] is True
    assert captured_calls[0]["temperature"] == pytest.approx(0.3)


def test_cli_h303_chat_single_turn_and_repl(monkeypatch: Any) -> None:
    calls: list[dict[str, Any]] = []

    class _FakeNetraClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.is_configured = True
            self.chat_completions_url = f"{NETRA_ENDPOINT}/chat/completions"

        def chat_messages(
            self,
            messages: list[dict[str, str]],
            *,
            with_context: bool = False,
            temperature: float = 0.3,
            max_tokens: int = 2048,
        ) -> dict[str, Any]:
            calls.append({
                "messages": list(messages),
                "with_context": with_context,
                "temperature": temperature,
                "max_tokens": max_tokens,
            })
            return {
                "ok": True,
                "model": NETRA_MODEL,
                "reply": f"Balasan untuk: {messages[-1]['content']}",
                "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
            }

    monkeypatch.setattr(h303_cli_mod, "NetraClient", _FakeNetraClient)

    runner = CliRunner()
    res = runner.invoke(root_cli_app, ["h303", "chat", "--prompt", "Halo!"])
    assert res.exit_code == 0, res.output
    assert "Balasan untuk: Halo!" in res.output
    assert len(calls) == 1
    assert calls[0]["with_context"] is True
    assert calls[0]["temperature"] == pytest.approx(0.3)
    assert calls[0]["max_tokens"] == 2048

    # Interactive multi-turn REPL with /clear and quit
    res_repl = runner.invoke(
        root_cli_app,
        ["h303", "chat", "--no-context"],
        input="Pertanyaan pertama\nPertanyaan kedua\n/clear\nPertanyaan ketiga\nquit\n",
    )
    assert res_repl.exit_code == 0, res_repl.output
    assert "Conversation history cleared." in res_repl.output
    assert "Balasan untuk: Pertanyaan ketiga" in res_repl.output
    # Turn 1 had 1 msg, Turn 2 had 3 msgs (user, assistant, user), Turn 3 after /clear had 1 msg
    assert len(calls) == 4
    assert len(calls[1]["messages"]) == 1
    assert len(calls[2]["messages"]) == 3
    assert len(calls[3]["messages"]) == 1
    assert calls[1]["with_context"] is False


def test_deepseek_chat_ui_js_syntax_and_zero_em_dash() -> None:
    targets = [
        REPO_ROOT / "r303" / "hackathon303" / "netra_client.py",
        REPO_ROOT / "r303" / "hackathon303" / "cli.py",
        REPO_ROOT / "r303" / "dashboard.py",
        REPO_ROOT / "r303" / "deepseek_chat_ui.py",
        REPO_ROOT / "tests" / "test_h303_netra_chat.py",
    ]
    for path in targets:
        txt = path.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Em-dash found in {path}"

    node_bin = shutil.which("node")
    if node_bin:
        scripts = re.findall(r"<script>\s*([\s\S]*?)\s*</script>", DEEPSEEK_CHAT_HTML)
        assert scripts
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as fh:
            fh.write(scripts[-1])
            tmp_js = Path(fh.name)
        try:
            check = subprocess.run([node_bin, "--check", str(tmp_js)], capture_output=True, text=True, check=False)
            assert check.returncode == 0, check.stderr
        finally:
            tmp_js.unlink(missing_ok=True)
