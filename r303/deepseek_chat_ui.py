"""Self-contained dark chat UI for Hackathon 303 DeepSeek Netra Chat (/deepseek-chat)."""

from __future__ import annotations

DEEPSEEK_CHAT_HTML = r"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>R303 // DeepSeek Netra Chat</title>
  <style>
    :root {
      --canvas: #090B0E;
      --panel: #0D1015;
      --surface: #131820;
      --surface-2: #18202B;
      --border: #1E2530;
      --border-strong: #2C3646;
      --text: #E6EDF3;
      --muted: #8B949E;
      --accent: #10B981;
      --accent-hover: #059669;
      --accent-bg: rgba(16, 185, 129, 0.12);
      --accent-border: rgba(16, 185, 129, 0.35);
      --amber: #F59E0B;
      --amber-bg: rgba(245, 158, 11, 0.12);
      --amber-border: rgba(245, 158, 11, 0.35);
      --crimson: #EF4444;
      --crimson-bg: rgba(239, 68, 68, 0.12);
      --crimson-border: rgba(239, 68, 68, 0.35);
      --user-bg: #132520;
      --user-border: rgba(16, 185, 129, 0.28);
      --font-sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }

    * {
      box-sizing: border-box;
    }

    html, body {
      margin: 0;
      padding: 0;
      height: 100%;
      background: var(--canvas);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.5;
    }

    .app-shell {
      display: flex;
      flex-direction: column;
      height: 100vh;
      max-width: 1040px;
      margin: 0 auto;
      border-left: 1px solid var(--border);
      border-right: 1px solid var(--border);
      background: var(--panel);
    }

    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 12px 18px;
      border-bottom: 1px solid var(--border);
      background: var(--panel);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--accent);
      box-shadow: 0 0 10px rgba(16, 185, 129, 0.7);
      flex-shrink: 0;
    }

    .brand-title {
      font-weight: 700;
      font-size: 15px;
      letter-spacing: 0.02em;
    }

    .badges {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-family: var(--font-mono);
      font-size: 11.5px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
    }

    .pill.status-set {
      color: var(--accent);
      background: var(--accent-bg);
      border-color: var(--accent-border);
    }

    .pill.status-unset {
      color: var(--amber);
      background: var(--amber-bg);
      border-color: var(--amber-border);
    }

    .nav-link {
      color: var(--muted);
      text-decoration: none;
      font-size: 12px;
      padding: 4px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface);
      transition: color 0.15s ease, border-color 0.15s ease;
    }

    .nav-link:hover {
      color: var(--text);
      border-color: var(--border-strong);
    }

    .controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 10px 18px;
      border-bottom: 1px solid var(--border);
      background: var(--surface);
      font-size: 12.5px;
    }

    .controls-left, .controls-right {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 14px;
    }

    .toggle-label {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      cursor: pointer;
      color: var(--text);
      user-select: none;
    }

    .toggle-label input[type="checkbox"] {
      accent-color: var(--accent);
      width: 14px;
      height: 14px;
      cursor: pointer;
    }

    .temp-control {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: var(--muted);
    }

    .temp-control input[type="range"] {
      width: 90px;
      accent-color: var(--accent);
      cursor: pointer;
    }

    .temp-val {
      font-family: var(--font-mono);
      color: var(--text);
      min-width: 28px;
    }

    .usage-meta {
      font-family: var(--font-mono);
      font-size: 11.5px;
      color: var(--muted);
    }

    .btn-secondary {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      padding: 5px 11px;
      font-size: 12px;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease;
    }

    .btn-secondary:hover {
      background: #202A38;
      border-color: #3D4B61;
    }

    .chat-log {
      flex: 1;
      overflow-y: auto;
      padding: 20px 18px;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    .empty-state {
      margin: auto;
      max-width: 620px;
      text-align: center;
      padding: 24px 16px;
    }

    .empty-state h2 {
      margin: 0 0 8px 0;
      font-size: 18px;
      font-weight: 600;
      color: var(--text);
    }

    .empty-state p {
      margin: 0 0 18px 0;
      color: var(--muted);
      font-size: 13px;
    }

    .starter-grid {
      display: flex;
      flex-wrap: wrap;
      justify-content: center;
      gap: 8px;
    }

    .starter-chip {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border-strong);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 12.5px;
      cursor: pointer;
      transition: border-color 0.15s ease, background 0.15s ease;
    }

    .starter-chip:hover {
      border-color: var(--accent-border);
      background: var(--accent-bg);
    }

    .msg-row {
      display: flex;
      flex-direction: column;
      max-width: 86%;
    }

    .msg-row.user {
      align-self: flex-end;
      align-items: flex-end;
    }

    .msg-row.assistant {
      align-self: flex-start;
      align-items: flex-start;
    }

    .msg-role {
      font-family: var(--font-mono);
      font-size: 11px;
      color: var(--muted);
      margin-bottom: 4px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .msg-bubble {
      padding: 11px 14px;
      border-radius: 10px;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 13.5px;
      line-height: 1.55;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
    }

    .msg-row.user .msg-bubble {
      background: var(--user-bg);
      border-color: var(--user-border);
    }

    .msg-bubble pre {
      margin: 8px 0;
      padding: 10px 12px;
      border-radius: 6px;
      background: #090C10;
      border: 1px solid var(--border);
      overflow-x: auto;
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.45;
      white-space: pre;
    }

    .msg-bubble code {
      font-family: var(--font-mono);
      font-size: 12.5px;
      background: rgba(255, 255, 255, 0.06);
      padding: 1px 4px;
      border-radius: 4px;
    }

    .msg-bubble pre code {
      background: transparent;
      padding: 0;
    }

    .thinking {
      color: var(--muted);
      font-style: italic;
    }

    .error-banner {
      display: none;
      margin: 0 18px 8px 18px;
      padding: 9px 12px;
      border-radius: 8px;
      background: var(--crimson-bg);
      border: 1px solid var(--crimson-border);
      color: #FCA5A5;
      font-size: 12.5px;
    }

    .error-banner.visible {
      display: block;
    }

    .composer {
      display: flex;
      gap: 10px;
      padding: 12px 18px 16px 18px;
      border-top: 1px solid var(--border);
      background: var(--panel);
      align-items: flex-end;
    }

    .composer textarea {
      flex: 1;
      resize: none;
      min-height: 44px;
      max-height: 180px;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 13.5px;
      line-height: 1.45;
      outline: none;
    }

    .composer textarea:focus {
      border-color: var(--accent);
    }

    .btn-send {
      background: var(--accent);
      color: #04130D;
      font-weight: 600;
      border: none;
      border-radius: 8px;
      padding: 10px 18px;
      height: 44px;
      font-size: 13.5px;
      cursor: pointer;
      transition: background 0.15s ease, opacity 0.15s ease;
    }

    .btn-send:hover:not(:disabled) {
      background: var(--accent-hover);
      color: #FFFFFF;
    }

    .btn-send:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
  </style>
</head>
<body>
  <div class="app-shell">
    <header class="topbar">
      <div class="brand">
        <span class="brand-dot" aria-hidden="true"></span>
        <span class="brand-title">R303 // DeepSeek Netra Chat</span>
      </div>
      <div class="badges">
        <span class="pill" id="model-badge">deepseek/deepseek-v4.1-flash:uncensored @ api.netraruntime.com/v1</span>
        <span class="pill __NETRA_KEY_CLASS__" id="key-badge">NETRA_API_KEY: __NETRA_KEY_STATUS__</span>
        <a class="nav-link" href="/">Workbench</a>
      </div>
    </header>

    <section class="controls">
      <div class="controls-left">
        <label class="toggle-label">
          <input type="checkbox" id="with-context" checked />
          <span>Hackathon 303 Context (CONTEXT.md)</span>
        </label>
        <label class="temp-control">
          <span>Temp:</span>
          <input type="range" id="temperature" min="0" max="1.5" step="0.1" value="0.3" />
          <span class="temp-val" id="temp-val">0.3</span>
        </label>
      </div>
      <div class="controls-right">
        <span class="usage-meta" id="usage-meta">Ready | 28 RPM cap</span>
        <button type="button" class="btn-secondary" id="clear-btn">Clear Chat</button>
      </div>
    </section>

    <main class="chat-log" id="chat-log">
      <div class="empty-state" id="empty-state">
        <h2>DeepSeek v4.1 Flash Uncensored (Netra Runtime)</h2>
        <p>Localhost-only chat UI backed by server-side .env NETRA_API_KEY. Keys never leave the server.</p>
        <div class="starter-grid">
          <button type="button" class="starter-chip" data-prompt="Ringkas format wajib claims.json dan jebakan skor nol di Hackathon 303.">Cek aturan claims.json</button>
          <button type="button" class="starter-chip" data-prompt="Sebutkan item_code dengan poin 4 dan 5 serta bukti pasif minimal yang dibutuhkan.">Item skor tertinggi (4-5 poin)</button>
          <button type="button" class="starter-chip" data-prompt="Bagaimana strategi verifikasi klaster >= 10 domain dengan minimal 2 kelas sinyal independen?">Strategi klaster >= 10 domain</button>
        </div>
      </div>
    </main>

    <div class="error-banner" id="error-banner" role="alert"></div>

    <form class="composer" id="chat-form">
      <textarea id="prompt-input" rows="1" placeholder="Tulis pesan untuk DeepSeek via Netra... (Enter kirim, Shift+Enter baris baru)"></textarea>
      <button type="submit" class="btn-send" id="send-btn">Send</button>
    </form>
  </div>

  <script>
    (function () {
      "use strict";
      const CSRF_TOKEN = "__R303_CSRF_TOKEN__";
      const chatLog = document.getElementById("chat-log");
      const emptyState = document.getElementById("empty-state");
      const chatForm = document.getElementById("chat-form");
      const promptInput = document.getElementById("prompt-input");
      const sendBtn = document.getElementById("send-btn");
      const clearBtn = document.getElementById("clear-btn");
      const withContextEl = document.getElementById("with-context");
      const tempEl = document.getElementById("temperature");
      const tempValEl = document.getElementById("temp-val");
      const usageMetaEl = document.getElementById("usage-meta");
      const errorBanner = document.getElementById("error-banner");

      let history = [];
      let inFlight = false;

      function showError(msg) {
        if (!msg) {
          errorBanner.textContent = "";
          errorBanner.classList.remove("visible");
          return;
        }
        errorBanner.textContent = msg;
        errorBanner.classList.add("visible");
      }

      function autoResize() {
        promptInput.style.height = "auto";
        promptInput.style.height = Math.min(promptInput.scrollHeight, 180) + "px";
      }

      function renderFormattedText(container, text) {
        const parts = String(text || "").split("```");
        for (let i = 0; i < parts.length; i++) {
          const segment = parts[i];
          if (i % 2 === 1) {
            const pre = document.createElement("pre");
            const code = document.createElement("code");
            const firstNl = segment.indexOf("\n");
            if (firstNl !== -1 && segment.slice(0, firstNl).trim().length <= 20) {
              code.textContent = segment.slice(firstNl + 1);
            } else {
              code.textContent = segment;
            }
            pre.appendChild(code);
            container.appendChild(pre);
          } else if (segment) {
            const span = document.createElement("span");
            span.textContent = segment;
            container.appendChild(span);
          }
        }
      }

      function appendMessage(role, content, isThinking) {
        if (emptyState) {
          emptyState.style.display = "none";
        }
        const row = document.createElement("div");
        row.className = "msg-row " + role;

        const label = document.createElement("div");
        label.className = "msg-role";
        label.textContent = role === "user" ? "You" : "DeepSeek (Netra)";

        const bubble = document.createElement("div");
        bubble.className = "msg-bubble" + (isThinking ? " thinking" : "");
        if (isThinking) {
          bubble.textContent = content;
        } else {
          renderFormattedText(bubble, content);
        }

        row.appendChild(label);
        row.appendChild(bubble);
        chatLog.appendChild(row);
        chatLog.scrollTop = chatLog.scrollHeight;
        return row;
      }

      async function sendMessage(rawText) {
        const text = String(rawText || "").trim();
        if (!text || inFlight) {
          return;
        }
        showError("");
        inFlight = true;
        sendBtn.disabled = true;

        history.push({ role: "user", content: text });
        appendMessage("user", text, false);
        promptInput.value = "";
        autoResize();

        const thinkingRow = appendMessage("assistant", "Menghubungi api.netraruntime.com...", true);

        try {
          const resp = await fetch("/api/h303/deepseek-chat", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-R303-Token": CSRF_TOKEN
            },
            body: JSON.stringify({
              messages: history,
              with_context: Boolean(withContextEl.checked),
              temperature: parseFloat(tempEl.value || "0.3")
            })
          });

          const data = await resp.json().catch(function () { return {}; });
          thinkingRow.remove();

          if (!resp.ok || !data.ok) {
            history.pop();
            const errMsg = data.detail || data.error || ("HTTP " + resp.status);
            showError("Request gagal: " + errMsg);
            return;
          }

          const reply = String(data.reply || "");
          history.push({ role: "assistant", content: reply });
          appendMessage("assistant", reply, false);

          const u = data.usage || {};
          const totalTok = Number(u.total_tokens || 0);
          if (totalTok > 0) {
            usageMetaEl.textContent =
              "Tokens: prompt=" + Number(u.prompt_tokens || 0) +
              " completion=" + Number(u.completion_tokens || 0) +
              " total=" + totalTok;
          } else {
            usageMetaEl.textContent = "Reply received | 28 RPM cap";
          }
        } catch (err) {
          thinkingRow.remove();
          history.pop();
          showError("Network error: " + String(err && err.message ? err.message : err));
        } finally {
          inFlight = false;
          sendBtn.disabled = false;
          promptInput.focus();
        }
      }

      tempEl.addEventListener("input", function () {
        tempValEl.textContent = Number(tempEl.value).toFixed(1);
      });

      promptInput.addEventListener("input", autoResize);
      promptInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" && !ev.shiftKey) {
          ev.preventDefault();
          sendMessage(promptInput.value);
        }
      });

      chatForm.addEventListener("submit", function (ev) {
        ev.preventDefault();
        sendMessage(promptInput.value);
      });

      clearBtn.addEventListener("click", function () {
        if (inFlight) {
          return;
        }
        history = [];
        showError("");
        usageMetaEl.textContent = "Ready | 28 RPM cap";
        Array.from(chatLog.querySelectorAll(".msg-row")).forEach(function (el) {
          el.remove();
        });
        if (emptyState) {
          emptyState.style.display = "";
        }
        promptInput.focus();
      });

      document.querySelectorAll(".starter-chip").forEach(function (btn) {
        btn.addEventListener("click", function () {
          const p = btn.getAttribute("data-prompt") || "";
          if (p) {
            sendMessage(p);
          }
        });
      });
    })();
  </script>
</body>
</html>
"""
