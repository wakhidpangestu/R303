"""R303 OS // v3.2 Frontend Workbench Template (WebGL Three.js 3D Unified Network & Pathway Explorer)."""

from __future__ import annotations

WORKBENCH_HTML = r"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>R303 // v3.2 | R303 Anti-Judol Workbench &amp; 3D Network Explorer</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
  <script src="/static/vendor/three.min.js"></script>
  <style>
    :root {
      --canvas: #090B0E;
      --panel: #0D1015;
      --surface: #131820;
      --border: #1E2530;
      --text: #E6EDF3;
      --muted: #8B949E;
      --accent: #10B981;
      --accent-hover: #059669;
      --accent-bg: rgba(16, 185, 129, 0.10);
      --accent-border: rgba(16, 185, 129, 0.32);
      --amber: #F59E0B;
      --amber-bg: rgba(245, 158, 11, 0.10);
      --amber-border: rgba(245, 158, 11, 0.32);
      --crimson: #EF4444;
      --crimson-bg: rgba(239, 68, 68, 0.10);
      --crimson-border: rgba(239, 68, 68, 0.32);
      --slate: #64748B;
      --slate-bg: rgba(100, 116, 139, 0.12);
      --slate-border: rgba(100, 116, 139, 0.32);
      --ice: #38BDF8;
      --ice-bg: rgba(56, 189, 248, 0.10);
      --ice-border: rgba(56, 189, 248, 0.32);
      --r-panel: 6px;
      --r-ctrl: 4px;
      --r-pill: 999px;
      --sans: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      height: 100%;
      background: var(--canvas);
      color: var(--text);
      font-family: var(--sans);
      font-size: 13px;
      line-height: 1.45;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }
    .mono, code, pre, .num {
      font-family: var(--mono);
      font-variant-numeric: tabular-nums;
    }
    ::-webkit-scrollbar { width: 6px; height: 6px; }
    ::-webkit-scrollbar-track { background: var(--canvas); }
    ::-webkit-scrollbar-thumb { background: #263040; border-radius: var(--r-pill); }
    ::-webkit-scrollbar-thumb:hover { background: #364358; }

    @keyframes pulseDot {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.45; transform: scale(0.86); }
    }

    /* Toast Notifications */
    .toast-stack {
      position: fixed;
      bottom: 44px;
      right: 16px;
      z-index: 999;
      display: flex;
      flex-direction: column;
      gap: 6px;
      pointer-events: none;
      max-width: 310px;
    }
    .toast-item {
      pointer-events: auto;
      background: #0F141B;
      border: 1px solid var(--accent-border);
      border-left: 3px solid var(--accent);
      border-radius: var(--r-panel);
      padding: 9px 12px;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
      font-size: 12px;
    }
    .toast-item.warn { border-color: var(--amber-border); border-left-color: var(--amber); }
    .toast-item.err { border-color: var(--crimson-border); border-left-color: var(--crimson); }
    .toast-title { font-family: var(--mono); font-size: 11px; font-weight: 600; color: var(--text); margin-bottom: 2px; }
    .toast-msg { font-size: 11.5px; color: var(--muted); }

    /* App Shell */
    .app-shell {
      display: grid;
      grid-template-columns: 228px minmax(0, 1fr);
      height: 100vh;
      width: 100%;
      overflow: hidden;
    }
    .left-rail {
      background: var(--panel);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      height: 100vh;
      overflow-y: auto;
      user-select: none;
    }
    .rail-brand {
      padding: 16px 16px 14px;
      border-bottom: 1px solid var(--border);
    }
    .brand-title {
      font-size: 15px;
      font-weight: 700;
      letter-spacing: 0.03em;
      color: var(--text);
      display: flex;
      align-items: baseline;
      gap: 6px;
    }
    .brand-ver {
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 500;
      color: var(--muted);
    }
    .engine-status {
      margin-top: 8px;
      display: flex;
      align-items: center;
      gap: 7px;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 500;
      color: var(--accent);
      letter-spacing: 0.04em;
    }
    .status-dot {
      width: 7px;
      height: 7px;
      border-radius: var(--r-pill);
      background: var(--accent);
      flex-shrink: 0;
    }
    .status-dot.busy {
      background: var(--amber);
      animation: pulseDot 1.1s infinite ease-in-out;
    }
    .active-task-pill {
      margin-top: 6px;
      padding: 3px 8px;
      border-radius: var(--r-pill);
      background: var(--amber-bg);
      border: 1px solid var(--amber-border);
      color: var(--amber);
      font-family: var(--mono);
      font-size: 10.5px;
      display: none;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .nav-list {
      padding: 10px 8px;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .nav-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 10px;
      border-radius: var(--r-ctrl);
      border: 1px solid transparent;
      color: var(--muted);
      text-decoration: none;
      font-size: 12.5px;
      font-weight: 500;
      cursor: pointer;
      transition: background 0.12s, color 0.12s, border-color 0.12s;
    }
    .nav-item:hover {
      background: var(--surface);
      color: var(--text);
    }
    .nav-item.active {
      background: var(--accent-bg);
      border-color: var(--accent-border);
      color: var(--text);
    }
    .nav-item.active svg { color: var(--accent); }
    .nav-left {
      display: flex;
      align-items: center;
      gap: 9px;
      min-width: 0;
    }
    .nav-left span {
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .nav-count {
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--muted);
      padding: 1px 6px;
      border-radius: var(--r-pill);
      background: var(--surface);
      border: 1px solid var(--border);
      font-variant-numeric: tabular-nums;
    }
    .nav-item.active .nav-count {
      color: var(--accent);
      border-color: var(--accent-border);
      background: rgba(16, 185, 129, 0.08);
    }

    .rail-footer {
      padding: 12px 14px;
      border-top: 1px solid var(--border);
      font-family: var(--mono);
      font-size: 10.5px;
      color: var(--muted);
      display: flex;
      flex-direction: column;
      gap: 5px;
    }
    .rail-foot-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .ok-txt { color: var(--accent); }

    /* Main Column */
    .main-col {
      display: flex;
      flex-direction: column;
      height: 100vh;
      min-width: 0;
      overflow: hidden;
    }
    .top-strip {
      height: 52px;
      min-height: 52px;
      background: var(--panel);
      border-bottom: 1px solid var(--border);
      padding: 0 16px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .telemetry-pills {
      display: flex;
      align-items: center;
      gap: 7px;
      flex-wrap: nowrap;
      overflow-x: auto;
      min-width: 0;
    }
    .tel-pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 4px 8px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--r-ctrl);
      font-family: var(--mono);
      font-size: 11px;
      white-space: nowrap;
      color: var(--muted);
      cursor: pointer;
      transition: border-color 0.12s, background 0.12s, color 0.12s;
    }
    .tel-pill:hover {
      border-color: var(--accent-border);
      background: #171F2A;
      color: var(--text);
    }
    .tel-pill strong { color: var(--text); font-weight: 600; }
    .tel-pill.t1 { border-color: var(--accent-border); background: var(--accent-bg); }
    .tel-pill.t1 strong { color: var(--accent); }
    .top-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
      max-width: 100%;
    }

    /* Realtime server-push indicator (fed by /ws/live) */
    .live-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 9px;
      border-radius: var(--r-pill);
      border: 1px solid var(--border);
      background: var(--surface);
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 600;
      letter-spacing: 0.04em;
      color: var(--muted);
      white-space: nowrap;
      transition: border-color 0.15s, color 0.15s, background 0.15s;
    }
    .live-badge .live-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--slate);
      flex-shrink: 0;
    }
    .live-badge.is-live {
      color: var(--accent);
      border-color: var(--accent-border);
      background: var(--accent-bg);
    }
    .live-badge.is-live .live-dot {
      background: var(--accent);
      box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.65);
      animation: livePulse 1.6s ease-out infinite;
    }
    .live-badge.is-warn {
      color: var(--amber);
      border-color: var(--amber-border);
      background: var(--amber-bg);
    }
    .live-badge.is-warn .live-dot { background: var(--amber); }
    .live-badge.is-down {
      color: var(--crimson);
      border-color: var(--crimson-border);
      background: var(--crimson-bg);
    }
    .live-badge.is-down .live-dot { background: var(--crimson); }
    .live-badge .live-meta { color: var(--muted); font-weight: 500; }
    @keyframes livePulse {
      0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.55); }
      70% { box-shadow: 0 0 0 7px rgba(16, 185, 129, 0); }
      100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
    }

    /* Controls & Buttons */
    button, .btn {
      font-family: var(--sans);
      font-size: 12px;
      font-weight: 500;
      padding: 6px 12px;
      border-radius: var(--r-ctrl);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      text-decoration: none;
      white-space: nowrap;
      transition: background 0.12s, border-color 0.12s;
    }
    button:hover:not(:disabled), .btn:hover {
      border-color: #334054;
      background: #19202B;
    }
    button:disabled { opacity: 0.48; cursor: not-allowed; }
    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #04120C;
      font-weight: 600;
    }
    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
      color: #FFFFFF;
    }
    .btn-subtle-emerald {
      background: var(--accent-bg);
      border-color: var(--accent-border);
      color: var(--accent);
    }
    .btn-subtle-emerald:hover:not(:disabled) {
      background: rgba(16, 185, 129, 0.18);
      border-color: var(--accent);
    }
    .btn-danger {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
      color: var(--crimson);
    }
    .btn-danger.solid {
      background: var(--crimson);
      border-color: var(--crimson);
      color: #FFFFFF;
      font-weight: 600;
    }
    .btn-amber {
      background: var(--amber-bg);
      border-color: var(--amber-border);
      color: var(--amber);
    }
    .btn-xs { padding: 3px 8px; font-size: 11px; }
    .icon-btn { padding: 5px; width: 26px; height: 26px; }

    input, select, textarea {
      background: var(--canvas);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: var(--r-ctrl);
      padding: 6px 10px;
      font-family: var(--sans);
      font-size: 12px;
      outline: none;
    }
    input:focus, select:focus, textarea:focus {
      border-color: var(--accent);
    }

    /* Workspace Content Area */
    .workspace-scroll {
      flex: 1;
      overflow-y: auto;
      overflow-x: hidden;
      padding: 14px 16px 56px;
      min-height: 0;
    }
    .main-col.drawer-open .workspace-scroll {
      padding-bottom: 180px;
    }
    .ws-view { display: none; }
    .ws-view.active { display: block; }

    .panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 14px;
    }
    .panel-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 12px;
      flex-wrap: wrap;
    }
    .panel-title {
      margin: 0;
      font-size: 13.5px;
      font-weight: 600;
      color: var(--text);
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .sec-sub {
      font-size: 11.5px;
      color: var(--muted);
    }

    /* Badges & Target Chips */
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 7px;
      border-radius: var(--r-pill);
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 500;
      border: 1px solid transparent;
      white-space: nowrap;
      font-variant-numeric: tabular-nums;
    }
    .b-emerald { color: var(--accent); background: var(--accent-bg); border-color: var(--accent-border); }
    .b-amber { color: var(--amber); background: var(--amber-bg); border-color: var(--amber-border); }
    .b-crimson { color: var(--crimson); background: var(--crimson-bg); border-color: var(--crimson-border); }
    .b-slate { color: #94A3B8; background: var(--slate-bg); border-color: var(--slate-border); }
    .b-ice { color: var(--ice); background: var(--ice-bg); border-color: var(--ice-border); }

    .target-chip {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 8px;
      border-radius: var(--r-ctrl);
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--ice);
      font-family: var(--mono);
      font-size: 11px;
      cursor: pointer;
      transition: border-color 0.12s, background 0.12s;
      max-width: 260px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .target-chip:hover {
      border-color: var(--ice);
      background: var(--ice-bg);
    }

    /* Pipeline Stepper */
    .stepper-bar {
      display: flex;
      flex-wrap: nowrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 9px 14px;
      margin-bottom: 14px;
      overflow-x: auto;
    }
    .step-node {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 5px 11px;
      border-radius: var(--r-ctrl);
      border: 1px solid transparent;
      color: var(--muted);
      font-size: 12px;
      font-weight: 500;
      white-space: nowrap;
      flex-shrink: 0;
    }
    .step-node.active {
      background: var(--accent-bg);
      border-color: var(--accent-border);
      color: var(--accent);
    }
    .step-node.done { color: var(--text); }
    .step-arrow {
      color: var(--muted);
      flex-shrink: 0;
      display: inline-flex;
      align-items: center;
    }

    /* Interactive Causal Dataflow Blueprint */
    .blueprint-grid {
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 8px;
      margin-bottom: 10px;
    }
    .bp-box {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 10px;
      cursor: pointer;
      transition: border-color 0.12s, background 0.12s;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 6px;
    }
    .bp-box:hover, .bp-box.selected {
      border-color: var(--accent);
      background: var(--accent-bg);
    }
    .bp-step { font-family: var(--mono); font-size: 10px; color: var(--muted); }
    .bp-name { font-size: 12px; font-weight: 600; color: var(--text); line-height: 1.3; }
    .bp-metric { font-family: var(--mono); font-size: 13px; font-weight: 600; color: var(--accent); }
    .bp-detail-card {
      background: var(--canvas);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 12px 14px;
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      font-size: 12px;
    }
    .bp-col-label {
      font-family: var(--mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 4px;
    }

    /* Playbooks & Grids */
    .grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 14px; }
    .grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
    .grid-2 { display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 14px; }
    .playbook-card, .tool-card, .cluster-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 13px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      gap: 10px;
    }
    .playbook-card:hover, .tool-card:hover, .cluster-card:hover {
      border-color: #2B3648;
    }
    .card-title { font-size: 13px; font-weight: 600; color: var(--text); margin: 0 0 4px; }
    .card-desc { font-size: 11.5px; color: var(--muted); margin: 0; line-height: 1.45; }

    /* Arsenal Summary Banner */
    .arsenal-summary-bar {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 8px;
      padding: 9px 12px;
      background: var(--surface);
      border: 1px solid var(--accent-border);
      border-radius: var(--r-panel);
      margin-bottom: 8px;
    }
    .arsenal-metric-lbl {
      font-family: var(--mono);
      font-size: 10px;
      color: var(--muted);
      text-transform: uppercase;
    }
    .arsenal-metric-val {
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 600;
      color: var(--text);
    }

    /* Tables */
    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      background: var(--panel);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
    }
    th, td {
      padding: 8px 10px;
      text-align: left;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }
    th {
      background: var(--surface);
      color: var(--muted);
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      white-space: nowrap;
    }
    tbody tr { cursor: pointer; transition: background 0.08s; }
    tbody tr:hover td { background: var(--surface); }
    tbody tr.selected td { background: var(--accent-bg); }
    tbody tr:last-child td { border-bottom: none; }

    /* Threat Vault Split Layout */
    .vault-layout {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 392px;
      gap: 12px;
      align-items: start;
    }
    .vault-layout.inspector-closed {
      grid-template-columns: minmax(0, 1fr);
    }
    .vault-layout.inspector-closed .inspector-panel { display: none; }
    @media (max-width: 1560px) {
      .vault-layout:not(.inspector-closed) .col-favicon,
      .vault-layout:not(.inspector-closed) .col-source { display: none; }
      .vault-layout:not(.inspector-closed) th,
      .vault-layout:not(.inspector-closed) td { padding: 7px 6px; }
      .vault-layout:not(.inspector-closed) .vault-ckey-txt {
        max-width: 245px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        display: inline-block;
      }
    }
    .inspector-panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      max-height: calc(100vh - 118px);
      overflow-y: auto;
      position: sticky;
      top: 0;
    }
    .insp-head {
      padding: 11px 13px;
      border-bottom: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: var(--surface);
    }
    .insp-sec {
      padding: 11px 13px;
      border-bottom: 1px solid var(--border);
    }
    .insp-sec:last-child { border-bottom: none; }
    .insp-label {
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 6px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .kv-row {
      display: flex;
      justify-content: space-between;
      gap: 8px;
      font-size: 11.5px;
      padding: 2px 0;
    }
    .kv-row span:first-child { color: var(--muted); }
    .pivot-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 6px;
    }
    .pass-item {
      padding: 6px 8px;
      border: 1px solid var(--border);
      border-radius: var(--r-ctrl);
      background: var(--canvas);
      margin-bottom: 5px;
      font-size: 11px;
    }
    .sig-row {
      display: flex;
      justify-content: space-between;
      gap: 8px;
      padding: 4px 0;
      border-bottom: 1px dashed rgba(30, 37, 48, 0.8);
      font-size: 11px;
    }
    .sig-row:last-child { border-bottom: none; }

    /* Auto-Clustered Syndicate Islands Navigator + Stage */
    .islands-rail-bar {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 10px 12px;
      margin-bottom: 10px;
    }
    .islands-pill-scroll {
      display: flex;
      align-items: center;
      gap: 6px;
      overflow-x: auto;
      padding-bottom: 4px;
    }
    .island-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-radius: var(--r-pill);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--muted);
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
      flex-shrink: 0;
      transition: background 0.12s, border-color 0.12s, color 0.12s;
    }
    .island-pill:hover {
      color: var(--text);
      border-color: #36455A;
    }
    .island-pill.active {
      background: var(--accent-bg);
      border-color: var(--accent);
      color: var(--text);
      font-weight: 600;
    }
    .island-dot {
      width: 8px;
      height: 8px;
      border-radius: var(--r-pill);
      flex-shrink: 0;
    }

    .route-explorer-bar {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      padding: 8px 12px;
      margin-bottom: 10px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .hop-pill.active {
      background: var(--accent-bg);
      border-color: var(--accent);
      color: var(--accent);
      font-weight: 600;
    }
    .route-inputs-row {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
      max-width: 100%;
    }
    .route-inputs-row input {
      width: 178px;
      max-width: 100%;
      padding: 4px 8px;
      font-size: 11px;
    }

    .graph-split {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 375px;
      gap: 12px;
      margin-bottom: 14px;
    }
    .graph-stage {
      position: relative;
      height: 580px;
      background: #06090E;
      border: 1px solid var(--border);
      border-radius: var(--r-panel);
      overflow: hidden;
    }
    .graph-canvas-wrap {
      position: relative;
      width: 100%;
      height: 100%;
      overflow: hidden;
    }
    .graph-canvas-wrap::after {
      content: "";
      position: absolute;
      inset: 0;
      pointer-events: none;
      background: radial-gradient(ellipse 68% 44% at 50% 4%, rgba(56, 189, 248, 0.085), transparent 72%);
      z-index: 4;
    }
    #syndicate-canvas {
      width: 100%;
      height: 100%;
      display: block;
      cursor: grab;
    }
    #syndicate-canvas:active { cursor: grabbing; }
    #graph-3d-labels-layer {
      position: absolute;
      inset: 0;
      pointer-events: none;
      overflow: hidden;
      z-index: 12;
    }
    .hud-callout-pill {
      position: absolute;
      top: 0;
      left: 0;
      font-family: var(--mono);
      font-size: 10.5px;
      line-height: 1.3;
      padding: 3px 8px;
      border-radius: 3px;
      white-space: nowrap;
      max-width: 330px;
      overflow: hidden;
      text-overflow: ellipsis;
      will-change: transform;
    }
    .hud-callout-backbone {
      background: rgba(6, 11, 18, 0.84);
      border: 1px solid rgba(125, 211, 252, 0.36);
      color: #E2E8F0;
      font-weight: 600;
    }
    .hud-callout-hub {
      background: rgba(6, 11, 18, 0.78);
      border: 1px solid rgba(6, 182, 212, 0.34);
      color: #BAE6FD;
    }
    .hud-callout-traced {
      background: rgba(6, 14, 20, 0.90);
      border: 1px solid rgba(16, 185, 129, 0.55);
      color: #E6EDF3;
    }
    .hud-callout-active {
      background: rgba(5, 12, 18, 0.94);
      border: 1px solid #22D3EE;
      border-left: 3px solid #10B981;
      padding: 5px 10px;
      color: #F8FAFC;
      box-shadow: 0 6px 20px rgba(0, 0, 0, 0.65);
    }
    .hud-lbl-tag {
      color: #10B981;
      font-weight: 600;
      margin-left: 4px;
    }
    .graph-hud-top {
      position: absolute;
      top: 10px;
      left: 10px;
      right: 10px;
      z-index: 16;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 5px;
      flex-wrap: wrap;
      pointer-events: none;
    }
    .graph-hud-top > * { pointer-events: auto; }
    .graph-hud-top .btn-xs { padding: 3px 8px; font-size: 10.5px; }
    .graph-legend {
      position: absolute;
      bottom: 10px;
      left: 10px;
      right: 10px;
      z-index: 16;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px 12px;
      background: rgba(6, 10, 15, 0.90);
      border: 1px solid rgba(30, 41, 59, 0.85);
      border-left: 2px solid var(--accent);
      border-right: 2px solid var(--accent);
      border-radius: 3px;
      padding: 6px 11px;
      font-family: var(--mono);
      font-size: 10.5px;
      pointer-events: none;
    }
    .game-keys-hint {
      color: #D1FAE5;
      letter-spacing: 0.03em;
    }
    .leg-item { display: inline-flex; align-items: center; gap: 5px; color: var(--muted); }
    .leg-dot { width: 8px; height: 8px; border-radius: var(--r-pill); }

    #graph-stats-pill {
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    /* Fullscreen 100% Viewport Game Mode */
    .route-explorer-bar.fullscreen-route-hud {
      position: fixed;
      top: 44px;
      left: 10px;
      right: 380px;
      z-index: 10002;
      margin: 0;
      padding: 6px 10px;
      background: rgba(9, 13, 20, 0.88);
      backdrop-filter: blur(8px);
      border-color: rgba(34, 211, 238, 0.28);
    }
    #clusters-3d-shell.fullscreen-3d {
      position: fixed;
      inset: 0;
      z-index: 9999;
      width: 100vw;
      height: 100vh;
      margin: 0;
      padding: 0;
      display: block;
      background: #06090E;
    }
    #clusters-3d-shell.fullscreen-3d .graph-stage {
      width: 100vw;
      height: 100vh;
      border: none;
      border-radius: 0;
    }
    #clusters-3d-shell.fullscreen-3d #graph-node-inspector {
      position: absolute;
      top: 52px;
      right: 12px;
      bottom: 52px;
      width: 356px;
      max-height: none;
      z-index: 25;
      background: rgba(11, 15, 22, 0.92);
      backdrop-filter: blur(8px);
      border: 1px solid rgba(34, 211, 238, 0.28);
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.72);
    }
    #clusters-3d-shell.fullscreen-3d .graph-legend {
      right: 380px;
    }
    .graph-tooltip {
      position: absolute;
      pointer-events: none;
      background: #0D1015;
      border: 1px solid var(--accent-border);
      border-radius: var(--r-ctrl);
      padding: 7px 10px;
      font-family: var(--mono);
      font-size: 11px;
      color: var(--text);
      max-width: 310px;
      display: none;
      z-index: 20;
    }

    /* Cooldown Bar */
    .cooldown-track {
      height: 6px;
      width: 100%;
      background: var(--canvas);
      border: 1px solid var(--border);
      border-radius: var(--r-pill);
      overflow: hidden;
      margin: 8px 0;
    }
    .cooldown-fill {
      height: 100%;
      width: 0%;
      background: var(--accent);
      transition: width 0.1s linear;
    }

    /* Persistent Bottom Terminal Drawer (user-resizable) */
    .terminal-drawer {
      background: var(--panel);
      border-top: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      position: relative;
      height: 180px;
      min-height: 34px;
      max-height: 85vh;
      flex-shrink: 0;
      transition: height 0.15s ease;
    }
    .terminal-drawer.resizing { transition: none; }
    .terminal-drawer.collapsed {
      height: 34px;
    }
    .terminal-drawer.collapsed .term-body { display: none; }
    .terminal-resizer {
      position: absolute;
      top: -5px;
      left: 0;
      right: 0;
      height: 10px;
      z-index: 6;
      cursor: ns-resize;
      touch-action: none;
      display: flex;
      align-items: center;
      justify-content: center;
      outline: none;
    }
    .terminal-resizer::after {
      content: "";
      width: 52px;
      height: 4px;
      border-radius: 3px;
      background: #34404F;
      box-shadow: 0 0 0 1px rgba(7, 9, 12, 0.9);
      transition: background 0.15s ease, width 0.15s ease;
    }
    .terminal-resizer:hover::after,
    .terminal-resizer:focus-visible::after,
    .terminal-drawer.resizing .terminal-resizer::after {
      background: var(--accent);
      width: 68px;
    }
    .term-head {
      height: 34px;
      min-height: 34px;
      padding: 0 14px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      font-size: 12px;
      font-weight: 600;
    }
    .term-body {
      flex: 1;
      overflow-y: auto;
      padding: 6px 14px;
      font-family: var(--mono);
      font-size: 11.5px;
      line-height: 1.5;
      background: #07090C;
    }
    .log-line {
      display: flex;
      gap: 8px;
      white-space: pre-wrap;
      word-break: break-all;
    }
    .log-ts { color: #586374; flex-shrink: 0; }
    .log-src { color: var(--ice); flex-shrink: 0; min-width: 82px; }
    .log-lvl-INFO { color: var(--accent); flex-shrink: 0; }
    .log-lvl-HIT, .log-lvl-LOCK { color: var(--accent); font-weight: 600; flex-shrink: 0; }
    .log-lvl-WARN { color: var(--amber); flex-shrink: 0; }
    .log-msg { color: #C9D1D9; }

    /* Responsive Collapse */
    @media (max-width: 1180px) {
      .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .blueprint-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .bp-detail-card, .arsenal-summary-bar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .vault-layout, .graph-split, .grid-2 { grid-template-columns: minmax(0, 1fr); }
      .inspector-panel { position: static; max-height: none; }
    }
    @media (max-width: 900px) {
      .app-shell {
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: auto minmax(0, 1fr);
        height: auto;
        min-height: 100vh;
        max-width: 100vw;
      }
      .left-rail {
        height: auto;
        max-width: 100vw;
        border-right: none;
        border-bottom: 1px solid var(--border);
      }
      .nav-list {
        flex-direction: row;
        overflow-x: auto;
        padding: 6px 8px;
      }
      .rail-footer { display: none; }
      .main-col { height: auto; min-height: calc(100vh - 110px); max-width: 100vw; }
      .workspace-scroll { padding: 10px 10px 52px; max-width: 100vw; }
      .top-strip {
        height: auto;
        padding: 8px 10px;
        flex-wrap: wrap;
        gap: 6px;
        max-width: 100vw;
      }
      .telemetry-pills { width: 100%; max-width: 100%; }
      .top-actions {
        width: 100%;
        max-width: 100%;
        flex-wrap: wrap;
        gap: 6px;
      }
      #top-live-job-badge {
        max-width: 100%;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      #btn-autopilot {
        flex: 1 1 auto;
        max-width: 100%;
        min-width: 0;
        font-size: 11px;
        padding: 6px 10px;
      }
      #btn-autopilot-label {
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .grid-3, .grid-4, .blueprint-grid, .bp-detail-card, .arsenal-summary-bar { grid-template-columns: minmax(0, 1fr); }
      .graph-stage { height: 420px; }
    }
    @media (max-width: 768px) {
      .route-explorer-bar {
        padding: 8px 10px;
        gap: 8px;
      }
      .route-inputs-row {
        width: 100%;
      }
      .route-inputs-row input {
        flex: 1 1 120px;
        width: auto;
        min-width: 0;
      }
      .graph-stage {
        height: auto;
        display: flex;
        flex-direction: column;
      }
      .graph-hud-top {
        position: static;
        padding: 8px 10px;
        gap: 6px;
        background: var(--panel);
        border-bottom: 1px solid var(--border);
        pointer-events: auto;
      }
      #graph-stats-pill {
        white-space: normal;
        line-height: 1.35;
        font-size: 9.5px;
        max-width: 100%;
      }
      .graph-canvas-wrap {
        height: 360px;
        width: 100%;
      }
      .graph-legend {
        position: static;
        border: none;
        border-top: 1px solid var(--border);
        border-radius: 0;
        padding: 7px 10px;
        gap: 6px 10px;
        background: var(--panel);
      }
    }
  </style>
</head>
<body>
  <div class="toast-stack" id="toast-stack"></div>

  <div class="app-shell">
    <!-- Left Navigation Rail (228px) -->
    <aside class="left-rail">
      <div>
        <div class="rail-brand">
          <div class="brand-title">R303 <span class="brand-ver">// v3.2</span></div>
          <div class="engine-status">
            <span class="status-dot" id="rail-dot"></span>
            <span id="rail-status-text">ENGINE ONLINE</span>
          </div>
          <div class="active-task-pill" id="rail-task-pill">IDLE</div>
        </div>

        <nav class="nav-list" id="main-nav">
          <a class="nav-item active" data-view="overview" href="#overview" onclick="switchView('overview', event)">
            <span class="nav-left">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 9.5L12 3l9 6.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1V9.5z"/></svg>
              <span>Overview &amp; Autopilot</span>
            </span>
          </a>
          <a class="nav-item" data-view="arsenal" href="#arsenal" onclick="switchView('arsenal', event)">
            <span class="nav-left">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>
              <span>Arsenal &amp; Tools</span>
            </span>
            <span class="nav-count" id="nav-arsenal-cnt">12/12</span>
          </a>
          <a class="nav-item" data-view="vault" href="#vault" onclick="switchView('vault', event)">
            <span class="nav-left">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/></svg>
              <span>Threat Vault</span>
            </span>
            <span class="nav-count" id="nav-vault-cnt">0</span>
          </a>
          <a class="nav-item" data-view="clusters" href="#clusters" onclick="switchView('clusters', event)">
            <span class="nav-left">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="M8.59 13.51l6.83 3.98M15.41 6.51l-6.82 3.98"/></svg>
              <span>Syndicate Clusters</span>
            </span>
            <span class="nav-count" id="nav-clusters-cnt">0</span>
          </a>
          <a class="nav-item" data-view="submit" href="#submit" onclick="switchView('submit', event)">
            <span class="nav-left">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M12 19V5M5 12l7-7 7 7"/><path d="M5 21h14"/></svg>
              <span>Submit Queue</span>
            </span>
            <span class="nav-count">20/batch</span>
          </a>
          <a class="nav-item" data-view="h303" href="#h303" onclick="switchView('h303', event)">
            <span class="nav-left">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M12 2l7 4v6c0 5-3.5 9-7 10-3.5-1-7-5-7-10V6l7-4z"/><path d="M9 12l2 2 4-4"/></svg>
              <span>Hackathon 303</span>
            </span>
            <span class="nav-count" id="nav-h303-cnt">0 subs</span>
          </a>
          <a class="nav-item" data-view="settings" href="#settings" onclick="switchView('settings', event)">
            <span class="nav-left">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.08a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
              <span>Settings &amp; Write-Up</span>
            </span>
          </a>
        </nav>
      </div>

      <div class="rail-footer">
        <div class="rail-foot-row"><span>ARSENAL BINARIES</span><span class="ok-txt" id="foot-arsenal">12/12 READY</span></div>
        <div class="rail-foot-row"><span>SQLITE WAL VAULT</span><span class="ok-txt">ONLINE</span></div>
        <div class="rail-foot-row"><span>OSINT MODE</span><span class="ok-txt">PASSIVE + SAFE HTTP</span></div>
      </div>
    </aside>

    <!-- Main Right Column -->
    <div class="main-col">
      <!-- Top Telemetry Strip (52px) | Clickable KPI Shortcuts -->
      <header class="top-strip">
        <div class="telemetry-pills">
          <div class="tel-pill" id="kpi-pill-vault" title="Buka seluruh URL di Threat Vault" onclick="jumpVaultPreset('ALL')">VAULT: <strong id="top-vault">0</strong></div>
          <div class="tel-pill t1" id="kpi-pill-tier1" title="Filter Threat Vault ke Tier 1 Fresh" onclick="jumpVaultPreset('TIER1')">TIER 1 FRESH: <strong id="top-tier1">0</strong></div>
          <div class="tel-pill" id="kpi-pill-locked" title="Filter Threat Vault ke 3/3 BOUNTY LOCKED" onclick="jumpVaultPreset('LOCKED3X')">3X LOCKED: <strong id="top-locked">0</strong></div>
          <div class="tel-pill" id="kpi-pill-govedu" title="Filter Threat Vault ke Gov/Edu Defacements" onclick="jumpVaultPreset('GOVEDU')">GOV/EDU: <strong id="top-govedu">0</strong></div>
          <div class="tel-pill" id="kpi-pill-submitted" title="Buka antrean Submit Queue" onclick="switchView('submit')">SUBMITTED: <strong id="top-submitted">0</strong></div>
          <div class="tel-pill" id="kpi-pill-tp" title="Buka konfigurasi TrustPositif DB" onclick="switchView('settings')">TP DB: <strong id="top-tp">1.89M</strong></div>
        </div>
        <div class="top-actions">
          <span class="live-badge" id="live-badge" title="Realtime server-push via /ws/live">
            <span class="live-dot"></span>
            <span id="live-badge-label">CONNECTING</span>
            <span class="live-meta" id="live-badge-meta"></span>
          </span>
          <span class="badge b-amber" id="top-live-job-badge" style="display:none;">RUNNING...</span>
          <button id="btn-pipeline" class="btn-subtle-emerald" onclick="togglePipeline()" title="Jalankan/hentikan orchestrator discovery kontinu">
            <span id="btn-pipeline-label">START PIPELINE</span>
          </button>
          <button id="btn-autopilot" class="btn-primary" onclick="toggleAutopilot()">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg>
            <span id="btn-autopilot-label">RUN END-TO-END AUTOPILOT</span>
          </button>
        </div>
      </header>

      <!-- Scrollable Workspace Views -->
      <main class="workspace-scroll">

        <!-- WORKSPACE 1: OVERVIEW & AUTOPILOT -->
        <section class="ws-view active" id="view-overview">
          <!-- 5-Stage Visual Pipeline Stepper -->
          <div class="stepper-bar" id="pipeline-stepper">
            <div class="step-node active" data-stage="1">1. Passive Recon</div>
            <svg class="step-arrow" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><polyline points="9 18 15 12 9 6"/></svg>
            <div class="step-node" data-stage="2">2. Link Unwrap</div>
            <svg class="step-arrow" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><polyline points="9 18 15 12 9 6"/></svg>
            <div class="step-node" data-stage="3">3. HTTP/CF Probe</div>
            <svg class="step-arrow" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><polyline points="9 18 15 12 9 6"/></svg>
            <div class="step-node" data-stage="4">4. AI / DOM Verdict</div>
            <svg class="step-arrow" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75"><polyline points="9 18 15 12 9 6"/></svg>
            <div class="step-node" data-stage="5">5. Ready Queue</div>
          </div>

          <!-- 4 Plug-and-Play Tactical Playbook Cards -->
          <div class="grid-4">
            <div class="playbook-card">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                  <span class="badge b-emerald">PLAYBOOK 01</span>
                  <span class="mono sec-sub">URLScan + BioLink + AMP</span>
                </div>
                <h3 class="card-title">Rapid Fresh Judol Sweep</h3>
                <p class="card-desc">Menjalankan panen pasif URLScan.io, crt.sh, rotator Heylink/Linktree, dan klon AMP pages.dev, lalu langsung memverifikasi target hidup.</p>
              </div>
              <button class="btn-subtle-emerald" id="btn-pb-01" onclick="runEngine('playbook_rapid_judol', {limit: 120})">Jalankan Playbook</button>
            </div>

            <div class="playbook-card">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                  <span class="badge b-crimson">PLAYBOOK 02</span>
                  <span class="mono sec-sub">.ac.id / .go.id / .desa.id</span>
                </div>
                <h3 class="card-title">Gov &amp; Campus Defacement Hunt</h3>
                <p class="card-desc">Memburu injeksi path SEO-spam judol di domain kampus &amp; instansi dengan perlindungan ketat Filter Anti-Edukasi/Berita.</p>
              </div>
              <button id="btn-pb-02" onclick="runEngine('playbook_gov_edu', {limit: 100})">Jalankan Playbook</button>
            </div>

            <div class="playbook-card">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                  <span class="badge b-amber">PLAYBOOK 03</span>
                  <span class="mono sec-sub">Subfinder + Katana + DNSx</span>
                </div>
                <h3 class="card-title">Syndicate Infra Multiplier</h3>
                <p class="card-desc">Menggandakan domain sindikat terverifikasi via enumerasi subdomain pasif, spider JS Katana, dan permutasi angka judol.</p>
              </div>
              <button id="btn-pb-03" onclick="runEngine('playbook_syndicate_mult', {limit: 20})">Jalankan Playbook</button>
            </div>

            <div class="playbook-card">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                  <span class="badge b-emerald">PLAYBOOK 04 // 3X LOCK</span>
                  <span class="mono sec-sub">1.1.1.1 + 8.8.8.8 + Anti-CF</span>
                </div>
                <h3 class="card-title">3x Bug-Bounty Verification Lock</h3>
                <p class="card-desc">Mengunci target Tier 1 dengan 3 tahap uji independen untuk mengeliminasi error sementara (FLAKY) dan salah deteksi.</p>
              </div>
              <button class="btn-primary" id="btn-pb-04" onclick="runEngine('verifier_3x', {limit: 40})">Kunci 3x Bounty Lock</button>
            </div>
          </div>

          <!-- Interactive End-to-End System Dataflow Blueprint -->
          <div class="panel" style="margin-bottom:14px;">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">Interactive End-to-End System Dataflow &amp; Causal Architecture</h2>
                <div class="sec-sub">Klik tahap mana pun untuk melihat alur kerja, tools yang bekerja, alasan aturan dipakai, dan metrik Vault waktu-nyata.</div>
              </div>
              <span class="badge b-emerald">CLICKABLE WORKFLOW BLUEPRINT</span>
            </div>

            <div class="blueprint-grid" id="blueprint-grid">
              <div class="bp-box selected" data-bp="0" onclick="selectBlueprintStage(0)">
                <span class="bp-step">STAGE 01 // RECON</span>
                <span class="bp-name">Sumber Pasif Legal</span>
                <span class="bp-metric" id="bp-m-0">0 URL</span>
              </div>
              <div class="bp-box" data-bp="1" onclick="selectBlueprintStage(1)">
                <span class="bp-step">STAGE 02 // UNWRAP</span>
                <span class="bp-name">Unwrapper &amp; Normalizer IMPHNEN</span>
                <span class="bp-metric" id="bp-m-1">100% Patuh</span>
              </div>
              <div class="bp-box" data-bp="2" onclick="selectBlueprintStage(2)">
                <span class="bp-step">STAGE 03 // SHIELD</span>
                <span class="bp-name">Allowlist &amp; TrustPositif 1.89M</span>
                <span class="bp-metric" id="bp-m-2">0 Tier-1</span>
              </div>
              <div class="bp-box" data-bp="3" onclick="selectBlueprintStage(3)">
                <span class="bp-step">STAGE 04 // 3X PROBE</span>
                <span class="bp-name">Multi-Pass Verifier + Anti-CF</span>
                <span class="bp-metric" id="bp-m-3">0 Verified</span>
              </div>
              <div class="bp-box" data-bp="4" onclick="selectBlueprintStage(4)">
                <span class="bp-step">STAGE 05 // FORENSIC</span>
                <span class="bp-name">Skor Leksikon &amp; Anti-Edukasi</span>
                <span class="bp-metric" id="bp-m-4">0 Filtered</span>
              </div>
              <div class="bp-box" data-bp="5" onclick="selectBlueprintStage(5)">
                <span class="bp-step">STAGE 06 // SUBMIT</span>
                <span class="bp-name">Bounty-Locked &amp; 20-Link Queue</span>
                <span class="bp-metric" id="bp-m-5">0 Locked</span>
              </div>
            </div>

            <div class="bp-detail-card" id="bp-detail-card"></div>
          </div>

          <!-- Source Breakdown + Recent Runs -->
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head">
                <h2 class="panel-title">Goldmine Source Yield &amp; Top Tier-1 Targets</h2>
                <button class="btn-xs" id="btn-overview-open-vault" onclick="switchView('vault')">Buka Threat Vault</button>
              </div>
              <div class="table-wrap" style="margin-bottom:12px;">
                <table>
                  <thead>
                    <tr>
                      <th>Source Family</th>
                      <th>Tier 1 Fresh</th>
                      <th>3x Locked</th>
                      <th>Verified</th>
                      <th>Total Discovered</th>
                    </tr>
                  </thead>
                  <tbody id="overview-source-tbody"></tbody>
                </table>
              </div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Tier</th>
                      <th>Canonical Target</th>
                      <th>Grade</th>
                      <th>Score</th>
                      <th>Title</th>
                    </tr>
                  </thead>
                  <tbody id="overview-top-tbody"></tbody>
                </table>
              </div>
            </div>

            <div class="panel">
              <div class="panel-head">
                <h2 class="panel-title">Recent Engine Execution Runs</h2>
                <button class="btn-xs" id="btn-overview-refresh" onclick="refreshAll()">Refresh</button>
              </div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Run</th>
                      <th>Engine</th>
                      <th>Found / Ins</th>
                      <th>Notes</th>
                    </tr>
                  </thead>
                  <tbody id="overview-runs-tbody"></tbody>
                </table>
              </div>
            </div>
          </div>
        </section>

        <!-- WORKSPACE 2: ARSENAL & TOOLS (12/12) -->
        <section class="ws-view" id="view-arsenal">
          <div class="panel" style="margin-bottom:14px;">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">Interactive Cybersecurity Tool Runner Console</h2>
                <div class="sec-sub">Pilih salah satu dari 12 tools siber di bawah, masukkan target (atau gunakan preset), lalu jalankan secara aman &amp; pasif (&lt; 15s).</div>
              </div>
              <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);cursor:pointer;">
                <input type="checkbox" id="arsenal-ingest-chk" checked />
                <span>Save Discovered URLs to Vault</span>
              </label>
            </div>
            <div style="display:grid;grid-template-columns:230px minmax(0,1fr) auto auto;gap:8px;align-items:center;">
              <select id="arsenal-tool-select" onchange="onArsenalToolChange()"></select>
              <input id="arsenal-target-input" class="mono" type="text" placeholder="Masukkan domain atau URL target..." />
              <button onclick="loadArsenalPreset()">Isi Contoh Preset</button>
              <button class="btn-primary" id="btn-arsenal-exec" onclick="executeArsenalTool()">Jalankan Tool</button>
            </div>

            <div id="arsenal-output-box" style="margin-top:12px;display:none;">
              <div id="arsenal-summary-banner" class="arsenal-summary-bar"></div>
              <div id="arsenal-chips-wrap" style="margin-bottom:8px;display:none;">
                <div class="insp-label"><span>DISCOVERED TARGETS (KLIK UNTUK INSPEKSI DI THREAT VAULT)</span></div>
                <div id="arsenal-chips-row" style="display:flex;flex-wrap:wrap;gap:6px;"></div>
              </div>
              <div class="insp-label">
                <span id="arsenal-output-title">TOOL OUTPUT</span>
                <span id="arsenal-output-meta" class="ok-txt"></span>
              </div>
              <pre id="arsenal-output-pre" class="mono" style="margin:0;padding:10px;background:#07090C;border:1px solid var(--border);border-radius:var(--r-ctrl);max-height:250px;overflow:auto;font-size:11.5px;color:#C9D1D9;"></pre>
            </div>
          </div>

          <div class="grid-3" id="arsenal-cards-grid"></div>
        </section>

        <!-- WORKSPACE 3: THREAT VAULT + FORENSIC DOSSIER INSPECTOR -->
        <section class="ws-view" id="view-vault">
          <div class="vault-layout" id="vault-split-container">
            <!-- Center Dense Data Grid -->
            <div class="panel" style="padding:12px;">
              <div class="panel-head" style="margin-bottom:8px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <h2 class="panel-title">Threat Vault</h2>
                  <span class="badge b-slate" id="vault-showing-pill">0 rows</span>
                  <div id="vault-active-chips" style="display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;"></div>
                </div>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  <input id="v-search" type="search" placeholder="Cari domain / judul / hash..." oninput="debouncedLoadVault()" style="width:195px;" />
                  <select id="v-tier" onchange="resetVaultPageAndLoad()">
                    <option value="">All Tiers</option>
                    <option value="1">Tier 1 Fresh</option>
                    <option value="2">Tier 2 (TP)</option>
                    <option value="3">Tier 3</option>
                  </select>
                  <select id="v-status" onchange="resetVaultPageAndLoad()">
                    <option value="ALL">All Status</option>
                    <option value="VERIFIED" selected>VERIFIED</option>
                    <option value="CANDIDATE">CANDIDATE</option>
                    <option value="SUBMITTED">SUBMITTED</option>
                    <option value="DEAD">DEAD</option>
                    <option value="REJECTED">REJECTED</option>
                  </select>
                  <select id="v-grade" onchange="resetVaultPageAndLoad()">
                    <option value="ALL">All Grades</option>
                    <option value="BOUNTY_LOCKED_3X">3/3 BOUNTY LOCKED</option>
                    <option value="PASS_2_CONSISTENT">2/3 CONSISTENT</option>
                    <option value="PASS_1_HTTP">1/3 HTTP LIVE</option>
                    <option value="FLAKY_TRANSIENT">FLAKY TRANSIENT</option>
                    <option value="UNVERIFIED">UNVERIFIED</option>
                  </select>
                  <select id="v-cat" onchange="resetVaultPageAndLoad()">
                    <option value="ALL">All Categories</option>
                    <option value="JUDOL">JUDOL</option>
                    <option value="DEFACEMENT_JUDOL">DEFACEMENT_JUDOL</option>
                    <option value="PHISHING_ID">PHISHING_ID</option>
                    <option value="PINJOL_ILEGAL">PINJOL_ILEGAL</option>
                  </select>
                  <button class="btn-xs" id="v-govedu-btn" onclick="toggleGovEduFilter()">Gov/Edu Only</button>
                </div>
              </div>

              <!-- Bulk Action Bar -->
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                  <button class="btn-xs btn-subtle-emerald" id="btn-bulk-verify3x" onclick="runBulkAction('verify_3x')">Re-Verify 3x Selected</button>
                  <button class="btn-xs" id="btn-bulk-expand" onclick="runBulkAction('expand_mirrors')">Expand Mirrors</button>
                  <button class="btn-xs btn-danger" id="btn-bulk-reject" onclick="runBulkAction('reject')">Reject Selected</button>
                  <button class="btn-xs" id="btn-vault-reset-filters" onclick="clearAllVaultFilters()" style="display:none;">Reset Filter</button>
                </div>
                <div style="display:flex;align-items:center;gap:6px;">
                  <a class="btn btn-xs" href="/api/export/csv">Export CSV</a>
                  <a class="btn btn-xs" href="/api/export/json">Export JSON</a>
                  <select id="v-limit" onchange="resetVaultPageAndLoad()" style="padding:3px 6px;font-size:11px;">
                    <option value="50" selected>50 / page</option>
                    <option value="100">100 / page</option>
                  </select>
                  <button class="btn-xs" id="btn-vault-prev" onclick="changeVaultPage(-1)">Prev</button>
                  <span class="mono sec-sub" id="v-page-label">P1</span>
                  <button class="btn-xs" id="btn-vault-next" onclick="changeVaultPage(1)">Next</button>
                </div>
              </div>

              <div class="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th style="width:28px;"><input type="checkbox" id="v-chk-all" onchange="toggleSelectAllVault(this.checked)" /></th>
                      <th>TIER</th>
                      <th>CANONICAL TARGET</th>
                      <th>CAT</th>
                      <th class="col-source">SOURCE</th>
                      <th>HTTP</th>
                      <th>SCORE</th>
                      <th class="col-favicon">FAVICON HASH</th>
                      <th>3X GRADE</th>
                    </tr>
                  </thead>
                  <tbody id="vault-tbody"></tbody>
                </table>
              </div>
            </div>

            <!-- Right Forensic Dossier Inspector (392px) -->
            <aside class="inspector-panel" id="forensic-inspector">
              <div class="insp-head">
                <span style="font-weight:600;font-size:13px;">Forensic Dossier Inspector</span>
                <button class="icon-btn" title="Tutup Inspector" onclick="closeInspector()">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M18 6L6 18M6 6l12 12"/></svg>
                </button>
              </div>
              <div id="inspector-body">
                <div class="insp-sec sec-sub">Klik baris mana pun di Threat Vault untuk membuka rincian forensik &amp; jejak keputusan lengkap.</div>
              </div>
            </aside>
          </div>
        </section>

        <!-- WORKSPACE 4: UNIFIED 3D GAME-STYLE NETWORK & PATHWAY EXPLORER -->
        <section class="ws-view" id="view-clusters">
          <!-- Syndicate & Backbone Navigator Rail -->
          <div class="islands-rail-bar">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:7px;flex-wrap:wrap;">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <span class="mono" style="font-size:11px;font-weight:600;color:var(--accent);text-transform:uppercase;">UNIFIED 3D NETWORK &amp; PATHWAY EXPLORER</span>
                <span class="sec-sub">Jaringan 3D terpadu (Backbone Gateway/Engine + Hub Favicon/TLS SAN/Brand + Situs Target &amp; Jalur Redirect)</span>
              </div>
              <label style="display:inline-flex;align-items:center;gap:5px;font-size:11.5px;color:var(--muted);cursor:pointer;">
                <input type="checkbox" id="chk-graph-singletons" onchange="loadNetworkGraph()" />
                <span>Tampilkan Node Tunggal</span>
              </label>
            </div>
            <div class="islands-pill-scroll" id="syndicate-islands-rail"></div>
          </div>

          <!-- Interactive Multi-Hop Path Illumination & A -> B Route Explorer Bar -->
          <div class="route-explorer-bar" id="route-explorer-bar">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;max-width:100%;">
              <span class="mono sec-sub" style="font-size:10.5px;text-transform:uppercase;">Jangkauan Jalur:</span>
              <button class="btn-xs hop-pill" data-hop-btn="1" onclick="setGraphHopDepth(1)">1-Hop</button>
              <button class="btn-xs hop-pill active" data-hop-btn="2" onclick="setGraphHopDepth(2)">2-Hop (Situs Saudara)</button>
              <button class="btn-xs hop-pill" data-hop-btn="99" onclick="setGraphHopDepth(99)">Full Jaringan</button>
              <button class="btn-xs btn-subtle-emerald" id="btn-fly-connected" onclick="flyToConnectedPath()">Fly to Connected Path</button>
            </div>
            <div class="route-inputs-row">
              <datalist id="route-nodes-datalist"></datalist>
              <input id="route-input-a" list="route-nodes-datalist" class="mono" placeholder="Titik A (domain / hub)..." />
              <span class="mono sec-sub">-&gt;</span>
              <input id="route-input-b" list="route-nodes-datalist" class="mono" placeholder="Titik B (domain / hub)..." />
              <button class="btn-xs btn-primary" id="btn-trace-route" onclick="executeRouteTraceUI()">Lacak Jalur Terpendek</button>
              <button class="btn-xs btn-amber" id="btn-demo-cross-route" onclick="runDemoCrossSyndicateRoute()">Demo Jalur Lintas Sindikat</button>
            </div>
          </div>

          <div class="graph-split" id="clusters-3d-shell">
            <div class="graph-stage" id="graph-stage-wrap">
              <div class="graph-hud-top" id="graph-hud-top">
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;max-width:100%;">
                  <span class="badge b-emerald" id="graph-stats-pill">0 BACKBONES // 0 SYNDICATES // 0 NODES</span>
                  <button class="btn-xs" id="btn-graph-rot" onclick="toggleGraphAutoRotate()">Auto-Orbit: OFF</button>
                  <button class="btn-xs" id="btn-graph-reset" onclick="resetGraphCamera()">Reset Camera</button>
                  <button class="btn-xs" id="btn-graph-fit" onclick="fitAllClusters()">Fit Network</button>
                  <button class="btn-xs" id="btn-graph-clear-trace" onclick="clearGraphTrace()">Reset Highlight</button>
                </div>
                <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;max-width:100%;">
                  <select id="graph-type-filter" onchange="setGraphNodeFilter(this.value)" style="padding:3px 8px;font-size:11px;max-width:100%;">
                    <option value="ALL">All Node Types</option>
                    <option value="BACKBONE_CORE">Tier 0: Gateway &amp; Engine Backbones</option>
                    <option value="INFRA_CLUSTER">Tier 1: Syndicate Hubs (Favicon/SAN/Brand)</option>
                    <option value="TARGET_TIER1">Tier 2: Tier-1 Fresh Targets</option>
                    <option value="TARGET_GOV_EDU">Tier 2: Gov/Edu Defacements</option>
                    <option value="BIOLINK_CLOUD_HUB">Tier 2: BioLink &amp; Cloud AMP Origins</option>
                  </select>
                  <button class="btn-xs btn-subtle-emerald" id="btn-graph-fullscreen" onclick="toggleGraphFullscreen()">Fullscreen 3D [F]</button>
                </div>
              </div>
              <div class="graph-canvas-wrap" id="graph-canvas-wrap">
                <canvas id="syndicate-canvas"></canvas>
                <div id="graph-3d-labels-layer"></div>
                <div class="graph-tooltip" id="graph-tooltip"></div>
              </div>
              <div class="graph-legend" id="graph-legend">
                <span class="game-keys-hint">WASD: FLY | SPACE/C: UP/DOWN | SHIFT: TURBO | DRAG: LOOK/ORBIT | CLICK: TRACE PATH | F: FULLSCREEN</span>
                <div style="display:flex;flex-wrap:wrap;gap:9px;">
                  <span class="leg-item"><span class="leg-dot" style="background:#60A5FA;"></span>Backbone Core</span>
                  <span class="leg-item"><span class="leg-dot" style="background:#06B6D4;"></span>Syndicate Hub</span>
                  <span class="leg-item"><span class="leg-dot" style="background:#F59E0B;"></span>TLS SAN / Edge</span>
                  <span class="leg-item"><span class="leg-dot" style="background:#10B981;"></span>Tier-1 / 3x Locked</span>
                  <span class="leg-item"><span class="leg-dot" style="background:#F43F5E;"></span>Gov/Edu Defaced</span>
                </div>
              </div>
            </div>

            <!-- Right Connected Sites & Pathway Dossier -->
            <div class="panel" style="max-height:580px;overflow-y:auto;" id="graph-node-inspector">
              <div class="panel-head">
                <h3 class="panel-title" id="graph-inspector-title">Connected Sites &amp; Pathway Dossier</h3>
              </div>
              <div id="graph-node-detail" class="sec-sub">
                Klik bola situs/hub mana pun di ruang 3D (atau klik "Demo Jalur Lintas Sindikat") untuk menyalakan jalur keterhubungan multi-hop &amp; daftar situs saudara.
              </div>
            </div>
          </div>

          <div class="grid-3">
            <div class="panel">
              <div class="panel-head"><h3 class="panel-title">Shared Favicon Hash Clusters</h3></div>
              <div id="clusters-fav-list" style="display:flex;flex-direction:column;gap:8px;"></div>
            </div>
            <div class="panel">
              <div class="panel-head"><h3 class="panel-title">Dedicated Multi-Subdomain / Root Clusters</h3></div>
              <div id="clusters-root-list" style="display:flex;flex-direction:column;gap:8px;"></div>
            </div>
            <div class="panel">
              <div class="panel-head"><h3 class="panel-title">White-Label Engine Signatures</h3></div>
              <div id="clusters-eng-list" style="display:flex;flex-direction:column;gap:8px;"></div>
            </div>
          </div>
        </section>

        <!-- WORKSPACE 5: SUBMIT QUEUE (IMPHNEN PRECISION COCKPIT) -->
        <section class="ws-view" id="view-submit">
          <div class="grid-2">
            <!-- Left: 20-Link Batch Generator -->
            <div class="panel">
              <div class="panel-head">
                <div>
                  <h2 class="panel-title">20-Link Bulk Submit Queue</h2>
                  <div class="sec-sub">Prioritas otomatis: 3/3 BOUNTY_LOCKED_3X + Tier 1 Fresh tanpa duplikat antar batch.</div>
                </div>
                <button class="btn-xs btn-subtle-emerald" id="btn-sub-lock-more" onclick="runEngine('verifier_3x', {limit: 40})">Lock More 3x Targets</button>
              </div>

              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
                <select id="sub-tier">
                  <option value="1" selected>Tier 1 Fresh Only</option>
                  <option value="all">All Verified (Tier 1 First)</option>
                  <option value="2">Tier 2 Only</option>
                </select>
                <select id="sub-cat">
                  <option value="ALL">All Categories</option>
                  <option value="JUDOL">JUDOL</option>
                  <option value="DEFACEMENT_JUDOL">DEFACEMENT_JUDOL</option>
                  <option value="PHISHING_ID">PHISHING_ID</option>
                  <option value="PINJOL_ILEGAL">PINJOL_ILEGAL</option>
                </select>
                <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--muted);">
                  <input type="checkbox" id="sub-only-locked" />
                  <span>Only 3/3 Locked</span>
                </label>
                <button id="btn-gen-batch" class="btn-primary" onclick="generateSubmitBatch()">Generate 20-Link Batch</button>
              </div>

              <textarea id="sub-batch-textarea" class="mono" readonly style="width:100%;min-height:205px;font-size:12px;line-height:1.55;" placeholder="Klik 'Generate 20-Link Batch' untuk menyiapkan maksimal 20 canonical URL siap tempel ke portal IMPHNEN..."></textarea>

              <div class="cooldown-track"><div class="cooldown-fill" id="cooldown-bar"></div></div>
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;font-size:11.5px;" class="mono">
                <span id="sub-batch-meta" class="sec-sub">No active batch reserved</span>
                <span id="sub-cooldown-text" class="ok-txt">COOLDOWN 3.0S: READY</span>
              </div>

              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
                <button id="btn-sub-copy" class="btn-subtle-emerald" onclick="copySubmitBatch()" disabled>COPY 20 LINKS</button>
                <button id="btn-sub-mark" class="btn-primary" onclick="markActiveBatch('SUBMITTED')" disabled>MARK BATCH SUBMITTED</button>
                <button id="btn-sub-rel" class="btn-amber" onclick="markActiveBatch('RELEASED')" disabled>RELEASE TO POOL</button>
              </div>

              <div id="sub-active-items" style="margin-bottom:12px;"></div>

              <div class="insp-label"><span>BATCH HISTORY</span></div>
              <div class="table-wrap">
                <table>
                  <thead>
                    <tr><th>Batch</th><th>Size</th><th>Status</th><th>Created At</th><th>Action</th></tr>
                  </thead>
                  <tbody id="sub-history-tbody"></tbody>
                </table>
              </div>
            </div>

            <!-- Right: Live IMPHNEN Rule Validator & Deduplicator -->
            <div class="panel">
              <div class="panel-head">
                <div>
                  <h2 class="panel-title">Live IMPHNEN Rule Validator &amp; Deduplicator</h2>
                  <div class="sec-sub">Tempel daftar URL mentah untuk menguji kanonikalisasi (hapus skema, www., query) &amp; cek duplikasi Vault.</div>
                </div>
              </div>
              <textarea id="val-raw-input" class="mono" style="width:100%;min-height:145px;font-size:11.5px;" placeholder="https://www.SlotGacor88.xyz/Daftar?ref=vip#top&#10;https://kampus.ac.id/slot-gacor/&#10;http://127.0.0.1:8080/invalid"></textarea>
              <div style="display:flex;gap:8px;margin:10px 0;">
                <button id="btn-val-preview" onclick="previewValidateUrls()">Validate &amp; Preview Rules</button>
                <button class="btn-primary" id="btn-val-ingest" onclick="ingestValidatedUrls()">Ingest &amp; Verify 3x to Vault</button>
              </div>
              <div id="val-preview-result"></div>
            </div>
          </div>

          <!-- Full-width Day-H Auto-Submit Live Engine -->
          <div class="panel" style="margin-top:14px;">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">Auto-Submit Live Engine (Day-H 3s Loop)</h2>
                <div class="sec-sub">Isi kontrak form dari F12 Network setelah login di portal IMPHNEN. Jika Form Action / Cookie kosong, sistem otomatis berjalan dalam mode Manual-Park ke <code>data/exports/autosubmit_queue/</code>.</div>
              </div>
              <span class="badge b-slate" id="as-status-badge">IDLE</span>
            </div>

            <div class="grid-3" style="margin-bottom:10px;">
              <div>
                <label class="sec-sub" style="display:block;margin-bottom:4px;">Form Action URL</label>
                <input id="as-form-action" class="mono" style="width:100%;" placeholder="https://imphnen.dev/hackaton-anti-judol/submit" />
              </div>
              <div>
                <label class="sec-sub" style="display:block;margin-bottom:4px;">Links Field Name</label>
                <input id="as-links-field" class="mono" style="width:100%;" value="links" placeholder="links" />
              </div>
              <div>
                <label class="sec-sub" style="display:block;margin-bottom:4px;">Submit Field &amp; Value</label>
                <div style="display:flex;gap:6px;">
                  <input id="as-submit-field" class="mono" style="width:55%;" placeholder="submit (opsional)" />
                  <input id="as-submit-value" class="mono" style="width:45%;" value="1" placeholder="1" />
                </div>
              </div>
            </div>

            <div class="grid-3" style="margin-bottom:10px;">
              <div>
                <label class="sec-sub" style="display:block;margin-bottom:4px;">Session Cookie (dari Request Headers)</label>
                <input id="as-cookie" type="password" class="mono" style="width:100%;" placeholder="session=...; csrftoken=..." autocomplete="off" />
              </div>
              <div>
                <label class="sec-sub" style="display:block;margin-bottom:4px;">Referer (opsional)</label>
                <input id="as-referer" class="mono" style="width:100%;" placeholder="https://imphnen.dev/hackaton-anti-judol" />
              </div>
              <div>
                <label class="sec-sub" style="display:block;margin-bottom:4px;">Durasi Window (menit)</label>
                <input id="as-duration" type="number" min="1" max="2880" class="mono" style="width:100%;" value="1440" />
              </div>
            </div>

            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
              <button class="btn-primary" id="btn-as-start" onclick="startAutosubmit()">START AUTO-SUBMIT</button>
              <button class="btn-crimson" id="btn-as-stop" onclick="stopAutosubmit()">STOP AUTO-SUBMIT</button>
              <button class="btn-xs" onclick="loadAutosubmitStatus()">Refresh Status</button>
              <span class="mono sec-sub" id="as-meta" style="margin-left:auto;">Sent: 0 | Parked: 0 | Duplicate: 0 | Failed: 0 | Queue: 0</span>
            </div>
          </div>
        </section>

        <!-- WORKSPACE 5B: HACKATHON 303 READINESS & CLUSTER SCOREBOARD -->
        <section class="ws-view" id="view-h303">
          <div class="panel" style="margin-bottom:14px;">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">Hackathon 303 Readiness &amp; Passive OSINT Matrix</h2>
                <div class="sec-sub">Status Netra DeepSeek Uncensored, 12 binary Go pasif, kesiapan root eTLD+1 Vault, dan proyeksi skor (Cap 20 x 4 penuh + 0.5x slot 5-60).</div>
              </div>
              <button class="btn-xs btn-subtle-emerald" onclick="if (typeof window.loadH303Panel === 'function') window.loadH303Panel();">Refresh H303</button>
            </div>

            <div class="arsenal-summary-bar" style="grid-template-columns:repeat(5, minmax(0, 1fr));margin-bottom:12px;">
              <div>
                <div class="arsenal-metric-lbl">NETRA AI (WAJIB)</div>
                <div class="arsenal-metric-val" id="h303-kpi-netra"><span class="badge b-slate">CHECKING</span></div>
              </div>
              <div>
                <div class="arsenal-metric-lbl">PASSIVE GO BINARIES</div>
                <div class="arsenal-metric-val" id="h303-kpi-bins"><span class="badge b-slate">0/12</span></div>
              </div>
              <div>
                <div class="arsenal-metric-lbl">MULTI-CLASS CLUSTERS</div>
                <div class="arsenal-metric-val" id="h303-kpi-clusters">0</div>
              </div>
              <div>
                <div class="arsenal-metric-lbl">SUBMISSION BUNDLES</div>
                <div class="arsenal-metric-val" id="h303-kpi-subs">0/0 valid</div>
              </div>
              <div>
                <div class="arsenal-metric-lbl">PROJECTED SCORE</div>
                <div class="arsenal-metric-val ok-txt" id="h303-kpi-score">0 pts</div>
              </div>
            </div>

            <div id="h303-funnel-summary" style="margin-bottom:10px;"></div>

            <div class="insp-label">12 PASSIVE GO OSINT BINARIES</div>
            <div id="h303-bin-badges" style="display:flex;gap:6px;flex-wrap:wrap;"></div>
          </div>

          <div class="panel" style="margin-bottom:14px;">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">Top Multi-Class Cluster Scoreboard</h2>
                <div class="sec-sub">Urutan klaster lintas-kelas sinyal independen (memilih 4 slot penuh 1.0x terlebih dahulu sebelum slot 5-60 berbobot 0.5x).</div>
              </div>
              <span class="badge b-slate" id="h303-clusters-source">No cluster manifest yet</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Rank</th>
                    <th>Cluster ID</th>
                    <th>Primary seed_domain</th>
                    <th>Domains</th>
                    <th>Signal Classes</th>
                    <th>Proj. Score</th>
                    <th>Slot Tier</th>
                  </tr>
                </thead>
                <tbody id="h303-clusters-tbody"></tbody>
              </table>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <div>
                <h2 class="panel-title">Submission Bundles &amp; Lampiran C Gate</h2>
                <div class="sec-sub">Validasi otomatis schema claims.json, text-layer PDF &lt;= 25 MB, nol PII korban, dan jumlah tiket abuse resmi (ref_id).</div>
              </div>
              <span class="badge b-ice">templates/hackathon303/</span>
            </div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Submission ID</th>
                    <th>seed_domain</th>
                    <th>Lampiran C</th>
                    <th>Score (Cap 20)</th>
                    <th>Tickets / Free Updates</th>
                    <th>PDF Size</th>
                    <th>Highest ACT_*</th>
                  </tr>
                </thead>
                <tbody id="h303-subs-tbody"></tbody>
              </table>
            </div>
          </div>
        </section>

        <!-- WORKSPACE 6: SETTINGS & WRITE-UP -->
        <section class="ws-view" id="view-settings">
          <div class="grid-2">
            <div class="panel">
              <div class="panel-head">
                <div>
                  <h2 class="panel-title">Plug-and-Play API Key &amp; Engine Configuration</h2>
                  <div class="sec-sub">Disimpan aman ke .env lokal &amp; dimuat ulang otomatis tanpa ekspos kunci mentah ke browser.</div>
                </div>
                <span class="badge b-emerald" id="cfg-ai-badge">LOCAL DEEP DOM READY</span>
              </div>

              <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px;">
                <div>
                  <div class="insp-label">DEEPSEEK API KEY</div>
                  <input id="cfg-ds-key" class="mono" style="width:100%;" placeholder="sk-..." />
                </div>
                <div>
                  <div class="insp-label">DEEPSEEK BASE URL (OPENAI / NETRA)</div>
                  <input id="cfg-ds-url" class="mono" style="width:100%;" />
                </div>
                <div>
                  <div class="insp-label">DEEPSEEK MODEL</div>
                  <input id="cfg-ds-model" class="mono" style="width:100%;" />
                </div>
                <div>
                  <div class="insp-label">URLSCAN.IO API KEY</div>
                  <input id="cfg-us-key" class="mono" style="width:100%;" placeholder="Optional API-Key" />
                </div>
                <div>
                  <div class="insp-label">GEMINI API KEY</div>
                  <input id="cfg-gm-key" class="mono" style="width:100%;" placeholder="AIza..." />
                </div>
                <div>
                  <div class="insp-label">GEMINI MODEL</div>
                  <input id="cfg-gm-model" class="mono" style="width:100%;" />
                </div>
              </div>

              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
                <button class="btn-primary" id="btn-cfg-save" onclick="saveSettings()">Save &amp; Hot-Reload .env</button>
                <button class="btn-subtle-emerald" id="btn-cfg-test-ai" onclick="testAiVerifier()">Test AI / Second-Opinion Verifier</button>
                <button id="btn-cfg-sync-tp" onclick="runEngine('sync_trustpositif', {})">Sync TrustPositif DB</button>
              </div>
              <div id="cfg-status-msg" style="margin-bottom:12px;"></div>

              <div class="insp-label"><span>12-TOOL BINARY &amp; MODULE HEALTH MATRIX</span></div>
              <div class="table-wrap">
                <table>
                  <thead><tr><th>Tool</th><th>Category</th><th>Binary / Runtime</th><th>Status</th></tr></thead>
                  <tbody id="settings-health-tbody"></tbody>
                </table>
              </div>
            </div>

            <div class="panel">
              <div class="panel-head">
                <div>
                  <h2 class="panel-title">Hackathon Write-Up &amp; Forensic Evidence Generator</h2>
                  <div class="sec-sub">Laporan Markdown otomatis berisi metodologi pasif legal, protokol 3-pass, dan sampel temuan terverifikasi.</div>
                </div>
                <div style="display:flex;gap:6px;">
                  <button class="btn-xs" id="btn-writeup-regen" onclick="loadWriteupPreview(true)">Regenerate</button>
                  <button class="btn-xs btn-subtle-emerald" id="btn-writeup-copy" onclick="copyWriteupMarkdown()">Copy Markdown</button>
                  <a class="btn btn-xs btn-primary" id="btn-writeup-dl" href="/api/export/writeup">Download .md</a>
                </div>
              </div>
              <textarea id="writeup-preview-box" class="mono" readonly style="width:100%;min-height:430px;font-size:11.5px;line-height:1.5;"></textarea>
            </div>
          </div>
        </section>

      </main>

      <!-- Persistent Collapsible Bottom Live Terminal Log Drawer -->
      <footer class="terminal-drawer collapsed" id="terminal-drawer">
        <div class="terminal-resizer" id="terminal-resizer" role="separator" aria-orientation="horizontal"
             aria-label="Resize live terminal log panel" tabindex="0" title="Drag to resize · Double-click to collapse/expand"></div>
        <div class="term-head" style="cursor:pointer;" onclick="toggleTerminalDrawer()">
          <div style="display:flex;align-items:center;gap:8px;min-width:0;overflow:hidden;">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" style="flex-shrink:0;"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
            <span style="flex-shrink:0;">Live Terminal Log</span>
            <span class="badge b-slate" id="term-count-label">0 events</span>
            <span class="mono sec-sub" id="term-inline-latest" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:400;font-size:11px;"></span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;flex-shrink:0;" onclick="event.stopPropagation()">
            <label style="display:inline-flex;align-items:center;gap:4px;font-size:11px;color:var(--muted);font-weight:400;cursor:pointer;">
              <input type="checkbox" id="term-autoscroll" checked />
              <span>Auto-scroll</span>
            </label>
            <button class="btn-xs" onclick="clearTerminalLogs()">Clear</button>
            <button class="icon-btn" title="Collapse / Expand Terminal" onclick="toggleTerminalDrawer()">
              <svg id="term-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" style="transform:rotate(180deg);transition:transform 0.15s;"><polyline points="6 9 12 15 18 9"/></svg>
            </button>
          </div>
        </div>
        <div class="term-body" id="term-body"></div>
      </footer>
    </div>
  </div>

  <script src="/static/game3d_network.js"></script>
  <script src="/static/h303_panel.js"></script>
  <script>
    /* ================= CSRF FETCH GUARD ================= */
    const R303_CSRF_TOKEN = '__R303_CSRF_TOKEN__';
    (function installCsrfFetchWrapper() {
      const origFetch = window.fetch.bind(window);
      window.fetch = function r303Fetch(input, init) {
        const opts = Object.assign({}, init || {});
        const method = String(opts.method || 'GET').toUpperCase();
        const urlStr = typeof input === 'string' ? input : (input && input.url ? input.url : '');
        if (
          (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') &&
          urlStr.startsWith('/api/')
        ) {
          const headers = new Headers(opts.headers || {});
          if (!headers.has('X-R303-Token')) {
            headers.set('X-R303-Token', R303_CSRF_TOKEN);
          }
          opts.headers = headers;
        }
        return origFetch(input, opts);
      };
    })();

    async function readErrorDetail(res, fallbackMsg) {
      try {
        const data = await res.json();
        if (data && typeof data.detail === 'string' && data.detail) return data.detail;
      } catch (e) {}
      return fallbackMsg || `HTTP ${res.status}`;
    }

    /* ================= GLOBAL STATE ================= */
    let currentView = 'overview';
    let lastStats = {};
    let arsenalTools = [];
    let vaultPage = 0;
    let vaultFavFilter = '';
    let vaultRootFilter = '';
    let vaultClusterFilter = '';
    let vaultClusterLabel = '';
    let vaultGovEduOnly = false;
    let selectedCanonicalKey = '';
    let selectedVaultKeys = new Set();
    let activeBatch = null;
    let activeBatchUrls = [];
    let cooldownTimer = null;
    let searchDebounce = null;
    let lastLogId = 0;
    let selectedBpIndex = 0;
    let wasJobRunning = false;

    const BLUEPRINT_STAGES = [
      {
        what: "Mengumpulkan kandidat URL/domain ilegal Indonesia secara 100% pasif tanpa port scanning atau eksploitasi aktif.",
        tools: "CertStream Go CT, crt.sh, URLScan.io Search API, Wayback CDX, CommonCrawl CDX, Subfinder, GAU, xurlfind3r.",
        why: "Mematuhi aturan ketat hukum & kompetisi IMPHNEN sekaligus menangkap infrastruktur sindikat detik pertama sertifikat SSL dibuat.",
        metricFn: s => `${s.total || 0} total URL kanonik ditemukan di Vault`
      },
      {
        what: "Membongkar pembungkus redirect (?url=, ?u=, ?target=, Base64) pada rotator Heylink/Linktree/AMP dan menormalkan format kanonik.",
        tools: "Passive Redirect Unwrapper + Offline PSL TLDExtract + IMPHNEN Canonicalizer.",
        why: "Aturan IMPHNEN mewajibkan tanpa skema http/https, hapus www. saja, pertahankan subdomain (m., vip., rtp.) & huruf path, maksimal 300 karakter.",
        metricFn: s => `0 pelanggaran skema/www. | ${s.source_families?.mirror?.total || 0} tautan mirror berhasil dibuka`
      },
      {
        what: "Melindungi domain sah (media nasional, bank resmi, beranda .go.id/.ac.id) & memeriksa daftar blokir TrustPositif Komdigi.",
        tools: "Strict Safe Allowlist + O(1) TrustPositif Cache (~1.89M domain) + Shared-Cloud Subdomain Resolver.",
        why: "Subdomain baru di pages.dev / vercel.app yang belum masuk TrustPositif diprioritaskan sebagai Tier 1 (poin maksimal).",
        metricFn: s => `Tier 1 Fresh: ${s.tier1_ready || 0} | Tier 2 (Terdaftar TP): ${s.tier2_ready || 0}`
      },
      {
        what: "Menguji setiap kandidat melalui 3 tahap terpisah dengan jeda waktu & resolver berbeda (1.1.1.1 lalu 8.8.8.8 + Scrapling Anti-CF).",
        tools: "pd-httpx.exe (Cloudflare 1.1.1.1), Async HTTP / Google 8.8.8.8, Scrapling Fetcher + Camoufox Stealth.",
        why: "Mencegah target glitch/rotator sementara diklaim valid. Jika Pass 1 hidup namun Pass 2 berubah 404/benign, dikarantina sebagai FLAKY_TRANSIENT.",
        metricFn: s => `Verified Hidup: ${s.verified_total || 0} | Flaky Dikarantina: ${s.flaky_transient || 0}`
      },
      {
        what: "Membedah bobot kata kunci judol/phishing/pinjol, struktur DOM (form/QRIS/LiveChat), serta menyaring artikel edukasi kampus.",
        tools: "Weighted Anti-Judol Lexicon + Deep DOM Structural Analyzer + Anti-Educational/OJS Guard + Optional DeepSeek/Gemini.",
        why: "Artikel KKN/jurnal/berita 'sosialisasi bahaya judi online' di .ac.id/.go.id otomatis ditolak kecuali terdapat tombol transaksi aktif.",
        metricFn: s => `Dead / Ditolak False-Positive: ${s.dead_or_rejected || 0} URL dibersihkan`
      },
      {
        what: "Menyegel target dengan bukti lengkap 3/3 (BOUNTY_LOCKED_3X) + SHA-256 content hash ke antrean batch 20-link dengan disiplin jeda 3 detik.",
        tools: "SQLite WAL Atomic Batch Transaction + Live IMPHNEN Validator + Markdown Write-Up Exporter.",
        why: "Menjamin setiap batch 20 link bebas duplikat, berakurasi setingkat laporan bug bounty profesional, dan siap disubmit cepat.",
        metricFn: s => `3/3 Bounty Locked: ${s.bounty_locked_total || 0} | Submitted: ${s.submitted || 0}`
      }
    ];

    function esc(s) {
      // SECURITY: escape backslashes and line breaks FIRST, and map `'` to the
      // JS-inert escape `\u0027`, never `&#39;`. Browsers entity-decode attribute
      // values BEFORE the JS parser runs, so raw `\` or `&#39;` inside
      // onclick="fn('...')" can break out of the string literal (stored XSS).
      return String(s ?? '')
        .replace(/\\/g, '\\\\')
        .replace(/\r/g, '\\r')
        .replace(/\n/g, '\\n')
        .replace(/[&<>"']/g, c => ({
          '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '\\u0027'
        }[c]));
    }

    function showToast(title, msg, variant = 'ok') {
      const stack = document.getElementById('toast-stack');
      if (!stack) return;
      // Keep at most 1 crisp active toast so rapid clicks never stack over mobile/desktop UI
      stack.innerHTML = '';
      const el = document.createElement('div');
      el.className = 'toast-item' + (variant === 'warn' ? ' warn' : variant === 'err' ? ' err' : '');
      el.innerHTML = `<div class="toast-title">${esc(title)}</div><div class="toast-msg">${esc(msg)}</div>`;
      stack.appendChild(el);
      setTimeout(() => { if (el.parentNode) el.remove(); }, 2200);
    }

    function fmtCompact(n) {
      const num = Number(n || 0);
      if (num >= 1000000) return (num / 1000000).toFixed(2) + 'M';
      if (num >= 10000) return (num / 1000).toFixed(1) + 'K';
      return num.toLocaleString('en-US');
    }

    function gradeBadge(grade, passes, status) {
      const g = String(grade || 'UNVERIFIED').toUpperCase();
      const st = String(status || '').toUpperCase();
      if (g === 'BOUNTY_LOCKED_3X') return `<span class="badge b-emerald">3/3 LOCKED</span>`;
      if (g === 'FLAKY_TRANSIENT') return `<span class="badge b-amber">FLAKY 2/3</span>`;
      if (g === 'PASS_2_CONSISTENT') return `<span class="badge b-emerald">2/3 STABLE</span>`;
      if (st === 'VERIFIED') return `<span class="badge b-emerald">VERIFIED</span>`;
      if (st === 'SUBMITTED') return `<span class="badge b-slate">SUBMITTED</span>`;
      if (st === 'DEAD' || st === 'REJECTED' || g === 'REJECTED_FP') return `<span class="badge b-slate">${esc(st || 'REJECTED')}</span>`;
      return `<span class="badge b-amber">${esc(st || 'CANDIDATE')}</span>`;
    }

    function scoreBadge(sc) {
      const n = Number(sc || 0);
      const cls = n >= 80 ? 'b-crimson' : n >= 65 ? 'b-emerald' : n >= 30 ? 'b-amber' : 'b-slate';
      return `<span class="badge ${cls}">${n}</span>`;
    }

    /* ================= NAVIGATION & KPI SHORTCUTS ================= */
    function switchView(viewId, ev) {
      if (ev) ev.preventDefault();
      const valid = ['overview', 'arsenal', 'vault', 'clusters', 'submit', 'h303', 'settings'];
      const target = valid.includes(viewId) ? viewId : 'overview';
      currentView = target;
      if (window.location.hash !== '#' + target) {
        history.replaceState(null, '', '#' + target);
      }
      document.querySelectorAll('.nav-item').forEach(el => {
        el.classList.toggle('active', el.dataset.view === target);
      });
      document.querySelectorAll('.ws-view').forEach(el => {
        el.classList.toggle('active', el.id === 'view-' + target);
      });

      if (target === 'vault') loadVaultTable();
      if (target === 'arsenal') loadArsenalStatus();
      if (target === 'clusters') {
        if (typeof window.resumeGraphLoop === 'function') window.resumeGraphLoop();
        loadClusters();
        loadNetworkGraph();
      }
      if (target === 'submit') { loadBatchesHistory(); loadAutosubmitStatus(); }
      if (target === 'h303' && typeof window.loadH303Panel === 'function') { window.loadH303Panel(); }
      if (target === 'settings') { loadSettingsView(); loadWriteupPreview(false); loadArsenalStatus(); }
    }

    function jumpVaultPreset(preset) {
      vaultFavFilter = '';
      vaultRootFilter = '';
      vaultClusterFilter = '';
      vaultClusterLabel = '';
      vaultGovEduOnly = false;
      vaultPage = 0;
      document.getElementById('v-search').value = '';
      document.getElementById('v-tier').value = '';
      document.getElementById('v-status').value = 'ALL';
      document.getElementById('v-grade').value = 'ALL';
      document.getElementById('v-cat').value = 'ALL';

      if (preset === 'TIER1') {
        document.getElementById('v-status').value = 'VERIFIED';
        document.getElementById('v-tier').value = '1';
      } else if (preset === 'LOCKED3X') {
        document.getElementById('v-status').value = 'ALL';
        document.getElementById('v-grade').value = 'BOUNTY_LOCKED_3X';
      } else if (preset === 'GOVEDU') {
        document.getElementById('v-status').value = 'ALL';
        vaultGovEduOnly = true;
      }
      syncVaultFilterChips();
      switchView('vault');
    }

    /* ================= TELEMETRY & STATS ================= */
    function selectBlueprintStage(idx) {
      selectedBpIndex = idx;
      document.querySelectorAll('.bp-box').forEach(b => {
        b.classList.toggle('selected', Number(b.dataset.bp) === idx);
      });
      const st = BLUEPRINT_STAGES[idx];
      const card = document.getElementById('bp-detail-card');
      card.innerHTML = `
        <div><div class="bp-col-label">APA YANG TERJADI DI TAHAP INI?</div><div>${esc(st.what)}</div></div>
        <div><div class="bp-col-label">TOOLS SIBER YANG BEKERJA</div><div class="mono" style="font-size:11.5px;color:var(--text);">${esc(st.tools)}</div></div>
        <div><div class="bp-col-label">KENAPA ATURAN INI DIPAKAI?</div><div>${esc(st.why)}</div></div>
        <div><div class="bp-col-label">METRIK VAULT SAAT INI</div><div class="mono" style="font-size:12.5px;color:var(--accent);font-weight:600;">${esc(st.metricFn(lastStats))}</div></div>
      `;
    }

    /* Kept for call sites that want a full refresh: the realtime socket owns the
       KPI pills, so this only re-hydrates the slower overview panels. */
    async function loadStats() {
      await loadStatsPanels();
    }

    function jumpVaultSource(fam) {
      clearAllVaultFilters(false);
      document.getElementById('v-search').value = fam === 'feeds' ? 'urlscan' : fam;
      document.getElementById('v-status').value = 'ALL';
      switchView('vault');
    }

    async function openOrInspectTarget(ckey) {
      const checkRes = await fetch('/api/urls/detail?allow_missing=true&canonical_key=' + encodeURIComponent(ckey));
      const checkData = await checkRes.json();
      if (checkRes.ok && checkData && checkData.found) {
        openInVaultInspector(ckey);
      } else {
        document.getElementById('arsenal-tool-select').value = 'deep_osint_dossier';
        document.getElementById('arsenal-target-input').value = ckey;
        switchView('arsenal');
        executeArsenalTool();
      }
    }

    function openInVaultInspector(ckey) {
      selectedCanonicalKey = ckey;
      switchView('vault');
      inspectTarget(ckey);
    }

    /* ================= AUTOPILOT & JOBS ================= */
    /* Job/stepper state now arrives on /ws/live frames. This one-shot is kept for
       explicit user actions (after starting/stopping a task) and falls back to a
       plain REST read, then feeds the same renderer the socket uses. */
    async function pollJobs() {
      try {
        const res = await fetch('/api/jobs');
        applyLiveJob(await res.json());
      } catch (e) {}
    }

    async function toggleAutopilot() {
      const jRes = await fetch('/api/jobs');
      if (!jRes.ok) {
        showToast('JOB STATUS ERROR', await readErrorDetail(jRes, 'Gagal membaca status task.'), 'err');
        return;
      }
      const job = await jRes.json();
      if (job.running) {
        const stopRes = await fetch('/api/autopilot/stop', { method: 'POST' });
        if (!stopRes.ok) {
          showToast('STOP FAILED', await readErrorDetail(stopRes, 'Gagal menghentikan task aktif.'), 'err');
          return;
        }
        showToast('STOP SIGNAL EXECUTED', 'Membatalkan task aktif secara instan (< 0.5s)...', 'warn');
      } else {
        openTerminalDrawer();
        const sRes = await fetch('/api/autopilot/start', { method: 'POST' });
        if (!sRes.ok) {
          showToast('AUTOPILOT BUSY', await readErrorDetail(sRes, 'Gagal memulai autopilot.'), 'warn');
          return;
        }
        showToast('AUTOPILOT STARTED', 'End-to-End 5-Stage Passive OSINT & 3x Lock sedang berjalan.', 'ok');
      }
      await pollJobs();
      pollLogs();
    }

    async function runEngine(engine, payload) {
      openTerminalDrawer();
      const res = await fetch(`/api/engines/${engine}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload || {})
      });
      if (!res.ok) {
        showToast('TASK BUSY', await readErrorDetail(res, 'Engine lain sedang berjalan.'), 'warn');
        return;
      }
      showToast('ENGINE LAUNCHED', `Menjalankan '${engine}' di latar belakang. Pantau Live Terminal Log.`, 'ok');
      pollJobs();
      pollLogs();
    }

    /* ================= LIVE TERMINAL LOG STREAM ================= */
    const TERM_COLLAPSED_PX = 34;
    const TERM_DEFAULT_PX = 180;
    const TERM_MIN_OPEN_PX = 110;
    let termHeight = TERM_DEFAULT_PX;
    try {
      const saved = parseInt(localStorage.getItem('r303.termHeight') || '', 10);
      if (Number.isFinite(saved) && saved >= TERM_MIN_OPEN_PX) termHeight = saved;
    } catch (e) {}

    function termMaxHeight() {
      return Math.max(TERM_MIN_OPEN_PX, Math.round(window.innerHeight * 0.85));
    }

    function setTerminalHeight(px, { persist = true } = {}) {
      const dr = document.getElementById('terminal-drawer');
      if (!dr) return;
      termHeight = Math.max(TERM_MIN_OPEN_PX, Math.min(termMaxHeight(), Math.round(px)));
      dr.classList.remove('collapsed');
      dr.style.height = `${termHeight}px`;
      if (persist) {
        try { localStorage.setItem('r303.termHeight', String(termHeight)); } catch (e) {}
      }
      syncDrawerPadding();
    }

    function syncDrawerPadding() {
      const dr = document.getElementById('terminal-drawer');
      const mainCol = document.querySelector('.main-col');
      const chev = document.getElementById('term-chevron');
      const resizer = document.getElementById('terminal-resizer');
      const isOpen = dr && !dr.classList.contains('collapsed');
      if (mainCol) mainCol.classList.toggle('drawer-open', Boolean(isOpen));
      if (chev) chev.style.transform = isOpen ? 'rotate(0deg)' : 'rotate(180deg)';
      if (resizer) {
        resizer.setAttribute('aria-valuenow', String(isOpen ? Math.round(parseFloat(dr.style.height) || termHeight) : TERM_COLLAPSED_PX));
        resizer.setAttribute('aria-valuemin', String(TERM_COLLAPSED_PX));
        resizer.setAttribute('aria-valuemax', String(termMaxHeight()));
      }
    }

    function expandTerminalDrawer() {
      const dr = document.getElementById('terminal-drawer');
      if (!dr) return;
      termHeight = Math.max(TERM_MIN_OPEN_PX, Math.min(termMaxHeight(), termHeight));
      dr.classList.remove('collapsed');
      dr.style.height = `${termHeight}px`;
      syncDrawerPadding();
    }

    function openTerminalDrawer() {
      const dr = document.getElementById('terminal-drawer');
      if (dr && dr.classList.contains('collapsed')) expandTerminalDrawer();
    }

    function initTerminalResizer() {
      const dr = document.getElementById('terminal-drawer');
      const handle = document.getElementById('terminal-resizer');
      if (!dr || !handle) return;
      let dragStartY = 0;
      let dragStartH = 0;
      let dragging = false;

      const onMove = (evt) => {
        if (!dragging) return;
        const y = evt.touches ? evt.touches[0].clientY : evt.clientY;
        const desired = dragStartH + (dragStartY - y);
        if (dr.classList.contains('collapsed')) {
          // Pulling up from the collapsed strip re-opens it as soon as there is room.
          if (desired > TERM_MIN_OPEN_PX) setTerminalHeight(desired, { persist: false });
        } else if (desired < 90) {
          // Dragging well below the minimum snaps shut (one gesture = collapse).
          dr.classList.add('collapsed');
          dr.style.height = '';
          syncDrawerPadding();
        } else {
          setTerminalHeight(desired, { persist: false });
        }
        if (evt.cancelable) evt.preventDefault();
      };
      const onUp = () => {
        if (!dragging) return;
        dragging = false;
        dr.classList.remove('resizing');
        document.body.style.userSelect = '';
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
        document.removeEventListener('touchmove', onMove);
        document.removeEventListener('touchend', onUp);
        try { localStorage.setItem('r303.termHeight', String(termHeight)); } catch (e) {}
        syncDrawerPadding();
      };
      const onDown = (evt) => {
        if (evt.button !== undefined && evt.button > 0) return;
        dragging = true;
        dragStartY = evt.touches ? evt.touches[0].clientY : evt.clientY;
        dragStartH = dr.classList.contains('collapsed') ? TERM_MIN_OPEN_PX : (parseFloat(dr.style.height) || termHeight);
        dr.classList.add('resizing');
        document.body.style.userSelect = 'none';
        document.addEventListener('mousemove', onMove);
        document.addEventListener('mouseup', onUp);
        document.addEventListener('touchmove', onMove, { passive: false });
        document.addEventListener('touchend', onUp);
        if (evt.cancelable) evt.preventDefault();
      };

      handle.addEventListener('mousedown', onDown);
      handle.addEventListener('touchstart', onDown, { passive: false });
      handle.addEventListener('dblclick', () => toggleTerminalDrawer());
      handle.addEventListener('keydown', (evt) => {
        const step = evt.shiftKey ? 48 : 16;
        const base = dr.classList.contains('collapsed') ? TERM_MIN_OPEN_PX : (parseFloat(dr.style.height) || termHeight);
        if (evt.key === 'ArrowUp') setTerminalHeight(base + step);
        else if (evt.key === 'ArrowDown') setTerminalHeight(base - step);
        else if (evt.key === 'Home') setTerminalHeight(TERM_MIN_OPEN_PX);
        else if (evt.key === 'End') setTerminalHeight(termMaxHeight());
        else if (evt.key === 'Enter' || evt.key === ' ') toggleTerminalDrawer();
        else return;
        evt.preventDefault();
      });
      window.addEventListener('resize', () => {
        if (!dr.classList.contains('collapsed')) setTerminalHeight(termHeight, { persist: false });
      });
      syncDrawerPadding();
    }
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initTerminalResizer);
    } else {
      initTerminalResizer();
    }

    /* Log lines now arrive on /ws/live frames (`events`). Kept as a one-shot
       catch-up for explicit user actions and non-socket fallback. */
    async function pollLogs() {
      try {
        const res = await fetch(`/api/logs?since=${lastLogId}&limit=120`);
        appendLiveLogs(await res.json());
      } catch (e) {}
    }

    /* ================= REALTIME SERVER-PUSH (/ws/live) =================
     * Replaces the old polling architecture:
     *   - pollLogs every 1.1s   -> `events` frames on the socket
     *   - pollJobs every 1.5s   -> `job` + `pipeline` on every frame
     *   - loadStats every 8s    -> `stats` (cheap counters) on every frame
     *     plus one slow 15s fallback for the panels the socket does not carry
     *     (source-family table, recent runs, top verified rows).
     * One socket per tab, auto-reconnect with exponential backoff + jitter.
     */
    const LIVE_WS_PATH = '/ws/live';
    const LIVE_FALLBACK_MS = 15000;
    let liveSocket = null;
    let liveReconnectAttempt = 0;
    let liveReconnectTimer = null;
    let liveHasConnectedBefore = false;
    let liveFramesReceived = 0;
    let liveLastFrameAt = 0;

    function setLiveBadge(state, label, meta) {
      const badge = document.getElementById('live-badge');
      const lbl = document.getElementById('live-badge-label');
      const mt = document.getElementById('live-badge-meta');
      if (badge) {
        badge.classList.toggle('is-live', state === 'live');
        badge.classList.toggle('is-warn', state === 'warn');
        badge.classList.toggle('is-down', state === 'down');
      }
      if (lbl && label !== undefined) lbl.textContent = label;
      if (mt && meta !== undefined) mt.textContent = meta;
    }

    function applyLiveStats(stats) {
      if (!stats) return;
      // Merge the cheap counters into lastStats so blueprint/detail cards stay fresh
      // without paying for the full /api/stats build on every tick.
      lastStats = Object.assign({}, lastStats || {}, stats);

      const setText = (id, val) => {
        const el = document.getElementById(id);
        if (el && val !== undefined && val !== null) el.textContent = val;
      };
      setText('top-vault', fmtCompact(stats.total));
      setText('top-tier1', fmtCompact(stats.tier1_ready));
      setText('top-locked', fmtCompact(stats.bounty_locked_total));
      setText('top-submitted', fmtCompact(stats.submitted));
      setText('nav-vault-cnt', stats.total ?? 0);
      setText('bp-m-0', `${stats.total || 0} URL`);
      setText('bp-m-2', `${stats.tier1_ready || 0} Tier-1`);
      setText('bp-m-3', `${stats.verified_total || 0} Live`);
      setText('bp-m-4', `${stats.dead_or_rejected || 0} Filtered`);
      setText('bp-m-5', `${stats.bounty_locked_total || 0} Locked`);
      const detail = document.getElementById('bp-detail-card');
      if (detail && detail.innerHTML.trim() && typeof selectBlueprintStage === 'function') {
        // Only re-render the metric line, cheap enough at 1 frame / ~1.75s.
        selectBlueprintStage(selectedBpIndex);
      }
    }

    function applyLivePipeline(pipe, job) {
      if (pipe) {
        lastStats.pipeline = pipe;
        const running = Boolean(pipe.running);
        const btn = document.getElementById('btn-pipeline');
        const lbl = document.getElementById('btn-pipeline-label');
        if (btn && lbl) {
          btn.classList.toggle('btn-danger', running);
          btn.classList.toggle('btn-subtle-emerald', !running);
          lbl.textContent = running ? 'STOP PIPELINE' : 'START PIPELINE';
        }
        const meta = document.getElementById('live-badge-meta');
        if (meta) {
          const cyc = Number(pipe.cycle || 0);
          const ready = Number(pipe.submit_ready || 0);
          meta.textContent = running ? `CYCLE ${cyc} · READY ${ready}` : `IDLE · READY ${ready}`;
        }
      }
      if (job) applyLiveJob(job);
    }

    function applyLiveJob(job) {
      const dot = document.getElementById('rail-dot');
      const stTxt = document.getElementById('rail-status-text');
      const pill = document.getElementById('rail-task-pill');
      const topBadge = document.getElementById('top-live-job-badge');
      const btn = document.getElementById('btn-autopilot');
      const btnLbl = document.getElementById('btn-autopilot-label');
      if (!dot || !stTxt) return;

      const rawStage = Number(job.stage ?? 5);
      const activeStage = job.running ? (rawStage || 1) : 5;
      document.querySelectorAll('#pipeline-stepper .step-node').forEach(node => {
        const s = Number(node.dataset.stage);
        node.classList.toggle('active', job.running ? s === activeStage : s === 5);
        node.classList.toggle('done', job.running && s < activeStage);
      });

      if (job.running) {
        wasJobRunning = true;
        dot.classList.add('busy');
        stTxt.textContent = 'RUNNING TASK';
        if (pill) {
          pill.style.display = 'block';
          pill.textContent = `${job.engine} (stage ${activeStage}/5)`;
        }
        if (topBadge) {
          topBadge.style.display = 'inline-flex';
          topBadge.textContent = `ACTIVE: ${job.engine} [${activeStage}/5]`;
        }
        if (btn && btnLbl) {
          btn.className = 'btn-danger solid';
          btnLbl.textContent = 'STOP RUNNING TASK';
        }
      } else {
        if (wasJobRunning) {
          wasJobRunning = false;
          if (rawStage === 0) {
            showToast('TASK CANCELLED', `Task '${job.engine || 'autopilot'}' dihentikan seketika.`, 'warn');
          } else {
            showToast('PIPELINE COMPLETE', `Task '${job.engine || 'engine'}' selesai dieksekusi.`, job.error ? 'err' : 'ok');
          }
          // A task just finished: refresh the panels the socket does not carry.
          loadStatsPanels();
          if (currentView === 'vault') loadVaultTable();
          if (currentView === 'clusters') { loadClusters(); loadNetworkGraph(); }
        }
        dot.classList.remove('busy');
        stTxt.textContent = 'ENGINE ONLINE';
        if (pill) pill.style.display = 'none';
        if (topBadge) topBadge.style.display = 'none';
        if (btn && btnLbl) {
          btn.className = 'btn-primary';
          btnLbl.textContent = 'RUN END-TO-END AUTOPILOT';
        }
      }
    }

    function appendLiveLogs(entries) {
      if (!Array.isArray(entries) || !entries.length) return;
      const body = document.getElementById('term-body');
      if (!body) return;
      const frag = document.createDocumentFragment();
      let latestEntry = null;
      for (const e of entries) {
        lastLogId = Math.max(lastLogId, e.id);
        latestEntry = e;
        const div = document.createElement('div');
        div.className = 'log-line';
        div.innerHTML = `<span class="log-ts">${esc(e.ts)}</span><span class="log-src">[${esc(e.source)}]</span><span class="log-lvl-${esc(e.level)}">[${esc(e.level)}]</span><span class="log-msg">${esc(e.msg)}</span>`;
        frag.appendChild(div);
      }
      body.appendChild(frag);
      while (body.children.length > 300) body.removeChild(body.firstChild);
      const cnt = document.getElementById('term-count-label');
      if (cnt) cnt.textContent = `${body.children.length} events`;
      if (latestEntry) {
        const inl = document.getElementById('term-inline-latest');
        if (inl) inl.textContent = `${latestEntry.ts} [${latestEntry.source}] ${latestEntry.msg}`;
      }
      const autoscroll = document.getElementById('term-autoscroll');
      if (autoscroll && autoscroll.checked) body.scrollTop = body.scrollHeight;
    }

    function feedLiveGraph(newNodes) {
      if (!Array.isArray(newNodes) || newNodes.length === 0) return;
      if (typeof window.applyLiveGraphNodes !== 'function') return;
      try {
        window.applyLiveGraphNodes(newNodes);
      } catch (err) {
        console.warn('[live] failed to append nodes', err);
      }
    }

    function handleLiveFrame(msg) {
      liveFramesReceived++;
      liveLastFrameAt = Date.now();
      setLiveBadge('live', 'LIVE', document.getElementById('live-badge-meta')?.textContent || '');

      if (msg.pipeline || msg.job) applyLivePipeline(msg.pipeline, msg.job);
      if (msg.stats) applyLiveStats(msg.stats);
      if (msg.events) appendLiveLogs(msg.events);
      if (msg.new_nodes && msg.new_nodes.length) feedLiveGraph(msg.new_nodes);
    }

    function scheduleLiveReconnect() {
      clearTimeout(liveReconnectTimer);
      const attempt = Math.min(liveReconnectAttempt, 6);
      liveReconnectAttempt++;
      // 0.6s, 1.2s, 2.4s, 4.8s, 9.6s, 15s (capped) + jitter
      const base = Math.min(15000, 600 * Math.pow(2, attempt));
      const delay = Math.round(base + Math.random() * 400);
      setLiveBadge('warn', 'RECONNECTING', `in ${(delay / 1000).toFixed(1)}s`);
      liveReconnectTimer = setTimeout(connectLiveSocket, delay);
    }

    function connectLiveSocket() {
      if (liveSocket && (liveSocket.readyState === WebSocket.OPEN || liveSocket.readyState === WebSocket.CONNECTING)) {
        return;
      }
      let url;
      try {
        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        url = `${proto}//${window.location.host}${LIVE_WS_PATH}`;
      } catch (e) {
        scheduleLiveReconnect();
        return;
      }

      let sock;
      try {
        sock = new WebSocket(url);
      } catch (e) {
        scheduleLiveReconnect();
        return;
      }
      liveSocket = sock;

      sock.onopen = () => {
        liveReconnectAttempt = 0;
        liveHasConnectedBefore = true;
        setLiveBadge('live', 'LIVE', 'SYNC');
        // Full graph + panels are only refreshed on the very first connect so a
        // reconnect does not yank the camera while the demo is talking.
        if (!liveGraphBootstrapped) {
          liveGraphBootstrapped = true;
        } else if (currentView === 'clusters') {
          loadNetworkGraph();
        }
      };

      sock.onmessage = (evt) => {
        let msg;
        try {
          msg = JSON.parse(evt.data);
        } catch (e) {
          return;
        }
        if (!msg || typeof msg !== 'object') return;
        if (msg.type === 'hello' || msg.type === 'frame') {
          handleLiveFrame(msg);
          // Initial panel hydration from the hello frame only.
          if (msg.type === 'hello' && !liveStatsHydrated) {
            liveStatsHydrated = true;
            loadStatsPanels();
          }
        }
      };

      sock.onerror = () => {
        // onclose always follows; nothing to do here beyond letting it fire.
      };

      sock.onclose = () => {
        if (liveSocket === sock) liveSocket = null;
        setLiveBadge(liveHasConnectedBefore ? 'warn' : 'down', liveHasConnectedBefore ? 'RECONNECTING' : 'OFFLINE', '');
        scheduleLiveReconnect();
      };
    }

    let liveGraphBootstrapped = false;
    let liveStatsHydrated = false;

    async function togglePipeline() {
      const btn = document.getElementById('btn-pipeline');
      if (btn) btn.disabled = true;
      try {
        const status = await (await fetch('/api/pipeline/status')).json();
        const running = Boolean(status.running);
        const path = running ? '/api/pipeline/stop' : '/api/pipeline/start';
        const res = await fetch(path, { method: 'POST' });
        const data = await res.json();
        if (!res.ok) {
          showToast('PIPELINE ERROR', data.detail || 'Gagal mengubah status orchestrator.', 'err');
          return;
        }
        applyLivePipeline(data, null);
        showToast(
          data.running ? 'PIPELINE STARTED' : 'PIPELINE STOPPED',
          data.running
            ? 'Discovery kontinu aktif. 3D network akan tumbuh realtime.'
            : 'Orchestrator discovery dihentikan.',
          data.running ? 'ok' : 'warn'
        );
        if (data.running) openTerminalDrawer();
      } catch (e) {
        showToast('PIPELINE ERROR', 'Tidak bisa menghubungi server orchestrator.', 'err');
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    /* Slow fallback: ONLY the panels the realtime socket does not carry. */
    async function loadStatsPanels() {
      try {
        const res = await fetch('/api/stats');
        const s = await res.json();
        lastStats = Object.assign({}, s, { by_status: s.by_status });
        document.getElementById('top-govedu').textContent = fmtCompact(s.gov_edu_paths);
        document.getElementById('top-tp').textContent = s.trustpositif_db_count ? fmtCompact(s.trustpositif_db_count) : '1.89M';
        document.getElementById('bp-m-1').textContent = `${s.source_families?.mirror?.total || 0} Unwrapped`;
        document.getElementById('nav-clusters-cnt').textContent = s.clusters_estimate ?? 0;

        const sf = s.source_families || {};
        const srcRows = Object.entries(sf).map(([fam, obj]) => `
          <tr onclick="jumpVaultSource('${esc(fam)}')">
            <td class="mono"><strong>${esc(fam)}</strong></td>
            <td class="mono ok-txt"><strong>${obj.tier1}</strong></td>
            <td class="mono">${obj.locked_3x || 0}</td>
            <td class="mono">${obj.verified}</td>
            <td class="mono sec-sub">${obj.total}</td>
          </tr>
        `).join('');
        document.getElementById('overview-source-tbody').innerHTML = srcRows;

        const runs = s.recent_runs || [];
        document.getElementById('overview-runs-tbody').innerHTML = runs.length ? runs.map(r => `
          <tr>
            <td class="mono sec-sub">#${r.id}</td>
            <td class="mono"><strong>${esc(r.engine)}</strong></td>
            <td class="mono">${r.found_count} / <span class="ok-txt">${r.inserted_count}</span></td>
            <td class="mono sec-sub" style="font-size:11px;">${esc(r.notes || '')}</td>
          </tr>
        `).join('') : '<tr><td colspan="4" class="sec-sub">Belum ada riwayat eksekusi.</td></tr>';

        const topRows = await (await fetch('/api/urls?status=VERIFIED&tier=1&limit=6')).json();
        document.getElementById('overview-top-tbody').innerHTML = topRows.map(r => `
          <tr onclick="openInVaultInspector('${esc(r.canonical_key)}')">
            <td class="mono">T${r.tier}</td>
            <td class="mono"><strong>${esc(r.canonical_key)}</strong></td>
            <td>${gradeBadge(r.verify_grade, r.verify_passes, r.status)}</td>
            <td>${scoreBadge(r.heuristic_score)}</td>
            <td class="sec-sub" style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(r.title || '-')}</td>
          </tr>
        `).join('');
      } catch (e) {}
    }

    async function clearTerminalLogs() {
      const res = await fetch('/api/logs/clear', { method: 'POST' });
      if (!res.ok) {
        showToast('CLEAR LOGS FAILED', await readErrorDetail(res, 'Gagal membersihkan log.'), 'err');
        return;
      }
      document.getElementById('term-body').innerHTML = '';
      document.getElementById('term-count-label').textContent = '0 events';
      const inl = document.getElementById('term-inline-latest');
      if (inl) inl.textContent = '';
    }

    function toggleTerminalDrawer() {
      const dr = document.getElementById('terminal-drawer');
      if (!dr) return;
      if (dr.classList.contains('collapsed')) {
        expandTerminalDrawer();
      } else {
        dr.classList.add('collapsed');
        dr.style.height = '';
        syncDrawerPadding();
      }
    }

    /* ================= WORKSPACE 2: ARSENAL & TOOLS ================= */
    async function loadArsenalStatus() {
      const res = await fetch('/api/arsenal/status');
      if (!res.ok) {
        showToast('ARSENAL LOAD FAILED', await readErrorDetail(res, 'Gagal memuat status Arsenal.'), 'err');
        return;
      }
      const data = await res.json();
      arsenalTools = data.tools || [];
      document.getElementById('nav-arsenal-cnt').textContent = `${data.ready_count}/${data.total_count}`;
      document.getElementById('foot-arsenal').textContent = `${data.ready_count}/${data.total_count} READY`;

      const sel = document.getElementById('arsenal-tool-select');
      if (!sel.options.length) {
        sel.innerHTML = arsenalTools.map(t => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.category)})</option>`).join('');
        onArsenalToolChange();
      }

      document.getElementById('arsenal-cards-grid').innerHTML = arsenalTools.map(t => `
        <div class="tool-card" data-tool-card="${esc(t.id)}">
          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
              <span class="badge b-slate">${esc(t.category)}</span>
              <span class="badge ${t.ready ? 'b-emerald' : 'b-crimson'}">${t.ready ? 'READY' : 'MISSING'}</span>
            </div>
            <h3 class="card-title">${esc(t.name)}</h3>
            <p class="card-desc">${esc(t.subtitle_id)}</p>
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;padding-top:6px;border-top:1px solid var(--border);">
            <span class="mono sec-sub" style="font-size:10.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">Preset: ${esc(t.preset)}</span>
            <div style="display:flex;gap:5px;">
              <button class="btn-xs" onclick="selectArsenalCard('${esc(t.id)}', false)">Pilih</button>
              <button class="btn-xs btn-subtle-emerald" data-run-preset="${esc(t.id)}" onclick="selectArsenalCard('${esc(t.id)}', true)">Run Preset</button>
            </div>
          </div>
        </div>
      `).join('');

      const hTbody = document.getElementById('settings-health-tbody');
      if (hTbody) {
        hTbody.innerHTML = arsenalTools.map(t => `
          <tr>
            <td><strong>${esc(t.name)}</strong></td>
            <td class="sec-sub">${esc(t.category)}</td>
            <td class="mono sec-sub" style="font-size:11px;">${esc(t.binary || '-')}</td>
            <td><span class="badge ${t.ready ? 'b-emerald' : 'b-crimson'}">${t.ready ? 'READY' : 'MISSING'}</span></td>
          </tr>
        `).join('');
      }
    }

    function onArsenalToolChange() {
      const tid = document.getElementById('arsenal-tool-select').value;
      const tool = arsenalTools.find(x => x.id === tid);
      if (tool) {
        const inp = document.getElementById('arsenal-target-input');
        inp.placeholder = tool.placeholder || '';
        inp.value = tool.preset || '';
      }
    }

    function loadArsenalPreset() {
      const tid = document.getElementById('arsenal-tool-select').value;
      const tool = arsenalTools.find(x => x.id === tid);
      if (tool) document.getElementById('arsenal-target-input').value = tool.preset || '';
    }

    function selectArsenalCard(tid, autoRun) {
      document.getElementById('arsenal-tool-select').value = tid;
      const tool = arsenalTools.find(x => x.id === tid);
      if (tool) document.getElementById('arsenal-target-input').value = tool.preset || '';
      document.querySelector('.workspace-scroll').scrollTo({ top: 0, behavior: 'smooth' });
      if (autoRun) executeArsenalTool();
    }

    async function executeArsenalTool() {
      openTerminalDrawer();
      const tid = document.getElementById('arsenal-tool-select').value;
      const target = document.getElementById('arsenal-target-input').value.trim();
      const ingest = document.getElementById('arsenal-ingest-chk').checked;
      const btn = document.getElementById('btn-arsenal-exec');
      const box = document.getElementById('arsenal-output-box');
      const banner = document.getElementById('arsenal-summary-banner');
      const chipsWrap = document.getElementById('arsenal-chips-wrap');
      const chipsRow = document.getElementById('arsenal-chips-row');
      const pre = document.getElementById('arsenal-output-pre');

      btn.disabled = true;
      btn.textContent = 'Running...';
      box.style.display = 'block';
      chipsWrap.style.display = 'none';
      banner.innerHTML = `
        <div><div class="arsenal-metric-lbl">EXIT STATUS</div><div class="arsenal-metric-val"><span class="badge b-amber">RUNNING...</span></div></div>
        <div><div class="arsenal-metric-lbl">EXECUTION TIME</div><div class="arsenal-metric-val">...</div></div>
        <div><div class="arsenal-metric-lbl">DISCOVERED URLS</div><div class="arsenal-metric-val">...</div></div>
        <div><div class="arsenal-metric-lbl">SAVED TO VAULT</div><div class="arsenal-metric-val">...</div></div>
      `;
      document.getElementById('arsenal-output-title').textContent = `EXECUTING ${tid.toUpperCase()}...`;
      pre.textContent = 'Menjalankan tool pasif... pantau juga Live Terminal Log di bawah.';

      const tStart = performance.now();
      try {
        const res = await fetch('/api/arsenal/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tool_id: tid, target, ingest_to_vault: ingest })
        });
        const data = await res.json();
        const clientMs = Math.round(performance.now() - tStart);
        if (!res.ok) {
          banner.innerHTML = `
            <div><div class="arsenal-metric-lbl">EXIT STATUS</div><div class="arsenal-metric-val"><span class="badge b-crimson">ERROR ${res.status}</span></div></div>
            <div><div class="arsenal-metric-lbl">EXECUTION TIME</div><div class="arsenal-metric-val">${clientMs} ms</div></div>
            <div><div class="arsenal-metric-lbl">DISCOVERED URLS</div><div class="arsenal-metric-val">0</div></div>
            <div><div class="arsenal-metric-lbl">SAVED TO VAULT</div><div class="arsenal-metric-val">0</div></div>
          `;
          pre.textContent = 'Error: ' + (data.detail || JSON.stringify(data));
          showToast('ARSENAL ERROR', data.detail || 'Gagal menjalankan tool', 'err');
        } else {
          const ms = data.elapsed_ms ?? clientMs;
          banner.innerHTML = `
            <div><div class="arsenal-metric-lbl">EXIT STATUS</div><div class="arsenal-metric-val"><span class="badge b-emerald">${esc(data.exit_status || 'OK')}</span></div></div>
            <div><div class="arsenal-metric-lbl">EXECUTION TIME</div><div class="arsenal-metric-val">${ms} ms</div></div>
            <div><div class="arsenal-metric-lbl">DISCOVERED URLS</div><div class="arsenal-metric-val ok-txt">${data.discovered_count ?? 0}</div></div>
            <div><div class="arsenal-metric-lbl">SAVED TO VAULT</div><div class="arsenal-metric-val">${data.inserted_count ?? 0}</div></div>
          `;
          const chips = data.discovered_targets || [];
          if (chips.length) {
            chipsWrap.style.display = 'block';
            chipsRow.innerHTML = chips.slice(0, 16).map(ck => `
              <span class="target-chip" onclick="openOrInspectTarget('${esc(ck)}')">${esc(ck)}</span>
            `).join('');
          }
          document.getElementById('arsenal-output-title').textContent = `STRUCTURED OUTPUT // ${tid.toUpperCase()}`;
          document.getElementById('arsenal-output-meta').textContent = `target=${data.target || target} | ${ms}ms`;
          pre.textContent = JSON.stringify(data.dossier || data.items || data, null, 2);
          showToast('TOOL COMPLETE', `${tid.toUpperCase()} selesai dalam ${ms}ms (${data.discovered_count ?? 0} ditemukan).`, 'ok');
          loadStats();
        }
      } finally {
        btn.disabled = false;
        btn.textContent = 'Jalankan Tool';
        pollLogs();
      }
    }

    /* ================= WORKSPACE 3: THREAT VAULT & FORENSIC INSPECTOR ================= */
    function debouncedLoadVault() {
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(resetVaultPageAndLoad, 200);
    }

    function resetVaultPageAndLoad() {
      vaultPage = 0;
      syncVaultFilterChips();
      loadVaultTable();
    }

    function changeVaultPage(delta) {
      vaultPage = Math.max(0, vaultPage + delta);
      loadVaultTable();
    }

    function toggleGovEduFilter() {
      vaultGovEduOnly = !vaultGovEduOnly;
      if (vaultGovEduOnly) document.getElementById('v-status').value = 'ALL';
      vaultPage = 0;
      syncVaultFilterChips();
      loadVaultTable();
    }

    function filterByFavicon(fhash, ev) {
      if (ev) ev.stopPropagation();
      vaultFavFilter = fhash;
      document.getElementById('v-status').value = 'ALL';
      vaultPage = 0;
      syncVaultFilterChips();
      switchView('vault');
    }

    function filterByRootDomain(rdom, ev) {
      if (ev) ev.stopPropagation();
      vaultRootFilter = rdom;
      document.getElementById('v-status').value = 'ALL';
      vaultPage = 0;
      syncVaultFilterChips();
      switchView('vault');
    }

    function filterVaultByCluster(cid, label) {
      vaultClusterFilter = cid;
      vaultClusterLabel = label || cid;
      vaultFavFilter = '';
      vaultRootFilter = '';
      document.getElementById('v-status').value = 'ALL';
      document.getElementById('v-tier').value = '';
      document.getElementById('v-grade').value = 'ALL';
      document.getElementById('v-cat').value = 'ALL';
      document.getElementById('v-search').value = '';
      vaultPage = 0;
      syncVaultFilterChips();
      switchView('vault');
    }

    function clearAllVaultFilters(reload = true) {
      vaultFavFilter = '';
      vaultRootFilter = '';
      vaultClusterFilter = '';
      vaultClusterLabel = '';
      vaultGovEduOnly = false;
      document.getElementById('v-search').value = '';
      document.getElementById('v-tier').value = '';
      document.getElementById('v-status').value = 'VERIFIED';
      document.getElementById('v-grade').value = 'ALL';
      document.getElementById('v-cat').value = 'ALL';
      vaultPage = 0;
      syncVaultFilterChips();
      if (reload) loadVaultTable();
    }

    function syncVaultFilterChips() {
      const govBtn = document.getElementById('v-govedu-btn');
      if (govBtn) {
        govBtn.className = vaultGovEduOnly ? 'btn-xs btn-subtle-emerald' : 'btn-xs';
      }
      const wrap = document.getElementById('vault-active-chips');
      const chips = [];
      if (vaultClusterFilter) {
        chips.push(`<span class="badge b-emerald" style="cursor:pointer;" onclick="vaultClusterFilter='';vaultClusterLabel='';syncVaultFilterChips();loadVaultTable()">Cluster: ${esc(vaultClusterLabel)} [x]</span>`);
      }
      if (vaultFavFilter) {
        chips.push(`<span class="badge b-ice" style="cursor:pointer;" onclick="vaultFavFilter='';syncVaultFilterChips();loadVaultTable()">Favicon: ${esc(vaultFavFilter)} [x]</span>`);
      }
      if (vaultRootFilter) {
        chips.push(`<span class="badge b-amber" style="cursor:pointer;" onclick="vaultRootFilter='';syncVaultFilterChips();loadVaultTable()">Root: ${esc(vaultRootFilter)} [x]</span>`);
      }
      if (vaultGovEduOnly) {
        chips.push(`<span class="badge b-crimson" style="cursor:pointer;" onclick="vaultGovEduOnly=false;syncVaultFilterChips();loadVaultTable()">Gov/Edu Only [x]</span>`);
      }
      if (wrap) wrap.innerHTML = chips.join('');
      const rstBtn = document.getElementById('btn-vault-reset-filters');
      if (rstBtn) {
        const hasAny = chips.length > 0 || document.getElementById('v-search').value.trim() !== '' || document.getElementById('v-grade').value !== 'ALL';
        rstBtn.style.display = hasAny ? 'inline-flex' : 'none';
      }
    }

    async function loadVaultTable() {
      syncVaultFilterChips();
      const limit = Number(document.getElementById('v-limit').value || 50);
      const offset = vaultPage * limit;
      const qs = new URLSearchParams({
        limit: String(limit),
        offset: String(offset),
        status: document.getElementById('v-status').value,
        category: document.getElementById('v-cat').value,
        verify_grade: document.getElementById('v-grade').value,
        search: document.getElementById('v-search').value.trim()
      });
      const tier = document.getElementById('v-tier').value;
      if (tier) qs.set('tier', tier);
      if (vaultFavFilter) qs.set('favicon_hash', vaultFavFilter);
      if (vaultRootFilter) qs.set('root_domain', vaultRootFilter);
      if (vaultClusterFilter) qs.set('cluster_id', vaultClusterFilter);
      if (vaultGovEduOnly) qs.set('gov_edu_only', 'true');

      const res = await fetch('/api/urls?' + qs.toString());
      if (!res.ok) {
        showToast('VAULT LOAD FAILED', await readErrorDetail(res, 'Gagal memuat tabel Threat Vault.'), 'err');
        return;
      }
      const rows = await res.json();
      document.getElementById('vault-showing-pill').textContent = `${rows.length} rows`;
      document.getElementById('v-page-label').textContent = `P${vaultPage + 1}`;
      document.getElementById('v-chk-all').checked = false;

      const tbody = document.getElementById('vault-tbody');
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="9" class="sec-sub">Tidak ada URL yang cocok dengan filter saat ini.</td></tr>';
        return;
      }

      tbody.innerHTML = rows.map(r => {
        const ckey = r.canonical_key;
        const fav = r.favicon_hash && r.favicon_hash !== 'None' ? r.favicon_hash : '-';
        const isSel = ckey === selectedCanonicalKey;
        const checked = selectedVaultKeys.has(ckey) ? 'checked' : '';
        return `
          <tr class="${isSel ? 'selected' : ''}" onclick="inspectTarget('${esc(ckey)}')">
            <td onclick="event.stopPropagation()"><input type="checkbox" ${checked} onchange="toggleVaultRowChk('${esc(ckey)}', this.checked)" /></td>
            <td class="mono">${r.tier}</td>
            <td class="mono">
              <div style="display:flex;align-items:center;gap:6px;">
                <strong class="vault-ckey-txt" style="color:var(--text);" title="${esc(ckey)}">${esc(ckey)}</strong>
                <button class="icon-btn" style="width:20px;height:20px;padding:2px;flex-shrink:0;" title="Copy Canonical URL" onclick="copyText('${esc(ckey)}', event)">
                  <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>
            </td>
            <td><span class="badge ${r.category === 'DEFACEMENT_JUDOL' ? 'b-crimson' : 'b-slate'}">${esc(r.category)}</span></td>
            <td class="mono sec-sub col-source" style="font-size:11px;">${esc(r.source)}</td>
            <td class="mono ${r.http_status === 200 ? 'ok-txt' : 'sec-sub'}">${r.http_status ?? '-'}</td>
            <td>${scoreBadge(r.heuristic_score)}</td>
            <td class="mono sec-sub col-favicon" style="font-size:11px;">
              ${fav !== '-' ? `<span style="color:var(--ice);text-decoration:underline;" onclick="filterByFavicon('${esc(fav)}', event)">${esc(fav)}</span>` : '-'}
            </td>
            <td>${gradeBadge(r.verify_grade, r.verify_passes, r.status)}</td>
          </tr>
        `;
      }).join('');

      if (!selectedCanonicalKey && rows.length) {
        inspectTarget(rows[0].canonical_key);
      }
    }

    function toggleVaultRowChk(ckey, checked) {
      if (checked) selectedVaultKeys.add(ckey);
      else selectedVaultKeys.delete(ckey);
    }

    function toggleSelectAllVault(checked) {
      document.querySelectorAll('#vault-tbody input[type="checkbox"]').forEach(cb => {
        cb.checked = checked;
        const tr = cb.closest('tr');
        const strong = tr ? tr.querySelector('td:nth-child(3) strong') : null;
        if (strong) toggleVaultRowChk(strong.textContent, checked);
      });
    }

    async function copyText(txt, ev) {
      if (ev) ev.stopPropagation();
      try {
        await navigator.clipboard.writeText(txt);
        showToast('COPIED', txt, 'ok');
      } catch (e) {
        showToast('COPY FAILED', 'Gagal menyalin ke clipboard. Tekan Ctrl+C secara manual.', 'err');
      }
    }

    function closeInspector() {
      document.getElementById('vault-split-container').classList.add('inspector-closed');
    }

    async function inspectTarget(ckey, keepLiveBoxHtml = '') {
      selectedCanonicalKey = ckey;
      document.getElementById('vault-split-container').classList.remove('inspector-closed');
      document.querySelectorAll('#vault-tbody tr').forEach(tr => {
        const st = tr.querySelector('td:nth-child(3) strong');
        tr.classList.toggle('selected', st && st.textContent === ckey);
      });

      const bodyEl = document.getElementById('inspector-body');
      if (!keepLiveBoxHtml) {
        bodyEl.innerHTML = `<div class="insp-sec mono sec-sub">Memuat berkas forensik ${esc(ckey)}...</div>`;
      }

      const res = await fetch('/api/urls/detail?canonical_key=' + encodeURIComponent(ckey));
      if (!res.ok) {
        bodyEl.innerHTML = `<div class="insp-sec sec-sub">Data tidak ditemukan.</div>`;
        return;
      }
      const d = await res.json();
      renderForensicDossier(d, keepLiveBoxHtml);
    }

    function renderForensicDossier(d, liveBoxHtml = '') {
      const tr = d.decision_trace || {};
      const orig = tr.origin || {};
      const imp = tr.imphnen_transform || {};
      const net = tr.network_antifraud || {};
      const ev = tr.evidence_breakdown || {};
      const hist = d.verify_history || [];
      const sigs = ev.signals || [];
      const sans = net.tls_sans || [d.host];
      const rels = d.related_targets || [];

      document.getElementById('inspector-body').innerHTML = `
        <div class="insp-sec">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;margin-bottom:6px;">
            <div class="mono" style="font-weight:600;font-size:12.5px;word-break:break-all;color:var(--text);">${esc(d.canonical_key)}</div>
            ${gradeBadge(d.verify_grade, d.verify_passes, d.status)}
          </div>
          <div style="font-size:11.5px;color:var(--muted);margin-bottom:8px;">${esc(d.title || '(Tanpa judul DOM)')}</div>
          <div class="pivot-grid">
            <button class="btn-xs btn-primary" id="btn-insp-reverify" onclick="runTargetPivot('${esc(d.canonical_key)}', 'reverify_3x', this)">Re-Verify 3x Lock</button>
            <button class="btn-xs btn-subtle-emerald" id="btn-insp-scrapling" onclick="runTargetPivot('${esc(d.canonical_key)}', 'inspect_scrapling', this)">Inspect Live (Scrapling)</button>
            <button class="btn-xs" id="btn-insp-xray" onclick="runTargetPivot('${esc(d.canonical_key)}', 'full_xray', this)">Full OSINT X-Ray</button>
            <button class="btn-xs" id="btn-insp-subfinder" onclick="runTargetPivot('${esc(d.canonical_key)}', 'pivot_subfinder', this)">Pivot Subfinder</button>
            <button class="btn-xs" id="btn-insp-ai" style="grid-column:1/-1;" onclick="runTargetPivot('${esc(d.canonical_key)}', 'ai_opinion', this)">AI / Deep Forensic Second Opinion</button>
          </div>
          <div id="pivot-live-result" style="margin-top:9px;${liveBoxHtml ? 'display:block;' : 'display:none;'}">${liveBoxHtml}</div>
        </div>

        <div class="insp-sec">
          <div class="insp-label"><span>3-PASS BUG-BOUNTY VERIFICATION (${d.verify_passes || 0}/3)</span></div>
          ${hist.length ? hist.map(h => `
            <div class="pass-item mono">
              <div style="display:flex;justify-content:space-between;">
                <strong style="color:var(--accent);">PASS ${h.pass}: ${esc(h.stage)}</strong>
                <span class="sec-sub">HTTP ${h.http_status ?? '-'}</span>
              </div>
              <div class="sec-sub" style="font-size:10.5px;">Resolver: ${esc(h.resolver || 'Engine')} | ${esc(h.result || '')}</div>
            </div>
          `).join('') : '<div class="sec-sub">Belum dikunci 3-pass. Klik "Re-Verify 3x Lock" di atas.</div>'}
        </div>

        <div class="insp-sec">
          <div class="insp-label"><span>1. ASAL TEMUAN &amp; ATURAN IMPHNEN</span></div>
          <div style="font-size:11.5px;color:var(--text);margin-bottom:6px;">${esc(orig.explanation_id || '')}</div>
          <div class="kv-row"><span>Raw Input</span><span class="mono" style="word-break:break-all;">${esc(imp.raw_url || d.raw_url)}</span></div>
          <div class="kv-row"><span>Canonical Key</span><span class="mono ok-txt">${esc(d.canonical_key)} (${imp.char_length || d.canonical_key.length}/300)</span></div>
          <div class="kv-row"><span>Path Preserved</span><span class="mono">${esc(imp.path_preserved || '/')}</span></div>
        </div>

        <div class="insp-sec">
          <div class="insp-label"><span>2. LIVE HTTP, TLS SANS &amp; ANTI-CLOUDFLARE</span></div>
          <div class="kv-row"><span>HTTP Status</span><span class="mono ok-txt">${d.http_status ?? '-'} (${esc(net.server_header || 'Web')})</span></div>
          <div class="kv-row"><span>Favicon Hash</span><span class="mono" style="color:var(--ice);">${d.favicon_hash && d.favicon_hash !== 'None' ? `<span style="cursor:pointer;text-decoration:underline;" onclick="filterByFavicon('${esc(d.favicon_hash)}', event)">${esc(d.favicon_hash)}</span>` : '-'}</span></div>
          <div class="kv-row"><span>Root Domain</span><span class="mono" style="color:var(--ice);cursor:pointer;text-decoration:underline;" onclick="filterByRootDomain('${esc(d.root_domain)}', event)">${esc(d.root_domain)}</span></div>
          <div class="kv-row"><span>TrustPositif Check</span><span class="mono ${d.trustpositif_blocked ? 'b-amber' : 'ok-txt'}">${d.trustpositif_blocked ? 'TERDAFTAR (Tier 2)' : 'FRESH UNBLOCKED (Tier 1)'}</span></div>
          <div class="kv-row"><span>SHA-256 Content</span><span class="mono">${esc((ev.content_hash || d.content_hash || '-').slice(0, 20))}</span></div>
          ${d.ai_reason ? `<div class="pass-item" style="margin-top:6px;"><div class="mono ok-txt" style="font-size:10px;">SECOND OPINION RECORDED</div><div class="sec-sub">${esc(d.ai_reason)}</div></div>` : ''}
          <div style="margin-top:5px;" class="mono sec-sub">TLS SANs: ${sans.map(s => esc(s)).join(', ')}</div>
        </div>

        <div class="insp-sec">
          <div class="insp-label"><span>3. BEDAH SKOR LEKSIKON (${d.heuristic_score}/100)</span></div>
          <div style="font-size:11px;color:var(--accent);margin-bottom:6px;">${esc(ev.edu_penalty || '')}</div>
          ${sigs.length ? sigs.map(sg => `
            <div class="sig-row">
              <div>
                <strong class="mono">${esc(sg.signal)}</strong>
                <div class="sec-sub" style="font-size:10.5px;">${esc(sg.reason_id)}</div>
              </div>
              <span class="mono ok-txt">+${sg.weight}</span>
            </div>
          `).join('') : `<div class="mono sec-sub">${esc(d.evidence_snippet || '')}</div>`}
        </div>

        <div class="insp-sec">
          <div class="insp-label"><span>4. RELATED SYNDICATE INFRASTRUCTURE (${rels.length})</span></div>
          ${rels.length ? rels.map(r => `
            <div class="sig-row" style="cursor:pointer;" onclick="inspectTarget('${esc(r.canonical_key)}')">
              <span class="mono" style="color:var(--ice);">${esc(r.canonical_key)}</span>
              <span class="mono sec-sub" style="font-size:10px;">${esc(r.relation)}</span>
            </div>
          `).join('') : '<div class="sec-sub">Belum ada domain klaster terkait yang tercatat.</div>'}
        </div>
      `;
    }

    function formatPivotResultCard(action, data) {
      if (action === 'reverify_3x') {
        return `
          <div class="pass-item" style="border-color:var(--accent-border);">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
              <strong class="mono ok-txt">3-PASS RE-VERIFY COMPLETE</strong>
              <span class="mono sec-sub">${data.elapsed_ms || 0} ms</span>
            </div>
            <div class="kv-row"><span>Updated Grade</span><span>${gradeBadge(data.verify_grade, data.verify_passes, data.status)}</span></div>
            <div class="kv-row"><span>HTTP / Score</span><span class="mono">HTTP ${data.http_status ?? '-'} | Score ${data.score ?? '-'}</span></div>
          </div>
        `;
      }
      if (action === 'inspect_scrapling') {
        const it = (data.items && data.items[0]) || {};
        const outs = it.outbound_mirrors || [];
        return `
          <div class="pass-item" style="border-color:var(--accent-border);">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
              <strong class="mono ok-txt">SCRAPLING LIVE PREVIEW</strong>
              <span class="badge b-emerald">HTTP ${it.http_status ?? '-'}</span>
            </div>
            <div class="kv-row"><span>Engine</span><span class="mono">${esc(it.engine_mode || '-')}</span></div>
            <div class="kv-row"><span>Lexicon Score</span><span class="mono ok-txt">${it.score ?? 0}/100 (${esc(it.category || '-')})</span></div>
            <div class="sec-sub" style="margin-top:4px;color:var(--text);"><strong>Title:</strong> ${esc(it.title || '-')}</div>
            ${it.snippet ? `<div class="sec-sub" style="margin-top:3px;">${esc(it.snippet.slice(0, 160))}</div>` : ''}
            ${outs.length ? `<div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:4px;">${outs.slice(0, 6).map(o => `<span class="badge b-ice">${esc(o.slice(0, 38))}</span>`).join('')}</div>` : ''}
          </div>
        `;
      }
      if (action === 'full_xray') {
        const aRecs = (data.dns && data.dns.A) || [];
        const nsRecs = (data.dns && data.dns.NS) || [];
        const sans = (data.tls && data.tls.sans) || [];
        return `
          <div class="pass-item" style="border-color:var(--ice-border);">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
              <strong class="mono" style="color:var(--ice);">DEEP OSINT X-RAY</strong>
              <span class="mono sec-sub">${data.elapsed_ms || 0} ms</span>
            </div>
            <div class="kv-row"><span>DNS A</span><span class="mono">${esc(aRecs.slice(0, 3).join(', ') || '-')}</span></div>
            <div class="kv-row"><span>DNS NS</span><span class="mono">${esc(nsRecs.slice(0, 2).join(', ') || '-')}</span></div>
            <div class="kv-row"><span>TLS Issuer</span><span class="mono">${esc((data.tls && data.tls.issuer_org) || '-')}</span></div>
            <div class="kv-row"><span>Favicon mmh3</span><span class="mono">${esc(data.favicon_hash || '-')}</span></div>
            <div class="kv-row"><span>TrustPositif</span><span class="mono">${data.trustpositif_blocked ? 'BLOCKED (T2)' : 'UNBLOCKED (T1)'}</span></div>
            <div class="sec-sub mono" style="margin-top:4px;">SANs (${sans.length}): ${esc(sans.slice(0, 4).join(', '))}</div>
          </div>
        `;
      }
      if (action === 'pivot_subfinder') {
        const subs = data.discovered_targets || data.items || [];
        return `
          <div class="pass-item" style="border-color:var(--accent-border);">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
              <strong class="mono ok-txt">SUBFINDER PASSIVE PIVOT</strong>
              <span class="mono sec-sub">${data.elapsed_ms || 0} ms</span>
            </div>
            <div class="kv-row"><span>Subdomains Found</span><span class="mono ok-txt">${data.discovered_count ?? subs.length}</span></div>
            <div class="kv-row"><span>Ingested to Vault</span><span class="mono">${data.inserted_count ?? 0}</span></div>
            <div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:4px;">
              ${subs.slice(0, 8).map(s => `<span class="target-chip" onclick="openOrInspectTarget('${esc(s)}')">${esc(s)}</span>`).join('')}
            </div>
          </div>
        `;
      }
      if (action === 'ai_opinion') {
        const pays = data.payment_markers || [];
        const widgets = data.widget_trackers || [];
        const cloaks = data.cloaking_indicators || [];
        const isSafe = String(data.verdict || '').includes('SAFE');
        return `
          <div class="pass-item" style="border-color:${isSafe ? 'var(--amber-border)' : 'var(--accent-border)'};">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
              <strong class="mono ${isSafe ? 'b-amber' : 'ok-txt'}">${esc(data.verdict || 'SECOND OPINION')}</strong>
              <span class="badge b-emerald">Conf: ${Math.round((data.confidence || 0) * 100)}%</span>
            </div>
            <div class="mono sec-sub" style="font-size:10px;margin-bottom:4px;">Engine: ${esc(data.provider || data.mode)} (${data.elapsed_ms || 0}ms)</div>
            <div style="font-size:11.5px;color:var(--text);margin-bottom:6px;">${esc(data.summary_id || data.reason || '')}</div>
            ${pays.length ? `<div class="sec-sub"><strong>Deposit Rails:</strong> ${esc(pays.join(', '))}</div>` : ''}
            ${widgets.length ? `<div class="sec-sub"><strong>Widgets/Engine:</strong> ${esc(widgets.join(', '))}</div>` : ''}
            ${cloaks.length ? `<div class="sec-sub"><strong>Cloaking/Redirect:</strong> ${esc(cloaks.join(', '))}</div>` : ''}
          </div>
        `;
      }
      return `<pre class="mono" style="margin:0;padding:8px;background:#07090C;border:1px solid var(--border);border-radius:4px;max-height:160px;overflow:auto;font-size:10.5px;">${esc(JSON.stringify(data, null, 2))}</pre>`;
    }

    async function runTargetPivot(ckey, action, btnEl) {
      openTerminalDrawer();
      const origLabel = btnEl ? btnEl.textContent : '';
      if (btnEl) {
        btnEl.disabled = true;
        btnEl.textContent = 'Running...';
      }
      const box = document.getElementById('pivot-live-result');
      if (box) {
        box.style.display = 'block';
        box.innerHTML = `<div class="pass-item mono sec-sub">Menjalankan ${esc(action)} pada ${esc(ckey)}...</div>`;
      }
      try {
        const res = await fetch('/api/urls/pivot', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ canonical_key: ckey, action })
        });
        const data = await res.json();
        pollLogs();
        const cardHtml = res.ok
          ? formatPivotResultCard(action, data)
          : `<div class="pass-item" style="border-color:var(--crimson-border);color:var(--crimson);">Error: ${esc(data.detail || 'Gagal')}</div>`;
        await inspectTarget(ckey, cardHtml);
        loadStats();
        loadVaultTable();
      } finally {
        if (btnEl) {
          btnEl.disabled = false;
          btnEl.textContent = origLabel;
        }
      }
    }

    async function runBulkAction(action) {
      const keys = Array.from(selectedVaultKeys);
      if (!keys.length) {
        showToast('PILIH TARGET', 'Centang minimal 1 baris pada tabel Threat Vault terlebih dahulu.', 'warn');
        return;
      }
      openTerminalDrawer();
      const res = await fetch('/api/urls/bulk', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, canonical_keys: keys })
      });
      if (!res.ok) {
        showToast('BULK ACTION FAILED', await readErrorDetail(res, `Gagal menjalankan aksi '${action}'.`), 'err');
        return;
      }
      showToast('BULK ACTION', `Aksi '${action}' dijalankan pada ${keys.length} target.`, 'ok');
      selectedVaultKeys.clear();
      pollJobs();
      loadVaultTable();
      loadStats();
    }

    /* Workspace 4 WebGL Three.js 3D Engine loaded via /static/game3d_network.js */

    async function loadClusters() {
      const res = await fetch('/api/clusters');
      if (!res.ok) {
        showToast('CLUSTERS LOAD FAILED', await readErrorDetail(res, 'Gagal memuat klaster sindikat.'), 'err');
        return;
      }
      const data = await res.json();
      document.getElementById('nav-clusters-cnt').textContent = data.total_clusters || 0;

      document.getElementById('clusters-fav-list').innerHTML = (data.favicon_clusters || []).length
        ? data.favicon_clusters.slice(0, 10).map(c => `
          <div class="cluster-card">
            <div>
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <span class="mono" style="color:var(--ice);font-weight:600;">Hash: ${esc(c.favicon_hash)}</span>
                <span class="badge b-emerald">T1: ${c.tier1} / ${c.total}</span>
              </div>
              <div class="sec-sub" style="margin-top:4px;">${esc((c.sample_title || '').slice(0, 75))}</div>
            </div>
            <div style="display:flex;gap:6px;">
              <button class="btn-xs" data-fav-filter="${esc(c.favicon_hash)}" onclick="filterByFavicon('${esc(c.favicon_hash)}')">Filter Vault</button>
              ${c.seed_domain ? `<button class="btn-xs btn-subtle-emerald" onclick="expandClusterSeed('${esc(c.seed_domain)}')">Expand Mirrors</button>` : ''}
            </div>
          </div>
        `).join('')
        : '<div class="sec-sub">Belum ada klaster favicon ganda.</div>';

      document.getElementById('clusters-root-list').innerHTML = (data.root_clusters || []).length
        ? data.root_clusters.slice(0, 10).map(c => `
          <div class="cluster-card">
            <div>
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <strong class="mono">${esc(c.root_domain)}</strong>
                <span class="badge b-emerald">+${c.total} Targets</span>
              </div>
              <div class="sec-sub mono" style="margin-top:4px;font-size:10.5px;">${c.members.slice(0, 3).map(m => esc(m.canonical_key)).join(', ')}</div>
            </div>
            <div style="display:flex;gap:6px;">
              <button class="btn-xs" data-root-filter="${esc(c.root_domain)}" onclick="filterByRootDomain('${esc(c.root_domain)}')">Lihat Subdomain/Path</button>
              <button class="btn-xs btn-subtle-emerald" onclick="expandClusterSeed('${esc(c.root_domain)}')">Expand Mirrors</button>
            </div>
          </div>
        `).join('')
        : '<div class="sec-sub">Belum ada klaster multi-path/subdomain.</div>';

      document.getElementById('clusters-eng-list').innerHTML = (data.engine_clusters || []).map(c => `
        <div class="cluster-card">
          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>${esc(c.signature)}</strong>
              <span class="badge b-emerald">T1: ${c.tier1} / ${c.total}</span>
            </div>
            <div class="sec-sub mono" style="margin-top:4px;font-size:10.5px;">${c.members.slice(0, 3).map(m => esc(m.canonical_key)).join(', ')}</div>
          </div>
          ${c.seed_domain ? `<button class="btn-xs btn-subtle-emerald" onclick="expandClusterSeed('${esc(c.seed_domain)}')">Expand Cluster Mirrors</button>` : ''}
        </div>
      `).join('');
    }

    async function expandClusterSeed(domain) {
      if (!domain) return;
      document.getElementById('arsenal-tool-select').value = 'dnstwist_permuter';
      document.getElementById('arsenal-target-input').value = domain;
      switchView('arsenal');
      executeArsenalTool();
    }

    /* ================= WORKSPACE 5: SUBMIT QUEUE & VALIDATOR ================= */
    function startSubmitCooldown() {
      const bar = document.getElementById('cooldown-bar');
      const lbl = document.getElementById('sub-cooldown-text');
      const btn = document.getElementById('btn-gen-batch');
      let elapsed = 0;
      const totalMs = 3000;
      btn.disabled = true;
      bar.style.width = '100%';
      if (cooldownTimer) clearInterval(cooldownTimer);
      cooldownTimer = setInterval(() => {
        elapsed += 100;
        const rem = Math.max(0, totalMs - elapsed);
        bar.style.width = ((rem / totalMs) * 100) + '%';
        if (rem <= 0) {
          clearInterval(cooldownTimer);
          cooldownTimer = null;
          lbl.textContent = 'COOLDOWN 3.0S: READY';
          lbl.className = 'ok-txt';
          btn.disabled = false;
        } else {
          lbl.textContent = `COOLDOWN ACTIVE: ${(rem / 1000).toFixed(1)}S`;
          lbl.className = 'b-amber';
        }
      }, 100);
    }

    async function generateSubmitBatch() {
      const tierVal = document.getElementById('sub-tier').value;
      const catVal = document.getElementById('sub-cat').value;
      const onlyLocked = document.getElementById('sub-only-locked').checked;
      const res = await fetch('/api/batches', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          size: 20,
          tier: tierVal === 'all' ? null : Number(tierVal),
          category: catVal,
          only_bounty_locked: onlyLocked
        })
      });
      if (!res.ok) {
        showToast('BATCH FAILED', await readErrorDetail(res, 'Gagal membuat batch submit.'), 'err');
        return;
      }
      const data = await res.json();
      startSubmitCooldown();
      if (!data.batch || !data.urls.length) {
        activeBatch = null;
        activeBatchUrls = [];
        document.getElementById('sub-batch-textarea').value = '';
        document.getElementById('sub-batch-meta').textContent = 'Tidak ada target VERIFIED yang sesuai filter.';
        document.getElementById('sub-active-items').innerHTML = '';
        setBatchBtnState(false);
        return;
      }
      activeBatch = data.batch;
      activeBatchUrls = data.urls;
      renderActiveBatch();
      showToast('BATCH RESERVED', `Batch #${activeBatch.id} berisi ${activeBatchUrls.length} URL siap disalin.`, 'ok');
      loadStats();
      loadBatchesHistory();
    }

    function setBatchBtnState(on) {
      document.getElementById('btn-sub-copy').disabled = !on;
      document.getElementById('btn-sub-mark').disabled = !on;
      document.getElementById('btn-sub-rel').disabled = !on;
    }

    function renderActiveBatch() {
      const ta = document.getElementById('sub-batch-textarea');
      ta.value = activeBatchUrls
        .map(u => /^https?:\/\//i.test(u.canonical_key) ? u.canonical_key : `https://${u.canonical_key}`)
        .join('\n');
      document.getElementById('sub-batch-meta').textContent = activeBatch
        ? `Batch #${activeBatch.id} // ${activeBatchUrls.length} submission links reserved`
        : 'No active batch';
      setBatchBtnState(Boolean(activeBatch && activeBatchUrls.length));

      document.getElementById('sub-active-items').innerHTML = activeBatchUrls.length ? `
        <div class="table-wrap" style="max-height:180px;overflow-y:auto;">
          <table>
            <tbody>
              ${activeBatchUrls.map((u, i) => `
                <tr>
                  <td class="mono sec-sub">${i + 1}</td>
                  <td class="mono"><strong>${esc(u.canonical_key)}</strong></td>
                  <td>${gradeBadge(u.verify_grade, u.verify_passes, 'VERIFIED')}</td>
                  <td>
                    <button class="btn-xs btn-amber" onclick="flagBatchItem('${esc(u.canonical_key)}', 'CLAIMED_OTHER')">Claimed Other</button>
                    <button class="btn-xs btn-danger" onclick="flagBatchItem('${esc(u.canonical_key)}', 'REJECTED')">Rejected</button>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      ` : '';
    }

    async function copySubmitBatch() {
      const ta = document.getElementById('sub-batch-textarea');
      if (!ta.value) return;
      try {
        await navigator.clipboard.writeText(ta.value);
      } catch (e) {
        ta.focus();
        ta.select();
        showToast('COPY FAILED', 'Gagal menyalin otomatis ke clipboard. Tekan Ctrl+C dari kotak batch.', 'err');
        return;
      }
      const btn = document.getElementById('btn-sub-copy');
      btn.textContent = 'COPIED 20 LINKS';
      showToast('COPIED 20 LINKS', '20 URL siap submit berhasil disalin ke clipboard.', 'ok');
      setTimeout(() => { btn.textContent = 'COPY 20 LINKS'; }, 1400);
    }

    async function markActiveBatch(st) {
      if (!activeBatch) return;
      const bid = activeBatch.id;
      const res = await fetch(`/api/batches/${bid}/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: st })
      });
      if (!res.ok) {
        showToast('BATCH UPDATE FAILED', await readErrorDetail(res, `Gagal memperbarui status Batch #${bid}.`), 'err');
        return;
      }
      activeBatch = null;
      activeBatchUrls = [];
      renderActiveBatch();
      startSubmitCooldown();
      showToast(`BATCH #${bid} ${st}`, st === 'RELEASED' ? 'Seluruh URL dikembalikan ke pool VERIFIED.' : 'Batch dicatat sebagai SUBMITTED.', 'ok');
      loadStats();
      loadBatchesHistory();
    }

    async function flagBatchItem(ckey, st) {
      const res = await fetch('/api/urls/status', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ canonical_key: ckey, status: st })
      });
      if (!res.ok) {
        showToast('STATUS UPDATE FAILED', await readErrorDetail(res, `Gagal menandai ${ckey} sebagai ${st}.`), 'err');
        return;
      }
      activeBatchUrls = activeBatchUrls.filter(x => x.canonical_key !== ckey);
      renderActiveBatch();
      loadStats();
    }

    async function loadBatchesHistory() {
      const res = await fetch('/api/batches');
      if (!res.ok) {
        showToast('BATCH HISTORY FAILED', await readErrorDetail(res, 'Gagal memuat riwayat batch.'), 'err');
        return;
      }
      const rows = await res.json();
      document.getElementById('sub-history-tbody').innerHTML = rows.length ? rows.map(b => `
        <tr>
          <td class="mono">#${b.id}</td>
          <td class="mono">${b.size} links</td>
          <td><span class="badge ${b.status === 'SUBMITTED' ? 'b-emerald' : 'b-slate'}">${esc(b.status)}</span></td>
          <td class="mono sec-sub" style="font-size:11px;">${esc((b.created_at || '').slice(0, 19))}</td>
          <td>${b.status === 'PENDING' ? `<button class="btn-xs" onclick="releaseHistoryBatch(${b.id})">Release</button>` : '-'}</td>
        </tr>
      `).join('') : '<tr><td colspan="5" class="sec-sub">Belum ada batch yang dibuat.</td></tr>';
    }

    async function releaseHistoryBatch(bid) {
      const res = await fetch(`/api/batches/${bid}/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'RELEASED' })
      });
      if (!res.ok) {
        showToast('RELEASE FAILED', await readErrorDetail(res, `Gagal melepas Batch #${bid}.`), 'err');
        return;
      }
      showToast(`BATCH #${bid} RELEASED`, 'Batch dikembalikan ke pool VERIFIED.', 'ok');
      loadStats();
      loadBatchesHistory();
    }

    let autosubmitPollTimer = null;
    function renderAutosubmitStatus(st) {
      const badge = document.getElementById('as-status-badge');
      const meta = document.getElementById('as-meta');
      if (!badge || !meta || !st) return;
      if (st.running) {
        const modeTxt = st.mode === 'auto' ? 'RUNNING AUTO-POST' : 'RUNNING MANUAL-PARK';
        badge.className = 'badge b-emerald';
        badge.textContent = modeTxt;
      } else {
        badge.className = 'badge b-slate';
        badge.textContent = 'IDLE';
      }
      meta.textContent = `Sent: ${st.sent_posts || 0} | Parked: ${st.manual_pending || 0} | Duplicate: ${st.duplicate_posts || 0} | Failed: ${st.failed_posts || 0} | Queue: ${st.queued_links_available || 0}`;
      if (st.running && !autosubmitPollTimer) {
        autosubmitPollTimer = setInterval(() => {
          if (currentView === 'submit') loadAutosubmitStatus();
        }, 3000);
      } else if (!st.running && autosubmitPollTimer) {
        clearInterval(autosubmitPollTimer);
        autosubmitPollTimer = null;
      }
    }

    async function loadAutosubmitStatus() {
      try {
        const res = await fetch('/api/autosubmit/status');
        if (!res.ok) return;
        const st = await res.json();
        renderAutosubmitStatus(st);
      } catch (e) {}
    }

    async function startAutosubmit() {
      const payload = {
        duration_minutes: parseFloat(document.getElementById('as-duration').value || '1440') || 1440,
        form_action: (document.getElementById('as-form-action').value || '').trim(),
        links_field: (document.getElementById('as-links-field').value || 'links').trim() || 'links',
        submit_field: (document.getElementById('as-submit-field').value || '').trim(),
        submit_value: (document.getElementById('as-submit-value').value || '').trim(),
        cookie: (document.getElementById('as-cookie').value || '').trim(),
        referer: (document.getElementById('as-referer').value || '').trim()
      };
      const res = await fetch('/api/autosubmit/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (!res.ok) {
        showToast('AUTOSUBMIT FAILED', await readErrorDetail(res, 'Gagal memulai Auto-Submit.'), 'err');
        return;
      }
      const st = await res.json();
      renderAutosubmitStatus(st);
      const modeMsg = st.mode === 'auto'
        ? 'Auto-POST aktif (20 link per 3+ detik ke form target).'
        : 'Form/Cookie belum lengkap: berjalan dalam mode Manual-Park ke data/exports/autosubmit_queue/.';
      showToast('AUTOSUBMIT STARTED', modeMsg, 'ok');
    }

    async function stopAutosubmit() {
      const res = await fetch('/api/autosubmit/stop', { method: 'POST' });
      if (!res.ok) {
        showToast('STOP FAILED', await readErrorDetail(res, 'Gagal menghentikan Auto-Submit.'), 'err');
        return;
      }
      const st = await res.json();
      renderAutosubmitStatus(st);
      showToast('AUTOSUBMIT STOPPED', 'Loop Auto-Submit dihentikan dan antrian belum terkirim dilepas kembali.', 'warn');
      loadStats();
      loadBatchesHistory();
    }

    async function previewValidateUrls() {
      const raw = document.getElementById('val-raw-input').value;
      const res = await fetch('/api/validate-urls', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_text: raw })
      });
      if (!res.ok) {
        showToast('VALIDATION FAILED', await readErrorDetail(res, 'Gagal memvalidasi URL.'), 'err');
        return;
      }
      const d = await res.json();
      document.getElementById('val-preview-result').innerHTML = `
        <div style="display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap;">
          <span class="badge b-emerald">Valid Kanonik: ${d.valid_count}</span>
          <span class="badge b-ice">Baru (Belum di Vault): ${d.unique_new_count}</span>
          <span class="badge b-crimson">Ditolak Aturan: ${d.invalid_count}</span>
        </div>
        <div class="table-wrap" style="max-height:240px;overflow-y:auto;">
          <table>
            <thead><tr><th>Canonical / Input</th><th>Status</th><th>Detail</th></tr></thead>
            <tbody>
              ${d.valid.map(v => `
                <tr>
                  <td class="mono ok-txt">${esc(v.canonical_key)}</td>
                  <td><span class="badge ${v.vault_status === 'NEW' ? 'b-emerald' : 'b-slate'}">${esc(v.vault_status)}</span></td>
                  <td class="mono sec-sub">Score ${v.domain_score} (${esc(v.category)})</td>
                </tr>
              `).join('')}
              ${d.invalid.map(inv => `
                <tr>
                  <td class="mono" style="color:var(--crimson);">${esc(inv.raw)}</td>
                  <td><span class="badge b-crimson">INVALID</span></td>
                  <td class="sec-sub">${esc(inv.reason)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
    }

    async function ingestValidatedUrls() {
      const raw = document.getElementById('val-raw-input').value;
      const res = await fetch('/api/ingest-validated', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_text: raw, auto_verify_3x: true })
      });
      if (!res.ok) {
        showToast('INGEST FAILED', await readErrorDetail(res, 'Gagal menyimpan URL ke Threat Vault.'), 'err');
        return;
      }
      const d = await res.json();
      document.getElementById('val-preview-result').innerHTML = `<div class="pass-item ok-txt mono">Berhasil menyimpan ${d.inserted} URL baru (${d.valid} valid) &amp; menjadwalkan 3-Pass Bug-Bounty Verification!</div>`;
      showToast('INGESTED TO VAULT', `${d.inserted} URL baru disimpan ke Threat Vault.`, 'ok');
      pollJobs();
      loadStats();
    }

    /* ================= WORKSPACE 6: SETTINGS & WRITE-UP ================= */
    async function loadSettingsView() {
      const res = await fetch('/api/settings');
      if (!res.ok) {
        showToast('SETTINGS LOAD FAILED', await readErrorDetail(res, 'Gagal memuat konfigurasi.'), 'err');
        return;
      }
      const cfg = await res.json();
      document.getElementById('cfg-ds-key').value = cfg.deepseek_api_key_masked || '';
      document.getElementById('cfg-ds-url').value = cfg.deepseek_base_url || '';
      document.getElementById('cfg-ds-model').value = cfg.deepseek_model || '';
      document.getElementById('cfg-gm-key').value = cfg.gemini_api_key_masked || '';
      document.getElementById('cfg-gm-model').value = cfg.gemini_model || '';
      document.getElementById('cfg-us-key').value = cfg.urlscan_api_key_masked || '';
      document.getElementById('cfg-ai-badge').textContent = cfg.has_ai ? 'CLOUD LLM + DEEP DOM ACTIVE' : 'LOCAL DEEP DOM ENGINE READY';
    }

    async function saveSettings() {
      const payload = {
        DEEPSEEK_API_KEY: document.getElementById('cfg-ds-key').value,
        DEEPSEEK_BASE_URL: document.getElementById('cfg-ds-url').value,
        DEEPSEEK_MODEL: document.getElementById('cfg-ds-model').value,
        GEMINI_API_KEY: document.getElementById('cfg-gm-key').value,
        GEMINI_MODEL: document.getElementById('cfg-gm-model').value,
        URLSCAN_API_KEY: document.getElementById('cfg-us-key').value
      };
      const res = await fetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ updates: payload })
      });
      if (!res.ok) {
        const errMsg = await readErrorDetail(res, 'Gagal menyimpan konfigurasi .env.');
        document.getElementById('cfg-status-msg').innerHTML = `<div class="pass-item mono" style="border-color:var(--crimson-border);color:var(--crimson);">ERROR // ${esc(errMsg)}</div>`;
        showToast('SETTINGS REJECTED', errMsg, 'err');
        return;
      }
      await res.json();
      document.getElementById('cfg-status-msg').innerHTML = `<div class="pass-item ok-txt mono">PASS // Konfigurasi .env berhasil disimpan &amp; dimuat ulang di memori.</div>`;
      showToast('SETTINGS SAVED', 'Konfigurasi .env berhasil diperbarui.', 'ok');
      loadSettingsView();
    }

    async function testAiVerifier() {
      const msgEl = document.getElementById('cfg-status-msg');
      msgEl.innerHTML = `<div class="pass-item mono sec-sub">Menguji Second-Opinion Verifier (Deep DOM + Cloud LLM)...</div>`;
      const res = await fetch('/api/settings/test-ai', { method: 'POST' });
      if (!res.ok) {
        const errMsg = await readErrorDetail(res, 'Gagal menguji Second-Opinion Verifier.');
        msgEl.innerHTML = `<div class="pass-item mono" style="border-color:var(--crimson-border);color:var(--crimson);">ERROR // ${esc(errMsg)}</div>`;
        showToast('VERIFIER TEST FAILED', errMsg, 'err');
        return;
      }
      const data = await res.json();
      msgEl.innerHTML = `
        <div class="pass-item" style="border-color:var(--accent-border);">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong class="mono ok-txt">STATUS: ${esc(data.status || 'PASS')} // ${esc(data.active_mode || '')}</strong>
            <span class="badge b-emerald">Score ${data.score ?? '-'} | Conf ${Math.round((data.confidence || 0) * 100)}%</span>
          </div>
          <div class="sec-sub" style="margin-top:4px;color:var(--text);">${esc(data.summary_id || data.reason || '')}</div>
        </div>
      `;
      showToast('VERIFIER PASS', data.active_mode || 'Second-Opinion Engine READY', 'ok');
    }

    async function loadWriteupPreview(regen) {
      const res = await fetch('/api/writeup/preview' + (regen ? '?regen=1' : ''));
      if (!res.ok) {
        showToast('WRITE-UP FAILED', await readErrorDetail(res, 'Gagal memuat preview Write-Up.'), 'err');
        return;
      }
      const data = await res.json();
      document.getElementById('writeup-preview-box').value = data.markdown || '';
      if (regen) showToast('WRITE-UP REGENERATED', 'Laporan Markdown berhasil diperbarui dari data Vault terbaru.', 'ok');
    }

    async function copyWriteupMarkdown() {
      const box = document.getElementById('writeup-preview-box');
      const val = box ? box.value : '';
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        showToast('MARKDOWN COPIED', 'Laporan Write-Up berhasil disalin ke clipboard.', 'ok');
      } catch (e) {
        if (box) { box.focus(); box.select(); }
        showToast('COPY FAILED', 'Gagal menyalin Markdown ke clipboard. Tekan Ctrl+C dari kotak preview.', 'err');
      }
    }

    function refreshAll() {
      loadStatsPanels();
      if (currentView === 'vault') loadVaultTable();
      if (currentView === 'clusters') { loadClusters(); loadNetworkGraph(); }
      if (currentView === 'submit') loadBatchesHistory();
      showToast('REFRESHED', 'Data telemetri Vault berhasil diperbarui.', 'ok');
    }

    /* Boot */
    window.addEventListener('hashchange', () => {
      const h = (window.location.hash || '#overview').replace('#', '');
      if (h !== currentView) switchView(h);
    });

    (async function initWorkbench() {
      await loadArsenalStatus();
      const initialHash = (window.location.hash || '#overview').replace('#', '');
      switchView(initialHash);

      // Realtime server-push replaces the old 1.1s / 1.5s / 8s pollers.
      // The hello frame hydrates KPIs + terminal history on connect.
      connectLiveSocket();

      // Slow fallback for panels the socket does not carry (source families,
      // recent runs, top verified rows) + a safety net if the socket is blocked
      // by a corporate proxy that strips WebSocket upgrades.
      setInterval(loadStatsPanels, LIVE_FALLBACK_MS);

      // Watchdog: if no frame arrives for 20s while the tab is visible, rebuild
      // the socket. Catches half-open connections that never fire onclose.
      setInterval(() => {
        if (document.hidden) return;
        if (liveFramesReceived === 0) return;
        if (Date.now() - liveLastFrameAt < 20000) return;
        if (liveSocket) {
          try { liveSocket.close(); } catch (e) {}
          liveSocket = null;
        }
        setLiveBadge('warn', 'RESYNCING', '');
        connectLiveSocket();
      }, 5000);
    })();
  </script>
</body>
</html>
"""

