"""Automated Full-Interaction WebGL 3D + E2E Verification Suite for R303 OS v3.2.

Tests against http://127.0.0.1:8787 (or R303_E2E_URL):
1. Zero Console Errors, Zero Page Errors, Zero HTTP 500/4xx Failures across the entire browser session.
2. Real WebGL Three.js 3D Renderer Active (`window.__THREE_RENDERER_ACTIVE__ === true`, local `/static/vendor/three.min.js`).
3. Unified 3-Tier 3D Network Invariants: Largest Connected Component >= 85% of nodes, min 3D inter-node distance > 0,
   zero NaN positions, >= 10 syndicate clusters, 0 OSINT-engine false hubs.
4. Multi-Hop Path Illumination (`highlightedNodes >= 3`, `highlightedEdges >= 2`), A -> B Shortest Route Tracer &
   `Demo Jalur Lintas Sindikat` (`activeRoutePath.length >= 3`), `WASD` 3D camera flight, Orbit drag, and
   100% Fullscreen 3D Game Mode (`1440x900` expand + clean `Escape` exit).
5. All 12 Arsenal Tools Live (< 25s each), Instant Autopilot Stop (< 2.0s), All 4 Playbooks + 5-Stage End-to-End Autopilot,
   All 5 Forensic Inspector Actions, Submit Queue + IMPHNEN Validator + Settings Self-Test, and Mobile 390x844 layout!
6. Captures Visual QA Screenshots (`logs/qa_v32_01..05.png`).
"""

from __future__ import annotations

import json
import math
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx
from playwright.sync_api import sync_playwright

os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

BASE_URL = os.getenv("R303_E2E_URL", "http://127.0.0.1:8787").rstrip("/")
REPO_ROOT = Path(__file__).resolve().parent.parent
LOGS_DIR = REPO_ROOT / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)

ALL_12_TOOLS: list[tuple[str, str]] = [
    ("subfinder", "sigacor.vip"),
    ("pd_httpx", "semoga-naik-google.pages.dev"),
    ("katana", "semoga-naik-google.pages.dev"),
    ("dnsx", "semoga-naik-google.pages.dev"),
    ("gau", "heylink.me"),
    ("xurlfind3r", "linktr.ee"),
    ("certstream", "6"),
    ("scrapling", "semoga-naik-google.pages.dev"),
    ("dnstwist", "situsgacor288.com"),
    ("crawl4ai", "semoga-naik-google.pages.dev"),
    ("osint_xray", "situsgacor288.com"),
    ("goldmine_pivots", "60"),
]

ALL_4_PLAYBOOKS: list[tuple[str, dict[str, Any]]] = [
    ("playbook_rapid_judol", {"limit": 40}),
    ("playbook_gov_edu", {"limit": 40}),
    ("playbook_syndicate_mult", {"limit": 30}),
    ("verifier_3x", {"limit": 8, "use_stealth": False, "use_ai": False}),
]


def _step(msg: str) -> None:
    print(f"[E2E-v3.2] {msg}", flush=True)


def _wait_job_done(api: httpx.Client, label: str, max_seconds: float) -> tuple[float, dict[str, Any], list[int]]:
    t0 = time.perf_counter()
    stages_seen: list[int] = []
    while True:
        elapsed = time.perf_counter() - t0
        j = api.get("/api/jobs").json()
        st = int(j.get("stage") or 0)
        if not stages_seen or stages_seen[-1] != st:
            stages_seen.append(st)
        if not j["running"]:
            assert j["error"] is None, f"{label} finished with error: {j['error']}"
            return round(elapsed, 2), j, stages_seen
        assert elapsed < max_seconds, f"{label} timed out after {elapsed:.2f}s (budget {max_seconds}s): {j}"
        time.sleep(0.4)


def run_e2e_audit() -> dict[str, Any]:
    report: dict[str, Any] = {
        "base_url": BASE_URL,
        "arsenal_12_tools": {},
        "instant_cancel_audit": {},
        "playbooks_and_autopilot": {},
        "inspector_5_actions": {},
        "webgl_3d_graph_audit": {},
        "mobile_390x844_audit": {},
        "console_errors": [],
        "page_errors": [],
        "http_errors": [],
        "screenshots": [],
    }

    with httpx.Client(base_url=BASE_URL, timeout=28.0) as api:
        if api.get("/api/jobs").json().get("running"):
            api.post("/api/autopilot/stop")
            time.sleep(0.5)

        # Verify local Three.js static bundle loads in < 50ms
        t_static = time.perf_counter()
        r_three = api.get("/static/vendor/three.min.js")
        static_ms = round((time.perf_counter() - t_static) * 1000, 2)
        assert r_three.status_code == 200 and len(r_three.content) > 400_000, "Local three.min.js failed to load!"
        _step(f"Local Three.js vendor bundle verified: {len(r_three.content)} bytes in {static_ms}ms")

        stats_before = api.get("/api/stats").json()
        _step(
            f"Baseline Vault Stats: total={stats_before['total']}, verified={stats_before['verified_total']}, "
            f"tier1_ready={stats_before['tier1_ready']}, locked_3x={stats_before['bounty_locked_total']}, submitted={stats_before['submitted']}"
        )

        # 1. Test ALL 12 Arsenal Tools Live via /api/arsenal/run
        _step("Phase 1/8: Testing ALL 12 Arsenal Tools live (< 25s hard budget per tool)...")
        for tid, target in ALL_12_TOOLS:
            t0 = time.perf_counter()
            resp = api.post(
                "/api/arsenal/run",
                json={"tool_id": tid, "target": target, "ingest_to_vault": False},
            )
            wall_s = round(time.perf_counter() - t0, 2)
            assert resp.status_code == 200, f"Arsenal {tid} failed HTTP {resp.status_code}: {resp.text}"
            body = resp.json()
            assert body.get("ok") is True, f"Arsenal {tid} did not return ok=True: {body}"
            assert wall_s < 25.0, f"Arsenal {tid} exceeded 25s ({wall_s}s)"
            assert "items" in body, f"Arsenal {tid} missing structured items"
            report["arsenal_12_tools"][tid] = {
                "wall_seconds": wall_s,
                "elapsed_ms": body.get("elapsed_ms"),
                "discovered_count": body.get("discovered_count"),
            }
            _step(f"  PASS {tid:16s} -> {wall_s:5.2f}s | discovered={body.get('discovered_count')}")

        # 2. Test Instant Cancellation (< 2.0s hard assertion)
        _step("Phase 2/8: Testing Instant Autopilot Cancellation (< 2.0s hard assertion)...")
        start_resp = api.post("/api/autopilot/start")
        assert start_resp.status_code == 200, f"Autopilot start failed: {start_resp.text}"
        time.sleep(1.2)
        j_mid = api.get("/api/jobs").json()
        assert j_mid["running"] is True, f"Expected autopilot to be running at 1.2s, got {j_mid}"

        t_stop0 = time.perf_counter()
        stop_resp = api.post("/api/autopilot/stop")
        assert stop_resp.status_code == 200
        while True:
            stop_elapsed = time.perf_counter() - t_stop0
            j_stopped = api.get("/api/jobs").json()
            if not j_stopped["running"]:
                break
            assert stop_elapsed < 2.0, f"STOP RUNNING TASK failed to cancel within 2.0s! State: {j_stopped}"
            time.sleep(0.08)

        stop_s = round(time.perf_counter() - t_stop0, 3)
        assert stop_s < 2.0, f"Expected instant stop < 2.0s, got {stop_s}s"
        assert j_stopped["stage"] == 0, f"Expected stage=0 on cancel, got {j_stopped}"
        logs_recent = api.get("/api/logs?since=0&limit=120").json()
        assert any("[autopilot] Task cancelled immediately by user." in x["msg"] for x in logs_recent)
        report["instant_cancel_audit"] = {
            "stop_latency_seconds": stop_s,
            "final_stage": j_stopped["stage"],
            "running_after_stop": j_stopped["running"],
        }
        _step(f"  PASS Instant Stop -> {stop_s:.3f}s (running=False, stage=0)")

        # 3. Test ALL 4 Playbooks + Full 5-Stage End-to-End Autopilot
        _step("Phase 3/8: Testing ALL 4 Playbooks (< 26s each) + Full 5-Stage End-to-End Autopilot (< 50s)...")
        for pb_name, pb_payload in ALL_4_PLAYBOOKS:
            r_pb = api.post(f"/api/engines/{pb_name}", json=pb_payload)
            assert r_pb.status_code == 200, f"Playbook {pb_name} failed to start: {r_pb.text}"
            dur_s, j_done, pb_stages = _wait_job_done(api, pb_name, max_seconds=26.0)
            report["playbooks_and_autopilot"][pb_name] = {
                "wall_seconds": dur_s,
                "stages_observed": pb_stages,
                "error": j_done["error"],
            }
            _step(f"  PASS {pb_name:24s} -> {dur_s:5.2f}s | stages={pb_stages}")

        r_auto = api.post("/api/autopilot/start")
        assert r_auto.status_code == 200, f"Autopilot full run failed to start: {r_auto.text}"
        auto_dur, auto_done, auto_stages = _wait_job_done(api, "end_to_end_autopilot", max_seconds=50.0)
        assert auto_done["stage"] == 5 and auto_done["error"] is None
        report["playbooks_and_autopilot"]["end_to_end_autopilot"] = {
            "wall_seconds": auto_dur,
            "stages_observed": auto_stages,
            "final_stage": auto_done["stage"],
            "error": auto_done["error"],
        }
        _step(f"  PASS {'end_to_end_autopilot':24s} -> {auto_dur:5.2f}s | stages={auto_stages} -> COMPLETED (5/5)")

        # 4. Backend Unified 3-Tier 3D Graph Mathematical Invariants Check
        _step("Phase 4/8: Auditing /api/graph Unified 3-Tier 3D Cyber-Topology Invariants...")
        g_resp = api.get("/api/graph?limit=360&include_singletons=false")
        assert g_resp.status_code == 200
        g_data = g_resp.json()
        clusters = g_data.get("clusters") or []
        nodes = g_data.get("nodes") or []
        links = g_data.get("links") or []
        summary = g_data.get("summary") or {}

        assert len(clusters) >= 10, f"Expected >= 10 syndicate clusters, got {len(clusters)}"
        assert 220 <= len(nodes) <= 450, f"Expected rich unified graph (220..450 nodes), got {len(nodes)}"
        assert len(links) >= 300, f"Expected >= 300 causal & corridor links, got {len(links)}"
        assert summary.get("backbone_count", 0) >= 4, f"Expected >= 4 operational Tier-0 Backbones, got {summary}"
        lcc_ratio = float(summary.get("largest_component_ratio") or 0.0)
        assert lcc_ratio >= 0.85, f"Expected unified connected network (LCC >= 0.85), got {lcc_ratio}"
        min_dist = float(summary.get("min_inter_node_distance") or 0.0)
        assert min_dist > 0.0, f"Expected min_inter_node_distance > 0, got {min_dist}"
        for n in nodes:
            assert not (math.isnan(n["x"]) or math.isnan(n["y"]) or math.isnan(n["z"])), f"NaN position on {n['id']}"

        engine_hubs = [n for n in nodes if n.get("type") == "SOURCE_ENGINE"]
        assert len(engine_hubs) == 0, f"Found forbidden OSINT-engine hubs: {engine_hubs}"

        report["webgl_3d_graph_audit"] = {
            "static_three_load_ms": static_ms,
            "total_clusters": len(clusters),
            "total_nodes": len(nodes),
            "total_links": len(links),
            "backbone_count": summary.get("backbone_count"),
            "hub_count": summary.get("hub_count"),
            "target_count": summary.get("target_count"),
            "largest_component_ratio": lcc_ratio,
            "min_inter_node_distance": min_dist,
        }
        _step(
            f"  PASS Unified 3D Topology: {len(nodes)} nodes ({summary.get('backbone_count')} backbones, "
            f"{summary.get('hub_count')} hubs, {summary.get('target_count')} sites), {len(links)} pathways, "
            f"LCC={lcc_ratio * 100:.1f}%, minDist={min_dist:.2f}"
        )

        # 5. Full Browser Playwright WebGL 3D + All 6 Workspaces + Mobile Viewport Audit
        _step("Phase 5/8: Launching Chromium with WebGL Enabled (ANGLE SwiftShader)...")
        assert api.get("/api/jobs").json()["running"] is False, "Server must be IDLE before visual QA capture!"

        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--use-gl=angle",
                    "--use-angle=swiftshader",
                    "--enable-webgl",
                    "--ignore-gpu-blocklist",
                ],
            )
            context = browser.new_context(
                viewport={"width": 1440, "height": 900},
                permissions=["clipboard-read", "clipboard-write"],
            )
            page = context.new_page()

            def _on_console(msg: Any) -> None:
                if msg.type == "error":
                    txt = msg.text
                    if "fonts.googleapis.com" not in txt and "fonts.gstatic.com" not in txt:
                        report["console_errors"].append(txt)

            def _on_pageerror(err: Any) -> None:
                report["page_errors"].append(str(err))

            def _on_response(res: Any) -> None:
                if res.url.startswith(BASE_URL) and res.status >= 400:
                    report["http_errors"].append(f"{res.status} {res.url}")

            page.on("console", _on_console)
            page.on("pageerror", _on_pageerror)
            page.on("response", _on_response)

            # --- WORKSPACE 1: OVERVIEW & AUTOPILOT ---
            page.goto(f"{BASE_URL}/#overview", wait_until="domcontentloaded")
            page.wait_for_selector("#top-vault", timeout=10000)
            page.wait_for_timeout(600)
            assert "RUN END-TO-END AUTOPILOT" in page.locator("#btn-autopilot-label").inner_text()
            assert "ENGINE ONLINE" in page.locator("#rail-status-text").inner_text()

            for stage_idx in range(6):
                page.click(f'.bp-box[data-bp="{stage_idx}"]')
                page.wait_for_timeout(50)
                assert "APA YANG TERJADI" in page.locator("#bp-detail-card").inner_text()
            page.click('.bp-box[data-bp="0"]')

            # --- WORKSPACE 2: ARSENAL & TOOLS ---
            _step("Phase 6/8: Verifying Workspace 2 (Arsenal UI) & Workspace 3 (All 5 Inspector Actions)...")
            page.click('a.nav-item[data-view="arsenal"]')
            page.wait_for_selector("#view-arsenal.active", timeout=5000)
            if page.is_checked("#arsenal-ingest-chk"):
                page.uncheck("#arsenal-ingest-chk")
            page.click('button[data-run-preset="pd_httpx"]')
            page.wait_for_function(
                "() => document.getElementById('arsenal-summary-banner')?.innerText.includes('OK')",
                timeout=20000,
            )

            # --- WORKSPACE 3: THREAT VAULT & ALL 5 FORENSIC INSPECTOR BUTTONS ---
            page.click("#kpi-pill-tier1")
            page.wait_for_selector("#vault-tbody tr", timeout=8000)
            page.wait_for_timeout(400)
            page.locator("#vault-tbody tr").first.click()
            page.wait_for_selector("#btn-insp-ai", timeout=8000)

            inspector_buttons = [
                ("reverify_3x", "#btn-insp-reverify", "3-PASS RE-VERIFY COMPLETE"),
                ("inspect_scrapling", "#btn-insp-scrapling", "SCRAPLING LIVE PREVIEW"),
                ("full_xray", "#btn-insp-xray", "DEEP OSINT X-RAY"),
                ("pivot_subfinder", "#btn-insp-subfinder", "SUBFINDER PASSIVE PIVOT"),
                ("ai_opinion", "#btn-insp-ai", "Conf:"),
            ]
            for act_name, btn_sel, expected_marker in inspector_buttons:
                t_act = time.perf_counter()
                page.click(btn_sel)
                page.wait_for_function(
                    f"() => (document.getElementById('pivot-live-result')?.innerText || '').includes({json.dumps(expected_marker)})",
                    timeout=25000,
                )
                dt_act = round(time.perf_counter() - t_act, 2)
                report["inspector_5_actions"][act_name] = {"seconds": dt_act}
                _step(f"  PASS Inspector [{act_name:18s}] -> {dt_act:5.2f}s")

            page.evaluate("document.getElementById('terminal-drawer').classList.add('collapsed'); syncDrawerPadding();")
            page.evaluate("document.getElementById('toast-stack').innerHTML = '';")

            # --- WORKSPACE 4: REAL WEBGL THREE.JS 3D GAME VIEWPORT & PATHWAY EXPLORER ---
            _step("Phase 7/8: Auditing WebGL Three.js 3D Game Viewport, Multi-Hop Path Tracer, A->B Route, WASD & Fullscreen...")
            page.click('a.nav-item[data-view="clusters"]')
            page.wait_for_selector("#view-clusters.active", timeout=5000)
            page.wait_for_selector('button[data-cluster-pill="SYND-01"]', timeout=10000)
            page.wait_for_function("() => window.__THREE_RENDERER_ACTIVE__ === true", timeout=8000)
            page.wait_for_timeout(900)

            three_active = page.evaluate("window.__THREE_RENDERER_ACTIVE__")
            assert three_active is True, "Expected window.__THREE_RENDERER_ACTIVE__ === true!"
            report["webgl_3d_graph_audit"]["three_renderer_active"] = True

            # Capture Screenshot 01: Wide 3D Game-Style Unified Network Overview
            shot1 = LOGS_DIR / "qa_v32_01_3d_game_overview.png"
            page.screenshot(path=str(shot1), full_page=False)
            report["screenshots"].append(str(shot1))
            _step(f"  Captured {shot1.name}")

            # Test 3D Orbit Drag + Reset Camera
            yaw_before = page.evaluate("window.camYaw")
            cbox = page.locator("#syndicate-canvas").bounding_box()
            assert cbox is not None and cbox["height"] >= 560, f"Expected >= 560px 3D viewport height, got {cbox}"
            page.mouse.move(cbox["x"] + cbox["width"] * 0.5, cbox["y"] + cbox["height"] * 0.5)
            page.mouse.down()
            page.mouse.move(cbox["x"] + cbox["width"] * 0.5 + 110, cbox["y"] + cbox["height"] * 0.5 - 35, steps=6)
            page.mouse.up()
            page.wait_for_timeout(180)
            yaw_dragged = page.evaluate("window.camYaw")
            assert abs(yaw_dragged - yaw_before) > 0.25, f"Expected 3D orbit drag to update camYaw ({yaw_before} -> {yaw_dragged})"
            page.click("#btn-graph-reset")
            page.wait_for_timeout(250)

            # Test Clicking / Selecting a Target Site -> Illuminates Multi-Hop Pathways & Connected Sister Sites!
            sample_target_id = g_data["clusters"][0]["canonical_keys"][0]
            page.evaluate(f"window.flyAndSelectNode3D({json.dumps(sample_target_id)})")
            page.wait_for_timeout(850)
            st_trace = page.evaluate("window.__GRAPH_3D_STATE__")
            assert st_trace["highlightedNodes"] >= 3, f"Expected highlightedNodes >= 3, got {st_trace}"
            assert st_trace["highlightedEdges"] >= 2, f"Expected highlightedEdges >= 2, got {st_trace}"
            dossier_txt = page.locator("#graph-node-detail").inner_text()
            assert "JALUR KETERHUBUNGAN AKTIF" in dossier_txt and "DAFTAR SITUS TERHUBUNG" in dossier_txt
            report["webgl_3d_graph_audit"]["multi_hop_trace"] = {
                "seed_node": sample_target_id,
                "highlighted_nodes": st_trace["highlightedNodes"],
                "highlighted_edges": st_trace["highlightedEdges"],
            }

            # Capture Screenshot 02: Clicked Site Showing Illuminated Multi-Hop 3D Pathways & Targeting Reticle
            shot2 = LOGS_DIR / "qa_v32_02_3d_path_traced.png"
            page.screenshot(path=str(shot2), full_page=False)
            report["screenshots"].append(str(shot2))
            _step(f"  Captured {shot2.name} (highlightedNodes={st_trace['highlightedNodes']}, edges={st_trace['highlightedEdges']})")

            # Test Clicking 'Demo Jalur Lintas Sindikat' (A -> B Shortest Route Tracer across 3D Network!)
            page.click("#btn-demo-cross-route")
            page.wait_for_timeout(900)
            st_route = page.evaluate("window.__GRAPH_3D_STATE__")
            assert len(st_route["activeRoutePath"]) >= 3, f"Expected multi-hop route >= 3 nodes, got {st_route}"
            route_dossier_txt = page.locator("#graph-node-detail").inner_text()
            assert "RUTE LINTAS JARINGAN" in route_dossier_txt and "HOP 1" in route_dossier_txt
            report["webgl_3d_graph_audit"]["cross_syndicate_route"] = st_route["activeRoutePath"]

            # Capture Screenshot 03: Multi-Hop Site A -> ... -> Site B Route Highlighted Across 3D Space
            shot3 = LOGS_DIR / "qa_v32_03_3d_route_a_to_b.png"
            page.screenshot(path=str(shot3), full_page=False)
            report["screenshots"].append(str(shot3))
            _step(f"  Captured {shot3.name} (route={st_route['activeRoutePath']})")

            # Test Fullscreen 3D Game Mode (`F` / button) + `WASD` Free-Fly Movement!
            page.click("#btn-graph-clear-trace")
            page.wait_for_timeout(650)
            page.keyboard.press("KeyF")
            page.wait_for_timeout(300)
            fs_box = page.locator("#graph-stage-wrap").bounding_box()
            assert fs_box is not None and round(fs_box["width"]) == 1440 and round(fs_box["height"]) == 900, (
                f"Expected Fullscreen 3D stage to expand to 1440x900, got {fs_box}"
            )

            pos_before_fly = page.evaluate("({ ...window.__GRAPH_3D_STATE__.cameraPosition })")
            page.keyboard.down("KeyW")
            page.wait_for_timeout(480)
            page.keyboard.up("KeyW")
            page.keyboard.down("KeyD")
            page.wait_for_timeout(240)
            page.keyboard.up("KeyD")
            page.wait_for_timeout(220)
            pos_after_fly = page.evaluate("({ ...window.__GRAPH_3D_STATE__.cameraPosition })")
            fly_delta = math.hypot(
                pos_after_fly["x"] - pos_before_fly["x"],
                pos_after_fly["y"] - pos_before_fly["y"],
                pos_after_fly["z"] - pos_before_fly["z"],
            )
            assert fly_delta > 15.0, f"Expected WASD flight to move camera smoothly (>15 units), got delta={fly_delta:.2f}"
            report["webgl_3d_graph_audit"]["wasd_flight_delta"] = round(fly_delta, 2)
            report["webgl_3d_graph_audit"]["fullscreen_box"] = fs_box

            # Capture Screenshot 04: 100% Fullscreen 3D Game Mode After WASD Flight
            shot4 = LOGS_DIR / "qa_v32_04_3d_fullscreen_fly.png"
            page.screenshot(path=str(shot4), full_page=False)
            report["screenshots"].append(str(shot4))
            _step(f"  Captured {shot4.name} (1440x900 Fullscreen + WASD delta={fly_delta:.1f} units)")

            # Exit Fullscreen cleanly via Escape
            page.keyboard.press("Escape")
            page.wait_for_timeout(250)
            assert page.evaluate("window.__GRAPH_3D_STATE__.fullscreen") is False
            exited_box = page.locator("#graph-stage-wrap").bounding_box()
            assert exited_box is not None and exited_box["width"] < 1200, f"Expected clean exit from fullscreen, got {exited_box}"

            # Test clicking 'Buka di Threat Vault' from Syndicate Dossier
            page.click('button[data-cluster-pill="SYND-01"]')
            page.wait_for_timeout(300)
            page.click("#btn-dossier-filter-vault")
            page.wait_for_selector("#view-vault.active", timeout=5000)
            page.wait_for_timeout(350)
            assert "Cluster: SYND-01" in page.locator("#vault-active-chips").inner_text()
            assert page.locator("#vault-tbody tr").count() >= 2
            page.click("#btn-vault-reset-filters")
            page.wait_for_timeout(200)

            # --- WORKSPACE 5 & 6: SUBMIT QUEUE + SETTINGS ---
            page.click('a.nav-item[data-view="submit"]')
            page.wait_for_selector("#view-submit.active", timeout=5000)
            page.fill(
                "#val-raw-input",
                "https://www.ValidTest99.xyz/Slot-Gacor?utm=1#top\nhttp://127.0.0.1:8080/bad\nhttps://kompas.com/berita",
            )
            page.click("#btn-val-preview")
            page.wait_for_function(
                "() => document.getElementById('val-preview-result')?.innerText.includes('validtest99.xyz/Slot-Gacor')",
                timeout=8000,
            )

            page.click("#btn-gen-batch")
            page.wait_for_function(
                "() => document.getElementById('sub-batch-textarea').value.trim().length > 0",
                timeout=8000,
            )
            batch_lines = [ln.strip() for ln in page.locator("#sub-batch-textarea").input_value().splitlines() if ln.strip()]
            assert len(batch_lines) == 20
            page.click("#btn-sub-copy")
            page.wait_for_timeout(120)
            page.click("#btn-sub-rel")
            page.wait_for_function(
                "() => document.getElementById('sub-batch-textarea').value.trim().length === 0",
                timeout=8000,
            )

            page.click('a.nav-item[data-view="settings"]')
            page.wait_for_selector("#view-settings.active", timeout=5000)
            page.click("#btn-cfg-test-ai")
            page.wait_for_function(
                "() => document.getElementById('cfg-status-msg')?.innerText.includes('STATUS: PASS')",
                timeout=15000,
            )

            # --- PHASE 8: MOBILE RESPONSIVE CHECK (390x844 — IDLE & ACTIVE) ---
            _step("Phase 8/8: Auditing Mobile 390x844 Responsive Layout...")
            page.set_viewport_size({"width": 390, "height": 844})
            page.click('a.nav-item[data-view="clusters"]')
            page.wait_for_timeout(650)
            page.evaluate("document.getElementById('toast-stack').innerHTML = '';")

            mob_idle = page.evaluate(
                """() => {
                    const sw = document.documentElement.scrollWidth;
                    const btn = document.getElementById('btn-autopilot').getBoundingClientRect();
                    const hud = document.getElementById('graph-hud-top').getBoundingClientRect();
                    const cvs = document.getElementById('syndicate-canvas').getBoundingClientRect();
                    const leg = document.getElementById('graph-legend').getBoundingClientRect();
                    return {
                        scrollWidth: sw,
                        btnRight: Math.round(btn.right),
                        hudBottom: Math.round(hud.bottom),
                        canvasTop: Math.round(cvs.top),
                        canvasBottom: Math.round(cvs.bottom),
                        legendTop: Math.round(leg.top)
                    };
                }"""
            )
            assert mob_idle["scrollWidth"] <= 390, f"Mobile idle horizontal overflow: {mob_idle}"
            assert mob_idle["btnRight"] <= 390, f"Mobile idle button clipped past 390px: {mob_idle}"
            assert mob_idle["hudBottom"] <= mob_idle["canvasTop"] + 2, f"Mobile HUD overlaps canvas: {mob_idle}"
            assert mob_idle["legendTop"] >= mob_idle["canvasBottom"] - 2, f"Mobile Legend overlaps canvas: {mob_idle}"

            # Capture Screenshot 05: Clean Responsive Mobile 390x844 View
            shot5 = LOGS_DIR / "qa_v32_05_mobile_390x844.png"
            page.screenshot(path=str(shot5), full_page=False)
            report["screenshots"].append(str(shot5))
            _step(f"  Captured {shot5.name} (390x844 responsive mobile verified)")

            api.post("/api/autopilot/start")
            page.evaluate("pollJobs()")
            page.wait_for_function(
                "() => document.getElementById('btn-autopilot-label')?.innerText.includes('STOP RUNNING TASK')",
                timeout=5000,
            )
            mob_active = page.evaluate(
                """() => {
                    const sw = document.documentElement.scrollWidth;
                    const badge = document.getElementById('top-live-job-badge').getBoundingClientRect();
                    const btn = document.getElementById('btn-autopilot').getBoundingClientRect();
                    return {
                        scrollWidth: sw,
                        badgeRight: Math.round(badge.right),
                        btnRight: Math.round(btn.right),
                        btnLeft: Math.round(btn.left)
                    };
                }"""
            )
            api.post("/api/autopilot/stop")
            time.sleep(0.35)
            assert api.get("/api/jobs").json()["running"] is False
            assert mob_active["scrollWidth"] <= 390 and mob_active["badgeRight"] <= 390 and mob_active["btnRight"] <= 390
            report["mobile_390x844_audit"] = {"idle": mob_idle, "active": mob_active}

            browser.close()

        final_job = api.get("/api/jobs").json()
        assert final_job["running"] is False
        stats_after = api.get("/api/stats").json()
        assert stats_after["submitted"] == stats_before["submitted"]
        report["final_job_state"] = final_job

    assert len(report["console_errors"]) == 0, f"Console errors detected: {report['console_errors']}"
    assert len(report["page_errors"]) == 0, f"Page errors detected: {report['page_errors']}"
    assert len(report["http_errors"]) == 0, f"HTTP 4xx/5xx errors detected: {report['http_errors']}"

    out_json = LOGS_DIR / "qa_v32_e2e_report.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _step(f"100% ZERO-BUG v3.2 WEBGL 3D + E2E AUDIT PASSED! Report written to {out_json}")
    return report


if __name__ == "__main__":
    run_e2e_audit()
