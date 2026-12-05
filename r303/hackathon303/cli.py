"""Unified Typer sub-app for Hackathon 303 passive OSINT, root-domain audit, 2-pass dossier & abuse kit."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
from pathlib import Path
from typing import Any, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from r303.config import ensure_windows_utf8_and_proactor, settings
from r303.hackathon303.abuse_kit import (
    SUBMIT_V1_FIRST_ADVISORY,
    AbuseTracker,
    build_post_takedown_report,
    check_takedown_effect,
    generate_abuse_kit,
)
from r303.hackathon303.admin_trap_guard import (
    DEFAULT_PRIORITY_TARGETS_PATH,
    DEFAULT_TRAP_AUDIT_PATH,
    DEFAULT_TRAP_BLOCKLIST_PATH,
    audit_admin_brand_traps,
)
from r303.hackathon303.autopilot import (
    DEFAULT_AUTOPILOT_STATE_PATH,
    DEFAULT_SUBMISSIONS_DIR,
    PreflightReport,
    load_quality_first_queue,
    run_24h_orchestrator,
    run_deepen,
    run_lock_first,
    run_monitor_effects,
    run_preflight_checks,
)
from r303.hackathon303.deepseek_skills import DEEPSEEK_SKILL_RPM_CAP, DeepSeekSkillRouter
from r303.hackathon303.cluster_correlator import correlate_clusters, export_cluster_manifest
from r303.hackathon303.dossier_builder import (
    build_dossier,
    capture_evidence_screenshot,
    capture_homepage_screenshots,
    validate_submission,
)
from r303.hackathon303.evidence_collector import (
    BaselineSnapshot,
    EvidenceBundle,
    collect_passive_evidence,
)
from r303.hackathon303.netra_client import (
    DEFAULT_CHAT_MAX_TOKENS,
    DEFAULT_CHAT_TEMPERATURE,
    NETRA_MODEL,
    NetraClient,
)
from r303.hackathon303.orca_submitter import (
    DEFAULT_COOLDOWN_SEC,
    DEFAULT_OUTBOX_ROOT,
    DEFAULT_PORTAL_SUBMIT_URL,
    DEFAULT_SUBMIT_PROFILE_PATH,
    MAX_FULL_WEIGHT_SUBMISSIONS,
    OrcaBrowserDriver,
    OrcaBrowserError,
    OrcaCLINotFoundError,
    OutboxError,
    enqueue_bundle,
    ensure_portal_page,
    get_default_portal_submit_url,
    inspect_submit_form,
    list_queue,
    run_daemon,
    submit_next,
)
from r303.hackathon303.root_verifier import audit_vault_roots, verify_root_candidates
from r303.hackathon303.vault_pipeline import (
    DEFAULT_EXPANDED_CLUSTERS_PATH,
    DEFAULT_VERIFIED_VAULT_PATH,
    expand_clusters_passively,
    run_vault_verification_pipeline,
)

ensure_windows_utf8_and_proactor()

app = typer.Typer(
    help="Hackathon 303 - Passive OSINT Root Verifier, Multi-Class Correlator, 2-Pass Dossier & Abuse Kit",
    no_args_is_help=True,
)
console = Console(legacy_windows=False)


def _save_evidence_json(bundle: EvidenceBundle, out_dir: Path) -> Path:
    ev_path = out_dir / "evidence.json"
    ev_path.write_text(json.dumps(bundle.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return ev_path


def _load_evidence_json(path: Path) -> EvidenceBundle:
    return EvidenceBundle.from_dict(json.loads(path.read_text(encoding="utf-8")))


def _resolve_team_contact(team: str | None, contact: str | None) -> tuple[str, str]:
    team_val = (team or "").strip() or os.getenv("H303_TEAM_NAME", "").strip() or settings.h303_team_name
    contact_val = (contact or "").strip() or os.getenv("H303_CONTACT_EMAIL", "").strip() or settings.h303_contact_email
    return team_val, contact_val


def _build_netra_context_blob(bundle: EvidenceBundle) -> str:
    """Build a compact factual context document from passive evidence for Netra verification."""
    parts = [
        f"Seed Domain: {bundle.seed_domain}",
        f"Final URL: {bundle.final_url}",
        f"Page Title: {bundle.page_title}",
        f"Matched Terms: {', '.join((bundle.keyword_evidence or {}).get('matched_terms') or [])}",
        f"Promo Quotes: {' | '.join((bundle.keyword_evidence or {}).get('promo_quotes') or [])}",
        f"Payment Evidence: {json.dumps(bundle.payment_evidence or {}, ensure_ascii=False)}",
        f"Ads Trackers: {json.dumps(bundle.ads_trackers or {}, ensure_ascii=False)}",
        f"Legal Claims: {json.dumps(bundle.legal_claims or {}, ensure_ascii=False)}",
        f"Mirrors: {', '.join(str(m.get('domain') or '') for m in (bundle.link_alt_mirrors or []))}",
    ]
    return "\n".join(parts)


@app.command("audit-vault")
def cmd_audit_vault(
    db: Path = typer.Option(settings.db_path, "--db", help="Path to SQLite vault DB (opened strictly read-only)"),
    out: Optional[Path] = typer.Option(None, "--out", help="Optional output JSON manifest path (e.g. data/h303_root_clusters.json)"),
    top: int = typer.Option(10, "--top", help="Number of top ranked clusters to display"),
    require_bounty_locked: bool = typer.Option(
        True,
        "--bounty-locked/--all-verified",
        help="Require VERIFIED + BOUNTY_LOCKED_3X for seed eligibility",
    ),
) -> None:
    """Read-only vault audit using root_verifier and multi-class cluster_correlator."""
    audit = audit_vault_roots(db, max_seed_examples=1_000_000)
    eligible_seeds = list(audit.get("eligible_seeds") or [])
    manifest = correlate_clusters(eligible_seeds, require_bounty_locked=require_bounty_locked)

    audit_summary = {k: v for k, v in audit.items() if k != "eligible_seeds"}
    audit_summary["eligible_seed_examples"] = eligible_seeds[:25]
    manifest["vault_audit"] = audit_summary

    if out is not None:
        export_cluster_manifest(manifest, out)

    locked_by_cat = audit.get("distinct_valid_roots_locked") or {}
    all_by_cat = audit.get("distinct_valid_roots_all") or {}
    excluded = audit.get("excluded_counts") or {}
    csum = manifest.get("summary") or {}

    console.print(Panel.fit(
        f"DB: [bold]{db}[/bold] (read-only)\n"
        f"Total Rows: {audit.get('total_rows', 0):,} | "
        f"VERIFIED: {audit.get('verified_count', 0):,} | "
        f"BOUNTY_LOCKED_3X: {audit.get('bounty_locked_3x_count', 0):,} "
        f"(VERIFIED+LOCKED: {audit.get('verified_and_locked_count', 0):,})\n"
        f"Distinct eTLD+1 Roots (Locked): JUDOL={locked_by_cat.get('JUDOL', 0):,}, "
        f"PHISHING_ID={locked_by_cat.get('PHISHING_ID', 0):,}, "
        f"PINJOL_ILEGAL={locked_by_cat.get('PINJOL_ILEGAL', 0):,}, "
        f"DEFACEMENT_JUDOL={locked_by_cat.get('DEFACEMENT_JUDOL', 0):,}\n"
        f"Distinct eTLD+1 Roots (All):    JUDOL={all_by_cat.get('JUDOL', 0):,}, "
        f"PHISHING_ID={all_by_cat.get('PHISHING_ID', 0):,}, "
        f"PINJOL_ILEGAL={all_by_cat.get('PINJOL_ILEGAL', 0):,}, "
        f"DEFACEMENT_JUDOL={all_by_cat.get('DEFACEMENT_JUDOL', 0):,}\n"
        f"Excluded: safe={excluded.get('SAFE_ALLOWLIST', 0):,}, "
        f"shared_host={excluded.get('SHARED_HOST_OR_BIOLINK', 0):,}, "
        f"gov_protected={excluded.get('INSTITUTIONAL_ROOT_PROTECTED', 0):,}, "
        f"gov_deface={excluded.get('INSTITUTIONAL_DEFACEMENT_TARGET', 0):,}, "
        f"parked_blocked={excluded.get('PARKED_OR_BLOCKED', 0):,}, "
        f"invalid={excluded.get('INVALID_DOMAIN', 0):,}\n"
        f"Clusters: total={csum.get('total_clusters', 0):,}, "
        f"multi_class_valid={csum.get('multi_class_valid_clusters', 0):,}, "
        f"submission_eligible={csum.get('submission_eligible_clusters', 0):,}, "
        f"weak_only_rejected={csum.get('weak_only_groups_rejected', 0):,}, "
        f"singletons={csum.get('singleton_roots_count', 0):,}"
        + (f"\nManifest: {out}" if out is not None else ""),
        title="Hackathon 303 Vault Funnel & Cluster Audit",
    ))

    clusters = list(manifest.get("clusters") or [])
    show_n = max(1, int(top))
    tbl = Table(title=f"Top {min(show_n, len(clusters))} Ranked Clusters")
    tbl.add_column("Rank", justify="right")
    tbl.add_column("Cluster ID")
    tbl.add_column("Primary seed_domain", no_wrap=True)
    tbl.add_column("Domains", justify="right")
    tbl.add_column("Multi-Class")
    tbl.add_column("Strong Signal Classes")
    tbl.add_column("Proj. Score", justify="right")
    tbl.add_column("Slot Tier")

    for cl in clusters[:show_n]:
        tbl.add_row(
            str(cl.get("rank", "-")),
            str(cl.get("cluster_id", "-")),
            str(cl.get("seed_domain") or "(ineligible)"),
            str(cl.get("domain_count", 0)),
            "YES" if cl.get("cluster_valid_multi_class") else "NO",
            ", ".join(cl.get("strong_signal_classes") or []) or "-",
            str(cl.get("projected_score", 0)),
            str(cl.get("slot_tier", "-")),
        )
    console.print(tbl)


@app.command("verify-roots")
def cmd_verify_roots(
    db: Path = typer.Option(settings.db_path, "--db", help="Path to SQLite vault DB (read-only)"),
    clusters_json: Optional[Path] = typer.Option(None, "--clusters-json", help="Optional cluster manifest JSON to source top seed domains"),
    limit: int = typer.Option(50, "--limit", help="Max unique root domains to passively probe"),
    concurrency: int = typer.Option(10, "--concurrency", help="Async probe concurrency"),
    out: Optional[Path] = typer.Option(None, "--out", help="Optional output JSON path (e.g. data/h303_verified_roots.json)"),
) -> None:
    """Live passive HTTP 200 OK and canonical redirect verification on top root candidates."""
    candidates: list[str] = []
    if clusters_json is not None and clusters_json.is_file():
        data = json.loads(clusters_json.read_text(encoding="utf-8"))
        for cl in data.get("clusters") or []:
            sd = str(cl.get("seed_domain") or "").strip()
            if sd and sd not in candidates:
                candidates.append(sd)
            if len(candidates) >= limit:
                break
    else:
        audit = audit_vault_roots(db, max_seed_examples=max(limit, 500))
        for item in audit.get("eligible_seeds") or []:
            rd = str(item.get("root_domain") or "").strip()
            if rd and rd not in candidates:
                candidates.append(rd)
            if len(candidates) >= limit:
                break

    if not candidates:
        console.print("[yellow]No eligible root candidates found to probe.[/yellow]")
        return

    results = asyncio.run(verify_root_candidates(candidates[:limit], concurrency=concurrency))
    live_200 = sum(1 for r in results if r.is_live_200)
    parked = sum(1 for r in results if r.is_parked)
    errors = sum(1 for r in results if r.error)

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "total_probed": len(results),
            "live_200_count": live_200,
            "parked_count": parked,
            "error_count": errors,
            "results": [r.to_dict() for r in results],
        }
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    console.print(Panel.fit(
        f"Probed: {len(results)} | Live 200 OK: [bold green]{live_200}[/bold green] | "
        f"Parked/Blocked: {parked} | Errors: {errors}"
        + (f"\nSaved: {out}" if out is not None else ""),
        title="Live Passive Root Verification",
    ))

    tbl = Table(title="Root Probe Sample (top 20)")
    tbl.add_column("Root Domain")
    tbl.add_column("HTTP", justify="right")
    tbl.add_column("Live 200")
    tbl.add_column("Canonical Root")
    tbl.add_column("Parked / Error")
    for r in results[:20]:
        tbl.add_row(
            r.root_domain,
            str(r.live_status or "-"),
            "YES" if r.is_live_200 else "NO",
            str(r.final_canonical_root or r.canonical_link_root or "-"),
            str(r.parked_reason or r.error or "-"),
        )
    console.print(tbl)


@app.command("prepare-dossier")
def cmd_prepare_dossier(
    seed_domain: str = typer.Option(..., "--seed-domain", help="Target seed domain (normalized without www/path)"),
    out_dir: Path = typer.Option(Path("data/h303_submission"), "--out-dir", help="Output directory for dossier.pdf and claims.json"),
    submission_id: str = typer.Option("SUB-000001", "--submission-id", help="Hackathon submission ID"),
    team: Optional[str] = typer.Option(None, "--team", help="Team name (defaults to H303_TEAM_NAME or Tim R303)"),
    contact: Optional[str] = typer.Option(None, "--contact", help="Team leader email (defaults to H303_CONTACT_EMAIL)"),
    category: str = typer.Option(settings.h303_scope, "--category", help="judol / penipuan / ilegal_lain / tidak_yakin"),
    evidence_json: Optional[Path] = typer.Option(None, "--evidence-json", help="Optional pre-collected evidence.json"),
    screenshots: bool = typer.Option(False, "--screenshots/--no-screenshots", help="Capture passive 1440x900 Playwright screenshots"),
    headed: Optional[bool] = typer.Option(
        None,
        "--headed/--headless",
        help="Show visible Chromium window during Playwright screenshot capture (defaults to H303_HEADLESS env)",
    ),
) -> None:
    """Collect passive public evidence and build 2-pass synchronized dossier.pdf + claims.json."""
    team_val, contact_val = _resolve_team_contact(team, contact)
    out_dir.mkdir(parents=True, exist_ok=True)
    if evidence_json is not None and evidence_json.is_file():
        bundle = _load_evidence_json(evidence_json)
    else:
        bundle = collect_passive_evidence(seed_domain, category_claim=category)

    netra_key = os.getenv("NETRA_API_KEY", "").strip() or settings.netra_api_key
    if netra_key:
        try:
            router = DeepSeekSkillRouter(api_key=netra_key)
            netra_res = router.analyze_cluster_and_triage(bundle)
            if netra_res.get("used_live_api"):
                console.print(f"[green]Netra DeepSeek skill verified active:[/green] {bundle.ai_used[0]}")
        except Exception as exc:
            console.print(f"[yellow]WARN:[/yellow] Netra AI call failed ({exc}); falling back to deterministic local extraction.")
    else:
        console.print(
            "[yellow]INFO:[/yellow] NETRA_API_KEY is unset; using deterministic local extraction. "
            "Reminder: NETRA_API_KEY is mandatory for final competition submissions."
        )

    if screenshots:
        shot_dir = out_dir / "screenshots"
        target_main = bundle.final_url or f"https://{bundle.seed_domain}/"
        eff_headless = (not headed) if headed is not None else None
        cap1, cap4 = capture_homepage_screenshots(
            target_main,
            shot_dir,
            filename_stem="before_live",
            label="BEFORE | Screenshot 01 | Halaman Utama (HTTP 200 OK)",
            headless=eff_headless,
        )
        cap1_dict = cap1.to_dict()
        bundle.screenshots.append(cap1_dict)
        bundle.before_evidence = {
            **cap1_dict,
            "http_status": cap1.http_status or bundle.http_status or 200,
            "note": "BEFORE live HTTP 200 OK evidence captured prior to v1 submission.",
        }
        if cap4 is not None:
            bundle.screenshots.append(cap4.to_dict())
        if bundle.link_alt_page:
            cap2 = capture_evidence_screenshot(
                bundle.link_alt_page,
                shot_dir,
                filename_stem="screenshot_02",
                label="Screenshot 02 | Link Alternatif",
                headless=eff_headless,
            )
            bundle.screenshots.append(cap2.to_dict())
        if bundle.deposit_page_url and not bundle.deposit_login_required and bundle.deposit_page_url != target_main:
            cap3 = capture_evidence_screenshot(
                bundle.deposit_page_url,
                shot_dir,
                filename_stem="screenshot_03",
                label="Screenshot 03 | Halaman Deposit",
                headless=eff_headless,
            )
            bundle.screenshots.append(cap3.to_dict())

    ev_path = _save_evidence_json(bundle, out_dir)
    res = build_dossier(bundle, out_dir, submission_id=submission_id, team=team_val, contact=contact_val)
    val = validate_submission(Path(res.claims_path), Path(res.pdf_path))

    console.print(Panel.fit(
        f"Seed: [bold]{bundle.seed_domain}[/bold] | Pages: {res.total_pages} | "
        f"Size: {res.pdf_size_bytes / 1024:.1f} KB | Score: {res.score.capped_total} (raw {res.score.raw_total})\n"
        f"2-Pass Sync Verified: {res.pypdf_verified} | Lampiran C Valid: {val.valid}\n"
        f"PDF: {res.pdf_path}\nClaims: {res.claims_path}\nEvidence: {ev_path}",
        title="Dossier Built",
    ))
    if not val.valid:
        for err in val.errors:
            console.print(f"[red]ERROR:[/red] {err}")
        raise typer.Exit(code=1)


@app.command("validate-submission")
def cmd_validate_submission(
    claims_json: Path = typer.Argument(..., help="Path to claims.json"),
    dossier_pdf: Optional[Path] = typer.Option(None, "--pdf", help="Path to dossier.pdf"),
) -> None:
    """Validate claims.json and optional dossier.pdf against Lampiran A, Lampiran C, and CISO PII rules."""
    report = validate_submission(claims_json, dossier_pdf)
    status_str = "[bold green]VALID[/bold green]" if report.valid else "[bold red]INVALID[/bold red]"
    score_str = f"{report.score.capped_total} (raw {report.score.raw_total})" if report.score else "-"
    console.print(f"Validation: {status_str} | Score: {score_str}")
    for warn in report.warnings:
        console.print(f"[yellow]WARN:[/yellow] {warn}")
    for err in report.errors:
        console.print(f"[red]ERROR:[/red] {err}")
    if not report.valid:
        raise typer.Exit(code=1)


@app.command("generate-abuse-kit")
def cmd_generate_abuse_kit(
    out_dir: Path = typer.Option(..., "--out-dir", help="Submission directory containing evidence.json (or target dir)"),
    seed_domain: str = typer.Option("", "--seed-domain", help="Seed domain if evidence.json does not exist yet"),
    v1_submitted: bool = typer.Option(False, "--v1-submitted/--no-v1-submitted", help="Set true ONLY after v1 baseline is submitted while target is live"),
    team: Optional[str] = typer.Option(None, "--team", help="Reporter team name"),
    contact: Optional[str] = typer.Option(None, "--contact", help="Reporter contact email"),
    open_portals: bool = typer.Option(
        False,
        "--open-portals/--no-open-portals",
        help="Open official abuse portal URLs in Orca Browser tabs (requires --v1-submitted)",
    ),
) -> None:
    """Generate multi-rail abuse takedown drafts with Submit-v1-First timing protection."""
    team_val, contact_val = _resolve_team_contact(team, contact)
    ev_path = out_dir / "evidence.json"
    if ev_path.is_file():
        bundle = _load_evidence_json(ev_path)
    elif seed_domain:
        bundle = collect_passive_evidence(seed_domain)
        out_dir.mkdir(parents=True, exist_ok=True)
        _save_evidence_json(bundle, out_dir)
    else:
        console.print("[red]ERROR:[/red] Provide either existing evidence.json in --out-dir or --seed-domain")
        raise typer.Exit(code=1)

    kit = generate_abuse_kit(
        bundle,
        out_dir,
        v1_submitted=v1_submitted,
        reporter_team=team_val,
        reporter_contact=contact_val,
    )
    console.print(Panel.fit(
        f"[bold yellow]{SUBMIT_V1_FIRST_ADVISORY}[/bold yellow]\n"
        f"Ready to dispatch immediately: {kit.ready_to_send_immediately}\n"
        f"Manifest: {kit.manifest_path}",
        title=f"Abuse Kit - {kit.seed_domain}",
    ))
    tbl = Table(title="Generated Multi-Rail Drafts")
    tbl.add_column("Rail")
    tbl.add_column("Target / Email / Portal")
    tbl.add_column("Draft Path")
    for c in kit.contacts:
        target_disp = c.contact_email or c.portal_url or c.provider_name
        tbl.add_row(c.rail, target_disp, kit.draft_files.get(c.rail, "-"))
    console.print(tbl)

    if open_portals:
        if not v1_submitted:
            console.print(
                "[yellow]WARN:[/yellow] Refusing --open-portals because --v1-submitted is False "
                "(Submit-v1-First timing rule)."
            )
        else:
            portal_urls: list[str] = []
            for c in kit.contacts:
                for raw_u in (c.portal_url or "").split("|"):
                    u = raw_u.strip()
                    if u.startswith("https://") and u not in portal_urls:
                        portal_urls.append(u)
            driver = OrcaBrowserDriver()
            for u in portal_urls:
                try:
                    driver.tab_create(u, focus=False)
                    console.print(f"[green]Opened Orca Browser tab:[/green] {u}")
                except (OrcaCLINotFoundError, OrcaBrowserError) as exc:
                    console.print(f"[yellow]WARN:[/yellow] Could not open {u} in Orca Browser: {exc}")
                    break


@app.command("attach-ticket")
def cmd_attach_ticket(
    out_dir: Path = typer.Option(..., "--out-dir", help="Submission directory containing evidence.json"),
    rail: str = typer.Option(..., "--rail", help="origin_hosting | registrar | cloudflare | ad_network | komdigi_trustpositif"),
    ref_id: str = typer.Option(..., "--ref-id", help="Real ticket or aduan reference ID (never fabricated)"),
    target: str = typer.Option("", "--target", help="Abuse desk / provider name"),
    submission_id: str = typer.Option("SUB-000001", "--submission-id", help="Submission ID"),
    team: Optional[str] = typer.Option(None, "--team", help="Team name"),
    contact: Optional[str] = typer.Option(None, "--contact", help="Team leader email"),
    screenshot: str = typer.Option("", "--screenshot", help="Optional confirmation screenshot path"),
    ack_summary: str = typer.Option("", "--ack-summary", help="Optional official abuse desk reply summary (ACT_ACK)"),
    apply_free_update: bool = typer.Option(True, "--apply-free-update/--ledger-only", help="Rebuild dossier via Free Update (max 5)"),
) -> None:
    """Attach a real abuse ticket/aduan ref_id and rebuild dossier via 5x Free Update workflow."""
    team_val, contact_val = _resolve_team_contact(team, contact)
    ev_path = out_dir / "evidence.json"
    if not ev_path.is_file():
        console.print(f"[red]ERROR:[/red] evidence.json not found in {out_dir}")
        raise typer.Exit(code=1)

    bundle = _load_evidence_json(ev_path)
    tracker = AbuseTracker(out_dir / "abuse_ledger.json")
    tracker.record_ticket(
        rail=rail,
        target=target or rail,
        ref_id=ref_id,
        confirmation_screenshot=screenshot,
    )
    if ack_summary:
        tracker.record_ack(ref_id, ack_summary)

    if apply_free_update:
        claims_path = out_dir / "claims.json"
        existing_codes: list[str] = []
        if claims_path.is_file():
            old_claims = json.loads(claims_path.read_text(encoding="utf-8"))
            existing_codes = [str(c.get("item_code") or "") for c in (old_claims.get("claims") or [])]
        res = tracker.apply_free_update(
            bundle,
            out_dir,
            submission_id=submission_id,
            team=team_val,
            contact=contact_val,
            existing_claims=existing_codes,
        )
        _save_evidence_json(bundle, out_dir)
        console.print(
            f"[green]Free Update #{tracker.data['free_updates_used']}/{tracker.data['max_free_updates']} applied:[/green] "
            f"score={res.score.capped_total}, pages={res.total_pages}, pdf={res.pdf_path}"
        )
    else:
        console.print(f"[green]Ticket {ref_id} saved to {tracker.ledger_path}[/green]")


@app.command("check-effect")
def cmd_check_effect(
    evidence_json: Path = typer.Argument(..., help="Path to evidence.json containing submit-time baseline"),
) -> None:
    """Passively compare live DNS/HTTP/TrustPositif status against stored baseline (ACT_NXDOMAIN / ACT_BLOCK)."""
    bundle = _load_evidence_json(evidence_json)
    baseline = bundle.baseline or BaselineSnapshot(domain=bundle.seed_domain)
    effect = check_takedown_effect(baseline)
    console.print(Panel.fit(
        f"Domain: {effect.domain}\n"
        f"Baseline DNS A: {effect.baseline_dns_a} -> Current DNS A: {effect.current_dns_a} (NXDOMAIN={effect.dns_nxdomain})\n"
        f"Baseline HTTP: {effect.baseline_http_status} -> Current HTTP: {effect.current_http_status} (5xx={effect.http_5xx_detected})\n"
        f"Block ID Detected: {effect.block_id_detected} ({effect.block_reason or '-'})\n"
        f"Recommended ACT_* Claims: {effect.recommended_act_claims or ['None yet']}",
        title="Passive Takedown Effect Check",
    ))


def _render_preflight_report(rep: PreflightReport) -> None:
    color = {"GO": "green", "CONDITIONAL_GO": "yellow", "NO_GO": "red"}.get(rep.go_no_go, "yellow")
    netra_disp = f"SET ({rep.netra_api_key_masked})" if rep.netra_api_key_set else "UNSET"
    db_disp = (
        f"OK ({rep.db_total_rows:,} rows | VERIFIED+BOUNTY_LOCKED_3X={rep.db_locked_3x_rows:,})"
        if rep.db_exists
        else "MISSING"
    )
    console.print(Panel.fit(
        f"Status: [bold {color}]{rep.go_no_go}[/bold {color}] | Checked: {rep.checked_at_wib}\n"
        f"Go Binaries: {rep.go_binaries_found}/{rep.go_binaries_total} | "
        f"Python Packages: {rep.python_packages_found}/{rep.python_packages_total} | "
        f"Optional Passive/OpSec Tools: {rep.optional_tools_found}/{rep.optional_tools_total}\n"
        f"NETRA_API_KEY: {netra_disp} | Netra Base URL: {rep.netra_base_url}\n"
        f"Team: {rep.team_name} ({rep.contact_email})\n"
        f"Vault DB ({rep.db_path}): {db_disp}\n"
        f"TrustPositif Cache: {'OK' if rep.trustpositif_exists else 'MISSING'}\n"
        f"OpSec Proxy: HTTP={rep.http_proxy_masked or 'DIRECT (use VPN/WARP)'} | "
        f"Playwright={rep.playwright_proxy_masked or 'DIRECT (use VPN/WARP)'} | "
        f"Metadata Scrub={'ON' if rep.metadata_scrubbing_enabled else 'OFF'} | "
        f"Exclude 33 Admin Traps={'ON' if rep.exclude_admin_traps_enabled else 'OFF'}",
        title="Hackathon 303 Pre-Flight Go/No-Go Checklist",
    ))

    go_tbl = Table(title="Go Binary Readiness (12 Tools)")
    go_tbl.add_column("Binary")
    go_tbl.add_column("Status")
    go_tbl.add_column("Resolved Path")
    for bname, bpath in rep.go_binaries.items():
        go_tbl.add_row(bname, "[green]OK[/green]" if bpath else "[red]MISSING[/red]", str(bpath or "-"))
    console.print(go_tbl)

    if rep.optional_tools:
        opt_tbl = Table(title="Optional Passive & OpSec Tools (urlscan / gitleaks / androguard)")
        opt_tbl.add_column("Tool")
        opt_tbl.add_column("Type")
        opt_tbl.add_column("Status")
        opt_tbl.add_column("Role")
        opt_tbl.add_column("Resolved Path")
        for tname, tinfo in rep.optional_tools.items():
            ok = bool(tinfo.get("installed"))
            opt_tbl.add_row(
                tname,
                str(tinfo.get("kind") or "-"),
                "[green]OK[/green]" if ok else "[yellow]OPTIONAL[/yellow]",
                str(tinfo.get("role") or "-"),
                str(tinfo.get("path") or "-"),
            )
        console.print(opt_tbl)

    for w in rep.warnings:
        console.print(f"[yellow]WARN:[/yellow] {w}")
    for adv in rep.opsec_advisories:
        console.print(f"[cyan]OPSEC ADVISORY:[/cyan] {adv}")
    for blk in rep.blockers:
        console.print(f"[red]BLOCKER:[/red] {blk}")


@app.command("preflight")
def cmd_preflight(
    db: Path = typer.Option(settings.db_path, "--db", help="Path to SQLite vault DB (read-only)"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Optional path to save preflight report JSON"),
) -> None:
    """Check all 12 Go binaries, Python packages, NETRA_API_KEY, team config, and Vault DB health."""
    rep = run_preflight_checks(db_path=db)
    _render_preflight_report(rep)
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        console.print(f"Saved preflight JSON: {json_out}")
    if rep.go_no_go == "NO_GO":
        raise typer.Exit(code=1)


@app.command("verify-vault")
def cmd_verify_vault(
    db: Path = typer.Option(settings.db_path, "--db", help="Path to SQLite vault DB (read-only)"),
    domains_file: Optional[Path] = typer.Option(None, "--domains-file", help="Optional .txt/.csv candidate list instead of DB"),
    limit: int = typer.Option(500, "--limit", help="Max unique locked eTLD+1 roots to verify (0 = all)"),
    batch_size: int = typer.Option(50, "--batch-size", help="Checkpoint batch size"),
    concurrency: int = typer.Option(40, "--concurrency", help="Async HTTP probe concurrency"),
    resume: bool = typer.Option(True, "--resume/--no-resume", help="Resume from existing checkpoint JSON"),
    require_bounty_locked: bool = typer.Option(True, "--bounty-locked/--all-verified", help="Strictly filter VERIFIED + BOUNTY_LOCKED_3X"),
    out: Path = typer.Option(DEFAULT_VERIFIED_VAULT_PATH, "--out", help="Output checkpoint JSON path"),
) -> None:
    """Stage 1+2: Strict resumable passive liveness, anti-parked & Protocol #3 raw-HTML sweep."""
    eff_limit = None if int(limit) <= 0 else int(limit)
    payload = run_vault_verification_pipeline(
        db_path=db,
        domains_file=domains_file,
        limit=eff_limit,
        batch_size=batch_size,
        concurrency=concurrency,
        resume=resume,
        out_path=out,
        require_bounty_locked=require_bounty_locked,
    )
    st = payload.get("stage1") or {}
    sm = payload.get("summary") or {}
    console.print(Panel.fit(
        f"Source: [bold]{st.get('source', '-')}[/bold]\n"
        f"Stage 1 Standalone eTLD+1 Roots: {st.get('standalone_root_count', 0):,} | "
        f"Selected: {st.get('selected_seed_count', 0):,} | "
        f"Gov/Edu Defacements Separated: {st.get('defacement_target_count', 0):,}\n"
        f"Probed Total: {sm.get('total_processed', 0):,} | "
        f"Live 200 OK: [bold green]{sm.get('live_200_count', 0):,}[/bold green] | "
        f"Protocol #3 Raw HTML Verified: [bold cyan]{sm.get('raw_html_protocol3_verified_count', 0):,}[/bold cyan]\n"
        f"Parked/Blocked: {sm.get('parked_or_blocked_count', 0):,} | "
        f"TrustPositif: {sm.get('trustpositif_blocked_count', 0):,} | "
        f"Dead/Error: {sm.get('dead_or_error_count', 0):,}\n"
        f"Saved: {out}",
        title="Full-Vault Strict Passive Verification",
    ))


@app.command("expand-clusters")
def cmd_expand_clusters(
    verified_json: Path = typer.Option(DEFAULT_VERIFIED_VAULT_PATH, "--verified-json", help="Input verified vault JSON"),
    out: Path = typer.Option(DEFAULT_EXPANDED_CLUSTERS_PATH, "--out", help="Output expanded cluster manifest JSON"),
    use_tlsx: bool = typer.Option(True, "--use-tlsx/--no-tlsx", help="Enrich live roots with passive tlsx port-443 SANs"),
    use_osint: bool = typer.Option(False, "--use-osint/--no-osint", help="Query optional passive crt.sh / urlscan.io"),
    concurrency: int = typer.Option(40, "--concurrency", help="tlsx concurrency"),
    require_bounty_locked: bool = typer.Option(True, "--bounty-locked/--all-verified", help="Require VERIFIED + BOUNTY_LOCKED_3X"),
) -> None:
    """Stage 3: Passive multi-class cluster expansion (tlsx, favicons, trackers, /link-alternatif)."""
    manifest = expand_clusters_passively(
        verified_json_path=verified_json,
        out_path=out,
        use_tlsx=use_tlsx,
        use_osint=use_osint,
        concurrency=concurrency,
        require_bounty_locked=require_bounty_locked,
    )
    sm = manifest.get("summary") or {}
    meta = manifest.get("pipeline_meta") or {}
    console.print(Panel.fit(
        f"Live Candidates Fed: {meta.get('live_candidates_fed', 0):,} | tlsx Enriched: {meta.get('tlsx_enriched', 0):,}\n"
        f"Total Clusters: {sm.get('total_clusters', 0):,} | "
        f"Multi-Class Valid (>=2): [bold green]{sm.get('multi_class_valid_clusters', 0):,}[/bold green] | "
        f"KLASTER_10 (>=10): {sm.get('klaster_10_clusters', 0):,}\n"
        f"Submission Eligible: {sm.get('submission_eligible_clusters', 0):,} | "
        f"Weak-Only Rejected: {sm.get('weak_only_groups_rejected', 0):,} | "
        f"Singletons: {sm.get('singleton_roots_count', 0):,}\n"
        f"Saved: {out}",
        title="Passive Multi-Class Cluster Expansion",
    ))

    clusters = list(manifest.get("clusters") or [])[:10]
    tbl = Table(title="Top Ranked Expanded Clusters")
    tbl.add_column("Rank", justify="right")
    tbl.add_column("Cluster ID")
    tbl.add_column("Primary seed_domain", no_wrap=True)
    tbl.add_column("Domains", justify="right")
    tbl.add_column("Strong Classes")
    tbl.add_column("Score", justify="right")
    tbl.add_column("Tier")
    for cl in clusters:
        tbl.add_row(
            str(cl.get("rank", "-")),
            str(cl.get("cluster_id", "-")),
            str(cl.get("seed_domain") or "-"),
            str(cl.get("domain_count", 0)),
            ", ".join(cl.get("strong_signal_classes") or []) or "-",
            str(cl.get("projected_score", 0)),
            str(cl.get("slot_tier", "-")),
        )
    console.print(tbl)


@app.command("autopilot")
def cmd_autopilot(
    mode: str = typer.Option("preflight", "--mode", help="preflight | lock-first | deepen | monitor-effects"),
    clusters_json: Path = typer.Option(DEFAULT_EXPANDED_CLUSTERS_PATH, "--clusters-json", help="Expanded cluster manifest JSON"),
    submissions_dir: Path = typer.Option(DEFAULT_SUBMISSIONS_DIR, "--submissions-dir", help="Output directory for prepared submission bundles"),
    state_file: Path = typer.Option(DEFAULT_AUTOPILOT_STATE_PATH, "--state-file", help="Autopilot stateful ledger JSON"),
    db: Path = typer.Option(settings.db_path, "--db", help="Vault DB path for preflight"),
    top: int = typer.Option(5, "--top", help="Top N ranked clusters for lock-first mode"),
    category: str = typer.Option(settings.h303_scope, "--category", help="judol | penipuan | ilegal_lain | tidak_yakin"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Simulate without live network/Netra calls"),
    screenshots: bool = typer.Option(True, "--screenshots/--no-screenshots", help="Capture Playwright screenshots"),
    headed: Optional[bool] = typer.Option(
        None,
        "--headed/--headless",
        help="Show visible Chromium window during Playwright screenshot capture (defaults to H303_HEADLESS env)",
    ),
    wait_cooldown: bool = typer.Option(True, "--wait-cooldown/--no-wait-cooldown", help="Wait 300s cooldown between submissions"),
    mark_v1_submitted: bool = typer.Option(False, "--mark-v1-submitted", help="Mark prepared v1 bundles as submitted"),
    enqueue: bool = typer.Option(True, "--enqueue/--no-enqueue", help="Automatically enqueue validated bundles into h303_outbox"),
    outbox: Optional[Path] = typer.Option(None, "--outbox", help="Optional outbox root directory (default: sibling h303_outbox)"),
    exclude_admin_traps: bool = typer.Option(
        True,
        "--exclude-admin-traps/--no-exclude-admin-traps",
        help="Exclude the 33 admin-broadcasted trap brands automatically (default True)",
    ),
    max_submissions: int = typer.Option(
        MAX_FULL_WEIGHT_SUBMISSIONS,
        "--max-submissions",
        help="Max v1 submissions (default 60 full-weight; >60 enables 0.5x overflow, 0 = unlimited)",
    ),
    continuous: bool = typer.Option(
        False,
        "--continuous",
        help="Run the 24-hour continuous quality-first orchestrator (alias for run-24h)",
    ),
) -> None:
    """24-Hour Solo 'Lock First, Deepen Later' Automation Engine."""
    if continuous:
        res = run_24h_orchestrator(
            expanded_clusters_path=clusters_json,
            submissions_dir=submissions_dir,
            outbox_root=outbox,
            state_path=state_file,
            category=category,
            screenshots=screenshots,
            headless=(not headed) if headed is not None else None,
            dry_run=dry_run,
            exclude_admin_traps=exclude_admin_traps,
            max_submissions=max_submissions,
        )
        console.print(Panel.fit(
            f"Mode: autopilot --continuous (run-24h) | Dry-Run: {res['dry_run']}\n"
            f"Stopped Reason: {res['stopped_reason']} | Clean Queue: {res.get('total_clean_candidates', '-')}\n"
            f"Excluded Admin Traps: {res.get('excluded_admin_traps_count', 0)}",
            title="Autopilot Continuous Summary",
        ))
        return

    m = mode.strip().lower()
    if m == "preflight":
        rep = run_preflight_checks(db_path=db)
        _render_preflight_report(rep)
        if rep.go_no_go == "NO_GO":
            raise typer.Exit(code=1)
        return

    if m == "lock-first":
        manifest_override: dict[str, Any] | None = None
        if not clusters_json.is_file():
            if not dry_run:
                console.print(
                    f"[red]ERROR:[/red] Expanded clusters JSON not found: {clusters_json}. "
                    "Run 'python -m r303 h303 expand-clusters' first."
                )
                raise typer.Exit(code=1)
            console.print(
                f"[yellow]WARN:[/yellow] Expanded clusters JSON not found ({clusters_json}); "
                "running dry-run with 0 clusters (run 'python -m r303 h303 expand-clusters' to populate)."
            )
            manifest_override = {"clusters": []}
        res = run_lock_first(
            clusters_json_path=clusters_json,
            clusters_manifest=manifest_override,
            submissions_dir=submissions_dir,
            state_path=state_file,
            top=top,
            category=category,
            screenshots=screenshots,
            headless=(not headed) if headed is not None else None,
            dry_run=dry_run,
            wait_cooldown=wait_cooldown,
            mark_v1_submitted=mark_v1_submitted,
            enqueue=enqueue,
            outbox_root=outbox,
            exclude_admin_traps=exclude_admin_traps,
            max_submissions=max_submissions,
        )
        for w in res.get("warnings") or []:
            console.print(f"[yellow]WARN:[/yellow] {w}")
        console.print(Panel.fit(
            f"Mode: lock-first | Dry-Run: {res['dry_run']}\n"
            f"Prepared: [bold green]{res['prepared_count']}[/bold green] | "
            f"Enqueued: [bold cyan]{res.get('enqueued_count', 0)}[/bold cyan] | "
            f"Skipped: {res['skipped_count']}\n"
            f"State: {res['state_path']}"
            + (f"\nOutbox: {res.get('outbox_root')}" if res.get("outbox_root") else ""),
            title="Autopilot Lock-First Complete",
        ))
        return

    if m == "deepen":
        res = run_deepen(
            state_path=state_file,
            dry_run=dry_run,
            enqueue=enqueue,
            outbox_root=outbox,
        )
        console.print(Panel.fit(
            f"Mode: deepen | Dry-Run: {res['dry_run']}\n"
            f"Updated: [bold green]{res['updated_count']}[/bold green] | "
            f"Enqueued: [bold cyan]{res.get('enqueued_count', 0)}[/bold cyan] | "
            f"Held: {res['held_count']}"
            + (f"\nOutbox: {res.get('outbox_root')}" if res.get("outbox_root") else ""),
            title="Autopilot Deepen Complete",
        ))
        for h in res.get("held") or []:
            console.print(f"[yellow]HELD ({h.get('submission_id')}):[/yellow] {h.get('reason')}")
        return

    if m == "monitor-effects":
        res = run_monitor_effects(state_path=state_file, dry_run=dry_run)
        tbl = Table(title="Passive Takedown Effect Monitor (T0 vs Live)")
        tbl.add_column("Submission ID")
        tbl.add_column("Domain", no_wrap=True)
        tbl.add_column("DNS NXDOMAIN")
        tbl.add_column("HTTP")
        tbl.add_column("Block ID")
        tbl.add_column("Recommended ACT_*")
        for c in res.get("checks") or []:
            tbl.add_row(
                str(c.get("submission_id", "-")),
                str(c.get("domain", "-")),
                "YES" if c.get("dns_nxdomain") else "NO",
                str(c.get("current_http_status") or "-"),
                "YES" if c.get("block_id_detected") else "NO",
                ", ".join(c.get("recommended_act_claims") or []) or "-",
            )
        console.print(tbl)
        return

    console.print(f"[red]ERROR:[/red] Unsupported autopilot mode {mode!r}; expected preflight|lock-first|deepen|monitor-effects")
    raise typer.Exit(code=1)


# --------------------------------------------------------------------------- Orca Browser Outbox Submitter Commands


@app.command("enqueue")
def cmd_enqueue(
    bundle_dir: Path = typer.Argument(..., help="Submission bundle directory containing claims.json and dossier.pdf"),
    outbox: Path = typer.Option(DEFAULT_OUTBOX_ROOT, "--outbox", help="Outbox queue root directory"),
    mode: str = typer.Option("v1", "--mode", help="Queue mode: v1 | update"),
) -> None:
    """Validate a report bundle against Lampiran C and enqueue it into data/h303_outbox/."""
    try:
        entry = enqueue_bundle(bundle_dir, outbox_root=outbox, mode=mode, require_valid=True)
    except OutboxError as exc:
        console.print(f"[red]ERROR:[/red] {exc}")
        raise typer.Exit(code=1)

    console.print(Panel.fit(
        f"Queue Item: [bold green]{entry['bucket']}/{entry['queue_name']}[/bold green]\n"
        f"Submission ID: {entry['submission_id']} | Seed: {entry['seed_domain']} | "
        f"Cluster: {entry['cluster_id'] or '-'} | Mode: {entry['mode']}\n"
        f"Path: {entry['path']}",
        title="Bundle Enqueued",
    ))


@app.command("queue-status")
def cmd_queue_status(
    outbox: Path = typer.Option(DEFAULT_OUTBOX_ROOT, "--outbox", help="Outbox queue root directory"),
) -> None:
    """Show ordered FIFO counts and items across pending/, updates/, submitted/, and failed/."""
    q = list_queue(outbox)
    console.print(Panel.fit(
        f"Outbox Root: [bold]{outbox}[/bold]\n"
        f"Pending (v1): [bold cyan]{len(q['pending'])}[/bold cyan] | "
        f"Updates (free): [bold yellow]{len(q['updates'])}[/bold yellow] | "
        f"Submitted: [bold green]{len(q['submitted'])}[/bold green] | "
        f"Failed: [bold red]{len(q['failed'])}[/bold red]",
        title="Hackathon 303 Outbox Queue Status",
    ))

    tbl = Table(title="Outbox Queue Items")
    tbl.add_column("Bucket")
    tbl.add_column("Queue Dir")
    tbl.add_column("Submission ID")
    tbl.add_column("seed_domain", no_wrap=True)
    tbl.add_column("Mode")
    tbl.add_column("Cluster ID")
    tbl.add_column("Enqueued / Info")
    for bucket in ("updates", "pending", "submitted", "failed"):
        for item in q[bucket]:
            info = item.get("enqueued_at") or "-"
            if bucket == "submitted" and isinstance(item.get("receipt"), dict):
                info = str(item["receipt"].get("portal_submission_id") or item["receipt"].get("timestamp_wib") or info)
            elif bucket == "failed" and isinstance(item.get("error"), dict):
                info = str(item["error"].get("error_code") or item["error"].get("error_message") or info)
            tbl.add_row(
                bucket,
                str(item.get("queue_name") or "-"),
                str(item.get("submission_id") or "-"),
                str(item.get("seed_domain") or "-"),
                str(item.get("mode") or "-"),
                str(item.get("cluster_id") or "-"),
                info,
            )
    console.print(tbl)


@app.command("orca-inspect")
def cmd_orca_inspect(
    page: Optional[str] = typer.Option(None, "--page", help="Optional Orca browserPageId (auto-reuses or opens portal tab if omitted)"),
    url: Optional[str] = typer.Option(None, "--url", help=f"Portal submit URL (defaults to {DEFAULT_PORTAL_SUBMIT_URL})"),
    profile: Path = typer.Option(DEFAULT_SUBMIT_PROFILE_PATH, "--profile", help="Output mapping profile JSON path"),
) -> None:
    """Inspect a live Orca Browser submit page and save field ref/label matchers to profile JSON."""
    driver = OrcaBrowserDriver()
    try:
        explicit_page = (page or "").strip()
        explicit_url = (url or "").strip()
        target_url = explicit_url or get_default_portal_submit_url()
        resolved_page, page_source = ensure_portal_page(
            driver,
            page_id=explicit_page,
            portal_url=target_url,
            profile_path=profile,
            open_if_missing=True,
            focus=True,
        )
        # Only navigate an explicit page when caller also passed --url explicitly
        nav_url = explicit_url if (explicit_page and explicit_url) else ""
        res = inspect_submit_form(driver, resolved_page, profile_path=profile, portal_url=nav_url)
    except (OrcaCLINotFoundError, OrcaBrowserError) as exc:
        console.print(f"[red]ERROR:[/red] {exc}")
        raise typer.Exit(code=1)

    if res.get("blocked"):
        blk = res.get("blocker") or {}
        console.print(Panel.fit(
            f"[bold yellow]HUMAN ACTION REQUIRED ({blk.get('blocker_type', 'BLOCKER')})[/bold yellow]\n"
            f"Reason: {blk.get('reason', '-')}\n"
            f"Action: {blk.get('action_required', '-')}",
            title="Orca Form Inspection Halted Safely",
        ))
        raise typer.Exit(code=2)

    fields = res.get("fields") or {}
    lock_line = (
        f"\nForm Status: [bold yellow]LOCKED/DISABLED ({', '.join(res.get('disabled_fields') or [])})[/bold yellow]"
        if res.get("form_locked")
        else "\nForm Status: [bold green]UNLOCKED[/bold green]"
    )
    console.print(Panel.fit(
        f"Page ID: [bold]{res['page_id']}[/bold] ({page_source}) | Interactive Elements: {res.get('elements_count', 0)}\n"
        f"Mapped Fields: [bold green]{len(fields)}[/bold green] | Profile: {res['profile_path']}"
        f"{lock_line}",
        title="Orca Submit Form Profile Saved",
    ))
    if res.get("unlock_note"):
        console.print(f"[yellow]NOTE:[/yellow] {res['unlock_note']}")
    tbl = Table(title="Detected Portal Field Matchers")
    tbl.add_column("Field")
    tbl.add_column("Ref")
    tbl.add_column("Action")
    tbl.add_column("Role")
    tbl.add_column("State")
    tbl.add_column("Label")
    for fname, cfg in fields.items():
        state_bits: list[str] = []
        if cfg.get("disabled"):
            state_bits.append("disabled")
        if cfg.get("checked") is not None:
            state_bits.append(f"checked={str(cfg['checked']).lower()}")
        if cfg.get("expanded") is not None:
            state_bits.append(f"expanded={str(cfg['expanded']).lower()}")
        tbl.add_row(
            fname,
            str(cfg.get("ref") or "-"),
            str(cfg.get("action") or "-"),
            str(cfg.get("role") or "-"),
            ", ".join(state_bits) or "enabled",
            str(cfg.get("label") or "-"),
        )
    console.print(tbl)


@app.command("orca-submit-next")
def cmd_orca_submit_next(
    page: Optional[str] = typer.Option(None, "--page", help="Optional Orca browserPageId (auto-reuses or opens portal tab if omitted)"),
    url: Optional[str] = typer.Option(None, "--url", help=f"Portal submit URL if opening a tab (defaults to {DEFAULT_PORTAL_SUBMIT_URL})"),
    outbox: Path = typer.Option(DEFAULT_OUTBOX_ROOT, "--outbox", help="Outbox queue root directory"),
    profile: Path = typer.Option(DEFAULT_SUBMIT_PROFILE_PATH, "--profile", help="Saved submit form profile JSON"),
    state_file: Path = typer.Option(DEFAULT_AUTOPILOT_STATE_PATH, "--state-file", help="Autopilot state JSON path"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Fill/validate and print planned trace without clicking Submit"),
    check_live: bool = typer.Option(True, "--check-live/--no-check-live", help="Run passive HTTP 200 OK liveness check on seed_domain"),
    interval: int = typer.Option(DEFAULT_COOLDOWN_SEC, "--interval", help="Cooldown seconds between submissions (new or update, default 310s)"),
    max_submissions: int = typer.Option(
        MAX_FULL_WEIGHT_SUBMISSIONS,
        "--max-submissions",
        help="Submission cap warning threshold (default 60 full-weight; >60 enables 0.5x overflow, 0 = unlimited)",
    ),
    allow_ignored: bool = typer.Option(
        False,
        "--allow-ignored",
        help="Allow submitting even if portal preview shows a Diabaikan warning box (default False)",
    ),
) -> None:
    """Validate and submit the next queued bundle via Orca Embedded Browser with hard safety guards."""
    driver = OrcaBrowserDriver()
    try:
        resolved_page, page_source = ensure_portal_page(
            driver,
            page_id=(page or "").strip(),
            portal_url=(url or "").strip() or get_default_portal_submit_url(),
            profile_path=profile,
            open_if_missing=True,
            focus=True,
        )
        console.print(f"Orca Browser tab resolved: [bold]{resolved_page}[/bold] ({page_source})")
        res = submit_next(
            resolved_page,
            outbox_root=outbox,
            profile_path=profile,
            state_path=state_file,
            driver=driver,
            dry_run=dry_run,
            check_live_http=check_live,
            cooldown_sec=interval,
            max_submissions=max_submissions,
            allow_ignored=allow_ignored,
        )
    except (OrcaCLINotFoundError, OrcaBrowserError) as exc:
        console.print(f"[red]ERROR:[/red] {exc}")
        raise typer.Exit(code=1)

    for w in res.get("warnings") or []:
        console.print(f"[yellow]WARN:[/yellow] {w}")

    status = str(res.get("status") or "")
    if status == "human_action_required":
        blk = res.get("blocker") or {}
        console.print(Panel.fit(
            f"[bold yellow]HUMAN ACTION REQUIRED ({blk.get('blocker_type', 'BLOCKER')})[/bold yellow]\n"
            f"Reason: {blk.get('reason', '-')}\n"
            f"Action: {blk.get('action_required', '-')}",
            title="Submission Halted Safely (Zero Bypass)",
        ))
        raise typer.Exit(code=2)

    if status == "form_locked":
        console.print(Panel.fit(
            f"[bold yellow]PORTAL FORM LOCKED[/bold yellow]\n"
            f"Page ID: {res.get('page_id', '-')}\n"
            f"Reason: {res.get('reason', '-')}",
            title="Submission Held Until Window Opens",
        ))
        raise typer.Exit(code=2)

    if status == "preview_has_ignored_items":
        ign = res.get("ignored_warning") or {}
        console.print(Panel.fit(
            f"[bold yellow]PREVIEW FLAGGED 'DIABAIKAN' ITEMS (SUBMISSION HALTED)[/bold yellow]\n"
            f"Seed: {res.get('seed_domain', '-')} | Mode: {res.get('mode', '-')}\n"
            f"Details: {ign.get('summary') or res.get('reason', '-')}\n"
            "Fix claims.json/dossier.pdf first, or re-run with --allow-ignored only if intentional.",
            title="Score-Loss Guard Triggered",
        ))
        raise typer.Exit(code=2)

    console.print(Panel.fit(
        f"Status: [bold]{status}[/bold] | Mode: {res.get('mode', '-')} | Dry-Run: {res.get('dry_run')}\n"
        f"Submission ID: {res.get('submission_id', '-')} | Seed: {res.get('seed_domain', '-')}\n"
        + (f"Remaining Cooldown: {res.get('remaining_sec')}s\n" if "remaining_sec" in res else "")
        + (f"Receipt: {res.get('receipt_path')}\n" if res.get("receipt_path") else "")
        + (f"Reason: {res.get('reason') or res.get('error') or '-'}" if not res.get("ok") else ""),
        title="Orca Submit Next",
    ))
    if not res.get("ok") and status not in ("cooldown_wait", "queue_empty"):
        raise typer.Exit(code=1)


@app.command("orca-daemon")
def cmd_orca_daemon(
    page: Optional[str] = typer.Option(None, "--page", help="Optional Orca browserPageId (auto-reuses or opens portal tab if omitted)"),
    url: Optional[str] = typer.Option(None, "--url", help=f"Portal submit URL if opening a tab (defaults to {DEFAULT_PORTAL_SUBMIT_URL})"),
    outbox: Path = typer.Option(DEFAULT_OUTBOX_ROOT, "--outbox", help="Outbox queue root directory"),
    profile: Path = typer.Option(DEFAULT_SUBMIT_PROFILE_PATH, "--profile", help="Saved submit form profile JSON"),
    state_file: Path = typer.Option(DEFAULT_AUTOPILOT_STATE_PATH, "--state-file", help="Autopilot state JSON path"),
    interval: int = typer.Option(DEFAULT_COOLDOWN_SEC, "--interval", help="Cooldown seconds between submissions (new or update, default 310s)"),
    poll_sec: float = typer.Option(20.0, "--poll-sec", help="Seconds to sleep between retries on empty queue or transient portal errors (default 20s)"),
    max_submissions: int = typer.Option(
        MAX_FULL_WEIGHT_SUBMISSIONS,
        "--max-submissions",
        help="Max v1 submissions before daemon stops cleanly (default 60 full-weight; >60 enables 0.5x overflow, 0 = unlimited)",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Run dry-run preview without clicking Submit"),
    check_live: bool = typer.Option(True, "--check-live/--no-check-live", help="Run passive HTTP 200 OK liveness check on seed_domain"),
    allow_ignored: bool = typer.Option(
        False,
        "--allow-ignored",
        help="Allow submitting even if portal preview shows a Diabaikan warning box (default False)",
    ),
    max_cycles: int = typer.Option(0, "--max-cycles", help="Optional cycle limit (0 = run until Ctrl+C or cap)"),
) -> None:
    """Sequential Orca Browser watcher daemon: submits 1 validated bundle per cooldown window."""
    def _log_cycle(cycle: int, res: dict[str, Any]) -> None:
        st = res.get("status")
        seed = res.get("seed_domain") or "-"
        sub_id = res.get("submission_id") or "-"
        extra = f"wait={res.get('remaining_sec')}s" if st == "cooldown_wait" else str(res.get("reason") or res.get("receipt_path") or "")
        console.print(f"[cycle {cycle}] status={st} mode={res.get('mode', '-')} sub={sub_id} seed={seed} {extra}".strip())

    driver = OrcaBrowserDriver()
    try:
        resolved_page, page_source = ensure_portal_page(
            driver,
            page_id=(page or "").strip(),
            portal_url=(url or "").strip() or get_default_portal_submit_url(),
            profile_path=profile,
            open_if_missing=True,
            focus=True,
        )
        console.print(f"Orca Browser tab resolved: [bold]{resolved_page}[/bold] ({page_source})")
        summary = run_daemon(
            resolved_page,
            outbox_root=outbox,
            profile_path=profile,
            state_path=state_file,
            driver=driver,
            interval_sec=interval,
            poll_sec=poll_sec,
            max_submissions=max_submissions,
            dry_run=dry_run,
            check_live_http=check_live,
            allow_ignored=allow_ignored,
            max_cycles=max_cycles,
            on_cycle=_log_cycle,
        )
    except (OrcaCLINotFoundError, OrcaBrowserError) as exc:
        console.print(f"[red]ERROR:[/red] {exc}")
        raise typer.Exit(code=1)

    console.print(Panel.fit(
        f"Stopped Reason: [bold]{summary['stopped_reason']}[/bold]\n"
        f"Cycles: {summary['cycles_run']} | v1 Submitted: [bold green]{summary['submitted_v1']}[/bold green] | "
        f"Updates Submitted: [bold cyan]{summary['submitted_updates']}[/bold cyan]",
        title="Orca Queue Daemon Summary",
    ))
    if not summary.get("ok"):
        raise typer.Exit(code=2)


# --------------------------------------------------------------------------- OpSec Guard & Evidence Backup Shortcuts


def _load_h303_script(script_stem: str) -> Any:
    """Dynamically load a script module from repo scripts/ regardless of current working directory."""
    repo_root = Path(__file__).resolve().parents[2]
    script_path = repo_root / "scripts" / f"{script_stem}.py"
    if not script_path.is_file():
        raise FileNotFoundError(f"Required script not found: {script_path}")
    mod_name = f"_r303_script_{script_stem}"
    spec = importlib.util.spec_from_file_location(mod_name, str(script_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to create import spec for {script_path}")
    module = importlib.util.module_from_spec(spec)
    import sys as _sys

    _sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


@app.command("security-check")
def cmd_security_check(
    staged: bool = typer.Option(False, "--staged", help="Scan staged Git files and enforce pre-commit OpSec guards"),
    repo: bool = typer.Option(False, "--repo", help="Audit .env hygiene, tracked source files, and default h303 bundles"),
    scan_bundles: Optional[list[Path]] = typer.Option(
        None,
        "--scan-bundles",
        help="Bundle directories to scan (PDF text layers, claims.json, PII, secrets, em-dash)",
    ),
    repo_root: Optional[Path] = typer.Option(None, "--repo-root", help="Optional repository root path override"),
    no_gitleaks: bool = typer.Option(False, "--no-gitleaks", help="Skip gitleaks binary and run built-in regex scanner only"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Optional path to save JSON report"),
) -> None:
    """Run defensive OpSec, secret, PII/NIK, and em-dash security check across repo and bundles."""
    mod = _load_h303_script("h303_security_check")
    kwargs: dict[str, Any] = {
        "staged": staged,
        "repo": repo,
        "scan_bundles": list(scan_bundles or []),
        "use_gitleaks": not no_gitleaks,
    }
    if repo_root is not None:
        kwargs["repo_root"] = repo_root
    report = mod.run_security_check(**kwargs)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    status_disp = "[bold green]PASS[/bold green]" if report.passed else "[bold red]FAIL[/bold red]"
    gl_disp = f"ACTIVE ({report.gitleaks_path})" if report.gitleaks_available else "UNAVAILABLE (regex fallback)"
    ec = report.env_checks or {}
    env_line = ""
    if ec:
        env_line = (
            f"\n.env Hygiene: exists={ec.get('env_exists')} | gitignored={ec.get('env_gitignored')} | "
            f"tracked={ec.get('env_tracked')} | acl_ok={ec.get('acl_ok')}"
        )
    console.print(Panel.fit(
        f"Result: {status_disp} | Mode: {report.mode} | Files Scanned: {report.files_scanned}\n"
        f"gitleaks: {gl_disp} | Violations: {len(report.violations)}"
        f"{env_line}",
        title="Hackathon 303 OpSec & Secret/PII Security Check",
    ))

    for w in report.warnings:
        console.print(f"[yellow]WARN:[/yellow] {w}")
    for v in report.violations:
        loc = f"{v.file}:{v.line}" if v.line is not None else v.file
        console.print(f"[red]VIOLATION [{v.rule}]:[/red] {loc} -> {v.detail}")

    if not report.passed:
        raise typer.Exit(code=1)


@app.command("backup-evidence")
def cmd_backup_evidence(
    data_dir: Path = typer.Option(settings.data_dir, "--data-dir", help="R303 data directory containing h303 artifacts"),
    out_dir: Optional[Path] = typer.Option(None, "--out-dir", help="Backup output directory (default: <data-dir>/backups)"),
    timestamp: Optional[str] = typer.Option(None, "--timestamp", help="Optional YYYYMMDD_HHMMSS timestamp override"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Optional path to save backup summary JSON"),
) -> None:
    """Create a tamper-evident evidence ZIP backup + SHA-256 manifest (excludes .env, keys, r303.db)."""
    mod = _load_h303_script("h303_backup_evidence")
    res = mod.create_evidence_backup(
        data_dir=data_dir,
        backup_dir=out_dir,
        timestamp=timestamp,
    )
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(res.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    console.print(Panel.fit(
        f"Archive: [bold green]{res.archive_path}[/bold green] ({res.archive_size_bytes / 1024:.1f} KB)\n"
        f"Manifest: {res.manifest_path}\n"
        f"SHA-256: {res.archive_sha256}\n"
        f"Archived Files: {res.files_archived} | Excluded Sensitive/DB Files: {res.files_excluded}",
        title="Hackathon 303 Tamper-Evident Evidence Backup",
    ))


# --------------------------------------------------------------------------- Post-Takedown Report, 33-Brand Trap Audit & 24h Orchestrator


@app.command("post-takedown-report")
def cmd_post_takedown_report(
    bundle: Path = typer.Option(..., "--bundle", help="Submission bundle directory containing evidence.json & claims.json"),
    v1_submitted: bool = typer.Option(
        False,
        "--v1-submitted/--no-v1-submitted",
        help="REQUIRED: confirm v1 dossier was already submitted while target was HTTP 200 OK (Submit-v1-First rule)",
    ),
    rail: str = typer.Option("komdigi_trustpositif", "--rail", help="origin_hosting | registrar | cloudflare | ad_network | komdigi_trustpositif"),
    ref_id: str = typer.Option("", "--ref-id", help="Real abuse ticket or Komdigi aduan reference ID (never fabricated)"),
    target: str = typer.Option("", "--target", help="Abuse desk / provider name"),
    ack_summary: str = typer.Option("", "--ack-summary", help="Optional official abuse desk reply summary (ACT_ACK)"),
    after_screenshot: Optional[Path] = typer.Option(None, "--after-screenshot", help="Path to AFTER takedown verification screenshot"),
    after_http_status: Optional[int] = typer.Option(None, "--after-http-status", help="Observed post-takedown HTTP status"),
    after_note: str = typer.Option("", "--after-note", help="Short factual post-takedown note"),
    capture_live_after: bool = typer.Option(False, "--capture-live-after/--no-capture-live-after", help="Capture live Playwright AFTER screenshot"),
    check_live_effect: bool = typer.Option(False, "--check-live-effect/--no-check-live-effect", help="Run passive DNS/HTTP/TrustPositif post-takedown check"),
    enqueue: bool = typer.Option(True, "--enqueue/--no-enqueue", help="Enqueue v2 update to outbox/updates/ ONLY when score improves"),
    force_enqueue: bool = typer.Option(False, "--force-enqueue", help="Enqueue valid update even if capped score is unchanged"),
    outbox: Path = typer.Option(DEFAULT_OUTBOX_ROOT, "--outbox", help="Outbox root directory"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Offline mode: skip live HTTP/Playwright probes"),
) -> None:
    """Build v2 Before-vs-After post-takedown report (strictly gated by --v1-submitted) and enqueue if score improves."""
    try:
        res = build_post_takedown_report(
            bundle,
            v1_submitted=v1_submitted,
            rail=rail,
            ref_id=ref_id,
            target=target,
            ack_summary=ack_summary,
            after_screenshot=after_screenshot,
            after_http_status=after_http_status,
            after_note=after_note,
            capture_live_after=capture_live_after,
            check_live_effect=check_live_effect,
            enqueue=enqueue,
            force_enqueue=force_enqueue,
            outbox_root=outbox,
            dry_run=dry_run,
        )
    except (ValueError, FileNotFoundError) as exc:
        console.print(f"[red]ERROR:[/red] {exc}")
        raise typer.Exit(code=1)

    console.print(Panel.fit(
        f"Seed: [bold]{res['seed_domain']}[/bold] | Submission ID: {res['submission_id']}\n"
        f"Free Update: #{res['free_updates_used']}/{res['max_free_updates']} | "
        f"Score: {res['previous_score_capped']} -> [bold green]{res['new_score_capped']}[/bold green] "
        f"(Improved={res['score_improved']})\n"
        f"Added ACT_* Claims: {', '.join(res['added_act_claims']) or '-'}\n"
        f"Lampiran C Valid: {res['valid']} | Enqueued Update: {res['enqueued']} ({res['enqueue_reason']})\n"
        f"PDF: {res['pdf_path']} ({res['total_pages']} pages)",
        title="Post-Takedown Before vs After Report",
    ))
    if not res["valid"]:
        for err in res.get("validation_errors") or []:
            console.print(f"[red]ERROR:[/red] {err}")
        raise typer.Exit(code=1)


@app.command("audit-admin-traps")
def cmd_audit_admin_traps(
    priority_json: Path = typer.Option(DEFAULT_PRIORITY_TARGETS_PATH, "--priority-json", help="Priority targets JSON path"),
    clusters_json: Path = typer.Option(DEFAULT_EXPANDED_CLUSTERS_PATH, "--clusters-json", help="Expanded clusters JSON path"),
    db: Path = typer.Option(settings.db_path, "--db", help="Vault SQLite DB path (read-only)"),
    audit_out: Path = typer.Option(DEFAULT_TRAP_AUDIT_PATH, "--audit-out", help="Output audit JSON path"),
    blocklist_out: Path = typer.Option(DEFAULT_TRAP_BLOCKLIST_PATH, "--blocklist-out", help="Output blocklist JSON path"),
) -> None:
    """Offline audit of the 33 admin-broadcasted judol trap brands against Top-60, expanded clusters, and Vault DB."""
    res = audit_admin_brand_traps(
        priority_targets_path=priority_json,
        expanded_clusters_path=clusters_json,
        db_path=db,
        audit_out_path=audit_out,
        blocklist_out_path=blocklist_out,
        write_outputs=True,
    )
    sm = res["audit"]["summary"]
    console.print(Panel.fit(
        f"Admin Trap Brands Audited: 33\n"
        f"Top-60 Priority Collisions: [bold {'green' if sm['priority_top60_collisions'] == 0 else 'red'}]{sm['priority_top60_collisions']}[/bold {'green' if sm['priority_top60_collisions'] == 0 else 'red'}] "
        f"(Slots #1-#4: {sm['priority_top4_collisions']})\n"
        f"Expanded Clusters Collisions: {sm['expanded_clusters_collisions']}\n"
        f"Vault DB Matches: {sm['vault_matching_rows']:,} rows across {sm['vault_matching_distinct_roots']:,} distinct roots "
        f"({sm['vault_brands_matched']}/33 brands)\n"
        f"Audit JSON: {res['audit_path']}\nBlocklist JSON: {res['blocklist_path']}",
        title="33-Brand Admin Collision Trap Audit",
    ))


@app.command("run-24h")
def cmd_run_24h(
    priority_json: Path = typer.Option(DEFAULT_PRIORITY_TARGETS_PATH, "--priority-json", help="Quality-first Top-60 priority targets JSON"),
    clusters_json: Path = typer.Option(DEFAULT_EXPANDED_CLUSTERS_PATH, "--clusters-json", help="Expanded clusters overflow JSON"),
    submissions_dir: Path = typer.Option(DEFAULT_SUBMISSIONS_DIR, "--submissions-dir", help="Prepared submission bundles directory"),
    outbox: Path = typer.Option(DEFAULT_OUTBOX_ROOT, "--outbox", help="Outbox queue root directory"),
    state_file: Path = typer.Option(DEFAULT_AUTOPILOT_STATE_PATH, "--state-file", help="Autopilot stateful ledger JSON"),
    profile: Path = typer.Option(DEFAULT_SUBMIT_PROFILE_PATH, "--profile", help="Orca portal submit form profile JSON"),
    page: Optional[str] = typer.Option(None, "--page", help="Optional Orca browserPageId"),
    url: Optional[str] = typer.Option(None, "--url", help=f"Portal submit URL (defaults to {DEFAULT_PORTAL_SUBMIT_URL})"),
    max_hours: float = typer.Option(24.0, "--max-hours", help="Max runtime hours (default 24)"),
    interval: int = typer.Option(DEFAULT_COOLDOWN_SEC, "--interval", help="Cooldown seconds between submissions (default 310s)"),
    rpm: float = typer.Option(DEEPSEEK_SKILL_RPM_CAP, "--rpm", help="DeepSeek Netra RPM cap (clamped <= 28)"),
    quality_first: bool = typer.Option(True, "--quality-first/--no-quality-first", help="Order Slots #1-#4 -> #5-#60 -> overflow"),
    exclude_admin_traps: bool = typer.Option(
        True,
        "--exclude-admin-traps/--no-exclude-admin-traps",
        help="Skip all 33 admin-broadcasted trap brands automatically (default True)",
    ),
    post_v1_abuse: bool = typer.Option(
        True,
        "--post-v1-abuse/--no-post-v1-abuse",
        help="Generate legal multi-rail abuse kit drafts automatically ONLY after v1_submitted=True",
    ),
    max_submissions: int = typer.Option(
        MAX_FULL_WEIGHT_SUBMISSIONS,
        "--max-submissions",
        help="Max v1 submissions (default 60 full-weight; >60 enables 0.5x overflow, 0 = unlimited)",
    ),
    category: str = typer.Option(settings.h303_scope, "--category", help="Target category claim (default judol)"),
    screenshots: bool = typer.Option(True, "--screenshots/--no-screenshots", help="Capture BEFORE Playwright screenshots"),
    headed: Optional[bool] = typer.Option(None, "--headed/--headless", help="Playwright visible window toggle"),
    allow_ignored: bool = typer.Option(False, "--allow-ignored", help="Allow submit even if portal preview flags Diabaikan"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan queue and validate sample offline without network or portal writes"),
    max_cycles: int = typer.Option(0, "--max-cycles", help="Optional cycle limit (0 = run until max-hours or cap)"),
) -> None:
    """24-Hour Nonstop Quality-First Orchestrator: Passive OSINT + DeepSeek 28 RPM + Orca Submitter + Post-v1 Abuse."""
    def _log_evt(evt: dict[str, Any]) -> None:
        sr = evt.get("submit_result") or {}
        console.print(
            f"[cycle {evt.get('cycle')}] status={sr.get('status')} mode={sr.get('mode', '-')} "
            f"seed={sr.get('seed_domain', '-')} sub={sr.get('submission_id', '-')}"
        )

    try:
        res = run_24h_orchestrator(
            priority_targets_path=priority_json,
            expanded_clusters_path=clusters_json,
            submissions_dir=submissions_dir,
            outbox_root=outbox,
            state_path=state_file,
            profile_path=profile,
            page_id=(page or "").strip(),
            portal_url=(url or "").strip(),
            max_hours=max_hours,
            interval_sec=interval,
            rpm_limit=rpm,
            quality_first=quality_first,
            exclude_admin_traps=exclude_admin_traps,
            post_v1_abuse=post_v1_abuse,
            max_submissions=max_submissions,
            category=category,
            screenshots=screenshots,
            headless=(not headed) if headed is not None else None,
            allow_ignored=allow_ignored,
            dry_run=dry_run,
            max_cycles=max_cycles,
            on_event=_log_evt,
        )
    except (OrcaCLINotFoundError, OrcaBrowserError, ValueError) as exc:
        console.print(f"[red]ERROR:[/red] {exc}")
        raise typer.Exit(code=1)

    tc = res.get("tier_counts") or {}
    if res.get("dry_run"):
        sv = res.get("sample_dry_run_validation") or {}
        max_subs_disp = "UNLIMITED (0)" if int(res.get("max_submissions") or 0) == 0 else str(res.get("max_submissions"))
        console.print(Panel.fit(
            f"Mode: [bold cyan]run-24h DRY-RUN[/bold cyan] | Stopped: {res['stopped_reason']}\n"
            f"Max Hours: {res['max_hours']}h | Cooldown: {res['interval_sec']}s | DeepSeek RPM Cap: {res['rpm_limit']}\n"
            f"Max Submissions: {max_subs_disp} | Submit-v1-First: ENFORCED\n"
            f"Quality-First Queue: Top-4={tc.get('top_4_full_weight', 0)} | Slots #5-#60={tc.get('slots_5_to_60_half_weight', 0)} | "
            f"Overflow={tc.get('vault_overflow', 0)} | Total Clean={res.get('total_clean_candidates', 0)}\n"
            f"Excluded 33-Brand Admin Traps: {res.get('excluded_admin_traps_count', 0)}\n"
            f"Sample Bundle Dry-Run: seed={sv.get('seed_domain', '-')} | valid={sv.get('lampiran_c_valid')} | "
            f"3-Trap Self-Audit={sv.get('self_audit_passed')} | enqueued={sv.get('enqueued')}",
            title="Hackathon 303 24-Hour Orchestrator Plan (Dry-Run)",
        ))
        tbl = Table(title="First 10 Quality-First Planned Targets")
        tbl.add_column("Slot", justify="right")
        tbl.add_column("Tier")
        tbl.add_column("Cluster ID")
        tbl.add_column("seed_domain", no_wrap=True)
        tbl.add_column("Proj. Score", justify="right")
        for item in res.get("preview_top_10") or []:
            tbl.add_row(
                str(item.get("slot")),
                str(item.get("slot_tier")),
                str(item.get("cluster_id")),
                str(item.get("seed_domain")),
                str(item.get("projected_score")),
            )
        console.print(tbl)
        return

    console.print(Panel.fit(
        f"Stopped Reason: [bold]{res['stopped_reason']}[/bold] | Cycles: {res.get('cycles_run', 0)}\n"
        f"Prepared: {res.get('prepared_total', 0)} | v1 Submitted: [bold green]{res.get('submitted_v1', 0)}[/bold green] | "
        f"Updates Submitted: [bold cyan]{res.get('submitted_updates', 0)}[/bold cyan] | "
        f"Post-v1 Abuse Kits: {res.get('post_v1_kits_generated', 0)}",
        title="Hackathon 303 24-Hour Orchestrator Summary",
    ))
    if not res.get("ok"):
        raise typer.Exit(code=2)


@app.command("chat")
def cmd_chat(
    prompt: Optional[str] = typer.Option(
        None,
        "--prompt",
        "-p",
        help="Single-turn message to send to DeepSeek via Netra (omit for interactive multi-turn REPL)",
    ),
    with_context: bool = typer.Option(
        True,
        "--with-context/--no-context",
        help="Include Hackathon 303 CONTEXT.md passive OSINT and claims.json schema as system context",
    ),
    temperature: float = typer.Option(
        DEFAULT_CHAT_TEMPERATURE,
        "--temperature",
        help="Sampling temperature (0.0 to 2.0)",
    ),
    max_tokens: int = typer.Option(
        DEFAULT_CHAT_MAX_TOKENS,
        "--max-tokens",
        help="Maximum completion tokens (1 to 8192)",
    ),
) -> None:
    """Interactive or single-turn chat with DeepSeek v4.1 Flash Uncensored via Netra."""
    if not (0.0 <= temperature <= 2.0):
        console.print("[red]ERROR:[/red] --temperature must be between 0.0 and 2.0")
        raise typer.Exit(code=1)
    if not (1 <= max_tokens <= 8192):
        console.print("[red]ERROR:[/red] --max-tokens must be between 1 and 8192")
        raise typer.Exit(code=1)

    client = NetraClient(timeout_sec=60.0)
    env_key = os.getenv("NETRA_API_KEY", "").strip()

    def _safe_err(exc: Exception) -> str:
        msg = str(exc)
        if env_key and env_key in msg:
            msg = msg.replace(env_key, "[REDACTED]")
        return msg

    if prompt is not None:
        clean_prompt = prompt.strip()
        if not clean_prompt:
            console.print("[red]ERROR:[/red] --prompt must not be empty")
            raise typer.Exit(code=1)
        try:
            res = client.chat_messages(
                [{"role": "user", "content": clean_prompt}],
                with_context=with_context,
                temperature=temperature,
                max_tokens=max_tokens,
            )
        except Exception as exc:
            console.print(f"[red]ERROR:[/red] Netra chat request failed: {_safe_err(exc)}")
            raise typer.Exit(code=1)

        if not res.get("ok"):
            console.print(f"[yellow]WARN:[/yellow] {res.get('reply') or 'NETRA_API_KEY is not configured.'}")
            raise typer.Exit(code=1)

        typer.echo(str(res.get("reply") or ""))
        return

    key_status = "[bold green]SET[/bold green]" if client.is_configured else "[bold red]UNSET[/bold red]"
    ctx_status = "Hackathon 303 CONTEXT.md (ON)" if with_context else "General Assistant (OFF)"
    console.print(Panel.fit(
        f"Model: [bold]{NETRA_MODEL}[/bold]\n"
        f"Endpoint: {client.chat_completions_url}\n"
        f"NETRA_API_KEY: {key_status} | Context: {ctx_status} | Temp: {temperature} | Max Tokens: {max_tokens}\n"
        "Commands: type '/clear' to reset history, 'exit' or 'quit' to leave.",
        title="Hackathon 303 DeepSeek Netra Chat",
    ))

    history: list[dict[str, str]] = []
    while True:
        try:
            user_text = input("You> ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Session ended.[/dim]")
            break

        if not user_text:
            continue
        low = user_text.lower()
        if low in {"exit", "quit", "/exit", "/quit"}:
            console.print("[dim]Session ended.[/dim]")
            break
        if low == "/clear":
            history.clear()
            console.print("[cyan]Conversation history cleared.[/cyan]")
            continue

        history.append({"role": "user", "content": user_text})
        try:
            res = client.chat_messages(
                history,
                with_context=with_context,
                temperature=temperature,
                max_tokens=max_tokens,
            )
        except Exception as exc:
            history.pop()
            console.print(f"[red]ERROR:[/red] Netra chat request failed: {_safe_err(exc)}")
            continue

        reply = str(res.get("reply") or "")
        if not res.get("ok"):
            history.pop()
            console.print(f"[yellow]WARN:[/yellow] {reply or 'NETRA_API_KEY is not configured.'}")
            continue

        history.append({"role": "assistant", "content": reply})
        console.print("\n[bold green]DeepSeek>[/bold green]")
        typer.echo(reply)
        usage = res.get("usage") or {}
        total_tok = int(usage.get("total_tokens") or 0)
        if total_tok > 0:
            console.print(
                f"[dim][tokens: prompt={int(usage.get('prompt_tokens') or 0)} "
                f"completion={int(usage.get('completion_tokens') or 0)} total={total_tok}][/dim]\n"
            )
        else:
            console.print("")


if __name__ == "__main__":
    app()
