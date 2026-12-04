"""Standalone Typer sub-app for Hackathon 303 passive dossier building & multi-rail abuse kit."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from r303.config import ensure_windows_utf8_and_proactor
from r303.hackathon303.abuse_kit import (
    SUBMIT_V1_FIRST_ADVISORY,
    AbuseTracker,
    check_takedown_effect,
    generate_abuse_kit,
)
from r303.hackathon303.dossier_builder import (
    build_dossier,
    capture_evidence_screenshot,
    validate_submission,
)
from r303.hackathon303.evidence_collector import (
    BaselineSnapshot,
    EvidenceBundle,
    collect_passive_evidence,
)

ensure_windows_utf8_and_proactor()

app = typer.Typer(
    help="Hackathon 303 - Passive Evidence Extractor, 2-Pass Dossier Builder & Multi-Rail Abuse Kit",
    no_args_is_help=True,
)
console = Console(legacy_windows=False)


def _save_evidence_json(bundle: EvidenceBundle, out_dir: Path) -> Path:
    ev_path = out_dir / "evidence.json"
    ev_path.write_text(json.dumps(bundle.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return ev_path


def _load_evidence_json(path: Path) -> EvidenceBundle:
    return EvidenceBundle.from_dict(json.loads(path.read_text(encoding="utf-8")))


@app.command("prepare-dossier")
def cmd_prepare_dossier(
    seed_domain: str = typer.Option(..., "--seed-domain", help="Target seed domain (normalized without www/path)"),
    out_dir: Path = typer.Option(Path("data/h303_submission"), "--out-dir", help="Output directory for dossier.pdf and claims.json"),
    submission_id: str = typer.Option("SUB-000001", "--submission-id", help="Hackathon submission ID"),
    team: str = typer.Option("Tim R303", "--team", help="Team name"),
    contact: str = typer.Option("ketua@example.com", "--contact", help="Team leader email"),
    category: str = typer.Option("judol", "--category", help="judol / penipuan / ilegal_lain / tidak_yakin"),
    evidence_json: Optional[Path] = typer.Option(None, "--evidence-json", help="Optional pre-collected evidence.json"),
    screenshots: bool = typer.Option(False, "--screenshots/--no-screenshots", help="Capture passive 1440x900 Playwright screenshots"),
) -> None:
    """Collect passive public evidence and build 2-pass synchronized dossier.pdf + claims.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    if evidence_json is not None and evidence_json.is_file():
        bundle = _load_evidence_json(evidence_json)
    else:
        bundle = collect_passive_evidence(seed_domain, category_claim=category)

    if screenshots:
        shot_dir = out_dir / "screenshots"
        target_main = bundle.final_url or f"https://{bundle.seed_domain}/"
        cap1 = capture_evidence_screenshot(target_main, shot_dir, filename_stem="screenshot_01", label="Screenshot 01 | Halaman Utama")
        bundle.screenshots.append(cap1.to_dict())
        if bundle.link_alt_page:
            cap2 = capture_evidence_screenshot(bundle.link_alt_page, shot_dir, filename_stem="screenshot_02", label="Screenshot 02 | Link Alternatif")
            bundle.screenshots.append(cap2.to_dict())
        if bundle.deposit_page_url and not bundle.deposit_login_required and bundle.deposit_page_url != target_main:
            cap3 = capture_evidence_screenshot(bundle.deposit_page_url, shot_dir, filename_stem="screenshot_03", label="Screenshot 03 | Halaman Deposit")
            bundle.screenshots.append(cap3.to_dict())

    ev_path = _save_evidence_json(bundle, out_dir)
    res = build_dossier(bundle, out_dir, submission_id=submission_id, team=team, contact=contact)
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
    team: str = typer.Option("Tim R303", "--team", help="Reporter team name"),
    contact: str = typer.Option("ketua@example.com", "--contact", help="Reporter contact email"),
) -> None:
    """Generate multi-rail abuse takedown drafts with Submit-v1-First timing protection."""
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
        reporter_team=team,
        reporter_contact=contact,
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


@app.command("attach-ticket")
def cmd_attach_ticket(
    out_dir: Path = typer.Option(..., "--out-dir", help="Submission directory containing evidence.json"),
    rail: str = typer.Option(..., "--rail", help="origin_hosting | registrar | cloudflare | ad_network | komdigi_trustpositif"),
    ref_id: str = typer.Option(..., "--ref-id", help="Real ticket or aduan reference ID (never fabricated)"),
    target: str = typer.Option("", "--target", help="Abuse desk / provider name"),
    submission_id: str = typer.Option("SUB-000001", "--submission-id", help="Submission ID"),
    team: str = typer.Option("Tim R303", "--team", help="Team name"),
    contact: str = typer.Option("ketua@example.com", "--contact", help="Team leader email"),
    screenshot: str = typer.Option("", "--screenshot", help="Optional confirmation screenshot path"),
    ack_summary: str = typer.Option("", "--ack-summary", help="Optional official abuse desk reply summary (ACT_ACK)"),
    apply_free_update: bool = typer.Option(True, "--apply-free-update/--ledger-only", help="Rebuild dossier via Free Update (max 5)"),
) -> None:
    """Attach a real abuse ticket/aduan ref_id and rebuild dossier via 5x Free Update workflow."""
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
            team=team,
            contact=contact,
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


if __name__ == "__main__":
    app()
