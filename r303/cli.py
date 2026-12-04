"""Typer + Rich CLI for R303 v2."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from r303.config import ensure_windows_utf8_and_proactor, settings
from r303.dashboard import create_app
from r303.db import VaultDB
from r303.engines.certstream_hunter import run_certstream_hunter
from r303.engines.feed_harvester import run_feed_harvester
from r303.engines.goldmine_pivots import run_goldmine_pivots
from r303.engines.gov_edu_hunter import run_gov_edu_hunter
from r303.engines.mirror_expander import run_mirror_expander
from r303.engines.verifier import run_multipass_verification, run_verifier
from r303.hackathon303.cli import app as h303_app
from r303.trustpositif import TrustPositifCache

ensure_windows_utf8_and_proactor()

app = typer.Typer(help="R303 - radar for Indonesian illegal online-gambling infrastructure (active OSINT, verification & submission)", no_args_is_help=True)
app.add_typer(h303_app, name="h303", help="Hackathon 303 passive OSINT root-domain, 2-pass dossier & legal abuse toolkit")
console = Console(legacy_windows=False)


@app.command("sync-trustpositif")
def cmd_sync_trustpositif() -> None:
    """Sync Indonesian TrustPositif domain blocklist cache."""
    res = TrustPositifCache().sync()
    console.print(Panel.fit(f"TrustPositif cache: [bold green]{res['count']}[/bold green] domains ({res['status']} via {res['source']})"))


@app.command("hunt-feeds")
def cmd_hunt_feeds(limit: int = typer.Option(150, help="Max candidates to harvest")) -> None:
    """Harvest candidates from URLScan, crt.sh, and public threat feeds."""
    db = VaultDB()
    res = run_feed_harvester(db, limit=limit)
    console.print(f"[green]Feed Harvester done:[/green] valid={res['found']}, newly_inserted={res['inserted']}")


@app.command("hunt-gov-edu")
def cmd_hunt_gov_edu(limit: int = typer.Option(150, help="Max defacement candidates to harvest")) -> None:
    """Hunt compromised Indonesian .ac.id/.go.id/.sch.id/.desa.id/.or.id/.ponpes.id/.id SEO-spam URLs."""
    db = VaultDB()
    res = run_gov_edu_hunter(db, limit=limit)
    console.print(f"[green]Gov/Edu Hunter done:[/green] valid={res['found']}, newly_inserted={res['inserted']}")


@app.command("hunt-goldmines")
def cmd_hunt_goldmines(limit: int = typer.Option(300, help="Max goldmine candidates to harvest")) -> None:
    """Run v2 Goldmine Pivots (Bio-Link Hubs + Serverless/Cloud/AMP Clones + Syndicate Clusters)."""
    db = VaultDB()
    res = run_goldmine_pivots(db, limit=limit)
    console.print(
        f"[bold green]Goldmine Pivots done:[/bold green] valid={res['found']}, newly_inserted={res['inserted']} "
        f"(biolink_out={res['biolink_out']}, biolink_hub={res['biolink_hub']}, "
        f"cloud_amp={res['cloud_amp']}, cluster={res['cluster_pivot']})"
    )


@app.command("hunt-certstream")
def cmd_hunt_certstream(
    minutes: float = typer.Option(5.0, help="Duration in minutes (0 = continuous)"),
    spawn_local: bool = typer.Option(False, help="Spawn local certstream-server-go.exe"),
) -> None:
    """Listen to real-time Certificate Transparency logs via CertStream (or crt.sh fallback)."""
    db = VaultDB()
    res = run_certstream_hunter(db, minutes=minutes, spawn_local=spawn_local)
    console.print(f"[green]CertStream Hunter done:[/green] found={res['found']}, newly_inserted={res['inserted']}")


@app.command("expand-mirrors")
def cmd_expand_mirrors(limit: int = typer.Option(20, help="Max verified JUDOL seeds to expand")) -> None:
    """Multiply verified JUDOL domains via subfinder, katana, and dnsx permutations."""
    db = VaultDB()
    res = run_mirror_expander(db, limit=limit)
    console.print(f"[green]Mirror Expander done:[/green] valid={res['found']}, newly_inserted={res['inserted']}")


@app.command("verify")
def cmd_verify(
    limit: int = typer.Option(100, help="Max CANDIDATE URLs to verify"),
    use_stealth: bool = typer.Option(False, "--stealth/--no-stealth", "--use-stealth", help="Use Scrapling StealthyFetcher for Cloudflare"),
    use_ai: bool = typer.Option(True, "--use-ai/--no-ai", help="Use DeepSeek/Gemini for borderline 30..64"),
) -> None:
    """Run 3-stage verification pipeline (pd-httpx -> Scrapling -> Lexicon/AI + Outbound Mirror Snowball)."""
    db = VaultDB()
    res = run_verifier(db, limit=limit, use_stealth=use_stealth, use_ai=use_ai)
    console.print(
        f"[green]Verifier done:[/green] processed={res['processed']}, verified={res['verified']}, "
        f"dead={res['dead']}, rejected={res['rejected']}, borderline={res['borderline']}, mirrors_added={res['mirrors_added']}"
    )


@app.command("verify-3x")
def cmd_verify_3x(
    limit: int = typer.Option(80, help="Max targets to lock via 3-Pass Bug-Bounty Verification"),
    jitter: float = typer.Option(1.0, help="Jitter delay in seconds before Pass 2 consistency check"),
    use_stealth: bool = typer.Option(False, "--stealth/--no-stealth", "--use-stealth"),
    use_ai: bool = typer.Option(True, "--use-ai/--no-ai"),
) -> None:
    """Run 3-Pass Deterministic Bug-Bounty Verification Protocol (BOUNTY_LOCKED_3X)."""
    db = VaultDB()
    res = run_multipass_verification(db, limit=limit, jitter_seconds=jitter, use_stealth=use_stealth, use_ai=use_ai)
    console.print(
        f"[bold green]3-Pass Bounty Verifier done:[/bold green] processed={res['processed']}, "
        f"bounty_locked_3x={res['bounty_locked_3x']}, pass2_consistent={res['pass2_consistent']}, "
        f"flaky_transient={res['flaky_transient']}, dead={res['dead']}, rejected={res['rejected']}, mirrors_added={res['mirrors_added']}"
    )


@app.command("wave-harvest")
def cmd_wave_harvest(
    feeds_limit: int = typer.Option(250, help="Max candidates from feed harvester"),
    gov_limit: int = typer.Option(200, help="Max candidates from gov/edu defacement sweep"),
    goldmine_limit: int = typer.Option(300, help="Max candidates from v2 goldmine pivots"),
    verify_limit: int = typer.Option(350, help="Max candidates per verification pass"),
    mirror_seeds: int = typer.Option(35, help="Verified JUDOL seeds for mirror expander"),
    use_stealth: bool = typer.Option(False, "--stealth/--no-stealth", "--use-stealth"),
    use_ai: bool = typer.Option(True, "--use-ai/--no-ai"),
) -> None:
    """1-Command Wave Harvest Pipeline: hunt-feeds -> hunt-gov-edu -> hunt-goldmines -> verify -> expand-mirrors -> verify."""
    db = VaultDB()
    before = db.get_stats()
    console.print(Panel.fit("[bold cyan]R303 v2 - Full Wave Harvest Pipeline Starting[/bold cyan]"))

    r_feeds = run_feed_harvester(db, limit=feeds_limit)
    console.print(f"  [1/6] [cyan]hunt-feeds[/cyan]: found={r_feeds['found']}, inserted={r_feeds['inserted']}")

    r_gov = run_gov_edu_hunter(db, limit=gov_limit)
    console.print(f"  [2/6] [cyan]hunt-gov-edu[/cyan]: found={r_gov['found']}, inserted={r_gov['inserted']}")

    r_gold = run_goldmine_pivots(db, limit=goldmine_limit)
    console.print(
        f"  [3/6] [cyan]hunt-goldmines[/cyan]: found={r_gold['found']}, inserted={r_gold['inserted']} "
        f"(biolink_out={r_gold['biolink_out']}, cloud_amp={r_gold['cloud_amp']}, cluster={r_gold['cluster_pivot']})"
    )

    r_ver1 = run_verifier(db, limit=verify_limit, use_stealth=use_stealth, use_ai=use_ai)
    console.print(
        f"  [4/6] [green]verify (pass 1)[/green]: verified={r_ver1['verified']}, "
        f"dead={r_ver1['dead']}, rejected={r_ver1['rejected']}, mirrors_added={r_ver1['mirrors_added']}"
    )

    r_mir = run_mirror_expander(db, limit=mirror_seeds)
    console.print(f"  [5/6] [cyan]expand-mirrors[/cyan]: found={r_mir['found']}, inserted={r_mir['inserted']}")

    r_ver2 = run_verifier(db, limit=verify_limit, use_stealth=use_stealth, use_ai=use_ai)
    console.print(
        f"  [6/6] [green]verify (pass 2)[/green]: verified={r_ver2['verified']}, "
        f"dead={r_ver2['dead']}, rejected={r_ver2['rejected']}, mirrors_added={r_ver2['mirrors_added']}"
    )

    after = db.get_stats()
    summary = Table(title="R303 v2 Wave Harvest Summary")
    summary.add_column("Metric", style="cyan")
    summary.add_column("Before", justify="right")
    summary.add_column("After", justify="right", style="bold green")
    summary.add_column("Delta", justify="right", style="bold yellow")
    for label, key in (
        ("Total Vault URLs", "total"),
        ("Tier 1 Ready (Fresh)", "tier1_ready"),
        ("Tier 2 Ready (TP Listed)", "tier2_ready"),
        ("Verified Total", "verified_total"),
        ("Candidates Pending", "candidate"),
    ):
        b_val = int(before.get(key, 0))
        a_val = int(after.get(key, 0))
        delta = a_val - b_val
        summary.add_row(label, str(b_val), str(a_val), f"+{delta}" if delta >= 0 else str(delta))
    console.print(summary)


@app.command("reverify-all")
def cmd_reverify_all(
    limit: int = typer.Option(500, help="Max URLs to re-verify"),
    use_stealth: bool = typer.Option(False, "--stealth/--no-stealth", "--use-stealth"),
    use_ai: bool = typer.Option(False, "--use-ai/--no-ai"),
) -> None:
    """Re-verify both CANDIDATE and VERIFIED links (pre-kickoff live sweep)."""
    db = VaultDB()
    res = run_verifier(db, limit=limit, use_stealth=use_stealth, use_ai=use_ai, include_verified=True)
    console.print(
        f"[green]Re-Verify Sweep done:[/green] processed={res['processed']}, verified={res['verified']}, "
        f"dead={res['dead']}, rejected={res['rejected']}, borderline={res['borderline']}"
    )


@app.command("export-batch")
def cmd_export_batch(
    size: int = typer.Option(20, min=1, max=20, help="Batch size (max 20)"),
    tier: Optional[int] = typer.Option(1, help="Filter tier (1, 2, or omit for all)"),
    category: str = typer.Option("ALL", help="Filter category"),
    root_first: bool = typer.Option(False, "--root-first", help="Prefer domain-root entries over path entries"),
    per_host: int = typer.Option(4, "--per-host", help="Max entries from one host per batch"),
) -> None:
    """Reserve and print an IMPHNEN-ready batch of up to 20 canonical URLs.

    Use --root-first to spend the strongest claims (a bare domain) before the weaker ones
    (a deep route of the same portal). Path entries are legally distinct but a reviewer may
    read several routes of one site as a single site.
    """
    db = VaultDB()
    res = db.create_batch(
        size=size, tier=tier, category=category,
        root_first=root_first, per_host_cap=per_host,
    )
    batch = res["batch"]
    urls = res["urls"]
    if not batch or not urls:
        console.print("[yellow]No unbatched VERIFIED URLs matching filter.[/yellow]")
        return
    root = sum(1 for u in urls if not (u["path"] or ""))
    console.print(
        f"Batch #{batch['id']} ({len(urls)} links, {root} domain-root / "
        f"{len(urls)-root} path, tier_filter={batch['tier_filter']})"
    )
    for row in urls:
        typer.echo(row["canonical_key"])


@app.command("stats")
def cmd_stats() -> None:
    """Display R303 v2 Vault metrics, Goldmine breakdown, and recent runs."""
    db = VaultDB()
    s = db.get_stats()

    table = Table(title="R303 v2 Vault Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Count", justify="right", style="bold green")
    table.add_row("Total URLs in Vault", str(s["total"]))
    table.add_row("Tier 1 Ready (Fresh & Live)", str(s["tier1_ready"]))
    table.add_row("Tier 2 Ready (In TrustPositif)", str(s["tier2_ready"]))
    table.add_row("Verified Total", str(s["verified_total"]))
    table.add_row("Submitted", str(s["submitted"]))
    table.add_row("Claimed Other", str(s["claimed_other"]))
    table.add_row("Candidates Pending", str(s["candidate"]))
    table.add_row("Dead / Rejected Filtered", str(s["dead_or_rejected"]))
    table.add_row("Batches Created", str(s["batches_count"]))
    console.print(table)

    if s.get("source_families"):
        src_table = Table(title="Goldmine Source Families")
        src_table.add_column("Source Family", style="yellow")
        src_table.add_column("Tier 1 Verified", justify="right", style="bold green")
        src_table.add_column("All Verified", justify="right")
        src_table.add_column("Total Discovered", justify="right")
        for fam, counts in s["source_families"].items():
            if counts["total"] > 0:
                src_table.add_row(fam, str(counts["tier1"]), str(counts["verified"]), str(counts["total"]))
        console.print(src_table)

    if s["by_category"]:
        cat_table = Table(title="By Category")
        cat_table.add_column("Category", style="magenta")
        cat_table.add_column("Count", justify="right")
        for k, v in sorted(s["by_category"].items()):
            cat_table.add_row(k, str(v))
        console.print(cat_table)


@app.command("writeup-report")
def cmd_writeup_report(out: Path = typer.Option(Path("data/writeup_report.md"), help="Output Markdown path")) -> None:
    """Generate hackathon write-up & evidence Markdown report."""
    db = VaultDB()
    target = out if out.is_absolute() else (settings.project_root / out)
    written = db.export_writeup_report(target)
    console.print(f"[green]Write-up report written to:[/green] {written}")


@app.command("surface")
def cmd_surface(
    limit: int = typer.Option(40, help="Live hosts to expand into their full path surface"),
    min_score: int = typer.Option(35, help="Minimum page score to accept a path"),
) -> None:
    """Multiply live judol hosts into every distinct real page they publish (a scored entry each)."""
    import asyncio

    from r303.engines.path_surface import run_path_surface

    db = VaultDB()
    res = asyncio.run(run_path_surface(db, limit=limit, min_score=min_score))
    console.print(
        f"[bold green]Path Surface done:[/bold green] hosts={res['hosts']}, "
        f"new_entries={res['inserted']}, valid={res['found']}, avg_paths/host={res['avg_paths']}"
    )


@app.command("mine-blocklist")
def cmd_mine_blocklist(
    batch: int = typer.Option(900, help="Domains sampled from the national blocklist per round"),
    rounds: int = typer.Option(1, help="How many sampling rounds to run"),
    min_score: int = typer.Option(40, help="Minimum page score to accept"),
) -> None:
    """Differentially mine the Komdigi gambling blocklist for sites that are still LIVE."""
    import asyncio

    from r303.engines.blocklist_discovery import run_blocklist_discovery

    db = VaultDB()
    res = asyncio.run(
        run_blocklist_discovery(db, batch=batch, rounds=rounds, min_score=min_score)
    )
    console.print(
        f"[bold green]Blocklist mining done:[/bold green] pool={res['pool']:,}, "
        f"resolved={res['resolved']}, valid={res['found']}, new_entries={res['inserted']}"
    )


@app.command("continuous")
def cmd_continuous() -> None:
    """Run the always-on discovery pipeline until Ctrl-C (keeps the submit vault growing 24/7)."""
    import asyncio

    from r303 import pipeline

    async def _main() -> None:
        pipeline.start()
        console.print(
            Panel.fit(
                "[bold green]Continuous discovery pipeline RUNNING[/bold green]\n"
                "blocklist differential -> path surface -> verify -> restock batches\n"
                f"Dashboard: http://127.0.0.1:8787  (live 3D stays in sync)\n"
                "Press Ctrl-C to stop."
            )
        )
        try:
            while pipeline.status()["running"]:
                await asyncio.sleep(5)
                s = pipeline.status()
                stages = " ".join(
                    f"{k}:{v['inserted']}" for k, v in s["stages"].items()
                )
                console.print(
                    f"[cyan]cycle {s['cycle']}[/cyan] vault={s['vault_total']} "
                    f"submit_ready={s['submit_ready']}  {stages}"
                )
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            await pipeline.stop()

    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        console.print("\n[yellow]stopped[/yellow]")


@app.command("dayh")
def cmd_dayh(
    live: bool = typer.Option(False, "--live/--dry-run", help="Actually POST (requires form contract + session cookie)"),
    max_posts: int = typer.Option(0, help="Stop after N posts (0 = until the queue is empty)"),
    root_first: bool = typer.Option(False, "--root-first", help="Spend domain-root entries before path entries"),
    per_host: int = typer.Option(4, "--per-host", help="Max entries from one host per post"),
) -> None:
    """Day-H submission runner: drain verified entries into posts every 3s.

    Defaults to dry-run, which writes paste-ready batch files. Live posting additionally
    requires the committee form contract and a captured session cookie, supplied through
    R303_FORM_* / R303_SESSION_COOKIE in .env.

    --root-first is the safer posting order: a bare domain is unambiguous evidence, while
    several deep routes of one portal may be read as a single site by a reviewer.
    """
    import asyncio
    import os

    from r303.dayh_runner import DayHRunner, PostForm

    form = PostForm(
        action=os.getenv("R303_FORM_ACTION", ""),
        links_field=os.getenv("R303_FORM_LINKS_FIELD", "links"),
        submit_field=os.getenv("R303_FORM_SUBMIT_FIELD", ""),
        submit_value=os.getenv("R303_FORM_SUBMIT_VALUE", "1"),
        cookie=os.getenv("R303_SESSION_COOKIE", ""),
        referer=os.getenv("R303_FORM_REFERER", ""),
    )
    db = VaultDB()
    runner = DayHRunner(db, form, root_first=root_first, per_host_cap=per_host)

    async def _main() -> None:
        st = await runner.run(dry_run=not live, max_posts=(max_posts or None))
        run = st.get("this_run", {})
        console.print(Panel.fit(
            f"[bold]Day-H runner finished[/bold]  (mode={st['mode']})\n"
            f"[bold]RUN INI[/bold]      : {run.get('sent', 0)} terkirim, "
            f"{run.get('parked', 0)} diparkir, {run.get('failed', 0)} gagal, "
            f"{run.get('links', 0)} link\n"
            f"[bold]TOTAL KUMULATIF[/bold]: {st['sent_posts']} terkirim, "
            f"{st['parked_posts']} diparkir, {st['failed_posts']} gagal\n"
            f"antrean tersisa : {st['queued_links']:,} entri"
        ))

    asyncio.run(_main())


@app.command("serve")
def cmd_serve(
    host: str = typer.Option("127.0.0.1", help="Bind host"),
    port: int = typer.Option(8787, help="Bind port"),
) -> None:
    """Run the dashboard AND the continuous discovery pipeline together (one window)."""
    import os

    os.environ["R303_AUTOSTART_PIPELINE"] = "1"
    console.print(Panel.fit(
        "[bold green]R303 serving[/bold green]\n"
        f"dashboard: http://{host}:{port}  (live 3D, realtime socket)\n"
        "continuous discovery pipeline running in FastAPI lifespan (single event loop)"
    ))
    uvicorn.run(create_app(), host=host, port=port, log_level="info")


@app.command("dashboard")
def cmd_dashboard(
    host: str = typer.Option("127.0.0.1", help="Bind host"),
    port: int = typer.Option(8787, help="Bind port"),
) -> None:
    """Launch the FastAPI Command Center UI."""
    console.print(f"[bold green]Starting R303 v2 Command Center at[/bold green] http://{host}:{port}")
    uvicorn.run(create_app(), host=host, port=port, log_level="info")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
