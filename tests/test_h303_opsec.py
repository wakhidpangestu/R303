"""Unit and CLI tests for Hackathon 303 defensive OpSec guard, backup script, static APK inspector, and toolkit wiring."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from reportlab.pdfgen import canvas as rl_canvas
from typer.testing import CliRunner

from r303.cli import app as root_cli_app
from r303.dashboard import create_app
from r303.db import VaultDB
from r303.hackathon303.autopilot import run_preflight_checks
from r303.hackathon303.evidence_collector import inspect_apk_static

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_script(stem: str) -> Any:
    path = REPO_ROOT / "scripts" / f"{stem}.py"
    spec = importlib.util.spec_from_file_location(f"test_loaded_{stem}", str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[f"test_loaded_{stem}"] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_simple_pdf(pdf_path: Path, lines: list[str]) -> Path:
    c = rl_canvas.Canvas(str(pdf_path))
    y = 760
    for line in lines:
        c.drawString(48, y, line)
        y -= 18
    c.showPage()
    c.save()
    return pdf_path


def _make_self_signed_der_cert(common_name: str = "SlotTest Signer") -> tuple[bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Signing Org"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return der, hashlib.sha256(der).hexdigest()


def test_security_check_detects_secrets_nik_emdash_and_passes_clean_bundle(tmp_path: Path) -> None:
    sec = _load_script("h303_security_check")

    # 1. Clean bundle -> PASS (exit 0)
    clean_dir = tmp_path / "clean_bundle"
    clean_dir.mkdir(parents=True)
    (clean_dir / "claims.json").write_text(
        json.dumps({
            "submission_id": "SUB-000901",
            "seed_domain": "contoh-slot88.xyz",
            "notes": "Public deposit BCA 7390118842 and QRIS NMID ID2024339812001",
        }),
        encoding="utf-8",
    )
    _make_simple_pdf(
        clean_dir / "dossier.pdf",
        ["Halaman 1 / 1", "Seed domain contoh-slot88.xyz", "QRIS NMID ID2024339812001"],
    )

    clean_rep = sec.run_security_check(scan_bundles=[clean_dir], use_gitleaks=False)
    assert clean_rep.passed is True, f"Unexpected violations: {clean_rep.violations}"
    assert sec.main(["--scan-bundles", str(clean_dir), "--no-gitleaks"]) == 0

    # 2. Dirty bundle with fake sk-..., Netra env assignment, 16-digit NIK, and em-dash in claims + PDF
    dirty_dir = tmp_path / "dirty_bundle"
    dirty_dir.mkdir(parents=True)
    fake_sk = "sk-" + ("AbCdEf123456" * 3)
    fake_netra_assign = "NETRA_" + "API_KEY=" + ("demo" * 4)
    fake_nik = "3174011505920001"
    (dirty_dir / "claims.json").write_text(
        json.dumps({
            "submission_id": "SUB-000902",
            "seed_domain": "contoh-slot88.xyz",
            "leak_sk": fake_sk,
            "leak_env": fake_netra_assign,
            "leak_nik": f"Data korban NIK {fake_nik}",
            "bad_dash": "Bad dash \u2014 here",
        }),
        encoding="utf-8",
    )
    _make_simple_pdf(
        dirty_dir / "dossier.pdf",
        [
            "Halaman 1 / 1",
            f"Leaked key in PDF: {fake_sk}",
            f"Victim NIK {fake_nik}",
        ],
    )

    dirty_rep = sec.run_security_check(scan_bundles=[dirty_dir], use_gitleaks=False)
    assert dirty_rep.passed is False
    rules = {v.rule for v in dirty_rep.violations}
    assert "secret_sk_key" in rules
    assert "secret_netra_api_key_assignment" in rules
    assert "bundle_nik_pii" in rules
    assert "forbidden_em_dash" in rules
    assert any("dossier.pdf#page=1" in v.file for v in dirty_rep.violations)
    assert sec.main(["--scan-bundles", str(dirty_dir), "--no-gitleaks"]) == 1

    # 3. Forbidden git path checks
    assert sec.is_forbidden_git_path(".env")[0] is True
    assert sec.is_forbidden_git_path(".env.local")[0] is True
    assert sec.is_forbidden_git_path(".env.example")[0] is False
    assert sec.is_forbidden_git_path("data/r303.db")[0] is True
    assert sec.is_forbidden_git_path("data/h303_submissions/SUB-001/claims.json")[0] is True
    assert sec.is_forbidden_git_path("r303/hackathon303/cli.py")[0] is False


def test_backup_evidence_creates_zip_and_sha256_manifest_excluding_sensitive_files(tmp_path: Path) -> None:
    bkp = _load_script("h303_backup_evidence")

    data_dir = tmp_path / "data"
    sub_dir = data_dir / "h303_submissions" / "SUB-000001_slot88.xyz"
    outbox_dir = data_dir / "h303_outbox" / "pending" / "001_slot88.xyz"
    sub_dir.mkdir(parents=True)
    outbox_dir.mkdir(parents=True)

    # Legitimate evidence files
    (sub_dir / "claims.json").write_text('{"submission_id":"SUB-000001"}\n', encoding="utf-8")
    (sub_dir / "dossier.pdf").write_bytes(b"%PDF-1.4\n%mock\n")
    (outbox_dir / "queue_meta.json").write_text('{"mode":"v1"}\n', encoding="utf-8")
    (data_dir / "h303_priority_targets.json").write_text('{"targets":[]}\n', encoding="utf-8")
    (data_dir / "h303_priority_targets.md").write_text("# Priority Targets\n", encoding="utf-8")
    (data_dir / "h303_autopilot_state.json").write_text('{"next_seq":2}\n', encoding="utf-8")
    (data_dir / "h303_submit_profile.json").write_text('{"fields":{}}\n', encoding="utf-8")

    # Sensitive & oversized files that MUST be strictly excluded
    (data_dir / ".env").write_text("NETRA_" + "API_KEY=do_not_archive\n", encoding="utf-8")
    (sub_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (sub_dir / "my_secret_notes.txt").write_text("never archive\n", encoding="utf-8")
    (outbox_dir / "api_key_dump.json").write_text("{}\n", encoding="utf-8")
    (data_dir / "r303.db").write_bytes(b"SQLite format 3\x00" + b"0" * 1024)

    res = bkp.create_evidence_backup(data_dir=data_dir, timestamp="20261206_120000")
    assert res.ok is True
    zip_path = Path(res.archive_path)
    sha_path = Path(res.manifest_path)
    assert zip_path.name == "h303_evidence_20261206_120000.zip"
    assert sha_path.name == "h303_evidence_20261206_120000.sha256"
    assert zip_path.is_file()
    assert sha_path.is_file()

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = set(zf.namelist())
        assert "data/h303_submissions/SUB-000001_slot88.xyz/claims.json" in members
        assert "data/h303_submissions/SUB-000001_slot88.xyz/dossier.pdf" in members
        assert "data/h303_outbox/pending/001_slot88.xyz/queue_meta.json" in members
        assert "data/h303_priority_targets.json" in members
        assert "data/h303_priority_targets.md" in members
        assert "data/h303_autopilot_state.json" in members
        assert "data/h303_submit_profile.json" in members

        # Strict exclusion verification
        for forbidden in members:
            low = forbidden.lower()
            assert ".env" not in low
            assert "secret" not in low
            assert "key" not in low
            assert "r303.db" not in low

        # Verify every SHA-256 entry in .sha256 manifest matches actual bytes
        manifest_text = sha_path.read_text(encoding="utf-8")
        assert "\u2014" not in manifest_text
        parsed_hashes: dict[str, str] = {}
        for ln in manifest_text.splitlines():
            if not ln.strip() or ln.startswith("#"):
                continue
            digest, name = ln.split("  ", 1)
            parsed_hashes[name] = digest

        assert parsed_hashes[zip_path.name] == hashlib.sha256(zip_path.read_bytes()).hexdigest()
        for member in members:
            assert parsed_hashes[member] == hashlib.sha256(zf.read(member)).hexdigest()


def test_inspect_apk_static_missing_invalid_and_mock_zip_apk(tmp_path: Path) -> None:
    # 1. Missing file
    miss = inspect_apk_static(tmp_path / "does_not_exist.apk")
    assert miss["ok"] is False
    assert "not found" in miss["error"].lower()

    # 2. Invalid non-ZIP file
    bad = tmp_path / "corrupt.apk"
    bad.write_bytes(b"not a zip archive at all")
    bad_res = inspect_apk_static(bad)
    assert bad_res["ok"] is False
    assert bad_res["file_sha256"] == hashlib.sha256(b"not a zip archive at all").hexdigest()
    assert "not a valid zip" in bad_res["error"].lower()

    # 3. Valid mock APK ZIP with XML manifest + real DER X.509 certificate in META-INF/CERT.RSA
    der_bytes, expected_cert_sha = _make_self_signed_der_cert("JudolTestApp Signer")
    mock_apk = tmp_path / "sample_slot.apk"
    manifest_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.slot88.gacor" android:versionCode="42" android:versionName="2.4.1">'
        '<uses-permission android:name="android.permission.INTERNET" />'
        '<application android:label="Slot88 Official" />'
        "</manifest>"
    )
    with zipfile.ZipFile(mock_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml)
        zf.writestr("META-INF/CERT.RSA", der_bytes)
        zf.writestr("classes.dex", b"dex\n035\x00")

    res = inspect_apk_static(mock_apk)
    assert res["ok"] is True
    assert res["method"] in ("androguard", "zipfile_fallback")
    assert res["package_name"] == "com.slot88.gacor"
    assert res["version_name"] == "2.4.1"
    assert res["version_code"] == "42"
    assert res["app_name"] == "Slot88 Official"
    assert res["signing_cert_sha256"] == expected_cert_sha
    assert "JudolTestApp Signer" in res["cert_issuer"]
    assert "JudolTestApp Signer" in res["cert_subject"]
    assert "android.permission.INTERNET" in res["permissions"]
    assert res["entries_count"] == 3


def test_cli_security_check_backup_preflight_and_dashboard_optional_tools(tmp_path: Path) -> None:
    runner = CliRunner()

    # 1. r303 h303 preflight reports optional tools (urlscan, gitleaks, androguard)
    rep = run_preflight_checks(db_path=tmp_path / "missing.db", trustpositif_path=tmp_path / "tp.txt")
    assert set(rep.optional_tools.keys()) == {"urlscan", "gitleaks", "androguard"}
    assert rep.optional_tools_total == 3

    preflight_json = tmp_path / "preflight.json"
    r_pf = runner.invoke(
        root_cli_app,
        ["h303", "preflight", "--db", str(tmp_path / "missing.db"), "--json-out", str(preflight_json)],
    )
    assert r_pf.exit_code == 0, r_pf.output
    assert "urlscan" in r_pf.output
    assert "gitleaks" in r_pf.output
    assert "androguard" in r_pf.output
    pf_data = json.loads(preflight_json.read_text(encoding="utf-8"))
    assert "optional_tools" in pf_data
    assert set(pf_data["optional_tools"].keys()) == {"urlscan", "gitleaks", "androguard"}

    # 2. r303 h303 security-check on clean temp bundle -> exit 0
    clean_bundle = tmp_path / "bundle_ok"
    clean_bundle.mkdir()
    (clean_bundle / "claims.json").write_text('{"seed_domain":"ok.xyz"}\n', encoding="utf-8")
    r_sec_ok = runner.invoke(
        root_cli_app,
        ["h303", "security-check", "--scan-bundles", str(clean_bundle), "--no-gitleaks"],
    )
    assert r_sec_ok.exit_code == 0, r_sec_ok.output
    assert "PASS" in r_sec_ok.output

    # 3. r303 h303 security-check on dirty temp bundle -> exit 1
    dirty_bundle = tmp_path / "bundle_bad"
    dirty_bundle.mkdir()
    (dirty_bundle / "claims.json").write_text(
        json.dumps({"leak": "ghp_" + ("9" * 36)}),
        encoding="utf-8",
    )
    r_sec_bad = runner.invoke(
        root_cli_app,
        ["h303", "security-check", "--scan-bundles", str(dirty_bundle), "--no-gitleaks"],
    )
    assert r_sec_bad.exit_code == 1
    assert "FAIL" in r_sec_bad.output

    # 4. r303 h303 backup-evidence via CLI
    data_dir = tmp_path / "cli_data"
    (data_dir / "h303_submissions").mkdir(parents=True)
    (data_dir / "h303_submissions" / "sample.txt").write_text("evidence\n", encoding="utf-8")
    r_bkp = runner.invoke(
        root_cli_app,
        ["h303", "backup-evidence", "--data-dir", str(data_dir), "--timestamp", "20261206_130000"],
    )
    assert r_bkp.exit_code == 0, r_bkp.output
    assert (data_dir / "backups" / "h303_evidence_20261206_130000.zip").is_file()
    assert (data_dir / "backups" / "h303_evidence_20261206_130000.sha256").is_file()

    # 5. Dashboard /api/h303/overview exposes optional_tools alongside 12 Go binaries
    db = VaultDB(tmp_path / "dash.db")
    app = create_app(db=db)
    client = TestClient(app)
    r_ov = client.get("/api/h303/overview")
    assert r_ov.status_code == 200
    ov = r_ov.json()
    assert ov["go_binaries_total"] == 12
    assert ov["optional_tools_total"] == 3
    opt_names = {item["name"] for item in ov["optional_tools"]}
    assert opt_names == {"urlscan", "gitleaks", "androguard"}
