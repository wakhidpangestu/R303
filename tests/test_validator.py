"""Deterministic unit tests for r303.validator locale, lexicon, and state classification."""
from __future__ import annotations

from r303.validator import Verdict, classify_entry


def test_weighted_locale_rejects_foreign_affiliate_even_with_weak_boilerplate() -> None:
    # Foreign casino affiliate with English gambling lexicon, substring traps
    # ("smartphone" -> rtp, "novomatic" -> ovo), and 4 generic Indonesian weak words.
    html = """<!doctype html>
    <html lang="en-CA">
      <head><title>Amazon Slots - Official Website 2026</title></head>
      <body>
        <h1>Amazon Slots Casino Canada</h1>
        <p>Play pragmatic slot games, jackpot bonuses, deposit and withdraw via CAD.</p>
        <p>Available on smartphone with novomatic and top providers.</p>
        <p>Terms and conditions, privacy policy, responsible gambling review.</p>
        <footer>untuk dengan yang dan</footer>
      </body>
    </html>"""
    res = classify_entry(
        url="https://casinoamazonslots-online.ca",
        host="casinoamazonslots-online.ca",
        title="Amazon Slots - Official Website 2026",
        body=html,
        status=200,
    )
    assert res.verdict is Verdict.INVALID
    assert "not an Indonesian-market page" in res.reason


def test_word_boundaries_prevent_substring_false_positives() -> None:
    # "novomatic" must not match "ovo", "smartphone"/"startprice" must not match "rtp",
    # "judicial"/"prejudice" must not match "judi", and JS variables inside <script> are ignored.
    html = """<!doctype html>
    <html lang="en">
      <head><title>Casino Guru | Global Reviews</title></head>
      <body>
        <script>
          var di = "untuk"; var ke = "dengan"; var qris = "fake_in_script";
          var link_alternatif = "slot gacor terpercaya";
        </script>
        <p>Independent judicial review of novomatic slots on smartphone at startprice.</p>
        <p>Casino bonus and jackpot overview without Indonesian payment rails.</p>
      </body>
    </html>"""
    res = classify_entry(
        url="https://casinos-guru.com",
        host="casinos-guru.com",
        title="Casino Guru | Global Reviews",
        body=html,
        status=200,
    )
    assert res.verdict is Verdict.INVALID
    assert res.id_markers == 0


def test_foreign_thai_and_german_gambling_sites_are_invalid() -> None:
    thai_html = """<!doctype html>
    <html lang="th">
      <head><title>JOKER123 เว็บพนันออนไลน์ที่คุณไว้วางใจ</title></head>
      <body>
        <p>เว็บพนันออนไลน์ คาสิโน สล็อต แจ็คพอต เข้าสู่ระบบ สมัครสมาชิก</p>
      </body>
    </html>"""
    thai = classify_entry(
        url="https://joker123.buzz",
        host="joker123.buzz",
        title="JOKER123 เว็บพนันออนไลน์ที่คุณไว้วางใจ",
        body=thai_html,
        status=200,
    )
    assert thai.verdict is Verdict.INVALID
    assert thai.foreign_markers >= 4

    german_html = """<!doctype html>
    <html lang="de">
      <head><title>Ein- und Auszahlungen bei Polygon Casino</title></head>
      <body>
        <p>Einzahlung und Auszahlung sicher mit Vergleich der Gebühren im Casino.</p>
      </body>
    </html>"""
    german = classify_entry(
        url="https://polygon-casino.com",
        host="polygon-casino.com",
        title="Ein- und Auszahlungen bei Polygon Casino",
        body=german_html,
        status=200,
    )
    assert german.verdict is Verdict.INVALID
    assert german.foreign_markers >= 4


def test_english_ui_indonesian_casino_lobby_with_id_payments_is_valid() -> None:
    html = """<!doctype html>
    <html lang="en-ID">
      <head><title>sand77 - Indonesia Casino Lobby for Mobile Browser Access</title></head>
      <body>
        <h1>sand77 Brings Indonesia Wallets Into One Lobby</h1>
        <p>Gates of Olympus slot, casino roulette, deposit and withdraw with DANA, OVO, GoPay, QRIS.</p>
        <footer>Guide | Independent | Privacy Policy | Terms and Conditions</footer>
      </body>
    </html>"""
    res = classify_entry(
        url="https://sand77.blog",
        host="sand77.blog",
        title="sand77 - Indonesia Casino Lobby for Mobile Browser Access",
        body=html,
        status=200,
    )
    assert res.verdict is Verdict.VALID
    assert res.id_markers >= 6
    assert res.strong_terms >= 5


def test_brand_glued_indonesian_judol_and_id_tld_are_valid() -> None:
    html = """<!doctype html>
    <html lang="id">
      <head><title>SLOT138 : BO Resmi Agen Slot Gacor Proses WD Cepat</title></head>
      <body>
        <p>Link alternatif resmi OLXTOTO dan M77CASINO untuk member setia hari ini.</p>
        <p>Minimal depo 10k via DANA, OVO, GoPay, dan QRIS terpercaya di Indonesia.</p>
      </body>
    </html>"""
    res = classify_entry(
        url="https://slot138.dev",
        host="slot138.dev",
        title="SLOT138 : BO Resmi Agen Slot Gacor Proses WD Cepat",
        body=html,
        status=200,
    )
    assert res.verdict is Verdict.VALID
    assert res.strong_terms >= 4

    id_tld = classify_entry(
        url="https://contohkampus.ac.id/slot88",
        host="contohkampus.ac.id",
        title="SLOT88 Gacor Hari Ini",
        body="<p>Slot gacor maxwin jackpot pragmatic deposit withdraw.</p>",
        status=200,
    )
    assert id_tld.verdict is Verdict.VALID


def test_infrastructure_parked_and_retry_states() -> None:
    assert classify_entry(host="heylink.me", status=200).verdict is Verdict.INVALID
    assert (
        classify_entry(host="lenovototo-cp.xyz.cp.sewakamar88.org", status=200).verdict
        is Verdict.INVALID
    )
    assert (
        classify_entry(
            host="example.com", title="Index of /", body="Directory listing", status=200
        ).verdict
        is Verdict.INVALID
    )
    assert (
        classify_entry(host="ssb-maesa.id", title="Just a moment...", body="", status=200).verdict
        is Verdict.RETRY
    )
    assert classify_entry(host="example.com", status=403).verdict is Verdict.RETRY
    assert classify_entry(host="example.com", status=0).verdict is Verdict.RETRY
