"""Entry quality gate: refuse to spend submit slots on pages a reviewer will reject.

The hackathon is scored only on entries the committee marks **Valid**. Every submission of a
structurally weak page is not neutral -- it costs a slot in a 20-link post and dilutes the
batch. Automatic gambling-lexicon scoring cannot see the difference, because a gambling
site's footer carries "slot / togel / deposit" on *every* page, including:

    /privacy-policy   /terms   /contact-us   /register   /login
    /forgot/password  /support /lang/id      /index.php  /Home.html

Those pages are genuinely part of a judol site, but they are not themselves evidence of an
illegal gambling operation. This module classifies every candidate by the *shape of its path*
and gives each a confidence tier, so batching prefers real content pages and the weak ones
never lead a post.

Tiers
    A  deep content page  - article/category/game/promo content; strongest evidence
    B  top-level page     - a real named page one level deep (e.g. /promotion)
    C  weak               - legal, account, language switch, or technical entry file
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# Pages that exist on every site and prove nothing about the operation itself.
_LEGAL_ACCOUNT = re.compile(
    r"(?:^|/)(?:privacy(?:[-_]?policy)?|terms?(?:[-_]?(?:of|and)[-_]?(?:service|use))?|"
    r"policy|disclaimer|cookie(?:s|[-_]policy)?|gdpr|ccpa|"
    r"about(?:[-_]?us)?|tentang(?:[-_]kami)?|contact(?:[-_]?us)?|kontak|"
    r"faq|help|support|bantuan|careers?|jobs?|lowongan|"
    r"register|registration|daftar|signup|sign[-_]?up|"
    r"login|log[-_]?in|masuk|signin|sign[-_]?in|"
    r"forgot(?:[-_/]?password)?|lupa[-_]?password|password(?:[-_/]?reset)?|reset|"
    r"logout|log[-_]?out|keluar|signout|"
    r"sitemap(?:\.xml)?|robots\.txt|404|error|maintenance)(?:$|[/?.])", re.I)

# Language/region routing prefixes: the same page under a locale segment.
_LOCALE = re.compile(
    r"^/(?:lang|language|locale|i18n|l10n)/|"
    r"^/(?:id|en|en[-_]us|en[-_]gb|ms|zh|zh[-_]cn|ko|ja|th|vi|ar|hi|ru|pt|es)(?:/|$)", re.I)

# Server-rendered entry files that just re-serve the home shell.
_TECHNICAL = re.compile(
    r"^/index\.(?:html?|php|aspx?|jsp)$|"
    r"^/(?:home|default|main|start)\.(?:html?|php|aspx?|jsp)$|"
    r"^/(?:api|assets?|static|cdn|js|css|images?|img|fonts?|media)/", re.I)

# Strong positive signals: real gambling product/content surface.
_CONTENT = re.compile(
    r"slot|togel|toto|casino|judi|gacor|maxwin|jackpot|bonus|promo|prediksi|"
    r"rtp|bet|taruhan|bola|sports?book|poker|live[-_]?casino|fish|tembak|ikan|"
    r"game|lobby|provider|pragmatic|habanero|pg[-_]?soft|joker|"
    r"article|artikel|berita|news|blog|kategori|category|category/|tag/|page/",
    re.I)

# File extensions that are still pages (server-rendered sites), not assets.
_PAGE_EXT = re.compile(r"\.(?:html?|php|aspx?|jsp)$", re.I)


@dataclass(frozen=True, slots=True)
class EntryQuality:
    tier: str            # "A" | "B" | "C"
    confidence: int      # 0-100, drives batching priority
    reason: str

    @property
    def is_weak(self) -> bool:
        return self.tier == "C"


def classify_path(path: str, *, is_app_shell: bool = False) -> EntryQuality:
    """Score one recorded path by how much it actually evidences a judol operation."""
    p = (path or "").strip() or "/"

    if _LEGAL_ACCOUNT.search(p):
        return EntryQuality("C", 30, "legal/account page - not gambling content")
    if _LOCALE.search(p):
        return EntryQuality("C", 35, "language-route duplicate of another page")
    if _TECHNICAL.search(p) and not _CONTENT.search(p):
        return EntryQuality("C", 40, "technical entry file, re-serves the shell")

    depth = p.strip("/").count("/")
    has_content = bool(_CONTENT.search(p))
    is_file = bool(_PAGE_EXT.search(p))

    if is_app_shell:
        # Rendered the site's own shell rather than its own document: weaker, but the
        # recorded form still differs and the route is real.
        return EntryQuality("B", 60, "app-shell route (no distinct document)")

    if has_content and depth >= 1:
        return EntryQuality("A", 95, "deep content page with gambling/product signal")
    if has_content:
        return EntryQuality("A", 88, "top-level gambling page")
    if depth >= 2:
        return EntryQuality("B", 72, "deep page, no direct lexicon signal")
    if is_file:
        return EntryQuality("B", 65, "static page file")
    return EntryQuality("B", 70, "top-level page")


def is_weak_evidence(path: str, *, is_app_shell: bool = False) -> bool:
    return classify_path(path, is_app_shell=is_app_shell).is_weak
