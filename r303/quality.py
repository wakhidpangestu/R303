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

Two further classes are rejected outright because a reviewer would never accept them as a
gambling site, and the lexicon cannot tell:

* **shorteners / link-in-bio aggregators** (`many.link`, `heylink.me`, `rebrand.ly`,
  `telegram.me`, ...) -- infrastructure, not a gambling operation.
* **parked / directory-listing / non-gambling pages** -- measured on a live batch, 16 of 100
  selected roots were a real business site, an "Index of /" listing, or a redirect stub.

Tiers
    A  deep content page  - article/category/game/promo content; strongest evidence
    B  top-level page     - a real named page one level deep (e.g. /promotion)
    C  weak               - legal, account, language switch, technical entry file,
                            shortener/aggregator host, or parked/listing page
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# Hosts that are link infrastructure, never the gambling operation itself. A shortener can
# redirect to judol content, but the recorded entry is the shortener -- a reviewer rejects it.
SHORTENER_HOSTS: frozenset[str] = frozenset({
    "many.link", "heylink.me", "linktr.ee", "linksta.cc", "bio.link", "taplink.cc",
    "rebrand.ly", "bit.ly", "tinyurl.com", "ln.run", "cutt.ly", "t.ly", "s.id",
    "telegram.me", "t.me", "wa.me", "carrd.co", "msha.ke", "beacons.ai", "linkpop.com",
    "solo.to", "linkin.bio", "tap.bio", "shor.by", "shorturl.at", "is.gd", "v.gd",
    "rb.gy", "tiny.one", "clck.ru", "goo.gl", "ow.ly", "buff.ly", "snip.ly",
})

# Same idea under a path that announces itself as a shortener/redirect service.
_SHORTENER_PATH = re.compile(
    r"/(?:free-?url-?shortener|url-?shortener|shortlink|short-?link|link-?in-?bio|biolink|"
    r"yourownurlshortener|yourls)(?:/|$)", re.I)

# Pages that are technically live but carry no gambling evidence of their own.
_PARKED_OR_LISTING = re.compile(
    r"(?:^index of /|^\s*index of|directory listing|coming soon|under construction|"
    r"domain (?:is )?for sale|this domain|parked (?:domain|page)|"
    r"default web (?:page|site)|welcome to nginx|apache2? (?:ubuntu|debian) default)", re.I)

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
    hard_reject: bool = False

    @property
    def is_weak(self) -> bool:
        return self.tier == "C"


# Public alias so callers referring to PathGrade or EntryQuality both work.
PathGrade = EntryQuality


def classify_path(
    path: str,
    *,
    is_app_shell: bool = False,
    host: str = "",
    title: str = "",
) -> EntryQuality:
    """Score one recorded entry by how much it actually evidences a judol operation.

    ``host`` and ``title`` are optional but strongly recommended: without them the gate cannot
    reject a shortener host or a parked/non-gambling page, which is exactly how a live batch
    shipped 24 unusable entries out of 100.
    """
    p = (path or "").strip() or "/"
    h = (host or "").strip().lower().removeprefix("www.")
    t = (title or "").strip()

    # A shortener or link-in-bio service is not the gambling operation, even when it
    # redirects to one. A reviewer opening the recorded URL sees the shortener.
    if (h and h in SHORTENER_HOSTS) or _SHORTENER_PATH.search(p):
        return EntryQuality("C", 15, "shortener/link-in-bio host - not a gambling site", hard_reject=True)
    if t and _SHORTENER_PATH.search(t):
        return EntryQuality("C", 20, "page announces itself as a shortener", hard_reject=True)

    # Live but not a gambling page: directory listings, parked domains, redirect stubs.
    if t and _PARKED_OR_LISTING.search(t):
        return EntryQuality("C", 20, "parked/directory-listing page - no gambling content", hard_reject=True)
    if p.rstrip("/").lower().endswith("/index of /"):
        return EntryQuality("C", 20, "directory listing", hard_reject=True)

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


def is_weak_evidence(
    path: str,
    *,
    is_app_shell: bool = False,
    host: str = "",
    title: str = "",
) -> bool:
    return classify_path(path, is_app_shell=is_app_shell, host=host, title=title).is_weak
