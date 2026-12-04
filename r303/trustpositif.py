"""TrustPositif / Komdigi community blocklist cache and fast domain lookup."""

from __future__ import annotations

import logging
from pathlib import Path

import httpx

from r303.config import settings

logger = logging.getLogger(__name__)

DEFAULT_TRUSTPOSITIF_MIRRORS: tuple[str, ...] = (
    "https://raw.githubusercontent.com/alsyundawy/TrustPositif-Archive2/main/alsyundawy_gambling.txt",
    "https://raw.githubusercontent.com/alsyundawy/TrustPositif-Archive/main/alsyundawy_gambling.txt",
    "https://raw.githubusercontent.com/alsyundawy/TrustPositif-Archive/main/alsyundawy_blacklist_v2.txt",
)


SHARED_CLOUD_ROOT_DOMAINS: frozenset[str] = frozenset({
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "github.io",
    "gitlab.io",
    "surge.sh",
    "blogspot.com",
    "wordpress.com",
    "webflow.io",
    "canva.site",
    "my.canva.site",
    "carrd.co",
})


class TrustPositifCache:
    """Fast O(1) lookup against cached Indonesian TrustPositif domain list."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self.cache_path = cache_path or settings.trustpositif_path
        self._domains: set[str] = set()
        self._loaded = False

    def load(self) -> int:
        self._domains.clear()
        if self.cache_path.is_file():
            with self.cache_path.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    cleaned = line.strip().lower()
                    if not cleaned or cleaned.startswith(("#", "!", ";")):
                        continue
                    # Support hosts-file format ("0.0.0.0 domain.tld" or "127.0.0.1 domain.tld")
                    parts = cleaned.split()
                    domain = parts[-1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
                    domain = domain.lstrip("*.").rstrip(".")
                    if "." in domain:
                        self._domains.add(domain)
        self._loaded = True
        return len(self._domains)

    def is_blocked(self, host: str, root_domain: str = "") -> bool:
        if not self._loaded:
            self.load()
        h = host.lower().rstrip(".")
        if h in self._domains:
            return True
        if h.startswith("www.") and h[4:] in self._domains:
            return True
        rd = root_domain.lower().rstrip(".")
        if rd and rd not in SHARED_CLOUD_ROOT_DOMAINS and rd in self._domains:
            return True
        return False

    def sync(self, timeout: float = 20.0) -> dict[str, int | str]:
        """Download public TrustPositif mirror list safely; never crashes on network errors."""
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        domains: set[str] = set()
        used_source = "none"

        with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "R303/1.0"}) as client:
            for url in DEFAULT_TRUSTPOSITIF_MIRRORS:
                try:
                    resp = client.get(url)
                    if resp.status_code != 200 or not resp.text:
                        continue
                    for line in resp.text.splitlines():
                        cleaned = line.strip().lower()
                        if not cleaned or cleaned.startswith(("#", "!", ";")):
                            continue
                        parts = cleaned.split()
                        domain = parts[-1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
                        domain = domain.lstrip("*.").rstrip(".")
                        if "." in domain and len(domain) <= 253:
                            domains.add(domain)
                    if domains:
                        used_source = url
                        break
                except Exception as exc:
                    logger.warning("TrustPositif mirror failed (%s): %s", url, exc)

        if domains:
            self.cache_path.write_text("\n".join(sorted(domains)) + "\n", encoding="utf-8")
            self._domains = domains
            self._loaded = True
            return {"count": len(domains), "source": used_source, "status": "synced"}

        existing_count = self.load()
        return {"count": existing_count, "source": "local_cache", "status": "fallback"}
