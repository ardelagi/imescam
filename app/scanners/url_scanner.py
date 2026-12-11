"""URL extraction and static analysis. URLs are NEVER fetched or opened."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from app.core.enums import Category
from app.core.models import Signal, UrlInfo, UrlScanResult, combine_weights
from app.scanners.text_scanner import normalize_text

_SCHEME_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'`|]+")
# Bare domains like "dlscord-gift.com/xyz" (common in scam messages that avoid "https://")
_BARE_DOMAIN = re.compile(
    r"(?i)(?<![@\w./-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|gg|gift|gifts|xyz|top|click|link|site|online|store|shop|ru|cn|tk|ml|ga|cf|gq|"
    r"icu|cyou|sbs|rest|monster|info|io|me|co|id|cc|pw|live|app|dev|fun|space|website|win|bid|buzz|"
    r"lol|zip|mov|ly|gl|gd|to|sh|at|su)(?:/[^\s<>\"'`|]*)?)(?![\w-])"
)
_TRAILING = ".,;:!?)]}>'\""

DEFAULT_SAFE_DOMAINS: frozenset[str] = frozenset({
    "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discord.gift",
    "discord.new", "discordstatus.com",
    "fivem.net", "cfx.re", "tebex.io", "redm.net", "rockstargames.com",
    "youtube.com", "youtu.be", "twitch.tv", "tiktok.com", "instagram.com", "facebook.com", "fb.watch",
    "x.com", "twitter.com", "github.com", "githubusercontent.com", "google.com", "imgur.com",
    "medal.tv", "streamable.com", "gyazo.com", "prnt.sc", "spotify.com", "reddit.com",
    "steampowered.com", "steamcommunity.com", "store.steampowered.com",
})

# Brands that scammers imitate -> their legitimate registered domains.
PROTECTED_BRANDS: dict[str, tuple[str, ...]] = {
    "discord": ("discord.com", "discord.gg", "discordapp.com", "discord.gift", "discordapp.net",
                "discord.media", "discord.new", "discordstatus.com"),
    "steamcommunity": ("steamcommunity.com",),
    "steampowered": ("steampowered.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "fivem": ("fivem.net",),
    "cfx": ("cfx.re",),
    "tebex": ("tebex.io",),
    "nitro": ("discord.com",),
    "paypal": ("paypal.com",),
    "binance": ("binance.com",),
    "metamask": ("metamask.io",),
    "dana": ("dana.id",),
    "gopay": ("gopay.co.id",),
    "shopeepay": ("shopee.co.id",),
    "ovo": ("ovo.id",),
}

URL_SHORTENERS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "cutt.ly", "s.id", "t.co", "goo.gl", "is.gd", "shorturl.at", "rb.gy",
    "ow.ly", "rebrand.ly", "t.ly", "tiny.cc", "v.gd", "shorte.st", "adf.ly", "linktr.ee", "bitly.com",
})

SUSPICIOUS_TLDS: frozenset[str] = frozenset({
    "xyz", "top", "click", "gift", "gifts", "tk", "ml", "ga", "cf", "gq", "icu", "cyou", "sbs", "rest",
    "monster", "pw", "buzz", "win", "bid", "lol", "zip", "mov", "ru", "su",
})

SUSPICIOUS_PATH_WORDS = ("nitro", "gift", "airdrop", "claim", "verify", "login", "free", "giveaway",
                         "wallet", "connect", "promo", "reward", "steam", "auth", "oauth2", "qr")

# Two-level public suffixes common for the audience (small, explicit list).
_MULTI_LABEL_SUFFIXES = ("co.id", "or.id", "web.id", "my.id", "biz.id", "ac.id", "go.id",
                         "co.uk", "com.br", "com.au", "com.sg", "com.my")

_CONFUSABLE = str.maketrans({"0": "o", "1": "i", "l": "i", "|": "i", "!": "i", "3": "e", "4": "a", "@": "a",
                             "5": "s", "$": "s", "7": "t", "8": "b"})


def skeleton(value: str) -> str:
    """Fold visually confusable characters so 'dlscord', 'd1scord', 'dіscord' compare equal to 'discord'."""
    return value.lower().translate(_CONFUSABLE).replace("rn", "m").replace("vv", "w")


def _levenshtein(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        best = cur[0]
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            best = min(best, cur[j])
        if best > limit:
            return limit + 1
        prev = cur
    return prev[-1]


def registered_domain(host: str) -> str:
    labels = host.split(".")
    for suffix in _MULTI_LABEL_SUFFIXES:
        if host.endswith("." + suffix) and len(labels) >= 3:
            return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def domain_matches(host: str, domains: Iterable[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def normalize_host(raw_host: str) -> tuple[str, bool]:
    """Lowercase, strip port/dots, decode IDNA. Returns (host, was_punycode_or_unicode)."""
    host = raw_host.strip().strip(".").lower()
    if host.startswith("[") and "]" in host:
        return host[1: host.index("]")], False
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    special = False
    if any(ord(ch) > 127 for ch in host):
        special = True
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    if "xn--" in host:
        special = True
    return host, special


class UrlScanner:
    def __init__(self, max_urls: int = 10) -> None:
        self.max_urls = max_urls

    def extract(self, text: str) -> list[str]:
        text = normalize_text(text)
        found: list[str] = []
        spans: list[tuple[int, int]] = []
        for m in _SCHEME_URL.finditer(text):
            found.append(m.group(0).rstrip(_TRAILING))
            spans.append(m.span())
        for m in _BARE_DOMAIN.finditer(text):
            if any(s <= m.start() < e for s, e in spans):
                continue
            found.append(m.group(1).rstrip(_TRAILING))
        unique: list[str] = []
        for url in found:
            if url and url not in unique:
                unique.append(url)
        return unique

    def scan(
        self,
        text: str,
        *,
        extra_urls: Iterable[str] = (),
        allow_domains: Iterable[str] = (),
        deny_domains: Iterable[str] = (),
    ) -> UrlScanResult:
        result = UrlScanResult()
        urls = self.extract(text)
        for extra in extra_urls:
            if extra and extra not in urls:
                urls.append(extra)
        if len(urls) > self.max_urls:
            result.truncated = True
            result.signals.append(Signal(
                "url_flood", 0.3, f"{len(urls)} URLs in one message (limit {self.max_urls})", "url",
                Category.SPAM_SCAM,
            ))
            urls = urls[: self.max_urls]

        allow = set(DEFAULT_SAFE_DOMAINS) | {d.lower().strip() for d in allow_domains}
        deny = {d.lower().strip() for d in deny_domains}
        seen_codes: set[tuple[str, str]] = set()

        def add(code: str, weight: float, detail: str, category: Category, host: str) -> None:
            if (code, host) in seen_codes:
                return
            seen_codes.add((code, host))
            result.signals.append(Signal(code, weight, detail, "url", category))

        for raw in urls:
            candidate = raw if "://" in raw else f"http://{raw}"
            try:
                parts = urlsplit(candidate[:2048])
                netloc = parts.netloc
            except ValueError:
                add("malformed_url", 0.2, "Malformed URL", Category.MALICIOUS_URL, raw[:60])
                continue
            userinfo = ""
            if "@" in netloc:
                userinfo, netloc = netloc.rsplit("@", 1)
            host, special = normalize_host(netloc)
            if not host:
                continue
            reg = registered_domain(host)
            info = UrlInfo(original=raw[:300], host=host, registered_domain=reg)
            info.denylisted = domain_matches(host, deny)
            info.allowlisted = not info.denylisted and domain_matches(host, allow)
            result.urls.append(info)

            if info.denylisted:
                add("denylisted_domain", 0.9, f"Domain {reg} is on the moderator deny list",
                    Category.MALICIOUS_URL, host)
                continue
            if info.allowlisted:
                continue

            if userinfo:
                add("url_userinfo", 0.5, "URL hides real host behind user@host syntax",
                    Category.PHISHING, host)
            try:
                ipaddress.ip_address(host)
                add("ip_host", 0.4, "Link points to a raw IP address", Category.MALICIOUS_URL, host)
            except ValueError:
                pass
            if special:
                add("punycode_domain", 0.45, f"Internationalized/punycode domain {host}",
                    Category.PHISHING, host)
            if reg in URL_SHORTENERS:
                add("url_shortener", 0.25, f"URL shortener {reg} hides the destination",
                    Category.MALICIOUS_URL, host)

            lookalike = self._lookalike(host, reg)
            if lookalike:
                add("lookalike_domain", 0.7, f"{reg} imitates {lookalike}", Category.PHISHING, host)

            tld = reg.rsplit(".", 1)[-1]
            if tld in SUSPICIOUS_TLDS:
                add("suspicious_tld", 0.2, f"High-abuse TLD .{tld}", Category.MALICIOUS_URL, host)

            path_blob = f"{host} {parts.path} {parts.query}".lower()
            words = [w for w in SUSPICIOUS_PATH_WORDS if w in path_blob]
            if words:
                weight = 0.3 if len(words) >= 2 else 0.15
                category = Category.FAKE_NITRO if "nitro" in words else Category.PHISHING
                add("suspicious_url_keywords", weight,
                    f"Lure keywords in unknown link: {', '.join(words[:4])}", category, host)

        result.score = combine_weights(result.signals)
        return result

    @staticmethod
    def _lookalike(host: str, reg: str) -> str | None:
        """Detect brand imitation: typos, digit swaps, brand + extra words, brand as subdomain."""
        folded = skeleton(reg.split(".")[0])
        tokens = re.split(r"[-_.]", skeleton(host))
        for brand, legit in PROTECTED_BRANDS.items():
            if domain_matches(host, legit):
                return None
        for brand, legit in PROTECTED_BRANDS.items():
            if len(brand) < 4:
                continue
            sk = skeleton(brand)
            if folded == sk or (len(brand) >= 5 and _levenshtein(folded, sk, 2) <= (1 if len(brand) <= 6 else 2)):
                return legit[0]
            if len(brand) >= 5 and sk in folded and folded != sk:
                return legit[0]
            if sk in tokens[:-2]:  # brand used as a subdomain of a foreign domain
                return legit[0]
        return None
