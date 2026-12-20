"""PhishGuard AI: heuristic phishing URL analyzer (standard library only)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "gq", "tk", "ml",
    "cf", "ga", "work", "loan", "icu",
}
KEYWORDS = {
    "login", "signin", "verify", "update", "secure", "account", "bank",
    "confirm", "password", "wallet", "bonus", "giveaway", "claim",
    "suspend", "unlock", "otp",
}
BRANDS = (
    "paypal", "facebook", "instagram", "whatsapp", "telegram", "google",
    "microsoft", "apple", "amazon", "netflix", "binance", "gtbank",
    "opay", "palmpay", "moniepoint", "firstbank", "zenithbank",
)
TWO_PART_SUFFIXES = {
    "co.uk", "com.ng", "org.ng", "gov.ng", "edu.ng", "com.au", "co.za",
}


@dataclass
class Finding:
    points: int
    reason: str


@dataclass
class Result:
    url: str
    score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "score": self.score,
            "verdict": self.verdict,
            "findings": [
                {"points": f.points, "reason": f.reason} for f in self.findings
            ],
        }


def _registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _verdict(score: int) -> str:
    if score >= 60:
        return "High risk"
    if score >= 30:
        return "Suspicious"
    return "Low risk"


def analyze(url: str) -> Result:
    """Score a URL from 0 (no warning signs) to 100 (many warning signs)."""
    raw = url.strip()
    if not raw:
        raise ValueError("empty URL")

    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw))
    parsed = urlparse(raw if has_scheme else "//" + raw)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("could not find a host in the URL")

    findings: list[Finding] = []

    def add(points: int, reason: str) -> None:
        findings.append(Finding(points, reason))

    if has_scheme and parsed.scheme.lower() == "http":
        add(15, "Uses HTTP instead of HTTPS")

    if parsed.username is not None:
        add(25, "Contains '@' so the real host differs from what it looks like")

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        add(30, "Uses a raw IP address instead of a domain name")

    labels = host.split(".")
    if not is_ip:
        if len(labels) > 4:
            add(15, "Has an unusually high number of subdomains")
        if host.count("-") >= 3:
            add(10, "Has many hyphens in the domain name")
        if any(label.startswith("xn--") for label in labels):
            add(20, "Uses punycode (possible look-alike characters)")
        if labels[-1] in SUSPICIOUS_TLDS:
            add(15, f"Uses a TLD often abused in scams (.{labels[-1]})")
        if host in SHORTENERS:
            add(20, "Link shortener hides the real destination")

    try:
        port = parsed.port
    except ValueError:
        port = None
        add(10, "Contains an invalid port number")
    if port not in (None, 80, 443):
        add(10, f"Uses an unusual port ({port})")

    if len(raw) > 100:
        add(10, "Very long URL")

    if raw.count("%") >= 3 and unquote(raw) != raw:
        add(10, "Heavily percent-encoded URL")

    tail = (parsed.path + "?" + parsed.query).lower()
    if re.search(r"https?(://|%3a)", tail):
        add(10, "Contains another URL (possible redirect)")

    text = unquote(host + parsed.path + " " + parsed.query).lower()
    tokens = set(re.split(r"[^a-z0-9]+", text))
    found = sorted(KEYWORDS & tokens)
    if found:
        add(
            min(20, 5 * len(found)),
            "Contains sensitive keywords: " + ", ".join(found),
        )

    if not is_ip:
        base = _registered_domain(host)
        base_label = base.split(".")[0]
        for brand in BRANDS:
            if brand in host and base_label != brand:
                add(30, f"Mentions '{brand}' but the real domain is '{base}'")
                break

    score = min(100, sum(f.points for f in findings))
    return Result(url=raw, score=score, verdict=_verdict(score), findings=findings)
