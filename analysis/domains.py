"""Hostname canonicalization, registrable domains, and the fictional organization catalog.

Every comparison in the app goes through canonical_host(), so From, Reply-To, links,
the catalog, and the reputation list share one IDNA (UTS #46) representation.
"""

import ipaddress
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import idna
import tldextract

from analysis.text import fold, skeleton

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Bundled Public Suffix List only (no network). Reserved test TLDs count as suffixes.
EXTRACT = tldextract.TLDExtract(
    cache_dir=None, suffix_list_urls=(), extra_suffixes=["example", "test", "invalid"]
)
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
CLOSE_SPELLING_MAX_EDITS = 2
CLOSE_SPELLING_MIN_LENGTH = 6
# Digit-for-letter swaps seen in look-alike domains ("app1e", "micros0ft", "g00gle").
# "1" can stand for either "l" or "i", so both readings are tried.
DIGIT_SWAPS = (
    str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"}),
    str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"}),
)


@dataclass(frozen=True)
class Organization:
    name: str
    aliases: tuple[str, ...]
    domains: tuple[str, ...]
    # Hostname tokens that count as this brand. None means "first label of each domain".
    labels: tuple[str, ...] | None = None

    @property
    def brand_labels(self) -> tuple[str, ...]:
        if self.labels is not None:
            return self.labels
        return tuple(domain.split(".")[0] for domain in self.domains)


def canonical_host(host: str) -> str | None:
    """Lowercase ASCII (A-label) form of a hostname, or None when it is not a valid name."""
    host = host.strip().rstrip(".")
    if not host:
        return None
    try:
        ascii_host = idna.encode(host, uts46=True).decode("ascii")
    except idna.IDNAError:
        return None
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(l) for l in labels):
        return None
    return ascii_host


def unicode_host(ascii_host: str) -> str:
    try:
        return idna.decode(ascii_host)
    except idna.IDNAError:
        return ascii_host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def registrable_domain(ascii_host: str) -> str | None:
    if is_ip(ascii_host):
        return None
    return EXTRACT(ascii_host).top_domain_under_public_suffix or None


def subdomain_labels(ascii_host: str) -> list[str]:
    subdomain = EXTRACT(ascii_host).subdomain
    return subdomain.split(".") if subdomain else []


def host_in_domain(ascii_host: str, domain: str) -> bool:
    """True for the domain itself or a subdomain at a DNS label boundary."""
    return ascii_host == domain or ascii_host.endswith("." + domain)


def edit_distance(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def lookalike_reason(ascii_host: str, org: Organization) -> str | None:
    """Explain why a host resembles an organization's domain, if it does."""
    registrable = registrable_domain(ascii_host)
    if not registrable or any(host_in_domain(ascii_host, d) for d in org.domains):
        return None
    label = unicode_host(registrable).split(".")[0]
    # Check the whole label and each hyphen-separated part: "paypa1-support" hides "paypa1".
    parts = dict.fromkeys([label, *(p for p in label.split("-") if p)])
    for brand in org.brand_labels:
        for part in parts:
            if part == brand:
                continue  # an exact brand token is reported by the caller as "contains the brand"
            if skeleton(part) == brand:
                return f"uses look-alike characters for {brand}"
            if any(part.translate(swap) == brand for swap in DIGIT_SWAPS):
                return f"swaps letters for digits to imitate {brand}"
            if len(brand) >= CLOSE_SPELLING_MIN_LENGTH and 0 < edit_distance(part, brand) <= CLOSE_SPELLING_MAX_EDITS:
                return f"is a close spelling of {brand}"
    return None


# The fictional classroom catalog, then the offline list of commonly impersonated brands.
CATALOG_FILES = ("organizations.json", "brands.json")


@lru_cache(maxsize=1)
def organizations() -> tuple[Organization, ...]:
    orgs = []
    for filename in CATALOG_FILES:
        raw = json.loads((DATA_DIR / filename).read_text("utf-8"))
        for org in raw["organizations"]:
            labels = org.get("labels")
            orgs.append(Organization(
                org["name"],
                tuple(org["aliases"]),
                tuple(canonical_host(d) for d in org["domains"]),
                tuple(labels) if labels is not None else None,
            ))
    return tuple(orgs)


def lookalike_organizations(ascii_host: str) -> tuple[tuple[Organization, str], ...]:
    """Catalog organizations whose domain this host imitates, with the reason for each."""
    return tuple((org, reason) for org in organizations() if (reason := lookalike_reason(ascii_host, org)))


def organizations_named_in(text: str) -> tuple[Organization, ...]:
    """Catalog organizations whose alias appears as whole words in the text."""
    folded = fold(text)
    return tuple(
        org
        for org in organizations()
        if any(re.search(rf"(?<!\w){re.escape(fold(alias))}(?!\w)", folded) for alias in org.aliases)
    )


@lru_cache(maxsize=1)
def reputation_list() -> tuple[dict, frozenset[str]]:
    raw = json.loads((DATA_DIR / "reputation_examples.json").read_text("utf-8"))
    hosts = frozenset(filter(None, (canonical_host(entry["host"]) for entry in raw["hosts"])))
    return {"source": raw["source"], "version": raw["version"]}, hosts
