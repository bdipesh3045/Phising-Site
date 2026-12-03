"""Link analyzer: extraction, offline URL parsing, U1–U10, L1–L2, and the classroom
reputation list (phing.md §5). Links are compared as text and never opened.

The structured per-link result (scheme, hostname, registrable domain, findings with reasons)
adapts the ScanResult idea from Lintshiwe/PhishingScanner (MIT). Its HTTP, DNS, and certificate
checks are deliberately left out. The exact-host list lookup follows Phishing.Database's
host-list model, using a fictional local list.
"""

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from analysis.domains import (
    canonical_host,
    host_in_domain,
    is_ip,
    lookalike_reason,
    organizations,
    organizations_named_in,
    registrable_domain,
    reputation_list,
    subdomain_labels,
    unicode_host,
)
from analysis.models import Coverage, EmailInput, Finding, LinkResult
from analysis.text import basic_fold, clean_soup, mark_block_breaks, skeleton

URL_IN_TEXT = re.compile(r"\bhttps?://[^\s<>\"']+|\bwww\.[^\s<>\"']+", re.IGNORECASE)
TRAILING_PUNCTUATION = ".,;:!?)]}'\"»”’"
# A bare "www." string gets http://, the way mail clients usually turn it into a link.
DEFAULT_SCHEME_FOR_WWW = "http://"
MAX_LINKS = 50
WEB_SCHEMES = ("http", "https")
EXPECTED_PORTS = {"http": 80, "https": 443}
ACTIVE_SCHEMES = ("javascript", "data", "vbscript", "file")
SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
})
MAX_HOSTNAME_CHARS = 50
MAX_SUBDOMAIN_LABELS = 3
MAX_URL_CHARS = 100
# Share of query characters that sit inside %XX escapes.
ENCODING_DENSITY_THRESHOLD = 0.3
PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
NUMERIC_LABEL = re.compile(r"0x[0-9a-f]+|[0-9]+", re.IGNORECASE)
DOMAIN_IN_LABEL = re.compile(
    r"(?:https?://)?((?:[^\W_](?:[\w-]{0,61}[^\W_])?\.)+[^\W\d_]{2,63})\b", re.IGNORECASE
)
MAX_VISIBLE_USERINFO_CHARS = 30


@dataclass(frozen=True)
class Candidate:
    source: str
    label: str | None
    raw: str


def _text_urls(text: str, source: str) -> list[Candidate]:
    return [Candidate(source, None, m.group(0).rstrip(TRAILING_PUNCTUATION)) for m in URL_IN_TEXT.finditer(text)]


def extract(email: EmailInput) -> tuple[list[Candidate], int]:
    """Return (candidates, number of body links dropped by the combined limit)."""
    body: list[Candidate] = []
    if email.body_format == "html":
        soup = clean_soup(email.body)
        anchors = soup.find_all(["a", "area"], href=True)
        # Read every anchor before removing any: unclosed <a> tags nest, and removing an
        # outer anchor first would also destroy the inner ones still waiting in the list.
        for anchor in anchors:
            label = " ".join(anchor.get_text(" ").split()) or anchor.get("alt") or None
            body.append(Candidate("Message body (HTML link)", label, str(anchor["href"]).strip()))
        for anchor in anchors:
            if not anchor.decomposed:
                anchor.decompose()  # its visible text is the label, not another destination
        mark_block_breaks(soup)
        body += _text_urls(soup.get_text(" "), "Message body (text)")
    else:
        body += _text_urls(email.body, "Message body (text)")

    unique = list(dict.fromkeys(body))  # drop only identical source + label + destination
    manual = [Candidate(f"Extra links (line {n})", None, url) for n, url in enumerate(email.manual_urls, 1)]
    room = MAX_LINKS - len(manual)  # manual URLs (at most 20) always keep their place
    return unique[:room] + manual, max(0, len(unique) - room)


def _masked(raw: str, netloc: str) -> str:
    userinfo, at, _ = netloc.rpartition("@")
    if not at:
        return raw
    username, colon, _password = userinfo.partition(":")
    visible = "****" if colon or len(username) > MAX_VISIBLE_USERINFO_CHARS else username
    return raw.replace(userinfo + "@", visible + "@", 1)


def _shown(ascii_host: str) -> str:
    unicode_form = unicode_host(ascii_host)
    return ascii_host if unicode_form == ascii_host else f"{ascii_host} ({unicode_form})"


def _limited(candidate: Candidate, scheme: str, note: str, findings=()) -> LinkResult:
    return LinkResult(candidate.source, candidate.label, candidate.raw, scheme, None, None, None, tuple(findings), "limited", note)


def _finding(rule_id: str, candidate: Candidate, evidence: str, reason: str, category: str = "suspicious_url") -> Finding:
    return Finding(rule_id, category, candidate.source, evidence, reason)


def _host_findings(c: Candidate, host: str, registrable: str | None) -> list[Finding]:
    findings = []
    if any(not ch.isascii() for ch in unicode_host(host)) or any(l.startswith("xn--") for l in host.split(".")):
        findings.append(_finding("U4", c, f"{host} · shown as {unicode_host(host)}",
            "Internationalized hostname. Compared in its ASCII (Punycode) form. Legitimate internationalized names exist, so review it."))
    tokens = {skeleton(token) for token in re.split(r"[.-]", unicode_host(host)) if token}
    for org in organizations():
        if any(host_in_domain(host, domain) for domain in org.domains):
            continue
        resemblance = lookalike_reason(host, org)
        if tokens & set(org.brand_labels) or resemblance:
            findings.append(_finding("U5", c, f"{_shown(host)} · {org.name} uses {', '.join(org.domains)}",
                f"The hostname {resemblance or 'contains the brand ' + org.brand_labels[0]} but belongs to {registrable or 'another domain'}."))
    if len(host) > MAX_HOSTNAME_CHARS:
        findings.append(_finding("U6", c, f"{len(host)} characters", f"Hostname longer than {MAX_HOSTNAME_CHARS} characters."))
    if (depth := len(subdomain_labels(host))) > MAX_SUBDOMAIN_LABELS:
        findings.append(_finding("U6", c, f"{depth} subdomain labels", f"More than {MAX_SUBDOMAIN_LABELS} subdomain labels."))
    if host in SHORTENERS:
        findings.append(_finding("U8", c, host, "Known link shortener. The real destination is hidden and was not resolved."))
    meta, listed = reputation_list()
    if host in listed:
        findings.append(_finding("R1", c, f"{host} · {meta['source']} · version {meta['version']}",
            "Matched classroom indicator list. This is evidence only for that fictional list."))
    return findings


def _structure_findings(c: Candidate, url: str, parts, scheme: str, port: int | None) -> list[Finding]:
    findings = []
    if "@" in parts.netloc:
        findings.append(_finding("U3", c, f"Destination host: {parts.hostname}",
            "User information before @ in the address can make a link look like it goes somewhere else."))
    if len(url) > MAX_URL_CHARS:
        findings.append(_finding("U7", c, f"{len(url)} characters", f"URL longer than {MAX_URL_CHARS} characters."))
    if parts.query:
        density = 3 * len(PERCENT_ESCAPE.findall(parts.query)) / len(parts.query)
        if density > ENCODING_DENSITY_THRESHOLD:
            findings.append(_finding("U7", c, f"{density:.0%} of the query is percent-encoded",
                f"Dense percent encoding in the query (over {ENCODING_DENSITY_THRESHOLD:.0%})."))
        nested = [v for _, v in parse_qsl(parts.query) if "://" in v or v.lower().startswith("www.")]
        if nested:
            findings.append(_finding("U7", c, nested[0][:120], "A query value contains another URL (possible redirect)."))
    if port is not None and port != EXPECTED_PORTS[scheme]:
        findings.append(_finding("U9", c, f"port {port}", f"Unusual port for {scheme}."))
    return findings


def _label_findings(c: Candidate, host: str, registrable: str | None) -> list[Finding]:
    if not c.label:
        return []
    findings = []
    shown = DOMAIN_IN_LABEL.search(basic_fold(c.label))
    label_host = canonical_host(shown.group(1)) if shown else None
    label_domain = registrable_domain(label_host) if label_host else None
    if label_domain and (is_ip(host) or label_domain != registrable):
        findings.append(_finding("L1", c, f"Label shows {label_domain} · link opens {_shown(host)}",
            "The visible link text names one domain but the link goes to another.", "misleading_destination"))
    for org in organizations_named_in(c.label):
        if not any(host_in_domain(host, domain) for domain in org.domains):
            findings.append(_finding("L2", c, f"Label names {org.name} · link opens {_shown(host)}",
                f"The link text claims {org.name}, but the destination is not {', '.join(org.domains)}.", "misleading_destination"))
    return findings


def inspect(c: Candidate) -> LinkResult:
    url = DEFAULT_SCHEME_FOR_WWW + c.raw if c.raw.lower().startswith("www.") else c.raw
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        hostname, port = (parts.hostname, parts.port) if scheme in WEB_SCHEMES else (None, None)
    except ValueError:
        return _limited(c, "", "Malformed URL. It was not inspected.")
    if scheme in ACTIVE_SCHEMES:
        return _limited(c, scheme, "Active or local-file scheme. Treated as data; no host checks.",
            [_finding("U10", c, f"{scheme}: link", "Links with this scheme can run code or open local files.")])
    if not scheme:
        return _limited(c, "", "Relative link with no host. It was not inspected.")
    if scheme not in WEB_SCHEMES:
        return _limited(c, scheme, f"Not a web link ({scheme}:). It was not inspected.")
    if not hostname:
        return _limited(c, scheme, "No hostname. It was not inspected.")

    destination = _masked(c.raw, parts.netloc)
    findings = []
    if scheme == "http":
        findings.append(_finding("U1", c, "http://", "Plain HTTP link (informational; HTTPS describes the connection, not the site).", "context"))
    if is_ip(hostname):
        host, registrable = hostname, None
        findings.append(_finding("U2", c, hostname, "The link points to an IP address instead of a domain name."))
    elif all(NUMERIC_LABEL.fullmatch(label) for label in hostname.split(".")):
        host, registrable = hostname, None
        findings.append(_finding("U2", c, hostname, "Unusual numeric host form. Some software reads it as an IP address; the exact target is uncertain."))
    else:
        host = canonical_host(hostname)
        if host is None:
            return LinkResult(c.source, c.label, destination, scheme, None, None, None, (), "limited", "Hostname is not a valid domain name. It was not inspected.")
        registrable = registrable_domain(host)
        findings += _host_findings(c, host, registrable)
    findings += _structure_findings(c, url, parts, scheme, port)
    findings += _label_findings(c, host, registrable)
    unicode_form = unicode_host(host)
    return LinkResult(
        c.source, c.label, destination, scheme, host, unicode_form if unicode_form != host else None,
        registrable, tuple(findings), "completed",
        "" if any(f.category != "context" for f in findings) else "No indicators found in the checks performed.",
    )


def analyze(email: EmailInput) -> tuple[tuple[LinkResult, ...], tuple[Coverage, ...]]:
    candidates, dropped = extract(email)
    if not candidates:
        none = "No links in the message and no extra links submitted."
        return (), (Coverage("Links (U1–U10, L1–L2)", "not provided", none), Coverage("Classroom reputation list", "not provided", none))
    results = tuple(inspect(c) for c in candidates)
    limited = sum(r.status == "limited" for r in results)
    notes = [f"Inspected {len(results) - limited} of {len(results)} links offline."]
    if limited:
        notes.append(f"{limited} could not be fully inspected (see the link cards).")
    if dropped:
        notes.append(f"{dropped} more body links were over the {MAX_LINKS}-link limit and were not inspected.")
    meta, _ = reputation_list()
    return results, (
        Coverage("Links (U1–U10, L1–L2)", "limited" if limited or dropped else "completed", " ".join(notes)),
        Coverage("Classroom reputation list", "completed",
            f"Exact host lookup in {meta['source']}, version {meta['version']}. A miss adds no points and does not show a link is safe."),
    )
