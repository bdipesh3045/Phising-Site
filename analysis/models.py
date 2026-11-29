"""Immutable records shared by the parser, analyzers, scorer, and template (phing.md §2)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Address:
    display_name: str
    address: str  # as submitted: local@domain
    domain: str  # canonical ASCII (IDNA UTS #46) hostname used for every comparison


@dataclass(frozen=True)
class Upload:
    """A request-scoped attachment held in memory."""

    filename: str
    data: bytes


@dataclass(frozen=True)
class EmailInput:
    sender: Address
    reply_to: Address | None
    subject: str  # decoded when the submitted subject used RFC 2047 encoded-words
    subject_was_encoded: bool
    body: str
    body_format: str  # "text" or "html"
    manual_urls: tuple[str, ...]
    attachments: tuple[Upload, ...]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    source: str
    evidence: str
    reason: str
    severity: str | None = None  # attachment findings only: "medium" or "high"
    match: str | None = None  # matched phrase, highlighted inside the evidence on the page


@dataclass(frozen=True)
class LinkResult:
    source: str
    label: str | None  # anchor text, when the link came from an HTML anchor
    destination: str  # submitted destination, with any user information masked
    scheme: str
    hostname: str | None  # canonical ASCII hostname
    hostname_unicode: str | None  # shown when it differs from the ASCII form
    registrable_domain: str | None
    findings: tuple[Finding, ...]
    status: str  # "completed" or "limited"
    note: str


@dataclass(frozen=True)
class AttachmentResult:
    filename: str  # display-safe form of the submitted name
    size: int
    claimed_extension: str
    signature: str  # observed format marker, or "none recognized"
    signature_status: str  # "match", "mismatch", or "unsupported"
    sha256: str
    risk: str  # "high", "medium", or "none"
    findings: tuple[Finding, ...]
    status: str  # "completed" or "limited"
    note: str


@dataclass(frozen=True)
class Coverage:
    check: str
    status: str  # "completed", "limited", "unavailable", or "not provided"
    note: str


@dataclass(frozen=True)
class AnalysisResult:
    uncapped_points: int
    score: int
    band: str
    category_points: tuple[tuple[str, int], ...]  # (category label, points applied)
    findings: tuple[Finding, ...]  # sender and message findings
    links: tuple[LinkResult, ...]
    attachments: tuple[AttachmentResult, ...]
    coverage: tuple[Coverage, ...]
    recommendation: tuple[str, ...]
    top_reasons: tuple[Finding, ...] = ()  # one finding per scored category, most points first

    @property
    def message_groups(self) -> tuple[tuple[str, str, tuple[Finding, ...]], ...]:
        """Sender and message findings grouped by (source, evidence), so a sentence shows once."""
        groups: dict[tuple[str, str], list[Finding]] = {}
        for finding in self.findings:
            groups.setdefault((finding.source, finding.evidence), []).append(finding)
        return tuple((source, evidence, tuple(found)) for (source, evidence), found in groups.items())

    def coverage_count(self, status: str) -> int:
        return sum(entry.status == status for entry in self.coverage)
