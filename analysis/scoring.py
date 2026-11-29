"""Scoring policy: category points, cap, bands, and recommended action (phing.md §7)."""

from collections.abc import Iterable

from analysis.models import Finding

# (category id, display label, rules, points). Each category counts once per email.
CATEGORY_POLICY = (
    ("pressure", "Pressure", "C1, C2", 15),
    ("sensitive_info", "Sensitive information", "C3, C4", 20),
    ("sender_mismatch", "Sender identity mismatch", "C5, C6", 20),
    ("unusual_payment", "Unusual payment", "C7", 15),
    ("suspicious_url", "Suspicious URL characteristics", "U2–U10, reputation hit", 15),
    ("misleading_destination", "Misleading destination", "L1, L2", 15),
)
ATTACHMENT_CATEGORY = "attachment"
ATTACHMENT_LABEL = "Attachment risk"
ATTACHMENT_POINTS = {"medium": 15, "high": 30}  # highest file severity across all files
CONTEXT_CATEGORY = "context"  # shown for information, never scored (bulk-mail cue, U1)
SCORE_CAP = 100
BAND_RANGES = (("low", 0, 29), ("medium", 30, 59), ("high", 60, SCORE_CAP))

BAND_ADVICE = {
    "medium": (
        "Verify the sender or the request through a contact method you already know, such as "
        "the organization's official website or phone number. Do not use links, numbers, or "
        "addresses from this email."
    ),
    "high": (
        "Avoid interacting with this email: do not click links, open attachments, or reply. "
        "Verify independently through a known contact method and report the email."
    ),
}
# Extra guidance keyed by rule id or category, added when that evidence is present.
EVIDENCE_ADVICE = (
    ("C3", "Never enter or send a password, PIN, or one-time code because an email asks you to."),
    ("C7", "Confirm any new payment method or changed bank details by phone using a known number before paying."),
    (ATTACHMENT_CATEGORY, "Do not open an unexpected attachment, even when the sender looks familiar."),
)


CATEGORY_LABELS = {
    **{category: label for category, label, _rules, _points in CATEGORY_POLICY},
    ATTACHMENT_CATEGORY: ATTACHMENT_LABEL,
    CONTEXT_CATEGORY: "Context (not scored)",
}
SEVERITY_ORDER = {"high": 0, "medium": 1, None: 2}
MAX_TOP_REASONS = 3


def top_reasons(findings: Iterable[Finding], category_points: tuple[tuple[str, int], ...]) -> tuple[Finding, ...]:
    """The first finding of each scored category, ordered by the points that category added."""
    findings = tuple(findings)
    label_points = dict(category_points)
    ranked = sorted(
        (category for category in CATEGORY_LABELS if CATEGORY_LABELS[category] in label_points),
        key=lambda category: -label_points[CATEGORY_LABELS[category]],
    )
    reasons = []
    for category in ranked:
        in_category = sorted((f for f in findings if f.category == category), key=lambda f: SEVERITY_ORDER.get(f.severity, 2))
        if in_category:
            reasons.append(in_category[0])
    return tuple(reasons[:MAX_TOP_REASONS])


def band_for(score: int) -> str:
    return next(name for name, low, high in BAND_RANGES if low <= score <= high)


def score_findings(findings: Iterable[Finding]) -> tuple[int, int, str, tuple[tuple[str, int], ...]]:
    """Return (uncapped points, capped score, band, applied points per category)."""
    findings = tuple(findings)
    present = {finding.category for finding in findings}
    applied = [
        (label, points) for category, label, _rules, points in CATEGORY_POLICY if category in present
    ]

    severities = {
        finding.severity for finding in findings if finding.category == ATTACHMENT_CATEGORY
    }
    attachment_points = max((ATTACHMENT_POINTS.get(s, 0) for s in severities), default=0)
    if attachment_points:
        applied.append((ATTACHMENT_LABEL, attachment_points))

    uncapped = sum(points for _, points in applied)
    score = min(uncapped, SCORE_CAP)
    return uncapped, score, band_for(score), tuple(applied)


def recommend(band: str, findings: Iterable[Finding]) -> tuple[str, ...]:
    findings = tuple(findings)
    scored = [f for f in findings if f.category != CONTEXT_CATEGORY]
    if band == "low":
        count = len(scored)
        summary = (
            f"{count} indicator{'s' if count != 1 else ''} found in the checks performed. "
            if count
            else "No scored indicators were found in the checks performed. "
        )
        base = summary + "Review the coverage notes below before trusting this email."
    else:
        base = BAND_ADVICE[band]
    keys = {f.rule_id for f in findings} | {f.category for f in findings}
    extra = tuple(advice for key, advice in EVIDENCE_ADVICE if key in keys)
    return (base, *extra)
