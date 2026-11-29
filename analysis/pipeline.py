"""Run the analyzers on one EmailInput and assemble the AnalysisResult.

Flow adapted from ThePhish (idea only; no code reused): take the observables from the
email, run the message, link, and static attachment analyzers, and send every finding to a
single scorer. Each analyzer also reports what it could and could not check.
"""

from analysis import attachments, content, links, scoring
from analysis.models import AnalysisResult, Coverage, EmailInput

ALWAYS_UNAVAILABLE = (
    Coverage("Sender authentication (SPF, DKIM, DMARC)", "unavailable",
             "Pasted text carries no verified headers, so authentication results cannot be checked."),
    Coverage("Live link checks", "unavailable",
             "Links are never opened: no redirects, certificates, page content, or live reputation feeds."),
    Coverage("Text inside images", "unavailable", "Images are not read. Only their alt text is scanned."),
)


def analyze(email: EmailInput) -> AnalysisResult:
    message_findings, message_coverage = content.analyze(email)
    link_results, link_coverage = links.analyze(email)
    attachment_results, attachment_coverage = attachments.analyze(email.attachments)

    all_findings = (
        *message_findings,
        *(finding for link in link_results for finding in link.findings),
        *(finding for attachment in attachment_results for finding in attachment.findings),
    )
    uncapped, score, band, category_points = scoring.score_findings(all_findings)
    return AnalysisResult(
        uncapped_points=uncapped,
        score=score,
        band=band,
        category_points=category_points,
        findings=message_findings,
        links=link_results,
        attachments=attachment_results,
        coverage=(*message_coverage, *link_coverage, *attachment_coverage, *ALWAYS_UNAVAILABLE),
        recommendation=scoring.recommend(band, all_findings),
        top_reasons=scoring.top_reasons(all_findings, category_points),
    )
