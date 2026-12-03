"""Sender and message analyzer: rules C1–C7 and the zero-point bulk-mail cue (phing.md §4)."""

import re
from collections.abc import Callable
from dataclasses import dataclass

from analysis.domains import (
    canonical_host,
    host_in_domain,
    lookalike_organizations,
    lookalike_reason,
    organizations,
    organizations_named_in,
    registrable_domain,
    unicode_host,
)
from analysis.models import Coverage, EmailInput, Finding
from analysis.text import BODY_SOURCE, Segment, excerpt, fold, html_segments, sentences

# All patterns run on fold(sentence): NFKC, case-folded, invisible characters removed.
URGENCY = (
    r"\burgent(?:ly)?\b",
    r"\bimmediate(?:ly)?\b",
    r"\bact now\b",
    r"\bright away\b",
    r"\bas soon as possible\b",
    r"\basap\b",
    r"\bwithin (?:\d{1,3}|one|two|three|twelve|twenty-four) (?:minutes?|hours?)\b",
    r"\b(?:by|before) (?:the )?end of (?:the )?(?:day|today)\b",
    r"\bexpir(?:es|ing) (?:today|tonight|soon|in \d{1,3} (?:minutes?|hours?))\b",
    r"\bfinal (?:notice|warning|reminder)\b",
    r"\blast (?:chance|warning)\b",
    r"\btime[- ]sensitive\b",
    r"\bdo not delay\b",
    r"\bwithout delay\b",
    r"\bpromptly\b",
    r"\bmandatory\b",
    r"\baction (?:is )?required\b",
    r"\brequired action\b",
)
LOSS = r"(?:suspended|locked|closed|deactivated|disabled|terminated|restricted|deleted|blocked|frozen)"
THREAT = (
    rf"\b(?:account|access|mailbox|service|card|membership|email|profile)\b(?:\W+\w+){{0,4}}?\W+"
    rf"(?:will be|has been|is being|may be|could be|be)\s+(?:temporarily\s+|permanently\s+)?{LOSS}\b",
    r"\b(?:suspend|lock|close|deactivate|disable|terminate|restrict|delete|block|freeze)\s+"
    r"your\s+(?:account|access|mailbox|card|email)\b",
    r"\blos(?:e|ing)\s+(?:all\s+)?(?:access|your (?:account|data|files|email))\b",
    r"\blegal action\b",
    r"\b(?:account|access|mailbox|service|profile|email|messages?|password)\b(?:\W+\w+){0,4}?\W+"
    r"(?:will|may|could)\s+(?:stop working|expire|be interrupted|be lost|be removed)\b",
    r"\b(?:stop|unable to|no longer) (?:receiving|receive|send|sending) (?:new |incoming )?(?:emails?|messages?|mail)\b",
)
REQUEST_VERB = (
    r"(?:enter|re-?enter|type|send|e-?mail|provide|share|submit|confirm|verify|validate|"
    r"update|reply with|give us|tell us|include)"
)
CREDENTIAL = (
    r"(?:password|passcode|passphrase|pin(?: number| code)?|one[- ]time (?:code|password|passcode)|"
    r"otp|verification code|2fa code|(?:login|log-?in|sign-?in) (?:details|credentials|information|info)|"
    r"username and password|credentials)"
)
IDENTIFIER = (
    r"(?:social security(?: number)?|ssn|(?:credit |debit )?card (?:number|details)|cvv|cvc|"
    r"card security code|bank (?:account )?(?:details|number|information)|account number|"
    r"routing number|sort code|iban|swift code|date of birth|passport number|"
    r"tax (?:id|identification number)|national id(?: number)?)"
)
CREDENTIAL_REQUEST = (
    rf"\b{REQUEST_VERB}\b(?:\W+\w+){{0,5}}?\W+{CREDENTIAL}\b",
    r"\b(?:verify|confirm|validate|re-?activate)\s+(?:your\s+)?(?:account|identity|login|mailbox|email account)\b",
    # A prompt to sign in through the email: "log in to restore access", "sign in here to keep receiving".
    r"\b(?:sign|log) ?in (?:here|now|below|(?:here |now )?to (?:restore|keep|continue|verify|avoid|unlock|reactivate|confirm|update))\b",
)
DATA_REQUEST = (rf"\b{REQUEST_VERB}\b(?:\W+\w+){{0,6}}?\W+{IDENTIFIER}\b",)
PAYMENT_VERB = re.compile(r"\b(?:pay|paid|payment|transfer|wire|remit|purchase|buy|send)\b")
PAYMENT_TRIGGER = re.compile(
    r"\b(?:gift ?cards?|(?:itunes|google play|steam) cards?|wire transfer|bitcoin|crypto(?:currency)?|"
    r"new bank (?:details|account|information)|(?:changed|updated|different) "
    r"(?:bank|account|payment) (?:details|account|information)|different account|"
    r"new (?:vendor|supplier|payee|beneficiary)|(?:urgent|confidential) (?:payment|wire|transfer))\b"
)
BULK_CUE = (
    r"\bunsubscribe\b",
    r"\bnewsletter\b",
    r"\bmanage (?:your )?(?:email |subscription )?preferences\b",
    r"\byou (?:are receiving|received) this (?:email|message) because\b",
)
NEGATION = re.compile(r"\b(?:never|not|don't|do not|won't|will not|no one|nobody)\b")
NEGATION_WINDOW_CHARS = 40
LONG_NUMBER = re.compile(r"\d[\d\s-]{2,}\d")
ADDRESS_IN_NAME = re.compile(r"[^\s<>\"'@]+@([^\s<>\"'@,;]+)")


def _compile(patterns) -> tuple[re.Pattern, ...]:
    return tuple(re.compile(pattern) for pattern in patterns)


def _any(patterns: tuple[re.Pattern, ...]) -> Callable[[str], re.Match | None]:
    def match(folded: str) -> re.Match | None:
        return next((m for p in patterns if (m := p.search(folded))), None)

    return match


def _unless_negated(patterns: tuple[re.Pattern, ...]) -> Callable[[str], re.Match | None]:
    """First match not preceded by a nearby negation ("we will never ask for your PIN")."""

    def match(folded: str) -> re.Match | None:
        for pattern in patterns:
            for m in pattern.finditer(folded):
                if not NEGATION.search(folded[max(0, m.start() - NEGATION_WINDOW_CHARS) : m.start() + 1]):
                    return m
        return None

    return match


def _payment(folded: str) -> re.Match | None:
    return PAYMENT_TRIGGER.search(folded) if PAYMENT_VERB.search(folded) else None


def _mask_numbers(text: str) -> str:
    return LONG_NUMBER.sub("[number hidden]", text)


@dataclass(frozen=True)
class PhraseRule:
    rule_id: str
    category: str
    match: Callable[[str], re.Match | None]
    reason: str
    mask_evidence: bool = False


PHRASE_RULES = (
    PhraseRule("C1", "pressure", _any(_compile(URGENCY)), "Time-pressure wording"),
    PhraseRule("C2", "pressure", _any(_compile(THREAT)), "Threatened consequence"),
    PhraseRule("C3", "sensitive_info", _unless_negated(_compile(CREDENTIAL_REQUEST)), "Request for a password, code, or account verification"),
    PhraseRule("C4", "sensitive_info", _unless_negated(_compile(DATA_REQUEST)), "Request for personal or financial data", mask_evidence=True),
    PhraseRule("C7", "unusual_payment", _payment, "Unusual payment instruction"),
    PhraseRule("BULK", "context", _any(_compile(BULK_CUE)), "Bulk-mail cue (context only, not scored)"),
)


def _first_hit(text: str, rule: PhraseRule) -> tuple[str, re.Match] | None:
    for sentence in sentences(text):
        if match := rule.match(fold(sentence)):
            return sentence, match
    return None


def message_segments(email: EmailInput) -> tuple[Segment, ...]:
    subject_source = "Subject (decoded)" if email.subject_was_encoded else "Subject"
    body = html_segments(email.body) if email.body_format == "html" else (Segment(BODY_SOURCE, email.body),)
    return (Segment(subject_source, email.subject), *body)


def phrase_findings(segments: tuple[Segment, ...]) -> tuple[Finding, ...]:
    findings = []
    for rule in PHRASE_RULES:
        for segment in segments:
            hit = _first_hit(segment.text, rule)
            if hit is None:
                continue
            sentence, match = hit
            evidence = excerpt(sentence, match.start())
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    source=segment.source,
                    evidence=_mask_numbers(evidence) if rule.mask_evidence else evidence,
                    reason=f"{rule.reason}: “{_mask_numbers(match.group(0)) if rule.mask_evidence else match.group(0)}”.",
                    match=None if rule.mask_evidence else match.group(0),
                )
            )
    return tuple(findings)


def _shown(ascii_host: str) -> str:
    unicode_form = unicode_host(ascii_host)
    return ascii_host if unicode_form == ascii_host else f"{ascii_host} ({unicode_form})"


def identity_findings(email: EmailInput) -> tuple[tuple[Finding, ...], tuple[Coverage, ...]]:
    """C5 (display-name identity claims) and C6 (Reply-To domain mismatch)."""
    sender = email.sender
    findings = []
    compared = False

    for org in organizations_named_in(sender.display_name):
        compared = True
        if any(host_in_domain(sender.domain, domain) for domain in org.domains):
            continue
        expected = ", ".join(org.domains)
        resemblance = lookalike_reason(sender.domain, org)
        findings.append(Finding(
            "C5", "sender_mismatch", "From",
            f"Display name “{sender.display_name}” · expected domain {expected} · actual domain {_shown(sender.domain)}",
            f"The display name claims {org.name}, but the sender domain is not {expected}."
            + (f" The domain {resemblance}." if resemblance else ""),
        ))

    for claimed_raw in ADDRESS_IN_NAME.findall(sender.display_name):
        compared = True
        claimed = canonical_host(claimed_raw)
        if claimed is None or host_in_domain(sender.domain, claimed):
            continue
        findings.append(Finding(
            "C5", "sender_mismatch", "From",
            f"Claimed domain {_shown(claimed)} (address in display name) · actual domain {_shown(sender.domain)}",
            "The display name shows an email address, which is an identity claim. Its domain does not match the address the message came from.",
        ))

    claimed_orgs = {org.name for org in organizations_named_in(sender.display_name)}
    for org, resemblance in lookalike_organizations(sender.domain):
        if org.name in claimed_orgs:
            continue  # already reported above, with the display-name claim
        findings.append(Finding(
            "C5", "sender_mismatch", "From",
            f"Sender domain {_shown(sender.domain)} · {org.name} uses {', '.join(org.domains)}",
            f"The sender domain {resemblance}, but it does not belong to {org.name}.",
        ))

    catalog_size = len(organizations())
    identity = Coverage(
        "Sender identity (C5)",
        "completed" if compared else "limited",
        "Compared the display name's identity claim with the sender domain, and checked the sender domain "
        f"against {catalog_size} catalog organizations for look-alikes. The pasted From line still cannot authenticate the sender."
        if compared
        else f"The display name names none of the {catalog_size} catalog organizations and shows no address, so there was no "
        "claim to compare. The sender domain was still checked for look-alikes. The pasted From line cannot authenticate the sender.",
    )

    if email.reply_to is None:
        reply = Coverage("Reply-To comparison (C6)", "not provided", "No Reply-To was submitted.")
    else:
        from_domain = registrable_domain(sender.domain)
        reply_domain = registrable_domain(email.reply_to.domain)
        if from_domain and reply_domain and from_domain != reply_domain:
            findings.append(Finding(
                "C6", "sender_mismatch", "Reply-To",
                f"From domain {_shown(from_domain)} · Reply-To domain {_shown(reply_domain)}",
                "Replies would go to a different domain than the sender's. A legitimate mailing provider can also cause this.",
            ))
        reply = Coverage("Reply-To comparison (C6)", "completed", "Compared the registrable domains of From and Reply-To.")
    return tuple(findings), (identity, reply)


def analyze(email: EmailInput) -> tuple[tuple[Finding, ...], tuple[Coverage, ...]]:
    segments = message_segments(email)
    sources = ", ".join(segment.source for segment in segments if segment.text.strip())
    message = Coverage(
        "Message wording (C1–C4, C7)",
        "completed",
        f"Scanned: {sources}." + (
            " HTML was parsed as data. Script, style, and comments were not scanned. Text hidden by markup was scanned and labelled."
            if email.body_format == "html" else ""
        ),
    )
    identity, identity_coverage = identity_findings(email)
    return (*identity, *phrase_findings(segments)), (message, *identity_coverage)
