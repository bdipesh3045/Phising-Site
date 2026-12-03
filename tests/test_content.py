import pytest

from analysis import content
from analysis.parse import parse_form


def analyze(body="Hello.", subject="", sender="a@bayouridge.example", reply_to=""):
    email, errors = parse_form({"sender": sender, "reply_to": reply_to, "subject": subject, "body": body}, [])
    assert errors == {}
    return content.analyze(email)[0]


def rules(findings):
    return sorted({f.rule_id for f in findings})


# ---- C1 urgency and obfuscation ------------------------------------------------------

@pytest.mark.parametrize(
    "text",
    [
        "This is URGENT.",
        "Please respond immediately.",
        "Confirm within 24 hours.",
        "Your access expires today.",
        "ＵＲＧＥＮＴ: read this",
        "Reply ur​gent​ly today.",
        "This is urgеnt.",
        "This is URG3NT.",
    ],
)
def test_urgency_and_obfuscated_urgency_trigger_c1(text):
    assert rules(analyze(text)) == ["C1"]


@pytest.mark.parametrize(
    "text",
    [
        "The insurgent forces in the novel are the topic of week 3.",
        "The registration deadline for spring courses is February 2.",
        "Срочно: занятия перенесены на пятницу.",  # Russian "urgent": not an English pattern
        "Le cours commence immédiatement après la pause.",  # French
        "La biblioteca abre a las 8 de la mañana.",
    ],
)
def test_ordinary_and_multilingual_text_has_no_findings(text):
    assert analyze(text) == ()


def test_evidence_is_the_original_sentence():
    finding = analyze("Hello there. Please reply IMMEDIATELY to keep access! Thanks.")[0]
    assert finding.evidence == "Please reply IMMEDIATELY to keep access!"
    assert finding.source == "Message body"


def test_obfuscated_evidence_keeps_original_characters():
    finding = analyze("This is urgеnt.")[0]
    assert "е" in finding.evidence  # the page shows what was really sent


# ---- Hidden text, attributes, split phrases, encoded subjects -------------------------

def test_text_hidden_by_markup_is_scanned_and_labelled():
    body = "<style>p{display:block!important}</style><p>Hello.</p><p style='display:none'>URGENT: act now.</p>"
    (finding,) = analyze(body)
    assert (finding.rule_id, finding.source) == ("C1", "Message body (hidden element)")


@pytest.mark.parametrize(
    "body, source",
    [
        ("<img alt='URGENT: act now.' src='cid:x'>", "Image alt text"),
        ("<span title='Final warning'>info</span>", "Title attribute"),
        ("<a href='#' aria-label='Act now'>Go</a>", "ARIA label"),
    ],
)
def test_attribute_text_is_evidence(body, source):
    (finding,) = analyze(body)
    assert finding.source == source


def test_phrase_split_across_paragraphs_matches():
    (finding,) = analyze("<p>Act</p><p>now.</p>")
    assert finding.rule_id == "C1"
    assert finding.evidence == "Act now."


def test_unrelated_blocks_do_not_form_a_phrase():
    body = "<h3>Final</h3><p>Notice board: the library has new hours.</p><table><tr><td>Act</td><td>Now showing: films</td></tr></table>"
    assert analyze(body) == ()


def test_encoded_subject_is_decoded_and_scanned():
    (finding,) = analyze(subject="=?utf-8?b?VVJHRU5UOiBhY3Qgbm93?=")
    assert finding.source == "Subject (decoded)"
    assert finding.evidence == "URGENT: act now"


# ---- C2, C3, C4, C7, bulk cue --------------------------------------------------------

def test_threat_triggers_c2():
    assert rules(analyze("Your account will be suspended if you ignore this.")) == ["C2"]


def test_password_request_triggers_c3_and_safety_reminder_does_not():
    assert rules(analyze("Please confirm your password at the portal.")) == ["C3"]
    assert rules(analyze("Verify your account to continue.")) == ["C3"]
    assert analyze("Reminder: never share your password with anyone, including IT staff.") == ()
    assert analyze("We will never ask you to enter your PIN by email.") == ()


def test_data_request_triggers_c4_and_hides_numbers():
    (finding,) = analyze("Reply with your card number 4111 1111 1111 1111 to confirm.")
    assert finding.rule_id == "C4"
    assert "4111" not in finding.evidence and "[number hidden]" in finding.evidence


def test_unusual_payment_triggers_c7():
    assert rules(analyze("Please pay the invoice with gift cards today.")) == ["C7"]
    assert analyze("Tuition payment is due on March 1.") == ()


def test_bulk_cue_is_context_only():
    (finding,) = analyze("Monthly newsletter. Unsubscribe at any time.")
    assert (finding.rule_id, finding.category) == ("BULK", "context")


# ---- Sender identity (C5) and Reply-To (C6) ------------------------------------------

def test_display_name_claiming_catalog_org_from_other_domain_triggers_c5():
    (finding,) = analyze(sender="Lantern Trust Bank <alerts@lanterntrust-secure.example>")
    assert finding.rule_id == "C5"
    assert "expected domain lanterntrust.example" in finding.evidence
    assert "actual domain lanterntrust-secure.example" in finding.evidence


def test_catalog_org_from_its_own_domain_or_subdomain_is_fine():
    assert analyze(sender="Lantern Trust Bank <alerts@lanterntrust.example>") == ()
    assert analyze(sender="Lantern Trust Bank <alerts@mail.lanterntrust.example>") == ()


def test_equivalent_unicode_forms_of_the_real_domain_are_not_mismatches():
    assert analyze(sender="Lantern Trust <a@lanternｔrust.example>") == ()  # full-width t
    assert analyze(sender="Lantern Trust <a@lanterntrust。example>") == ()  # ideographic full stop
    assert analyze(sender="Lantern Trust <a@LANTERNTRUST.EXAMPLE.>") == ()  # case and trailing dot


def test_close_spelling_is_explained():
    (finding,) = analyze(sender="Lantern Trust Bank <alerts@lanterntrusst.example>")
    assert "close spelling of lanterntrust" in finding.reason


def test_address_in_display_name_is_an_identity_claim():
    (finding,) = analyze(sender='"alerts@lanterntrust.example" <x@evil.test>')
    assert finding.rule_id == "C5"
    assert "Claimed domain lanterntrust.example" in finding.evidence
    assert "actual domain evil.test" in finding.evidence


def test_reply_to_on_another_domain_triggers_c6():
    (finding,) = analyze(sender="a@bayouridge.example", reply_to="b@collect-replies.test")
    assert finding.rule_id == "C6"
    assert "bayouridge.example" in finding.evidence and "collect-replies.test" in finding.evidence
    assert analyze(sender="a@bayouridge.example", reply_to="b@mail.bayouridge.example") == ()


def test_no_identity_claim_is_reported_as_limited_coverage():
    email, _ = parse_form({"sender": "Help Desk <a@example.test>", "body": "Hi."}, [])
    coverage = {entry.check: entry for entry in content.analyze(email)[1]}
    assert coverage["Sender identity (C5)"].status == "limited"
    assert coverage["Reply-To comparison (C6)"].status == "not provided"


def test_display_name_claiming_common_brand_from_lookalike_domain_triggers_c5():
    (finding,) = analyze(sender="PayPal Security <service@paypa1-support.test>")
    assert finding.rule_id == "C5"
    assert "PayPal" in finding.reason


def test_lookalike_sender_domain_without_display_name_triggers_c5():
    (finding,) = analyze(sender="service@paypa1.test")
    assert finding.rule_id == "C5"
    assert "digits" in finding.reason


def test_brand_from_its_real_domain_is_fine():
    assert analyze(sender="PayPal <service@paypal.com>") == ()
    assert analyze(sender="Microsoft 365 <no-reply@accounts.microsoft.com>") == ()


# ---- Wider wording (synonyms, sign-in prompts, spaced letters, vendor fraud) ---------

@pytest.mark.parametrize(
    "text, expected",
    [
        ("Kindly update your login information promptly.", ["C1", "C3"]),
        ("Mandatory action required for all staff.", ["C1"]),
        ("Your profile will stop working tomorrow.", ["C2"]),
        ("You will stop receiving new messages.", ["C2"]),
        ("Sign in here to keep receiving email.", ["C3"]),
        ("Please log in to restore access.", ["C3"]),
        ("U R G E N T: send your p a s s w o r d.", ["C1", "C3"]),
        ("Please process a payment to our new vendor today.", ["C7"]),
    ],
)
def test_wider_wording_rules(text, expected):
    assert rules(analyze(text)) == expected


@pytest.mark.parametrize(
    "text",
    [
        "We will never ask you to sign in here to verify anything.",
        "The library promptness award goes to a b c.",  # short spaced run is left alone
        "Sign in to the portal from the university homepage as usual.",
        "Our new vendor fair is on Friday.",  # no payment wording
    ],
)
def test_wider_wording_negative_cases(text):
    assert analyze(text) == ()
