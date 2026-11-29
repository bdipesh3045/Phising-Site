import pytest

from analysis.models import Finding
from analysis.scoring import band_for, recommend, score_findings


def finding(category, rule_id="X", severity=None):
    return Finding(rule_id, category, "Message body", "evidence", "reason", severity)


@pytest.mark.parametrize(
    "score, band",
    [(0, "low"), (29, "low"), (30, "medium"), (59, "medium"), (60, "high"), (100, "high")],
)
def test_band_boundaries(score, band):
    assert band_for(score) == band


def test_category_counts_once():
    uncapped, score, band, applied = score_findings([finding("pressure"), finding("pressure")])
    assert (uncapped, score, band) == (15, 15, "low")
    assert applied == (("Pressure", 15),)


def test_pressure_plus_sensitive_is_35_medium():
    _, score, band, _ = score_findings([finding("pressure"), finding("sensitive_info")])
    assert (score, band) == (35, "medium")


def test_attachment_uses_highest_severity_across_files():
    findings = [finding("attachment", severity="medium"), finding("attachment", severity="high")]
    assert score_findings(findings)[:3] == (30, 30, "medium")
    assert score_findings(findings[:1])[:3] == (15, 15, "low")


def test_total_is_capped_at_100_and_uncapped_is_kept():
    categories = [
        "pressure", "sensitive_info", "sender_mismatch", "unusual_payment",
        "suspicious_url", "misleading_destination",
    ]
    findings = [finding(c) for c in categories] + [finding("attachment", severity="high")]
    uncapped, score, band, _ = score_findings(findings)
    assert (uncapped, score, band) == (130, 100, "high")


def test_context_findings_carry_no_points():
    assert score_findings([finding("context")])[:3] == (0, 0, "low")


def test_recommendation_adds_evidence_specific_advice():
    lines = recommend("medium", [finding("sensitive_info", rule_id="C3")])
    assert "contact method you already know" in lines[0]
    assert any("password" in line for line in lines[1:])


def test_low_recommendation_summarizes_indicators():
    assert recommend("low", [])[0].startswith("No scored indicators")
    assert recommend("low", [finding("pressure")])[0].startswith("1 indicator found")
