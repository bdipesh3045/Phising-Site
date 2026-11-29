"""Fixture scenarios from phing.md §8, run through the analyzers and the real route."""

import hashlib

import pytest

from analysis import pipeline
from analysis.parse import parse_form
from conftest import FIXTURES, fixture_bytes, fixture_ids, fixture_parts, fixture_upload_data

BAND_TEXT = {"low": "Low risk", "medium": "Medium risk", "high": "High risk"}
BY_ID = {fixture["id"]: fixture for fixture in FIXTURES}


def analyze_fixture(fixture):
    email, errors = parse_form(fixture["form"], fixture_parts(fixture))
    assert errors == {}
    return pipeline.analyze(email)


def all_rule_ids(result):
    findings = [*result.findings, *(f for l in result.links for f in l.findings), *(f for a in result.attachments for f in a.findings)]
    return sorted({f.rule_id for f in findings})


@pytest.mark.parametrize("fixture", FIXTURES, ids=fixture_ids())
def test_fixture_findings_and_score(fixture):
    result = analyze_fixture(fixture)

    assert all_rule_ids(result) == sorted(fixture["expected_rules"])
    assert result.score == fixture["expected_score"]
    assert result.band == fixture["expected_band"]
    if "expected_uncapped" in fixture:
        assert result.uncapped_points == fixture["expected_uncapped"]


@pytest.mark.parametrize("fixture", FIXTURES, ids=fixture_ids())
def test_fixture_renders_through_route(client, fixture):
    response = client.post("/analyze", data=fixture_upload_data(fixture))

    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert f'id="result-score">{fixture["expected_score"]}</span>' in page
    assert BAND_TEXT[fixture["expected_band"]] in page
    for rule_id in fixture["expected_rules"]:
        assert f'<span class="rule-id">{rule_id}</span>' in page


def test_controlled_link_change_demo():
    before = analyze_fixture(BY_ID["T8"])
    after = analyze_fixture(BY_ID["T8-corrected"])

    assert (before.score, before.band) == (60, "high")
    assert (after.score, after.band) == (45, "medium")
    assert "L1" in all_rule_ids(before) and "L1" not in all_rule_ids(after)
    # Pressure and file evidence stay visible after the fix.
    assert [f.rule_id for f in after.findings] == ["C1"]
    assert after.attachments[0].findings[0].rule_id == "F2"
    assert after.attachments[0].risk == "high"


def test_plain_pdf_reports_signature_hash_and_size():
    result = analyze_fixture(BY_ID["T5"])
    pdf = result.attachments[0]
    data = fixture_bytes("plain.pdf")
    assert (pdf.signature, pdf.signature_status) == ("PDF", "match")
    assert pdf.sha256 == hashlib.sha256(data).hexdigest()
    assert pdf.size == len(data)
    assert pdf.note == "No indicators found in the checks performed."
