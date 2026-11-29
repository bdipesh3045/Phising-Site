import io
import zipfile

import pytest

from analysis.attachments import inspect
from analysis.models import Upload
from conftest import fixture_bytes

HARMLESS = fixture_bytes("harmless.txt")
PDF = fixture_bytes("plain.pdf")


def check(name, data=HARMLESS):
    return inspect(Upload(name, data))


def rule_ids(result):
    return sorted(f.rule_id for f in result.findings)


@pytest.mark.parametrize(
    "name, expected_rules, risk",
    [
        ("parking_map.pdf.exe", ["F2"], "high"),
        ("update.ps1", ["F1"], "high"),
        ("invoice‮gpj.exe", ["F1", "F3"], "high"),
        ("budget.xlsm", ["F6"], "medium"),
        ("notes.txt", [], "none"),
    ],
)
def test_filename_rules(name, expected_rules, risk):
    result = check(name)
    assert rule_ids(result) == expected_rules
    assert result.risk == risk


def test_ordinary_multi_dot_name_is_fine():
    assert check("report.v2.final.pdf", PDF).findings == ()


def test_supported_signature_mismatch_is_medium():
    result = check("photo.pdf", b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
    assert (rule_ids(result), result.risk, result.signature_status) == (["F5"], "medium", "mismatch")


def test_executable_signature_is_high_whatever_the_name():
    result = check("photo.jpg", b"MZ" + b"\x00" * 30)  # inert header marker only
    assert "F4" in rule_ids(result)
    assert result.risk == "high"


def test_plain_pdf_matches_and_has_no_indicators():
    result = check("schedule.pdf", PDF)
    assert (result.signature, result.signature_status, result.findings) == ("PDF", "match", ())
    assert result.note == "No indicators found in the checks performed."


def test_pdf_active_markers_are_medium_and_open_action_is_informational():
    data = PDF.replace(b"/Type /Catalog", b"/Type /Catalog /OpenAction 4 0 R /Names << /JavaScript 5 0 R >>")
    result = check("form.pdf", data)
    assert rule_ids(result) == ["F10", "F9"]
    assert result.risk == "medium"


def make_zip(members, encrypted=False):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in members:
            archive.writestr(name, b"harmless")
    data = bytearray(buffer.getvalue())
    if encrypted:  # set the "encrypted" flag in each central-directory record
        index = 0
        while (index := data.find(b"PK\x01\x02", index)) != -1:
            data[index + 8] |= 0x1
            index += 4
    return bytes(data)


def test_zip_metadata_checks():
    assert rule_ids(check("doc.docm", make_zip(["word/vbaProject.bin"]))) == ["F6", "F6"]
    assert rule_ids(check("files.zip", make_zip(["readme.txt", "setup.pdf.exe"]))) == ["F2"]
    assert rule_ids(check("files.zip", make_zip(["readme.txt"], encrypted=True))) == ["F7"]


def test_malformed_zip_is_limited():
    result = check("broken.zip", b"PK\x03\x04garbage")
    assert result.status == "limited"
    assert "malformed" in result.note


def test_unknown_format_is_limited_but_still_hashed():
    result = check("notes.txt")
    assert (result.signature_status, result.status) == ("unsupported", "limited")
    assert len(result.sha256) == 64


def test_same_bytes_under_different_names_share_hash_not_verdict():
    safe, risky = check("map.txt"), check("map.pdf.exe")
    assert safe.sha256 == risky.sha256
    assert (safe.risk, risky.risk) == ("none", "high")
