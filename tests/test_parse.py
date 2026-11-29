import io

import pytest

from analysis.parse import (
    MAX_ATTACHMENT_BYTES,
    display_safe,
    is_html,
    parse_address,
    parse_form,
)

VALID = {"sender": "news@bayouridge.example", "body": "Hello."}


class Part:
    def __init__(self, filename, data):
        self.filename = filename
        self._stream = io.BytesIO(data)

    def read(self, size=-1):
        return self._stream.read(size)


def test_accepts_bare_address():
    address, error = parse_address("news@BayouRidge.example")
    assert error is None
    assert address.domain == "bayouridge.example"
    assert address.display_name == ""


def test_accepts_display_name_and_address():
    address, error = parse_address('"Lantern Trust, Alerts" <alerts@lanterntrust.example>')
    assert error is None
    assert address.display_name == "Lantern Trust, Alerts"
    assert address.address == "alerts@lanterntrust.example"


@pytest.mark.parametrize(
    "raw",
    [
        "a@one.example, b@two.example",
        "not an email",
        "a@b@c.example",
        "user@-bad.example",
        "user@nodot",
        "user@bad..example",
        "x@",
    ],
)
def test_rejects_multiple_or_malformed_addresses(raw):
    address, error = parse_address(raw)
    assert address is None
    assert error


def test_requires_sender_and_body():
    email, errors = parse_form({}, [])
    assert email is None
    assert set(errors) == {"sender", "body"}


def test_subject_limit_is_300_characters():
    assert "subject" not in parse_form(VALID | {"subject": "x" * 300}, [])[1]
    assert "subject" in parse_form(VALID | {"subject": "x" * 301}, [])[1]


def test_body_limit_is_100_kib_of_utf8():
    assert parse_form(VALID | {"body": "a" * 100 * 1024}, [])[1] == {}
    assert "body" in parse_form(VALID | {"body": "é" * (50 * 1024 + 1)}, [])[1]


def test_manual_url_errors_name_the_line():
    form = VALID | {"manual_urls": "https://ok.example/a\nftp://files.example\n\nwww.ok.example"}
    _, errors = parse_form(form, [])
    assert errors["manual_urls"] == [
        "Line 2: enter an http:// or https:// URL, or a www. address."
    ]


def test_manual_url_count_and_length_limits():
    too_many = "\n".join(f"https://site{n}.example" for n in range(21))
    assert "at most 20" in parse_form(VALID | {"manual_urls": too_many}, [])[1]["manual_urls"][0]
    too_long = "https://long.example/" + "a" * 2048
    assert "Line 1: longer than 2,048" in parse_form(VALID | {"manual_urls": too_long}, [])[1]["manual_urls"][0]


def test_empty_file_picker_is_ignored():
    email, errors = parse_form(VALID, [Part("", b"")])
    assert errors == {}
    assert email.attachments == ()


def test_zero_byte_and_oversized_files_are_reported_by_name():
    files = [Part("empty.pdf", b""), Part("big.pdf", b"x" * (MAX_ATTACHMENT_BYTES + 1))]
    _, errors = parse_form(VALID, files)
    assert errors["attachments"] == [
        "“empty.pdf” is an empty file (0 bytes).",
        "“big.pdf” is larger than the 2 MiB limit.",
    ]


def test_at_most_five_attachments():
    _, errors = parse_form(VALID, [Part(f"f{n}.txt", b"x") for n in range(6)])
    assert errors["attachments"] == ["Attach at most 5 files."]


def test_file_at_exact_limit_is_accepted():
    email, errors = parse_form(VALID, [Part("map.pdf", b"x" * MAX_ATTACHMENT_BYTES)])
    assert errors == {}
    assert len(email.attachments[0].data) == MAX_ATTACHMENT_BYTES


def test_display_safe_reveals_bidi_controls():
    assert display_safe("invoice‮exe.pdf") == "invoice\\u202eexe.pdf"


@pytest.mark.parametrize(
    "body, expected",
    [
        ("<p>Hello</p>", True),
        ("Line one<br>Line two", True),
        ('<a href="https://x.example">x</a>', True),
        ("Contact Name <name@example.test> today", False),
        ("Is 3 < 5 > 2? Yes.", False),
    ],
)
def test_html_detection(body, expected):
    assert is_html(body) is expected
