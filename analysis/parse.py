"""Validate raw form fields and build an EmailInput. No Flask objects here."""

import re
import unicodedata
from collections.abc import Iterable, Mapping
from email.utils import getaddresses
from typing import Protocol
from urllib.parse import urlsplit

from analysis.domains import canonical_host
from analysis.models import Address, EmailInput, Upload
from analysis.text import decode_subject

MAX_SUBJECT_CHARS = 300
MAX_BODY_BYTES = 100 * 1024
MAX_MANUAL_URLS = 20
MAX_URL_CHARS = 2048
MAX_ATTACHMENTS = 5
MAX_ATTACHMENT_BYTES = 2 * 1024 * 1024

# Body counts as HTML when it contains at least one start or end tag from this list.
# Text such as "a < b > c" or "<name@example.test>" does not match. [^<>] keeps the scan linear.
HTML_TAG = re.compile(
    r"</?(?:html|head|body|div|span|p|a|br|hr|table|tbody|thead|tr|td|th|img|b|i|u|"
    r"strong|em|font|center|ul|ol|li|h[1-6]|style|script|meta|title|blockquote|"
    r"pre|code|section|header|footer|button|form|input)\b[^<>]*>",
    re.IGNORECASE,
)
_LOCAL_PART = re.compile(r"[^\s@]+")
ADDRESS_HINT = "Enter one address, such as name@example.test or Name <name@example.test>."


class FilePart(Protocol):
    filename: str | None

    def read(self, size: int = -1) -> bytes: ...


def display_safe(text: str) -> str:
    """Show control and formatting characters (such as bidi overrides) as visible escapes."""
    return "".join(
        f"\\u{ord(ch):04x}" if unicodedata.category(ch) in ("Cc", "Cf") else ch for ch in text
    )


def is_html(body: str) -> bool:
    return HTML_TAG.search(body) is not None


def parse_address(raw: str) -> tuple[Address | None, str | None]:
    """Return (address, None) or (None, error message)."""
    if "\n" in raw or "\r" in raw:
        return None, "Use a single line. " + ADDRESS_HINT
    parsed = getaddresses([raw])
    if len(parsed) != 1:
        return None, "Enter only one address. " + ADDRESS_HINT
    display_name, address = parsed[0]
    local, at, domain = address.rpartition("@")
    if not at or not _LOCAL_PART.fullmatch(local):
        return None, ADDRESS_HINT
    canonical = canonical_host(domain)
    if canonical is None:
        return None, f"The domain “{display_safe(domain)}” is not a valid domain name."
    return Address(display_name.strip(), f"{local}@{domain}", canonical), None


def _manual_url_errors(lines: list[str]) -> list[str]:
    if len(lines) > MAX_MANUAL_URLS:
        return [f"Enter at most {MAX_MANUAL_URLS} URLs (you entered {len(lines)})."]
    errors = []
    for number, line in enumerate(lines, start=1):
        if len(line) > MAX_URL_CHARS:
            errors.append(f"Line {number}: longer than {MAX_URL_CHARS:,} characters.")
            continue
        if line.lower().startswith("www."):
            continue
        try:
            parts = urlsplit(line)
            is_web_url = parts.scheme.lower() in ("http", "https") and bool(parts.hostname)
        except ValueError:
            is_web_url = False
        if not is_web_url:
            errors.append(f"Line {number}: enter an http:// or https:// URL, or a www. address.")
    return errors


def _read_attachments(files: Iterable[FilePart]) -> tuple[list[Upload], list[str]]:
    uploads, errors = [], []
    for part in files:
        filename = part.filename or ""
        data = part.read(MAX_ATTACHMENT_BYTES + 1)
        if not filename and not data:
            continue  # empty file picker
        name = display_safe(filename) or "(unnamed file)"
        if not data:
            errors.append(f"“{name}” is an empty file (0 bytes).")
        elif len(data) > MAX_ATTACHMENT_BYTES:
            errors.append(f"“{name}” is larger than the 2 MiB limit.")
        else:
            uploads.append(Upload(filename, data))
    if len(uploads) + len(errors) > MAX_ATTACHMENTS:
        return [], [f"Attach at most {MAX_ATTACHMENTS} files."]
    return uploads, errors


def parse_form(
    form: Mapping[str, str], files: Iterable[FilePart]
) -> tuple[EmailInput | None, dict[str, list[str]]]:
    """Validate every field. Return (EmailInput, {}) or (None, {field: [messages]})."""
    errors: dict[str, list[str]] = {}

    sender_raw = form.get("sender", "").strip()
    sender, sender_error = (
        parse_address(sender_raw)
        if sender_raw
        else (None, "Enter the sender address. " + ADDRESS_HINT)
    )
    if sender_error:
        errors["sender"] = [sender_error]

    reply_to = None
    reply_to_raw = form.get("reply_to", "").strip()
    if reply_to_raw:
        reply_to, reply_to_error = parse_address(reply_to_raw)
        if reply_to_error:
            errors["reply_to"] = [reply_to_error]

    subject = form.get("subject", "").strip()
    if len(subject) > MAX_SUBJECT_CHARS:
        errors["subject"] = [f"Keep the subject to {MAX_SUBJECT_CHARS} characters or fewer."]

    body = form.get("body", "").replace("\r\n", "\n")
    if not body.strip():
        errors["body"] = ["Paste the message body."]
    elif len(body.encode("utf-8")) > MAX_BODY_BYTES:
        errors["body"] = ["The message body is larger than the 100 KiB limit."]

    url_lines = [
        line.strip() for line in form.get("manual_urls", "").splitlines() if line.strip()
    ]
    if url_errors := _manual_url_errors(url_lines):
        errors["manual_urls"] = url_errors

    uploads, attachment_errors = _read_attachments(files)
    if attachment_errors:
        errors["attachments"] = attachment_errors

    if errors:
        return None, errors
    decoded_subject, subject_was_encoded = decode_subject(subject)
    return (
        EmailInput(
            sender=sender,
            reply_to=reply_to,
            subject=decoded_subject,
            subject_was_encoded=subject_was_encoded,
            body=body,
            body_format="html" if is_html(body) else "text",
            manual_urls=tuple(url_lines),
            attachments=tuple(uploads),
        ),
        {},
    )
