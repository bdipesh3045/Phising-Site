"""Static attachment analyzer (phing.md §6). Files are read as bytes in memory and never
opened, run, decompressed, or previewed.

Risky extensions follow Microsoft's list of attachment types Outlook blocks.
"""

import hashlib
import io
import re
import unicodedata
import zipfile

from analysis.models import AttachmentResult, Coverage, Finding, Upload
from analysis.parse import display_safe
from analysis.text import strip_invisible

RISKY_EXTENSIONS = frozenset({
    "exe", "scr", "bat", "cmd", "com", "cpl", "pif", "msi", "msp", "msc", "js", "jse", "vbs",
    "vbe", "vb", "wsf", "wsh", "ws", "wsc", "ps1", "ps1xml", "ps2", "psc1", "hta", "jar", "lnk",
    "reg", "scf", "inf", "chm", "hlp", "application", "gadget", "iso", "vhd", "vhdx", "url",
    "website", "xll", "py", "pyw", "sct", "shb", "shs", "cab", "appref-ms",
})
DOCUMENT_EXTENSIONS = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
    "png", "gif", "zip", "htm", "html", "odt", "mp3", "mp4",
})
MACRO_EXTENSIONS = frozenset({"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm", "sldm", "ppam"})
BIDI_CONTROLS = frozenset("‪‫‬‭‮⁦⁧⁨⁩‎‏؜")
ZIP_EXTENSIONS = frozenset({
    "zip", "docx", "xlsx", "pptx", "dotx", "xltx", "potx", "ppsx", "odt", "ods", "odp", "jar",
    "apk", "epub",
}) | MACRO_EXTENSIONS
EXECUTABLE_FORMATS = frozenset({"Windows executable", "ELF executable"})
# (leading bytes, format name, extensions that format is expected to use)
SIGNATURES = (
    (b"%PDF-", "PDF", frozenset({"pdf"})),
    (b"\x89PNG\r\n\x1a\n", "PNG", frozenset({"png"})),
    (b"\xff\xd8\xff", "JPEG", frozenset({"jpg", "jpeg"})),
    (b"GIF87a", "GIF", frozenset({"gif"})),
    (b"GIF89a", "GIF", frozenset({"gif"})),
    (b"PK\x03\x04", "ZIP container", ZIP_EXTENSIONS),
    (b"PK\x05\x06", "ZIP container", ZIP_EXTENSIONS),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 container", frozenset({"doc", "xls", "ppt", "msg", "dot", "xlt", "pot"})),
    (b"Rar!\x1a\x07", "RAR archive", frozenset({"rar"})),
    (b"7z\xbc\xaf\x27\x1c", "7z archive", frozenset({"7z"})),
    (b"\x1f\x8b", "gzip", frozenset({"gz", "tgz"})),
    (b"MZ", "Windows executable", frozenset({"exe", "dll", "scr", "com", "sys", "cpl", "msi"})),
    (b"\x7fELF", "ELF executable", frozenset()),
)
PDF_ACTIVE_MARKERS = re.compile(rb"/JavaScript|/JS(?![A-Za-z0-9])|/Launch|/EmbeddedFile")
PDF_OPEN_MARKERS = re.compile(rb"/OpenAction|/AA(?![A-Za-z0-9])")
MAX_ZIP_MEMBERS = 500
ZIP_ENCRYPTED_FLAG = 0x1


def _extensions(name: str) -> tuple[str, str]:
    """(final extension, the one before it), from a normalized copy of the filename."""
    normalized = strip_invisible(unicodedata.normalize("NFKC", name)).casefold().rstrip(" .")
    parts = normalized.rsplit("/", 1)[-1].split(".")
    final = parts[-1] if len(parts) > 1 else ""
    previous = parts[-2] if len(parts) > 2 else ""
    return final, previous


def _name_findings(name: str, source: str, member: bool = False) -> list[Finding]:
    final, previous = _extensions(name)
    shown = display_safe(name)
    where = "Archive member" if member else "Filename"
    findings = []
    if any(ch in BIDI_CONTROLS for ch in name):
        findings.append(Finding("F3", "attachment", source, shown,
            f"{where} contains a bidirectional control character that can disguise the real extension.", "high"))
    if final in RISKY_EXTENSIONS:
        if previous in DOCUMENT_EXTENSIONS:
            findings.append(Finding("F2", "attachment", source, shown,
                f"{where} uses a deceptive double extension (.{previous}.{final}).", "high"))
        else:
            findings.append(Finding("F1", "attachment", source, shown,
                f"{where} ends in .{final}, a type Outlook blocks because it can run code.", "high"))
    return findings


def _signature(data: bytes) -> tuple[str | None, frozenset[str]]:
    return next(((name, exts) for magic, name, exts in SIGNATURES if data.startswith(magic)), (None, frozenset()))


def _zip_findings(data: bytes, source: str) -> tuple[list[Finding], str | None]:
    """Inspect central-directory metadata only. Returns (findings, limitation note)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError, EOFError):
        return [], "The archive directory is malformed, so members were not inspected."
    findings = []
    for info in members[:MAX_ZIP_MEMBERS]:
        if info.filename.rsplit("/", 1)[-1].casefold() == "vbaproject.bin":
            findings.append(Finding("F6", "attachment", source, display_safe(info.filename),
                "The Office container includes a macro project.", "medium"))
        findings += _name_findings(info.filename, source, member=True)
    if any(info.flag_bits & ZIP_ENCRYPTED_FLAG for info in members[:MAX_ZIP_MEMBERS]):
        findings.append(Finding("F7", "attachment", source, "encrypted members",
            "The archive declares encrypted members, which hides their contents from inspection.", "medium"))
    note = f"Only the first {MAX_ZIP_MEMBERS} of {len(members)} archive members were examined." if len(members) > MAX_ZIP_MEMBERS else None
    return findings, note


def inspect(upload: Upload) -> AttachmentResult:
    data = upload.data
    shown = display_safe(upload.filename)
    source = f"Attachment {shown}"
    final, _ = _extensions(upload.filename)
    signature, expected = _signature(data)
    status = "unsupported" if signature is None else ("match" if final in expected else "mismatch")
    findings = _name_findings(upload.filename, source)
    limits = []

    if signature in EXECUTABLE_FORMATS:
        findings.append(Finding("F4", "attachment", source, signature, "The file content starts with an executable signature.", "high"))
    elif status == "mismatch":
        findings.append(Finding("F5", "attachment", source, f"named .{final or '(none)'} · content looks like {signature}",
            "The file content does not match its extension. A format marker only suggests a possible type.", "medium"))
    if final in MACRO_EXTENSIONS:
        findings.append(Finding("F6", "attachment", source, f".{final}", "Macro-enabled Office file type.", "medium"))
    if signature == "ZIP container":
        zip_found, note = _zip_findings(data, source)
        findings += zip_found
        limits += [note] if note else []
    elif signature == "PDF":
        for marker in sorted({m.decode() for m in PDF_ACTIVE_MARKERS.findall(data)}):
            findings.append(Finding("F9", "attachment", source, marker, "PDF active-content marker (heuristic).", "medium"))
        for marker in sorted({m.decode() for m in PDF_OPEN_MARKERS.findall(data)}):
            findings.append(Finding("F10", "context", source, marker,
                "PDF opening-action marker (informational: also used for ordinary display settings)."))
    elif signature == "OLE2 container":
        limits.append("Legacy Office container: macro streams were not inspected.")
    if signature is None:
        limits.append("No recognized file signature. Name checks ran; the content format was not identified.")

    severities = {f.severity for f in findings}
    risk = "high" if "high" in severities else "medium" if "medium" in severities else "none"
    scored = any(f.category == "attachment" for f in findings)
    note = " ".join(limits) or ("" if scored else "No indicators found in the checks performed.")
    return AttachmentResult(
        shown, len(data), final, signature or "none recognized", status,
        hashlib.sha256(data).hexdigest(), risk, tuple(findings), "limited" if limits else "completed", note,
    )


def analyze(uploads: tuple[Upload, ...]) -> tuple[tuple[AttachmentResult, ...], tuple[Coverage, ...]]:
    if not uploads:
        return (), (Coverage("Attachments (static)", "not provided", "No attachments were submitted."),)
    results = tuple(inspect(upload) for upload in uploads)
    limited = sum(r.status == "limited" for r in results)
    note = f"Inspected {len(results)} file(s) in memory: name, signature, size, SHA-256, and format markers."
    if limited:
        note += f" {limited} had limited inspection (see the attachment cards)."
    return results, (Coverage("Attachments (static)", "limited" if limited else "completed", note),)
