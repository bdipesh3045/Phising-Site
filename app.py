"""Flask routes and request limits for the Phishing Email Detection Platform."""

import io
import json
import os
import re
from functools import lru_cache
from pathlib import Path

from flask import Flask, render_template, request
from markupsafe import Markup, escape
from flask.wrappers import Request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

from analysis import pipeline, scoring
from analysis.parse import MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS, parse_form

ON_VERCEL = os.environ.get("VERCEL") == "1"
# Vercel rejects request bodies over 4.5 MB before they reach the app, so stay below it there.
MAX_REQUEST_BYTES = (4 if ON_VERCEL else 16) * 1024 * 1024
MAX_FORM_PARTS = 32
LOCAL_HOSTS = ["127.0.0.1", "localhost"]


def trusted_hosts(environ) -> list[str]:
    """Hosts the app answers to. Locally only 127.0.0.1/localhost (blocks DNS rebinding).
    On Vercel also *.vercel.app, plus custom domains listed in EXTRA_TRUSTED_HOSTS."""
    if environ.get("VERCEL") != "1":
        return list(LOCAL_HOSTS)
    extra = [host.strip() for host in environ.get("EXTRA_TRUSTED_HOSTS", "").split(",") if host.strip()]
    return [*LOCAL_HOSTS, ".vercel.app", *extra]


TRUSTED_HOSTS = trusted_hosts(os.environ)
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "font-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    # Not "no-referrer": under that policy browsers send "Origin: null" on same-origin form
    # POSTs, which the Origin check below would reject. "same-origin" still sends nothing cross-site.
    "Referrer-Policy": "same-origin",
}
TEXT_FIELDS = ("sender", "reply_to", "subject", "body", "manual_urls")


class MemoryRequest(Request):
    """Keep every uploaded file in a request-owned BytesIO.

    Werkzeug's default stream factory spills uploads over 500 KB to temporary files.
    MAX_CONTENT_LENGTH bounds the total size before parsing, and Flask calls
    request.close() at teardown, which closes these streams on success and on error.
    """

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return io.BytesIO()


app = Flask(__name__)
app.request_class = MemoryRequest
if ON_VERCEL:
    # Vercel terminates HTTPS; trust its forwarded scheme and host so the Origin check
    # compares https://<deployment> with the browser's Origin.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config.update(
    MAX_CONTENT_LENGTH=MAX_REQUEST_BYTES,
    MAX_FORM_PARTS=MAX_FORM_PARTS,
    TRUSTED_HOSTS=TRUSTED_HOSTS,
)


@app.before_request
def reject_foreign_origin():
    """Refuse cross-site form posts. Browsers send Origin on POST; a missing Origin is allowed."""
    if request.method != "POST":
        return None
    origin = request.headers.get("Origin")
    if origin is None or origin == request.host_url.rstrip("/"):
        return None
    message = "This form only accepts submissions from this page. Open the checker directly and try again."
    return render_checker(403, errors={"form": [message]})


@app.after_request
def security_headers(response):
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


@app.context_processor
def scoring_policy():
    """Policy values shown on both pages, taken from the scorer so the UI cannot drift."""
    return {
        "category_policy": scoring.CATEGORY_POLICY,
        "attachment_points": scoring.ATTACHMENT_POINTS,
        "band_ranges": scoring.BAND_RANGES,
        "category_labels": scoring.CATEGORY_LABELS,
    }


@app.template_filter("highlight")
def highlight(text: str, phrases) -> Markup:
    """Escape untrusted text, then wrap matched phrases in <mark>. Only <mark> is ever added."""
    wanted = sorted({p for p in phrases if p}, key=len, reverse=True)
    if not wanted:
        return Markup(escape(text))
    pattern = re.compile("|".join(re.escape(p) for p in wanted), re.IGNORECASE)
    pieces, position = [], 0
    for found in pattern.finditer(text):
        pieces += [escape(text[position:found.start()]), Markup("<mark>"), escape(found.group(0)), Markup("</mark>")]
        position = found.end()
    pieces.append(escape(text[position:]))
    return Markup("").join(pieces)


@lru_cache(maxsize=1)
def demo_samples() -> tuple[dict, ...]:
    """Fictional sample emails for the checker's "Try a sample" panel (data/samples.json)."""
    path = Path(__file__).parent / "data" / "samples.json"
    return tuple(json.loads(path.read_text("utf-8"))["samples"])


def render_checker(status=200, **context):
    defaults = {
        "samples": demo_samples(),
        "sample_id": None,
        "values": {},
        "errors": {},
        "result": None,
        "failed": False,
        "had_files": False,
        "max_attachments": MAX_ATTACHMENTS,
        "max_attachment_bytes": MAX_ATTACHMENT_BYTES,
        "max_request_mib": MAX_REQUEST_BYTES // (1024 * 1024),
    }
    return render_template("analyze.html", **(defaults | context)), status


@app.get("/")
def index():
    return render_template("landing.html")


@app.get("/analyze")
def compose():
    """Empty form, or the form pre-filled with a demo sample (?sample=T3). Unknown ids are ignored."""
    sample = next((s for s in demo_samples() if s["id"] == request.args.get("sample")), None)
    if sample is None:
        return render_checker()
    return render_checker(values=dict(sample["form"]), sample_id=sample["id"])


@app.post("/analyze")
def analyze():
    values = {field: request.form.get(field, "") for field in TEXT_FIELDS}
    files = request.files.getlist("attachments")
    had_files = any(part.filename for part in files)
    email, errors = parse_form(request.form, files)
    if errors:
        return render_checker(400, values=values, errors=errors, had_files=had_files)
    try:
        result = pipeline.analyze(email)
    except Exception:
        # Log the traceback only; never log submitted message content.
        app.logger.exception("Analysis failed")
        return render_checker(500, values=values, failed=True, had_files=had_files)
    return render_checker(values=values, result=result, had_files=had_files)


@app.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    message = (
        f"The submission is too large. Requests are limited to {MAX_REQUEST_BYTES // (1024 * 1024)} MiB "
        f"and {MAX_ATTACHMENTS} attachments of up to 2 MiB each. Remove some content and try again."
    )
    return render_checker(413, errors={"form": [message]})
