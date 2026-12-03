"""Route tests through Flask's test client: validation, escaping, limits, failure, uploads."""

import io

import app as app_module
from app import MemoryRequest, app

VALID = {"sender": "Bayou Ridge University <news@bayouridge.example>", "body": "Library hours update."}


def test_landing_page_links_to_checker(client):
    response = client.get("/")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "<title>Phishing Email Detection Platform</title>" in page
    assert "How scoring works" in page
    assert "<td>Sensitive information</td>" in page  # policy table rendered from scoring.py
    assert 'href="/analyze">Analyze an email</a>' in page
    assert 'name="sender"' not in page


def test_checker_page_shows_empty_compose_form(client):
    response = client.get("/analyze")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    for field in ("sender", "reply_to", "subject", "body", "manual_urls", "attachments"):
        assert f'name="{field}"' in page
    assert 'action="/analyze#results"' in page
    assert "Analyze Email" in page
    assert "This does not send an email." in page
    assert 'href="/analyze">' in page and "Clear</a>" in page
    assert "data-has-result" not in page


def test_reply_to_error_opens_its_row(client):
    response = client.post("/analyze", data=VALID | {"reply_to": "not an address"})
    page = response.get_data(as_text=True)
    assert response.status_code == 400
    assert '<details class="compose-toggle" open>' in page
    assert 'href="#reply_to"' in page


def test_validation_error_keeps_text_and_names_field(client):
    response = client.post("/analyze", data={"sender": "a@one.example, b@two.example", "body": "Keep me"})
    page = response.get_data(as_text=True)
    assert response.status_code == 400
    assert 'id="error-summary"' in page
    assert 'href="#sender"' in page
    assert 'aria-invalid="true"' in page
    assert ">Keep me</textarea>" in page
    assert "data-has-result" not in page


def test_submitted_markup_is_escaped(client):
    form = VALID | {"subject": "URGENT <img src=x onerror=alert(1)>", "body": "<script>alert(1)</script> hi"}
    page = client.post("/analyze", data=form).get_data(as_text=True)
    assert "<img src=x" not in page
    assert "<script>alert(1)</script>" not in page
    assert "&lt;img src=x onerror=alert(1)&gt;" in page


def test_result_always_shows_disclaimer_and_coverage(client):
    page = client.post("/analyze", data=VALID).get_data(as_text=True)
    assert "does not confirm the email is legitimate" in page
    assert "Sender authentication (SPF, DKIM, DMARC)" in page
    assert "Unavailable" in page


def test_analyzer_failure_is_not_a_zero_score(client, monkeypatch):
    def broken(_email):
        raise RuntimeError("boom")

    monkeypatch.setattr(app_module.pipeline, "analyze", broken)
    response = client.post("/analyze", data=VALID)
    page = response.get_data(as_text=True)
    assert response.status_code == 500
    assert "The analysis could not complete" in page
    assert "data-has-result" not in page


def test_request_over_16_mib_is_rejected(client):
    big = (io.BytesIO(b"x" * (16 * 1024 * 1024 + 1)), "big.bin")
    response = client.post("/analyze", data=VALID | {"attachments": big})
    assert response.status_code == 413
    assert "The submission is too large" in response.get_data(as_text=True)


def test_more_than_32_form_parts_is_rejected(client):
    files = [(io.BytesIO(b"x"), f"f{n}.txt") for n in range(31)]
    response = client.post("/analyze", data=VALID | {"attachments": files})
    assert response.status_code == 413


def test_uploads_use_request_owned_memory_streams(client, monkeypatch):
    streams = []
    original = MemoryRequest._get_file_stream

    def spy(self, *args, **kwargs):
        stream = original(self, *args, **kwargs)
        streams.append(stream)
        return stream

    monkeypatch.setattr(MemoryRequest, "_get_file_stream", spy)
    # 600 KB is above Werkzeug's 500 KB threshold for spilling to a temporary file.
    upload = (io.BytesIO(b"x" * 600_000), "notes.txt")
    response = client.post("/analyze", data=VALID | {"attachments": upload})

    assert app.request_class is MemoryRequest
    assert response.status_code == 200
    assert streams and all(isinstance(s, io.BytesIO) for s in streams)
    assert all(s.closed for s in streams)  # released at request teardown


def test_reattach_notice_after_submitting_files(client):
    upload = (io.BytesIO(b"hello"), "notes.txt")
    page = client.post("/analyze", data=VALID | {"attachments": upload}).get_data(as_text=True)
    assert "Attach your files again" in page


# ---- Local-only hardening -------------------------------------------------------------

def test_foreign_host_header_is_rejected(client):
    assert client.get("/", headers={"Host": "attacker.example"}).status_code == 400
    assert client.get("/", headers={"Host": "127.0.0.1:5055"}).status_code == 200


def test_foreign_origin_post_is_rejected(client):
    for origin in ("https://attacker.example", "null"):
        response = client.post("/analyze", data=VALID, headers={"Origin": origin})
        assert response.status_code == 403
        assert "only accepts submissions from this page" in response.get_data(as_text=True)


def test_same_origin_browser_post_still_works(client):
    response = client.post("/analyze", data=VALID, headers={"Origin": "http://localhost"})
    assert response.status_code == 200
    assert "data-has-result" in response.get_data(as_text=True)


def test_security_headers_on_pages_and_static_files(client):
    for path in ("/", "/analyze", "/static/style.css"):
        headers = client.get(path).headers
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert "style-src 'self'" in headers["Content-Security-Policy"]
        assert headers["X-Content-Type-Options"] == "nosniff"
        # "no-referrer" would make browsers send "Origin: null" on our own form posts.
        assert headers["Referrer-Policy"] == "same-origin"


def test_pages_need_no_inline_styles_or_scripts(client):
    pages = [client.get("/").get_data(as_text=True), client.post("/analyze", data=VALID).get_data(as_text=True)]
    for page in pages:
        assert 'style="' not in page
        assert "<script>" not in page


def test_low_result_uses_brief_classification_and_neutral_icon(client):
    page = client.post("/analyze", data=VALID).get_data(as_text=True)
    assert "Low risk" in page
    assert "No major indicators detected" in page
    assert "does not mean the email is legitimate" in page
    assert 'd="M3 8.5l3 3 7-7"' not in page  # no green "safe" check mark


# ---- Report layout -------------------------------------------------------------------

def test_highlight_filter_escapes_text_and_only_adds_mark():
    from app import highlight

    html = str(highlight('URGENT <img src=x onerror=alert(1)> act now', ["urgent", "act now"]))
    assert html == "<mark>URGENT</mark> &lt;img src=x onerror=alert(1)&gt; <mark>act now</mark>"
    assert str(highlight("<b>plain</b>", [None])) == "&lt;b&gt;plain&lt;/b&gt;"


def test_report_shows_summary_bar_verdict_and_section_menu(client):
    form = VALID | {"subject": "Act now", "body": "Urgent: verify your account."}
    page = client.post("/analyze", data=form).get_data(as_text=True)
    assert '<details class="email-summary">' in page
    assert "Top reasons" in page and "What to do" in page
    for anchor in ("#r-message", "#r-links", "#r-attachments", "#r-checks"):
        assert f'href="{anchor}"' in page
    assert "<mark>Urgent</mark>" in page  # matched phrase highlighted in the evidence


def test_home_page_pipeline_is_accessible_without_animation(client):
    page = client.get("/").get_data(as_text=True)
    assert 'id="pipeline"' in page
    assert '<ol class="visually-hidden">' in page  # stage list for screen readers
    assert 'class="pipeline-art pipeline-wide" viewBox="0 55 1100 230" aria-hidden="true"' in page
    assert 'class="pipeline-art pipeline-tall" viewBox="0 0 360 1040" aria-hidden="true"' in page


# ---- Hosting configuration -----------------------------------------------------------

def test_trusted_hosts_local_and_vercel():
    from app import trusted_hosts

    assert trusted_hosts({}) == ["127.0.0.1", "localhost"]
    hosted = trusted_hosts({"VERCEL": "1", "EXTRA_TRUSTED_HOSTS": "phish.example.edu, "})
    assert hosted == ["127.0.0.1", "localhost", ".vercel.app", "phish.example.edu"]


def test_nested_anchor_html_still_gets_a_score(client):
    """Regression: unclosed nested links used to make the analyzer fail with HTTP 500."""
    form = VALID | {"body": "<a href=http://x.test>Verify <a href=http://y.test>here</a>"}
    assert client.post("/analyze", data=form).status_code == 200


def test_sample_link_prefills_the_form(client):
    page = client.get("/analyze?sample=T3").get_data(as_text=True)
    assert "alerts@lanterntrust-secure.example" in page
    assert 'aria-current="true"' in page


def test_unknown_sample_shows_an_empty_form(client):
    page = client.get("/analyze?sample=../../etc/passwd").get_data(as_text=True)
    assert 'aria-current="true"' not in page
    assert 'value=""' in page


def test_demo_samples_match_the_graded_fixtures():
    """The demo panel must show exactly the emails the evaluation reports on."""
    from app import demo_samples
    from conftest import FIXTURES

    fixtures = {f["id"]: f for f in FIXTURES}
    for sample in demo_samples():
        assert sample["form"] == fixtures[sample["id"]]["form"]
        assert fixtures[sample["id"]]["attachments"] == []


def test_result_page_offers_print_and_compact_header(client):
    page = client.post("/analyze", data=VALID).get_data(as_text=True)
    assert "print-report" in page
    assert "is-compact" in page
