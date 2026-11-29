import pytest

from analysis import links, pipeline
from analysis.parse import parse_form


def link_results(body="Hello.", manual_urls=""):
    email, errors = parse_form({"sender": "a@bayouridge.example", "body": body, "manual_urls": manual_urls}, [])
    assert errors == {}
    return links.analyze(email)[0]


def rule_ids(result):
    return sorted(f.rule_id for f in result.findings)


def test_structured_result_reports_scheme_host_and_registrable_domain():
    (result,) = link_results("Read https://news.bayouridge.example/a?b=1 today.")
    assert (result.scheme, result.hostname, result.registrable_domain) == ("https", "news.bayouridge.example", "bayouridge.example")
    assert result.status == "completed"
    assert result.note == "No indicators found in the checks performed."


def test_anchor_text_is_a_label_not_a_second_link():
    results = link_results('<p><a href="https://parking-renewal.test/p">https://www.bayouridge.example/parking</a></p>')
    assert len(results) == 1
    assert results[0].label == "https://www.bayouridge.example/parking"


def test_bare_www_gets_the_documented_default_scheme():
    (result,) = link_results("Visit www.bayouridge.example today.")
    assert result.scheme == "http"
    assert rule_ids(result) == ["U1"]


@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://192.0.2.15/login", ["U2"]),
        ("https://3232235521/login", ["U2"]),  # numeric host form
        ("https://www.bayouridge.example@evil.test/", ["U3"]),
        ("https://müller-campus.example/", ["U4"]),
        ("https://xn--mller-campus-dlb.example/", ["U4"]),
        ("https://lanterntrust-secure.example/", ["U5"]),
        ("https://lanterntrusst.example/", ["U5"]),  # close spelling
        ("https://a.b.c.d.bayouridge.example/", ["U6"]),
        ("https://bayouridge.example/" + "x" * 120, ["U7"]),
        ("https://bayouridge.example/r?u=https://evil.test/", ["U7"]),
        ("https://bit.ly/abc123", ["U8"]),
        ("https://bayouridge.example:8443/", ["U9"]),
    ],
)
def test_url_structure_rules(url, expected):
    (result,) = link_results(manual_urls=url)
    assert rule_ids(result) == expected


def test_percent_encoding_threshold_both_sides():
    dense = "https://bayouridge.example/p?q=%41%42%43%44%45"
    light = "https://bayouridge.example/p?q=hello%20world&page=2"
    assert rule_ids(link_results(manual_urls=dense)[0]) == ["U7"]
    assert rule_ids(link_results(manual_urls=light)[0]) == []


def test_active_scheme_in_anchor_is_flagged_without_host_checks():
    (result,) = link_results('<a href="javascript:alert(1)">Open</a>')
    assert rule_ids(result) == ["U10"]
    assert result.hostname is None


@pytest.mark.parametrize("href", ["/login", "#top", "mailto:help@bayouridge.example"])
def test_relative_and_non_web_links_are_limited_not_scored(href):
    (result,) = link_results(f'<a href="{href}">Help</a>')
    assert result.status == "limited"
    assert result.findings == ()


def test_userinfo_password_is_masked_in_rendered_destination():
    (result,) = link_results(manual_urls="https://user:s3cret@bayouridge.example/")
    assert "s3cret" not in result.destination
    assert "****@bayouridge.example" in result.destination


def test_label_domain_mismatch_triggers_l1():
    (result,) = link_results('<a href="https://parking-renewal.test/p">www.bayouridge.example/parking</a>')
    assert rule_ids(result) == ["L1"]


def test_label_naming_catalog_org_triggers_l2():
    (result,) = link_results('<a href="https://statement-portal.test/">Lantern Trust Bank sign-in</a>')
    assert rule_ids(result) == ["L2"]


def test_generic_label_claims_nothing():
    (result,) = link_results('<a href="https://parking-renewal.test/p">Read more</a>')
    assert rule_ids(result) == []


def test_reputation_hit_is_visible_with_source_and_version():
    (result,) = link_results(manual_urls="https://reputation-demo.test/welcome")
    (finding,) = result.findings
    assert finding.rule_id == "R1"
    assert "version 2026.11.28-1" in finding.evidence
    assert "Matched classroom indicator list" in finding.reason


def score_for(body="Hello.", manual_urls=""):
    email, _ = parse_form({"sender": "a@bayouridge.example", "body": body, "manual_urls": manual_urls}, [])
    return pipeline.analyze(email).score


def test_reputation_miss_adds_zero_points():
    assert score_for(manual_urls="https://not-listed.test/welcome") == 0


def test_repeated_hits_in_one_category_add_points_once():
    urls = "https://reputation-demo.test/a\nhttps://listed-login.invalid/b\nhttps://192.0.2.9/c"
    assert score_for(manual_urls=urls) == 15


def test_combined_limit_reserves_room_for_manual_urls():
    body = " ".join(f"https://site{n}.example/" for n in range(60))
    manual = "\n".join(f"https://manual{n}.example/" for n in range(5))
    email, _ = parse_form({"sender": "a@bayouridge.example", "body": body, "manual_urls": manual}, [])
    results, coverage = links.analyze(email)
    assert len(results) == links.MAX_LINKS
    assert sum(r.source.startswith("Extra links") for r in results) == 5
    assert coverage[0].status == "limited" and "over the 50-link limit" in coverage[0].note
