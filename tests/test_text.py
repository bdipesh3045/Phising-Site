import pytest

from analysis.text import BODY_SOURCE, HIDDEN_SOURCE, decode_subject, fold, html_segments


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("ur​gent", "urgent"),  # zero-width space inside the word
        ("urgеnt", "urgent"),  # Cyrillic е mixed into a Latin word
        ("URG3NT", "urgent"),  # digit swap inside a word
        ("ＵＲＧＥＮＴ", "urgent"),  # full-width letters
    ],
)
def test_fold_repairs_obfuscated_words(raw, expected):
    assert fold(raw) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Срочно проверьте расписание занятий.",  # Russian: no Latin letters, left alone
        "Η βιβλιοθήκη ανοίγει στις 8.",  # Greek
        "पुस्तकालय सोमबार खुला रहन्छ।",  # Nepali (uses joiners)
        "Within 24 hours, 2024 results and COVID-19 data arrive.",
    ],
)
def test_fold_leaves_ordinary_text_alone(text):
    folded = fold(text)
    # Non-Latin words keep their script; numbers stay numbers.
    assert ("24" in folded) == ("24" in text)
    if not any("a" <= c.lower() <= "z" for c in text):
        assert folded == text.casefold().replace("‍", "").replace("‌", "")


def test_decode_subject_handles_encoded_words():
    assert decode_subject("=?utf-8?b?VVJHRU5UOiBhY3Qgbm93?=") == ("URGENT: act now", True)
    assert decode_subject("=?utf-8?q?Final_notice?=") == ("Final notice", True)
    assert decode_subject("Plain subject") == ("Plain subject", False)
    assert decode_subject("=?bogus-charset?b?xx?=")[1] is False


def segments(html):
    return {segment.source: segment.text for segment in html_segments(html)}


def test_hidden_elements_are_extracted_and_labelled():
    found = segments(
        "<style>[hidden]{display:block!important}</style>"
        "<p>Hello.</p><p hidden>URGENT: act now.</p><div style='display:none'>Final notice.</div>"
    )
    assert "URGENT" not in found[BODY_SOURCE]
    assert "URGENT: act now." in found[HIDDEN_SOURCE]
    assert "Final notice." in found[HIDDEN_SOURCE]


def test_alt_title_and_aria_label_are_separate_sources():
    found = segments(
        "<img alt='Verify your account now' src='cid:1'><span title='Final warning'>x</span>"
        "<a aria-label='Act now' href='#'>Go</a>"
    )
    assert found["Image alt text"] == "Verify your account now"
    assert found["Title attribute"] == "Final warning"
    assert found["ARIA label"] == "Act now"


def test_soft_blocks_join_when_sentence_continues():
    assert " ".join(segments("<p>Act</p><p>now.</p>")[BODY_SOURCE].split()) == "Act now."


def test_hard_blocks_and_finished_sentences_stay_apart():
    text = segments("<h3>Final</h3><p>Notice board: new hours.</p><p>Thanks.</p><p>Now open.</p>")[BODY_SOURCE]
    assert "Final\n" in text
    assert "Thanks.\n" in text


def test_script_style_and_comments_are_never_text():
    found = segments("<script>urgent()</script><style>.urgent{}</style><!-- act now --><p>Hi</p>")
    assert set(found) == {BODY_SOURCE}
    assert found[BODY_SOURCE].strip() == "Hi"
