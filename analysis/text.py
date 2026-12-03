"""Text normalization for matching, and HTML-to-text extraction with labelled sources.

Matching runs on fold(text). Evidence always shows the original text.
HTML and CSS are parsed as data and never rendered.
"""

import re
import unicodedata
from dataclasses import dataclass
from email.errors import HeaderParseError
from email.header import decode_header, make_header

from bs4 import BeautifulSoup, Comment

# Look-alike Cyrillic and Greek letters, mapped only inside words that also use Latin
# letters, so ordinary Russian or Greek text is left alone.
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "ё": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "к": "k", "м": "m", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "ԁ": "d", "ԛ": "q",
    "ԝ": "w", "һ": "h", "ӏ": "l",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x",
})
CONFUSABLE_CHARS = frozenset(chr(code) for code in CONFUSABLES)
# Digit and symbol swaps, mapped only inside words that also have at least two letters.
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
LEET_CHARS = frozenset("013457@$")
MIN_LETTERS_FOR_LEET = 2

TOKEN = re.compile(r"\S+")
# Four or more single letters separated by single spaces ("u r g e n t") are rejoined for
# matching, so spacing a keyword out does not hide it. Evidence still shows the original.
SPACED_LETTERS = re.compile(r"(?<!\w)(?:[^\W\d_] ){3,}[^\W\d_](?!\w)")
SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+|\n+")
MAX_EXCERPT_CHARS = 200
EXCERPT_LEAD_CHARS = 80


def _is_latin_letter(char: str) -> bool:
    return char.isalpha() and unicodedata.name(char, "").startswith("LATIN")


def _fold_token(match: re.Match) -> str:
    token = match.group(0)
    if any(c in CONFUSABLE_CHARS for c in token) and any(_is_latin_letter(c) for c in token):
        token = token.translate(CONFUSABLES)
    if any(c in LEET_CHARS for c in token) and sum(c.isalpha() for c in token) >= MIN_LETTERS_FOR_LEET:
        token = token.translate(LEET)
    return token


def strip_invisible(text: str) -> str:
    """Drop format characters (zero-width spaces, joiners, bidi controls)."""
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def fold(text: str) -> str:
    """Matching form: NFKC, no invisible characters, case-folded, targeted look-alike repair."""
    folded = SPACED_LETTERS.sub(lambda m: m.group(0).replace(" ", ""), basic_fold(text))
    return TOKEN.sub(_fold_token, folded)


def basic_fold(text: str) -> str:
    """NFKC, no invisible characters, case-folded. Safe for URLs and domains."""
    return strip_invisible(unicodedata.normalize("NFKC", text)).casefold()


def skeleton(text: str) -> str:
    """Comparison form for domain labels: every listed look-alike letter becomes Latin."""
    return basic_fold(text).translate(CONFUSABLES)


def decode_subject(raw: str) -> tuple[str, bool]:
    """Decode RFC 2047 encoded-words locally. Return (text, was_encoded)."""
    if "=?" not in raw:
        return raw, False
    try:
        decoded = str(make_header(decode_header(raw)))
    except (HeaderParseError, LookupError, UnicodeDecodeError, ValueError):
        return raw, False
    return decoded, decoded != raw


def sentences(text: str) -> list[str]:
    collapsed = (" ".join(part.split()) for part in SENTENCE_BREAK.split(text))
    return [sentence for sentence in collapsed if sentence]


def excerpt(sentence: str, match_start: int) -> str:
    # ponytail: match offsets come from the folded text, so the window is approximate
    # when folding changes length. Map offsets exactly if excerpts ever miss the phrase.
    if len(sentence) <= MAX_EXCERPT_CHARS:
        return sentence
    start = max(0, match_start - EXCERPT_LEAD_CHARS)
    window = sentence[start : start + MAX_EXCERPT_CHARS]
    return ("…" if start else "") + window + ("…" if start + MAX_EXCERPT_CHARS < len(sentence) else "")


# ---- HTML -------------------------------------------------------------------------

BODY_SOURCE = "Message body"
HIDDEN_SOURCE = "Message body (hidden element)"
ATTRIBUTE_SOURCES = (("alt", "Image alt text"), ("title", "Title attribute"), ("aria-label", "ARIA label"))
NON_TEXT_TAGS = ("script", "style", "template", "head", "noscript")
# Hard blocks always end a sentence. Soft blocks join the next block when their text
# does not end with terminal punctuation, so "<p>Act</p><p>now.</p>" reads "Act now."
HARD_BLOCKS = (
    "h1", "h2", "h3", "h4", "h5", "h6", "li", "ul", "ol", "table", "tr", "td", "th",
    "pre", "hr", "dt", "dd", "caption",
)
SOFT_BLOCKS = ("p", "div", "section", "header", "footer", "blockquote", "article", "center")
TERMINAL_PUNCTUATION = ".!?:;"
HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.IGNORECASE)


@dataclass(frozen=True)
class Segment:
    source: str
    text: str


def clean_soup(html: str) -> BeautifulSoup:
    """Parse HTML as data and drop comments and non-text elements (script, style, head)."""
    soup = BeautifulSoup(html, "html.parser")
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        comment.extract()
    for tag in soup.find_all(NON_TEXT_TAGS):
        if not tag.decomposed:
            tag.decompose()
    return soup


def _is_hidden(tag) -> bool:
    return tag.has_attr("hidden") or bool(HIDDEN_STYLE.search(tag.get("style", "")))


def _separator(text: str) -> str:
    text = text.strip()
    return "\n" if not text or text[-1] in TERMINAL_PUNCTUATION else " "


def mark_block_breaks(soup: BeautifulSoup) -> None:
    for tag in soup.find_all(HARD_BLOCKS):
        tag.insert_after("\n")
    for tag in soup.find_all(SOFT_BLOCKS):
        tag.insert_after(_separator(tag.get_text("")))
    for tag in soup.find_all("br"):
        tag.replace_with(_separator(tag.find_previous(string=True) or ""))


def html_segments(html: str) -> tuple[Segment, ...]:
    """Visible text, hidden-element text, and alt/title/aria-label values, each labelled."""
    soup = clean_soup(html)
    attribute_texts = {
        label: [tag[attr] for tag in soup.find_all(attrs={attr: True}) if str(tag[attr]).strip()]
        for attr, label in ATTRIBUTE_SOURCES
    }
    mark_block_breaks(soup)
    hidden_texts = []
    for tag in soup.find_all(_is_hidden):
        if tag.decomposed:
            continue  # inside a hidden element already collected
        hidden_texts.append(tag.get_text(""))
        tag.decompose()

    segments = [Segment(BODY_SOURCE, soup.get_text(""))]
    if any(t.strip() for t in hidden_texts):
        segments.append(Segment(HIDDEN_SOURCE, "\n".join(hidden_texts)))
    segments.extend(Segment(label, "\n".join(map(str, values))) for label, values in attribute_texts.items() if values)
    return tuple(segments)
