# Phishing Email Detection Platform

An educational, offline Flask app that assesses a **fictional** email's sender, wording, links, and attachments. It shows the evidence behind every point, explains what it could not check, and recommends a next action. A low score means few indicators were found. It never shows that an email is legitimate.

## Run it locally (debugging off)

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run flask --app app run --host 127.0.0.1 --port 5055
```

Open <http://127.0.0.1:5055/>. The checker is at <http://127.0.0.1:5055/analyze>.

- **Debugging is off** by default. Do not add `--debug`: Werkzeug's interactive debugger lets anyone who can reach the page and get past its PIN run code on the machine.
- **Keep `--host 127.0.0.1`.** The app accepts only the `127.0.0.1` and `localhost` Host headers (`TRUSTED_HOSTS`) and is not meant to be exposed on a network. `flask run` is a development server.
- Port 5000 is often taken by AirPlay Receiver on macOS, so the examples use 5055.

## Deploy to Vercel (optional)

`app.py` exports `app`, so Vercel detects the Flask app with no extra configuration (`pyproject.toml` + `uv.lock`). When `VERCEL=1`:

- Allowed hosts are `127.0.0.1`, `localhost`, and `*.vercel.app`. Add custom domains with the `EXTRA_TRUSTED_HOSTS` environment variable (comma-separated).
- Vercel's HTTPS proxy headers are trusted (`ProxyFix`), so the same-site Origin check still works.
- The request limit drops to 4 MiB, because Vercel rejects bodies over 4.5 MB.

A hosted copy processes pasted text on Vercel's servers. The app still makes no outside lookups and stores nothing, but the assignment asks not to transmit email contents to third-party services. Use fictional samples only. The local run remains the reference setup for grading.

## Test it

```bash
uv run pytest
```

Measure detection on the 40-email held-out set (20 phishing, 20 legitimate) that was written after the rules were finalized and is never used to tune them:

```bash
uv run python evaluate_holdout.py > docs/holdout_evaluation.md
```

Baseline (2026-12-02): recall 55% (11/20), precision 100%, 0 false positives. See [docs/holdout_evaluation.md](docs/holdout_evaluation.md). `tests/test_holdout.py` fails if a change lowers these numbers.

Print the expected-versus-actual table for every sample (used in the report):

```bash
uv run python evaluate.py > docs/evaluation.md
```

Screenshots of every test scenario, the link-plus-attachment demo, and the false-positive and false-negative examples are in `docs/screenshots/`.

All tests are offline. They use fictional emails, reserved domains (`.example`, `.test`, `.invalid`), documentation IP addresses (192.0.2.0/24, 198.51.100.0/24), a plain local PDF, and harmless text bytes under risky filenames. No executable files are included.

## How it works

```
Form (/analyze) → parse.py (validate, decode subject, canonical domains)
               → content.py      sender + message rules C1–C7, bulk-mail cue
               → links.py        U1–U10, L1–L2, classroom reputation list
               → attachments.py  static checks, F1–F10
               → scoring.py      one scorer: category points, cap, bands, advice
               → templates       score, checks beside the score, evidence cards, coverage
```

| Path | Responsibility |
|---|---|
| `app.py` | Routes, request limits, in-memory uploads, trusted hosts, Origin check, security headers |
| `analysis/parse.py` | Field validation and limits, single-address parsing, RFC 2047 subject decoding |
| `analysis/text.py` | Matching normalization, HTML-to-text with labelled sources (visible, hidden, alt/title/aria-label) |
| `analysis/domains.py` | IDNA (UTS #46) canonical hostnames, registrable domains (bundled PSL), organization catalog |
| `analysis/content.py` | C1–C7 and the zero-point bulk-mail cue |
| `analysis/links.py` | Link extraction and per-link structured results |
| `analysis/attachments.py` | Name, signature, ZIP-directory, and PDF-marker checks, plus SHA-256 |
| `analysis/scoring.py` | Scoring policy (single source for the page's policy table) |
| `analysis/pipeline.py` | Runs the analyzers and aggregates their findings |
| `data/organizations.json` | Fictional catalog: Bayou Ridge University, Lantern Trust Bank |
| `data/brands.json` | Offline list of 21 commonly impersonated brands (PayPal, Microsoft, DHL, …) with their real domains and the hostname tokens used for look-alike checks |
| `data/reputation_examples.json` | Fictional, versioned host list for exact-match lookups |
| `tests/` | Unit, route, and fixture tests (T1–T9 and the link-change demo) |

### Scoring

Each category counts once per email. The attachment category uses the highest file severity. The total is capped at 100. Bands: 0–29 low ("Few indicators found"), 30–59 medium, 60–100 high.

| Category | Rules | Points |
|---|---|---|
| Pressure | C1, C2 | 15 |
| Sensitive information | C3, C4 | 20 |
| Sender identity mismatch | C5, C6 | 20 |
| Unusual payment | C7 | 15 |
| Suspicious URL characteristics | U2–U10, reputation hit (R1) | 15 |
| Misleading destination | L1, L2 | 15 |
| Attachment risk | highest file severity | 15 medium / 30 high |

U1 (plain HTTP), the bulk-mail cue, and the PDF opening-action marker are informational and carry zero points.

### Demo

The checker's empty results panel lists fictional samples (`data/samples.json`, copied from the graded fixtures and kept identical by a test). Each one is a plain link, `/analyze?sample=T3`, that fills the form without JavaScript. After a result, **Print or save as PDF** prints the report with every detail expanded.


| Input | Expected |
|---|---|
| T8: pressure + link text `www.bayouridge.example` pointing to `parking-renewal.test` + `parking_permit.pdf.exe` (harmless bytes) | **60/100, high** |
| The same email with only the link destination corrected | **45/100, medium**; pressure and attachment evidence still shown |

## References and attribution

No source code was copied from these projects. They were read for ideas, and the implementation here is original.

| Project | License | Idea used | Where |
|---|---|---|---|
| [Lintshiwe/PhishingScanner](https://github.com/Lintshiwe/PhishingScanner) ([source](https://github.com/Lintshiwe/PhishingScanner/blob/main/phishing_scanner.py)) | MIT | A structured per-URL result (parsed scheme and domain, indicator list, details) and structural checks such as IP hosts, long hostnames, excessive subdomains, shorteners, and homographs. Its HTTP, DNS, and certificate checks were left out to keep analysis offline. | `analysis/links.py` (`LinkResult`, `inspect`) |
| [Phishing-Database/Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | MIT | Indicators kept as versioned host lists with a status. Modelled with a tiny fictional list and exact-host matching; a miss is zero points. No real feed data is included. | `data/reputation_examples.json`, `analysis/domains.py` (`reputation_list`), rule R1 in `analysis/links.py` |
| [emalderson/ThePhish](https://github.com/emalderson/ThePhish) | AGPL-3.0 | The analysis flow: extract observables from an email, run several analyzers, aggregate their results into one verdict, and support manual review. Only the architecture idea was used. No AGPL code was copied, so its copyleft terms do not apply to this code. | `analysis/pipeline.py` |

Tools and libraries:

| Tool | Version | License | Used for |
|---|---|---|---|
| [Flask](https://github.com/pallets/flask) / [Werkzeug](https://github.com/pallets/werkzeug) / [Jinja](https://github.com/pallets/jinja) / [MarkupSafe](https://github.com/pallets/markupsafe) | 3.1.3 / 3.1.9 / 3.1.6 / 3.0.4 | BSD-3-Clause | Web app, request limits, templates, escaping |
| [Beautiful Soup](https://www.crummy.com/software/BeautifulSoup/) | 4.15.0 | MIT | Parsing pasted HTML as data |
| [tldextract](https://github.com/john-kurkowski/tldextract) | 5.4.0 | BSD-3-Clause | Registrable domains (bundled Public Suffix List, offline) |
| [idna](https://github.com/kjd/idna) | 3.20 | BSD-3-Clause | IDNA 2008 / UTS #46 hostname canonicalization |
| [pytest](https://github.com/pytest-dev/pytest) | 9.2.0 | MIT | Tests |
| [uv](https://github.com/astral-sh/uv) | 0.12.8 | MIT / Apache-2.0 | Environment and lockfile |
| [Public Suffix List](https://github.com/publicsuffix/list) | bundled snapshot | MPL-2.0 | Suffix data used by tldextract |

The same credits appear in the footer of every page.

Other sources used for rule choices:
- [NIST Phish Scale User Guide, NIST TN 2276](https://csrc.nist.gov/pubs/tn/2276/final) (cue categories).
- Microsoft's list of attachment types blocked in Outlook (`RISKY_EXTENSIONS` in `analysis/attachments.py`).
- OWASP file-upload and output-encoding guidance.
- The Public Suffix List as bundled with `tldextract`.
- RFC 2606 and RFC 6761 (reserved domain names) and RFC 5737 (documentation IP addresses).

## Limitations

- The pasted From line is text. There are no SPF, DKIM, or DMARC results, so the sender cannot be authenticated.
- Rules are fixed English word lists. Synonyms, other languages, and text inside images are missed. Unusual layouts (for example, a heading followed by a paragraph) are deliberately not joined into one phrase.
- Hidden-text detection reads `hidden` and inline `display:none` / `visibility:hidden`. Text hidden by stylesheet classes is still scanned, but it is labelled as visible body text.
- Links are never opened: no redirects, shortener expansion, certificates, or live reputation.
- Brand look-alike checks only know the brands in `data/organizations.json` and `data/brands.json`. A display name that happens to match a brand alias (for example "Apple") can raise C5.
- Held-out misses show the main blind spots: conversational business-email compromise, QR-code lures, HTML attachments, and plainly worded file-share links. Each category scores once, so a gift-card request alone (C7) stays at 15 points.
- Attachments are inspected statically. Legacy Office (OLE2) macro streams, archive contents, and hex-escaped PDF names are not decoded.
