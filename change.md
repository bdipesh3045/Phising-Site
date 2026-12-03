How the project is built
Status: Required form-based pipeline complete: C1–C7, links (U1–U10, L1–L2, reputation), static attachments, one scorer, hardened local app. Optional EML import not started.
This will help me later to create a report on how things are built.
Architecture
The application uses one Flask service and one Jinja page. On submission, Flask validates the sender, message, optional URLs, and attachments. Three local analyzers return structured findings. A scorer counts each category once, applies the 100-point cap, and passes the result back to the template. The browser displays the result and helps the user correct form errors.
Area	Planned implementation
Frontend	Use frontend.md for the visual design. Keep labelled form fields, Analyze and Clear actions, and result states for success, validation errors, and limited checks.
Intake	Flask serves GET / and accepts the multipart form at POST /analyze. Apply the file, field, and request limits in phing.md.
Sender and message checks	Evaluate pressure, credential or sensitive-data requests, impersonation, Reply-To mismatch, and unusual payment instructions. Return the phrase or domain comparison behind each finding.
Link checks	Extract links from submitted text, HTML anchors, and manual entries. Compare the displayed and actual domains, report structural indicators, and check the fictional local reputation list.
Attachment checks	Inspect bounded bytes and report filename, size, signature status, SHA-256, and any risk indicators. Use the highest attachment tier across submitted files.
Scoring and results	Apply the documented weights and risk bands. Preserve all findings and display the reason for each scored category, any limitations, and the recommended action.
Verification	Use fictional fixtures with pytest and Flask's test client. Record actual findings and scores, check request boundaries, and capture screenshots for the course report.


Demo scenario
Submit a fictional message with urgent wording, a misleading hyperlink, and a harmless attachment fixture with a risky name. The planned result is 60/100, high risk. Correct only the hyperlink destination and submit again. The planned result is 45/100, medium risk, with the pressure and attachment findings visible. Record the observed scores once the demo runs.
Build record
Add an entry after each completed milestone. Update the architecture table when actual routes, paths, or data flow differ from the plan.
### YYYY-MM-DD — Feature name

- Status: Implemented, verified, or pending.
- Files: List the actual paths and what each file owns.
- How it works: Describe the input, backend steps, and user-visible output.
- Decisions: Record material choices or differences from the specs.
- Verification: Record commands or manual checks and their actual results.
- Remaining work: List open issues and checks still pending.

### 2026-11-28 — Milestone 1: form, validation, urgency rule, score panel

- Status: Implemented and verified.
- Files:
  - `app.py`: routes `GET /` and `POST /analyze`; request limits (16 MiB, 32 form parts); `MemoryRequest`, which keeps uploads in request-owned `BytesIO` streams; pages for oversized requests (413) and analyzer failures (500).
  - `analysis/models.py`: frozen records `Address`, `Upload`, `EmailInput`, `Finding`, `AnalysisResult`.
  - `analysis/parse.py`: field validation and limits, single-address parsing for From and Reply-To, the HTML detection rule, and attachment count, size, and empty-file checks.
  - `analysis/content.py`: visible-text extraction for HTML bodies and rule C1 (urgency).
  - `analysis/scoring.py`: category points, attachment tiers, the 100-point cap, bands, and recommendations.
  - `analysis/pipeline.py`: runs the analyzers and builds the result.
  - `templates/index.html`, `static/style.css`, `static/app.js`: the page, following `frontend.md`.
  - `tests/`: fixtures T1 and P1, plus parser, content, scoring, and route tests.
- How it works: the browser posts the multipart form to `/analyze`. `parse_form` validates every field and returns either an `EmailInput` or per-field errors. On errors, the page re-renders with a 400 status, an error summary, inline messages, and the text values kept. Otherwise `pipeline.analyze` runs C1 on the subject and visible body text, `scoring` applies the category policy, and the template renders the band, score, recommendation, point breakdown, findings with evidence, coverage notes, and disclaimer.
- Decisions:
  - Moved the specs from `.claude/` to the project root so the links in `CLAUDE.md` work. Renamed `design.md` to `frontend.md`.
  - Used a uv project on Python 3.12 with flask, beautifulsoup4, and pytest. tldextract will be added in the links milestone.
  - HTML detection: the body counts as HTML when it contains at least one start or end tag from a fixed list (`parse.HTML_TAG`). Text such as `Name <name@example.test>` stays plain text.
  - These parts of an HTML body are not scanned: script, style, head, template, noscript, comments, and elements with the `hidden` attribute or `display:none` / `visibility:hidden` styles.
  - C1 reports one finding per source (subject, body). The evidence is the first matching sentence, up to 200 characters.
  - A selected zero-byte file is a validation error that names the file. An empty file picker is ignored.
  - No CSRF tokens or rate limiting: the app is local and single-user, with no accounts, no stored data, and no side effects.
  - Aligned `frontend.md` with `phing.md`: the "Analyze Email" label, the result order, cards for links and attachments, the field limits, and the analysis-failure state.
- Verification:
  - `uv run pytest`: 63 passed. Covers T1 (0, low), P1 (15, low), address parsing, field limits, line-specific URL errors, attachment limits, HTML visibility, C1 positive and negative cases, band boundaries 29/30 and 59/60, category deduplication, both attachment tiers, the 100-point cap, output escaping, the 413 response for request size and part count, analyzer failure, and in-memory upload streams released at teardown.
  - Manual: ran `uv run flask --app app run --host 127.0.0.1` and submitted P1 in Chrome. Result: 15/100 Low risk, two C1 findings with evidence, and no console errors.
  - Not verified: the mobile layout in a real narrow browser window (the window resize did not apply). Report screenshots are not captured yet.
- Remaining work: C2–C7, the bulk-mail cue, and `data/organizations.json`; link extraction, link checks, and the reputation list; static attachment inspection; fixtures T2–T9 and the link-change demo; README; screenshots.

### 2026-11-28 — Landing page and light theme

- Status: Implemented and verified.
- Files: `templates/index.html` (header nav, hero with a static example result, What it checks, How scoring works, Safe by design, footer), `static/style.css` (landing styles; dark theme removed), `analysis/scoring.py` (added a rules column and `BAND_RANGES`, used by both the scorer and the page), `app.py` (passes the policy to the template), and `frontend.md`.
- Decisions: the landing page sits above the analyzer on the same page, so `GET /` and the one-page contract in `phing.md` stay unchanged. The scoring table on the page is rendered from `scoring.py`. Dark mode was removed at the user's request.
- Verification: `uv run pytest`: 63 passed (route tests updated to check the landing sections, the policy table, and the Clear link). Manual: the page loaded in Chrome at 127.0.0.1:5055, and I checked the hero, checks, scoring, safety, and analyzer sections visually.
- Remaining work: the landing copy describes the link and attachment checks, which are not built yet. Finish them before the demo or adjust the copy.

### 2026-11-28 — Hero image and page background

- Status: Implemented and verified visually.
- Files: `static/img/hero-email.svg` (a new hand-written SVG illustration served locally), `templates/index.html` (the hero now shows the illustration with an overlapping example score card), `static/style.css` (body glows, a dot grid, and hero image layout; the old example findings styles were removed), and `frontend.md`.
- Decisions: the image is a local SVG, so the page still loads no external images. The example card score (80) matches the indicators in the illustration under the current scoring policy.
- Verification: `uv run pytest`: 63 passed. Checked the hero in Chrome at desktop width.

### 2026-11-28 — Checker moved to its own page with a mail compose UI

- Status: Implemented and verified.
- Files: `templates/base.html` (shared layout), `templates/_macros.html` (band and toolbar icons), `templates/landing.html` (landing at `GET /`), `templates/analyze.html` (compose window and results at `GET`/`POST /analyze`). Removed `templates/index.html`. `app.py` adds the `GET /analyze` route (`compose`), `render_checker`, and a context processor for the scoring policy. `static/style.css` (compose window styles; the old `.layout` was removed), `static/app.js` (attachment chips, `.js` class, a guard for the landing page), `tests/test_app.py`, and `frontend.md`.
- How it works: the landing buttons go to `/analyze`. The compose window posts to `POST /analyze` as before, and the same page renders the results panel, validation errors, or the failure state.
- Decisions:
  - **Spec deviation (user decision):** `phing.md` names `GET /` as the analyzer page. The analyzer now lives at `GET /analyze`, and `GET /` is the landing page. Server behavior, the field names, validation, and same-page results are unchanged.
  - Results sit in a side panel next to the compose window.
  - There is no "To" field (it is not in the spec). The page states "Nothing is sent" so the mail-style UI is not mistaken for a real mail client.
  - Reply-To and Extra links use `<details>`, so they work without JavaScript. Attachment chips are JS-only; without JS the native file input stays visible.
- Verification: `uv run pytest`: 65 passed (new tests cover the landing CTA to `/analyze`, the empty compose form with all six field names, and Reply-To opening on error). Manual Chrome checks: the empty compose page, a P1 submission giving 15/100 Low with two C1 findings in the side panel, and a two-address From giving the error banner, the red row, and the text kept. No console errors.
- Remaining work: check a narrow mobile window. Attachment chips with a real file selection were not exercised in the browser.

### 2026-11-28 — Scanner fixes, local hardening, links and attachments, and open-source ideas

- Status: Implemented and verified (168 tests pass; manual checks in Chrome and with curl).

**1. Email text and sender analysis**
- `analysis/text.py` (new): `fold()` is the matching form. It applies NFKC, removes invisible format characters (zero-width, joiners, bidi), and case-folds. It also repairs look-alike Cyrillic and Greek letters, but only inside words that mix them with Latin letters, and digit swaps (`URG3NT`), but only inside words with at least two letters. Russian, Greek, Nepali, French, and Spanish text produce no findings (tested). Evidence always shows the original sentence.
- `decode_subject()` decodes RFC 2047 encoded-words locally (`email.header`). Findings show the source "Subject (decoded)". Unknown charsets fall back to the raw text.
- `html_segments()` parses HTML as data:
  - Script, style, head, template, noscript, and comments are never text.
  - Text in `hidden`, `display:none`, or `visibility:hidden` elements is scanned and labelled "Message body (hidden element)". This closes the CSS `!important` re-show evasion.
  - `alt`, `title`, and `aria-label` values are separate evidence sources.
  - Hard blocks (headings, list items, table cells) always end a phrase. Soft blocks (`p`, `div`, …) join the next block when their text has no terminal punctuation, so `<p>Act</p><p>now.</p>` matches. A benign test checks that "Final" in a heading plus "Notice board…" in a paragraph, and adjacent table cells, do not match.
- `analysis/domains.py` (new): `canonical_host()` gives one IDNA (UTS #46) A-label form for From, Reply-To, links, the catalog, and the reputation list. Full-width letters, the ideographic full stop, case, and a trailing dot all compare equal (tested). Registrable domains come from `tldextract` with the bundled PSL only, plus the reserved suffixes `example`, `test`, `invalid`. `data/organizations.json` holds the fictional catalog.
- `analysis/content.py` (rewritten): adds C2 (threat), C3 (credential request or account verification; negated safety reminders are skipped), C4 (data request; long numbers in evidence become `[number hidden]`), and C7 (payment verb with an unusual method). Also adds C5 and C6 and the zero-point BULK cue.
  - C5 fires when the display name names a catalog organization from another domain. It explains close spellings (edit distance ≤ 2) and look-alike letters.
  - **An email address inside the display name is an identity claim**: the finding shows the claimed domain and the actual sender domain.
  - C6 compares the registrable domains of From and Reply-To.
- `analysis/parse.py`: domains are validated and stored in canonical form. The subject is decoded after validation.

**2. Local hardening and clearer results**
- `app.py`: `TRUSTED_HOSTS = ["127.0.0.1", "localhost"]` (a foreign Host gets 400). `POST /analyze` refuses any `Origin` other than the page's own (403; a missing Origin is allowed). Every response carries `Content-Security-Policy` (`default-src 'self'` … `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, and `Referrer-Policy: same-origin`.
  - **Bug found in browser verification:** with `Referrer-Policy: no-referrer`, Chrome sent `Origin: null` on our own form POST (the Fetch spec does this), so the normal form got 403. I switched to `same-origin`, re-verified in Chrome, and added a comment and a test.
- Inline styles removed for the CSP. The score bar is now an SVG `<rect width>` (`meter` macro in `templates/_macros.html`). The hero SVG uses presentation attributes instead of a `<style>` element. A test checks that pages contain no `style="` and no inline `<script>`.
- The low band shows a neutral info icon and **"Few indicators found"**, with neutral color `--low: #5b6470`.
- `templates/_results.html` (new partial):
  - Completed, Limited, and Unavailable checks are listed beside the score.
  - Link cards show source, label, masked destination, scheme, hostname, registrable domain, findings, and status.
  - Attachment cards show size, extension, signature and status, SHA-256, and risk.
  - Coverage rows carry status tags.
- Every check that the landing and empty-state copy advertises now exists. `README.md` documents localhost startup with debugging off.

**3. Open-source ideas** (licenses checked with the GitHub API: PhishingScanner MIT, Phishing.Database MIT, ThePhish AGPL-3.0; no code copied)
- PhishingScanner: structured per-URL result → `LinkResult` in `analysis/links.py`. Kept local; HTTP, DNS, and TLS checks dropped.
- Phishing.Database: versioned host list → `data/reputation_examples.json` (source and version metadata) and exact-host rule R1. Hits show the list source and version. A miss is 0 points, and repeat hits count once in the URL category (tested).
- ThePhish: extract, analyze, then aggregate → `analysis/pipeline.py` runs the content, link, and attachment analyzers and sends all findings to `scoring.score_findings`. The page renders the real backend results.
- Also new: `analysis/attachments.py` (F1 risky extension, F2 double extension, F3 bidi control, F4 executable signature, F5 signature mismatch, F6 macro, F7 encrypted archive, F8 is not used, F9 PDF active content, F10 PDF open action [informational]). It reads ZIP central-directory metadata only, for at most 500 members, and never decompresses.

**Commands run and results**
- `uv add tldextract` (5.4.0; `idna` came with it).
- `uv run pytest` → **168 passed**. New files: `tests/test_text.py`, `tests/test_links.py`, `tests/test_attachments.py`. Rewritten: `tests/test_content.py`, `tests/test_fixtures.py`. Hardening tests added to `tests/test_app.py`.
- Fixtures T1–T9 and T8-corrected all matched their expected rules and scores **before** any weight tuning: T1 0, P1 15, T2 35, T3 70, T4 30, T5 0, T6 45, T7 100 (110 uncapped), T8 60, T8-corrected 45, T9 15.
- curl against the running app: foreign Host → 400; `Origin: https://attacker.example` → 403; same-origin POST → 200. The CSP, nosniff, and Referrer-Policy headers are present. T8 over real multipart → 60 High (C1, L1, F2). The corrected link → 45 Medium (C1, F2).
- `openssl dgst -sha256` matches Python's `hashlib` for both fixtures: `plain.pdf` 0c57c533…5fdf6 and `harmless.txt` 4d06b7b5…4cc4a6.
- Chrome: submitted T6 through the real compose form → 45/100 Medium, U5 and L1 on the link card, checks beside the score, no console or CSP errors.

**Remaining limitations**
- No SPF, DKIM, or DMARC (the pasted From line is unauthenticated). The word lists are English only. Text in images is not read. Text hidden by stylesheet classes is labelled as visible text.
- OLE2 macro streams, archive member contents, and hex-escaped PDF names are not decoded.
- C5 looks at the display name only, not claims of identity in the body.
- Not verified: a real narrow mobile window; attachment chips with a real file picked in Chrome (curl covered the multipart path). Screenshots for the report are not captured yet.
- Optional EML import has not been started.

### 2026-11-29 — Assignment-brief alignment, readable report, home pipeline animation

- Status: Implemented and verified (175 tests; Chrome).
- **Brief alignment** (Phishing Email Detection Platform brief):
  - Classification wording is now "Low risk / Medium risk / High risk" with the brief's meanings. The low band keeps a neutral icon.
  - Added the caveats "HTTPS does not prove trustworthiness" and "a PDF or Office file is not guaranteed safe; a suspicious name is an indicator, not proof".
  - Added two fixtures: FP1, a legitimate IT password notice that scores 35 Medium (false positive), and FN1, a BEC opener that scores 0 (false negative).
  - `evaluate.py` writes the expected-versus-actual table to `docs/evaluation.md` (13 samples, all match).
- **Report redesign** (`templates/_results.html`, `templates/analyze.html`, `templates/_compose.html`, `static/style.css`):
  - After analysis the compose window collapses into an "Email checked" summary bar, and the report takes the full width.
  - A verdict block shows the score, classification, category points, top three reasons, what to do, and check counts.
  - A sticky section menu leads to grouped evidence with highlighted phrases, one-line link and attachment rows with details folded away, and a collapsed coverage list.
  - Backend support: `Finding.match`, `AnalysisResult.top_reasons` and `message_groups`, `scoring.top_reasons` and `CATEGORY_LABELS`, and the `highlight` template filter (escapes first, adds only `<mark>`).
- **Home page:**
  - Added a "How it works" pipeline section with a scroll-linked motion path (CSS `offset-path` and a named view timeline), with a static fallback and a reduced-motion fallback.
  - The first version used a sticky full-screen scene, which left large empty gaps. The user said sections looked too separated, so it now scrolls in normal flow, and the hero and section spacing were tightened.
- Bug fixed during verification: the verdict box showed grey for every band because the `.verdict` default `--band` overrode `.band-*`. The default was removed.
- **Screenshots** in `docs/screenshots/`: tests 1–6, the T8 demo before (60 High) and after (45 Medium), FP1, FN1, the home hero, the pipeline mid-animation, and attachment chips with a real file.
- Commands: `uv run pytest` → 175 passed. `uv run python evaluate.py > docs/evaluation.md` → 13/13 match. Chrome: no console or CSP errors on `/` and `/analyze`.
- Remaining: a check at narrow mobile width in a real device window. The report document (5–8 pages) is not written yet.
- Credits (user request): the footer on every page lists the projects whose ideas were adapted (with licenses), the libraries and tools used (Flask, Werkzeug, Jinja, MarkupSafe, Beautiful Soup, tldextract, idna, pytest, uv), and the data and guidance used (Public Suffix List, Outlook blocked attachment types, NIST Phish Scale TN 2276, emilkowalski/skills). Licenses come from the installed package metadata. All links were checked to resolve (one wrong NIST URL was replaced). The README has the same list as a table with versions.

### 2026-11-29 — Vercel-ready configuration and design fixes

- `app.py`: `trusted_hosts()` adds `.vercel.app` and `EXTRA_TRUSTED_HOSTS` only when `VERCEL=1`. `ProxyFix` is enabled on Vercel. `MAX_REQUEST_BYTES` is 4 MiB on Vercel (platform body cap 4.5 MB) and 16 MiB locally. The compose hint shows the total limit.
- Copy no longer says "runs on this computer" or "offline"; it says "no outside lookups" and "nothing stored", which holds both locally and when hosted.
- Added `.vercelignore` (tests, docs, Markdown, and the venv are not uploaded). `.gitignore` now excludes `.vercel/`, `.claude/`, `skills-lock.json`, and `.env*`.
- Design hook fixes: the evidence quote uses a tinted box instead of a side stripe, and the credits heading got a stronger size step.
- Verification: `uv run pytest` → 176 passed. A simulated Vercel request (`VERCEL=1`, Host `phising-site.vercel.app`, `X-Forwarded-Proto: https`) returned 200 for GET and for a same-origin POST, and 400 for a foreign host.

### 2026-11-29 — UI refinement (Impeccable + Apple design pass) and angler scroll scene

- Status: Implemented and verified (176 tests; headless Chrome at 1280 and 390 px; Chrome at 1440 px with scroll).
- Files: `static/style.css` (reorganised; about 40 lines of unused rules removed), `templates/landing.html`, `templates/_results.html`, `frontend.md`.
- **Fixes found in before-screenshots:**
  - The scoring policy table had no side padding (a later `.breakdown` rule overrode `.policy`). It now has padding and a tinted header row.
  - Rule-ID chips (`C1`, `L1`, `F2`) used the page background colour on the page background, so they were invisible. They are now tinted chips in a fixed-width column, so wrapped reasons align on mobile.
  - The programmatically focused "Result" heading drew a full-width blue box. It no longer shows a ring (it is not a control); every control still shows one.
  - The hero example card used a legacy two-column grid, which wrapped "High risk" onto two lines. Removed.
  - On mobile, button and nav labels wrapped mid-label. Buttons and nav links no longer wrap.
- **Refinements:**
  - Result sections are inset grouped lists (one white surface, hairline rows), and evidence quotes sit in a tinted block inside them. The coverage list uses the same treatment.
  - The section menu is solid instead of translucent (frontend.md allows only the header to be translucent), with count badges and a right-edge fade on mobile.
  - The verdict has a divider between score and reasons. The meter track is tinted with the band colour.
  - "Details" toggles use a rotating chevron.
  - The landing page has larger section spacing. "Safe by design" is a four-column row with hairlines. The hero eyebrow is now a note under the buttons, with the same text.
  - Browser surfaces: selection colour, caret colour, underline offset, `text-wrap: balance` and `pretty`. Hover states apply only on `(hover: hover)` devices. Anchor links scroll smoothly unless reduced motion is set.
- **Angler scroll scene (user request):**
  - On the landing page's right gutter, a hooded attacker lowers a fishing line as you scroll. At the bottom the hook catches an email, which tilts up and shows a warning badge.
  - It uses only CSS scroll timelines and no JavaScript, so the CSP is unchanged. It is `aria-hidden`.
  - It is hidden below 80rem (no room beside the content), without scroll-timeline support (it is decorative), and with reduced motion.
  - Conflict noted: frontend.md §1 says "calm, not alarming". The user asked for the scene, so it stays small, in the gutter, out of the content column, and on the landing page only.
- Commands: `uv run pytest` → 176 passed. `impeccable detect` on the changed files → no findings.
- Chrome at 1440×900: scrolled to 0%, 50%, and 100%. The line descends, the reel turns, and the hook meets the email at the bottom (`--u` = 1.4px).
- Not verified: Safari 26 and Firefox (Firefox has no scroll timelines, so the scene should stay hidden); a real phone.
- Credits update (user request): removed the emilkowalski/skills (apple-design) entry from the footer's "Data and guidance" list and from the README tools table.

### 2026-12-02 — Review fixes: crash, brand catalog, wording, held-out evaluation

- Status: Implemented and verified.
- Files:
  - `analysis/links.py`: link extraction reads every anchor before deleting any. Nested or unclosed `<a>` tags used to crash the analyzer (HTTP 500, no score), which an attacker could use to avoid a verdict.
  - `data/brands.json` (new) and `analysis/domains.py`: the catalog now loads the fictional organizations plus 21 commonly impersonated brands. An optional `labels` list sets which hostname tokens count as the brand, so generic words such as "office" and "live" do not. The look-alike check now also tests each hyphen-separated part of a domain and digit swaps (`paypa1`, `app1e`, `micros0ft`). Added `lookalike_organizations()`.
  - `analysis/content.py`: C5 also fires when the sender domain imitates a catalog brand with no display-name claim. Wider wording: C1 (`promptly`, `without delay`, `mandatory`, `action required`), C2 (`will stop working`, `stop receiving messages`, `profile`), C3 (`login information`, `username and password`, "sign in here to…" / "log in to restore…"), C7 (`new vendor/supplier/payee`, `urgent/confidential payment`). The coverage note gives the catalog size instead of naming every organization.
  - `analysis/text.py`: `fold()` rejoins four or more spaced-out single letters (`U R G E N T`) before matching.
  - `tests/fixtures/holdout.json`, `evaluate_holdout.py`, `docs/holdout_evaluation.md`, `tests/test_holdout.py` (new): 40-sample held-out set, metrics script, results, and a regression floor.
  - Tests added in `tests/test_links.py`, `tests/test_content.py`, and `tests/test_app.py`.
- Decisions:
  - The held-out set was written after the rule changes and run once. Rules were not changed afterward, so the numbers are a fair baseline. Tune future rules on `emails.json` and only re-measure on `holdout.json`.
  - Real brand domains appear only as local reference data and in legitimate held-out samples. Attacker domains stay on reserved TLDs.
- Verification:
  - `pytest`: 206 passed (176 before).
  - `evaluate.py`: all 13 original fixtures still match; `docs/evaluation.md` is unchanged.
  - `evaluate_holdout.py`: TP 11, FN 9, FP 0, TN 20. Recall 55%, precision 100%, F1 71%, accuracy 78%.
- Remaining work, from the held-out misses:
  - H-P09: C7 needs "payments" (plural) and "sent to the new account" as payment wording.
  - H-P15: `.html`/`.htm` attachments are not flagged. They are a common credential-phishing vector.
  - H-P04, H-P09: one category scores at most 15–20, so a clear gift-card or bank-change fraud email stays low. Consider weighting C7 higher.
  - H-P16, H-P17, H-P20: QR-code lures, plain file-share links, and conversational openers have no rule. Document them as limitations or add rules, then re-measure.

### 2026-12-02 — Landing polish (impeccable craft-floor pass)

- Status: Implemented and checked in the browser at 1280×820 and 375×812.
- Files: `static/style.css`, `templates/landing.html`, `static/img/hero-email.svg`, `frontend.md`.
- Changes: warm paper/ink neutrals replace the Apple palette (`--bg #f4f3ef`, `--text #17181b`, `--muted #5d5f66`, `--border #d7d5ce`; the blue accent and band colors are unchanged); removed the radial glows and dot grid behind the hero; the h1 now says what the tool does instead of repeating the product name; "What it checks" is a ruled list instead of three identical cards, and the monospace labels above headings are gone (rule ranges now follow the description); leftover hard-coded colors now use the tokens.
- Not changed: the checker and results UI (already specific to the product), the scroll-driven pipeline diagram, and the angler scene.
- Verification: `pytest` 206 passed; no horizontal scroll at 375px.

### 2026-12-02 — Checker: demo samples, print report, compact header

- Status: Implemented and checked in the browser at 1280×820 and 375×812.
- Files: `app.py` (`demo_samples()`, `GET /analyze?sample=<id>`), `data/samples.json` (new), `templates/_results.html`, `templates/analyze.html`, `static/style.css`, `static/app.js`, `tests/test_app.py`.
- How it works: the empty results panel lists six fictional samples (T1, T2, T3, T6, FP1, FN1). Each is a link that re-renders the form with that sample's fields, and unknown ids fall back to an empty form. With JavaScript, a result shows a **Print or save as PDF** button. Before printing, `app.js` opens every closed `<details>` in the report and closes them again afterwards. Print CSS hides the header, footer, form, and section menu. After a result, the page intro shrinks so the verdict sits in the first viewport.
- Decisions: the samples are copied from `tests/fixtures/emails.json` because `tests/` is not deployed to Vercel, and `test_demo_samples_match_the_graded_fixtures` keeps the two identical. Only samples without attachments are offered, because a link cannot fill a file input.
- Verification: `pytest` 210 passed. T3 loaded from the panel and analyzed to 70, high. Not verified: the browser's print preview itself, because the automation cannot open the print dialog.

