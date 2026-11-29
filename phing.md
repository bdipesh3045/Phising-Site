
Loading library



Phishing Email Detection Platform
Build specification for a coding agent
Objective. Build a local Flask website that evaluates a fictional email’s sender, message, links, and attachments. Show the observed evidence behind every risk point, explain gaps in coverage, and recommend a next action. The assignment calls for phishing risk assessment. Include a zero-point bulk-mail cue for clear newsletter or unsubscribe wording. A single message provides limited evidence about whether the recipient subscribed.

Deliverable. A runnable one-page app, a documented scoring policy, harmless fixtures, and executable tests. Use Python 3.12+, Flask 3.1+, Jinja, plain CSS, BeautifulSoup with Python’s HTML parser, tldextract, and pytest. Use uv in a new project or the existing dependency workflow in an established project. Keep the implementation small enough to explain in class.

Instructions for the coding agent
Inspect the existing project before editing. Reuse its setup, tests, and naming where practical. Write fixture inputs and their expected findings before tuning rules.

Build in the order listed below. After each milestone, run the relevant unit and route tests, address any failures, and record what ran. Run the full suite before handoff.

Put detection in backend modules. A browser-side file-size check is a convenience. Server-side validation and scoring are authoritative.

Keep rule definitions, thresholds, and point values in named policies. For each triggered rule, return the source field or item, the evidence, and a plain-language explanation.

Work with fictional emails, reserved domains and documentation IPs, and harmless file bytes. Keep execution, remote lookups, third-party data transfers, accounts, and persistent message storage outside the app.

Finish the required form-based path before starting the optional EML importer. Record actual observations and screenshots after running the app.

1. What to borrow from the research
Reference	What the project uses	How to adapt it
Lintshiwe’s PhishingScanner	A structured result with parsed URL details, indicators, and a score.	Use the submitted URL string as evidence. Give malformed input a validation or coverage status. The source’s HTTP, DNS, and certificate inspection fall outside this local pipeline.
Phishing.Database	URL, domain, and IP indicators are organized into lists, with status categories and a way to report false positives.	Model the idea with a tiny versioned fictional hostname list. A match is evidence only for that list. A miss is zero points. Keep the live feed out of the assignment data and tests.
ThePhish	Extracts observables, runs analyzers, aggregates their outputs, and supports manual review.	Run three local analyzers with one finding format. Combine their results in one scoring module, and surface the observed evidence with a review recommendation.
NIST and Microsoft	The Phish Scale documents cues used to assess human detection difficulty. Outlook identifies attachment types it blocks.	Use their cue and file-type examples to explain rule choices. Document the app’s own scoring weights.
Write original code using these references. Cite the repositories and technical sources in the report.

2. Architecture and contracts
flowchart TD
    Form["Email form"] --> Intake["Validate and prepare inputs"]
    Intake --> Text["Sender and message analysis"]
    Intake --> URLs["Link and reputation analysis"]
    Intake --> Files["Static attachment analysis"]
    Text --> Score["Aggregate evidence and score"]
    URLs --> Score
    Files --> Score
    Score --> Screen["Explain results and next action"]
Use GET / for the page and POST /analyze for the multipart form. One synchronous Flask request runs the analyzers and renders the same page with results. Keep Flask request objects out of the analyzers.

Data record	Contents
EmailInput	Parsed sender and optional Reply-To, original subject and body, body format, manual URLs, and request-scoped attachments
Finding	Stable rule_id, category, source identifying the field, link, or file, evidence, reason, and attachment severity when applicable
LinkResult	Source, anchor label when present, submitted destination, scheme, hostname, registrable domain when available, findings, and status
AttachmentResult	Display filename, size in bytes, claimed extension, observed signature and status, SHA-256, file risk, findings, and status
AnalysisResult	Uncapped points, capped score, band, applied points per category, findings, per-link and file details, coverage notes, and recommendation
Use this project layout. app.py for routes and upload limits, analysis/models.py for records, analysis/parse.py for inputs, analysis/content.py, analysis/links.py, analysis/attachments.py, analysis/scoring.py, analysis/pipeline.py, templates/index.html, static/, data/, and tests/fixtures/.

Distinguish a completed check, an absent optional input, and a limited check. For example, an unsupported file signature is a limitation. If an analyzer fails unexpectedly, show that the analysis could not complete and let the user retry. A failure must not silently appear as a zero-point result.

3. Core feature 1 — Form, validation, and results
Show a responsive page titled Phishing Email Detection Platform. Use two columns for the form and results on wide screens and one column on narrow screens. Support keyboard navigation, labelled controls, and risk text in addition to color.

Input	Validation
Sender	Required. Accept one bare address or a display name and address. Parse locally and reject multiple addresses or malformed domains. The display name supplies impersonation evidence.
Reply-To	Optional. Apply the same single-address validation.
Subject	Optional. Up to 300 characters.
Message body	Required for form input. Up to 100 KiB. Accept plain text or pasted HTML. Use a deterministic, documented check for recognizable HTML markup.
Extra URLs	Optional. One URL per line, up to 20 lines and 2,048 characters per URL. Give invalid manual entries a line-specific error.
Attachments	Optional. Up to five files, each up to 2 MiB. Ignore an empty picker, and report a selected zero-byte file as an empty file.
Apply a 16 MiB MAX_CONTENT_LENGTH request limit and a small multipart part limit such as 32. Validate file size from received bytes. To meet the in-memory requirement, configure a bounded Flask request class using Werkzeug’s documented upload stream hook and return request-owned seekable memory streams. Apply the request limit before parsing and release streams at request teardown on success and on error. Verify in tests that the real multipart upload path uses the memory stream. Flask’s default stream may write temporary files.

Analyze Email submits the form. Clear returns to a fresh form with empty results. On validation errors, keep the text fields and identify the affected field or file. Browser file controls may need the user to select files again.

Show the risk band, score, and recommendation first. Follow with the point breakdown, sender and message findings, link cards, attachment cards, and coverage notes. Escape all untrusted text in Jinja. Display link evidence as plain, non-clickable text. Tell users that this is an educational assessment and a low score leaves legitimacy unverified.

4. Core feature 2 — Sender and message rules
Scan the subject and visible body text. For HTML, parse locally and remove script and style content before scanning. Use Unicode normalization and case folding for matching, and display the original sentence or excerpt as evidence. Define bounded phrase or word patterns to reduce accidental substring matches.

ID	Rule	Trigger and evidence
C1	Urgency	An explicit pressure phrase or short deadline. Show the words that indicate time pressure.
C2	Threat or pressure	A stated adverse consequence, such as account suspension linked to failure to act. Show the relevant sentence.
C3	Credential request	An instruction to enter, send, or verify a password, PIN, or one-time code within a short word window. Include explicit account or identity verification requests in the rule list. Test a routine password-safety reminder as a negative case.
C4	Sensitive personal or financial data request	A request verb near an identifier such as a Social Security number, card number, or bank details. Show the request without exposing an actual identifier in logs.
C5	Sender impersonation	A display name or explicit sender claim names a known fictional organization and the sender domain differs from its catalog domain. Compare normalized domain labels. Also flag close domain spellings when the known identity claim supplies context. Show the actual and expected domains.
C6	Reply-To mismatch	Both registrable domains are available and the supplied Reply-To domain differs from the sender domain. Show both domains and note that a legitimate mailing provider can also cause this.
C7	Unusual payment	A payment instruction paired with a wire transfer, gift cards, or changed bank details. Show the instruction and trigger.
Start the organization catalog with Bayou Ridge University at bayouridge.example and Lantern Trust Bank at lanterntrust.example. Store aliases and domains in data/organizations.json. Match a subdomain only at a DNS label boundary. If an organization is unknown or absent, show the scope of the identity check. The pasted address alone cannot authenticate the sender. Show a bulk-mail cue as context when an explicit newsletter or unsubscribe phrase is present.

5. Core feature 3 — URL and HTML link analysis
Extract. Collect plain-text HTTP(S) and www. candidates, anchor destinations with their original visible text, other URLs found in visible HTML text, and manual URLs. Keep displayed anchor text paired with its own destination and avoid extracting that text again as a separate destination. Deduplicate only equivalent occurrences. Preserve differing labels and sources. Reserve room for valid manual URLs within a combined limit of 50 items and report truncation. Document the default scheme assumed for a bare www. string.

Parse. Use urllib.parse.urlsplit, then validate the scheme, hostname, and port. Use ipaddress for standard IP literals. Compare normalized hostnames using a consistent IDNA representation and keep exact submitted strings for evidence. Configure a single bundled Public Suffix List extractor with suffix_list_urls=() and extra_suffixes=["example", "test", "invalid"]. Test the two fictional organization domains explicitly. Display the scheme, hostname, and registrable domain where applicable. Report relative or malformed body links with a clear coverage status.

Inspect. Check each URL for the following features. The URL structure category is worth a maximum of 15 points per email, with all individual findings shown.

ID	Finding	How to report it
U1	HTTP scheme	Informational, worth zero points. HTTPS is a connection property.
U2	IP destination	Report the literal IP host. Treat ambiguous numeric host formats as an unsupported or unusual host form and report that uncertainty.
U3	User information in the URL authority	Explain the ambiguity and show the parsed destination host. Mask any secret-like user information in rendered excerpts.
U4	Internationalized hostname	Treat Unicode or Punycode as an indicator needing review. Include the representation used for comparison and acknowledge legitimate internationalized names.
U5	Known brand in an unrelated domain or close spelling	Match whole configured brand tokens and compare registrable domains. If using edit distance, limit it to known fictional brand labels and test false positives.
U6	Excessive hostname depth or length	Start at more than three subdomain labels or a hostname over 50 characters. Show the measured value.
U7	Excessive URL complexity	Start at more than 100 characters, dense percent encoding, or a nested URL in a query value. Use a named threshold for encoding density and test both sides. Inspect query text only.
U8	Known shortener	Flag an exact match in a small local list. Keep the destination unresolved.
U9	Unusual port	Compare against expected web ports for the scheme and report the explicit port.
U10	Unsupported active or local-file scheme in an anchor	Treat the destination as data, flag it for review, and omit network and domain checks for it.
Compare label and destination. Fire L1 when the anchor label presents a URL or domain and the destination belongs to a different registrable domain or uses an IP. Fire L2 when the visible label explicitly represents a known fictional organization and the destination conflicts with the catalog. Generic labels such as “Read more” provide no claimed identity. These findings use their own 15-point category.

Check synthetic reputation. Load a small versioned data/reputation_examples.json containing only fictional hostname records with source and version metadata. Match exact normalized hosts, report “Matched classroom indicator list”, and add this evidence to the shared URL-structure category. Choose a separate reserved hostname for this test so a reputation hit cannot affect the controlled link demo.

6. Core feature 4 — Static attachment inspection
For each file, read bounded bytes, compute SHA-256 with hashlib, and record size. Treat filenames as text. Normalize a copy for extension checks and preserve a display-safe form of the submitted name. Detect risky final extensions, deceptive double extensions, and bidirectional filename controls. Use an explicit file-type list derived from the Outlook reference, including formats such as .exe, .scr, .bat, .js, and .ps1.

Check	Implementation and outcome
Signature comparison	Recognize PDF, PNG, JPEG, GIF, ZIP/modern Office, OLE2, common archive markers, and Windows or ELF executable signatures. Report a match, mismatch, or unsupported signature. Container signatures can be shared by several formats. A marker only identifies a possible format.
Office macro indicators and ZIP metadata	Recognize macro-enabled extensions and inspect bounded ZIP directory metadata for a macro project name, declared encryption, or risky member filenames. Enforce the 2 MiB upload limit before parsing, examine at most 500 member records, and report limits or malformed archives. Read directory metadata only. Avoid decompression, member reads, nested inspection, and extraction.
PDF indicators	Search the bounded PDF bytes for documented active-content markers such as /JavaScript, /Launch, and /EmbeddedFile. Report the matched marker as a heuristic. A standalone opening-action marker is informational because it can be used for ordinary presentation settings.
SHA-256 and size	Display both for every accepted file, including formats with limited coverage. A hash identifies the bytes and does not indicate whether the file is harmful.
Assign high file risk for an executable/script extension, deceptive double extension, executable signature, misleading filename control, or a ZIP member with a risky name. Assign medium file risk for a supported non-executable signature mismatch, a macro indicator, a PDF active-content marker, or declared archive encryption. Show limited inspection for unsupported or malformed formats. For common files whose checks produced no findings, display “No indicators found in the checks performed.” Keep all checks static and avoid user-file previews.

7. Core feature 5 — Risk scoring and recommended action
Count a category once even when it has several findings. For the attachment category, take the highest file severity across all files. Show uncapped points and the cap when it applies.

Category	Rules	Points
Pressure	C1, C2	15
Sensitive information	C3, C4	20
Sender identity mismatch	C5, C6	20
Unusual payment	C7	15
Suspicious URL characteristics	U2–U10 or a classroom reputation hit	15
Misleading destination	L1, L2	15
Attachment risk	Highest attachment severity	15 medium / 30 high
Use 0–29 low, 30–59 medium, and 60–100 high. Cap the total at 100. The assignment suggests 15 points for a risky attachment. The high tier puts an unexpected executable into medium email risk by itself. Unusual payment gets 15 points so it contributes to the total. Describe both choices as heuristic policy. A validation limitation alone carries zero points.

For low risk, summarize the indicators and coverage. For medium risk, recommend manually verifying the sender or request using a known contact method. For high risk, advise avoiding interaction and verifying independently. Add evidence-specific guidance for suspected password requests, changed payment details, and unexpected attachments.

8. Core feature 6 — Tests and demonstration
Use the exact fixture inputs in parameterized pytest tests. Exercise the form, validation, upload stream, and rendered findings through Flask’s test client. Fix expected findings before tuning weights. Use reserved domains, documentation IPs, a plain PDF produced locally, and harmless bytes supplied in tests under a suspicious filename. An executable-signature unit test can supply only an inert header marker. Keep executable files out of the submission.

ID	Synthetic scenario	Expected findings	Expected score
T1	Routine Bayou Ridge announcement	No scoring findings	0 low
T2	Urgent password verification request	Pressure and sensitive information	35 medium
T3	Lantern Trust claim with a sender mismatch, urgent account verification wording, and a documentation IP link	Pressure, sensitive information, sender mismatch, suspicious URL	70 high
T4	Harmless bytes submitted as parking_map.pdf.exe	High attachment tier	30 medium
T5	Routine announcement with a plain PDF	Matching PDF signature, SHA-256, and size	0 low
T6	Urgent HTML message with a brand-looking hostname and a mismatched visible link domain	Pressure, suspicious URL, misleading destination	45 medium
T7	Demo with pressure, a bank identity mismatch, an unusual payment request, a suspicious destination, a misleading label, and a harmless file with a risky extension	Six categories, 110 uncapped	100 high
T8	Controlled demo with pressure, a label mismatch between two ordinary reserved domains, and a harmless risky-name fixture	Pressure, misleading link, high attachment tier	60 high
T9	Exact hit on the fictional reputation list with an otherwise ordinary URL	Suspicious URL and fixture source/version	15 low
Correct only the anchor destination in T8. Verify that the score becomes 45 medium, the link mismatch disappears, and pressure and file evidence each remains visible. Cross-check fixture hashes with an independent tool such as OpenSSL. Test 29/30 and 59/60, the 100-point cap, repeat findings, both attachment tiers, malformed inputs, hidden HTML, multipart size and count limits, and uploads with the same bytes under different filenames. Verify that ordinary multi-dot filenames and routine password guidance behave as expected. Run the local demo offline.

Save screenshots and record fixture ID, expected findings and score, actual findings and score, pass/fail, and screenshot. Discuss a legitimate urgent IT notice that can trigger a rule and a context-dependent fraudulent opener that can score low. These fixtures measure rule behavior and failure modes under controlled conditions.

9. Build sequence and handoff
First path. Build the form, one pressure rule, and the score panel. Run T1 and a one-rule pressure case.

Email features. Implement C1–C7, the optional bulk-mail cue, and the fictional catalog. Verify source excerpts and category deduplication.

Links. Implement extraction, link cards, offline domain parsing, structural and label checks, and local reputation lookup. Verify T3, T6, and T9.

Files. Implement in-memory uploads, static checks, and both risk tiers. Verify T4–T5 and the attachment and request boundaries.

Verification. Run the full suite and both demos, capture screenshots, and document actual results. Optional EML import can use the standard library’s email parser and the same EmailInput and limits after the required path passes. Keep it local and cover parse errors and attachment limits if implemented.

Submission. Package the app, dependency lockfile, README with start/test instructions, fixtures, and tests. In the 5–8-page report, excluding references and appendices, include the introduction, background, problem statement, threat evidence, proposed solution, architecture, evaluation, limitations, and conclusion. Use the FBI IC3 report’s 191,561 phishing/spoofing complaints in 2025 as a clearly attributed motivation figure. Reserve time for the report and demo, which together account for 45 rubric points. For a new project using uv, document uv sync, uv run flask --app app run --host 127.0.0.1, and uv run pytest in the README.

The brief lists December 1, 2026 for Canvas submission and December 4, 2026 for the 15-minute presentation. Run locally with debugging off, rehearse the capped-score sample and the controlled link change, and show the supporting test results. Keep a backup recording if useful.

References
PhishingScanner project and scanner source

Phishing.Database

ThePhish

NIST Phish Scale User Guide, FTC phishing guidance, and FBI IC3 2025 report

Microsoft’s Outlook blocked attachments reference, OWASP upload guidance, and OWASP output encoding guidance

Flask configuration, Werkzeug request streams, and Flask testing

Python URL parsing, Python ZIP metadata, tldextract, reserved domain names, and documentation IP blocks

⋮⋮⋮⋮



