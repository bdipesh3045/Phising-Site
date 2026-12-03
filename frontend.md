# Frontend Design — Phishing Email Detection Platform

Source of truth for layout, styling, responsive behavior, and UI interactions.
Backend behavior, rules, weights, risk bands, and limits live in `phing.md`. When the two conflict, follow `phing.md` and record the conflict in `change.md`.

## 1. Principles

- **Calm and clear.** This is a security tool. The page should feel calm and confident, not alarming. Use color to signal risk, not to decorate.
- **Evidence first.** Show why each score was given: the matched phrase, the domain comparison, the file signature. Never show a score without its reasons.
- **Server is the truth.** The page renders the analyzer response as it is. Browser checks only give quick hints before submit.
- **Works without JavaScript.** It is a plain HTML form posted to Flask, and Jinja renders the result. JavaScript only adds small improvements.
- **Restraint.** One page, one task. No dashboards, history, or settings.

## 2. Page structure

Two pages share `templates/base.html`, which holds the sticky translucent header, the footer, and the CSS and JS. Shared icons are in `templates/_macros.html`.

**Landing, `GET /` (`landing.html`):**
1. Header: product name, links to What it checks and Scoring, and an "Analyze an email" button that goes to `/analyze`.
2. Hero: a plain-language headline (h1, "See why an email looks like phishing."; the product name stays in the header), one-line lead, calls to action, and a small note under them ("Course project · No outside lookups · Fictional emails only"; no eyebrow above the heading). On the right, a local SVG illustration (`static/img/hero-email.svg`) of a fictional Lantern Trust email with the sender domain, urgency line, link, and `statement.pdf.exe` attachment highlighted, and a magnifier showing the real link destination. A static score card (80/100 High: sender 20 + pressure 15 + misleading link 15 + high attachment 30) overlaps its lower-left corner and is labelled "Example result for a fictional email". Below 40rem the card stacks under the image.
   Background: plain warm paper (`--bg`). The earlier radial glows and dot grid were removed in the 2026-12-02 polish pass as generic decoration.
3. How it works: a scroll-linked motion-path diagram of the pipeline (Email in → Validate → Message rules → Link checks → Attachment checks → Scorer → Report). An envelope moves along the SVG path with CSS `offset-path` and `animation-timeline` (a named view timeline on the section, range `contain 0%`–`contain 85%`). The path fills behind it and each stage lights up as it is reached. It is wrapped in `@supports (animation-timeline: view())` and `prefers-reduced-motion: no-preference`, so other browsers and reduced-motion users get a static diagram with every stage lit. On narrow screens it switches to a vertical version. The SVG is `aria-hidden`, and a visually hidden ordered list carries the stages for screen readers. It needs no JavaScript and no inline styles.
4. What it checks: a ruled list, one row per analyzer (sender and message, links, attachments): heading, description, and the rule range in monospace on the right (below the text on narrow screens). No cards and no labels above headings.

**Angler scroll scene (landing only, user request 2026-11-29).** A fixed, `aria-hidden` scene in the right gutter: a hooded attacker with a rod at the top and an email at the bottom of the viewport. As the page scrolls, the reel turns, the line pays out, and the hook drops (CSS `animation-timeline: scroll(root block)`; only `transform` and `opacity` animate). At 96% the hook reaches the email; the last 4% lifts both, tilts the email, and shows a red warning badge. Geometry uses a `--u` unit so the scene grows with the gutter (1px at ≥ 80rem, 1.4px at ≥ 96rem, 1.75px at ≥ 120rem). It is hidden below 80rem (no gutter), without scroll-timeline support, and with reduced motion. No JavaScript and no inline styles.
5. How scoring works: the policy table and band ranges, rendered from `analysis/scoring.py`.
6. Safe by design: offline, nothing opened, nothing kept, honest about limits.

**Checker, `GET /analyze` and `POST /analyze` (`analyze.html`):** the page heading "Check an email" and a lead that states **Nothing is sent**, followed by a compose window and a results panel.

```
┌ Email to check ─────────────────────┐  ┌ Results ─────────────────┐
│ ○ ○ ○          Email to check       │  │ empty / errors / failed  │
├─────────────────────────────────────┤  │ or: score card,          │
│ From      Display Name <addr>       │  │ recommendation,          │
│ + Add Reply-To                      │  │ point breakdown,         │
│ Subject   …                         │  │ findings, coverage,      │
├─────────────────────────────────────┤  │ disclaimer               │
│ Message body · text or HTML source  │  └──────────────────────────┘
│ …                                   │
├─────────────────────────────────────┤
│ Extra links (n)            ▸        │
│ [chips] statement.pdf.exe · 12 KB   │
├─────────────────────────────────────┤
│ [Analyze Email →]  Attach     Clear │
└─────────────────────────────────────┘
```

- Desktop (≥ 960px): compose window about 7/12, results about 5/12. Below that, a single column with results under the compose window.
- Form `action="/analyze#results"`. Clear links to `GET /analyze`.
- Spec deviation: `phing.md` says "GET / for the page". The checker moved to its own page at the user's request (2026-11-28). The POST route, server validation, and same-page results are unchanged. This is recorded in `change.md`.

## 3. Form (compose window)

| Row | Control | Notes |
|---|---|---|
| From | borderless `input type="text"` with the label in the left gutter | Required. Placeholder `Display Name <name@example.test>` |
| Reply-To | inside `<details>` "+ Add Reply-To" | Optional. Opens automatically when it has a value or an error |
| Subject | borderless input | Optional, up to 300 characters |
| Message body | large borderless `textarea` with a visible caption label | Required. Plain text or HTML source, up to 100 KiB |
| Extra links | `<details>` "Extra links (n)" with a `textarea` | Optional. One URL per line, up to 20 lines of 2,048 characters |
| Attachments | toolbar "Attach" label for a visually hidden `input type="file" multiple`; chips show name and size | Optional. Up to 5 files, 2 MiB each. Request limit 16 MiB |
| Toolbar | **Analyze Email →** (primary), Attach, Clear (trash icon, right-aligned) | Clear goes to a fresh `/analyze` |

- Every input has a real `<label>`. Icon buttons always show text.
- Without JS, the native file input is visible and the chips stay hidden. JS adds `.js` to `<html>`, hides the input behind Attach, and renders chips with `textContent`. The hidden input stays focusable, and its focus ring shows on the Attach button.
- Errors: a banner at the top of the compose window links to each field. Each bad row gets a light red tint, a red underline, and its message. Text values are kept, and a note asks the user to attach files again.
- Optional JS on submit disables the button and changes its label to "Analyzing…".

## 4. Result states

| State | When | What shows |
|---|---|---|
| Empty | `GET /` | Short panel: what gets checked (sender, message, links, attachments). Mention that analysis is offline and that links are never opened. |
| Validation error | Server rejects input | Error summary at the top of the form with a link to each bad field. Inline error under each field and `aria-invalid="true"`. Focus moves to the summary. No score shown. |
| Result | Analysis ran | Full result (section 5). |
| Analysis failed | An analyzer raised an unexpected error | "The analysis could not complete" message with a retry prompt. Never shown as a zero score. |
| Limited coverage | Some checks were skipped or partial | Full result plus a coverage notice above the findings. The notice names each limited check and the reason (for example: "Attachment `invoice.zip` exceeded the inspection limit; only the first N bytes were checked"). |

## 5. Result content (report layout)

After a successful analysis the page switches to a full-width report (`templates/_results.html`). The compose window collapses into a one-line `<details class="email-summary">` ("Email checked: From · Subject · Edit email"), which still works without JavaScript.

1. **Verdict.** Left: classification label with icon (Low risk uses a neutral info icon), large score, the band meaning from the brief ("No major indicators detected…", "Manual review recommended.", "Avoid interacting; verify independently."), an SVG score bar, and the band ranges. Right: category point chips (for example "Pressure +15"), **Top reasons** (one finding per scored category, most points first, up to 3), **What to do** (the band advice plus evidence-specific advice), and a checks line (completed · limited · unavailable) linking to "How this was checked".
2. **Section menu.** A sticky, solid (not translucent) pill bar of plain anchor links with count badges. Below 40rem it scrolls sideways with a fade at the right edge: Message (n), Links (n), Attachments (n), How it was checked.
Each result section is an inset grouped list: one white surface with hairline-separated rows.

3. **Sender and message.** Findings are grouped by source and evidence sentence, so a sentence shows once. Matched phrases are wrapped in `<mark>` by the `highlight` filter, which escapes the text first and adds no other markup. The rule IDs and reasons are listed under the sentence.
4. **Links.** One row per link: "label → host" (or just the host for plain-text URLs), then the rule reasons. Destination, scheme, hostname, registrable domain, and per-rule evidence sit under "Details". HTTPS caveat below the list.
5. **Attachments.** One row per file: name, file-risk pill, and "size · extension · signature (status)", then the reasons. SHA-256 and evidence sit under "Details". Hash and file-type caveat below the list.
6. **How this was checked.** Coverage rows with status pills, collapsed by default.
7. **Disclaimer.**

Before analysis, or on validation errors or failures, the page keeps the two-column compose and results layout.

## 6. Safety in the UI

- Jinja autoescape stays on. Never use `|safe` on any submitted content.
- Submitted HTML displays as escaped source text. It is never rendered.
- URLs are text only: no `href`, no link previews, no favicons.
- Long URLs, domains, and hashes use `overflow-wrap: anywhere` so they cannot break the layout.
- The page loads no external fonts, scripts, or images. Everything is served by Flask.

## 7. Visual system

### Typography

- Font: `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`. Monospace: `ui-monospace, "SF Mono", Menlo, Consolas, monospace` for URLs, domains, hashes, and evidence.
- All sizes and spacing in `rem` so the layout scales with the user's text size.

| Role | Size | Weight | Line height | Tracking |
|---|---|---|---|---|
| Score number | 3.5rem | 700 | 1.0 | -0.03em |
| Page title | 1.75rem | 700 | 1.15 | -0.02em |
| Panel heading (h2) | 1.375rem | 700 | 1.25 | -0.015em |
| Section heading (h3) | 1rem | 600 | 1.3 | 0 |
| Body | 1rem | 400 | 1.5 | 0 |
| Helper / meta | 0.875rem | 400 | 1.45 | 0.005em |
| Mono evidence | 0.875rem | 400 | 1.5 | 0 |

### Color tokens

Light theme only (user decision, 2026-11-28: no dark background). All text meets WCAG AA contrast.

```css
:root {
  --bg: #f4f3ef;  --surface: #fffefb;  --text: #17181b;  --muted: #5d5f66;  --border: #d7d5ce;
  --border: #d2d2d7;  --accent: #0066cc;  --focus: #0071e3;
  --low: #5b6470;  --medium: #b25000;  --high: #c9302c;   /* low is neutral, not green */
}
```

- Risk is never shown by color alone. Each band always has its text label and an icon (neutral info circle, triangle, octagon). The low band never uses a green check, because a low score is not a safety verdict.
- Band color tints only the score card's border and background, the bar, and the label. Finding cards stay neutral. No side-stripe accents.

### Shape and spacing

- Spacing scale: `0.25, 0.5, 0.75, 1, 1.5, 2, 3rem`.
- Radius: 12px for cards, 8px for inputs and buttons.
- Cards: solid `--surface` with a 1px `--border` and no heavy shadows.
- Touch targets are at least 44×44px.

### Materials

- Only the sticky header is translucent: `background: color-mix(in srgb, var(--bg) 72%, transparent); backdrop-filter: blur(20px) saturate(180%)`. Use a soft fade where content scrolls under it, not a hard 1px line.
- No other translucent surfaces. Never stack translucent layers.
- `prefers-reduced-transparency: reduce` makes the header solid `--bg` with no blur.
- `prefers-contrast: more` makes all borders `--text` color with no translucency.

## 8. Motion

There are no gestures on this page, so motion stays small and functional.

| Element | Motion | Timing |
|---|---|---|
| Button press | `scale(0.97)` on `:active` | 100ms ease-out |
| Input focus | Focus ring appears | Instant, no transition |
| Result section reveal | Fade in + 8px rise, staggered 40ms per section | 250ms ease-out |
| Score bar | Width grows from 0 to the score | 400ms ease-out, once on load |
| Error summary | Appears instantly and takes focus | No animation |
| Details chevron | Rotates 90° toward the revealed content | 200ms ease-out |
| Angler scene (landing) | Scroll-linked line, reel, and catch (see §2) | Tied to scroll position |

- Hover colour changes apply only on `(hover: hover)` devices. Anchor links scroll smoothly unless reduced motion is set.
- No bounce, overshoot, confetti, or looping animation. A high-risk result must not shake or flash.
- `prefers-reduced-motion: reduce`: no movement. Results appear with a 150ms opacity fade, and the score bar renders at its final width.
- Animate only `transform` and `opacity` (the score bar uses `transform: scaleX`).

## 9. Accessibility

- Order: one `<h1>`, then `<h2>` for Form and Results, then `<h3>` for each result section.
- Focus: visible 2px `--focus` ring with a 2px offset on every interactive element. Never remove outlines.
- After a successful analysis, the Results `<h2>` gets `tabindex="-1"` and receives focus (small JS). It is not a control, so it shows no focus ring; every interactive element keeps its ring. Without JS, the `#results` anchor still scrolls there.
- Tables use `<th scope="col">` and a `<caption>`.
- Error text says what is wrong and how to fix it, for example "Attachment `report.exe` is larger than the 2 MiB limit."

## 10. Acceptance checklist

- [ ] Form submits and renders results with JS disabled.
- [ ] Validation errors show in the summary and inline, text values are kept, and the re-attach note appears.
- [ ] Score, band, evidence, and tables all come from the server response.
- [ ] No submitted URL is clickable. No submitted HTML renders.
- [ ] Coverage notice appears when a check is partial or skipped.
- [ ] Disclaimer is always visible with a result.
- [ ] Layout checked at 375px, 768px, and 1280px widths. No horizontal scroll from long URLs or hashes.
- [ ] Light theme passes AA contrast.
- [ ] Reduced motion, reduced transparency, and increased contrast all work.
- [ ] Keyboard only: every control is reachable, focus is visible, and the error summary links work.
- [ ] Demo: first run shows 60/100 High risk. After fixing the link, the second run shows 45/100 Medium risk, with the pressure and attachment findings still listed.

## 11. Content Security Policy constraints

The app sends `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'`. Templates therefore contain no `style="…"` attributes and no inline `<script>`, and a test checks this. Dynamic visuals, such as the score bar, use SVG attributes. `static/img/hero-email.svg` uses presentation attributes, not a `<style>` element.
