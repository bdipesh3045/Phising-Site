Claude instructions for the Phishing Email Detection Platform
Build the course project using three repository documents. Read them before editing code.
File	Responsibility
[phing.md](phing.md)	Source of truth for system architecture, backend behavior, detection rules, scoring, safety, and acceptance tests. If it has not been renamed yet, use Phishing_Detection_Pipeline.md.
[frontend.md](frontend.md)	Source of truth for layout, styling, responsive behavior, and UI interactions. Connect the design to the real Flask form and analysis results. If this file is missing, proceed with backend work and flag the missing UI specification.
[change.md](change.md)	Living explanation of how the project is built, what changed, and what was verified. Update it after each milestone.


Inspect the existing files and tests first. Follow the requirements in phing.md for behavior and frontend.md for presentation. If a UI requirement conflicts with backend behavior or the assignment’s safety requirements, preserve the required behavior and document the conflict. If both backend spec filenames are absent, flag the missing spec before choosing detection rules or weights.
Build order
1. Connect the form to Flask. Validate input on the server and get one pressure rule and its score working through the real route.
2. Implement the sender and message rules, then local URL inspection and the fictional reputation lookup, then static attachment inspection. Return the same finding record from every analyzer.
3. Centralize scoring and render the actual server result, including rule evidence, per-link and per-file details, coverage, and the recommended action.
4. Run analyzer tests and Flask route tests. Verify the required fictional cases, score boundaries, upload limits, and controlled link-change demo. Check desktop and mobile layouts against frontend.md. Attempt optional EML import only after the required workflow passes.
Implementation guardrails
- The backend owns validation, findings, and scoring. Browser checks can give quick feedback. The displayed score and evidence must come from the analyzer response, including for demo inputs.
- Treat submitted HTML, links, and files as data. Escape output, display URLs as non-clickable text, and apply the spec’s request and attachment limits.
- Keep analysis offline and request-scoped. Use fictional fixtures and local reference data. Keep URL fetching, attachment execution, file previews, and third-party transfers outside the app.
- Show partial coverage and validation errors clearly. A low score means few or no indicators were detected in the checks performed. It does not establish legitimacy.
- After each milestone, update change.md with actual files, data flow, decisions, commands run, observed results, and remaining work. Label unrun checks accurately.