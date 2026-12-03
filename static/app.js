// Small enhancements only. Every page works without JavaScript.
document.documentElement.classList.add("js");

/** @param {number} bytes @returns {string} */
function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector(".analyze-form");
  if (!form) return; // landing page

  // Printing needs JavaScript, so the button stays hidden without it.
  const printButton = document.querySelector(".print-report");
  if (printButton) {
    printButton.hidden = false;
    printButton.addEventListener("click", () => window.print());
  }
  // Closed <details> do not print their contents: open them for printing, then restore.
  let closedForPrint = [];
  window.addEventListener("beforeprint", () => {
    closedForPrint = Array.from(document.querySelectorAll(".report details:not([open]):not(.email-summary)"));
    closedForPrint.forEach((d) => { d.open = true; });
  });
  window.addEventListener("afterprint", () => {
    closedForPrint.forEach((d) => { d.open = false; });
    closedForPrint = [];
  });

  const summary = document.getElementById("error-summary");
  const results = document.querySelector("[data-has-result]");
  if (summary) summary.focus();
  else if (results) document.getElementById("results-heading").focus();

  const submit = form.querySelector('button[type="submit"]');
  const submitLabel = submit.innerHTML;
  form.addEventListener("submit", () => {
    submit.disabled = true;
    submit.textContent = "Analyzing…";
  });
  // Re-enable when the page is restored from the back/forward cache.
  window.addEventListener("pageshow", () => {
    submit.disabled = false;
    submit.innerHTML = submitLabel;
  });

  // Attachment chips and a quick size hint. The server check is authoritative.
  const picker = document.getElementById("attachments");
  const chips = document.getElementById("attachment-chips");
  const clientError = document.getElementById("attachments-client-error");
  picker.addEventListener("change", () => {
    const maxBytes = Number(picker.dataset.maxBytes);
    const maxFiles = Number(picker.dataset.maxFiles);
    const files = Array.from(picker.files);

    chips.replaceChildren(
      ...files.map((file) => {
        const chip = document.createElement("li");
        chip.className = file.size > maxBytes ? "chip too-big" : "chip";
        const name = document.createElement("span");
        name.className = "chip-name";
        name.textContent = file.name; // textContent: filenames are untrusted
        const size = document.createElement("span");
        size.className = "chip-size";
        size.textContent = formatSize(file.size);
        chip.append(name, size);
        return chip;
      }),
    );
    chips.hidden = files.length === 0;

    const tooBig = files.filter((file) => file.size > maxBytes).map((file) => file.name);
    const messages = [];
    if (files.length > maxFiles) messages.push(`Attach at most ${maxFiles} files.`);
    if (tooBig.length) messages.push(`Larger than 2 MiB: ${tooBig.join(", ")}.`);
    clientError.textContent = messages.join(" ");
    clientError.hidden = messages.length === 0;
  });
});
