"""Measure detection on the held-out set (tests/fixtures/holdout.json).

An email counts as "flagged" when its score reaches the flag threshold (default 30, the
start of the medium band). Prints a confusion matrix, precision, recall, F1, accuracy,
false-positive rate, a per-sample table, and the misses.

Usage: python evaluate_holdout.py > docs/holdout_evaluation.md
"""

import json
import sys
from pathlib import Path

from analysis import pipeline
from analysis.parse import parse_form
from evaluate import FIXTURE_DIR, Part, rule_ids

HOLDOUT = FIXTURE_DIR / "holdout.json"


def run(path: Path = HOLDOUT):
    data = json.loads(path.read_text("utf-8"))
    threshold = data["flag_threshold"]
    rows = []
    for sample in data["samples"]:
        parts = [Part(a["name"], (FIXTURE_DIR / "files" / a["file"]).read_bytes()) for a in sample.get("attachments", [])]
        email, errors = parse_form(sample["form"], parts)
        if errors:
            raise SystemExit(f"{sample['id']}: validation error {errors}")
        result = pipeline.analyze(email)
        rows.append({
            "id": sample["id"], "label": sample["label"], "theme": sample["theme"],
            "score": result.score, "band": result.band, "rules": rule_ids(result),
            "flagged": result.score >= threshold,
        })
    return threshold, rows


def metrics(rows):
    tp = sum(r["label"] == "phish" and r["flagged"] for r in rows)
    fn = sum(r["label"] == "phish" and not r["flagged"] for r in rows)
    fp = sum(r["label"] == "legit" and r["flagged"] for r in rows)
    tn = sum(r["label"] == "legit" and not r["flagged"] for r in rows)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "accuracy": (tp + tn) / len(rows), "fpr": fp / (fp + tn) if fp + tn else 0.0,
    }


def main() -> None:
    threshold, rows = run()
    m = metrics(rows)
    out = sys.stdout.write
    out(f"# Held-out evaluation\n\n{len(rows)} samples, flagged when score ≥ {threshold} (medium or high).\n\n")
    out("## Confusion matrix\n\n| | Flagged | Not flagged |\n|---|---|---|\n")
    out(f"| **Phishing** | {m['tp']} (TP) | {m['fn']} (FN) |\n| **Legitimate** | {m['fp']} (FP) | {m['tn']} (TN) |\n\n")
    out("## Metrics\n\n| Metric | Value |\n|---|---|\n")
    for name, key in (("Precision", "precision"), ("Recall (detection rate)", "recall"), ("F1", "f1"),
                      ("Accuracy", "accuracy"), ("False-positive rate", "fpr")):
        out(f"| {name} | {m[key]:.0%} |\n")
    out("\n## Per sample\n\n| ID | Label | Theme | Score | Band | Rules | Outcome |\n|---|---|---|---|---|---|---|\n")
    for r in rows:
        outcome = {("phish", True): "TP", ("phish", False): "**FN**", ("legit", True): "**FP**", ("legit", False): "TN"}[(r["label"], r["flagged"])]
        out(f"| {r['id']} | {r['label']} | {r['theme']} | {r['score']} | {r['band']} | {', '.join(r['rules']) or '—'} | {outcome} |\n")
    misses = [r for r in rows if (r["label"] == "phish") != r["flagged"]]
    out("\n## Errors to analyze\n\n")
    out("".join(f"- {r['id']} ({r['label']}, {r['theme']}): score {r['score']}, rules {', '.join(r['rules']) or 'none'}\n" for r in misses) or "None.\n")


if __name__ == "__main__":
    main()
