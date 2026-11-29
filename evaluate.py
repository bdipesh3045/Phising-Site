"""Print the expected-versus-actual table for every fixture (Part 6 of the brief).

Usage: uv run python evaluate.py > docs/evaluation.md
"""

import io
import json
from pathlib import Path

from analysis import pipeline
from analysis.parse import parse_form

FIXTURE_DIR = Path(__file__).parent / "tests" / "fixtures"


class Part:
    def __init__(self, filename: str, data: bytes):
        self.filename = filename
        self._stream = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)


def rule_ids(result) -> list[str]:
    findings = [
        *result.findings,
        *(f for link in result.links for f in link.findings),
        *(f for file in result.attachments for f in file.findings),
    ]
    return sorted({f.rule_id for f in findings})


def main() -> None:
    fixtures = json.loads((FIXTURE_DIR / "emails.json").read_text("utf-8"))
    print("| ID | Scenario | Expected rules | Actual rules | Expected | Actual | Match |")
    print("|---|---|---|---|---|---|---|")
    for fixture in fixtures:
        parts = [Part(a["name"], (FIXTURE_DIR / "files" / a["file"]).read_bytes()) for a in fixture["attachments"]]
        email, errors = parse_form(fixture["form"], parts)
        if errors:
            print(f"| {fixture['id']} | {fixture['scenario']} | | validation error: {errors} | | | no |")
            continue
        result = pipeline.analyze(email)
        actual = rule_ids(result)
        expected = sorted(fixture["expected_rules"])
        matches = actual == expected and result.score == fixture["expected_score"] and result.band == fixture["expected_band"]
        print(
            f"| {fixture['id']} | {fixture['scenario']} | {', '.join(expected) or '—'} | {', '.join(actual) or '—'} "
            f"| {fixture['expected_score']} {fixture['expected_band']} | {result.score} {result.band} "
            f"| {'yes' if matches else 'NO'} |"
        )


if __name__ == "__main__":
    main()
