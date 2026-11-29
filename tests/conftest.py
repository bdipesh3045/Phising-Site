import io
import json
from pathlib import Path

import pytest

from app import app

FIXTURE_DIR = Path(__file__).parent / "fixtures"
FIXTURES = json.loads((FIXTURE_DIR / "emails.json").read_text("utf-8"))


@pytest.fixture
def client():
    app.config.update(TESTING=True)
    return app.test_client()


def fixture_ids():
    return [fixture["id"] for fixture in FIXTURES]


def fixture_bytes(name: str) -> bytes:
    return (FIXTURE_DIR / "files" / name).read_bytes()


class Part:
    """Minimal stand-in for an uploaded file part (filename + read)."""

    def __init__(self, filename, data):
        self.filename = filename
        self._stream = io.BytesIO(data)

    def read(self, size=-1):
        return self._stream.read(size)


def fixture_parts(fixture) -> list[Part]:
    return [Part(a["name"], fixture_bytes(a["file"])) for a in fixture["attachments"]]


def fixture_upload_data(fixture) -> dict:
    files = [(io.BytesIO(fixture_bytes(a["file"])), a["name"]) for a in fixture["attachments"]]
    return fixture["form"] | ({"attachments": files} if files else {})
