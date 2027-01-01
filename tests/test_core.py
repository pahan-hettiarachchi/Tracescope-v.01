import hashlib
import json
import sqlite3
from pathlib import Path

from tracescope.core import chrome_time, detect, investigate, save_html, save_json, sha256
from scripts.make_demo import create


def test_sha256(tmp_path):
    file = tmp_path / "test.txt"
    file.write_text("test")
    assert sha256(file) == hashlib.sha256(b"test").hexdigest()


def test_timestamp():
    assert chrome_time(0) is None
    assert chrome_time(11644473600000000) == "1970-01-01T00:00:00+00:00"


def test_pipeline(tmp_path):
    evidence = tmp_path / "History"
    create(evidence)
    before = sha256(evidence)
    result = investigate(evidence)
    assert sha256(evidence) == before
    assert len(result["events"]) == 3
    assert any(f["rule"] == "TS-DL-001" for f in result["findings"])
    assert any(f["rule"] == "TS-DL-002" for f in result["findings"])
    assert any(f["rule"] == "TS-TIME-001" for f in result["findings"])
    html_file, json_file = tmp_path / "report.html", tmp_path / "report.json"
    save_html(result, html_file)
    save_json(result, json_file)
    assert "Search timeline" in html_file.read_text()
    assert json.loads(json_file.read_text())["source_sha256"] == before


def test_no_false_positive():
    event = {"id": "a", "type": "download", "timestamp": "2026-10-01T12:00:00+00:00", "url": "https://example.org/file.pdf", "filename": "file.pdf"}
    assert detect([event]) == []


def test_missing_schema(tmp_path):
    file = tmp_path / "bad.sqlite"
    with sqlite3.connect(file) as db:
        db.execute("CREATE TABLE dummy(id INTEGER)")
    import pytest
    with pytest.raises(ValueError, match="missing urls/visits"):
        investigate(file)


def test_html_escaping(tmp_path):
    evidence = tmp_path / "History"
    create(evidence)
    with sqlite3.connect(evidence) as db:
        db.execute("UPDATE urls SET title='<script>alert(1)</script>' WHERE id=1")
        db.execute("UPDATE urls SET url='<img src=x onerror=alert(1)>' WHERE id=1")
    result = investigate(evidence)
    out = tmp_path / "report.html"
    save_html(result, out)
    text = out.read_text()
    assert "&lt;img" in text
    assert "<img src=x" not in text
