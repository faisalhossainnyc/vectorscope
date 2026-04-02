"""
Tests for src/repl.py

Covers the _handle_report function — no DB, no LLM, no filesystem side effects
except within a controlled tmp directory.
"""

import json
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.repl import _handle_report


# ── Fixtures ──────────────────────────────────────────────────────────────────

def _ask_result(query: str = "what is T1059?", doc_type: str | None = None) -> dict:
    """Minimal last_result dict as produced by _handle_ask."""
    return {
        "command": "ask",
        "query": query,
        "doc_type": doc_type,
        "sources": [
            {"id": "T1059", "name": "Command and Scripting Interpreter", "type": "technique", "distance": 0.1},
        ],
        "answer": "This technique covers scripting [Source 1].",
    }


def _search_result(query: str = "lateral movement") -> dict:
    """Minimal last_result dict as produced by _handle_search."""
    return {
        "command": "search",
        "query": query,
        "doc_type": None,
        "sources": [
            {"id": "T1021", "name": "Remote Services", "type": "technique", "distance": 0.2},
        ],
        "answer": None,
    }


# ── Tests: no previous result ─────────────────────────────────────────────────

class TestHandleReportNoResult:
    def test_prints_error_when_no_last_result(self, capsys, tmp_path):
        _handle_report("some note", None, reports_dir=str(tmp_path))
        out = capsys.readouterr().out
        assert "[!]" in out
        assert "No result" in out

    def test_no_file_written_when_no_last_result(self, tmp_path):
        _handle_report("", None, reports_dir=str(tmp_path))
        assert list(tmp_path.iterdir()) == []


# ── Tests: file creation ──────────────────────────────────────────────────────

class TestHandleReportFileCreation:
    def test_creates_reports_dir_if_missing(self, tmp_path):
        reports_dir = str(tmp_path / "nested" / "reports")
        _handle_report("", _ask_result(), reports_dir=reports_dir)
        assert os.path.isdir(reports_dir)

    def test_creates_exactly_one_file(self, tmp_path):
        _handle_report("", _ask_result(), reports_dir=str(tmp_path))
        files = list(tmp_path.iterdir())
        assert len(files) == 1

    def test_file_is_named_with_report_prefix(self, tmp_path):
        _handle_report("", _ask_result(), reports_dir=str(tmp_path))
        name = next(tmp_path.iterdir()).name
        assert name.startswith("report_")
        assert name.endswith(".json")

    def test_prints_saved_confirmation(self, capsys, tmp_path):
        _handle_report("missed the CVE", _ask_result(), reports_dir=str(tmp_path))
        out = capsys.readouterr().out
        assert "[+]" in out
        assert "Report saved" in out


# ── Tests: report content ─────────────────────────────────────────────────────

class TestHandleReportContent:
    def _read_report(self, tmp_path) -> dict:
        path = next(tmp_path.iterdir())
        with open(path) as f:
            return json.load(f)

    def test_ask_result_fields(self, tmp_path):
        result = _ask_result(query="what is T1059?", doc_type="technique")
        _handle_report("answer was wrong", result, reports_dir=str(tmp_path))
        rec = self._read_report(tmp_path)

        assert rec["command"] == "ask"
        assert rec["query"] == "what is T1059?"
        assert rec["doc_type"] == "technique"
        assert rec["note"] == "answer was wrong"
        assert rec["answer"] == "This technique covers scripting [Source 1]."
        assert len(rec["sources"]) == 1
        assert rec["sources"][0]["id"] == "T1059"
        assert "timestamp" in rec

    def test_search_result_answer_is_null(self, tmp_path):
        _handle_report("", _search_result(), reports_dir=str(tmp_path))
        rec = self._read_report(tmp_path)
        assert rec["command"] == "search"
        assert rec["answer"] is None

    def test_empty_note_stored_as_null(self, tmp_path):
        _handle_report("   ", _ask_result(), reports_dir=str(tmp_path))
        rec = self._read_report(tmp_path)
        assert rec["note"] is None

    def test_note_is_stripped(self, tmp_path):
        _handle_report("  bad result  ", _ask_result(), reports_dir=str(tmp_path))
        rec = self._read_report(tmp_path)
        assert rec["note"] == "bad result"

    def test_timestamp_is_utc_iso(self, tmp_path):
        _handle_report("", _ask_result(), reports_dir=str(tmp_path))
        rec = self._read_report(tmp_path)
        # Should parse without error and end with +00:00 (UTC)
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(rec["timestamp"])
        assert dt.tzinfo is not None

    def test_no_doc_type_stored_as_null(self, tmp_path):
        _handle_report("", _search_result(), reports_dir=str(tmp_path))
        rec = self._read_report(tmp_path)
        assert rec["doc_type"] is None
