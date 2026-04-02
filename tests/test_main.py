"""
Tests for main.py

Covers CLI argument parsing logic — no DB, no LLM, no subprocess.
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from main import _parse_args


class TestParseArgs:
    def test_no_flags(self):
        positional, doc_type = _parse_args(["lateral movement"])
        assert positional == ["lateral movement"]
        assert doc_type is None

    def test_type_flag(self):
        positional, doc_type = _parse_args(["lateral movement", "--type", "technique"])
        assert positional == ["lateral movement"]
        assert doc_type == "technique"

    def test_type_flag_at_start(self):
        positional, doc_type = _parse_args(["--type", "cve", "apache exploit"])
        assert positional == ["apache exploit"]
        assert doc_type == "cve"

    def test_multi_word_query(self):
        positional, doc_type = _parse_args(["what", "is", "T1059", "--type", "technique"])
        assert positional == ["what", "is", "T1059"]
        assert doc_type == "technique"

    def test_empty_args(self):
        positional, doc_type = _parse_args([])
        assert positional == []
        assert doc_type is None

    def test_type_flag_without_value_ignored(self):
        # --type at the end with no value — should not crash
        positional, doc_type = _parse_args(["query", "--type"])
        assert "query" in positional
        assert doc_type is None

    def test_invalid_type_exits(self):
        """An unrecognised --type value must exit with code 1."""
        with pytest.raises(SystemExit) as exc_info:
            _parse_args(["query", "--type", "notavalidtype"])
        assert exc_info.value.code == 1

    def test_kev_is_valid_type(self):
        """kev must be accepted as a valid --type value."""
        _, doc_type = _parse_args(["query", "--type", "kev"])
        assert doc_type == "kev"
