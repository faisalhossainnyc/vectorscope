"""
Tests for src/query_engine.py

Covers deterministic logic only — no live ChromaDB, no LLM calls.
"""

import sys
import os
import pytest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.query_engine import (
    _extract_exact_ids,
    _fetch_by_ids,
    format_context,
    build_prompt,
    _detect_backend,
    _reset_backend_cache,
    retrieve,
)


# ── ID extraction ────────────────────────────────────────────────────────────

class TestExtractExactIds:
    def test_technique_id(self):
        assert _extract_exact_ids("explain T1059") == ["T1059"]

    def test_subtechnique_id(self):
        assert _extract_exact_ids("what is T1059.001") == ["T1059.001"]

    def test_group_id(self):
        assert _extract_exact_ids("tell me about G0016") == ["G0016"]

    def test_software_id(self):
        assert _extract_exact_ids("S0002 details") == ["S0002"]

    def test_mitigation_id(self):
        assert _extract_exact_ids("M1036 mitigation") == ["M1036"]

    def test_cve_id(self):
        assert _extract_exact_ids("CVE-2021-44228 exploit") == ["CVE-2021-44228"]

    def test_cve_id_case_insensitive(self):
        assert _extract_exact_ids("cve-2021-44228") == ["CVE-2021-44228"]

    def test_multiple_ids(self):
        result = _extract_exact_ids("compare T1059 and T1078")
        assert result == ["T1059", "T1078"]

    def test_deduplicates(self):
        result = _extract_exact_ids("T1059 and T1059 again")
        assert result == ["T1059"]

    def test_no_ids(self):
        assert _extract_exact_ids("what is lateral movement?") == []

    def test_mixed_ids(self):
        result = _extract_exact_ids("T1059 and CVE-2021-44228")
        assert result == ["T1059", "CVE-2021-44228"]


# ── _fetch_by_ids ────────────────────────────────────────────────────────────

class TestFetchByIds:
    def _make_collection(self, ids, documents, metadatas):
        collection = MagicMock()
        collection.get.return_value = {
            "ids": ids,
            "documents": documents,
            "metadatas": metadatas,
        }
        return collection

    def test_returns_docs_with_zero_distance(self):
        collection = self._make_collection(
            ids=["T1059"],
            documents=["ATT&CK Technique T1059: Command and Scripting Interpreter"],
            metadatas=[{"type": "technique", "name": "Command and Scripting Interpreter"}],
        )
        results = _fetch_by_ids(collection, ["T1059"])
        assert len(results) == 1
        assert results[0]["id"] == "T1059"
        assert results[0]["distance"] == 0.0

    def test_empty_ids_returns_empty(self):
        collection = MagicMock()
        results = _fetch_by_ids(collection, [])
        assert results == []
        collection.get.assert_not_called()

    def test_db_error_returns_empty(self):
        collection = MagicMock()
        collection.get.side_effect = Exception("DB error")
        results = _fetch_by_ids(collection, ["T1059"])
        assert results == []

    def test_db_error_emits_warning(self):
        """A DB failure must emit a warning — silent failures are not acceptable."""
        collection = MagicMock()
        collection.get.side_effect = Exception("connection lost")
        with patch("src.query_engine.log") as mock_log:
            _fetch_by_ids(collection, ["T1059"])
        mock_log.warning.assert_called_once()
        # The warning should include the IDs and the error message
        call_args = mock_log.warning.call_args
        assert "T1059" in str(call_args)
        assert "connection lost" in str(call_args)


# ── format_context ───────────────────────────────────────────────────────────

class TestFormatContext:
    def test_includes_source_number(self):
        docs = [{"metadata": {"type": "technique", "name": "Test", "url": "http://example.com"}, "text": "some text"}]
        result = format_context(docs)
        assert "[Source 1]" in result

    def test_multiple_docs_separated(self):
        docs = [
            {"metadata": {"type": "technique", "name": "A", "url": ""}, "text": "text a"},
            {"metadata": {"type": "group", "name": "B", "url": ""}, "text": "text b"},
        ]
        result = format_context(docs)
        assert "[Source 1]" in result
        assert "[Source 2]" in result
        assert "---" in result


# ── build_prompt ─────────────────────────────────────────────────────────────

class TestBuildPrompt:
    def test_contains_query(self):
        prompt = build_prompt("what is T1059?", "some context")
        assert "what is T1059?" in prompt

    def test_contains_context(self):
        prompt = build_prompt("query", "CONTEXT BLOCK")
        assert "CONTEXT BLOCK" in prompt

    def test_instructs_citation(self):
        prompt = build_prompt("query", "context")
        assert "[Source" in prompt

    def test_no_source_n_placeholder(self):
        """The prompt must explicitly prohibit '[Source N]' as a placeholder.

        The old bug was that the template contained '[Source N]' as a literal
        fill-in. The fix replaced it with a numbered instruction that actively
        tells the model NOT to write '[Source N]' as a placeholder. We verify
        that the prohibition is present rather than checking the string is
        absent (since the prohibition text necessarily contains the string).
        """
        prompt = build_prompt("query", "context")
        # The prompt must tell the model not to use [Source N] as a placeholder
        assert "NOT" in prompt or "not" in prompt
        assert "placeholder" in prompt

    def test_anti_hallucination_fallback_present(self):
        """Prompt must instruct the model not to answer from general knowledge."""
        prompt = build_prompt("query", "context")
        assert "general knowledge" in prompt


# ── _detect_backend ──────────────────────────────────────────────────────────

class TestDetectBackend:
    def setup_method(self):
        # Clear the module-level cache before each test so that whichever
        # test runs first doesn't poison the result for all subsequent tests.
        _reset_backend_cache()

    def test_prefers_ollama_when_running(self):
        with patch("requests.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=200)
            result = _detect_backend()
        assert result == "ollama"

    def test_falls_back_to_gemini(self):
        with patch("requests.get", side_effect=Exception("not running")):
            with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}, clear=False):
                result = _detect_backend()
        assert result == "gemini"

    def test_falls_back_to_claude(self):
        with patch("requests.get", side_effect=Exception("not running")):
            env = {"ANTHROPIC_API_KEY": "test-key"}
            with patch.dict(os.environ, env, clear=False):
                # Ensure GEMINI_API_KEY is not set
                os.environ.pop("GEMINI_API_KEY", None)
                result = _detect_backend()
        assert result == "claude"

    def test_falls_back_to_openai(self):
        with patch("requests.get", side_effect=Exception("not running")):
            os.environ.pop("GEMINI_API_KEY", None)
            os.environ.pop("ANTHROPIC_API_KEY", None)
            with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}, clear=False):
                result = _detect_backend()
        assert result == "openai"

    def test_defaults_to_ollama_when_nothing_available(self):
        with patch("requests.get", side_effect=Exception("not running")):
            os.environ.pop("GEMINI_API_KEY", None)
            os.environ.pop("ANTHROPIC_API_KEY", None)
            os.environ.pop("OPENAI_API_KEY", None)
            result = _detect_backend()
        assert result == "ollama"


# ── retrieve (with mocked collection) ────────────────────────────────────────

class TestRetrieve:
    def _make_collection(self, ids=None, documents=None, metadatas=None, distances=None):
        ids = ids or ["T1059"]
        documents = documents or ["doc text"]
        metadatas = metadatas or [{"type": "technique", "name": "Test"}]
        distances = distances or [0.1]

        collection = MagicMock()
        collection.count.return_value = 1000  # needed for semantic_k cap in retrieve()
        collection.query.return_value = {
            "ids": [ids],
            "documents": [documents],
            "metadatas": [metadatas],
            "distances": [distances],
        }
        collection.get.return_value = {"ids": [], "documents": [], "metadatas": []}
        return collection

    def test_returns_list_of_dicts(self):
        collection = self._make_collection()
        with patch("src.query_engine.get_collection", return_value=collection):
            results = retrieve("lateral movement")
        assert isinstance(results, list)
        assert "id" in results[0]
        assert "text" in results[0]
        assert "metadata" in results[0]
        assert "distance" in results[0]

    def test_exact_id_pinned_to_top(self):
        collection = self._make_collection(
            ids=["T1078"],
            documents=["semantic result"],
            metadatas=[{"type": "technique", "name": "Valid Accounts"}],
            distances=[0.2],
        )
        collection.get.return_value = {
            "ids": ["T1059"],
            "documents": ["exact match doc"],
            "metadatas": [{"type": "technique", "name": "Command and Scripting Interpreter"}],
        }
        with patch("src.query_engine.get_collection", return_value=collection):
            results = retrieve("explain T1059")
        assert results[0]["id"] == "T1059"
        assert results[0]["distance"] == 0.0

    def test_top_k_respected(self):
        ids = [f"T{1000+i}" for i in range(10)]
        collection = self._make_collection(
            ids=ids,
            documents=["doc"] * 10,
            metadatas=[{"type": "technique", "name": f"Tech {i}"}for i in range(10)],
            distances=[0.1 * i for i in range(10)],
        )
        with patch("src.query_engine.get_collection", return_value=collection):
            results = retrieve("techniques", top_k=3)
        assert len(results) <= 3
