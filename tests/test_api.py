"""
Tests for the FastAPI endpoints in src/api.py.

Uses FastAPI's TestClient (backed by Starlette/httpx) to exercise all four
routes with mocked retrieval and LLM backends. No ChromaDB or embedding model
is loaded — everything goes through patches on the query_engine functions.
"""

import json
from unittest.mock import patch, MagicMock

import pytest
from fastapi.testclient import TestClient

from src.api import app


client = TestClient(app)


# ── Fixtures ────────────────────────────────────────────────────────────────

def _make_doc(doc_id: str, name: str, doc_type: str, distance: float = 0.1) -> dict:
    """Build a mock document dict matching the format returned by retrieve()."""
    return {
        "id": doc_id,
        "text": f"Full text of {name}.",
        "metadata": {
            "type": doc_type,
            "name": name,
            "url": f"https://attack.mitre.org/{doc_type}s/{doc_id}",
        },
        "distance": distance,
    }


SAMPLE_DOCS = [
    _make_doc("T1059", "Command and Scripting Interpreter", "technique", 0.0),
    _make_doc("T1059.001", "PowerShell", "technique", 0.15),
    _make_doc("G0016", "APT29", "group", 0.3),
]


# ── GET /search ─────────────────────────────────────────────────────────────

class TestSearch:
    """Tests for the GET /search endpoint."""

    @patch("src.api.retrieve", return_value=SAMPLE_DOCS)
    def test_search_returns_results(self, mock_retrieve):
        resp = client.get("/search", params={"q": "PowerShell abuse"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == "PowerShell abuse"
        assert data["total"] == 3
        assert len(data["results"]) == 3

        first = data["results"][0]
        assert first["id"] == "T1059"
        assert first["name"] == "Command and Scripting Interpreter"
        assert first["type"] == "technique"
        assert first["relevance"] == 1.0  # 1 - 0.0

    @patch("src.api.retrieve", return_value=SAMPLE_DOCS)
    def test_search_with_type_filter(self, mock_retrieve):
        resp = client.get("/search", params={"q": "lateral movement", "type": "technique"})
        assert resp.status_code == 200
        mock_retrieve.assert_called_once_with("lateral movement", top_k=8, doc_type="technique")

    @patch("src.api.retrieve", return_value=[])
    def test_search_empty_results(self, mock_retrieve):
        resp = client.get("/search", params={"q": "nonexistent query"})
        assert resp.status_code == 200
        assert resp.json()["total"] == 0
        assert resp.json()["results"] == []

    def test_search_missing_query(self):
        resp = client.get("/search")
        assert resp.status_code == 422  # FastAPI validation

    def test_search_invalid_type(self):
        resp = client.get("/search", params={"q": "test", "type": "badtype"})
        assert resp.status_code == 422
        assert "Invalid type" in resp.json()["detail"]

    @patch("src.api.retrieve", return_value=SAMPLE_DOCS)
    def test_search_custom_top_k(self, mock_retrieve):
        resp = client.get("/search", params={"q": "test", "top_k": 3})
        assert resp.status_code == 200
        mock_retrieve.assert_called_once_with("test", top_k=3, doc_type=None)

    def test_search_top_k_bounds(self):
        resp = client.get("/search", params={"q": "test", "top_k": 0})
        assert resp.status_code == 422
        resp = client.get("/search", params={"q": "test", "top_k": 51})
        assert resp.status_code == 422

    @patch("src.api.retrieve", side_effect=RuntimeError("ChromaDB unavailable"))
    def test_search_internal_error(self, mock_retrieve):
        resp = client.get("/search", params={"q": "test"})
        assert resp.status_code == 500
        assert "ChromaDB unavailable" in resp.json()["detail"]


# ── POST /ask ───────────────────────────────────────────────────────────────

class TestAsk:
    """Tests for the POST /ask endpoint."""

    @patch("src.api.query_with_llm", return_value={
        "answer": "T1059 is the Command and Scripting Interpreter technique [Source 1].",
        "sources": [
            {"id": "T1059", "name": "Command and Scripting Interpreter",
             "type": "technique", "url": "https://attack.mitre.org/techniques/T1059"},
        ],
        "prompt": "...",
    })
    @patch("src.api._detect_backend", return_value="gemini")
    def test_ask_json_response(self, mock_backend, mock_query):
        resp = client.post("/ask", json={"query": "Explain T1059"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["query"] == "Explain T1059"
        assert "T1059" in data["answer"]
        assert len(data["sources"]) == 1
        assert data["sources"][0]["id"] == "T1059"

    @patch("src.api.query_with_llm", return_value={
        "answer": "Mocked answer.",
        "sources": [],
        "prompt": "...",
    })
    @patch("src.api._detect_backend", return_value="gemini")
    def test_ask_with_type_filter(self, mock_backend, mock_query):
        resp = client.post("/ask", json={"query": "test", "type": "cve"})
        assert resp.status_code == 200
        mock_query.assert_called_once_with("test", top_k=8, doc_type="cve")

    def test_ask_invalid_type(self):
        resp = client.post("/ask", json={"query": "test", "type": "badtype"})
        assert resp.status_code == 422
        assert "Invalid type" in resp.json()["detail"]

    def test_ask_missing_query(self):
        resp = client.post("/ask", json={})
        assert resp.status_code == 422

    @patch("src.api.query_with_llm", side_effect=RuntimeError("LLM down"))
    @patch("src.api._detect_backend", return_value="gemini")
    def test_ask_internal_error(self, mock_backend, mock_query):
        resp = client.post("/ask", json={"query": "test"})
        assert resp.status_code == 500
        assert "LLM down" in resp.json()["detail"]

    @patch("src.api._stream_ollama")
    @patch("src.api.retrieve", return_value=SAMPLE_DOCS)
    @patch("src.api._detect_backend", return_value="ollama")
    def test_ask_sse_streaming(self, mock_backend, mock_retrieve, mock_stream):
        """When Accept: text/event-stream + Ollama backend, response streams SSE."""
        async def fake_stream(prompt):
            yield 'data: {"token": "Hello"}\n\n'
            yield 'data: {"token": " world"}\n\n'
            yield "data: [DONE]\n\n"

        mock_stream.side_effect = fake_stream
        resp = client.post(
            "/ask",
            json={"query": "test"},
            headers={"Accept": "text/event-stream"},
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")

        # Parse the SSE stream
        lines = [l for l in resp.text.strip().split("\n") if l.startswith("data:")]
        assert len(lines) == 3
        assert '"Hello"' in lines[0]
        assert "[DONE]" in lines[2]


# ── GET /fetch/{doc_id} ────────────────────────────────────────────────────

class TestFetch:
    """Tests for the GET /fetch/{doc_id} endpoint."""

    @patch("src.api.fetch_doc", return_value={
        "id": "T1059",
        "text": "Command and Scripting Interpreter is ...",
        "metadata": {"type": "technique", "name": "Command and Scripting Interpreter"},
    })
    def test_fetch_found(self, mock_fetch):
        resp = client.get("/fetch/T1059")
        assert resp.status_code == 200
        data = resp.json()
        assert data["id"] == "T1059"
        assert data["text"].startswith("Command and Scripting")
        assert data["metadata"]["type"] == "technique"

    @patch("src.api.fetch_doc", return_value=None)
    def test_fetch_not_found(self, mock_fetch):
        resp = client.get("/fetch/T9999")
        assert resp.status_code == 404
        assert "T9999" in resp.json()["detail"]

    @patch("src.api.fetch_doc", side_effect=RuntimeError("DB error"))
    def test_fetch_internal_error(self, mock_fetch):
        resp = client.get("/fetch/T1059")
        assert resp.status_code == 500


# ── GET /stats ──────────────────────────────────────────────────────────────

class TestStats:
    """Tests for the GET /stats endpoint."""

    @patch("src.api.get_collection")
    def test_stats_returns_counts(self, mock_get_coll):
        mock_collection = MagicMock()
        mock_collection.count.return_value = 12500
        # Simulate the per-type get() calls used in the stats endpoint
        def mock_get(where=None, include=None):
            type_counts = {
                "technique": 650, "group": 140, "software": 680,
                "cve": 10000, "mitigation": 44, "kev": 986,
            }
            doc_type = where.get("type", "") if where else ""
            n = type_counts.get(doc_type, 0)
            return {"ids": [f"id_{i}" for i in range(n)]}

        mock_collection.get.side_effect = mock_get
        mock_get_coll.return_value = mock_collection

        resp = client.get("/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_documents"] == 12500
        assert data["by_type"]["technique"] == 650
        assert data["by_type"]["cve"] == 10000
        assert data["by_type"]["kev"] == 986

    @patch("src.api.get_collection", side_effect=RuntimeError("No index"))
    def test_stats_no_index(self, mock_get_coll):
        resp = client.get("/stats")
        assert resp.status_code == 500


# ── Chunk display name stripping ────────────────────────────────────────────

class TestChunkDisplayName:
    """Verify that chunk suffixes are stripped from display names."""

    @patch("src.api.retrieve")
    def test_chunk_name_stripped(self, mock_retrieve):
        mock_retrieve.return_value = [{
            "id": "T1059__chunk_0",
            "text": "Chunk text.",
            "metadata": {
                "type": "technique",
                "name": "Command and Scripting Interpreter (chunk 1/3)",
                "parent_id": "T1059",
                "url": "https://attack.mitre.org/techniques/T1059",
            },
            "distance": 0.05,
        }]
        resp = client.get("/search", params={"q": "T1059"})
        assert resp.status_code == 200
        # Name should have "(chunk 1/3)" stripped
        assert resp.json()["results"][0]["name"] == "Command and Scripting Interpreter"
