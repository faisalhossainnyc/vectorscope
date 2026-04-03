"""
FastAPI layer for the threat intelligence RAG pipeline.

Endpoints:
  GET  /search          Retrieve relevant documents (no LLM)
  POST /ask             Full RAG: retrieve + synthesise with LLM
  GET  /fetch/{doc_id}  Fetch a single document by exact ID
  GET  /stats           Index statistics

POST /ask supports Server-Sent Events (SSE) streaming for the Ollama backend.
Send Accept: text/event-stream to opt in. Non-Ollama backends return plain JSON
(they respond fast enough that streaming is not necessary).

Run with:
  uvicorn src.api:app --reload
or:
  make serve
"""

import json
import logging
import os
from typing import AsyncGenerator

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from src.query_engine import (
    VALID_TYPES,
    _detect_backend,
    build_prompt,
    fetch_doc,
    format_context,
    retrieve,
    query_with_llm,
)
from src.embedder import get_collection

log = logging.getLogger(__name__)

app = FastAPI(
    title="Threat Intelligence RAG",
    description=(
        "Query MITRE ATT&CK, CVE, and CISA KEV data using natural language. "
        "Hybrid retrieval pipeline with optional LLM synthesis."
    ),
    version="1.0.0",
)


# ── Request / Response models ────────────────────────────────────────────────

class AskRequest(BaseModel):
    query: str
    type: str | None = None
    top_k: int = 8

    model_config = {"json_schema_extra": {
        "example": {
            "query": "How do attackers use scheduled tasks for persistence?",
            "type": "technique",
            "top_k": 8,
        }
    }}


class SearchResult(BaseModel):
    id: str
    name: str | None
    type: str | None
    url: str | None
    relevance: float
    text: str


class SearchResponse(BaseModel):
    query: str
    total: int
    results: list[SearchResult]


class AskSource(BaseModel):
    id: str
    name: str | None
    type: str | None
    url: str | None


class AskResponse(BaseModel):
    query: str
    answer: str
    sources: list[AskSource]


class DocResponse(BaseModel):
    id: str
    text: str
    metadata: dict


class StatsResponse(BaseModel):
    total_documents: int
    by_type: dict[str, int]


# ── Helpers ──────────────────────────────────────────────────────────────────

def _validate_type(doc_type: str | None) -> None:
    """Raise 422 if doc_type is set but not a recognised value."""
    if doc_type and doc_type not in VALID_TYPES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid type '{doc_type}'. Must be one of: {sorted(VALID_TYPES)}",
        )


def _doc_to_search_result(doc: dict) -> SearchResult:
    meta = doc["metadata"]
    display_name = meta.get("name")
    if display_name and meta.get("parent_id"):
        display_name = display_name.rsplit(" (chunk ", 1)[0]
    return SearchResult(
        id=doc["id"],
        name=display_name,
        type=meta.get("type"),
        url=meta.get("url"),
        relevance=round(1 - doc["distance"], 4),
        text=doc["text"],
    )


async def _stream_ollama(prompt: str) -> AsyncGenerator[str, None]:
    """Stream an Ollama response token by token as SSE events.

    Uses httpx.AsyncClient so the event loop is never blocked — multiple
    SSE clients can stream concurrently. Each yielded string is a complete
    SSE message. The stream ends with a [DONE] event so the client knows
    when to close the connection.
    """
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(120.0)) as http:
            async with http.stream(
                "POST",
                "http://localhost:11434/api/generate",
                json={
                    "model": "llama3.2",
                    "prompt": prompt,
                    "stream": True,
                    "options": {"temperature": 0.3},
                },
            ) as resp:
                resp.raise_for_status()
                async for raw_line in resp.aiter_lines():
                    if not raw_line:
                        continue
                    try:
                        chunk = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    token = chunk.get("response", "")
                    if token:
                        yield f"data: {json.dumps({'token': token})}\n\n"
                    if chunk.get("done"):
                        break
    except Exception as e:
        yield f"data: {json.dumps({'error': str(e)})}\n\n"
    finally:
        yield "data: [DONE]\n\n"


# ── Routes ───────────────────────────────────────────────────────────────────

@app.get("/search", response_model=SearchResponse, summary="Retrieve relevant documents")
def search(
    q: str = Query(..., description="Natural language query or ATT&CK / CVE ID"),
    type: str | None = Query(None, description=f"Filter by doc type: {sorted(VALID_TYPES)}"),
    top_k: int = Query(8, ge=1, le=50, description="Number of results to return"),
) -> SearchResponse:
    """
    Retrieve the most relevant documents for a query without LLM synthesis.

    Supports exact ID lookups (T1059, CVE-2021-44228) and natural language queries.
    Optionally filter by document type.
    """
    _validate_type(type)
    try:
        docs = retrieve(q, top_k=top_k, doc_type=type)
    except Exception as e:
        log.exception("retrieve() failed")
        raise HTTPException(status_code=500, detail=str(e))

    return SearchResponse(
        query=q,
        total=len(docs),
        results=[_doc_to_search_result(d) for d in docs],
    )


@app.post("/ask", summary="Ask a question (retrieval + LLM synthesis)")
async def ask(body: AskRequest, request: Request):
    """
    Full RAG pipeline: retrieve relevant context, then synthesise an answer with an LLM.

    **Streaming (Ollama backend only):** send `Accept: text/event-stream` to receive
    the answer token by token as Server-Sent Events. Each event is a JSON object:
    `{"token": "..."}`. The stream ends with `data: [DONE]`.

    Non-Ollama backends (Gemini, Claude, OpenAI) always return plain JSON regardless
    of the Accept header — they respond quickly enough that streaming adds no value.
    """
    _validate_type(body.type)

    wants_stream = "text/event-stream" in request.headers.get("accept", "")
    backend = _detect_backend()

    if wants_stream and backend == "ollama":
        # Stream Ollama response token by token
        try:
            docs = retrieve(body.query, top_k=body.top_k, doc_type=body.type)
        except Exception as e:
            log.exception("retrieve() failed")
            raise HTTPException(status_code=500, detail=str(e))

        context = format_context(docs)
        prompt = build_prompt(body.query, context)

        return StreamingResponse(
            _stream_ollama(prompt),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # Plain JSON response (all non-Ollama backends, or Ollama without SSE header)
    try:
        result = query_with_llm(body.query, top_k=body.top_k, doc_type=body.type)
    except Exception as e:
        log.exception("query_with_llm() failed")
        raise HTTPException(status_code=500, detail=str(e))

    return AskResponse(
        query=body.query,
        answer=result["answer"],
        sources=[AskSource(**s) for s in result["sources"]],
    )


@app.get(
    "/fetch/{doc_id}",
    response_model=DocResponse,
    summary="Fetch a single document by ID",
)
def fetch(doc_id: str) -> DocResponse:
    """
    Fetch a single document by its exact ID (e.g. T1059, CVE-2021-44228, KEV-CVE-2021-44228).

    Applies the same CVE alias fallback as the retrieval pipeline — querying
    CVE-2021-44228 will find it even if it was indexed as KEV-CVE-2021-44228.
    """
    try:
        doc = fetch_doc(doc_id)
    except Exception as e:
        log.exception("fetch_doc() failed for id=%s", doc_id)
        raise HTTPException(status_code=500, detail=str(e))

    if doc is None:
        raise HTTPException(status_code=404, detail=f"Document '{doc_id}' not found.")

    return DocResponse(id=doc["id"], text=doc["text"], metadata=doc["metadata"])


@app.get("/stats", response_model=StatsResponse, summary="Index statistics")
def stats() -> StatsResponse:
    """
    Return the total document count and a breakdown by document type.
    """
    try:
        collection = get_collection()
        total = collection.count()

        # Count documents per type using metadata filtering
        by_type: dict[str, int] = {}
        for doc_type in VALID_TYPES:
            try:
                result = collection.get(where={"type": doc_type}, include=[])
                by_type[doc_type] = len(result["ids"])
            except Exception:
                by_type[doc_type] = 0

    except Exception as e:
        log.exception("stats() failed")
        raise HTTPException(status_code=500, detail=str(e))

    return StatsResponse(total_documents=total, by_type=by_type)
