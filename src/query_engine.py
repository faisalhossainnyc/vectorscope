"""
Query engine: retrieves relevant documents and synthesizes answers.

Supports two modes:
1. Retrieval-only: returns relevant chunks with metadata
2. RAG (with LLM): synthesizes a natural language answer from retrieved context

LLM backends (checked in this order):
1. Ollama local (default — free, no API key, fully open-source)
2. Google Gemini (set GEMINI_API_KEY — generous free tier)
3. Anthropic Claude (set ANTHROPIC_API_KEY)
4. OpenAI (set OPENAI_API_KEY)

To use Ollama: install from https://ollama.ai, then run: ollama pull llama3.2
"""

import logging
import os
import re
from src.embedder import get_collection

log = logging.getLogger(__name__)


# Number of documents to retrieve per query
TOP_K = 8

# Regex patterns for recognizable IDs
_ATTACK_ID_RE = re.compile(
    r'\b(T\d{4}(?:\.\d{3})?|G\d{4}|S\d{4}|M\d{4})\b',
    re.IGNORECASE
)
_CVE_ID_RE = re.compile(
    r'\b(CVE-\d{4}-\d{4,7})\b',
    re.IGNORECASE
)


def _extract_exact_ids(query: str) -> list[str]:
    """
    Pull any ATT&CK or CVE IDs out of the query string.
    Returns a list of normalised ID strings (upper-cased).
    """
    ids = []
    for m in _ATTACK_ID_RE.finditer(query):
        ids.append(m.group(1).upper())
    for m in _CVE_ID_RE.finditer(query):
        ids.append(m.group(1).upper())
    return list(dict.fromkeys(ids))  # deduplicate, preserve order


def _fetch_by_ids(collection, ids: list[str]) -> list[dict]:
    """
    Fetch documents from ChromaDB by their exact stored IDs.
    Returns docs in the same format as retrieve(), with distance=0.0.
    """
    if not ids:
        return []
    try:
        results = collection.get(ids=ids, include=["documents", "metadatas"])
        docs = []
        for i, doc_id in enumerate(results["ids"]):
            docs.append({
                "id": doc_id,
                "text": results["documents"][i],
                "metadata": results["metadatas"][i],
                "distance": 0.0,   # exact match — treated as perfect relevance
            })
        return docs
    except Exception:
        return []


def fetch_doc(doc_id: str) -> dict | None:
    """
    Fetch a single document by its exact ID.
    Returns a dict with 'id', 'text', 'metadata' keys, or None if not found.
    Raises on unexpected errors so the caller can surface them.
    """
    collection = get_collection()
    results = collection.get(ids=[doc_id], include=["documents", "metadatas"])
    if not results["ids"]:
        return None
    return {
        "id": results["ids"][0],
        "text": results["documents"][0],
        "metadata": results["metadatas"][0],
    }


def retrieve(query: str, top_k: int = TOP_K, doc_type: str | None = None) -> list[dict]:
    """
    Retrieve the most relevant documents for a query.

    Hybrid strategy:
    1. If the query contains ATT&CK IDs (T1234, G0001 …) or CVE IDs, those
       exact documents are fetched first and pinned to the top.
    2. A semantic vector search fills in the remaining slots.
    3. Duplicates between the two sets are removed.

    Args:
        query: Natural language question or ID-based lookup
        top_k: Total number of results to return
        doc_type: Optional filter — "technique", "group", "software", "cve"

    Returns:
        List of dicts with 'text', 'metadata', 'distance' keys
    """
    collection = get_collection()

    # ── Step 1: exact ID matches ─────────────────────────────────────────────
    exact_ids = _extract_exact_ids(query)
    exact_docs = _fetch_by_ids(collection, exact_ids)

    # Respect doc_type filter for exact matches too
    if doc_type:
        exact_docs = [d for d in exact_docs if d["metadata"].get("type") == doc_type]

    pinned_ids = {d["id"] for d in exact_docs}

    # ── Step 2: semantic search (fetch extra to account for dedup) ────────────
    semantic_k = max(top_k, top_k + len(exact_docs))

    where_filter = {"type": doc_type} if doc_type else None

    results = collection.query(
        query_texts=[query],
        n_results=semantic_k,
        where=where_filter,
    )

    semantic_docs = []
    for i in range(len(results["ids"][0])):
        doc_id = results["ids"][0][i]
        if doc_id in pinned_ids:
            continue  # already in exact results — skip
        semantic_docs.append({
            "id": doc_id,
            "text": results["documents"][0][i],
            "metadata": results["metadatas"][0][i],
            "distance": results["distances"][0][i],
        })

    # ── Step 3: merge — exact pins first, then semantic fill ─────────────────
    combined = exact_docs + semantic_docs
    return combined[:top_k]


def format_context(documents: list[dict]) -> str:
    """Format retrieved documents into a context string for the LLM."""
    context_parts = []
    for i, doc in enumerate(documents, 1):
        meta = doc["metadata"]
        source_label = meta.get("url", meta.get("source", "unknown"))
        context_parts.append(
            f"[Source {i}] ({meta.get('type', 'unknown')}) {meta.get('name', 'N/A')}\n"
            f"URL: {source_label}\n"
            f"{doc['text']}\n"
        )
    return "\n---\n".join(context_parts)


def build_prompt(query: str, context: str) -> str:
    """Build the RAG prompt for the LLM."""
    return f"""You are a cybersecurity study assistant. Your job is to help learners
understand threat intelligence concepts by answering questions using the provided
reference material.

Rules:
- Answer based ONLY on the provided context. If the context doesn't contain enough
  information, say so clearly.
- Cite your sources using [Source N] notation.
- Explain concepts in clear, accessible language — the user is learning.
- If relevant, mention related techniques, groups, or CVEs the user might want to
  explore next.

Context:
{context}

Question: {query}

Answer:"""


def _detect_backend() -> str:
    """Detect which LLM backend to use based on available env vars."""
    # Ollama is the default — check if it's running
    try:
        import requests
        resp = requests.get("http://localhost:11434/api/tags", timeout=2)
        if resp.status_code == 200:
            return "ollama"
    except Exception:
        pass

    if os.environ.get("GEMINI_API_KEY"):
        return "gemini"
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "claude"
    if os.environ.get("OPENAI_API_KEY"):
        return "openai"

    # Ollama not running but no API keys either — still default to ollama
    # so the error message tells them how to set it up
    return "ollama"


def query_with_llm(query: str, top_k: int = TOP_K, doc_type: str | None = None) -> dict:
    """
    Full RAG pipeline: retrieve context, synthesize answer with LLM.

    Returns dict with 'answer', 'sources', and 'prompt' keys.
    """
    documents = retrieve(query, top_k, doc_type)
    context = format_context(documents)
    prompt = build_prompt(query, context)

    backend = _detect_backend()
    log.info("Using LLM backend: %s", backend)

    if backend == "ollama":
        answer = _query_ollama(prompt)
    elif backend == "gemini":
        answer = _query_gemini(prompt)
    elif backend == "claude":
        answer = _query_claude(prompt)
    elif backend == "openai":
        answer = _query_openai(prompt)
    else:
        answer = "[Error] No LLM backend available."

    return {
        "answer": answer,
        "sources": [
            {"id": d["id"], "name": d["metadata"].get("name"), "url": d["metadata"].get("url"), "type": d["metadata"].get("type")}
            for d in documents
        ],
        "prompt": prompt,
    }


def _query_ollama(prompt: str) -> str:
    """Query local Ollama instance (default, free, open-source)."""
    try:
        import requests
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "llama3.2",
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.3},
            },
            timeout=120,
        )
        response.raise_for_status()
        return response.json().get("response", "[No response from Ollama]")
    except Exception as e:
        return (
            f"[Error] Ollama not available: {e}\n\n"
            "Setup options (pick one):\n"
            "  1. Ollama (free, local):    Install from https://ollama.ai → ollama pull llama3.2\n"
            "  2. Gemini (free tier):      export GEMINI_API_KEY='your-key'\n"
            "  3. Claude (paid):           export ANTHROPIC_API_KEY='your-key'\n"
            "  4. OpenAI (paid):           export OPENAI_API_KEY='your-key'"
        )


def _query_gemini(prompt: str) -> str:
    """Query Google Gemini API (free tier available)."""
    try:
        import requests
        api_key = os.environ["GEMINI_API_KEY"]
        response = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}",
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.3, "maxOutputTokens": 1500},
            },
            timeout=60,
        )
        response.raise_for_status()
        data = response.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]
    except ImportError:
        return "[Error] requests package not installed."
    except Exception as e:
        return f"[Error] Gemini API: {e}"


def _query_claude(prompt: str) -> str:
    """Query Anthropic Claude API."""
    try:
        import requests
        api_key = os.environ["ANTHROPIC_API_KEY"]
        response = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 1500,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
            },
            timeout=60,
        )
        response.raise_for_status()
        data = response.json()
        return data["content"][0]["text"]
    except Exception as e:
        return f"[Error] Claude API: {e}"


def _query_openai(prompt: str, api_key: str | None = None) -> str:
    """Query OpenAI API."""
    try:
        api_key = api_key or os.environ.get("OPENAI_API_KEY")
        import requests
        response = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
                "max_tokens": 1500,
            },
            timeout=60,
        )
        response.raise_for_status()
        data = response.json()
        return data["choices"][0]["message"]["content"]
    except Exception as e:
        return f"[Error] OpenAI API: {e}"


def search(query: str, top_k: int = TOP_K, doc_type: str | None = None) -> str:
    """
    Simple search mode — returns formatted results without LLM synthesis.
    Good for when you just want to find relevant documents.
    """
    documents = retrieve(query, top_k, doc_type)

    if not documents:
        return "No results found."

    output = f"Found {len(documents)} results for: \"{query}\"\n\n"

    for i, doc in enumerate(documents, 1):
        meta = doc["metadata"]
        output += f"{'='*60}\n"
        output += f"[{i}] {meta.get('name', 'Unknown')} ({meta.get('type', '?')})\n"
        output += f"    Relevance: {1 - doc['distance']:.2%}\n"
        if meta.get("url"):
            output += f"    URL: {meta['url']}\n"
        output += f"\n{doc['text'][:500]}{'...' if len(doc['text']) > 500 else ''}\n\n"

    return output
