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

# Valid document type values across the index — single source of truth used by
# the CLI (main.py), the REPL (src/repl.py), and any future API layer.
VALID_TYPES = {"technique", "group", "software", "cve", "mitigation", "kev"}

# Claude model used for LLM synthesis — update here when upgrading
CLAUDE_MODEL = "claude-sonnet-4-5"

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
    """Fetch documents from ChromaDB by their exact stored IDs.

    For chunked techniques the plain ID (e.g. ``T1059``) is no longer stored
    directly — only chunk IDs like ``T1059__chunk_0`` exist. When a plain ID
    is not found, this function falls back to a metadata filter on
    ``parent_id`` and returns the best-scoring chunk (chunk 0) so exact ID
    queries still surface the right technique.

    Returns docs in the same format as retrieve(), with distance=0.0.
    """
    if not ids:
        return []
    try:
        results = collection.get(ids=ids, include=["documents", "metadatas"])
    except Exception as e:
        log.warning("_fetch_by_ids failed for ids=%s: %s", ids, e)
        return []

    found_ids = set(results["ids"])
    docs = []
    for i, doc_id in enumerate(results["ids"]):
        docs.append({
            "id": doc_id,
            "text": results["documents"][i],
            "metadata": results["metadatas"][i],
            "distance": 0.0,
        })

    # For any ID that wasn't found directly, try two fallback strategies:
    #
    # 1. KEV prefix alias: CVE IDs extracted from queries (e.g. CVE-2021-44228)
    #    may only exist in the index as KEV-prefixed entries (KEV-CVE-2021-44228)
    #    because the NVD CVE ingest failed but the CISA KEV ingest succeeded.
    #    Try the prefixed form before giving up.
    #
    # 2. Chunk parent_id: Techniques were split into chunks with IDs like
    #    T1059__chunk_0. The plain T1059 no longer exists directly; look it
    #    up via the parent_id metadata field and return chunk 0.

    missing = [id_ for id_ in ids if id_ not in found_ids]
    still_missing = []

    for id_ in missing:
        # Fallback 1: KEV prefix alias for CVE IDs
        if _CVE_ID_RE.match(id_):
            kev_id = f"KEV-{id_}"
            try:
                kev_results = collection.get(
                    ids=[kev_id], include=["documents", "metadatas"]
                )
                if kev_results["ids"]:
                    docs.append({
                        "id": kev_results["ids"][0],
                        "text": kev_results["documents"][0],
                        "metadata": kev_results["metadatas"][0],
                        "distance": 0.0,
                    })
                    log.debug("Resolved %s → %s via KEV prefix alias", id_, kev_id)
                    continue
            except Exception as e:
                log.warning("KEV alias lookup failed for %s: %s", id_, e)
        still_missing.append(id_)

    for parent_id in still_missing:
        # Fallback 2: chunk parent_id lookup for chunked techniques
        try:
            chunk_results = collection.get(
                where={"parent_id": parent_id},
                include=["documents", "metadatas"],
            )
            if chunk_results["ids"]:
                # Pick chunk_index == 0 (the opening context chunk) if present,
                # otherwise just use the first result returned.
                best_idx = 0
                for j, meta in enumerate(chunk_results["metadatas"]):
                    if meta.get("chunk_index", 999) == 0:
                        best_idx = j
                        break
                docs.append({
                    "id": chunk_results["ids"][best_idx],
                    "text": chunk_results["documents"][best_idx],
                    "metadata": chunk_results["metadatas"][best_idx],
                    "distance": 0.0,
                })
                log.debug(
                    "Resolved %s → %s via parent_id lookup",
                    parent_id,
                    chunk_results["ids"][best_idx],
                )
        except Exception as e:
            log.warning("parent_id fallback failed for %s: %s", parent_id, e)

    return docs


def fetch_doc(doc_id: str) -> dict | None:
    """Fetch a single document by its exact ID.

    Returns a dict with 'id', 'text', 'metadata' keys, or None if not found.
    Raises on unexpected errors so the caller can surface them.

    Applies the same KEV-prefix alias used by ``_fetch_by_ids``: if
    ``CVE-2021-44228`` is not found directly, also tries ``KEV-CVE-2021-44228``
    so ``/fetch CVE-2021-44228`` works regardless of which source indexed it.
    """
    collection = get_collection()
    results = collection.get(ids=[doc_id], include=["documents", "metadatas"])
    if results["ids"]:
        return {
            "id": results["ids"][0],
            "text": results["documents"][0],
            "metadata": results["metadatas"][0],
        }
    # CVE alias fallback
    if _CVE_ID_RE.match(doc_id):
        kev_id = f"KEV-{doc_id}"
        results = collection.get(ids=[kev_id], include=["documents", "metadatas"])
        if results["ids"]:
            return {
                "id": results["ids"][0],
                "text": results["documents"][0],
                "metadata": results["metadatas"][0],
            }
    return None


# Phrase-level signals for automatic doc_type inference.
# Rules for adding a signal:
#   - Must be high-precision: the phrase nearly always implies that type
#   - Must NOT overlap with common counter-examples (see exclusions below)
#
# Exclusions / known false-positive patterns:
#   "defense" alone → collides with "defense evasion" (ATT&CK technique tactic)
#      → use "as a defense" or standalone defensive intent phrases instead
#   "lateral movement" alone → appears in both technique AND mitigation context
#      → too ambiguous; removed from technique signals
_TYPE_SIGNALS: dict[str, list[str]] = {
    "mitigation": [
        "as a defense", "defend against", "mitigat", "prevent",
        "countermeasure", "safeguard", "remediat",
    ],
    "technique": [
        "attacker", "attackers", "adversar", "living off the land", "lolbin",
        "persistence", "escalat", "exfiltrat", "backdoor",
        "malware uses", "how do attackers",
        # Specific technique vocabulary that otherwise pulls CVEs/software
        "pass the hash", "pass the ticket", "lateral movement using",
        "move between computers", "stealing password", "steal credential",
        "without antivirus", "survives reboot", "survive reboot",
        "built-in windows", "signed binary",
    ],
    # CVE/KEV: vulnerability and exploit queries that otherwise surface software
    "kev": [
        "vulnerability exploited", "exploit used by", "smb exploit",
        "rce vulnerability", "remote code execution vulnerability",
        "cve ", "0-day", "zero-day exploit",
    ],
}


def _infer_doc_type(query: str) -> str | None:
    """Infer the most likely document type from query keywords.

    Returns a type string (e.g. ``"mitigation"``) if a strong, unambiguous
    signal is found, or ``None`` if the query is ambiguous. Applied as a
    soft automatic ``where`` filter in ``retrieve()`` when the caller has
    not set an explicit ``--type``.

    Precision over recall: only fire when we're confident the type is wrong
    without the filter. A false positive here breaks a working query; a
    false negative just leaves the existing (unfiltered) behaviour intact.
    """
    q = query.lower()
    for doc_type, signals in _TYPE_SIGNALS.items():
        if any(sig in q for sig in signals):
            return doc_type
    return None


def _semantic_search(
    collection,
    query: str,
    n_results: int,
    where_filter: dict | None,
    pinned_ids: set[str],
) -> list[dict]:
    """Run one semantic query and return deduplicated, non-pinned results.

    Handles chunk deduplication: when multiple chunks from the same parent
    appear, only the best-scoring (lowest distance) one is kept.
    """
    try:
        results = collection.query(
            query_texts=[query],
            n_results=n_results,
            where=where_filter,
        )
    except Exception as e:
        log.warning("Semantic search failed (filter=%s): %s", where_filter, e)
        return []

    seen_parents: set[str] = set()
    docs = []
    for i in range(len(results["ids"][0])):
        doc_id = results["ids"][0][i]
        if doc_id in pinned_ids:
            continue

        meta = results["metadatas"][0][i]
        parent_id = meta.get("parent_id")
        if parent_id:
            if parent_id in seen_parents:
                continue
            seen_parents.add(parent_id)

        docs.append({
            "id": doc_id,
            "text": results["documents"][0][i],
            "metadata": meta,
            "distance": results["distances"][0][i],
        })
    return docs


# Per-type caps applied during proportional retrieval (no explicit type filter).
# Rationale: CVE/KEV have ~11,500 docs vs ~2,200 ATT&CK — without caps, CVE
# results flood out techniques, groups, and mitigations on semantic queries.
# Applied post-hoc after a single semantic query so we only embed once per
# unfiltered request (was 6 separate collection.query() calls).
# NEW TYPES: add an entry here when a new document type is introduced, or it
# will appear uncapped and may crowd out ATT&CK results on open queries.
_PROPORTIONAL_CAPS: dict[str, int] = {
    "technique":  3,
    "group":      2,
    "software":   1,
    "mitigation": 1,
    "kev":        1,
    "cve":        1,
}


def retrieve(query: str, top_k: int = TOP_K, doc_type: str | None = None) -> list[dict]:
    """
    Retrieve the most relevant documents for a query.

    Hybrid strategy:
    1. If the query contains ATT&CK IDs (T1234, G0001 …) or CVE IDs, those
       exact documents are fetched first and pinned to the top.
    2. A semantic vector search fills the remaining slots.
       - With an explicit doc_type: single filtered query against that type.
       - With an inferred type (from _infer_doc_type): single filtered query.
       - With no type signal: single unfiltered semantic query with post-hoc
         per-type caps (_PROPORTIONAL_CAPS) so the large CVE corpus (11k+
         docs) can't crowd out techniques (1.2k) or mitigations (44).
         One embedding call instead of one per bucket (~200-500ms saving).
    3. Duplicates and redundant chunks are removed.

    Args:
        query: Natural language question or ID-based lookup
        top_k: Total number of results to return
        doc_type: Optional filter — one of: technique, group, software, cve, mitigation, kev

    Returns:
        List of dicts with 'text', 'metadata', 'distance' keys
    """
    collection = get_collection()

    # ── Step 1: exact ID matches ─────────────────────────────────────────────
    exact_ids = _extract_exact_ids(query)
    exact_docs = _fetch_by_ids(collection, exact_ids)

    if doc_type:
        exact_docs = [d for d in exact_docs if d["metadata"].get("type") == doc_type]

    pinned_ids = {d["id"] for d in exact_docs}

    # ── Step 1b: infer type filter from query keywords if none set ────────────
    # Re-evaluated during Phase 2.5 cleanup: disabling type inference dropped
    # recall@5 from 82.8% → 75.9%. The proportional bucket system alone can't
    # prevent cross-type crowding for generic technique queries ("stealing
    # passwords", "persistence via scheduled tasks"). Keeping it enabled.
    effective_type = doc_type or _infer_doc_type(query)
    log.debug("doc_type=%s  inferred=%s  effective=%s", doc_type, _infer_doc_type(query), effective_type)

    # ── Step 2: semantic search ───────────────────────────────────────────────
    fetch_k = top_k * 3 + len(exact_docs)

    if effective_type:
        # Single-bucket filtered query
        semantic_docs = _semantic_search(
            collection, query, fetch_k,
            where_filter={"type": effective_type},
            pinned_ids=pinned_ids,
        )
    else:
        # Single unfiltered query + post-hoc type caps — embeds the query once
        # instead of once per bucket (~200-500ms saving per unfiltered request).
        # fetch_k is generous so all types have a fair chance to appear before
        # the caps are applied.
        raw_docs = _semantic_search(
            collection, query, fetch_k,
            where_filter=None,
            pinned_ids=pinned_ids,
        )
        # Apply per-type caps: keep up to _PROPORTIONAL_CAPS[type] results per
        # type (types not in the cap dict are kept without limit). Results are
        # already sorted by distance (ascending) from _semantic_search, so the
        # best-scoring docs for each type are retained.
        type_counts: dict[str, int] = {}
        semantic_docs = []
        for doc in raw_docs:
            dtype = doc["metadata"].get("type", "")
            cap = _PROPORTIONAL_CAPS.get(dtype)
            if cap is not None:
                if type_counts.get(dtype, 0) >= cap:
                    continue
                type_counts[dtype] = type_counts.get(dtype, 0) + 1
            semantic_docs.append(doc)

    # ── Step 3: merge — exact pins first, then semantic fill ─────────────────
    combined = exact_docs + semantic_docs
    return combined[:top_k]


def format_context(documents: list[dict]) -> str:
    """Format retrieved documents into a context string for the LLM.

    For chunked technique documents, the display name strips the "(chunk N/M)"
    suffix so the LLM sees a clean technique name in the source label.
    """
    context_parts = []
    for i, doc in enumerate(documents, 1):
        meta = doc["metadata"]
        source_label = meta.get("url", meta.get("source", "unknown"))
        # Use parent_id as the canonical ID for chunk docs so citations
        # reference the technique ID (T1059) rather than T1059__chunk_0.
        display_name = meta.get("name", "N/A")
        parent_id = meta.get("parent_id")
        if parent_id:
            # Strip the "(chunk N/M)" suffix added during ingestion
            display_name = display_name.rsplit(" (chunk ", 1)[0]
        context_parts.append(
            f"[Source {i}] ({meta.get('type', 'unknown')}) {display_name}\n"
            f"URL: {source_label}\n"
            f"{doc['text']}\n"
        )
    return "\n---\n".join(context_parts)


def build_prompt(query: str, context: str) -> str:
    """Build the RAG prompt for the LLM."""
    return f"""You are a cybersecurity study assistant. Answer the question using ONLY the reference material below.

Rules:
1. Every factual claim must be followed immediately by a citation in brackets, e.g. "Spearphishing is used for initial access [Source 1]." Do NOT write "[Source N]" as a placeholder — use the actual number of the source you are drawing from.
2. If the context does not contain enough information to answer, say: "The indexed data doesn't cover this topic. Try running /search with different terms." Do not answer from general knowledge.
3. Be concise and clear — the reader is learning.
4. At the end, suggest 1–2 related IDs or topics from the sources worth exploring next (e.g. "You might also look at T1078 — Valid Accounts").

Reference material:
{context}

Question: {query}

Answer:"""


# Module-level cache for the detected LLM backend. Set on first call to
# _detect_backend() and reused for the lifetime of the process — avoids an
# HTTP ping to Ollama on every /ask. Same pattern as _collection caching in
# embedder.py.
_backend_cache: str | None = None


def _detect_backend() -> str:
    """Detect which LLM backend to use based on available env vars.

    Result is cached per process — call _reset_backend_cache() in tests
    that need to exercise different backends.
    """
    global _backend_cache
    if _backend_cache is not None:
        return _backend_cache

    # Ollama is the default — check if it's running
    try:
        import requests
        resp = requests.get("http://localhost:11434/api/tags", timeout=2)
        if resp.status_code == 200:
            _backend_cache = "ollama"
            return _backend_cache
    except Exception:
        pass

    if os.environ.get("GEMINI_API_KEY"):
        _backend_cache = "gemini"
    elif os.environ.get("ANTHROPIC_API_KEY"):
        _backend_cache = "claude"
    elif os.environ.get("OPENAI_API_KEY"):
        _backend_cache = "openai"
    else:
        # Ollama not running but no API keys either — still default to ollama
        # so the error message tells them how to set it up
        _backend_cache = "ollama"

    return _backend_cache


def _reset_backend_cache() -> None:
    """Clear the cached backend detection result. For use in tests only."""
    global _backend_cache
    _backend_cache = None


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
                "model": CLAUDE_MODEL,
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


def _query_openai(prompt: str) -> str:
    """Query OpenAI API."""
    try:
        api_key = os.environ.get("OPENAI_API_KEY")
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
        display_name = meta.get("name", "Unknown")
        parent_id = meta.get("parent_id")
        if parent_id:
            display_name = display_name.rsplit(" (chunk ", 1)[0]
        output += f"{'='*60}\n"
        output += f"[{i}] {display_name} ({meta.get('type', '?')})\n"
        output += f"    Relevance: {1 - doc['distance']:.2%}\n"
        if meta.get("url"):
            output += f"    URL: {meta['url']}\n"
        output += f"\n{doc['text'][:500]}{'...' if len(doc['text']) > 500 else ''}\n\n"

    return output
