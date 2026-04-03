# Architecture

## Overview

A four-layer pipeline: ingest → embed → retrieve → synthesize.

Each layer is independent. You can re-ingest without rebuilding the index, rebuild the index without re-downloading data, and query without an LLM (retrieval-only mode). This separation keeps iteration fast and external API calls cheap.

```
scripts/ingest_*.py   →   data/*.json   →   src/embedder.py   →   ChromaDB
                                                                        ↓
                                                             src/query_engine.py
                                                              ↓              ↓
                                                     main.py (CLI)    src/api.py (FastAPI)
                                                     src/repl.py
```

---

## Layer by layer

### Ingestion (`scripts/`)

Downloads raw data from external sources and writes flat JSON files to `data/`. Nothing else — no embeddings, no DB writes.

- `ingest_attack.py` — fetches the MITRE ATT&CK STIX bundle from the official GitHub mirror and extracts techniques, groups, software, and mitigations into a normalized document format.
- `ingest_cve.py` — pulls CVEs from the NVD REST API (paginated, with rate limiting). Configurable lookback window and page limit.
- `ingest_kev.py` — fetches the CISA Known Exploited Vulnerabilities catalog (~1,500 entries). Single API call, no pagination. Includes well-known aliases (Log4Shell, EternalBlue, ProxyLogon) embedded in document text for better retrieval.

Each document has a consistent shape: `{id, type, name, text, metadata}`. The `text` field is a human-readable string built for embedding — not raw JSON.

**Why flat JSON as an intermediate?** Re-running embeddings is slow. Caching the parsed documents means you can tweak the embedding pipeline or swap vector stores without hitting external APIs again.

### Embedding (`src/embedder.py`)

Reads the JSON files and writes them into ChromaDB using `BAAI/bge-small-en-v1.5` via sentence-transformers.

- Skips documents already in the collection (idempotent by ID).
- Batches writes to stay within ChromaDB's per-call limits.
- Caches the client, embedding function, and collection at module level — the model loads once per process, not per query.
- Stamps a `last_updated` timestamp on the collection metadata for freshness tracking.

**Why `BAAI/bge-small-en-v1.5`?** This project requires *asymmetric* retrieval — short, informal queries ("backdoor that survives reboots") need to match long, formal documents (full ATT&CK technique entries). `bge-small-en-v1.5` is trained on query→document pairs and scores ~51.7 NDCG@10 on the BEIR benchmark, compared to ~41.9 for the symmetric `all-MiniLM-L6-v2` it replaced. Same 384 dimensions, same SentenceTransformers API, no GPU required.

**Why ChromaDB?** Persistent, zero-config, no server process needed. The whole index lives in `data/chromadb/` and travels with the project. For a study tool running locally, this is the right tradeoff. If this ever needs to serve multiple users or scale to millions of documents, the swap to Qdrant or Weaviate is straightforward — the interface is the same.

### Retrieval (`src/query_engine.py`)

Hybrid retrieval: exact ID match + semantic vector search.

1. If the query contains ATT&CK IDs (T1059, G0016, M1036) or CVE IDs (CVE-2021-44228), those documents are fetched by exact ID and pinned to the top of results.
2. A semantic query fills the remaining slots. With an explicit `--type` filter, a single filtered query runs. Without a type filter, a single unfiltered query runs and per-type caps (`_PROPORTIONAL_CAPS`) are applied post-hoc — this prevents the large CVE corpus (11k+ docs) from crowding out ATT&CK techniques (~1.2k) and mitigations (44) on open queries, while only embedding the query once.
3. Soft type inference (`_infer_doc_type`) fires when no explicit type is set. It detects high-precision signals like "mitigat" or "living off the land" and applies an automatic type filter. Re-evaluated during Phase 2.5: disabling it dropped recall@5 from 82.8% → 75.9%, so it stays.
4. Duplicates and redundant chunks are removed.

This matters because a query like "explain T1059" should always surface that exact technique — pure vector search would probably find it, but isn't guaranteed to rank it first.

The `doc_type` filter passes a ChromaDB `where` clause to restrict results to a single document type (technique, group, software, cve, mitigation, kev).

LLM synthesis is handled by `query_with_llm()`. The backend is detected automatically from environment in priority order: Ollama (local) → Gemini → Claude → OpenAI. Result is cached per process — no repeated HTTP ping to Ollama. The prompt instructs the LLM to answer only from the provided context and cite sources by index number.

### API (`src/api.py`)

FastAPI layer exposing the retrieval and synthesis pipeline over HTTP. Four endpoints mirror the CLI commands:

- `GET /search?q=...&type=...` — retrieval results as JSON
- `POST /ask` — LLM-synthesized answer with sources; supports SSE streaming for the Ollama backend via `Accept: text/event-stream`
- `GET /fetch/{doc_id}` — single document by exact ID
- `GET /stats` — index statistics breakdown by document type

SSE streaming uses `httpx.AsyncClient` so the event loop is never blocked — multiple clients can stream concurrently. Non-Ollama backends return plain JSON (they respond fast enough that streaming adds no value).

OpenAPI schema is auto-generated at `/docs`.

### CLI (`main.py`) and REPL (`src/repl.py`)

Thin dispatchers — no business logic lives here. `main.py` routes commands to the appropriate functions in `src/` and configures logging for the whole process. `src/repl.py` provides an interactive session with persistent type filtering and failure report generation.

Commands: `ingest`, `chat`, `search`, `ask`, `fetch`, `stats`.

### Evaluation (`scripts/eval.py`, `scripts/eval_dataset.py`)

Offline retrieval quality harness — no LLM involved, runs against the live ChromaDB index.

- `eval_dataset.py` — 29 fixed queries with known expected document IDs, across 7 categories (exact ID, semantic technique, threat group, software, CVE, mitigation, adversarial phrasing).
- `eval.py` — scores the retrieval pipeline with recall@k (k=1, 3, 5). Prints a summary table, writes a timestamped JSON to `docs/`, and exits non-zero if recall@1 < 50% (useful as a CI gate).

Run with `make eval`. Baseline scores are in `docs/eval_baseline.md`.

---

## Key decisions

| Decision | Rationale |
|---|---|
| Flat JSON between ingest and embed | Decouples slow external API calls from fast local operations |
| Module-level collection cache | Model loads once per process — not once per query |
| Hybrid retrieval (exact + semantic) | Guarantees exact ID lookups while still handling natural language |
| `logging` in `src/`, `print()` in `main.py` | Library code shouldn't own stdout; CLI output is intentional |
| `httpx.AsyncClient` for SSE streaming | Non-blocking I/O in async endpoints — `requests` blocks the event loop |
| API mirrors CLI, doesn't replace it | Both are thin frontends over the same retrieval functions |

---

## Adding a new data source

1. Write a new ingestion script in `scripts/` that produces documents in the standard `{id, type, name, text, metadata}` format and saves them to `data/<source>_documents.json`.
2. Add the filename to the `rebuild_index()` loop in `src/embedder.py`.
3. Add a new `type` value string — the rest of the pipeline (filtering, retrieval, display) picks it up automatically.

## Current state (Phase 3 — API layer complete)

Phases 0–3 are complete. Current configuration:

- Embedding model: `BAAI/bge-small-en-v1.5` (asymmetric retrieval, 384 dims)
- Retrieval: hybrid — exact ID pin + single-query semantic with post-hoc type caps
- Type inference: active (keyword signals for mitigation/technique/kev queries)
- Chunking: 1200-char overlapping chunks with 200-char overlap; `parent_id` metadata for dedup
- Index: MITRE ATT&CK Enterprise + NVD CVEs (10,000) + CISA KEV (~1,500)
- Eval: recall@1 69.0%, recall@3 79.3%, recall@5 82.8% (29-query dataset)
- API: FastAPI with four endpoints (`/search`, `/ask`, `/fetch/{id}`, `/stats`), SSE streaming for Ollama
- Two frontends: CLI + HTTP API (both call the same retrieval/synthesis functions)

**Next: Phases 4–6 — Service Layer Extraction**

The big refactor, split across three phases: core types and abstractions (Phase 4), retrieval and LLM extraction (Phase 5), service layer assembly and frontend rewire (Phase 6). The end state is a `ThreatIntelService` that all frontends call through, with LLM backends in their own module and a `VectorStore` protocol decoupling from ChromaDB. This is what makes the planned multi-frontend architecture (CLI, API, MCP server) sustainable. See [ROADMAP.md](ROADMAP.md) for the full plan.
