# Project Roadmap — Threat Intelligence RAG
_Last updated: 2026-04-03 (Alpha 1.0 — Phase 3 complete)_

## Vision
A personal threat intelligence study tool — and portfolio project — that lets you query MITRE ATT&CK, CVE data, and related sources in natural language, powered by a hybrid RAG pipeline. Accessible through three interfaces (CLI, web UI, MCP server) built on a shared core, so any backend improvement benefits all three simultaneously. The goal is a tool that genuinely works well for learning, and a codebase that demonstrates real engineering judgment to anyone reading it.

---

## Architecture Direction

As of 2026-04-03, the project is pivoting from a single-frontend model (CLI → API → React) to a **multi-frontend architecture**. Three interfaces — CLI/REPL, FastAPI/React, and an MCP server — will share a common service layer and core library. This eliminates duplicate logic and means backend improvements (new data sources, better retrieval, config changes) propagate to all interfaces automatically.

```
┌─────────┐  ┌──────────┐  ┌─────────────┐  ┌────────────┐
│  CLI /  │  │ FastAPI / │  │ MCP Server  │  │  Future    │
│  REPL   │  │ React UI │  │ (tools)     │  │ interfaces │
└────┬────┘  └─────┬────┘  └──────┬──────┘  └─────┬──────┘
     │             │              │                │
     │    ┌────────┴──────┐      │                │
     │    │  LLM Layer    │      │                │
     │    │  (optional)   │      │                │
     │    └────────┬──────┘      │                │
     │             │              │                │
     └──────┬──────┴──────┬──────┘────────────────┘
            │             │
     ┌──────┴─────────────┴──────┐
     │   ThreatIntelService      │
     │   (service layer)         │
     └───────────┬───────────────┘
                 │
     ┌───────────┴───────────────┐
     │   Core Library            │
     │   retrieval, embedding,   │
     │   ingestion, vectorstore  │
     └───────────────────────────┘
```

**Key design decision:** The LLM synthesis layer lives *above* the service layer, not inside it. Frontends that need LLM answers (CLI, API) compose service + LLM. Frontends where the calling client *is* an LLM (MCP server) use the service layer directly and let the client do its own reasoning. This avoids double-LLM calls and produces better answers in MCP contexts because the client LLM has full conversation history.

---

## Release Milestones

- **Alpha 1.0** ✅ — Phases 0–3 complete. Pipeline works end-to-end. API layer exposes all functionality over HTTP. Requires technical setup; CLI/API usage only. No frontend.
- **Alpha 2.0** — Phases 4–7 complete. Service layer extracted, MCP server operational. The RAG pipeline is usable from any MCP client (Claude Desktop, Cowork, Claude Code). Architecture is clean enough that adding new interfaces is trivial.
- **Beta 1.0** — Phases 8–9 complete. React frontend, portfolio polish, public GitHub release. A non-technical person can open the browser and use it. All three interfaces documented and demo-ready.

---

## Current Phase

**Phase 4 — Core Types & Abstractions** 🔜

_Phase 3 complete. Alpha 1.0 milestone reached. Beginning the service layer extraction — this phase establishes the foundation that Phases 5 and 6 build on._

- [ ] Create `src/core/models.py` — dataclasses for `Document`, `SearchResult`, `RAGResponse`, `IndexStats`, `IngestReport`
- [ ] Create `src/core/config.py` — single `Config` dataclass that replaces all hardcoded constants (embedding model, top-K, chunk size, type caps, type signals, LLM model names, data directory, log settings)
- [ ] Config loads from environment variables with sensible defaults — no more values buried in function definitions
- [ ] All existing constants in `query_engine.py` and `embedder.py` migrate to `Config`
- [ ] Create `src/core/vectorstore.py` — `VectorStore` protocol (Python protocol class, not ABC) with methods: `query()`, `get_by_ids()`, `add()`, `count()`, `delete_collection()`, `collection_metadata()`
- [ ] Implement `ChromaDBStore(VectorStore)` wrapping current `embedder.py` logic
- [ ] All ChromaDB API calls consolidated behind this interface — no `collection.get()` or `collection.query()` outside the implementation
- [ ] Module-level collection cache moves inside `ChromaDBStore` as instance state
- [ ] Create `src/core/ingestion/base.py` — `IngestSource` protocol with `name`, `fetch()`, `parse()` methods
- [ ] Refactor `scripts/ingest_attack.py` → `src/core/ingestion/attack.py` implementing `IngestSource`
- [ ] Refactor `scripts/ingest_cve.py` → `src/core/ingestion/cve.py` implementing `IngestSource`
- [ ] Refactor `scripts/ingest_kev.py` → `src/core/ingestion/kev.py` implementing `IngestSource`
- [ ] Create `src/core/ingestion/registry.py` — auto-discovers sources, runs them in sequence, reports results
- [ ] Adding a new data source = one file implementing `IngestSource`, registered automatically

**Exit condition:** `src/core/` exists with `models.py`, `config.py`, `vectorstore.py`, and `ingestion/`. All new code has tests. Existing functionality unchanged — old modules still work, they just import from `core` where possible.

---

## Completed Phases

### ✅ Phase 3 — Python API Layer (FastAPI)

_Closed 2026-04-03. FastAPI app with four endpoints: `/search`, `/ask` (with SSE streaming for Ollama), `/fetch/{doc_id}`, `/stats`. 20 API tests. httpx async migration for non-blocking SSE. OpenAPI docs at `/docs`. Alpha 1.0 milestone reached._

### ✅ Phase 2.5 — Cleanup & Stabilization

_Closed 2026-04-02. Removed `TECHNIQUE_SYNONYMS` (6 entries — asymmetric model handles them natively). Refactored proportional retrieval to single query + post-hoc type caps (~200-500ms saving per unfiltered request). Cached `_detect_backend()` per process. Kept `_infer_doc_type()` active — disabling it dropped recall@5 from 82.8% → 75.9%. Docs updated to reflect current reality. All code review findings resolved._

### ✅ Phase 2 — Data Quality, New Sources & Interactive CLI

_Closed 2026-04-02. recall@1: 41.4% → 69.0% (+27.6pp). recall@5: 65.5% → 82.8%._

Key wins: CISA KEV ingestion, overlapping chunking, hybrid exact-ID pinning, proportional multi-bucket retrieval (prevents CVE flooding), embedding model swap to `BAAI/bge-small-en-v1.5` (asymmetric retrieval). Root cause of original eval failures was symmetric similarity model mismatch.

### ✅ Phase 1 — Retrieval Evaluation
29-query eval dataset, recall@k harness, `make eval` target. Baseline: recall@1 41.4%, recall@3/5 65.5%.

### ✅ Phase 0 — Core Pipeline
Full ingest → embed → retrieve → synthesize pipeline. Hybrid retrieval, four LLM backends, ChromaDB, file-based logging, unit tests, architecture docs.

---

## Upcoming Phases

### Phase 5 — Retrieval & LLM Extraction

_Carves up the monolith. Depends on the types and abstractions from Phase 4 being in place._

- [ ] Move retrieval logic from `src/query_engine.py` → `src/core/retrieval.py`
- [ ] `retrieve()` accepts `Config` + `VectorStore`, returns `list[SearchResult]` (not formatted strings)
- [ ] Remove the `search()` function that returns formatted strings — callers format their own output
- [ ] Exact ID extraction, type inference, proportional caps all stay but operate on typed data
- [ ] Deduplication logic cleaned up and unit-testable in isolation
- [ ] Create `src/llm/backends.py` — `LLMBackend` protocol with `generate(prompt) → str` and `stream(prompt) → Iterator[str]`
- [ ] Implement `OllamaBackend`, `GeminiBackend`, `ClaudeBackend`, `OpenAIBackend`
- [ ] Create `src/llm/synthesizer.py` — takes `query` + `list[SearchResult]` + `LLMBackend` → `RAGResponse`
- [ ] Create `src/llm/prompts.py` — prompt templates as functions, not hardcoded f-strings
- [ ] Backend auto-detection moves to a factory function in `backends.py`

**Exit condition:** All retrieval and LLM logic lives in `src/core/retrieval.py` and `src/llm/`. `query_engine.py` is either empty or deleted. Tests cover the new modules.

---

### Phase 6 — Service Layer & Rewire

_The payoff phase. Creates `ThreatIntelService`, rewires all frontends, deletes the old files. After this, the architecture diagram at the top of this roadmap is reality, not aspiration._

- [ ] Create `src/core/service.py` — `ThreatIntelService` class
- [ ] Constructor takes `Config` (uses defaults if not provided)
- [ ] Methods: `search(query, top_k?, doc_type?) → list[SearchResult]`
- [ ] Methods: `fetch(doc_id) → Document | None`
- [ ] Methods: `ingest(rebuild?) → IngestReport`
- [ ] Methods: `stats() → IndexStats`
- [ ] No LLM dependency — pure retrieval and data operations
- [ ] Service is the single entry point for all frontends
- [ ] Rewrite `main.py` (CLI) to instantiate `ThreatIntelService` + optional `Synthesizer`, dispatch commands
- [ ] Rewrite `src/repl.py` to use `ThreatIntelService` + `Synthesizer` instead of raw `query_engine` imports
- [ ] Rewrite `src/api.py` to use `ThreatIntelService` + `Synthesizer` instead of raw `query_engine` imports
- [ ] Delete `src/query_engine.py` (all logic migrated to `core/` and `llm/`)
- [ ] Delete `src/embedder.py` (logic migrated to `core/vectorstore.py` and `core/ingestion/`)
- [ ] Update all imports across tests
- [ ] `make eval` passes — recall scores unchanged (this is a refactor, not a behavior change)
- [ ] All existing unit tests pass (updated for new import paths)
- [ ] `make serve` works — API returns identical responses
- [ ] CLI commands (`search`, `ask`, `fetch`, `stats`, `ingest`) produce identical output
- [ ] REPL session works end-to-end

**Exit condition:** All three existing interfaces (CLI, REPL, API) work identically to before, but call through `ThreatIntelService`. No business logic outside `src/core/` and `src/llm/`. Adding a new frontend means importing the service and writing a thin shell. `src/query_engine.py` and `src/embedder.py` no longer exist.

**Target directory structure after Phase 6:**
```
src/
├── core/
│   ├── __init__.py
│   ├── config.py              # Config dataclass
│   ├── models.py              # Document, SearchResult, RAGResponse, etc.
│   ├── service.py             # ThreatIntelService
│   ├── retrieval.py           # Hybrid retrieval logic
│   ├── vectorstore.py         # VectorStore protocol + ChromaDBStore
│   └── ingestion/
│       ├── __init__.py
│       ├── base.py            # IngestSource protocol
│       ├── registry.py        # Source discovery + orchestration
│       ├── attack.py          # MITRE ATT&CK source
│       ├── cve.py             # NVD CVE source
│       └── kev.py             # CISA KEV source
│
├── llm/
│   ├── __init__.py
│   ├── backends.py            # LLMBackend protocol + 4 implementations
│   ├── synthesizer.py         # query + docs + backend → RAGResponse
│   └── prompts.py             # Prompt templates
│
├── cli.py                     # CLI dispatcher (was main.py)
├── repl.py                    # Interactive REPL
└── api.py                     # FastAPI endpoints
```

---

### Phase 7 — MCP Server

_Quick win after the hard refactoring. The service layer does the heavy lifting; this phase is just wiring up the MCP transport. Should be the shortest phase in the project._

- [ ] Add `mcp` (Anthropic MCP Python SDK) to `requirements.txt`
- [ ] Create `src/mcp_server.py` — MCP server using stdio transport
- [ ] Implement tool: `search_threats(query, doc_type?, top_k?)` → calls `service.search()`, returns structured results with document metadata, relevance info, and source URLs
- [ ] Implement tool: `get_document(doc_id)` → calls `service.fetch()`, returns full document text + metadata
- [ ] Implement tool: `list_data_sources()` → calls `service.stats()`, returns per-type document counts, last-updated timestamps, and source descriptions
- [ ] Implement tool: `ingest_feeds(rebuild?)` → calls `service.ingest()`, returns per-source success/failure/count report
- [ ] Tool descriptions written for LLM consumption — clear parameter docs, example queries, explicit "what this returns" sections so the calling LLM knows how to present results
- [ ] Add `make mcp` target to Makefile
- [ ] Write `tests/test_mcp.py` — unit tests for tool handlers (mock the service layer)
- [ ] Manual integration test: configure in Claude Desktop, run sample queries, verify structured results
- [ ] Add MCP configuration example to README (`claude_desktop_config.json` snippet)

**Exit condition:** `make mcp` starts the MCP server. Claude Desktop (or any MCP client) can search threats, fetch documents, and check index stats through natural conversation. No LLM synthesis in the MCP path — the client LLM handles that.

---

### Phase 8 — React + TypeScript Frontend

_Comes after the service layer is proven by two consumers (CLI + MCP). The API is stable and the data contracts are battle-tested._

- [ ] Scaffold with Vite (`npm create vite@latest frontend -- --template react-ts`)
- [ ] Query interface: search bar, type filter, results list with relevance scores
- [ ] Ask interface: question input, streaming or polled LLM answer, source citations
- [ ] Document detail panel: click a result to expand full text + metadata
- [ ] Dark mode (fits the security tool aesthetic)
- [ ] `make dev` target that runs both the FastAPI backend and Vite dev server

**Exit condition:** A non-technical person can open the browser, type a question, and get a sourced answer. No CLI knowledge required.

---

### Phase 9 — Portfolio Polish

_The final push that turns a working project into something memorable. Now covers three interfaces._

- [ ] Integration tests: seeded ChromaDB fixture; assert end-to-end retrieval and filtering
- [ ] Demo GIF or short video in README showing a real query and answer (web UI + MCP side by side)
- [ ] Example queries section in README with real, pre-run answers shown
- [ ] Deployment notes: Docker Compose setup (API + frontend + MCP server), or one-click Railway/Render config
- [ ] Final README pass: ensure setup instructions work from a clean environment for all three interfaces
- [ ] Architecture diagram in README showing the multi-frontend design (the one from this roadmap, polished)

**Exit condition:** Someone can land on the GitHub repo, understand what it does in 30 seconds, run it in under 5 minutes, and see evidence it produces good answers across all three interfaces.

---

## Deferred / Future

| Idea | Why deferred |
|---|---|
| Incremental CVE updates | NVD date-windowed fetch using `get_last_updated()` — useful but not blocking anything. Easier to implement after ingestion registry (Phase 4). |
| `/report` failure analysis UI | Raw JSON collection happens in Phase 2; aggregation and visualization belong in Phase 9 polish. |
| Reranker (cross-encoder) | Re-evaluate after Phase 6 — if recall scores hold without workarounds, not needed yet. |
| Sigma / YARA rule ingestion | Different schema, significant effort — but the ingestion registry (Phase 4) makes adding sources much easier. Revisit after Phase 7. |
| PDF threat report ingestion | Chunking + OCR + cleaning is a separate pipeline problem — Phase 10+. |
| Multi-user / cloud deployment | Overkill for a personal study tool; revisit if this becomes a product. |
| Vector store swap (Qdrant/Weaviate) | ChromaDB is right for this scale. Phase 4 creates the `VectorStore` interface, so the swap becomes trivial if needed later. |
| Shodan.io integration | Live search, not ingestible — requires paid API key. Could be an MCP tool that calls Shodan directly. Revisit after Phase 7. |
| LLM fine-tuning | Not warranted until retrieval quality is maximized. |
| Clickable links in terminal output | Solve in Phase 8 React frontend instead of fragile terminal escape codes. |
| LLM response streaming (CLI) | CLI streaming is nice-to-have but the real payoff is the SSE endpoint in Phase 3. Backport to CLI if desired after Phase 8. |
| MLX backend for Apple Silicon | MLX-based inference is ~20-40% faster than Ollama on M-series Macs. Phase 5 creates the `LLMBackend` protocol, making this a drop-in addition. Revisit after Phase 9. |
| Performance benchmark tests | Automated timing assertions on `retrieve()`. Phase 6 stabilizes the interface; add benchmarks in Phase 9 polish. |
| Single-token query improvement | Bare keywords ("PowerShell", "Log4j") return poor results. Confirmed low priority. Candidate for Phase 9 eval dataset expansion. |
| SSE streaming for all LLM backends | Stream Gemini/Claude/OpenAI responses token-by-token. Deferred because API backends respond fast enough. Revisit in Phase 9. |
| MCP resource endpoints | Expose documents as MCP resources (not just tools) for clients that support resource browsing. Revisit after Phase 7 proves the tool-based approach works. |
| MCP prompt templates | Pre-built MCP prompts (e.g., "threat briefing for CVE-X", "ATT&CK technique deep dive") that clients can offer as slash commands. Nice-to-have after Phase 7. |
