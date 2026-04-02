"""
Interactive REPL for the Threat Intelligence RAG pipeline.

Keeps ChromaDB and the embedding model loaded in memory across queries,
so each command is fast after the initial startup.

Commands
--------
  /search <query>       Retrieval only — ranked results, no LLM
  /ask <query>          Full RAG answer with sources (default for plain text)
  /fetch <id>           Look up a document by exact ID (e.g. T1059, G0016)
  /type <value>         Set a persistent type filter for this session
  /clear                Clear the active type filter
  /report [note]        Save the last result as a failure report (dev tool)
  /help                 Show this help text
  /quit  (or /exit)     Exit the session

Any input that doesn't start with / is treated as /ask.
"""

import json
import logging
import os
from datetime import datetime, timezone

from src.query_engine import VALID_TYPES

log = logging.getLogger(__name__)

HELP_TEXT = f"""
Commands:
  /search <query>    — Retrieval only (no LLM)
  /ask <query>       — Full RAG answer with sources  [default for plain text]
  /fetch <id>        — Look up a document by exact ID (T1059, G0016, CVE-…)
  /type <value>      — Set a persistent type filter  ({'/'.join(sorted(VALID_TYPES))})
  /clear             — Clear the active type filter
  /report [note]     — Save last result as a failure report  (dev tool)
  /help              — Show this help
  /quit              — Exit
""".strip()

# Directory where failure reports are written (relative to project root)
_REPORTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "reports")


# ── Formatting helpers ────────────────────────────────────────────────────────

def _divider(char: str = "─", width: int = 60) -> str:
    return char * width


def _print_search_results(documents: list[dict]) -> None:
    if not documents:
        print("No results found.")
        return
    print(f"\nFound {len(documents)} result(s)\n")
    for i, doc in enumerate(documents, 1):
        meta = doc["metadata"]
        print(_divider())
        print(f"[{i}] {meta.get('name', 'Unknown')}  ({meta.get('type', '?')})")
        relevance = 1 - doc["distance"]
        print(f"    Relevance: {relevance:.1%}   ID: {doc['id']}")
        if meta.get("url"):
            print(f"    URL: {meta['url']}")
        snippet = doc["text"][:500]
        if len(doc["text"]) > 500:
            snippet += "…"
        print(f"\n{snippet}\n")
    print(_divider())


def _print_ask_result(result: dict) -> None:
    print()
    print(result["answer"])
    print()
    print(_divider("─", 40))
    print("Sources:")
    for src in result["sources"]:
        url = src.get("url") or "N/A"
        print(f"  [{src['type']}] {src['name']}  {url}")
    print()


def _print_fetch_result(doc: dict) -> None:
    meta = doc["metadata"]
    print()
    print(f"ID:   {doc['id']}")
    print(f"Type: {meta.get('type', '?')}")
    print(f"Name: {meta.get('name', '?')}")
    if meta.get("url"):
        print(f"URL:  {meta['url']}")
    print()
    print(doc["text"])
    print()


# ── Command handlers ──────────────────────────────────────────────────────────

def _handle_search(args: str, doc_type: str | None) -> dict | None:
    """Run retrieval and print results. Returns a last_result record, or None on bad input."""
    if not args:
        print("[!] Usage: /search <query>")
        return None
    from src.query_engine import retrieve
    documents = retrieve(args, doc_type=doc_type)
    _print_search_results(documents)
    return {
        "command": "search",
        "query": args,
        "doc_type": doc_type,
        "sources": [
            {
                "id": d["id"],
                "name": d["metadata"].get("name"),
                "type": d["metadata"].get("type"),
                "distance": d["distance"],
            }
            for d in documents
        ],
        "answer": None,
    }


def _handle_ask(args: str, doc_type: str | None) -> dict | None:
    """Run full RAG and print the answer. Returns a last_result record, or None on bad input."""
    if not args:
        print("[!] Usage: /ask <query>  (or just type your question)")
        return None
    from src.query_engine import query_with_llm
    print("Thinking…")
    result = query_with_llm(args, doc_type=doc_type)
    _print_ask_result(result)
    return {
        "command": "ask",
        "query": args,
        "doc_type": doc_type,
        "sources": result["sources"],
        "answer": result["answer"],
    }


def _handle_fetch(args: str) -> None:
    if not args:
        print("[!] Usage: /fetch <id>  (e.g. T1059, G0016, CVE-2021-44228)")
        return
    from src.query_engine import fetch_doc
    doc_id = args.strip().upper()
    doc = fetch_doc(doc_id)
    if not doc:
        print(f"[!] No document found with ID: {doc_id}")
        return
    _print_fetch_result(doc)


def _handle_type(args: str, current_type: str | None) -> str | None:
    """Set the session type filter. Returns the new value."""
    value = args.strip().lower()
    if not value:
        print("[!] Usage: /type <value>")
        print(f"    Valid types: {', '.join(sorted(VALID_TYPES))}")
        return current_type
    if value not in VALID_TYPES:
        print(f"[!] Unknown type '{value}'. Valid types: {', '.join(sorted(VALID_TYPES))}")
        return current_type
    print(f"[+] Type filter set to: {value}")
    return value


def _handle_report(note: str, last_result: dict | None, reports_dir: str = _REPORTS_DIR) -> None:
    """
    Save the last query result as a failure report.

    Each report is a JSON object appended as a new file under reports_dir:
        data/reports/report_<timestamp>.json

    Fields saved:
        timestamp   — UTC ISO-8601
        command     — "ask" or "search"
        query       — the query string
        doc_type    — active type filter at query time (or null)
        note        — optional user-supplied annotation
        sources     — list of retrieved docs (id, name, type, distance)
        answer      — LLM answer text for /ask results (null for /search)
    """
    if last_result is None:
        print("[!] No result to report. Run a query first (/ask or /search).")
        return

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "command": last_result.get("command"),
        "query": last_result.get("query"),
        "doc_type": last_result.get("doc_type"),
        "note": note.strip() if note.strip() else None,
        "sources": last_result.get("sources", []),
        "answer": last_result.get("answer"),
    }

    os.makedirs(reports_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = os.path.join(reports_dir, f"report_{ts}.json")
    with open(path, "w") as f:
        json.dump(record, f, indent=2)

    rel = os.path.relpath(path, os.path.join(os.path.dirname(__file__), ".."))
    print(f"[+] Report saved → {rel}")
    log.info("Failure report written: %s", path)


# ── REPL entry point ──────────────────────────────────────────────────────────

def run() -> None:
    """Start the interactive REPL session."""
    # Force-load ChromaDB and the embedding model once at startup so the first
    # real query doesn't pay the cold-start penalty.
    print("Loading index…", end="", flush=True)
    try:
        from src.embedder import get_collection
        collection = get_collection()
        count = collection.count()
        print(f"\r[+] Index ready — {count:,} documents indexed.          ")
    except Exception as e:
        print(f"\r[!] Could not load index: {e}")
        print("    Run 'python main.py ingest' first.")
        return

    doc_type: str | None = None
    last_result: dict | None = None  # tracks the most recent /ask or /search result

    print("\nThreat Intelligence RAG  |  type /help for commands\n")

    while True:
        # Build the prompt prefix to show active filter
        filter_label = f" [{doc_type}]" if doc_type else ""
        try:
            raw = input(f"rag{filter_label}> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            break

        if not raw:
            continue

        # ── Parse command vs plain-text query ─────────────────────────────────
        if raw.startswith("/"):
            parts = raw.split(None, 1)
            cmd = parts[0].lower()
            args = parts[1] if len(parts) > 1 else ""
        else:
            # Plain text → treat as /ask
            cmd = "/ask"
            args = raw

        # ── Dispatch ──────────────────────────────────────────────────────────
        if cmd in ("/quit", "/exit", "/q"):
            print("Bye.")
            break

        elif cmd == "/help":
            print(f"\n{HELP_TEXT}\n")
            if doc_type:
                print(f"Active filter: type={doc_type}\n")

        elif cmd == "/search":
            result = _handle_search(args, doc_type)
            if result is not None:
                last_result = result

        elif cmd == "/ask":
            result = _handle_ask(args, doc_type)
            if result is not None:
                last_result = result

        elif cmd == "/fetch":
            _handle_fetch(args)

        elif cmd == "/type":
            doc_type = _handle_type(args, doc_type)

        elif cmd == "/clear":
            doc_type = None
            print("[+] Type filter cleared.")

        elif cmd == "/report":
            _handle_report(args, last_result)

        else:
            print(f"[!] Unknown command: {cmd}  (type /help for a list)")
