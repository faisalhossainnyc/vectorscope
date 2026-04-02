"""
Threat Intelligence RAG — CLI Interface

Usage:
    python main.py ingest                          # Download and index ATT&CK + CVE data
    python main.py ingest --rebuild                # Force full re-index (drop existing index first)
    python main.py chat                            # Start interactive REPL session
    python main.py search "query"                  # Search without LLM synthesis
    python main.py search "query" --type technique # Filter by type (technique/group/software/cve/mitigation)
    python main.py ask "query"                     # Full RAG with LLM answer
    python main.py ask "query" --type cve          # Ask with type filter
    python main.py fetch T1059                     # Fetch a single document by ID
    python main.py stats                           # Show index statistics
"""

import logging
import sys
import os
from logging.handlers import RotatingFileHandler

# Add project root to path
_ROOT = os.path.dirname(__file__)
sys.path.insert(0, _ROOT)

# ── Logging setup ────────────────────────────────────────────────────────────
# File handler: INFO and above, full detail, rotates at 1MB (keeps 3 backups)
_LOG_DIR = os.path.join(_ROOT, "logs")
os.makedirs(_LOG_DIR, exist_ok=True)
_file_handler = RotatingFileHandler(
    os.path.join(_LOG_DIR, "app.log"),
    maxBytes=1_000_000,
    backupCount=3,
)
_file_handler.setLevel(logging.DEBUG)
_file_handler.setFormatter(logging.Formatter(
    "%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
))

# Console handler: WARNING and above only — keeps terminal output clean
_console_handler = logging.StreamHandler()
_console_handler.setLevel(logging.WARNING)
_console_handler.setFormatter(logging.Formatter("%(levelname)s  %(message)s"))

logging.basicConfig(level=logging.DEBUG, handlers=[_file_handler, _console_handler])

# Third-party libraries that are chatty at INFO/WARNING level during normal
# operation. Set to ERROR so they only surface genuine failures in the console.
# Their output still goes to the log file via the root logger's file handler.
for _noisy_logger in ("huggingface_hub", "sentence_transformers", "httpx"):
    logging.getLogger(_noisy_logger).setLevel(logging.ERROR)

from src.query_engine import VALID_TYPES


def cmd_chat():
    """Start the interactive REPL session."""
    from src.repl import run
    run()


def cmd_ingest(rebuild: bool = False):
    """Run all ingestion scripts and build the index.

    Args:
        rebuild: If True, drop the existing index and re-index everything from
                 scratch. Required after chunking or embedding model changes.
                 If False (default), only new documents are added.
    """
    print("=" * 60)
    print("STEP 1: Ingesting MITRE ATT&CK data")
    print("=" * 60)
    from scripts.ingest_attack import main as ingest_attack
    if not ingest_attack():
        print("[!] ATT&CK ingest failed — index will be built without ATT&CK data.")

    print("\n" + "=" * 60)
    print("STEP 2: Ingesting CVE data from NVD")
    print("=" * 60)
    from scripts.ingest_cve import main as ingest_cve
    if not ingest_cve():
        print("[!] CVE ingest failed — index will be built without CVE data.")

    print("\n" + "=" * 60)
    print("STEP 3: Ingesting CISA KEV catalog")
    print("=" * 60)
    from scripts.ingest_kev import main as ingest_kev
    if not ingest_kev():
        print("[!] KEV ingest failed — index will be built without KEV data.")

    print("\n" + "=" * 60)
    if rebuild:
        print("STEP 4: Rebuilding vector index from scratch")
    else:
        print("STEP 4: Updating vector index (incremental)")
    print("=" * 60)
    if rebuild:
        from src.embedder import rebuild_index
        rebuild_index()
    else:
        from src.embedder import update_index
        update_index()

    print("\n[+] Ingestion complete! You can now run queries.")


def cmd_search(query: str, doc_type: str | None = None):
    """Search mode — retrieval without LLM."""
    from src.query_engine import search
    print(search(query, doc_type=doc_type))


def cmd_ask(query: str, doc_type: str | None = None):
    """RAG mode — retrieval + LLM synthesis."""
    from src.query_engine import query_with_llm

    print(f"Querying: {query}\n")
    result = query_with_llm(query, doc_type=doc_type)

    print(result["answer"])
    print("\n" + "-" * 40)
    print("Sources:")
    for src in result["sources"]:
        print(f"  - [{src['type']}] {src['name']}: {src.get('url', 'N/A')}")


def cmd_stats():
    """Show index statistics."""
    from src.embedder import get_collection

    collection = get_collection()
    total = collection.count()

    # Count per type using targeted where-filter queries — avoids loading all
    # document metadata into memory, which becomes expensive as the index grows.
    print(f"Index: {total:,} total documents\n")
    for dtype in sorted(VALID_TYPES):
        n = collection.count(where={"type": dtype})
        if n > 0:
            print(f"  {dtype:12s} {n:>6,}")


def _parse_args(argv: list[str]) -> tuple[list[str], str | None]:
    """Split positional args from an optional --type flag."""
    doc_type = None
    positional = []
    i = 0
    while i < len(argv):
        if argv[i] == "--type" and i + 1 < len(argv):
            doc_type = argv[i + 1]
            if doc_type not in VALID_TYPES:
                print(f"[!] Unknown type '{doc_type}'. Valid types: {', '.join(sorted(VALID_TYPES))}")
                sys.exit(1)
            i += 2
        else:
            positional.append(argv[i])
            i += 1
    return positional, doc_type


def cmd_fetch(doc_id: str):
    """Fetch and display a single document by exact ID."""
    from src.query_engine import fetch_doc
    doc = fetch_doc(doc_id)
    if not doc:
        print(f"[!] No document found with ID: {doc_id}")
        sys.exit(1)
    meta = doc["metadata"]
    print(f"ID:   {doc['id']}")
    print(f"Type: {meta.get('type', '?')}")
    print(f"Name: {meta.get('name', '?')}")
    if meta.get("url"):
        print(f"URL:  {meta['url']}")
    print()
    print(doc["text"])


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    command = sys.argv[1].lower()
    rest, doc_type = _parse_args(sys.argv[2:])

    if command == "ingest":
        rebuild = "--rebuild" in sys.argv[2:]
        cmd_ingest(rebuild=rebuild)
    elif command == "chat":
        cmd_chat()
    elif command == "search":
        if not rest:
            print("Usage: python main.py search \"your query here\"")
            sys.exit(1)
        cmd_search(" ".join(rest), doc_type=doc_type)
    elif command == "ask":
        if not rest:
            print("Usage: python main.py ask \"your query here\"")
            sys.exit(1)
        cmd_ask(" ".join(rest), doc_type=doc_type)
    elif command == "fetch":
        if not rest:
            print("Usage: python main.py fetch <ID>  (e.g. T1059, G0016, CVE-2021-44228)")
            sys.exit(1)
        cmd_fetch(rest[0])
    elif command == "stats":
        cmd_stats()
    else:
        print(f"Unknown command: {command}")
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
