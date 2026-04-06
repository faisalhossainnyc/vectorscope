"""
Embedding pipeline: loads ingested documents and indexes them into ChromaDB.

Uses sentence-transformers for local embeddings (no API key needed).
Model: BAAI/bge-small-en-v1.5 (asymmetric retrieval, 384 dimensions)
"""

import json
import logging
import os
import time
import chromadb
from chromadb.utils import embedding_functions


log = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
CHROMA_DIR = os.path.join(DATA_DIR, "chromadb")
COLLECTION_NAME = "threat_intel"

# Retrieval-specialized model trained on asymmetric query→document tasks.
# Replaces all-MiniLM-L6-v2 (symmetric STS model, wrong for RAG retrieval).
# Same 384 dims and SentenceTransformers API — drop-in replacement.
# BEIR NDCG@10: bge-small ~51.7 vs all-MiniLM ~41.9 (+23% relative).
EMBEDDING_MODEL = "BAAI/bge-small-en-v1.5"

# ChromaDB has a max batch size for adds
BATCH_SIZE = 100

# Module-level cache: the ChromaDB client, embedding function, and collection
# are expensive to initialise (model load + disk open). Create them once per
# process and reuse on every subsequent call.
_collection = None


def load_documents(filename: str) -> list[dict]:
    """Load documents from a JSON file in the data directory."""
    path = os.path.join(DATA_DIR, filename)
    if not os.path.exists(path):
        log.warning("File not found: %s", path)
        return []

    with open(path, "r") as f:
        docs = json.load(f)

    log.info("Loaded %d documents from %s", len(docs), filename)
    return docs


def get_collection():
    """Get or create the ChromaDB collection (cached per process)."""
    global _collection
    if _collection is not None:
        return _collection

    client = chromadb.PersistentClient(path=CHROMA_DIR)

    ef = embedding_functions.SentenceTransformerEmbeddingFunction(
        model_name=EMBEDDING_MODEL
    )

    _collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        embedding_function=ef,
        metadata={"description": "Threat intelligence documents for RAG"}
    )

    log.debug("Opened collection '%s' (%d documents)", COLLECTION_NAME, _collection.count())
    return _collection


def index_documents(documents: list[dict], collection):
    """Add documents to ChromaDB in batches."""
    # Filter out docs already in the collection
    existing_ids = set(collection.get()["ids"])
    new_docs = [d for d in documents if d["id"] not in existing_ids]

    if not new_docs:
        log.info("All documents already indexed — nothing to add.")
        return

    log.info("Indexing %d new documents...", len(new_docs))

    for i in range(0, len(new_docs), BATCH_SIZE):
        batch = new_docs[i:i + BATCH_SIZE]

        ids = [doc["id"] for doc in batch]
        texts = [doc["text"] for doc in batch]

        # ChromaDB metadata values must be scalar (str, int, float, bool) —
        # it does not accept nested dicts or lists. We flatten lists to
        # comma-separated strings so fields like `tactics` and `platforms`
        # survive the round-trip. Nested dicts are dropped entirely (none
        # exist in our schema, but the guard is here for safety).
        metadatas = []
        for doc in batch:
            meta = {
                "type": doc.get("type", ""),
                "name": doc.get("name", ""),
                "source": doc.get("metadata", {}).get("source", ""),
            }

            raw_meta = doc.get("metadata", {})
            for key, val in raw_meta.items():
                if isinstance(val, list):
                    meta[key] = ", ".join(str(v) for v in val)
                elif isinstance(val, (str, int, float, bool)):
                    meta[key] = val
                # dicts and None are silently dropped — ChromaDB rejects them

            metadatas.append(meta)

        collection.add(ids=ids, documents=texts, metadatas=metadatas)
        log.debug("Indexed %d/%d documents", i + len(batch), len(new_docs))

    # Stamp the last-updated time on the collection metadata
    collection.modify(metadata={
        "description": "Threat intelligence documents for RAG",
        "last_updated": int(time.time()),
    })
    log.info("Done — collection now has %d documents", collection.count())


def get_last_updated(collection) -> int | None:
    """Return the Unix timestamp of the last index update, or None if never stamped."""
    try:
        return collection.metadata.get("last_updated")
    except Exception:
        return None


def update_index():
    """Incremental update: add any new documents not already in the index."""
    global _collection
    _collection = None

    collection = get_collection()

    for filename in ["attack_documents.json", "cve_documents.json", "kev_documents.json"]:
        docs = load_documents(filename)
        if docs:
            index_documents(docs, collection)

    return collection


def rebuild_index():
    """Full rebuild: drop the existing collection and re-index everything from scratch.

    Use this when documents have been updated or removed, not just added.
    For adding new documents only, use update_index() instead.
    """
    global _collection
    _collection = None

    client = chromadb.PersistentClient(path=CHROMA_DIR)
    try:
        client.delete_collection(COLLECTION_NAME)
        log.info("Dropped existing collection '%s'", COLLECTION_NAME)
    except Exception:
        log.debug("Collection '%s' did not exist — nothing to drop", COLLECTION_NAME)

    return update_index()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    update_index()
