"""
Retrieval Evaluation — Threat Intelligence RAG

Scores the retrieval pipeline against a fixed dataset using recall@k.

Usage:
    python scripts/eval.py               # Run with default k values (1, 3, 5)
    python scripts/eval.py --k 1 3 5 10  # Custom k values
    python scripts/eval.py --verbose     # Show per-query results
    python scripts/eval.py --type technique  # Restrict to one doc type

Metrics:
    recall@k — fraction of queries where ALL expected IDs appear in top-k results.
    A query counts as a hit only if every ID in its `expected` list is found.

Output:
    Summary table to stdout + a machine-readable JSON written to
    docs/eval_results_<timestamp>.json for historical comparison.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

# Make sure project root is on the path
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from scripts.eval_dataset import EVAL_DATASET
from src.query_engine import VALID_TYPES


def _canonical_id(doc: dict) -> str:
    """Return the canonical ID for a result document.

    Normalises two kinds of ID transformations so eval scoring works
    regardless of how the pipeline stores documents:

    1. Chunked techniques: ``T1059__chunk_0`` → ``T1059``
       (resolved via the ``parent_id`` metadata field)

    2. KEV-prefixed CVEs: ``KEV-CVE-2021-44228`` → ``CVE-2021-44228``
       (the eval dataset uses plain CVE IDs; the index may store the same
       entry as a KEV document with a ``KEV-`` prefix)
    """
    parent_id = doc.get("metadata", {}).get("parent_id")
    if parent_id:
        return parent_id.upper()

    doc_id = doc["id"].upper()
    if doc_id.startswith("KEV-CVE-"):
        return doc_id[4:]  # strip "KEV-" → "CVE-..."
    return doc_id


def recall_at_k(results: list[dict], expected_ids: list[str], k: int) -> bool:
    """Returns True if ALL expected IDs appear in the top-k result IDs.

    Chunk IDs (e.g. ``T1059__chunk_0``) are resolved to their parent ID
    before comparison so chunked techniques are treated the same as
    unchunked ones in scoring.
    """
    top_ids = {_canonical_id(r) for r in results[:k]}
    return all(eid.upper() in top_ids for eid in expected_ids)


def run_eval(
    dataset: list[dict],
    k_values: list[int],
    doc_type: str | None = None,
    verbose: bool = False,
    _retrieve=None,
) -> dict:
    """
    Run evaluation over the full dataset.

    Returns a results dict with per-query detail and aggregate recall@k scores.

    _retrieve: optional injection for testing (defaults to src.query_engine.retrieve)
    """
    if _retrieve is None:
        from src.query_engine import retrieve as _retrieve  # lazy import — needs chromadb

    max_k = max(k_values)

    query_results = []
    for entry in dataset:
        query = entry["query"]
        expected = entry["expected"]
        notes = entry.get("notes", "")

        # Retrieve top-max_k docs so we can score all k values in one pass
        docs = _retrieve(query, top_k=max_k, doc_type=doc_type)
        retrieved_ids = [d["id"] for d in docs]

        hits = {k: recall_at_k(docs, expected, k) for k in k_values}

        query_results.append({
            "query": query,
            "expected": expected,
            "retrieved_ids": retrieved_ids[:max_k],
            "hits": hits,
            "notes": notes,
        })

        if verbose:
            status = "✓" if hits[max_k] else "✗"
            print(f"  {status}  {query!r}")
            print(f"       expected : {expected}")
            print(f"       retrieved: {retrieved_ids[:max_k]}")
            for k in k_values:
                print(f"       recall@{k} : {'HIT' if hits[k] else 'MISS'}")
            print()

    # Aggregate recall@k
    n = len(query_results)
    aggregate = {}
    for k in k_values:
        hits_at_k = sum(1 for r in query_results if r["hits"][k])
        aggregate[f"recall@{k}"] = round(hits_at_k / n, 4) if n > 0 else 0.0

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "n_queries": n,
        "k_values": k_values,
        "doc_type_filter": doc_type,
        "aggregate": aggregate,
        "per_query": query_results,
    }


def print_summary(results: dict) -> None:
    """Print a human-readable summary table."""
    agg = results["aggregate"]
    n = results["n_queries"]
    ts = results["timestamp"]

    print()
    print("=" * 55)
    print("  RETRIEVAL EVALUATION RESULTS")
    print(f"  {ts}")
    print(f"  {n} queries evaluated")
    if results["doc_type_filter"]:
        print(f"  Type filter: {results['doc_type_filter']}")
    print("=" * 55)
    print()
    print(f"  {'Metric':<15}  {'Score':>8}  {'Bar'}")
    print(f"  {'-'*15}  {'-'*8}  {'-'*20}")
    for metric, score in sorted(agg.items()):
        bar_len = int(score * 20)
        bar = "█" * bar_len + "░" * (20 - bar_len)
        print(f"  {metric:<15}  {score:>7.1%}  {bar}")
    print()

    # Highlight weakest queries (misses at max k)
    max_k = max(results["k_values"])
    misses = [r for r in results["per_query"] if not r["hits"][max_k]]
    if misses:
        print(f"  Queries missing at recall@{max_k} ({len(misses)}/{n}):")
        for miss in misses:
            print(f"    • {miss['query']!r}")
            print(f"      expected   : {miss['expected']}")
            print(f"      top results: {miss['retrieved_ids'][:5]}")
        print()
    else:
        print(f"  All queries hit at recall@{max_k} — pipeline is solid.\n")


def save_results(results: dict, output_dir: str) -> str:
    """Write results JSON to output_dir. Returns the file path."""
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"eval_results_{ts}.json")
    with open(path, "w") as f:
        json.dump(results, f, indent=2)
    return path


def main():
    parser = argparse.ArgumentParser(description="Evaluate retrieval recall@k")
    parser.add_argument(
        "--k", nargs="+", type=int, default=[1, 3, 5],
        help="k values to evaluate (default: 1 3 5)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Print per-query results",
    )
    parser.add_argument(
        "--type", dest="doc_type", default=None,
        help=f"Filter to a specific document type ({'/'.join(sorted(VALID_TYPES))})",
    )
    parser.add_argument(
        "--no-save", action="store_true",
        help="Skip writing results JSON to docs/",
    )
    args = parser.parse_args()

    k_values = sorted(set(args.k))

    print(f"Running retrieval eval on {len(EVAL_DATASET)} queries (k={k_values})...")
    if args.verbose:
        print()

    results = run_eval(
        dataset=EVAL_DATASET,
        k_values=k_values,
        doc_type=args.doc_type,
        verbose=args.verbose,
    )

    print_summary(results)

    if not args.no_save:
        docs_dir = os.path.join(_ROOT, "docs")
        path = save_results(results, docs_dir)
        print(f"  Results saved → {os.path.relpath(path, _ROOT)}")
        print()

    # Exit with non-zero if recall@1 is below 50% — useful for CI
    recall_at_1 = results["aggregate"].get("recall@1", 0)
    if recall_at_1 < 0.5:
        sys.exit(1)


if __name__ == "__main__":
    main()
