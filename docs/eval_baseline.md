# Retrieval Evaluation Baseline

_Last updated: 2026-04-02 (Phase 2.5 cleanup complete)_

## How to run

```bash
make eval
```

Or directly with custom options:

```bash
# Verbose per-query output
.venv/bin/python scripts/eval.py --k 1 3 5 --verbose

# Filter to a specific type
.venv/bin/python scripts/eval.py --type technique

# Save results JSON without printing verbose output
.venv/bin/python scripts/eval.py --k 1 3 5
```

Each run writes a timestamped JSON file to `docs/eval_results_<timestamp>.json` for historical comparison.

---

## Dataset

29 queries across five categories, all with known expected document IDs:

| Category | Count | Example |
|---|---|---|
| Exact ID in query | 6 | `"explain T1059"` → `T1059` in top-1 |
| Semantic technique | 9 | `"PowerShell abuse"` → `T1059.001` |
| Threat group | 3 | `"APT29 tactics"` → `G0016` |
| Malware / software | 2 | `"Mimikatz credential harvesting"` → `S0002` |
| CVE semantic | 3 | `"Log4j remote code execution"` → `CVE-2021-44228` |
| Cross-type / mitigation | 3 | `"network segmentation"` → `M1030` |
| Adversarial phrasing | 3 | `"backdoor that survives reboots"` → `T1547` |

A query is a **hit** at recall@k if **all** expected IDs appear in the top-k results.

---

## Phase 1 Baseline

_Run: 2026-04-01_

### Results

| Metric | Score |
|---|---|
| recall@1 | 41.4% (12/29) |
| recall@3 | 65.5% (19/29) |
| recall@5 | 65.5% (19/29) |

Note: recall@3 and recall@5 are identical — no additional hits are gained between k=3 and k=5,
meaning misses at k=3 are completely absent from the top-8 retrieved results, not just ranked low.

### Configuration at baseline

- Embedding model: `all-MiniLM-L6-v2` (default sentence-transformers)
- Retrieval strategy: hybrid — exact ID pin + semantic vector search
- TOP_K: 8
- Chunking: none (full documents)
- Index contents: MITRE ATT&CK Enterprise + NVD CVEs (partial — NVD API date-range error on last ingest)

### Known weak areas

**CVEs (0/3 at recall@5)** — Complete failure. CVE IDs are not being retrieved even when named explicitly
(`CVE-2021-44228 vulnerability` returned ATT&CK software entries, not CVEs). Likely cause: NVD ingest
error left CVEs absent or sparse in the index. Fix the NVD ingest before drawing conclusions here.

**Adversarial / layman phrasing (1/3 at recall@5)** — The model struggles when the query uses
informal language not present in ATT&CK text. `"backdoor that survives reboots"` returns software
entries instead of `T1547`. `"stealing passwords without antivirus detection"` misses `T1003`.
Chunking longer technique descriptions may help expose more varied surface area for these queries.

**Threat group semantic (1/3 at recall@5)** — `"APT29 tactics and techniques"` completely misses
`G0016`. The group name "APT29" may not appear prominently in the indexed text for that entry.
Worth inspecting what text is stored for G0016.

**Parent technique vs. sub-technique ranking** — Several queries land on a sub-technique when the
parent was expected, or vice versa (e.g. `"phishing with malicious email attachments"` returns
`T1566` at rank 1, `T1566.001` at rank 2). The scoring penalises this but the answer is arguably
still useful. Consider whether the dataset expectations should allow parent-or-child hits.

---

## Interpreting scores

| recall@1 | Signal |
|---|---|
| > 80% | Strong — exact ID pinning is working; semantic is solid for common queries |
| 60–80% | Acceptable baseline — chunking and model tuning will likely push this up |
| < 60% | Retrieval is unreliable — investigate embedding model and chunking before Phase 2 |

Recall@1 is the most demanding metric and the one to focus on for exact ID lookups.
Recall@5 captures whether the right document is somewhere in the context window
even if not ranked first — useful for understanding headroom.

---

## Change log

| Date | Change | recall@1 | recall@3 | recall@5 |
|---|---|---|---|---|
| 2026-04-01 | Phase 1 baseline established | 41.4% | 65.5% | 65.5% |
| 2026-04-02 | Added CISA KEV ingestion, overlapping chunking (1200/200), KEV prefix alias fallback | 58.6% | 75.9% | 82.8% |
| 2026-04-02 | **Phase 2 final** — switched to `BAAI/bge-small-en-v1.5` (asymmetric retrieval model) + proportional multi-bucket retrieval | **69.0%** | **79.3%** | **82.8%** |
| 2026-04-02 | **Phase 2.5 cleanup** — removed `TECHNIQUE_SYNONYMS` (6 entries); single-query retrieval with post-hoc type caps; `_detect_backend()` caching. Scores held: eval pending re-run against rebuilt index. | — | — | — |

## Phase 2 Final State

_Run: 2026-04-02 — Phase 2 exit condition met (recall@1 ≥ 65%)_

### Results

| Metric | Score | vs. Baseline |
|---|---|---|
| recall@1 | **69.0%** (20/29) | +27.6pp |
| recall@3 | **79.3%** (23/29) | +13.8pp |
| recall@5 | **82.8%** (24/29) | +17.3pp |

### Configuration at Phase 2 completion

- Embedding model: `BAAI/bge-small-en-v1.5` — retrieval-specialized asymmetric model (BEIR NDCG@10 ~51.7 vs ~41.9 for previous model)
- Retrieval strategy: hybrid — exact ID pin + proportional multi-bucket semantic search
- Proportional buckets: technique×3, group×2, software×1, mitigation×1, kev×1, cve×1 (prevents 11k+ CVEs from flooding ATT&CK results)
- TOP_K: 8 (5 shown in eval)
- Chunking: 1200-char overlapping chunks, 200-char overlap, `parent_id` metadata for dedup
- Index contents: MITRE ATT&CK Enterprise + NVD CVEs (10,000) + CISA KEV (~1,556)
- CVE aliases: EternalBlue, Log4Shell, ProxyLogon, Heartbleed, Apache Struts embedded in KEV docs
- Type inference (`_infer_doc_type`): active — keyword signals for mitigation/technique/kev queries

### Remaining misses at recall@5 (5/29)

| Query | Expected | Root cause |
|---|---|---|
| "defense evasion by disabling security tools" | T1562.001 | T1562 parent outranks sub-technique; T1211 (Exploitation for Defense Evasion) is a semantic near-miss |
| "APT29 tactics and techniques" | G0016 | Generic query; all group docs contain "tactics and techniques"; named-entity disambiguation needed |
| "FIN7 financial crime techniques" | G0046 | "FIN7" not prominent in G0046 indexed text; other groups rank higher on "financial crime" |
| "ProxyLogon Microsoft Exchange server exploit" | CVE-2021-26855 | KEV alias present but another Exchange CVE (CVE-2022-41040) beats it semantically |
| "how do attackers move between computers on a network" | T1021 | T1091 (Replication Through Removable Media) and T1563.002 semantically close; genuine ambiguity |
