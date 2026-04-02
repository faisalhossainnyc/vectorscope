"""
Retrieval Evaluation Dataset — Threat Intelligence RAG

Each entry defines a query and the expected document IDs that should appear
in the top-k results. The eval harness scores recall@k against this set.

Structure:
    query       : str  — the natural language query as a user would type it
    expected    : list[str] — IDs that MUST appear in top-k (all must hit for
                  the query to count as a recall hit at that k)
    top_required: int  — how many of the expected IDs must be in results for
                  this query to count as a hit (defaults to 1 if not set)
    notes       : str  — rationale for including this query / what it tests

Coverage strategy:
  - Exact ID lookups (IDs embedded in the query string)
  - Semantic lookups (no ID, natural language only)
  - Multi-hop (query implicates a group AND technique)
  - CVE lookups by descriptor
  - Cross-type queries (technique + mitigation)
  - Adversarial / ambiguous phrasing
"""

EVAL_DATASET = [
    # ── Exact ID in query ────────────────────────────────────────────────────
    {
        "query": "explain T1059",
        "expected": ["T1059"],
        "notes": "Exact technique ID — must pin to top-1 via hybrid exact match",
    },
    {
        "query": "what is T1059.001",
        "expected": ["T1059.001"],
        "notes": "Sub-technique ID — tests sub-technique exact match",
    },
    {
        "query": "tell me about G0016",
        "expected": ["G0016"],
        "notes": "Exact group ID lookup — APT29",
    },
    {
        "query": "details on S0002",
        "expected": ["S0002"],
        "notes": "Exact software ID — Mimikatz",
    },
    {
        "query": "CVE-2021-44228 vulnerability",
        "expected": ["CVE-2021-44228"],
        "notes": "Log4Shell by CVE ID — tests CVE exact match",
    },
    {
        "query": "M1036 mitigation",
        "expected": ["M1036"],
        "notes": "Exact mitigation ID lookup",
    },

    # ── Semantic technique lookups ───────────────────────────────────────────
    {
        "query": "PowerShell abuse for command execution",
        "expected": ["T1059.001"],
        "notes": "T1059.001 is the PowerShell sub-technique — semantic match",
    },
    {
        "query": "credential dumping from LSASS memory",
        "expected": ["T1003.001"],
        "notes": "LSASS memory dumping sub-technique",
    },
    {
        "query": "phishing with malicious email attachments",
        "expected": ["T1566.001"],
        "notes": "Spearphishing attachment sub-technique",
    },
    {
        "query": "living off the land using built-in Windows tools",
        "expected": ["T1218"],
        "notes": "Signed Binary Proxy Execution — LOTL semantic concept",
    },
    {
        "query": "lateral movement using pass the hash",
        "expected": ["T1550.002"],
        "notes": "Pass-the-Hash sub-technique under Use Alternate Authentication Material",
    },
    {
        "query": "persistence via scheduled tasks",
        "expected": ["T1053.005"],
        "notes": "Scheduled Task/Job: Scheduled Task on Windows",
    },
    {
        "query": "data exfiltration over DNS",
        "expected": ["T1048.003"],
        "notes": "Exfiltration Over Alternative Protocol: DNS",
    },
    {
        "query": "defense evasion by disabling security tools",
        "expected": ["T1562.001"],
        "notes": "Impair Defenses: Disable or Modify Tools",
    },
    {
        "query": "privilege escalation through token manipulation",
        "expected": ["T1134"],
        "notes": "Access Token Manipulation — privilege escalation",
    },

    # ── Threat group / actor queries ─────────────────────────────────────────
    {
        "query": "APT29 tactics and techniques",
        "expected": ["G0016"],
        "notes": "APT29 group entry — Cozy Bear, Russian SVR-linked group",
    },
    {
        "query": "Lazarus Group North Korea activity",
        "expected": ["G0032"],
        "notes": "Lazarus Group — DPRK-linked threat actor",
    },
    {
        "query": "FIN7 financial crime techniques",
        "expected": ["G0046"],
        "notes": "FIN7 financial threat actor",
    },

    # ── Software / malware queries ───────────────────────────────────────────
    {
        "query": "Mimikatz credential harvesting tool",
        "expected": ["S0002"],
        "notes": "Mimikatz — most referenced credential dumping tool",
    },
    {
        "query": "Cobalt Strike beacon post-exploitation framework",
        "expected": ["S0154"],
        "notes": "Cobalt Strike — widely used C2 framework",
    },

    # ── CVE semantic queries ─────────────────────────────────────────────────
    {
        "query": "Log4j remote code execution vulnerability",
        "expected": ["CVE-2021-44228"],
        "notes": "Log4Shell described without CVE ID — semantic CVE match",
    },
    {
        "query": "ProxyLogon Microsoft Exchange server exploit",
        "expected": ["CVE-2021-26855"],
        "notes": "ProxyLogon Exchange vulnerability without CVE ID",
    },
    {
        "query": "EternalBlue SMB exploit used in WannaCry",
        "expected": ["CVE-2017-0144"],
        "notes": "EternalBlue SMB RCE used by WannaCry ransomware",
    },

    # ── Cross-type / concept queries ─────────────────────────────────────────
    {
        "query": "how to detect command and scripting interpreter abuse",
        "expected": ["T1059"],
        "notes": "Detection-framed query for T1059 — tests that detection language retrieves the right technique",
    },
    {
        "query": "network segmentation to limit lateral movement",
        "expected": ["M1030"],
        "notes": "Network Segmentation mitigation — cross-type concept query",
    },
    {
        "query": "multi-factor authentication as a defense",
        "expected": ["M1032"],
        "notes": "Multi-factor Authentication mitigation",
    },

    # ── Adversarial / ambiguous phrasing ────────────────────────────────────
    {
        "query": "how do attackers move between computers on a network",
        "expected": ["T1021"],
        "notes": "Layman phrasing for lateral movement / Remote Services — tests semantic robustness",
    },
    {
        "query": "stealing passwords without antivirus detection",
        "expected": ["T1003"],
        "notes": "Attacker-POV phrasing for credential access — should surface OS Credential Dumping",
    },
    {
        "query": "backdoor that survives reboots",
        "expected": ["T1547"],
        "notes": "Persistence concept described informally — Boot or Logon Autostart Execution",
    },
]
