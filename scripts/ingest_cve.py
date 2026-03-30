"""
Ingest CVE data from the NVD API into structured JSON for embedding.

Downloads recent CVEs (configurable date range) and extracts:
- CVE ID, description, severity, CVSS score
- CWE categories, affected products

Output: data/cve_documents.json

Note: NVD API allows 50 requests per 30-second window without an API key.
With an API key (free), you get higher limits.
"""

import json
import os
import time
import requests
from datetime import datetime, timedelta


DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
OUTPUT_PATH = os.path.join(DATA_DIR, "cve_documents.json")

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# How many CVEs to fetch (NVD returns max 2000 per request)
RESULTS_PER_PAGE = 2000
MAX_PAGES = 5  # 10,000 CVEs max — adjust as needed
# Only fetch CVEs modified in the last N days (keeps dataset manageable)
LOOKBACK_DAYS = 365


def fetch_cves(api_key: str | None = None) -> list[dict]:
    """Fetch CVEs from NVD API with pagination."""

    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    end_date = datetime.utcnow()
    start_date = end_date - timedelta(days=LOOKBACK_DAYS)

    params = {
        "lastModStartDate": start_date.strftime("%Y-%m-%dT00:00:00.000"),
        "lastModEndDate": end_date.strftime("%Y-%m-%dT23:59:59.999"),
        "resultsPerPage": RESULTS_PER_PAGE,
        "startIndex": 0,
    }

    all_cves = []

    for page in range(MAX_PAGES):
        params["startIndex"] = page * RESULTS_PER_PAGE
        print(f"[*] Fetching CVEs (page {page + 1}, offset {params['startIndex']})...")

        try:
            resp = requests.get(NVD_API_BASE, params=params, headers=headers, timeout=60)
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as e:
            print(f"[!] API error: {e}")
            break

        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            print("[*] No more results.")
            break

        all_cves.extend(vulnerabilities)
        total_results = data.get("totalResults", 0)
        print(f"[+] Got {len(vulnerabilities)} CVEs (total available: {total_results})")

        if params["startIndex"] + RESULTS_PER_PAGE >= total_results:
            break

        # Rate limiting — be nice to NVD
        time.sleep(6 if not api_key else 1)

    return all_cves


def parse_cve(vuln: dict) -> dict | None:
    """Parse a single CVE vulnerability entry into a document."""
    cve = vuln.get("cve", {})
    cve_id = cve.get("id", "")

    if not cve_id:
        return None

    # Get English description
    descriptions = cve.get("descriptions", [])
    description = ""
    for desc in descriptions:
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break

    if not description or description.startswith("** REJECT"):
        return None

    # Get CVSS score (try v3.1 first, then v3.0, then v2)
    metrics = cve.get("metrics", {})
    cvss_score = None
    severity = "UNKNOWN"

    for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if version in metrics and metrics[version]:
            cvss_data = metrics[version][0].get("cvssData", {})
            cvss_score = cvss_data.get("baseScore")
            severity = cvss_data.get("baseSeverity", "UNKNOWN")
            break

    # Get CWEs
    cwes = []
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            cwe_val = desc.get("value", "")
            if cwe_val and cwe_val != "NVD-CWE-noinfo":
                cwes.append(cwe_val)

    # Get affected products (CPE matches)
    affected = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "")
                if criteria:
                    parts = criteria.split(":")
                    if len(parts) >= 5:
                        vendor = parts[3]
                        product = parts[4]
                        affected.append(f"{vendor}/{product}")

    affected = list(set(affected))[:10]  # Dedupe, cap at 10

    # Build document text
    doc_text = f"CVE {cve_id}\n\n"
    if cvss_score:
        doc_text += f"Severity: {severity} (CVSS {cvss_score})\n"
    if cwes:
        doc_text += f"Weakness: {', '.join(cwes)}\n"
    if affected:
        doc_text += f"Affected: {', '.join(affected)}\n"
    doc_text += f"\n{description}"

    return {
        "id": cve_id,
        "type": "cve",
        "name": cve_id,
        "text": doc_text,
        "metadata": {
            "source": "nvd",
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "severity": severity,
            "cwes": cwes,
            "affected_products": affected,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }
    }


def main():
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        print("[*] Using NVD API key")
    else:
        print("[*] No API key — using public rate limits (slower)")

    raw_cves = fetch_cves(api_key)

    documents = []
    for vuln in raw_cves:
        doc = parse_cve(vuln)
        if doc:
            documents.append(doc)

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(OUTPUT_PATH, "w") as f:
        json.dump(documents, f, indent=2)

    print(f"\n[+] Parsed {len(documents)} CVE documents")
    print(f"[+] Saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
