"""
Ingest CISA Known Exploited Vulnerabilities (KEV) catalog.

CISA maintains a public catalog of CVEs that are actively exploited in the wild.
It's a small (~1,100 entries), high-signal dataset — if a CVE is in here, it's
worth knowing about.

API: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
No authentication required. Returns the full catalog in a single JSON response.

Each entry is indexed as type "kev" so it's queryable alongside techniques,
groups, and CVEs without colliding with the NVD CVE type.

Output: data/kev_documents.json
"""

import json
import logging
import os
import requests
from datetime import datetime, timezone

log = logging.getLogger(__name__)

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
OUTPUT_PATH = os.path.join(DATA_DIR, "kev_documents.json")

KEV_API_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


def fetch_kev_catalog() -> dict:
    """
    Fetch the full CISA KEV catalog in one request.

    Returns the raw parsed JSON dict, which has a 'vulnerabilities' list
    and catalog-level metadata (title, version, dateReleased, count).

    Raises requests.RequestException on network or HTTP errors.
    """
    log.info("Fetching CISA KEV catalog from %s", KEV_API_URL)
    resp = requests.get(KEV_API_URL, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    log.info(
        "Fetched catalog: version=%s, count=%s, released=%s",
        data.get("catalogVersion"),
        data.get("count"),
        data.get("dateReleased"),
    )
    return data


# Well-known vulnerability aliases that don't appear in the CISA KEV short
# descriptions but are how practitioners commonly search for them.
# Appended to the document text so semantic queries for colloquial names hit.
CVE_ALIASES: dict[str, str] = {
    "CVE-2017-0144": "Also known as: EternalBlue, MS17-010. This is the SMB vulnerability (CVE-2017-0144) exploited by WannaCry ransomware and NotPetya. EternalBlue targets SMBv1 remote code execution.",
    "CVE-2021-44228": "Also known as: Log4Shell, Log4j RCE, remote code execution via JNDI injection in Apache Log4j.",
    "CVE-2021-26855": "Also known as: ProxyLogon, Microsoft Exchange Server exploit, SSRF vulnerability in Exchange.",
    "CVE-2014-0160":  "Also known as: Heartbleed, OpenSSL memory disclosure vulnerability.",
    "CVE-2017-5638":  "Also known as: Apache Struts RCE, Equifax breach vulnerability.",
}


def parse_kev_entry(entry: dict) -> dict | None:
    """
    Parse a single KEV entry into a document ready for embedding.

    KEV entries have: cveID, vendorProject, product, vulnerabilityName,
    dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse.

    Returns None if the entry is missing a CVE ID or description.
    """
    cve_id = entry.get("cveID", "").strip()
    if not cve_id:
        return None

    description = entry.get("shortDescription", "").strip()
    if not description:
        return None

    vendor = entry.get("vendorProject", "").strip()
    product = entry.get("product", "").strip()
    vuln_name = entry.get("vulnerabilityName", "").strip()
    date_added = entry.get("dateAdded", "")
    required_action = entry.get("requiredAction", "").strip()
    due_date = entry.get("dueDate", "")
    ransomware = entry.get("knownRansomwareCampaignUse", "Unknown").strip()

    # Build rich document text so semantic queries can match on any field
    lines = [f"CVE {cve_id} — {vuln_name}"]
    if vendor or product:
        lines.append(f"Affected: {(vendor + ' ' + product).strip()}")
    lines.append("Status: Actively exploited in the wild (CISA KEV)")
    if ransomware.lower() == "known":
        lines.append("Ransomware: Known ransomware campaign use")
    lines.append(f"\n{description}")
    if required_action:
        lines.append(f"\nRequired action: {required_action}")
    if date_added:
        lines.append(f"Added to KEV: {date_added}")
    if due_date:
        lines.append(f"Remediation due: {due_date}")

    doc_text = "\n".join(lines)

    # Append well-known alias if one exists — bridges the gap between formal
    # CVE descriptions and colloquial names practitioners search for.
    alias = CVE_ALIASES.get(cve_id)
    if alias:
        doc_text += f"\n{alias}"

    return {
        "id": f"KEV-{cve_id}",   # Prefix avoids collision with NVD CVE entries
        "type": "kev",
        "name": vuln_name or cve_id,
        "text": doc_text,
        "metadata": {
            "source": "cisa_kev",
            "cve_id": cve_id,
            "vendor": vendor,
            "product": product,
            "date_added": date_added,
            "due_date": due_date,
            "ransomware_use": ransomware,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        },
    }


def main() -> bool:
    """Fetch the CISA KEV catalog and write documents to data/kev_documents.json.

    Returns True on success, False if the catalog could not be fetched.
    Callers should check the return value and warn the user if False.
    """
    try:
        catalog = fetch_kev_catalog()
    except requests.RequestException as e:
        log.error("Failed to fetch KEV catalog: %s", e)
        return False

    raw_entries = catalog.get("vulnerabilities", [])
    log.info("Parsing %d KEV entries...", len(raw_entries))

    documents = []
    skipped = 0
    for entry in raw_entries:
        doc = parse_kev_entry(entry)
        if doc:
            documents.append(doc)
        else:
            skipped += 1

    if skipped:
        log.warning("Skipped %d entries (missing CVE ID or description)", skipped)

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(OUTPUT_PATH, "w") as f:
        json.dump(documents, f, indent=2)

    catalog_version = catalog.get("catalogVersion", "?")
    date_released = catalog.get("dateReleased", "?")
    ingest_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    log.info(
        "KEV ingest complete: %d documents, catalog_version=%s, released=%s, ingested_at=%s",
        len(documents),
        catalog_version,
        date_released,
        ingest_ts,
    )
    return True


if __name__ == "__main__":
    main()
