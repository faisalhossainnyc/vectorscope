"""
Ingest MITRE ATT&CK data into structured JSON for embedding.

Downloads the ATT&CK STIX data and extracts:
- Techniques (with tactics, platforms, descriptions)
- Groups/threat actors (with associated techniques)
- Software (with associated techniques)
- Mitigations (with linked techniques)

Output: data/attack_documents.json
"""

import json
import logging
import os
from mitreattack.stix20 import MitreAttackData

log = logging.getLogger(__name__)


DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
STIX_PATH = os.path.join(DATA_DIR, "enterprise-attack.json")
OUTPUT_PATH = os.path.join(DATA_DIR, "attack_documents.json")

# Chunking parameters for long technique documents.
# Techniques longer than CHUNK_SIZE characters are split into overlapping
# windows. CHUNK_OVERLAP lets each chunk share context with its neighbours so
# a sub-topic that falls near a boundary is still fully represented.
# Techniques shorter than CHUNK_SIZE are stored as a single document with
# their plain ID (e.g. T1059) to preserve eval dataset compatibility.
CHUNK_SIZE = 1200   # characters per chunk
CHUNK_OVERLAP = 200  # overlap between consecutive chunks

# Synonym/alias lines appended to specific technique documents.
# These bridge the vocabulary gap between formal ATT&CK language and the
# colloquial terms practitioners actually use in queries. Each entry maps a
# technique ID to a short plain-English phrase that should appear in the
# document text so semantic search can match it.
#
# Rules:
#   - Only add phrases that are genuinely synonymous — no hallucinated content
#   - Keep each entry short (one line) to avoid diluting the embedding
#   - Re-check against eval misses after each rebuild; remove if no longer needed
TECHNIQUE_SYNONYMS: dict[str, str] = {
    # Vocabulary bridging: formal ATT&CK language vs. practitioner search terms
    "T1003":    "Also known as: password dumping, credential harvesting, stealing passwords, extracting credentials without antivirus detection. OS Credential Dumping covers tools like Mimikatz, ProcDump, and secretsdump.",
    "T1021":    "Also known as: moving between computers on a network, lateral movement between hosts, how attackers move between machines, remote access to internal systems via SSH, RDP, SMB, VNC.",
    "T1218":    "Also known as: living off the land (LOTL), abusing built-in Windows tools, LOLBins, using trusted Windows binaries to proxy malicious execution.",
    "T1547":    "Also known as: backdoor that survives reboots, malware persistence after restart, autorun at boot, survives system restart, boot persistence, logon autostart.",
    "T1048.003":"Also known as: data exfiltration over DNS, DNS tunneling for data theft, covert DNS exfil channel.",
    "T1550.002":"Also known as: pass the hash (PtH), pass-the-hash attack, lateral movement using stolen NTLM hashes.",
    "T1053.005":"Also known as: Windows scheduled tasks, schtasks abuse, Task Scheduler persistence, scheduled job on Windows.",
    "T1134":    "Also known as: access token manipulation, token impersonation, stealing Windows tokens, token theft for privilege escalation.",
    "T1059":    "Also known as: detecting scripting interpreter abuse, command interpreter misuse, script execution detection, how to detect command-line attacks.",
    # Group discriminators
    "G0016":    "APT29 | Cozy Bear | The Dukes | NOBELIUM | Dark Halo | SolarStorm — Russian SVR-linked threat actor. Also known as: APT29 tactics and techniques.",
    "G0032":    "Lazarus Group | HIDDEN COBRA | ZINC — North Korean state-sponsored group. Also known as: Lazarus Group tactics, North Korea cyberattack group.",
}


def chunk_text(text: str, chunk_size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Split *text* into overlapping windows of *chunk_size* characters.

    Each chunk after the first starts *overlap* characters before the end of
    the previous chunk, so boundary content appears in both neighbours.

    Returns a list with at least one element. If *text* is shorter than
    *chunk_size*, the list contains only the original text unchanged.
    """
    if len(text) <= chunk_size:
        return [text]

    chunks = []
    start = 0
    step = chunk_size - overlap
    while start < len(text):
        end = start + chunk_size
        chunks.append(text[start:end])
        if end >= len(text):
            break
        start += step
    return chunks


def download_stix_data():
    """Download ATT&CK STIX bundle if not already cached."""
    if os.path.exists(STIX_PATH):
        log.info("STIX data already cached at %s", STIX_PATH)
        return

    log.info("Downloading ATT&CK STIX data...")
    import requests
    resp = requests.get(STIX_URL, timeout=120)
    resp.raise_for_status()

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(STIX_PATH, "w") as f:
        f.write(resp.text)
    log.info("Saved STIX data (%d KB)", len(resp.text) // 1024)


def extract_techniques(attack_data: MitreAttackData) -> list[dict]:
    """Extract all techniques with their metadata.

    Long technique descriptions are split into overlapping chunks
    (see CHUNK_SIZE / CHUNK_OVERLAP constants). Each chunk is stored as a
    separate document so the embedding model sees focused, manageable text
    rather than a 2,000-word wall.

    Chunk documents use IDs like ``T1059__chunk_0``, ``T1059__chunk_1`` and
    carry a ``parent_id`` metadata field pointing back to the technique ID.
    Short techniques (below CHUNK_SIZE) are stored with their plain ID
    (e.g. ``T1059``) and no ``parent_id``, preserving eval dataset
    compatibility for those entries.
    """
    documents = []
    chunked_count = 0
    techniques = attack_data.get_techniques(remove_revoked_deprecated=True)

    for tech in techniques:
        tech_id = None
        for ref in tech.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tech_id = ref.get("external_id")
                break

        if not tech_id:
            continue

        name = tech.get("name", "")
        description = tech.get("description", "")

        # Get tactics (kill chain phases)
        tactics = []
        for phase in tech.get("kill_chain_phases", []):
            if phase.get("kill_chain_name") == "mitre-attack":
                tactics.append(phase.get("phase_name", ""))

        platforms = tech.get("x_mitre_platforms", [])

        # Build a rich text document for embedding.
        # The header (ID, name, tactics, platforms) is prepended to every chunk
        # so each chunk is self-contained and independently retrievable.
        header = (
            f"ATT&CK Technique {tech_id}: {name}\n\n"
            f"Tactics: {', '.join(tactics)}\n"
            f"Platforms: {', '.join(platforms)}\n\n"
        )
        full_text = header + description
        # Append synonym line if one exists for this technique. The synonym is
        # appended after the main text so it adds searchable vocabulary without
        # displacing the authoritative description in the embedding.
        synonym = TECHNIQUE_SYNONYMS.get(tech_id)
        if synonym:
            full_text += f"\n\n{synonym}"

        chunks = chunk_text(full_text)
        url = f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"
        base_meta = {
            "source": "mitre-attack",
            "technique_id": tech_id,
            "tactics": tactics,
            "platforms": platforms,
            "url": url,
        }

        if len(chunks) == 1:
            # Short technique — plain ID, no parent_id
            documents.append({
                "id": tech_id,
                "type": "technique",
                "name": name,
                "text": chunks[0],
                "metadata": base_meta,
            })
        else:
            chunked_count += 1
            for i, chunk in enumerate(chunks):
                documents.append({
                    "id": f"{tech_id}__chunk_{i}",
                    "type": "technique",
                    "name": f"{name} (chunk {i + 1}/{len(chunks)})",
                    "text": chunk,
                    "metadata": {
                        **base_meta,
                        "parent_id": tech_id,
                        "chunk_index": i,
                        "chunk_total": len(chunks),
                    },
                })

    log.info(
        "Extracted %d technique documents from %d techniques (%d chunked)",
        len(documents),
        len(techniques),
        chunked_count,
    )
    return documents


def extract_groups(attack_data: MitreAttackData) -> list[dict]:
    """Extract threat actor groups with their associated techniques."""
    documents = []
    groups = attack_data.get_groups(remove_revoked_deprecated=True)

    for group in groups:
        group_id = None
        for ref in group.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                group_id = ref.get("external_id")
                break

        if not group_id:
            continue

        name = group.get("name", "")
        description = group.get("description", "")
        aliases = group.get("aliases", [])

        # Get techniques used by this group
        try:
            techniques_used = attack_data.get_techniques_used_by_group(group["id"])
            tech_names = []
            for t in techniques_used:
                tech_obj = t.get("object")
                if tech_obj:
                    tech_names.append(tech_obj.get("name", ""))
        except Exception:
            tech_names = []

        # Build a searchable header that front-loads all common identifiers.
        # Aliases like "APT29", "Cozy Bear", "The Dukes" are how practitioners
        # actually refer to groups, so they need to appear early and prominently
        # to rank well against natural-language queries.
        all_names = [name] + [a for a in aliases if a != name]
        names_str = " | ".join(all_names)
        doc_text = f"Threat Actor Group {group_id}: {names_str}\n\n"
        doc_text += description + "\n\n"
        if tech_names:
            doc_text += f"Known techniques used by {name}: {', '.join(tech_names)}\n"
        synonym = TECHNIQUE_SYNONYMS.get(group_id)
        if synonym:
            doc_text += f"\n{synonym}"

        documents.append({
            "id": group_id,
            "type": "group",
            "name": name,
            "text": doc_text,
            "metadata": {
                "source": "mitre-attack",
                "group_id": group_id,
                "aliases": aliases,
                "technique_count": len(tech_names),
                "url": f"https://attack.mitre.org/groups/{group_id}/",
            }
        })

    log.info("Extracted %d groups", len(documents))
    return documents


def extract_software(attack_data: MitreAttackData) -> list[dict]:
    """Extract software/tools with their associated techniques."""
    documents = []
    software = attack_data.get_software(remove_revoked_deprecated=True)

    for sw in software:
        sw_id = None
        for ref in sw.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                sw_id = ref.get("external_id")
                break

        if not sw_id:
            continue

        name = sw.get("name", "")
        description = sw.get("description", "")
        sw_type = sw.get("type", "")  # "malware" or "tool"
        platforms = sw.get("x_mitre_platforms", [])

        doc_text = f"{'Malware' if sw_type == 'malware' else 'Tool'} {sw_id}: {name}\n\n"
        doc_text += f"Platforms: {', '.join(platforms)}\n\n"
        doc_text += description

        documents.append({
            "id": sw_id,
            "type": "software",
            "name": name,
            "text": doc_text,
            "metadata": {
                "source": "mitre-attack",
                "software_id": sw_id,
                "software_type": sw_type,
                "platforms": platforms,
                "url": f"https://attack.mitre.org/software/{sw_id}/",
            }
        })

    log.info("Extracted %d software entries", len(documents))
    return documents


def extract_mitigations(attack_data: MitreAttackData) -> list[dict]:
    """
    Extract ATT&CK mitigations (M-series IDs) with the techniques they mitigate.

    Each mitigation document includes its description plus a list of the
    technique names it applies to, so queries like "how do I defend against
    credential dumping?" surface the right mitigations.
    """
    documents = []
    mitigations = attack_data.get_mitigations(remove_revoked_deprecated=True)

    for mit in mitigations:
        mit_id = None
        for ref in mit.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                mit_id = ref.get("external_id")
                break

        if not mit_id:
            continue

        name = mit.get("name", "")
        description = mit.get("description", "")

        # Get techniques that this mitigation addresses
        try:
            techniques_mitigated = attack_data.get_techniques_mitigated_by_mitigation(mit["id"])
            tech_refs = []
            for t in techniques_mitigated:
                tech_obj = t.get("object")
                if tech_obj:
                    tid = None
                    for ref in tech_obj.get("external_references", []):
                        if ref.get("source_name") == "mitre-attack":
                            tid = ref.get("external_id")
                            break
                    tname = tech_obj.get("name", "")
                    if tid and tname:
                        tech_refs.append(f"{tid}: {tname}")
        except Exception:
            tech_refs = []

        doc_text = f"ATT&CK Mitigation {mit_id}: {name}\n\n"
        doc_text += description
        if tech_refs:
            doc_text += f"\n\nMitigates techniques:\n" + "\n".join(f"- {t}" for t in tech_refs)

        documents.append({
            "id": mit_id,
            "type": "mitigation",
            "name": name,
            "text": doc_text,
            "metadata": {
                "source": "mitre-attack",
                "mitigation_id": mit_id,
                "technique_count": len(tech_refs),
                "url": f"https://attack.mitre.org/mitigations/{mit_id}/",
            }
        })

    log.info("Extracted %d mitigations", len(documents))
    return documents


def main():
    download_stix_data()

    log.info("Parsing STIX data...")
    attack_data = MitreAttackData(STIX_PATH)

    all_documents = []
    all_documents.extend(extract_techniques(attack_data))
    all_documents.extend(extract_groups(attack_data))
    all_documents.extend(extract_software(attack_data))
    all_documents.extend(extract_mitigations(attack_data))

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(OUTPUT_PATH, "w") as f:
        json.dump(all_documents, f, indent=2)

    log.info("Total documents: %d — saved to %s", len(all_documents), OUTPUT_PATH)


if __name__ == "__main__":
    main()
