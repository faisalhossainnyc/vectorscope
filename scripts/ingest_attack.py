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
import os
from mitreattack.stix20 import MitreAttackData


DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
STIX_PATH = os.path.join(DATA_DIR, "enterprise-attack.json")
OUTPUT_PATH = os.path.join(DATA_DIR, "attack_documents.json")


def download_stix_data():
    """Download ATT&CK STIX bundle if not already cached."""
    if os.path.exists(STIX_PATH):
        print(f"[*] STIX data already cached at {STIX_PATH}")
        return

    print("[*] Downloading ATT&CK STIX data...")
    import requests
    resp = requests.get(STIX_URL, timeout=120)
    resp.raise_for_status()

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(STIX_PATH, "w") as f:
        f.write(resp.text)
    print(f"[+] Saved STIX data ({len(resp.text) // 1024} KB)")


def extract_techniques(attack_data: MitreAttackData) -> list[dict]:
    """Extract all techniques with their metadata."""
    documents = []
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

        # Build a rich text document for embedding
        doc_text = f"ATT&CK Technique {tech_id}: {name}\n\n"
        doc_text += f"Tactics: {', '.join(tactics)}\n"
        doc_text += f"Platforms: {', '.join(platforms)}\n\n"
        doc_text += description

        documents.append({
            "id": tech_id,
            "type": "technique",
            "name": name,
            "text": doc_text,
            "metadata": {
                "source": "mitre-attack",
                "technique_id": tech_id,
                "tactics": tactics,
                "platforms": platforms,
                "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/",
            }
        })

    print(f"[+] Extracted {len(documents)} techniques")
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

        doc_text = f"Threat Actor Group {group_id}: {name}\n\n"
        if aliases:
            doc_text += f"Also known as: {', '.join(aliases)}\n\n"
        doc_text += description + "\n\n"
        if tech_names:
            doc_text += f"Known techniques: {', '.join(tech_names)}\n"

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

    print(f"[+] Extracted {len(documents)} groups")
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

    print(f"[+] Extracted {len(documents)} software entries")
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

    print(f"[+] Extracted {len(documents)} mitigations")
    return documents


def main():
    download_stix_data()

    print("[*] Parsing STIX data...")
    attack_data = MitreAttackData(STIX_PATH)

    all_documents = []
    all_documents.extend(extract_techniques(attack_data))
    all_documents.extend(extract_groups(attack_data))
    all_documents.extend(extract_software(attack_data))
    all_documents.extend(extract_mitigations(attack_data))

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(OUTPUT_PATH, "w") as f:
        json.dump(all_documents, f, indent=2)

    print(f"\n[+] Total documents: {len(all_documents)}")
    print(f"[+] Saved to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
