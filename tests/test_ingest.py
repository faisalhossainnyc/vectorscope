"""
Tests for ingestion scripts.

Covers pure parsing logic — no network calls, no filesystem side effects.
"""

import sys
import os
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scripts.ingest_kev import parse_kev_entry


# ── parse_kev_entry ──────────────────────────────────────────────────────────

def _valid_entry(**overrides) -> dict:
    """Build a valid KEV entry dict, with optional field overrides."""
    base = {
        "cveID": "CVE-2021-44228",
        "vendorProject": "Apache",
        "product": "Log4j",
        "vulnerabilityName": "Apache Log4j Remote Code Execution",
        "dateAdded": "2021-12-10",
        "shortDescription": "A remote code execution vulnerability in Apache Log4j.",
        "requiredAction": "Apply updates per vendor instructions.",
        "dueDate": "2021-12-24",
        "knownRansomwareCampaignUse": "Known",
    }
    base.update(overrides)
    return base


class TestParseKevEntry:
    def test_valid_entry_returns_dict(self):
        result = parse_kev_entry(_valid_entry())
        assert result is not None
        assert isinstance(result, dict)

    def test_id_has_kev_prefix(self):
        result = parse_kev_entry(_valid_entry())
        assert result["id"] == "KEV-CVE-2021-44228"

    def test_type_is_kev(self):
        result = parse_kev_entry(_valid_entry())
        assert result["type"] == "kev"

    def test_name_is_vulnerability_name(self):
        result = parse_kev_entry(_valid_entry())
        assert result["name"] == "Apache Log4j Remote Code Execution"

    def test_text_contains_cve_id(self):
        result = parse_kev_entry(_valid_entry())
        assert "CVE-2021-44228" in result["text"]

    def test_text_contains_description(self):
        result = parse_kev_entry(_valid_entry())
        assert "remote code execution" in result["text"]

    def test_text_contains_vendor_product(self):
        result = parse_kev_entry(_valid_entry())
        assert "Apache" in result["text"]
        assert "Log4j" in result["text"]

    def test_ransomware_known_appears_in_text(self):
        result = parse_kev_entry(_valid_entry(knownRansomwareCampaignUse="Known"))
        assert "Ransomware" in result["text"]

    def test_ransomware_unknown_absent_from_text(self):
        result = parse_kev_entry(_valid_entry(knownRansomwareCampaignUse="Unknown"))
        assert "Ransomware" not in result["text"]

    def test_metadata_has_expected_fields(self):
        result = parse_kev_entry(_valid_entry())
        meta = result["metadata"]
        assert meta["source"] == "cisa_kev"
        assert meta["cve_id"] == "CVE-2021-44228"
        assert meta["vendor"] == "Apache"
        assert meta["product"] == "Log4j"
        assert "url" in meta

    def test_missing_cve_id_returns_none(self):
        assert parse_kev_entry(_valid_entry(cveID="")) is None

    def test_missing_description_returns_none(self):
        assert parse_kev_entry(_valid_entry(shortDescription="")) is None

    def test_whitespace_only_cve_id_returns_none(self):
        assert parse_kev_entry(_valid_entry(cveID="   ")) is None

    def test_alias_appended_for_known_cve(self):
        """CVE-2021-44228 has a CVE_ALIASES entry — it should appear in text."""
        result = parse_kev_entry(_valid_entry(cveID="CVE-2021-44228"))
        assert "Log4Shell" in result["text"]

    def test_no_alias_for_unknown_cve(self):
        """A CVE without an alias entry should not have 'Also known as' text."""
        result = parse_kev_entry(_valid_entry(cveID="CVE-9999-99999"))
        assert "Also known as" not in result["text"]

    def test_name_falls_back_to_cve_id(self):
        """If vulnerabilityName is empty, name should fall back to CVE ID."""
        result = parse_kev_entry(_valid_entry(vulnerabilityName=""))
        assert result["name"] == "CVE-2021-44228"


# ── ingest_cve.main() failure path ──────────────────────────────────────────

class TestIngestCveFailure:
    def test_empty_fetch_returns_false(self):
        """If no CVEs are fetched, main() should return False."""
        from scripts.ingest_cve import main as ingest_cve_main
        with patch("scripts.ingest_cve.fetch_cves", return_value=[]):
            result = ingest_cve_main()
        assert result is False

    def test_successful_fetch_returns_true(self, tmp_path):
        """A successful fetch with parseable CVEs should return True."""
        from scripts.ingest_cve import main as ingest_cve_main
        fake_cve = {
            "cve": {
                "id": "CVE-2024-00001",
                "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
                "metrics": {},
                "weaknesses": [],
                "configurations": [],
            }
        }
        with patch("scripts.ingest_cve.fetch_cves", return_value=[fake_cve]), \
             patch("scripts.ingest_cve.OUTPUT_PATH", str(tmp_path / "cve_documents.json")):
            result = ingest_cve_main()
        assert result is True


# ── ingest_attack.main() failure path ────────────────────────────────────────

class TestIngestAttackFailure:
    def test_download_failure_returns_false(self):
        """If STIX download fails, main() should return False."""
        from scripts.ingest_attack import main as ingest_attack_main
        with patch("scripts.ingest_attack.download_stix_data", side_effect=Exception("Network error")):
            result = ingest_attack_main()
        assert result is False
