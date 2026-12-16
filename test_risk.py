import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


def run_cli(inventory="inventory.example.json", catalog="advisories.example.json", *flags):
    return subprocess.run([sys.executable, str(HERE / "risk_report.py"), str(inventory), str(catalog),
                           *flags], cwd=HERE, capture_output=True, text=True, check=False)


class CLITests(unittest.TestCase):
    def test_default_human_view(self):
        result = run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertIn("2 flagged, 3 unknown, 1 no_catalog_match", result.stdout)
        self.assertIn("fixed boundary 1.10.0", result.stdout)

    def test_numeric_comparison_and_exclusive_fixed_boundary(self):
        data = json.loads(run_cli("inventory.example.json", "advisories.example.json", "--json").stdout)
        rows = {(row["package"], row["version"]): row for row in data["results"]}
        self.assertEqual(rows["imagine-reports", "1.10.0"]["status"], "no_catalog_match")
        self.assertEqual([x["id"] for x in rows["imagine-reports", "1.9.0"]["advisories"]],
                         ["lab-001", "lab-002"])
        self.assertEqual(rows["imagine-invoice", "2.0.0"]["status"], "flagged")
        self.assertEqual(data["results"][0]["package"], "imagine-reports")

    def test_unknown_flags_distinguish_coverage_and_version(self):
        data = json.loads(run_cli("inventory.example.json", "advisories.example.json", "--json").stdout)
        unknown = {x["package"]: x["reasons"] for x in data["results"] if x["status"] == "unknown"}
        self.assertEqual(unknown, {"imagine-metrics": ["catalog_unavailable"],
                                   "imagine-parser": ["unsupported_version"],
                                   "imagine-unknown": ["catalog_absent"]})

    def test_gate_fails_on_high_and_unknown(self):
        result = run_cli("inventory.example.json", "advisories.example.json", "--gate")
        self.assertEqual(result.returncode, 1)
        self.assertIn("2 flagged", result.stdout)

    def with_documents(self, inventory, catalog, *flags):
        with tempfile.TemporaryDirectory() as temp:
            first, second = Path(temp) / "inventory.json", Path(temp) / "catalog.json"
            first.write_text(json.dumps(inventory), encoding="utf-8")
            second.write_text(json.dumps(catalog), encoding="utf-8")
            return run_cli(first, second, *flags)

    def test_unknown_on_wrong_ecosystem_alone_blocks(self):
        item = {"ecosystem": "a", "package": "demo", "version": "1.0.0", "scope": "runtime"}
        coverage = {"ecosystem": "b", "package": "demo", "status": "checked"}
        result = self.with_documents({"dependencies": [item]}, {"coverage": [coverage]}, "--gate")
        self.assertEqual(result.returncode, 1)
        self.assertIn("catalog_absent", result.stdout)

    def test_gate_allows_medium_alone(self):
        item = {"ecosystem": "a", "package": "demo", "version": "1.0.0", "scope": "runtime"}
        advisory = {"id": "lab-x", "severity": "medium", "introduced": "0.0.0", "fixed": "2.0.0"}
        coverage = {"ecosystem": "a", "package": "demo", "status": "checked", "advisories": [advisory]}
        result = self.with_documents({"dependencies": [item]}, {"coverage": [coverage]}, "--gate")
        self.assertEqual(result.returncode, 0)
        self.assertIn("1 flagged", result.stdout)

    def test_invalid_range_fails_closed(self):
        advisory = {"id": "lab-x", "severity": "critical", "introduced": "2.0.0", "fixed": "1.0.0"}
        coverage = {"ecosystem": "a", "package": "demo", "status": "checked", "advisories": [advisory]}
        result = self.with_documents({"dependencies": []}, {"coverage": [coverage]}, "--gate")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("increasing numeric", result.stderr)

    def test_duplicate_inventory_and_unavailable_with_advisory_rejected(self):
        item = {"ecosystem": "a", "package": "demo", "version": "1.0.0", "scope": "runtime"}
        duplicate = self.with_documents({"dependencies": [item, item]}, {"coverage": []})
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn("duplicate inventory", duplicate.stderr)
        coverage = {"ecosystem": "a", "package": "demo", "status": "unavailable", "advisories": [{}]}
        invalid = self.with_documents({"dependencies": [item]}, {"coverage": [coverage]})
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("unavailable coverage", invalid.stderr)
