import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import workspace_guard as wg


class TestWorkspaceGuard(unittest.TestCase):
    def test_google_workspace_strong_posture(self) -> None:
        fixtures = {
            ("example.com", "MX"): ["1 aspmx.l.google.com.", "5 alt1.aspmx.l.google.com."],
            ("example.com", "TXT"): ["v=spf1 include:_spf.google.com -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        }
        res = wg.evaluate_domain("https://example.com/pricing", resolver=lambda n, t: fixtures.get((n, t), []))
        self.assertEqual(res["domain"], "example.com")
        self.assertEqual(res["provider"], "google_workspace")
        self.assertEqual(res["dmarc_policy"], "reject")
        self.assertEqual(res["posture_score_100"], 100)

    def test_duplicate_spf_and_missing_dmarc_flagged(self) -> None:
        fixtures = {
            ("dup.io", "MX"): ["10 mx.outlook.com."],
            ("dup.io", "TXT"): ["v=spf1 include:spf.protection.outlook.com ~all", "v=spf1 include:other.net ~all"],
            ("_dmarc.dup.io", "TXT"): [],
        }
        res = wg.evaluate_domain("dup.io", resolver=lambda n, t: fixtures.get((n, t), []))
        self.assertEqual(res["provider"], "microsoft_365")
        self.assertEqual(res["spf_count"], 2)
        self.assertEqual(res["dmarc_policy"], "missing")
        self.assertLess(res["posture_score_100"], 60)

    def test_invalid_domain_rejected(self) -> None:
        with self.assertRaises(ValueError):
            wg.normalize_domain("not_a_domain")

    def test_markdown_format(self) -> None:
        md = wg.format_markdown([
            {
                "domain": "example.com",
                "provider": "google_workspace",
                "mx_count": 2,
                "spf_count": 1,
                "dmarc_policy": "quarantine",
                "posture_score_100": 95,
                "notes": [],
            }
        ])
        self.assertIn("google_workspace", md)
        self.assertIn("95/100", md)


if __name__ == "__main__":
    unittest.main()
