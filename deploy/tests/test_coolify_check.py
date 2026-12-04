"""coolify_check.py: version order, advisory ranges and the log line (no network: the GitHub data is given here).
    py -3 -m unittest discover -s deploy/tests -v
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import coolify_check  # noqa: E402


def advisory(ghsa: str, vulnerable: str, patched: str = "", severity: str = "high") -> dict:
    return {"ghsa_id": ghsa, "severity": severity,
            "vulnerabilities": [{"vulnerable_version_range": vulnerable, "patched_versions": patched}]}


class CoolifyCheck(unittest.TestCase):
    def test_versions_order_betas_before_the_release(self):
        order = ["4.0.0-beta.420.6", "4.0.0-beta.436", "v4.7.10-rc.1", "4.7.10", "4.7.11", "4.10.0"]
        self.assertEqual(order, sorted(order, key=coolify_check.version_key))

    def test_a_range_needs_every_constraint(self):
        self.assertTrue(coolify_check.in_range("4.1.0", ">= 4.0.0, < 4.1.1"))
        self.assertFalse(coolify_check.in_range("4.7.10", ">= 4.0.0, < 4.1.1"))
        self.assertTrue(coolify_check.in_range("4.0.0-beta.420.6", "v4.0.0-beta.420.6"))

    def test_a_patched_version_is_not_affected_even_when_the_range_has_no_end(self):
        # CVE-2025-22605: vulnerable '>= 4.0.0-beta.18', patched '>= v4.0.0-beta.253 '
        old = advisory("GHSA-old", ">= 4.0.0-beta.18", ">= v4.0.0-beta.253 ", "critical")
        self.assertEqual([], coolify_check.affecting([old], "4.7.10"))
        self.assertEqual(["GHSA-old (critical)"], coolify_check.affecting([old], "4.0.0-beta.200"))
        self.assertEqual([], coolify_check.affecting([advisory("GHSA-bare", "< 4.4.0", "4.4.0")], "4.4.0"))

    def test_an_unreadable_range_is_reported_for_a_manual_check(self):
        self.assertEqual(["GHSA-odd (low)"], coolify_check.affecting([advisory("GHSA-odd", "~4.x", "", "low")], "4.7.10"))

    def test_the_log_line_warns_on_a_newer_release_and_marks_security_notes(self):
        releases = [{"tag_name": "v4.7.12", "body": "Fixes a security issue"}, {"tag_name": "v4.7.11", "body": "UI"},
                    {"tag_name": "v4.8.0-beta.1", "prerelease": True, "body": ""}, {"tag_name": "v4.7.10", "body": ""}]
        line = coolify_check.summarize("4.7.10", releases, [])
        self.assertIn("newer v4.7.12*, v4.7.11", line)
        self.assertIn("WARNING", line)
        self.assertNotIn("beta", line)

    def test_the_latest_version_without_advisories_gives_no_warning(self):
        line = coolify_check.summarize("4.7.10", [{"tag_name": "v4.7.10", "body": ""}], [advisory("GHSA-x", "< 4.1.1")])
        self.assertEqual("coolify 4.7.10: latest", line)


if __name__ == "__main__":
    unittest.main()
