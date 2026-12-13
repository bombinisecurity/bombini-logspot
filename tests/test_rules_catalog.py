import tempfile
import unittest
from pathlib import Path

from bombini_logspot.rules.catalog import RuleCatalog
from tests.dataset import ROOT

RULES = ROOT / "tests" / "fixtures" / "rules"


class RuleCatalogTest(unittest.TestCase):
    def test_loads_rules_lists_and_macros(self) -> None:
        catalog = RuleCatalog(RULES)

        self.assertEqual(len(catalog), 2)
        self.assertTrue(catalog.has_rule("TestRule"))
        self.assertTrue(catalog.has_rule("AnotherRule"))
        self.assertFalse(catalog.has_rule("IgnoredConfigRule"))

        rule = catalog.get_rule("TestRule")

        self.assertEqual(rule["name"], "TestRule")
        self.assertEqual(rule["hook"], "bprm_check")
        self.assertEqual(rule["scope"], "name in shells")
        self.assertEqual(rule["event"], "euid == 0")
        self.assertTrue(rule["hook_enabled"])
        self.assertEqual(rule["sandbox"], {"enabled": False})
        self.assertEqual(rule["source"], "test.yaml")

        self.assertEqual(catalog.get_lists()[0]["list"], "shells")
        self.assertEqual(catalog.get_lists()[0]["items"], ["bash", "sh"])
        self.assertEqual(catalog.get_macros()[0]["macro"], "root")

    def test_get_rules_preserves_requested_order(self) -> None:
        catalog = RuleCatalog(RULES)

        rules = catalog.get_rules(["AnotherRule", "TestRule", "Missing"])

        self.assertEqual(
            [rule["name"] for rule in rules],
            ["AnotherRule", "TestRule"],
        )
        self.assertIsNone(catalog.get_rule("Missing"))

    def test_missing_directory(self) -> None:
        with self.assertRaises(NotADirectoryError):
            RuleCatalog(ROOT / "tests" / "missing-rules")

    def test_ambiguous_rule_name(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            for name in ("one.yaml", "two.yaml"):
                (root / name).write_text(
                    "hook:\n  rules:\n    - rule: Same\n      scope: true\n      event: true\n",
                    encoding="utf-8",
                )

            catalog = RuleCatalog(root)

            with self.assertRaisesRegex(ValueError, "Ambiguous"):
                catalog.get_rule("Same")

    def test_rule_without_name_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bad.yaml").write_text(
                "hook:\n  rules:\n    - scope: true\n",
                encoding="utf-8",
            )

            with self.assertRaises(ValueError):
                RuleCatalog(root)

    def test_non_mapping_document_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bad.yaml").write_text("- a\n- b\n", encoding="utf-8")

            with self.assertRaises(ValueError):
                RuleCatalog(root)

    def test_empty_document_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "empty.yaml").write_text("", encoding="utf-8")

            catalog = RuleCatalog(root)

            self.assertEqual(len(catalog), 0)


if __name__ == "__main__":
    unittest.main()
