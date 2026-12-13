import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from bombini_logspot.cli import main
from tests.dataset import DATASET, ROOT

RULES = ROOT / "tests" / "fixtures" / "rules"


def run_cli(*argv: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()

    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(["triage", *argv])

    return code, stdout.getvalue(), stderr.getvalue()


class TriageCommandTest(unittest.TestCase):
    def test_json_output(self) -> None:
        code, stdout, stderr = run_cli("--log", str(DATASET), "--json")

        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")

        payload = json.loads(stdout)

        self.assertEqual(payload["events"], 2509)
        self.assertEqual(payload["processes"], 1328)
        self.assertEqual(payload["trigger_rules"], 29)
        self.assertEqual(payload["candidates"], 120)
        self.assertEqual(payload["group_count"], 48)
        self.assertEqual(len(payload["groups"]), 48)
        self.assertIsNone(payload["rules_loaded"])
        self.assertEqual(payload["unknown_rules"], [])

        group = payload["groups"][0]

        self.assertEqual(group["index"], 1)
        self.assertEqual(group["count"], 36)
        self.assertEqual(group["rules"], ["FileCreatedInDev"])
        self.assertEqual(group["process"]["filename"], "dash")
        self.assertIn("candidates", group)

    def test_text_output(self) -> None:
        code, stdout, _ = run_cli("--log", str(DATASET))

        self.assertEqual(code, 0)
        self.assertIn("Events: 2509", stdout)
        self.assertIn("Candidates: 120", stdout)
        self.assertIn("Groups: 48", stdout)
        self.assertIn("RULES", stdout)
        self.assertIn("PROCESS", stdout)
        self.assertIn("GtfobinsShellEscape", stdout)
        self.assertIn("byobu-status", stdout)

    def test_rule_filter(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--rule",
            "GtfobinsShellEscape",
            "--json",
        )

        self.assertEqual(code, 0)

        payload = json.loads(stdout)

        self.assertEqual(payload["candidates"], 1)
        self.assertEqual(payload["group_count"], 1)
        self.assertEqual(
            payload["groups"][0]["rules"],
            ["GtfobinsShellEscape"],
        )

    def test_exclude_rule_filter(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--exclude-rule",
            "FileCreatedInDev",
            "--json",
        )

        self.assertEqual(code, 0)

        payload = json.loads(stdout)

        self.assertLess(payload["candidates"], 120)
        self.assertGreater(payload["candidates"], 0)

        for group in payload["groups"]:
            self.assertNotIn("FileCreatedInDev", group["rules"])

    def test_exclude_keeps_other_rules_of_the_same_process(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--exclude-rule",
            "FileCreatedInDev",
            "--json",
        )

        self.assertEqual(code, 0)

        payload = json.loads(stdout)

        self.assertEqual(payload["trigger_rules"], 28)

        runc = [
            group
            for group in payload["groups"]
            if group["process"]["filename"] == "runc" and "SetuidToRoot" in group["rules"]
        ]

        self.assertEqual(len(runc), 1)
        self.assertEqual(
            runc[0]["rules"],
            ["SetgidToRoot", "SetuidToRoot"],
        )

    def test_filters_can_remove_everything(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--rule",
            "FileCreatedInDev",
            "--exclude-rule",
            "FileCreatedInDev",
        )

        self.assertEqual(code, 1)
        self.assertIn("No candidates found.", stdout)

    def test_json_no_matches(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--rule",
            "DoesNotExist",
            "--json",
        )

        self.assertEqual(code, 1)

        payload = json.loads(stdout)

        self.assertEqual(payload["candidates"], 0)
        self.assertEqual(payload["groups"], [])

    def test_unknown_rules_are_reported(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--json",
        )

        self.assertEqual(code, 0)

        payload = json.loads(stdout)

        self.assertEqual(payload["rules_loaded"], 2)
        self.assertEqual(len(payload["unknown_rules"]), 29)
        self.assertNotIn("TestRule", payload["unknown_rules"])

    def test_text_reports_unknown_rules(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
        )

        self.assertEqual(code, 0)
        self.assertIn("Rules catalog: 2 loaded", stdout)
        self.assertIn("not in catalog", stdout)

    def test_missing_log_is_a_clean_error(self) -> None:
        code, _, stderr = run_cli("--log", str(DATASET.parent / "missing.log"))

        self.assertEqual(code, 2)
        self.assertTrue(stderr.startswith("error:"))

    def test_missing_rules_directory_is_a_clean_error(self) -> None:
        code, _, stderr = run_cli(
            "--log",
            str(DATASET),
            "--rules",
            str(DATASET),
        )

        self.assertEqual(code, 2)
        self.assertTrue(stderr.startswith("error:"))

    def test_negative_depth_is_a_clean_error(self) -> None:
        code, _, stderr = run_cli(
            "--log",
            str(DATASET),
            "--ancestor-depth",
            "-1",
        )

        self.assertEqual(code, 2)
        self.assertIn("non-negative", stderr)

    def test_candidate_depths_are_reported(self) -> None:
        code, stdout, _ = run_cli(
            "--log",
            str(DATASET),
            "--ancestor-depth",
            "2",
            "--descendant-depth",
            "0",
            "--rule",
            "GtfobinsShellEscape",
            "--json",
        )

        self.assertEqual(code, 0)

        candidate = json.loads(stdout)["groups"][0]["candidates"][0]

        self.assertEqual(len(candidate["ancestors"]), 2)
        self.assertEqual(candidate["descendants"], [])


if __name__ == "__main__":
    unittest.main()
