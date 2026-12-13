import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from langchain_core.messages import AIMessage

from bombini_logspot.cli import main
from tests.dataset import DATASET, ROOT
from tests.fake_llm import ScriptedChatModel

RULES = ROOT / "tests" / "fixtures" / "rules"
CLONE_EXEC_ID = "MjgwNDY3OjY3NDc5Mjg5NTQ5NzI2OQ"


def run_cli(*argv: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()

    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(list(argv))

    return code, stdout.getvalue(), stderr.getvalue()


def run_with_model(*argv: str, report: str = "REPORT") -> tuple[int, str, str]:
    model = ScriptedChatModel(responses=[AIMessage(content=report)])

    with patch("bombini_logspot.cli.create_llm", return_value=model):
        return run_cli(*argv)


class InvestigateCommandTest(unittest.TestCase):
    def test_group_selection(self) -> None:
        code, stdout, _ = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--group",
            "12",
        )

        self.assertEqual(code, 0)
        self.assertIn("REPORT", stdout)
        self.assertIn("[1 iteration(s), 0 tool call(s)]", stdout)

    def test_json_output(self) -> None:
        code, stdout, _ = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--group",
            "12",
            "--json",
        )

        self.assertEqual(code, 0)

        payload = json.loads(stdout)

        self.assertEqual(payload["group"]["index"], 12)
        self.assertEqual(payload["group"]["rules"], ["GtfobinsShellEscape"])
        self.assertEqual(payload["report"], "REPORT")
        self.assertEqual(payload["iterations"], 1)
        self.assertEqual(payload["tool_calls"], [])
        self.assertFalse(payload["hit_limit"])
        self.assertIsNone(payload["assessment"])
        self.assertIsNone(payload["confidence"])
        self.assertFalse(payload["report_format_valid"])

    def test_json_output_with_assessment(self) -> None:
        code, stdout, stderr = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--group",
            "12",
            "--json",
            report="ASSESSMENT: SUSPICIOUS\nCONFIDENCE: MEDIUM\n\n1. Summary\n",
        )

        self.assertEqual(code, 0)
        self.assertNotIn("header is missing", stderr)

        payload = json.loads(stdout)

        self.assertEqual(payload["assessment"], "SUSPICIOUS")
        self.assertEqual(payload["confidence"], "MEDIUM")
        self.assertTrue(payload["report_format_valid"])

    def test_missing_header_warns(self) -> None:
        code, _, stderr = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--group",
            "12",
        )

        self.assertEqual(code, 0)
        self.assertIn("report header is missing or invalid", stderr)

    def test_retry_options_are_accepted(self) -> None:
        code, _, _ = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--group",
            "12",
            "--retries",
            "0",
            "--retry-delay",
            "0.1",
        )

        self.assertEqual(code, 0)

    def test_rule_selection(self) -> None:
        code, stdout, _ = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--rule",
            "GtfobinsShellEscape",
        )

        self.assertEqual(code, 0)
        self.assertIn("REPORT", stdout)

    def test_exec_id_selection(self) -> None:
        code, stdout, _ = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--exec-id",
            CLONE_EXEC_ID,
        )

        self.assertEqual(code, 0)
        self.assertIn("REPORT", stdout)

    def test_rule_with_multiple_groups_is_rejected(self) -> None:
        code, _, stderr = run_cli(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--rule",
            "FileCreatedInDev",
        )

        self.assertEqual(code, 2)
        self.assertIn("several groups", stderr)

    def test_missing_group(self) -> None:
        code, _, stderr = run_cli(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--group",
            "999",
        )

        self.assertEqual(code, 2)
        self.assertIn("No group 999", stderr)

    def test_save_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.md"
            code, stdout, stderr = run_with_model(
                "investigate",
                "--log",
                str(DATASET),
                "--rules",
                str(RULES),
                "--group",
                "12",
                "--save",
                str(path),
            )

            self.assertEqual(code, 0)
            self.assertIn("REPORT", stdout)
            self.assertIn("Saved to", stderr)
            self.assertEqual(
                path.read_text(encoding="utf-8"),
                "REPORT",
            )

    def test_invalid_iteration_budget(self) -> None:
        code, _, stderr = run_with_model(
            "investigate",
            "--log",
            str(DATASET),
            "--rules",
            str(RULES),
            "--group",
            "12",
            "--max-iterations",
            "0",
        )

        self.assertEqual(code, 2)
        self.assertIn("max_iterations", stderr)


if __name__ == "__main__":
    unittest.main()
