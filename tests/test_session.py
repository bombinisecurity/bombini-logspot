import tempfile
import unittest
from pathlib import Path

from langchain_core.messages import AIMessage

from bombini_logspot.investigation.investigator import InvestigationResult
from bombini_logspot.session import Session
from tests.synthetic import build_tools


class StubInvestigator:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def investigate(self, group, question=None) -> InvestigationResult:
        self.calls.append(("investigate", group["index"], question))
        return InvestigationResult(
            report="FIRST REPORT",
            iterations=1,
            tool_calls=[],
            messages=[AIMessage(content="FIRST REPORT")],
        )

    def continue_(self, messages, question) -> InvestigationResult:
        self.calls.append(("continue", question))
        return InvestigationResult(
            report="SECOND REPORT",
            iterations=2,
            tool_calls=[],
            messages=[*messages, AIMessage(content="SECOND REPORT")],
        )


def reader(lines: list[str]):
    iterator = iter(lines)

    def read(prompt: str) -> str:
        try:
            return next(iterator)
        except StopIteration as exc:
            raise EOFError from exc

    return read


def build_summary(store, groups) -> dict:
    return {
        "log": "synthetic.log",
        "events": len(store),
        "processes": len(store.by_exec_id),
        "trigger_rules": 4,
        "candidates": 3,
        "groups": len(groups),
        "rules_loaded": 2,
        "unknown_rules": [],
    }


class SessionTest(unittest.TestCase):
    def make_session(
        self,
        lines: list[str],
        report_dir: Path | None = None,
    ) -> tuple[Session, StubInvestigator, list[str]]:
        store, _, tools = build_tools()
        stub = StubInvestigator()
        outputs: list[str] = []
        kwargs = {
            "output": outputs.append,
            "read_input": reader(lines),
        }

        if report_dir is not None:
            kwargs["report_dir"] = report_dir

        session = Session(
            tools.groups,
            stub,
            build_summary(store, tools.groups),
            **kwargs,
        )

        return session, stub, outputs

    def test_select_ask_save_reset(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.md"
            session, stub, outputs = self.make_session(
                [
                    "1",
                    "why?",
                    f"/save {path}",
                    "/reset",
                    "hello",
                    "/quit",
                ]
            )

            session.run()
            saved = path.read_text(encoding="utf-8")

        text = "\n".join(outputs)

        self.assertIn("FIRST REPORT", text)
        self.assertIn("SECOND REPORT", text)
        self.assertIn("Saved to", text)
        self.assertIn("Investigation reset.", text)
        self.assertIn("Select a group by number first", text)
        self.assertIn("[2 iteration(s), 0 tool call(s)]", text)
        self.assertEqual(
            stub.calls,
            [("investigate", 1, None), ("continue", "why?")],
        )
        self.assertEqual(saved, "SECOND REPORT")

    def test_default_save_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            session, _, _ = self.make_session(
                ["1", "/save", "/quit"],
                report_dir=Path(directory),
            )

            session.run()

            path = Path(directory) / "group-1.md"

            self.assertTrue(path.exists())
            self.assertEqual(path.read_text(encoding="utf-8"), "FIRST REPORT")

    def test_save_without_report(self) -> None:
        session, _, outputs = self.make_session(["/save", "/quit"])

        session.run()

        self.assertIn("Nothing to save yet", "\n".join(outputs))

    def test_candidates_filter(self) -> None:
        session, _, outputs = self.make_session(["/candidates GtfobinsShellEscape", "/quit"])

        session.run()

        text = "\n".join(outputs)

        self.assertIn("Groups: 1", text)
        self.assertIn("xargs", text)

    def test_candidates_without_matches(self) -> None:
        session, _, outputs = self.make_session(["/candidates MissingRule", "/quit"])

        session.run()

        self.assertIn("No candidate groups match.", "\n".join(outputs))

    def test_unknown_group_and_command(self) -> None:
        session, _, outputs = self.make_session(["99", "/bogus", "/help", "/quit"])

        session.run()

        text = "\n".join(outputs)

        self.assertIn("No group 99", text)
        self.assertIn("Unknown command: /bogus", text)
        self.assertIn("Commands:", text)

    def test_eof_stops(self) -> None:
        session, _, outputs = self.make_session([])

        session.run()

        self.assertTrue(outputs)

    def test_overview_is_printed(self) -> None:
        session, _, outputs = self.make_session([])

        session.run()

        text = "\n".join(outputs)

        self.assertIn("Log: synthetic.log", text)
        self.assertIn("Candidates: 3", text)


if __name__ == "__main__":
    unittest.main()
