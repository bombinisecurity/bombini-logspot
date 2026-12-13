from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from langchain_core.messages import BaseMessage

from bombini_logspot.investigation.investigator import InvestigationResult
from bombini_logspot.investigation.report import parse_assessment
from bombini_logspot.presentation import format_triage_table


class InvestigatorLike(Protocol):
    def investigate(
        self,
        group: dict[str, Any],
        question: str | None = None,
    ) -> InvestigationResult: ...

    def continue_(
        self,
        messages: list[BaseMessage],
        question: str,
    ) -> InvestigationResult: ...


HELP_TEXT = """Commands:
  <number>              investigate the candidate group with that number
  <text>                ask a follow-up question about the current group
  /candidates [rule]    list candidate groups, optionally filtered by rule
  /save [path]          save the last report as Markdown
  /reset                forget the current investigation
  /quit                 leave the session"""


class Session:
    def __init__(
        self,
        groups: list[dict[str, Any]],
        investigator: InvestigatorLike,
        summary: dict[str, Any],
        *,
        output: Callable[[str], None] = print,
        read_input: Callable[[str], str] = input,
        report_dir: Path = Path("reports"),
    ) -> None:
        self.groups = groups
        self.investigator = investigator
        self.summary = summary
        self.output = output
        self.read_input = read_input
        self.report_dir = report_dir

        self.history: list[BaseMessage] | None = None
        self.history_group: dict[str, Any] | None = None
        self.last_report: str | None = None

    def run(self) -> None:
        self.output(format_triage_table(self.groups, self.summary))
        self.output("")
        self.output("Type a group number to investigate, ask a follow-up question, or /help.")

        while True:
            try:
                line = self.read_input("logspot> ")
            except (EOFError, KeyboardInterrupt):
                self.output("")
                break

            line = line.strip()

            if not line:
                continue

            if line.startswith("/"):
                if not self._command(line):
                    break
            elif line.isdigit():
                self._select(int(line))
            else:
                self._ask(line)

    def _select(self, index: int) -> None:
        group = next(
            (group for group in self.groups if group["index"] == index),
            None,
        )

        if group is None:
            if self.groups:
                self.output(f"No group {index}. Available: 1..{len(self.groups)}.")
            else:
                self.output("No candidate groups were found.")
            return

        self.output(f"Investigating group {group['index']}: {', '.join(group['rules'])}")

        try:
            result = self.investigator.investigate(group)
        except KeyboardInterrupt:
            self.output("Investigation interrupted.")
            return
        except Exception as exc:
            self.output(f"Investigation failed: {type(exc).__name__}: {exc}")
            return

        self.history = result.messages
        self.history_group = group
        self.last_report = result.report
        self._print_result(result)

    def _ask(self, question: str) -> None:
        if self.history is None or self.history_group is None:
            self.output("Select a group by number first, or use /candidates.")
            return

        try:
            result = self.investigator.continue_(self.history, question)
        except KeyboardInterrupt:
            self.output("Investigation interrupted.")
            return
        except Exception as exc:
            self.output(f"Investigation failed: {type(exc).__name__}: {exc}")
            return

        self.history = result.messages
        self.last_report = result.report
        self._print_result(result, expect_header=False)

    def _print_result(
        self,
        result: InvestigationResult,
        *,
        expect_header: bool = True,
    ) -> None:
        self.output("")
        self.output(result.report.strip() or "(no report)")
        self.output("")

        assessment = parse_assessment(result.report)

        if assessment is not None:
            self.output(f"[{assessment.verdict}, confidence {assessment.confidence}]")
        elif expect_header:
            self.output("warning: report header is missing or invalid")

        notes = [
            f"{result.iterations} iteration(s)",
            f"{len(result.tool_calls)} tool call(s)",
        ]

        if result.hit_limit:
            notes.append("tool budget exhausted")

        if result.final_tools_disabled:
            notes.append("final answer produced with tools disabled")

        self.output("[" + ", ".join(notes) + "]")
        self.output("Ask a follow-up question, or use /save to write the report.")

    def _command(self, line: str) -> bool:
        parts = line.split(maxsplit=1)
        command = parts[0]
        argument = parts[1].strip() if len(parts) > 1 else ""

        if command in {"/quit", "/exit"}:
            return False

        if command == "/help":
            self.output(HELP_TEXT)
            return True

        if command == "/candidates":
            self._list_candidates(argument)
            return True

        if command == "/reset":
            self.history = None
            self.history_group = None
            self.last_report = None
            self.output("Investigation reset.")
            return True

        if command == "/save":
            self._save(argument)
            return True

        self.output(f"Unknown command: {command}")
        self.output(HELP_TEXT)
        return True

    def _list_candidates(self, rule: str) -> None:
        groups = self.groups

        if rule:
            groups = [group for group in groups if rule in group["rules"]]

        if not groups:
            self.output("No candidate groups match.")
            return

        summary = {
            **self.summary,
            "groups": len(groups),
            "candidates": sum(group["count"] for group in groups),
        }
        self.output(format_triage_table(groups, summary))

    def _save(self, argument: str) -> None:
        if not self.last_report:
            self.output("Nothing to save yet. Investigate a group first.")
            return

        if argument:
            path = Path(argument)
        elif self.history_group is not None:
            path = self.report_dir / f"group-{self.history_group['index']}.md"
        else:
            path = self.report_dir / "report.md"

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(self.last_report, encoding="utf-8")
        except OSError as exc:
            self.output(f"Could not save the report: {exc}")
            return

        self.output(f"Saved to {path}")
