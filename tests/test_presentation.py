import unittest

from bombini_logspot.presentation import (
    describe_process,
    format_timestamp,
    format_triage_table,
    truncate,
)


def group(**overrides):
    value = {
        "index": 1,
        "rules": ["R"],
        "process": {"filename": "bash", "args": "-c true"},
        "target_binary": None,
        "timestamp": "2026-11-22T13:55:13.203Z",
        "blocked": False,
        "count": 1,
    }
    value.update(overrides)
    return value


SUMMARY = {
    "log": "events.jsonl",
    "events": 10,
    "processes": 5,
    "trigger_rules": 1,
    "candidates": 1,
    "groups": 1,
    "rules_loaded": None,
    "unknown_rules": [],
}


class ProcessDescriptionTest(unittest.TestCase):
    def test_missing_process(self) -> None:
        self.assertEqual(describe_process(None), "?")
        self.assertEqual(describe_process({}), "?")

    def test_filename_and_args(self) -> None:
        self.assertEqual(
            describe_process({"filename": "bash", "args": "-c true"}),
            "bash -c true",
        )

    def test_binary_path_fallback(self) -> None:
        self.assertEqual(
            describe_process({"binary_path": "/usr/bin/bash"}),
            "/usr/bin/bash",
        )

    def test_target_binary(self) -> None:
        self.assertEqual(
            describe_process(
                {"filename": "bash", "args": "-c true"},
                "/opt/tool",
            ),
            "bash -c true -> /opt/tool",
        )


class FormattingTest(unittest.TestCase):
    def test_timestamp(self) -> None:
        self.assertEqual(
            format_timestamp("2026-11-22T13:55:13.203Z"),
            "11-22 13:55:13",
        )
        self.assertEqual(format_timestamp(None), "?")
        self.assertEqual(format_timestamp("short"), "short")

    def test_truncate(self) -> None:
        self.assertEqual(truncate("abcdef", 10), "abcdef")
        self.assertEqual(truncate("abcdef", 5), "ab...")
        self.assertEqual(truncate("abcdef", 3), "abcdef")

    def test_table(self) -> None:
        output = format_triage_table([group()], SUMMARY)

        self.assertIn("Log: events.jsonl", output)
        self.assertIn("Events: 10", output)
        self.assertIn("Candidates: 1", output)
        self.assertIn("RULES", output)
        self.assertIn("11-22 13:55:13", output)
        self.assertNotIn("BLOCKED", output)

    def test_blocked_column_appears_when_needed(self) -> None:
        output = format_triage_table(
            [group(blocked=True), group(index=2, rules=["R2"])],
            {**SUMMARY, "groups": 2, "candidates": 2},
        )

        self.assertIn("BLOCKED", output)
        self.assertIn("yes", output)
        self.assertIn("-", output)

    def test_empty_groups(self) -> None:
        output = format_triage_table([], {**SUMMARY, "groups": 0, "candidates": 0})

        self.assertIn("No candidates found.", output)

    def test_unknown_rules_are_shown(self) -> None:
        output = format_triage_table(
            [group()],
            {
                **SUMMARY,
                "rules_loaded": 5,
                "unknown_rules": ["MissingRule"],
            },
        )

        self.assertIn("Rules catalog: 5 loaded", output)
        self.assertIn("MissingRule", output)


if __name__ == "__main__":
    unittest.main()
