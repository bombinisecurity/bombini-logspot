import unittest

from bombini_logspot.investigation.prompts import SYSTEM_PROMPT


class PromptContractTest(unittest.TestCase):
    def test_telemetry_model_is_defined(self) -> None:
        for token in (
            "## Telemetry model",
            "blocked=true",
            "blocked=false",
            "pre-exec clone",
            "resolved_exec_id",
            "finite capture window",
            "ProcessExit confirms an exit event",
            "uid, euid, gid, egid, auid",
        ):
            with self.subTest(token=token):
                self.assertIn(token, SYSTEM_PROMPT)

    def test_report_header_is_machine_readable(self) -> None:
        for token in (
            "ASSESSMENT: SUSPICIOUS",
            "CONFIDENCE: MEDIUM",
            "NO_SUSPICIOUS_ACTIVITY_IDENTIFIED",
            "HIGH, MEDIUM, LOW",
        ):
            with self.subTest(token=token):
                self.assertIn(token, SYSTEM_PROMPT)

    def test_language_rule(self) -> None:
        self.assertIn("language of the user's question", SYSTEM_PROMPT)
        self.assertIn("Keep the ASSESSMENT and CONFIDENCE", SYSTEM_PROMPT)

    def test_truncation_and_missing_rules(self) -> None:
        self.assertIn("next_offset", SYSTEM_PROMPT)
        self.assertIn("missing_rules", SYSTEM_PROMPT)
        self.assertIn("found=false", SYSTEM_PROMPT)
        self.assertIn("state the filters and the total", SYSTEM_PROMPT)

    def test_raw_versus_derived_evidence(self) -> None:
        self.assertIn("Process summaries", SYSTEM_PROMPT)
        self.assertIn("derived from the log", SYSTEM_PROMPT)
        self.assertIn("get_process_events", SYSTEM_PROMPT)

    def test_capture_window_rule(self) -> None:
        self.assertIn(
            "Absence inside the window is not absence on the host",
            SYSTEM_PROMPT,
        )

    def test_calibration_rules(self) -> None:
        for token in (
            "## Calibration",
            "Names are not evidence",
            "positively explains the behavior",
            "Do not use HIGH confidence",
            "reverted or repeated",
        ):
            with self.subTest(token=token):
                self.assertIn(token, SYSTEM_PROMPT)

    def test_citation_rules(self) -> None:
        for token in (
            "Quote telemetry values verbatim",
            "Take counts from `total`",
            "exact rule clause",
            "get_process_events or search_events",
        ):
            with self.subTest(token=token):
                self.assertIn(token, SYSTEM_PROMPT)

    def test_exit_status_rule(self) -> None:
        self.assertIn(
            "Describe ProcessExit as an exit event, not as successful completion",
            SYSTEM_PROMPT,
        )
        self.assertIn("unknown exit status", SYSTEM_PROMPT)
        self.assertIn("returned a particular exit status", SYSTEM_PROMPT)


if __name__ == "__main__":
    unittest.main()
