import unittest

from bombini_logspot.investigation.report import (
    Assessment,
    parse_assessment,
    parse_report,
)


class ReportParsingTest(unittest.TestCase):
    def test_plain_header(self) -> None:
        report = "ASSESSMENT: SUSPICIOUS\nCONFIDENCE: MEDIUM\n\n1. Summary\nSomething happened.\n"

        self.assertEqual(
            parse_report(report),
            Assessment("SUSPICIOUS", "MEDIUM"),
        )

    def test_markdown_decorations(self) -> None:
        report = "## **ASSESSMENT:** INCONCLUSIVE\n**CONFIDENCE:** LOW\n\n1. Summary\n"

        self.assertEqual(
            parse_report(report),
            Assessment("INCONCLUSIVE", "LOW"),
        )

    def test_case_insensitive(self) -> None:
        report = "assessment: no_suspicious_activity_identified\nconfidence: high\n"

        self.assertEqual(
            parse_report(report),
            Assessment("NO_SUSPICIOUS_ACTIVITY_IDENTIFIED", "HIGH"),
        )

    def test_header_after_preamble(self) -> None:
        report = "Investigation complete.\n\nASSESSMENT: SUSPICIOUS\nCONFIDENCE: HIGH\n"

        self.assertEqual(
            parse_report(report),
            Assessment("SUSPICIOUS", "HIGH"),
        )

    def test_missing_header(self) -> None:
        self.assertIsNone(parse_assessment("No header here."))

        with self.assertRaisesRegex(ValueError, "ASSESSMENT"):
            parse_report("No header here.")

    def test_only_assessment(self) -> None:
        self.assertIsNone(parse_assessment("ASSESSMENT: SUSPICIOUS\n"))

    def test_invalid_values(self) -> None:
        self.assertIsNone(parse_assessment("ASSESSMENT: MALICIOUS\nCONFIDENCE: HIGH\n"))
        self.assertIsNone(parse_assessment("ASSESSMENT: SUSPICIOUS\nCONFIDENCE: CERTAIN\n"))

    def test_no_extra_words_on_header_lines(self) -> None:
        self.assertIsNone(
            parse_assessment("ASSESSMENT: SUSPICIOUS because of xargs\nCONFIDENCE: MEDIUM\n")
        )

    def test_empty_report(self) -> None:
        self.assertIsNone(parse_assessment(""))

        with self.assertRaises(ValueError):
            parse_report("")


if __name__ == "__main__":
    unittest.main()
