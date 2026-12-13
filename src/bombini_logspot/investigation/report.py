import re
from dataclasses import dataclass

VERDICTS = (
    "SUSPICIOUS",
    "INCONCLUSIVE",
    "NO_SUSPICIOUS_ACTIVITY_IDENTIFIED",
)
CONFIDENCES = ("HIGH", "MEDIUM", "LOW")

# The header is required by the system prompt. Markdown decorations are
# tolerated so a bold or heading-formatted header still parses.
_ASSESSMENT_RE = re.compile(
    r"^\s*#*\s*\*{0,2}\s*ASSESSMENT\s*\*{0,2}\s*:\s*\*{0,2}\s*"
    r"(SUSPICIOUS|INCONCLUSIVE|NO_SUSPICIOUS_ACTIVITY_IDENTIFIED)"
    r"\s*\*{0,2}\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_CONFIDENCE_RE = re.compile(
    r"^\s*#*\s*\*{0,2}\s*CONFIDENCE\s*\*{0,2}\s*:\s*\*{0,2}\s*"
    r"(HIGH|MEDIUM|LOW)"
    r"\s*\*{0,2}\s*$",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass(frozen=True)
class Assessment:
    verdict: str
    confidence: str


def parse_assessment(report: str) -> Assessment | None:
    """Return the assessment header, or None when it is missing or invalid."""

    assessment = _ASSESSMENT_RE.search(report or "")
    confidence = _CONFIDENCE_RE.search(report or "")

    if assessment is None or confidence is None:
        return None

    return Assessment(
        verdict=assessment.group(1).upper(),
        confidence=confidence.group(1).upper(),
    )


def parse_report(report: str) -> Assessment:
    """Parse the report header, raising ValueError when it is not valid."""

    assessment = parse_assessment(report)

    if assessment is None:
        raise ValueError(
            "report must start with ASSESSMENT and CONFIDENCE lines; "
            f"verdicts: {', '.join(VERDICTS)}; "
            f"confidence: {', '.join(CONFIDENCES)}"
        )

    return assessment
