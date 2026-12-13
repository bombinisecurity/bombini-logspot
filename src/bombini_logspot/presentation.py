from typing import Any


def describe_process(
    process: dict[str, Any] | None,
    target_binary: str | None = None,
) -> str:
    if not process:
        return "?"

    name = process.get("filename") or process.get("binary_path") or "?"
    args = process.get("args") or ""

    # Arguments may contain newlines, which would break the table layout.
    name = " ".join(str(name).split())
    args = " ".join(str(args).split())

    label = f"{name} {args}".strip()

    if target_binary:
        label = f"{label} -> {target_binary}"

    return label


def format_timestamp(timestamp: str | None) -> str:
    if not timestamp:
        return "?"

    # Bombini timestamps look like 2026-11-22T13:55:13.203Z.
    if len(timestamp) >= 19:
        return f"{timestamp[5:10]} {timestamp[11:19]}"

    return timestamp


def truncate(value: str, width: int) -> str:
    if width <= 3 or len(value) <= width:
        return value

    return value[: width - 3] + "..."


def format_triage_table(
    groups: list[dict[str, Any]],
    summary: dict[str, Any],
) -> str:
    lines = [
        f"Log: {summary['log']}",
        (
            f"Events: {summary['events']}  "
            f"Processes: {summary['processes']}  "
            f"Trigger rules: {summary['trigger_rules']}"
        ),
        (f"Candidates: {summary['candidates']}  Groups: {summary['groups']}"),
    ]

    if summary.get("rules_loaded") is not None:
        line = f"Rules catalog: {summary['rules_loaded']} loaded"

        if summary.get("unknown_rules"):
            unknown = ", ".join(summary["unknown_rules"])
            line += f"  (not in catalog: {unknown})"

        lines.append(line)

    lines.append("")

    if not groups:
        lines.append("No candidates found.")
        return "\n".join(lines)

    labels = [describe_process(group["process"], group.get("target_binary")) for group in groups]
    rules = [", ".join(group["rules"]) for group in groups]

    index_width = max(len(str(group["index"])) for group in groups)
    rules_width = min(max(len(value) for value in rules), 44)
    process_width = min(max(len(value) for value in labels), 66)
    count_width = max(len(str(group["count"])) for group in groups)

    has_blocked = any(group.get("blocked") for group in groups)

    header = (
        f"{'#':>{index_width}}  "
        f"{'RULES':<{rules_width}}  "
        f"{'PROCESS':<{process_width}}  "
        f"{'N':>{count_width}}  "
        f"FIRST"
    )

    if has_blocked:
        header += "  BLOCKED"

    lines.append(header)

    for group, label, rule_names in zip(groups, labels, rules, strict=True):
        line = (
            f"{group['index']:>{index_width}}  "
            f"{truncate(rule_names, rules_width):<{rules_width}}  "
            f"{truncate(label, process_width):<{process_width}}  "
            f"{group['count']:>{count_width}}  "
            f"{format_timestamp(group['timestamp'])}"
        )

        if has_blocked:
            line += "  yes" if group["blocked"] else "  -"

        lines.append(line)

    return "\n".join(lines)
