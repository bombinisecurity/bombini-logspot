import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from bombini_logspot import __version__
from bombini_logspot.detection.triage import build_candidates, group_candidates
from bombini_logspot.ingestion.jsonl import load_jsonl
from bombini_logspot.investigation.investigator import (
    DEFAULT_MAX_ITERATIONS,
    DEFAULT_MAX_RETRIES,
    DEFAULT_MAX_TOOL_CALLS,
    DEFAULT_RETRY_DELAY,
    InvestigationResult,
    Investigator,
)
from bombini_logspot.investigation.langchain_tools import create_langchain_tools
from bombini_logspot.investigation.report import parse_assessment
from bombini_logspot.investigation.tools import InvestigationTools
from bombini_logspot.llm import create_llm
from bombini_logspot.presentation import format_triage_table
from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.session import Session
from bombini_logspot.storage.event_store import EventStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bombini-logspot",
        description=(
            "Triage Bombini telemetry and investigate the resulting candidates with an LLM agent."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    _add_triage_parser(subparsers)
    _add_session_parser(subparsers)
    _add_investigate_parser(subparsers)

    return parser


def _add_dataset_arguments(
    parser: argparse.ArgumentParser,
    *,
    rules_required: bool,
) -> None:
    parser.add_argument(
        "--log",
        type=Path,
        required=True,
        help="Bombini JSONL event log",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        required=rules_required,
        help="Bombini rules directory",
    )
    parser.add_argument(
        "--ancestor-depth",
        type=int,
        default=5,
        metavar="N",
        help="maximum number of ancestors to include (default: 5)",
    )
    parser.add_argument(
        "--descendant-depth",
        type=int,
        default=5,
        metavar="N",
        help="maximum descendant depth to include (default: 5)",
    )


def _add_triage_parser(subparsers: Any) -> None:
    triage = subparsers.add_parser(
        "triage",
        help="group rule matches into investigation candidates",
        description=(
            "Read an event log, merge rule matches per process and group "
            "identical firings. Does not call a model."
        ),
    )
    _add_dataset_arguments(triage, rules_required=False)
    triage.add_argument(
        "--rule",
        action="append",
        default=[],
        metavar="NAME",
        help="keep candidates that fired this rule (repeatable)",
    )
    triage.add_argument(
        "--exclude-rule",
        action="append",
        default=[],
        metavar="NAME",
        help="drop this rule from candidates (repeatable)",
    )
    triage.add_argument(
        "--json",
        action="store_true",
        help="print the candidates as JSON",
    )
    triage.set_defaults(func=run_triage)


def _add_session_parser(subparsers: Any) -> None:
    session = subparsers.add_parser(
        "session",
        help="start an interactive investigation session",
        description=(
            "Show candidates, investigate a group with the LLM agent and "
            "ask follow-up questions in one session."
        ),
    )
    _add_dataset_arguments(session, rules_required=True)
    _add_agent_arguments(session)
    session.add_argument(
        "--report-dir",
        type=Path,
        default=Path("reports"),
        help="directory for /save when no path is given (default: reports)",
    )
    session.set_defaults(func=run_session)


def _add_investigate_parser(subparsers: Any) -> None:
    investigate = subparsers.add_parser(
        "investigate",
        help="investigate one candidate without a REPL",
        description="Run the LLM agent against one candidate group.",
    )
    _add_dataset_arguments(investigate, rules_required=True)

    selection = investigate.add_mutually_exclusive_group(required=True)
    selection.add_argument(
        "--exec-id",
        help="root or trigger execution ID of a candidate",
    )
    selection.add_argument(
        "--group",
        type=int,
        help="candidate group number from triage",
    )
    selection.add_argument(
        "--rule",
        help="select the only group that fired this rule",
    )

    investigate.add_argument(
        "--question",
        "-q",
        help="instruction for the agent (default: is this suspicious?)",
    )
    investigate.add_argument(
        "--json",
        action="store_true",
        help="print the report and tool calls as JSON",
    )
    investigate.add_argument(
        "--save",
        type=Path,
        help="write the report to this file",
    )
    _add_agent_arguments(investigate)
    investigate.set_defaults(func=run_investigate)


def _add_agent_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-iterations",
        type=int,
        default=_env_int("MAX_ITERATIONS", DEFAULT_MAX_ITERATIONS),
        metavar="N",
        help=(
            "LLM turns before the final report is forced "
            f"(default: {_env_int('MAX_ITERATIONS', DEFAULT_MAX_ITERATIONS)})"
        ),
    )
    parser.add_argument(
        "--max-tool-calls",
        type=int,
        default=_env_int("MAX_TOOL_CALLS", DEFAULT_MAX_TOOL_CALLS),
        metavar="N",
        help=(
            "maximum tool calls executed per turn "
            f"(default: {_env_int('MAX_TOOL_CALLS', DEFAULT_MAX_TOOL_CALLS)})"
        ),
    )
    parser.add_argument(
        "--model",
        help="model name; overrides MODEL from the environment",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=_env_int("MAX_RETRIES", DEFAULT_MAX_RETRIES),
        metavar="N",
        help=(
            "retries for transient LLM errors such as 429 "
            f"(default: {_env_int('MAX_RETRIES', DEFAULT_MAX_RETRIES)})"
        ),
    )
    parser.add_argument(
        "--retry-delay",
        type=float,
        default=_env_float("RETRY_DELAY", DEFAULT_RETRY_DELAY),
        metavar="SECONDS",
        help=(
            "base delay for exponential retry backoff "
            f"(default: {_env_float('RETRY_DELAY', DEFAULT_RETRY_DELAY)})"
        ),
    )


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def run_triage(args: argparse.Namespace) -> int:
    store, candidates, _ = _load_dataset(args)

    candidates = _filter_candidates(
        store,
        candidates,
        include=args.rule,
        exclude=args.exclude_rule,
    )
    groups = group_candidates(store, candidates)

    catalog = RuleCatalog(args.rules) if args.rules is not None else None
    summary = _summary(args, store, candidates, groups, catalog)

    if args.json:
        payload = {
            **summary,
            "group_count": len(groups),
            "groups": groups,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(format_triage_table(groups, summary))

    if not candidates:
        return 1

    return 0


def run_session(args: argparse.Namespace) -> int:
    store, candidates, groups = _load_dataset(args)
    catalog = RuleCatalog(args.rules)
    summary = _summary(args, store, candidates, groups, catalog)

    investigator = _build_investigator(
        args,
        store,
        catalog,
        candidates,
        groups,
        trace=_trace,
    )

    Session(
        groups,
        investigator,
        summary,
        report_dir=args.report_dir,
    ).run()

    return 0


def run_investigate(args: argparse.Namespace) -> int:
    store, candidates, groups = _load_dataset(args)
    catalog = RuleCatalog(args.rules)
    group = _select_group(args, candidates, groups)

    investigator = _build_investigator(
        args,
        store,
        catalog,
        candidates,
        groups,
        trace=_trace,
    )

    result = investigator.investigate(group, args.question)

    assessment = parse_assessment(result.report)

    if assessment is None:
        print(
            "warning: report header is missing or invalid",
            file=sys.stderr,
        )

    if args.save is not None:
        _save_report(args.save, result.report)
        print(f"Saved to {args.save}", file=sys.stderr)

    if args.json:
        print(
            json.dumps(
                _result_payload(group, result, assessment),
                indent=2,
                ensure_ascii=False,
                default=str,
            )
        )
    else:
        print(result.report)
        print("")
        print(_result_footer(result))

        if args.save is not None:
            print(f"Report saved to {args.save}")

    return 0


def _load_dataset(
    args: argparse.Namespace,
) -> tuple[EventStore, list[dict[str, Any]], list[dict[str, Any]]]:
    events = load_jsonl(args.log)

    store = EventStore()
    store.add_many(events)

    candidates = build_candidates(
        store,
        max_ancestor_depth=args.ancestor_depth,
        max_descendant_depth=args.descendant_depth,
    )
    groups = group_candidates(store, candidates)

    return store, candidates, groups


def _summary(
    args: argparse.Namespace,
    store: EventStore,
    candidates: list[dict[str, Any]],
    groups: list[dict[str, Any]],
    catalog: RuleCatalog | None,
) -> dict[str, Any]:
    trigger_rules = sorted(
        {rule for candidate in candidates for rule in candidate["trigger_rules"]}
    )

    return {
        "log": str(args.log),
        "events": len(store),
        "processes": len(store.by_exec_id),
        "trigger_rules": len(trigger_rules),
        "candidates": len(candidates),
        "groups": len(groups),
        "rules_loaded": len(catalog) if catalog is not None else None,
        "unknown_rules": (
            [rule for rule in trigger_rules if not catalog.has_rule(rule)]
            if catalog is not None
            else []
        ),
    }


def _build_investigator(
    args: argparse.Namespace,
    store: EventStore,
    catalog: RuleCatalog,
    candidates: list[dict[str, Any]],
    groups: list[dict[str, Any]],
    *,
    trace: Any = None,
) -> Investigator:
    investigation_tools = InvestigationTools(
        store,
        catalog,
        candidates=candidates,
        groups=groups,
    )
    tools = create_langchain_tools(investigation_tools)
    llm = create_llm(model=args.model)

    return Investigator(
        store,
        catalog,
        llm,
        tools,
        max_iterations=args.max_iterations,
        max_tool_calls=args.max_tool_calls,
        max_retries=args.retries,
        retry_base_delay=args.retry_delay,
        trace=trace,
    )


def _select_group(
    args: argparse.Namespace,
    candidates: list[dict[str, Any]],
    groups: list[dict[str, Any]],
) -> dict[str, Any]:
    if args.group is not None:
        group = next(
            (group for group in groups if group["index"] == args.group),
            None,
        )

        if group is None:
            raise ValueError(f"No group {args.group}; available: 1..{len(groups)}")

        return group

    if args.exec_id is not None:
        candidate = next(
            (
                candidate
                for candidate in candidates
                if candidate["root_exec_id"] == args.exec_id
                or args.exec_id in candidate["trigger_exec_ids"]
            ),
            None,
        )

        if candidate is None:
            raise ValueError(f"No candidate matches execution ID {args.exec_id}")

        group = next(
            group
            for group in groups
            if any(
                member["root_exec_id"] == candidate["root_exec_id"]
                for member in group["candidates"]
            )
        )

        return group

    matches = [group for group in groups if args.rule in group["rules"]]

    if not matches:
        raise ValueError(f"No candidate group fired rule {args.rule}")

    if len(matches) > 1:
        indexes = ", ".join(str(group["index"]) for group in matches)
        raise ValueError(
            f"Rule {args.rule} fired in several groups ({indexes}); use --group or --exec-id"
        )

    return matches[0]


def _result_payload(
    group: dict[str, Any],
    result: InvestigationResult,
    assessment: Any = None,
) -> dict[str, Any]:
    return {
        "group": {
            "index": group["index"],
            "rules": group["rules"],
            "process": group["process"],
            "target_binary": group.get("target_binary"),
            "timestamp": group["timestamp"],
            "count": group["count"],
            "blocked": group["blocked"],
            "root_exec_ids": [candidate["root_exec_id"] for candidate in group["candidates"]],
        },
        "assessment": assessment.verdict if assessment else None,
        "confidence": assessment.confidence if assessment else None,
        "report_format_valid": assessment is not None,
        "report": result.report,
        "iterations": result.iterations,
        "tool_calls": [asdict(call) for call in result.tool_calls],
        "hit_limit": result.hit_limit,
        "final_tools_disabled": result.final_tools_disabled,
    }


def _result_footer(result: InvestigationResult) -> str:
    notes = [
        f"{result.iterations} iteration(s)",
        f"{len(result.tool_calls)} tool call(s)",
    ]

    if result.hit_limit:
        notes.append("tool budget exhausted")

    if result.final_tools_disabled:
        notes.append("final answer produced with tools disabled")

    return "[" + ", ".join(notes) + "]"


def _save_report(path: Path, report: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report, encoding="utf-8")


def _trace(message: str) -> None:
    print(f"  {message}", file=sys.stderr)


def _filter_candidates(
    store: EventStore,
    candidates: list[dict[str, Any]],
    include: list[str],
    exclude: list[str],
) -> list[dict[str, Any]]:
    """Filter candidates by rule.

    An excluded rule is removed from a candidate rather than dropping the
    whole candidate: a process that fired a noisy rule and a meaningful one is
    still worth investigating. A candidate disappears only when no rules
    remain or when it has no rule from the include list.
    """

    included = set(include)
    excluded = set(exclude)

    result = []

    for candidate in candidates:
        trigger_indexes = [
            index
            for index in candidate["trigger_event_indexes"]
            if store.events[index]["rule"] not in excluded
        ]
        rules = sorted({store.events[index]["rule"] for index in trigger_indexes})

        if not rules:
            continue

        if included and not set(rules) & included:
            continue

        if trigger_indexes != candidate["trigger_event_indexes"]:
            trigger_exec_ids = list(
                dict.fromkeys(
                    store.events[index]["process"]["exec_id"] for index in trigger_indexes
                )
            )
            candidate = {
                **candidate,
                "trigger_rules": rules,
                "trigger_event_indexes": trigger_indexes,
                "trigger_exec_ids": trigger_exec_ids,
            }

        result.append(candidate)

    return result


if __name__ == "__main__":
    raise SystemExit(main())
