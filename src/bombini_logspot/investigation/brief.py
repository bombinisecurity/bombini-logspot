"""Compact starting context for an investigation.

The brief gives the model what it needs to start reasoning without a tool
call: the trigger events as raw evidence, the process tree as summaries, the
exact rule definitions and the lists they reference, and how often the same
firing occurs in the log. Everything else is left to the tools.
"""

import re
from typing import Any

from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.storage.event_store import EventStore

MAX_TRIGGER_EVENTS = 10
MAX_DESCENDANTS = 20
MAX_SIMILAR = 10

PROCESS_FIELDS = (
    "exec_id",
    "parent_exec_id",
    "pid",
    "filename",
    "binary_path",
    "args",
    "uid",
    "euid",
    "gid",
    "egid",
    "auid",
    "cap_permitted",
    "cap_effective",
    "secureexec",
    "start_time",
)


def summarize_process(
    store: EventStore,
    exec_id: str,
) -> dict[str, Any]:
    process = store.get_process(exec_id)

    if process is None:
        return {"exec_id": exec_id, "known": False}

    summary = {field: process.get(field) for field in PROCESS_FIELDS}
    summary["exec_id"] = exec_id

    if exec_id not in store.processes:
        summary["source"] = "parent block only (no own events in the log)"

    return summary


def referenced_lists(
    rules: list[dict[str, Any]],
    catalog: RuleCatalog,
) -> list[dict[str, Any]]:
    """Return catalog lists whose names appear in the rule predicates."""

    text = " ".join(str(rule.get(field) or "") for rule in rules for field in ("scope", "event"))

    result = []

    for item in catalog.get_lists():
        name = item.get("list")

        if name and re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text):
            result.append(item)

    return result


def build_brief(
    group: dict[str, Any],
    store: EventStore,
    catalog: RuleCatalog,
) -> dict[str, Any]:
    """Build the starting context for a candidate group.

    The first candidate of the group is investigated as its representative.
    The other members are listed by execution ID, so the model can check
    whether they behave the same way.
    """

    candidate = group["candidates"][0]
    trigger_indexes = candidate["trigger_event_indexes"]

    rules = catalog.get_rules(candidate["trigger_rules"])
    missing_rules = [name for name in candidate["trigger_rules"] if not catalog.has_rule(name)]

    descendants = candidate["descendants"]
    similar = [member["root_exec_id"] for member in group["candidates"][1:]]

    brief: dict[str, Any] = {
        "group": {
            "index": group["index"],
            "rules": group["rules"],
            "candidate_count": group["count"],
            "first_seen": group["timestamp"],
            "blocked": group["blocked"],
            "similar_root_exec_ids": similar[:MAX_SIMILAR],
            "similar_omitted": max(0, len(similar) - MAX_SIMILAR),
        },
        "candidate": {
            "root_exec_id": candidate["root_exec_id"],
            "trigger_exec_ids": candidate["trigger_exec_ids"],
            "trigger_event_count": len(trigger_indexes),
            "event_count": len(candidate["event_indexes"]),
            "event_indexes": candidate["event_indexes"],
        },
        "root_process": summarize_process(store, candidate["root_exec_id"]),
        "trigger_events": [
            {"index": index, "event": store.events[index]}
            for index in trigger_indexes[:MAX_TRIGGER_EVENTS]
        ],
        "trigger_events_omitted": max(0, len(trigger_indexes) - MAX_TRIGGER_EVENTS),
        "ancestors": [summarize_process(store, exec_id) for exec_id in candidate["ancestors"]],
        "descendants": [
            summarize_process(store, exec_id) for exec_id in descendants[:MAX_DESCENDANTS]
        ],
        "descendants_omitted": max(0, len(descendants) - MAX_DESCENDANTS),
        "rules": rules,
        "missing_rules": missing_rules,
        "lists": referenced_lists(rules, catalog),
        "rule_frequency": {
            name: len(store.by_rule.get(name, [])) for name in candidate["trigger_rules"]
        },
        "log": {
            "events": len(store),
            "processes": len(store.by_exec_id),
            "first_timestamp": store.events[0].get("timestamp") if store.events else None,
            "last_timestamp": store.events[-1].get("timestamp") if store.events else None,
        },
    }

    pre_exec = [
        exec_id for exec_id in candidate["trigger_exec_ids"] if exec_id != candidate["root_exec_id"]
    ]

    if pre_exec:
        brief["candidate"]["note"] = (
            "Some trigger events were recorded on a pre-exec clone "
            f"({', '.join(pre_exec)}). root_exec_id is the image that clone "
            "executed; both are part of this candidate."
        )

    return brief
