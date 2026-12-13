from typing import Any

from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.storage.event_store import EventStore


def build_investigation_context(
    candidate: dict[str, Any],
    store: EventStore,
    catalog: RuleCatalog,
) -> dict[str, Any]:
    rules = catalog.get_rules(candidate["trigger_rules"])

    events = [store.events[index] for index in candidate["event_indexes"]]

    processes = []

    for exec_id in candidate["process_ids"]:
        process = store.get_process(exec_id)

        if process is None:
            processes.append({"exec_id": exec_id})
            continue

        processes.append(
            {
                "exec_id": exec_id,
                "parent_exec_id": process.get("parent_exec_id"),
                "pid": process.get("pid"),
                "filename": process.get("filename"),
                "binary_path": process.get("binary_path"),
                "args": process.get("args"),
                "uid": process.get("uid"),
                "euid": process.get("euid"),
                "gid": process.get("gid"),
                "egid": process.get("egid"),
                "auid": process.get("auid"),
                "cap_effective": process.get("cap_effective"),
            }
        )

    return {
        "candidate": {
            "root_exec_id": candidate["root_exec_id"],
            "trigger_rules": candidate["trigger_rules"],
            "trigger_event_indexes": candidate["trigger_event_indexes"],
            "trigger_exec_ids": candidate["trigger_exec_ids"],
            "process_ids": candidate["process_ids"],
        },
        "trigger_events": [
            {
                "index": index,
                "event": store.events[index],
            }
            for index in candidate["trigger_event_indexes"]
        ],
        "rules": rules,
        "events": events,
        "processes": processes,
        "lists": catalog.get_lists(),
        "macros": catalog.get_macros(),
    }
