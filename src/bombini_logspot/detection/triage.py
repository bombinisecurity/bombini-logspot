from typing import Any

from bombini_logspot.storage.event_store import EventStore


def build_candidates(
    store: EventStore,
    max_ancestor_depth: int = 5,
    max_descendant_depth: int = 5,
) -> list[dict[str, Any]]:
    """Group rule matches into investigation candidates.

    A candidate is anchored on a process execution ID. All rule matches that
    belong to the same process are merged into one candidate.

    Some Bombini events are recorded before the process calls ``exec``: a
    ``BprmCheck`` or a file event on a freshly cloned process carries the
    execution ID of the clone, not of the image the process becomes. Such
    events are re-anchored on the execution ID of the following ``ProcessExec``
    for the same PID and parent. Without this, the candidate would have no
    descendants: the spawned image records the pre-exec process as its parent.
    """

    if max_ancestor_depth < 0 or max_descendant_depth < 0:
        raise ValueError("depths must be non-negative")

    grouped: dict[str, dict[str, Any]] = {}

    for index, event in enumerate(store.events):
        rule = event.get("rule")

        if not rule:
            continue

        process = event.get("process") or {}
        trigger_exec_id = process.get("exec_id")

        if not trigger_exec_id:
            continue

        root_exec_id = _canonical_exec_id(store, index)

        candidate = grouped.get(root_exec_id)

        if candidate is None:
            candidate = {
                "root_exec_id": root_exec_id,
                "trigger_rules": set(),
                "trigger_event_indexes": [],
                "trigger_exec_ids": [],
            }
            grouped[root_exec_id] = candidate

        candidate["trigger_rules"].add(rule)
        candidate["trigger_event_indexes"].append(index)

        if trigger_exec_id not in candidate["trigger_exec_ids"]:
            candidate["trigger_exec_ids"].append(trigger_exec_id)

    candidates = []

    for root_exec_id, candidate in grouped.items():
        ancestors = store.get_ancestors(
            root_exec_id,
            max_depth=max_ancestor_depth,
        )

        descendants = store.get_descendants(
            root_exec_id,
            max_depth=max_descendant_depth,
        )

        process_ids = list(
            dict.fromkeys(
                [
                    root_exec_id,
                    *ancestors,
                    *descendants,
                    *candidate["trigger_exec_ids"],
                ]
            )
        )

        event_indexes = sorted(
            {index for process_id in process_ids for index in store.by_exec_id.get(process_id, [])}
        )

        candidates.append(
            {
                "root_exec_id": root_exec_id,
                "trigger_rules": sorted(candidate["trigger_rules"]),
                "trigger_event_indexes": sorted(candidate["trigger_event_indexes"]),
                "trigger_exec_ids": candidate["trigger_exec_ids"],
                "ancestors": ancestors,
                "descendants": descendants,
                "process_ids": process_ids,
                "event_indexes": event_indexes,
            }
        )

    candidates.sort(key=_candidate_order)

    return candidates


def _candidate_order(candidate: dict[str, Any]) -> tuple[int, str]:
    return (
        candidate["trigger_event_indexes"][0],
        candidate["root_exec_id"],
    )


def _canonical_exec_id(store: EventStore, event_index: int) -> str:
    """Return the execution ID of the image a process ends up running.

    See ``EventStore.resolve_exec_id`` for the clone-to-exec rules.
    """

    event = store.events[event_index]
    process = event.get("process") or {}
    exec_id = process.get("exec_id")

    if not exec_id:
        raise ValueError(f"Event {event_index} has no process.exec_id")

    return store.resolve_exec_id(exec_id)


def group_candidates(
    store: EventStore,
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collapse candidates that describe the same rule firing on the same
    command.

    Grouping is exact: the trigger rule set, the trigger image, its arguments
    and the binary the pre-exec event targets must all match. No field is
    normalized, so a group always corresponds to identical telemetry.
    """

    groups: dict[tuple[Any, ...], dict[str, Any]] = {}

    for candidate in candidates:
        trigger_event = store.events[candidate["trigger_event_indexes"][0]]
        process = trigger_event.get("process") or {}
        process_event = trigger_event.get("process_event") or {}
        target_binary = process_event.get("binary")

        key = (
            tuple(candidate["trigger_rules"]),
            process.get("binary_path"),
            process.get("args"),
            target_binary,
        )

        group = groups.get(key)

        if group is None:
            group = {
                "rules": candidate["trigger_rules"],
                "process": _process_summary(process),
                "target_binary": target_binary,
                "parent": _process_summary(trigger_event.get("parent") or {}),
                "timestamp": trigger_event.get("timestamp"),
                "blocked": bool(trigger_event.get("blocked")),
                "candidates": [],
            }
            groups[key] = group

        group["candidates"].append(candidate)
        group["blocked"] = group["blocked"] or any(
            bool(store.events[index].get("blocked")) for index in candidate["trigger_event_indexes"]
        )

    result = sorted(
        groups.values(),
        key=lambda group: (group["timestamp"] or "", group["rules"]),
    )

    for index, group in enumerate(result, start=1):
        group["index"] = index
        group["count"] = len(group["candidates"])

    return result


def _process_summary(process: dict[str, Any]) -> dict[str, Any]:
    return {
        "exec_id": process.get("exec_id"),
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
