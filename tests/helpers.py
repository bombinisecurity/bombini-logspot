from typing import Any

TIMESTAMP = "2026-01-01T00:00:00.000Z"


def process_block(
    exec_id: str,
    *,
    pid: int = 100,
    parent_exec_id: str | None = None,
    filename: str = "proc",
    args: str = "",
    binary_path: str | None = None,
    cloned: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "start_time": TIMESTAMP,
        "cloned": cloned,
        "pid": pid,
        "tid": pid,
        "ppid": 0,
        "uid": 0,
        "euid": 0,
        "gid": 0,
        "egid": 0,
        "auid": 0,
        "cap_inheritable": "",
        "cap_permitted": "",
        "cap_effective": "",
        "secureexec": "",
        "filename": filename,
        "binary_path": (binary_path if binary_path is not None else f"/usr/bin/{filename}"),
        "args": args,
        "exec_id": exec_id,
        "parent_exec_id": parent_exec_id,
        **extra,
    }


def make_event(
    exec_id: str,
    *,
    pid: int = 100,
    parent_exec_id: str | None = None,
    event_type: str = "FileEvent",
    rule: str | None = None,
    timestamp: str = TIMESTAMP,
    blocked: bool = False,
    process_event: dict[str, Any] | None = None,
    hook: dict[str, Any] | None = None,
    network_event: dict[str, Any] | None = None,
    parent: dict[str, Any] | None = None,
    **process_kwargs: Any,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "type": event_type,
        "process": process_block(
            exec_id,
            pid=pid,
            parent_exec_id=parent_exec_id,
            **process_kwargs,
        ),
        "parent": parent or {},
        "blocked": blocked,
        "timestamp": timestamp,
    }

    if rule is not None:
        event["rule"] = rule

    if process_event is not None:
        event["process_event"] = process_event

    if hook is not None:
        event["hook"] = hook

    if network_event is not None:
        event["network_event"] = network_event

    return event
