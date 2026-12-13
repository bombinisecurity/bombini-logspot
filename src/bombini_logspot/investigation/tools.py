from typing import Any

from bombini_logspot.detection.triage import build_candidates, group_candidates
from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.storage.event_store import EventStore


def _summarize_process(
    process: dict[str, Any],
    exec_id: str | None = None,
) -> dict[str, Any]:
    return {
        "exec_id": process.get("exec_id") or exec_id,
        "parent_exec_id": process.get("parent_exec_id"),
        "pid": process.get("pid"),
        "ppid": process.get("ppid"),
        "filename": process.get("filename"),
        "binary_path": process.get("binary_path"),
        "args": process.get("args"),
        "uid": process.get("uid"),
        "euid": process.get("euid"),
        "gid": process.get("gid"),
        "egid": process.get("egid"),
        "auid": process.get("auid"),
        "cap_inheritable": process.get("cap_inheritable"),
        "cap_permitted": process.get("cap_permitted"),
        "cap_effective": process.get("cap_effective"),
        "secureexec": process.get("secureexec"),
        "start_time": process.get("start_time"),
        "cloned": process.get("cloned"),
    }


def _summarize_event(
    index: int,
    event: dict[str, Any],
) -> dict[str, Any]:
    process = event.get("process") or {}
    parent = event.get("parent") or {}

    summary: dict[str, Any] = {
        "index": index,
        "type": event.get("type"),
        "timestamp": event.get("timestamp"),
        "rule": event.get("rule"),
        "blocked": event.get("blocked"),
        "process": {
            "exec_id": process.get("exec_id"),
            "pid": process.get("pid"),
            "ppid": process.get("ppid"),
            "filename": process.get("filename"),
            "binary_path": process.get("binary_path"),
            "args": process.get("args"),
            "uid": process.get("uid"),
            "euid": process.get("euid"),
            "auid": process.get("auid"),
            "cap_effective": process.get("cap_effective"),
        },
    }

    for key in ("hook", "process_event", "network_event"):
        value = event.get(key)

        if value:
            summary[key] = value

    if parent:
        summary["parent"] = {
            "exec_id": parent.get("exec_id"),
            "pid": parent.get("pid"),
            "filename": parent.get("filename"),
            "args": parent.get("args"),
            "euid": parent.get("euid"),
        }

    return summary


def _contains(value: Any, needle: str) -> bool:
    return needle.lower() in str(value or "").lower()


class InvestigationTools:
    MAX_EVENTS = 100
    MAX_DEPTH = 10
    MAX_SEARCH_RESULTS = 200
    MAX_DESCENDANTS = 500
    MAX_CANDIDATES = 200

    DEFAULT_EVENTS = 50
    DEFAULT_SEARCH_RESULTS = 50
    DEFAULT_DESCENDANTS = 100

    def __init__(
        self,
        store: EventStore,
        catalog: RuleCatalog,
        candidates: list[dict[str, Any]] | None = None,
        groups: list[dict[str, Any]] | None = None,
    ) -> None:
        self.store = store
        self.catalog = catalog

        if groups is None:
            if candidates is None:
                candidates = build_candidates(store)

            groups = group_candidates(store, candidates)

        if candidates is None:
            candidates = [candidate for group in groups for candidate in group["candidates"]]

        self.candidates = candidates
        self.groups = groups

    def get_process(self, exec_id: str) -> dict[str, Any]:
        """Return process metadata for an execution ID.

        Resolves a pre-exec clone to the image the process executes. The
        requested process block is kept separate when it differs from the
        resolved one.
        """

        process = self.store.get_process(exec_id)

        if process is None:
            return {
                "found": False,
                "exec_id": exec_id,
            }

        resolved_exec_id = self.store.resolve_exec_id(exec_id)
        resolved_process = self.store.get_process(resolved_exec_id) or process

        result: dict[str, Any] = {
            "found": True,
            "exec_id": exec_id,
            "resolved_exec_id": resolved_exec_id,
            "pre_exec": resolved_exec_id != exec_id,
            "source": ("process" if exec_id in self.store.processes else "parent"),
            "process": _summarize_process(resolved_process),
        }

        if resolved_exec_id != exec_id:
            result["requested_process"] = _summarize_process(
                process,
                exec_id,
            )

        return result

    def get_process_events(
        self,
        exec_id: str,
        offset: int = 0,
        limit: int = DEFAULT_EVENTS,
    ) -> dict[str, Any]:
        """Return compact events of one execution ID, in ingestion order."""

        self._validate_pagination(offset, limit, self.MAX_EVENTS)

        indexes = self.store.by_exec_id.get(exec_id, [])
        selected = indexes[offset : offset + limit]
        resolved_exec_id = self.store.resolve_exec_id(exec_id)

        result: dict[str, Any] = {
            "exec_id": exec_id,
            "resolved_exec_id": resolved_exec_id,
            "pre_exec": resolved_exec_id != exec_id,
            "total": len(indexes),
            "offset": offset,
            "returned": len(selected),
            "truncated": offset + len(selected) < len(indexes),
            "events": [_summarize_event(index, self.store.events[index]) for index in selected],
        }

        if result["truncated"]:
            result["next_offset"] = offset + len(selected)

        if resolved_exec_id != exec_id:
            result["canonical_total"] = len(self.store.by_exec_id.get(resolved_exec_id, []))
            result["hint"] = (
                "This exec_id belongs to a pre-exec clone. Use "
                "resolved_exec_id to read the executed image."
            )

        return result

    def get_event(self, index: int) -> dict[str, Any]:
        """Return one raw event by its EventStore index."""

        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError("index must be an integer")

        if index < 0 or index >= len(self.store):
            return {
                "found": False,
                "index": index,
                "total": len(self.store),
            }

        return {
            "found": True,
            "index": index,
            "event": self.store.events[index],
        }

    def search_events(
        self,
        exec_id: str | None = None,
        pid: int | None = None,
        rule: str | None = None,
        event_type: str | None = None,
        hook_type: str | None = None,
        process_event_type: str | None = None,
        network_type: str | None = None,
        binary: str | None = None,
        path: str | None = None,
        process_args: str | None = None,
        parent_args: str | None = None,
        address: str | None = None,
        port: int | None = None,
        since: str | None = None,
        until: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_SEARCH_RESULTS,
    ) -> dict[str, Any]:
        """Search events by exact IDs or case-insensitive substrings.

        ``exec_id``, ``pid``, ``rule``, event and hook types and ``address``
        are exact matches. ``binary``, ``path``, ``process_args`` and
        ``parent_args`` are case-insensitive substrings. ``path`` matches a
        file hook path, a BprmCheck binary, or the process command line, so a
        path used only as a command argument (``rm -f /etc/x``) is found too.
        ``since`` and ``until`` are compared lexicographically against the
        recorded RFC 3339 timestamps.
        """

        self._validate_pagination(offset, limit, self.MAX_SEARCH_RESULTS)

        if port is not None and (
            isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535
        ):
            raise ValueError("port must be between 0 and 65535")

        filters = {
            key: value
            for key, value in {
                "exec_id": exec_id,
                "pid": pid,
                "rule": rule,
                "event_type": event_type,
                "hook_type": hook_type,
                "process_event_type": process_event_type,
                "network_type": network_type,
                "binary": binary,
                "path": path,
                "process_args": process_args,
                "parent_args": parent_args,
                "address": address,
                "port": port,
                "since": since,
                "until": until,
            }.items()
            if value is not None
        }

        matches = [
            (index, event)
            for index, event in enumerate(self.store.events)
            if self._matches(
                event,
                exec_id=exec_id,
                pid=pid,
                rule=rule,
                event_type=event_type,
                hook_type=hook_type,
                process_event_type=process_event_type,
                network_type=network_type,
                binary=binary,
                path=path,
                process_args=process_args,
                parent_args=parent_args,
                address=address,
                port=port,
                since=since,
                until=until,
            )
        ]

        total = len(matches)
        selected = matches[offset : offset + limit]

        result: dict[str, Any] = {
            "total": total,
            "offset": offset,
            "returned": len(selected),
            "truncated": offset + len(selected) < total,
            "filters": filters,
            "events": [_summarize_event(index, event) for index, event in selected],
        }

        if result["truncated"]:
            result["next_offset"] = offset + len(selected)

        return result

    def _matches(
        self,
        event: dict[str, Any],
        *,
        exec_id: str | None,
        pid: int | None,
        rule: str | None,
        event_type: str | None,
        hook_type: str | None,
        process_event_type: str | None,
        network_type: str | None,
        binary: str | None,
        path: str | None,
        process_args: str | None,
        parent_args: str | None,
        address: str | None,
        port: int | None,
        since: str | None,
        until: str | None,
    ) -> bool:
        process = event.get("process") or {}
        parent = event.get("parent") or {}
        hook = event.get("hook") or {}
        process_event = event.get("process_event") or {}
        network = event.get("network_event") or {}

        if exec_id is not None and process.get("exec_id") != exec_id:
            return False

        if pid is not None and process.get("pid") != pid:
            return False

        if rule is not None and event.get("rule") != rule:
            return False

        if event_type is not None and event.get("type") != event_type:
            return False

        if hook_type is not None and hook.get("type") != hook_type:
            return False

        if process_event_type is not None and process_event.get("type") != process_event_type:
            return False

        if network_type is not None and network.get("type") != network_type:
            return False

        if binary is not None and not (
            _contains(process.get("filename"), binary)
            or _contains(process.get("binary_path"), binary)
        ):
            return False

        # A path can appear as a hook target, as a BprmCheck binary, or only on the command
        # line (for example `rm -f /etc/cron.d/x`), so all three are searched.
        if path is not None and not (
            _contains(hook.get("path"), path)
            or _contains(process_event.get("binary"), path)
            or _contains(process.get("args"), path)
        ):
            return False

        if process_args is not None and not _contains(
            process.get("args"),
            process_args,
        ):
            return False

        if parent_args is not None and not _contains(
            parent.get("args"),
            parent_args,
        ):
            return False

        if address is not None and address not in (
            network.get("saddr"),
            network.get("daddr"),
        ):
            return False

        if port is not None and port not in (
            network.get("sport"),
            network.get("dport"),
        ):
            return False

        timestamp = event.get("timestamp") or ""

        if since is not None and timestamp < since:
            return False

        return until is None or timestamp <= until

    def get_ancestors(
        self,
        exec_id: str,
        max_depth: int = 5,
    ) -> dict[str, Any]:
        """Return ancestor processes as summaries, nearest parent first."""

        self._validate_depth(max_depth)

        ancestors = self.store.get_ancestors(
            exec_id,
            max_depth=max_depth,
        )

        return {
            "exec_id": exec_id,
            "ancestors": [self._describe_process(ancestor) for ancestor in ancestors],
        }

    def get_descendants(
        self,
        exec_id: str,
        max_depth: int = 5,
        offset: int = 0,
        limit: int = DEFAULT_DESCENDANTS,
    ) -> dict[str, Any]:
        """Return descendant processes as summaries in breadth-first order."""

        self._validate_depth(max_depth)
        self._validate_pagination(offset, limit, self.MAX_DESCENDANTS)

        resolved_exec_id = self.store.resolve_exec_id(exec_id)

        descendants = self.store.get_descendants(
            resolved_exec_id,
            max_depth=max_depth,
        )
        selected = descendants[offset : offset + limit]

        result: dict[str, Any] = {
            "exec_id": exec_id,
            "resolved_exec_id": resolved_exec_id,
            "pre_exec": resolved_exec_id != exec_id,
            "total": len(descendants),
            "offset": offset,
            "returned": len(selected),
            "truncated": offset + len(selected) < len(descendants),
            "descendants": [self._describe_process(descendant) for descendant in selected],
        }

        if result["truncated"]:
            result["next_offset"] = offset + len(selected)

        return result

    def _describe_process(self, exec_id: str) -> dict[str, Any]:
        process = self.store.get_process(exec_id)

        if process is None:
            return {"exec_id": exec_id}

        return _summarize_process(process, exec_id)

    def get_rule(self, name: str) -> dict[str, Any]:
        """Return a rule definition from the Rule Catalog by exact name."""

        rule = self.catalog.get_rule(name)

        if rule is None:
            return {
                "found": False,
                "name": name,
            }

        return {
            "found": True,
            "rule": rule,
        }

    def get_list(self, name: str) -> dict[str, Any]:
        """Return a named list from the Rule Catalog by exact name."""

        for item in self.catalog.get_lists():
            if item.get("list") == name:
                return {
                    "found": True,
                    **item,
                }

        return {
            "found": False,
            "name": name,
        }

    def get_macro(self, name: str) -> dict[str, Any]:
        """Return a named macro from the Rule Catalog by exact name."""

        for item in self.catalog.get_macros():
            if item.get("macro") == name:
                return {
                    "found": True,
                    **item,
                }

        return {
            "found": False,
            "name": name,
        }

    def list_candidates(
        self,
        rule: str | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> dict[str, Any]:
        """List grouped candidates, optionally filtered by an exact rule."""

        self._validate_pagination(offset, limit, self.MAX_CANDIDATES)

        groups = self.groups

        if rule is not None:
            groups = [group for group in groups if rule in group["rules"]]

        total = len(groups)
        selected = groups[offset : offset + limit]

        result: dict[str, Any] = {
            "total": total,
            "offset": offset,
            "returned": len(selected),
            "truncated": offset + len(selected) < total,
            "groups": [
                {
                    "index": group["index"],
                    "rules": group["rules"],
                    "process": {
                        key: (group["process"] or {}).get(key)
                        for key in (
                            "exec_id",
                            "filename",
                            "binary_path",
                            "args",
                            "uid",
                            "euid",
                        )
                    },
                    "target_binary": group.get("target_binary"),
                    "timestamp": group["timestamp"],
                    "count": group["count"],
                    "blocked": group["blocked"],
                    "root_exec_ids": [
                        candidate["root_exec_id"] for candidate in group["candidates"]
                    ],
                }
                for group in selected
            ],
        }

        if result["truncated"]:
            result["next_offset"] = offset + len(selected)

        return result

    @staticmethod
    def _validate_pagination(
        offset: int,
        limit: int,
        max_limit: int,
    ) -> None:
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")

        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= max_limit:
            raise ValueError(f"limit must be between 1 and {max_limit}")

    @classmethod
    def _validate_depth(cls, max_depth: int) -> None:
        if (
            isinstance(max_depth, bool)
            or not isinstance(max_depth, int)
            or not 1 <= max_depth <= cls.MAX_DEPTH
        ):
            raise ValueError(f"max_depth must be between 1 and {cls.MAX_DEPTH}")
