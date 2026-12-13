from typing import Any

from langchain_core.tools import tool

from bombini_logspot.investigation.tools import InvestigationTools


def create_langchain_tools(
    investigation: InvestigationTools,
) -> list[Any]:
    @tool
    def search_events(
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
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search raw Bombini events across the whole log.

        Args:
            exec_id: Exact process execution ID.
            pid: Exact process ID.
            rule: Exact triggered rule name.
            event_type: Exact event type, for example FileEvent or
                NetworkEvent.
            hook_type: Exact hook type, for example FileOpen or MmapFile.
            process_event_type: Exact process event type, for example Setuid
                or BprmCheck.
            network_type: Exact network event type, for example
                TcpConnectionEstablish.
            binary: Case-insensitive substring of the process file name or
                binary path.
            path: Case-insensitive substring of a file hook path, a BprmCheck
                binary, or the process command line. Use it to find every
                event that touches a path, including commands such as
                `rm -f /etc/x` that carry it only as an argument.
            process_args: Case-insensitive substring of the process
                arguments.
            parent_args: Case-insensitive substring of the parent arguments.
            address: Exact source or destination IP address.
            port: Exact source or destination port.
            since: Lower bound for the recorded RFC 3339 timestamp.
            until: Upper bound for the recorded RFC 3339 timestamp.
            offset: Number of matching events to skip.
            limit: Maximum number of events to return (1-200).

        Returns:
            A dictionary containing:
            - total: Number of matching events in the whole log.
            - offset, returned, truncated, next_offset: Pagination state.
            - filters: Applied filters, with unset filters omitted.
            - events: Compact events with their EventStore indexes.
        """
        return investigation.search_events(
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
            offset=offset,
            limit=limit,
        )

    @tool
    def get_event(index: int) -> dict[str, Any]:
        """Retrieve one full raw event by its EventStore index.

        Use an index returned by search_events or get_process_events. The
        result preserves the original event, including the parent block.

        Args:
            index: EventStore index of the event.

        Returns:
            A dictionary with found, index and event, or found=False when the
            index is out of range.
        """
        return investigation.get_event(index)

    @tool
    def get_process(exec_id: str) -> dict[str, Any]:
        """Retrieve process metadata without its events.

        A pre-exec clone is resolved to the image the process executes. The
        result reports resolved_exec_id and pre_exec so the relationship is
        explicit.

        Args:
            exec_id: Process execution ID.

        Returns:
            A dictionary with found, exec_id, resolved_exec_id, pre_exec,
            source (process or parent) and a process summary.
        """
        return investigation.get_process(exec_id)

    @tool
    def get_process_events(
        exec_id: str,
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Retrieve compact events of one process, in ingestion order.

        A pre-exec clone keeps its own events; the result then reports
        resolved_exec_id and canonical_total so the executed image can be
        read with a second call.

        Args:
            exec_id: Exact process execution ID.
            offset: Number of events to skip.
            limit: Maximum number of events to return (1-100).

        Returns:
            A dictionary with total, offset, returned, truncated,
            next_offset, the compact events and any pre-exec hint.
        """
        return investigation.get_process_events(
            exec_id,
            offset=offset,
            limit=limit,
        )

    @tool
    def get_ancestors(
        exec_id: str,
        max_depth: int = 5,
    ) -> dict[str, Any]:
        """Retrieve the parent chain of a process as process summaries.

        Args:
            exec_id: Process execution ID whose ancestry is requested.
            max_depth: Maximum number of ancestors (1-10).

        Returns:
            A dictionary with exec_id and ancestors, ordered from the
            immediate parent to the most distant ancestor. Each ancestor
            includes exec_id, file name, arguments and credentials.
        """
        return investigation.get_ancestors(exec_id, max_depth=max_depth)

    @tool
    def get_descendants(
        exec_id: str,
        max_depth: int = 5,
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve descendants of a process as summaries.

        Args:
            exec_id: Process execution ID whose descendants are requested.
            max_depth: Maximum traversal depth (1-10).
            offset: Number of descendants to skip.
            limit: Maximum number of descendants to return (1-500).

        Returns:
            A dictionary with total, offset, returned, truncated,
            next_offset and descendant summaries in breadth-first order.
        """
        return investigation.get_descendants(
            exec_id,
            max_depth=max_depth,
            offset=offset,
            limit=limit,
        )

    @tool
    def get_rule(name: str) -> dict[str, Any]:
        """Retrieve a rule definition from the Bombini Rule Catalog.

        Args:
            name: Exact rule name as reported in Bombini telemetry.

        Returns:
            A dictionary containing found and rule, or found=False and the
            requested name. The predicate is returned as configuration; it is
            not evaluated.
        """
        return investigation.get_rule(name)

    @tool
    def get_list(name: str) -> dict[str, Any]:
        """Retrieve a named list from the Bombini Rule Catalog.

        Args:
            name: Exact list name referenced by a rule predicate.

        Returns:
            A dictionary with found, list, items and source, or found=False.
        """
        return investigation.get_list(name)

    @tool
    def get_macro(name: str) -> dict[str, Any]:
        """Retrieve a named macro from the Bombini Rule Catalog.

        Args:
            name: Exact macro name referenced by a rule predicate.

        Returns:
            A dictionary with found, the macro definition and source, or
            found=False.
        """
        return investigation.get_macro(name)

    @tool
    def list_candidates(
        rule: str | None = None,
        offset: int = 0,
        limit: int = 20,
    ) -> dict[str, Any]:
        """List grouped investigation candidates.

        Args:
            rule: Keep only groups that fired this exact rule.
            offset: Number of groups to skip.
            limit: Maximum number of groups to return (1-200).

        Returns:
            A dictionary with total, offset, returned, truncated,
            next_offset and groups. Each group includes its index, rules,
            process summary, candidate count and root execution IDs.
        """
        return investigation.list_candidates(
            rule=rule,
            offset=offset,
            limit=limit,
        )

    return [
        search_events,
        get_event,
        get_process,
        get_process_events,
        get_ancestors,
        get_descendants,
        get_rule,
        get_list,
        get_macro,
        list_candidates,
    ]
