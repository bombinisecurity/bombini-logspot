from collections import defaultdict, deque
from typing import Any


class EventStore:
    """In-memory index over a flat list of Bombini events.

    Events are kept in ingestion order. Alongside the raw list, the store
    maintains indexes by process execution ID, parent execution ID, rule and
    PID, plus the process metadata seen in ``process`` and ``parent`` blocks.

    Bombini records the parent of every event in a ``parent`` block even when
    the parent process itself produced no events in the captured window. Those
    blocks are kept separately so ancestry does not stop at a process that has
    no events of its own.
    """

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

        self.by_exec_id: dict[str, list[int]] = defaultdict(list)
        self.by_parent_exec_id: dict[str, list[int]] = defaultdict(list)
        self.by_rule: dict[str, list[int]] = defaultdict(list)
        self.by_pid: dict[Any, list[int]] = defaultdict(list)

        # exec_id -> process block. The post-exec block is preferred over the
        # pre-exec clone block for the same exec_id.
        self.processes: dict[str, dict[str, Any]] = {}
        # exec_id -> process block taken from a ``parent`` field. Used as a
        # fallback and never overwrites a real process block.
        self.parent_processes: dict[str, dict[str, Any]] = {}

    def add(self, event: dict[str, Any]) -> None:
        index = len(self.events)
        self.events.append(event)

        process = event.get("process") or {}

        exec_id = process.get("exec_id")
        parent_exec_id = process.get("parent_exec_id")
        pid = process.get("pid")
        rule = event.get("rule")

        if exec_id:
            self.by_exec_id[exec_id].append(index)

            current = self.processes.get(exec_id)

            if current is None or (current.get("cloned") and not process.get("cloned")):
                self.processes[exec_id] = process

        if parent_exec_id:
            self.by_parent_exec_id[parent_exec_id].append(index)

        if pid is not None:
            self.by_pid[pid].append(index)

        if rule:
            self.by_rule[rule].append(index)

        parent = event.get("parent") or {}
        parent_block_exec_id = parent.get("exec_id")

        if parent_block_exec_id:
            self.parent_processes.setdefault(parent_block_exec_id, parent)

    def add_many(self, events: list[dict[str, Any]]) -> None:
        for event in events:
            self.add(event)

    def get_process(self, exec_id: str) -> dict[str, Any] | None:
        """Return the best known process block for an execution ID.

        Falls back to a ``parent`` block recorded on a child event, so a
        process that produced no events can still be described.
        """

        process = self.processes.get(exec_id)

        if process is not None:
            return process

        return self.parent_processes.get(exec_id)

    def resolve_exec_id(self, exec_id: str) -> str:
        """Return the execution ID of the image a process ends up running.

        A ``BprmCheck`` or a file event may be recorded on a freshly cloned
        process before it calls ``exec``; that clone never becomes an executed
        image, and the image it turns into has a different execution ID. The
        first following ``ProcessExec`` for the same PID and parent is the
        canonical process. A clone that exits without an exec keeps its own
        execution ID, and scanning stops at ``ProcessExit`` so a reused PID is
        never mistaken for the same process.
        """

        indexes = self.by_exec_id.get(exec_id)

        if not indexes:
            return exec_id

        if any(self.events[index].get("type") == "ProcessExec" for index in indexes):
            return exec_id

        process = self.get_process(exec_id)

        if process is None:
            return exec_id

        pid = process.get("pid")
        parent_exec_id = process.get("parent_exec_id")

        if pid is None:
            return exec_id

        start = min(indexes)

        for index in self.by_pid.get(pid, []):
            if index <= start:
                continue

            event = self.events[index]
            event_type = event.get("type")

            if event_type == "ProcessExit":
                break

            if event_type != "ProcessExec":
                continue

            candidate = event.get("process") or {}

            if candidate.get("parent_exec_id") != parent_exec_id:
                continue

            candidate_exec_id = candidate.get("exec_id")

            if candidate_exec_id and candidate_exec_id != exec_id:
                return candidate_exec_id

        return exec_id

    def get_process_events(self, exec_id: str) -> list[dict[str, Any]]:
        return [self.events[i] for i in self.by_exec_id.get(exec_id, [])]

    def get_pid_events(self, pid: Any) -> list[dict[str, Any]]:
        return [self.events[i] for i in self.by_pid.get(pid, [])]

    def get_rule_matches(self, rule: str) -> list[dict[str, Any]]:
        return [self.events[i] for i in self.by_rule.get(rule, [])]

    def __len__(self) -> int:
        return len(self.events)

    def get_ancestors(
        self,
        exec_id: str,
        max_depth: int = 32,
    ) -> list[str]:
        if max_depth < 0:
            raise ValueError("max_depth must be non-negative")

        ancestors = []
        visited = {exec_id}
        current_exec_id = exec_id

        for _ in range(max_depth):
            process = self.get_process(current_exec_id)

            if process is None:
                break

            parent_exec_id = process.get("parent_exec_id")

            if not parent_exec_id or parent_exec_id in visited:
                break

            if self.get_process(parent_exec_id) is None:
                break

            ancestors.append(parent_exec_id)
            visited.add(parent_exec_id)
            current_exec_id = parent_exec_id

        return ancestors

    def get_descendants(
        self,
        exec_id: str,
        max_depth: int = 32,
    ) -> list[str]:
        if max_depth < 0:
            raise ValueError("max_depth must be non-negative")

        descendants = []
        visited = {exec_id}
        queue = deque([(exec_id, 0)])

        while queue:
            current_exec_id, depth = queue.popleft()

            if depth >= max_depth:
                continue

            for index in self.by_parent_exec_id.get(current_exec_id, []):
                event = self.events[index]
                process = event.get("process") or {}
                child_exec_id = process.get("exec_id")

                if not child_exec_id or child_exec_id in visited:
                    continue

                visited.add(child_exec_id)
                descendants.append(child_exec_id)
                queue.append((child_exec_id, depth + 1))

        return descendants
