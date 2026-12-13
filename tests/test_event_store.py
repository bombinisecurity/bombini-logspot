import unittest

from bombini_logspot.storage.event_store import EventStore
from tests.helpers import make_event, process_block


def build_store(*events):
    store = EventStore()
    store.add_many(list(events))
    return store


class EventStoreIndexTest(unittest.TestCase):
    def test_builds_all_indexes(self) -> None:
        store = build_store(
            make_event("A", pid=1, parent_exec_id="P", rule="R1"),
            make_event(
                "A",
                pid=1,
                parent_exec_id="P",
                event_type="ProcessExec",
                filename="a",
            ),
            make_event("B", pid=2, parent_exec_id="A", rule="R2"),
        )

        self.assertEqual(store.by_exec_id["A"], [0, 1])
        self.assertEqual(store.by_exec_id["B"], [2])
        self.assertEqual(store.by_parent_exec_id["P"], [0, 1])
        self.assertEqual(store.by_parent_exec_id["A"], [2])
        self.assertEqual(store.by_rule["R1"], [0])
        self.assertEqual(store.by_rule["R2"], [2])
        self.assertEqual(store.by_pid[1], [0, 1])
        self.assertEqual(store.by_pid[2], [2])
        self.assertEqual(len(store), 3)

    def test_rule_matches_returns_events(self) -> None:
        store = build_store(
            make_event("A", rule="R1"),
            make_event("B", rule="R1"),
            make_event("C", rule="R2"),
        )

        self.assertEqual(
            [event["process"]["exec_id"] for event in store.get_rule_matches("R1")],
            ["A", "B"],
        )
        self.assertEqual(store.get_rule_matches("missing"), [])

    def test_pid_events(self) -> None:
        store = build_store(
            make_event("A", pid=7),
            make_event("B", pid=7),
            make_event("C", pid=8),
        )

        self.assertEqual(len(store.get_pid_events(7)), 2)
        self.assertEqual(store.get_pid_events(9), [])

    def test_process_prefers_post_exec_block(self) -> None:
        store = build_store(
            make_event("A", cloned=True, args="before"),
            make_event(
                "A",
                cloned=False,
                args="after",
                event_type="ProcessExec",
            ),
        )

        self.assertEqual(store.get_process("A")["args"], "after")

    def test_process_falls_back_to_parent_block(self) -> None:
        parent = process_block(
            "P",
            pid=9,
            parent_exec_id="GP",
            filename="bash",
            args="./trigger.sh",
        )
        store = build_store(make_event("A", pid=1, parent=parent))

        self.assertEqual(store.get_process("P")["filename"], "bash")
        self.assertIsNone(store.get_process("missing"))

    def test_process_events_preserve_order(self) -> None:
        store = build_store(
            make_event("A", pid=1),
            make_event("B", pid=2),
            make_event("A", pid=1),
        )

        events = store.get_process_events("A")

        self.assertEqual(len(events), 2)
        self.assertEqual(store.get_process_events("missing"), [])


class AncestorsTest(unittest.TestCase):
    def test_follows_the_parent_chain(self) -> None:
        store = build_store(
            make_event("GP", parent_exec_id="ROOT", event_type="ProcessExec"),
            make_event("P", parent_exec_id="GP", event_type="ProcessExec"),
            make_event("A", parent_exec_id="P", event_type="ProcessExec"),
        )

        self.assertEqual(store.get_ancestors("A"), ["P", "GP"])
        self.assertEqual(store.get_ancestors("A", max_depth=1), ["P"])
        self.assertEqual(store.get_ancestors("A", max_depth=0), [])

    def test_uses_parent_block_for_process_without_events(self) -> None:
        parent = process_block(
            "P",
            pid=9,
            parent_exec_id="GP",
            filename="bash",
        )
        store = build_store(make_event("A", parent_exec_id="P", parent=parent))

        self.assertEqual(store.get_ancestors("A"), ["P"])

    def test_stops_at_unknown_process(self) -> None:
        store = build_store(make_event("A", parent_exec_id="UNKNOWN"))

        self.assertEqual(store.get_ancestors("A"), [])

    def test_handles_cycles(self) -> None:
        store = build_store(
            make_event("A", parent_exec_id="B"),
            make_event("B", parent_exec_id="A"),
        )

        self.assertEqual(store.get_ancestors("A", max_depth=10), ["B"])

    def test_rejects_negative_depth(self) -> None:
        store = build_store(make_event("A"))

        with self.assertRaises(ValueError):
            store.get_ancestors("A", max_depth=-1)


class DescendantsTest(unittest.TestCase):
    def test_breadth_first_traversal(self) -> None:
        store = build_store(
            make_event("A", parent_exec_id="ROOT"),
            make_event("B", parent_exec_id="A"),
            make_event("C", parent_exec_id="A"),
            make_event("D", parent_exec_id="B"),
        )

        self.assertEqual(store.get_descendants("A"), ["B", "C", "D"])
        self.assertEqual(store.get_descendants("A", max_depth=1), ["B", "C"])
        self.assertEqual(store.get_descendants("A", max_depth=0), [])
        self.assertEqual(store.get_descendants("D"), [])

    def test_ignores_duplicate_children(self) -> None:
        store = build_store(
            make_event("A", parent_exec_id="ROOT"),
            make_event("B", parent_exec_id="A"),
            make_event("B", parent_exec_id="A"),
        )

        self.assertEqual(store.get_descendants("A"), ["B"])

    def test_rejects_negative_depth(self) -> None:
        store = build_store(make_event("A"))

        with self.assertRaises(ValueError):
            store.get_descendants("A", max_depth=-1)


class ResolveExecIdTest(unittest.TestCase):
    def test_exec_image_is_returned_as_is(self) -> None:
        store = build_store(
            make_event("X", event_type="ProcessExec"),
            make_event("X", event_type="ProcessExit"),
        )

        self.assertEqual(store.resolve_exec_id("X"), "X")

    def test_clone_resolves_to_the_next_exec(self) -> None:
        store = build_store(
            make_event("P", event_type="ProcessExec"),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessClone",
                cloned=True,
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessEvent",
            ),
            make_event(
                "X",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExec",
            ),
        )

        self.assertEqual(store.resolve_exec_id("C"), "X")

    def test_clone_that_exits_keeps_its_id(self) -> None:
        store = build_store(
            make_event("P", event_type="ProcessExec"),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessClone",
            ),
            make_event(
                "X",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExit",
            ),
            make_event(
                "Y",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExec",
            ),
        )

        self.assertEqual(store.resolve_exec_id("C"), "C")

    def test_exec_with_different_parent_is_ignored(self) -> None:
        store = build_store(
            make_event("P", event_type="ProcessExec"),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessClone",
            ),
            make_event(
                "X",
                pid=100,
                parent_exec_id="OTHER",
                event_type="ProcessExec",
            ),
        )

        self.assertEqual(store.resolve_exec_id("C"), "C")

    def test_unknown_exec_id(self) -> None:
        store = build_store()

        self.assertEqual(store.resolve_exec_id("missing"), "missing")


if __name__ == "__main__":
    unittest.main()
