import unittest

from bombini_logspot.detection.triage import build_candidates
from bombini_logspot.storage.event_store import EventStore
from tests.helpers import make_event


def build_store(*events):
    store = EventStore()
    store.add_many(list(events))
    return store


class CanonicalProcessTest(unittest.TestCase):
    def test_pre_exec_trigger_is_reanchored_on_exec(self) -> None:
        store = build_store(
            make_event(
                "P",
                pid=10,
                event_type="ProcessExec",
                filename="bash",
                args="./trigger.sh",
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessClone",
                filename="xargs",
                args="-a /dev/null /bin/bash -c true",
                cloned=True,
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessEvent",
                rule="GtfobinsShellEscape",
                filename="xargs",
                args="-a /dev/null /bin/bash -c true",
                cloned=True,
                process_event={
                    "type": "BprmCheck",
                    "binary": "/usr/bin/bash",
                },
            ),
            make_event(
                "X",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExec",
                filename="bash",
                args="-c true",
            ),
            make_event(
                "X",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExit",
                filename="bash",
                args="-c true",
            ),
        )

        candidates = build_candidates(store)

        self.assertEqual(len(candidates), 1)

        candidate = candidates[0]

        self.assertEqual(candidate["root_exec_id"], "X")
        self.assertEqual(candidate["trigger_event_indexes"], [2])
        self.assertEqual(candidate["trigger_exec_ids"], ["C"])
        self.assertEqual(candidate["ancestors"], ["P"])
        self.assertEqual(candidate["descendants"], [])
        self.assertEqual(candidate["process_ids"], ["X", "P", "C"])
        self.assertEqual(candidate["event_indexes"], [0, 1, 2, 3, 4])
        self.assertEqual(
            store.get_process(candidate["root_exec_id"])["filename"],
            "bash",
        )

    def test_clone_without_exec_keeps_its_exec_id(self) -> None:
        store = build_store(
            make_event(
                "P",
                pid=10,
                event_type="ProcessExec",
                filename="sudo",
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessClone",
                filename="runc",
                cloned=True,
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessEvent",
                rule="SetuidToRoot",
                filename="runc",
                cloned=True,
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExit",
                filename="runc",
            ),
        )

        candidate = build_candidates(store)[0]

        self.assertEqual(candidate["root_exec_id"], "C")
        self.assertEqual(candidate["ancestors"], ["P"])
        self.assertEqual(candidate["event_indexes"], [0, 1, 2, 3])

    def test_does_not_cross_process_exit_on_pid_reuse(self) -> None:
        store = build_store(
            make_event("P", pid=10, event_type="ProcessExec"),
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
                rule="R",
                event_type="ProcessEvent",
                cloned=True,
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExit",
            ),
            make_event("Q", pid=20, event_type="ProcessExec"),
            make_event(
                "Y",
                pid=100,
                parent_exec_id="Q",
                event_type="ProcessExec",
            ),
        )

        candidate = build_candidates(store)[0]

        self.assertEqual(candidate["root_exec_id"], "C")
        self.assertNotIn("Y", candidate["process_ids"])
        self.assertEqual(candidate["event_indexes"], [0, 1, 2, 3])

    def test_does_not_use_exec_with_a_different_parent(self) -> None:
        store = build_store(
            make_event("P", pid=10, event_type="ProcessExec"),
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
                rule="R",
                event_type="ProcessEvent",
                cloned=True,
            ),
            make_event(
                "X",
                pid=100,
                parent_exec_id="OTHER",
                event_type="ProcessExec",
            ),
        )

        candidate = build_candidates(store)[0]

        self.assertEqual(candidate["root_exec_id"], "C")

    def test_merges_triggers_of_the_same_process(self) -> None:
        store = build_store(
            make_event("P", pid=10, event_type="ProcessExec"),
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
                rule="R1",
                event_type="ProcessEvent",
                cloned=True,
            ),
            make_event(
                "C",
                pid=100,
                parent_exec_id="P",
                rule="R2",
                cloned=True,
            ),
            make_event(
                "X",
                pid=100,
                parent_exec_id="P",
                event_type="ProcessExec",
            ),
            make_event("X", pid=100, parent_exec_id="P", rule="R3"),
        )

        candidates = build_candidates(store)

        self.assertEqual(len(candidates), 1)

        candidate = candidates[0]

        self.assertEqual(candidate["root_exec_id"], "X")
        self.assertEqual(
            candidate["trigger_rules"],
            ["R1", "R2", "R3"],
        )
        self.assertEqual(
            candidate["trigger_event_indexes"],
            [2, 3, 5],
        )
        self.assertEqual(candidate["trigger_exec_ids"], ["C", "X"])

    def test_trigger_on_exec_image_is_not_rewritten(self) -> None:
        store = build_store(
            make_event("P", pid=10, event_type="ProcessExec"),
            make_event("X", pid=100, parent_exec_id="P", rule="R"),
        )

        candidate = build_candidates(store)[0]

        self.assertEqual(candidate["root_exec_id"], "X")
        self.assertEqual(candidate["trigger_exec_ids"], ["X"])
        self.assertEqual(candidate["ancestors"], ["P"])
        self.assertEqual(candidate["event_indexes"], [0, 1])


class CandidateBuildingTest(unittest.TestCase):
    def test_no_rules_no_candidates(self) -> None:
        store = build_store(make_event("A"))

        self.assertEqual(build_candidates(store), [])

    def test_events_without_exec_id_are_skipped(self) -> None:
        store = build_store(make_event("", rule="R"))

        self.assertEqual(build_candidates(store), [])

    def test_candidates_are_ordered_by_trigger(self) -> None:
        store = build_store(
            make_event("A", rule="R1"),
            make_event("B", rule="R2"),
            make_event("C", rule="R3"),
        )

        candidates = build_candidates(store)

        self.assertEqual(
            [candidate["root_exec_id"] for candidate in candidates],
            ["A", "B", "C"],
        )

    def test_depths_are_applied(self) -> None:
        store = build_store(
            make_event("GP", event_type="ProcessExec"),
            make_event("P", parent_exec_id="GP", event_type="ProcessExec"),
            make_event("A", parent_exec_id="P", rule="R"),
            make_event("B", parent_exec_id="A", event_type="ProcessExec"),
            make_event("C", parent_exec_id="B", event_type="ProcessExec"),
        )

        candidate = build_candidates(
            store,
            max_ancestor_depth=1,
            max_descendant_depth=1,
        )[0]

        self.assertEqual(candidate["ancestors"], ["P"])
        self.assertEqual(candidate["descendants"], ["B"])

    def test_rejects_negative_depths(self) -> None:
        store = build_store(make_event("A", rule="R"))

        with self.assertRaises(ValueError):
            build_candidates(store, max_ancestor_depth=-1)

        with self.assertRaises(ValueError):
            build_candidates(store, max_descendant_depth=-1)


if __name__ == "__main__":
    unittest.main()
