import unittest

from bombini_logspot.detection.triage import build_candidates, group_candidates
from bombini_logspot.storage.event_store import EventStore
from tests.helpers import make_event


def build_store(*events):
    store = EventStore()
    store.add_many(list(events))
    return store


class GroupCandidatesTest(unittest.TestCase):
    def test_identical_firings_are_grouped(self) -> None:
        store = build_store(
            make_event(
                "A",
                rule="R",
                filename="dash",
                args="/usr/bin/status",
                timestamp="2026-01-01T00:00:01.000Z",
            ),
            make_event(
                "B",
                rule="R",
                filename="dash",
                args="/usr/bin/status",
                timestamp="2026-01-01T00:00:02.000Z",
            ),
        )

        groups = group_candidates(store, build_candidates(store))

        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(groups[0]["rules"], ["R"])
        self.assertEqual(groups[0]["process"]["filename"], "dash")
        self.assertEqual(groups[0]["timestamp"], "2026-01-01T00:00:01.000Z")

    def test_arguments_are_not_normalized(self) -> None:
        store = build_store(
            make_event("A", rule="R", filename="dash", args="left"),
            make_event("B", rule="R", filename="dash", args="right"),
        )

        groups = group_candidates(store, build_candidates(store))

        self.assertEqual(len(groups), 2)

    def test_rules_are_part_of_the_key(self) -> None:
        store = build_store(
            make_event("A", rule="R1", filename="dash"),
            make_event("B", rule="R2", filename="dash"),
        )

        groups = group_candidates(store, build_candidates(store))

        self.assertEqual(len(groups), 2)

    def test_target_binary_is_part_of_the_key(self) -> None:
        store = build_store(
            make_event(
                "A",
                rule="R",
                filename="bash",
                process_event={"binary": "/opt/a"},
            ),
            make_event(
                "B",
                rule="R",
                filename="bash",
                process_event={"binary": "/opt/b"},
            ),
        )

        groups = group_candidates(store, build_candidates(store))

        self.assertEqual(len(groups), 2)

    def test_blocked_flag_is_merged(self) -> None:
        store = build_store(
            make_event("A", rule="R", filename="dash"),
            make_event("B", rule="R", filename="dash", blocked=True),
        )

        groups = group_candidates(store, build_candidates(store))

        self.assertEqual(len(groups), 1)
        self.assertTrue(groups[0]["blocked"])

    def test_groups_are_sorted_by_time_and_indexed(self) -> None:
        store = build_store(
            make_event(
                "B",
                rule="R2",
                filename="second",
                timestamp="2026-01-01T00:00:02.000Z",
            ),
            make_event(
                "A",
                rule="R1",
                filename="first",
                timestamp="2026-01-01T00:00:01.000Z",
            ),
        )

        groups = group_candidates(store, build_candidates(store))

        self.assertEqual(
            [group["process"]["filename"] for group in groups],
            ["first", "second"],
        )
        self.assertEqual([group["index"] for group in groups], [1, 2])

    def test_parent_is_described(self) -> None:
        parent = {
            "exec_id": "P",
            "filename": "sudo",
            "args": "bash -c true",
            "pid": 10,
        }
        store = build_store(make_event("A", rule="R", parent=parent))

        group = group_candidates(store, build_candidates(store))[0]

        self.assertEqual(group["parent"]["filename"], "sudo")
        self.assertEqual(group["parent"]["args"], "bash -c true")

    def test_empty_input(self) -> None:
        store = build_store()

        self.assertEqual(group_candidates(store, []), [])


if __name__ == "__main__":
    unittest.main()
