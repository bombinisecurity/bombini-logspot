import unittest

from bombini_logspot.detection.triage import build_candidates
from bombini_logspot.investigation.context import build_investigation_context
from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.storage.event_store import EventStore
from tests.dataset import ROOT
from tests.helpers import make_event, process_block

RULES = ROOT / "tests" / "fixtures" / "rules"


class InvestigationContextTest(unittest.TestCase):
    def test_context_describes_processes_without_events(self) -> None:
        parent = process_block(
            "P",
            pid=9,
            parent_exec_id="GP",
            filename="bash",
            args="./trigger.sh",
            uid=1000,
            euid=0,
        )
        store = EventStore()
        store.add_many(
            [
                make_event(
                    "A",
                    pid=1,
                    parent_exec_id="P",
                    rule="TestRule",
                    parent=parent,
                    filename="dash",
                    args="-c true",
                ),
            ]
        )

        catalog = RuleCatalog(RULES)
        candidate = build_candidates(store)[0]

        context = build_investigation_context(candidate, store, catalog)

        self.assertEqual(context["candidate"]["root_exec_id"], "A")
        self.assertEqual(
            context["candidate"]["trigger_event_indexes"],
            [0],
        )
        self.assertEqual(
            context["trigger_events"],
            [{"index": 0, "event": store.events[0]}],
        )
        self.assertEqual(
            [rule["name"] for rule in context["rules"]],
            ["TestRule"],
        )
        self.assertEqual(context["events"], [store.events[0]])
        self.assertEqual(
            [process["exec_id"] for process in context["processes"]],
            ["A", "P"],
        )

        parent_summary = context["processes"][1]

        self.assertEqual(parent_summary["filename"], "bash")
        self.assertEqual(parent_summary["args"], "./trigger.sh")
        self.assertEqual(parent_summary["euid"], 0)
        self.assertEqual(context["lists"][0]["list"], "shells")
        self.assertEqual(context["macros"][0]["macro"], "root")

    def test_unknown_process_is_kept_in_the_context(self) -> None:
        store = EventStore()
        store.add_many([make_event("A", rule="TestRule")])

        catalog = RuleCatalog(RULES)
        candidate = build_candidates(store)[0]
        candidate["process_ids"].append("MISSING")

        context = build_investigation_context(candidate, store, catalog)

        self.assertEqual(
            context["processes"][-1],
            {"exec_id": "MISSING"},
        )


if __name__ == "__main__":
    unittest.main()
