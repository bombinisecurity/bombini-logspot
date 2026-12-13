import unittest

from bombini_logspot.investigation.brief import build_brief
from bombini_logspot.investigation.tools import InvestigationTools
from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.storage.event_store import EventStore
from tests.dataset import ROOT
from tests.helpers import make_event
from tests.synthetic import build_tools

RULES = ROOT / "tests" / "fixtures" / "rules"


class BriefTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.catalog, cls.investigation_tools = build_tools()
        cls.group = cls.investigation_tools.groups[0]

    def test_brief_contains_the_candidate_context(self) -> None:
        brief = build_brief(self.group, self.store, self.catalog)

        self.assertEqual(brief["group"]["index"], 1)
        self.assertEqual(brief["group"]["candidate_count"], 1)
        self.assertIn(
            "GtfobinsShellEscape",
            brief["group"]["rules"],
        )
        self.assertEqual(
            brief["candidate"]["root_exec_id"],
            "X",
        )
        self.assertEqual(brief["candidate"]["trigger_event_count"], 4)
        self.assertIn("note", brief["candidate"])
        self.assertEqual(brief["root_process"]["filename"], "bash")
        self.assertEqual(brief["root_process"]["args"], "-c true")
        self.assertEqual(
            [event["index"] for event in brief["trigger_events"]],
            [2, 5, 6, 7],
        )
        self.assertEqual(
            [process["filename"] for process in brief["ancestors"]],
            ["bash", "systemd"],
        )
        self.assertEqual(
            [process["filename"] for process in brief["descendants"]],
            ["dash", "cat"],
        )
        self.assertEqual(brief["log"]["events"], 13)
        self.assertEqual(
            brief["rule_frequency"]["GtfobinsShellEscape"],
            1,
        )

    def test_missing_rules_are_reported(self) -> None:
        brief = build_brief(self.group, self.store, self.catalog)

        self.assertEqual(brief["rules"], [])
        self.assertEqual(
            sorted(brief["missing_rules"]),
            [
                "CloudMetadataAccess",
                "FileCreatedInDev",
                "GtfobinsShellEscape",
                "SetuidToRoot",
            ],
        )
        self.assertEqual(brief["lists"], [])

    def test_rule_definitions_and_lists_are_resolved(self) -> None:
        store = EventStore()
        store.add_many([make_event("A", rule="TestRule")])
        investigation_tools = InvestigationTools(store, RuleCatalog(RULES))
        group = investigation_tools.groups[0]

        brief = build_brief(group, store, RuleCatalog(RULES))

        self.assertEqual(
            [rule["name"] for rule in brief["rules"]],
            ["TestRule"],
        )
        self.assertEqual(brief["missing_rules"], [])
        self.assertEqual(
            [item["list"] for item in brief["lists"]],
            ["shells"],
        )

    def test_trigger_event_cap(self) -> None:
        store = EventStore()
        store.add_many([make_event("A", rule="TestRule", pid=100) for _ in range(15)])
        investigation_tools = InvestigationTools(store, RuleCatalog(RULES))
        group = investigation_tools.groups[0]

        brief = build_brief(group, store, RuleCatalog(RULES))

        self.assertEqual(len(brief["trigger_events"]), 10)
        self.assertEqual(brief["trigger_events_omitted"], 5)


if __name__ == "__main__":
    unittest.main()
