import unittest

from bombini_logspot.investigation.tools import InvestigationTools
from bombini_logspot.rules.catalog import RuleCatalog
from tests.dataset import ROOT, load_dataset

RULES = ROOT / "tests" / "fixtures" / "rules"

CLONE_EXEC_ID = "MjgwNDY3OjY3NDc5Mjg5NTQ5NzI2OQ"
SHELL_EXEC_ID = "MjgwNDY3OjY3NDc5Mjg5NjQ4MDA2Ng"


class DatasetProcessToolsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.candidates, cls.groups = load_dataset()
        cls.catalog = RuleCatalog(RULES)
        cls.tools = InvestigationTools(
            cls.store,
            cls.catalog,
            candidates=cls.candidates,
            groups=cls.groups,
        )

    def test_get_process_resolves_the_gtfobins_clone(self) -> None:
        result = self.tools.get_process(CLONE_EXEC_ID)

        self.assertTrue(result["found"])
        self.assertTrue(result["pre_exec"])
        self.assertEqual(result["resolved_exec_id"], SHELL_EXEC_ID)
        self.assertEqual(result["process"]["filename"], "bash")
        self.assertEqual(result["process"]["args"], "-c true")
        self.assertEqual(result["requested_process"]["filename"], "xargs")

    def test_get_process_events_reports_the_executed_image(self) -> None:
        result = self.tools.get_process_events(CLONE_EXEC_ID)

        self.assertTrue(result["pre_exec"])
        self.assertEqual(result["resolved_exec_id"], SHELL_EXEC_ID)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["canonical_total"], 2)
        self.assertIn("hint", result)
        self.assertEqual(
            [event["index"] for event in result["events"]],
            [446, 447],
        )

    def test_get_event_returns_the_raw_trigger(self) -> None:
        result = self.tools.get_event(447)

        self.assertTrue(result["found"])
        self.assertEqual(
            result["event"]["rule"],
            "GtfobinsShellEscape",
        )
        self.assertEqual(
            result["event"]["process_event"]["type"],
            "BprmCheck",
        )

    def test_ancestors_of_the_spawned_shell(self) -> None:
        result = self.tools.get_ancestors(SHELL_EXEC_ID)

        self.assertEqual(
            [process["filename"] for process in result["ancestors"]],
            ["xargs", "sudo", "sudo", "bash", "zsh"],
        )

        bash = result["ancestors"][3]

        self.assertEqual(bash["filename"], "bash")
        self.assertEqual(bash["args"], "./trigger.sh")

    def test_descendants_of_the_bpftool_wrapper(self) -> None:
        candidate = next(
            candidate for candidate in self.candidates if 1901 in candidate["trigger_event_indexes"]
        )

        result = self.tools.get_descendants(
            candidate["root_exec_id"],
            limit=5,
        )

        self.assertGreater(result["total"], 5)
        self.assertEqual(result["returned"], 5)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["next_offset"], 5)
        self.assertIsNotNone(result["descendants"][0]["filename"])

    def test_descendants_resolve_pre_exec_clone(self) -> None:
        candidate = next(
            candidate for candidate in self.candidates if 1901 in candidate["trigger_event_indexes"]
        )
        clone_exec_id = self.store.events[1901]["process"]["exec_id"]

        result = self.tools.get_descendants(clone_exec_id, limit=5)

        self.assertTrue(result["pre_exec"])
        self.assertEqual(
            result["resolved_exec_id"],
            candidate["root_exec_id"],
        )
        self.assertGreater(result["total"], 5)


class DatasetSearchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.candidates, cls.groups = load_dataset()
        cls.catalog = RuleCatalog(RULES)
        cls.tools = InvestigationTools(
            cls.store,
            cls.catalog,
            candidates=cls.candidates,
            groups=cls.groups,
        )

    def test_search_by_rule(self) -> None:
        result = self.tools.search_events(rule="FileCreatedInDev", limit=10)

        self.assertEqual(result["total"], 347)
        self.assertEqual(result["returned"], 10)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["next_offset"], 10)
        self.assertTrue(all(event["rule"] == "FileCreatedInDev" for event in result["events"]))

    def test_search_by_address(self) -> None:
        result = self.tools.search_events(address="169.254.169.254")

        self.assertEqual(result["total"], 5)
        self.assertTrue(
            all(
                event["network_event"]["daddr"] == "169.254.169.254"
                or event["network_event"]["saddr"] == "169.254.169.254"
                for event in result["events"]
            )
        )

    def test_search_by_port(self) -> None:
        result = self.tools.search_events(port=3333)

        self.assertGreaterEqual(result["total"], 1)
        self.assertTrue(
            all(
                3333
                in (
                    event["network_event"]["sport"],
                    event["network_event"]["dport"],
                )
                for event in result["events"]
            )
        )

    def test_search_by_args(self) -> None:
        result = self.tools.search_events(
            process_args="byobu-status",
            limit=5,
        )

        self.assertGreater(result["total"], 300)
        self.assertTrue(
            all("byobu-status" in event["process"]["args"] for event in result["events"])
        )

    def test_path_search_finds_a_path_used_only_as_an_argument(self) -> None:
        result = self.tools.search_events(path="/etc/cron.d/bombini-demo")
        by_index = {event["index"]: event for event in result["events"]}

        self.assertEqual(result["total"], 15)

        # The rule firing: the path is a hook target.
        self.assertEqual(by_index[742]["hook"]["path"], "/etc/cron.d/bombini-demo")
        self.assertEqual(by_index[742]["rule"], "CronJobScheduled")

        # The cleanup: `rm -f` carries the path only on its command line.
        removal = [
            event
            for event in result["events"]
            if event["type"] == "ProcessExec" and event["process"]["filename"] == "rm"
        ]

        self.assertEqual([event["index"] for event in removal], [750])
        self.assertEqual(removal[0]["process"]["args"], "-f /etc/cron.d/bombini-demo")

    def test_search_by_parent_args(self) -> None:
        result = self.tools.search_events(
            parent_args="trigger.sh",
            limit=5,
        )

        self.assertGreater(result["total"], 0)
        self.assertTrue(all("trigger.sh" in event["parent"]["args"] for event in result["events"]))

    def test_search_by_network_type_and_port(self) -> None:
        result = self.tools.search_events(
            network_type="TcpConnectionEstablish",
            port=443,
            limit=5,
        )

        self.assertGreater(result["total"], 0)
        self.assertTrue(
            all(
                event["network_event"]["type"] == "TcpConnectionEstablish"
                and 443
                in (
                    event["network_event"]["sport"],
                    event["network_event"]["dport"],
                )
                for event in result["events"]
            )
        )

    def test_search_by_time_range(self) -> None:
        since = "2026-11-22T13:55:20.000Z"
        until = "2026-11-22T13:55:25.999Z"

        result = self.tools.search_events(
            since=since,
            until=until,
            limit=10,
        )

        self.assertGreater(result["total"], 0)
        self.assertTrue(all(since <= event["timestamp"] <= until for event in result["events"]))

    def test_search_no_matches(self) -> None:
        result = self.tools.search_events(rule="DoesNotExist")

        self.assertEqual(result["total"], 0)
        self.assertEqual(result["events"], [])


class DatasetCandidateToolsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.candidates, cls.groups = load_dataset()
        cls.catalog = RuleCatalog(RULES)
        cls.tools = InvestigationTools(
            cls.store,
            cls.catalog,
            candidates=cls.candidates,
            groups=cls.groups,
        )

    def test_list_candidates(self) -> None:
        result = self.tools.list_candidates(limit=5)

        self.assertEqual(result["total"], 48)
        self.assertEqual(result["returned"], 5)
        self.assertTrue(result["truncated"])
        self.assertEqual(
            [group["index"] for group in result["groups"]],
            [1, 2, 3, 4, 5],
        )

    def test_list_candidates_by_rule(self) -> None:
        result = self.tools.list_candidates(rule="GtfobinsShellEscape")

        self.assertEqual(result["total"], 1)

        group = result["groups"][0]

        self.assertEqual(group["process"]["filename"], "xargs")
        self.assertEqual(group["target_binary"], "/usr/bin/bash")
        self.assertEqual(group["count"], 1)
        self.assertEqual(group["root_exec_ids"], [SHELL_EXEC_ID])

    def test_rule_and_list_lookup(self) -> None:
        self.assertTrue(self.tools.get_rule("TestRule")["found"])
        self.assertTrue(self.tools.get_macro("root")["found"])
        self.assertTrue(self.tools.get_list("shells")["found"])
        self.assertFalse(self.tools.get_rule("MissingRule")["found"])


if __name__ == "__main__":
    unittest.main()
