import unittest

from tests.synthetic import build_tools, timestamp


class ProcessToolsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.catalog, cls.tools = build_tools()

    def test_get_process(self) -> None:
        result = self.tools.get_process("X")

        self.assertTrue(result["found"])
        self.assertFalse(result["pre_exec"])
        self.assertEqual(result["resolved_exec_id"], "X")
        self.assertEqual(result["source"], "process")
        self.assertEqual(result["process"]["filename"], "bash")
        self.assertEqual(result["process"]["args"], "-c true")
        self.assertNotIn("requested_process", result)

    def test_get_process_resolves_pre_exec_clone(self) -> None:
        result = self.tools.get_process("C")

        self.assertTrue(result["found"])
        self.assertTrue(result["pre_exec"])
        self.assertEqual(result["resolved_exec_id"], "X")
        self.assertEqual(result["process"]["filename"], "bash")
        self.assertEqual(result["requested_process"]["filename"], "xargs")

    def test_get_process_from_parent_block(self) -> None:
        result = self.tools.get_process("ROOT")

        self.assertTrue(result["found"])
        self.assertEqual(result["source"], "parent")
        self.assertEqual(result["process"]["filename"], "systemd")

    def test_get_process_unknown(self) -> None:
        self.assertEqual(
            self.tools.get_process("missing"),
            {"found": False, "exec_id": "missing"},
        )

    def test_get_process_events_pagination(self) -> None:
        result = self.tools.get_process_events("X", offset=1, limit=2)

        self.assertEqual(result["total"], 5)
        self.assertEqual(result["offset"], 1)
        self.assertEqual(result["returned"], 2)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["next_offset"], 3)
        self.assertEqual(
            [event["index"] for event in result["events"]],
            [4, 5],
        )
        self.assertEqual(result["events"][1]["hook"]["path"], "/dev/shm/x")

    def test_get_process_events_reports_pre_exec_clone(self) -> None:
        result = self.tools.get_process_events("C")

        self.assertTrue(result["pre_exec"])
        self.assertEqual(result["resolved_exec_id"], "X")
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["canonical_total"], 5)
        self.assertIn("hint", result)
        self.assertEqual(
            [event["index"] for event in result["events"]],
            [1, 2],
        )

    def test_get_process_events_validates_pagination(self) -> None:
        for offset, limit in ((-1, 10), (0, 0), (0, 101)):
            with (
                self.subTest(offset=offset, limit=limit),
                self.assertRaises(ValueError),
            ):
                self.tools.get_process_events("X", offset, limit)

    def test_get_event(self) -> None:
        result = self.tools.get_event(2)

        self.assertTrue(result["found"])
        self.assertEqual(result["index"], 2)
        self.assertEqual(
            result["event"]["rule"],
            "GtfobinsShellEscape",
        )
        self.assertEqual(result["event"]["process"]["exec_id"], "C")

    def test_get_event_out_of_range(self) -> None:
        self.assertEqual(
            self.tools.get_event(99),
            {"found": False, "index": 99, "total": 13},
        )
        self.assertEqual(
            self.tools.get_event(-1),
            {"found": False, "index": -1, "total": 13},
        )

    def test_get_event_rejects_non_integer(self) -> None:
        with self.assertRaises(ValueError):
            self.tools.get_event(True)

    def test_get_ancestors_returns_summaries(self) -> None:
        result = self.tools.get_ancestors("X")

        self.assertEqual(result["exec_id"], "X")
        self.assertEqual(
            [process["filename"] for process in result["ancestors"]],
            ["bash", "systemd"],
        )
        self.assertEqual(
            result["ancestors"][0]["exec_id"],
            "P",
        )
        self.assertEqual(
            result["ancestors"][0]["args"],
            "./trigger.sh",
        )

    def test_get_descendants_returns_summaries(self) -> None:
        result = self.tools.get_descendants("X")

        self.assertEqual(result["total"], 2)
        self.assertEqual(
            [process["filename"] for process in result["descendants"]],
            ["dash", "cat"],
        )

    def test_get_descendants_pagination(self) -> None:
        result = self.tools.get_descendants("X", limit=1)

        self.assertEqual(result["total"], 2)
        self.assertEqual(result["returned"], 1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["next_offset"], 1)
        self.assertEqual(result["descendants"][0]["exec_id"], "D")

    def test_get_descendants_resolves_pre_exec_clone(self) -> None:
        result = self.tools.get_descendants("C")

        self.assertTrue(result["pre_exec"])
        self.assertEqual(result["resolved_exec_id"], "X")
        self.assertEqual(result["total"], 2)
        self.assertEqual(
            [process["exec_id"] for process in result["descendants"]],
            ["D", "E"],
        )

    def test_depth_validation(self) -> None:
        for depth in (0, 11):
            with self.subTest(depth=depth):
                with self.assertRaises(ValueError):
                    self.tools.get_ancestors("X", max_depth=depth)
                with self.assertRaises(ValueError):
                    self.tools.get_descendants("X", max_depth=depth)

    def test_descendant_limit_validation(self) -> None:
        for limit in (0, 501):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.tools.get_descendants("X", limit=limit)


class SearchEventsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.catalog, cls.tools = build_tools()

    def indexes(self, **filters) -> list[int]:
        result = self.tools.search_events(**filters)
        return [event["index"] for event in result["events"]]

    def test_no_filters_and_pagination(self) -> None:
        result = self.tools.search_events(limit=5)

        self.assertEqual(result["total"], 13)
        self.assertEqual(result["returned"], 5)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["next_offset"], 5)
        self.assertEqual(result["filters"], {})

    def test_exact_filters(self) -> None:
        self.assertEqual(self.indexes(exec_id="X"), [3, 4, 5, 6, 7])
        self.assertEqual(self.indexes(pid=100), [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(self.indexes(rule="FileCreatedInDev"), [5])
        self.assertEqual(self.indexes(event_type="NetworkEvent"), [6])
        self.assertEqual(self.indexes(hook_type="FileOpen"), [5, 10, 12])
        self.assertEqual(self.indexes(process_event_type="BprmCheck"), [2])
        self.assertEqual(
            self.indexes(network_type="TcpConnectionEstablish"),
            [6],
        )

    def test_substring_filters(self) -> None:
        self.assertEqual(
            self.indexes(binary="BASH"),
            [0, 3, 4, 5, 6, 7],
        )
        self.assertEqual(
            self.indexes(process_args="-c true"),
            [1, 2, 3, 4, 5, 6, 7],
        )
        self.assertEqual(
            self.indexes(parent_args="trigger.sh"),
            [1, 2, 3, 4, 5, 6, 7],
        )
        # Index 9 carries the path only as a command-line argument, index 10 is the hook.
        self.assertEqual(self.indexes(path="/etc/shadow"), [9, 10])
        self.assertEqual(self.indexes(path="/usr/bin/bash"), [2])

    def test_network_filters(self) -> None:
        self.assertEqual(self.indexes(address="169.254.169.254"), [6])
        self.assertEqual(self.indexes(address="10.0.0.1"), [6])
        self.assertEqual(self.indexes(port=80), [6])
        self.assertEqual(self.indexes(port=5555), [6])
        self.assertEqual(self.indexes(port=443), [])

    def test_time_range(self) -> None:
        self.assertEqual(
            self.indexes(since=timestamp(5), until=timestamp(7)),
            [5, 6, 7],
        )
        self.assertEqual(self.indexes(until=timestamp(0)), [0])
        self.assertEqual(self.indexes(since=timestamp(20)), [])

    def test_multiple_filters(self) -> None:
        self.assertEqual(
            self.indexes(
                network_type="TcpConnectionEstablish",
                address="169.254.169.254",
                port=80,
            ),
            [6],
        )

    def test_result_contains_filters(self) -> None:
        result = self.tools.search_events(rule="OtherRule")

        self.assertEqual(
            result["filters"],
            {"rule": "OtherRule"},
        )
        self.assertEqual(result["total"], 1)
        self.assertFalse(result["truncated"])

    def test_no_matches(self) -> None:
        result = self.tools.search_events(rule="DoesNotExist")

        self.assertEqual(result["total"], 0)
        self.assertEqual(result["events"], [])
        self.assertFalse(result["truncated"])

    def test_pagination(self) -> None:
        result = self.tools.search_events(offset=1, limit=2)

        self.assertEqual(result["total"], 13)
        self.assertEqual(
            [event["index"] for event in result["events"]],
            [1, 2],
        )

    def test_validation(self) -> None:
        for offset, limit in ((-1, 10), (0, 0), (0, 201)):
            with (
                self.subTest(offset=offset, limit=limit),
                self.assertRaises(ValueError),
            ):
                self.tools.search_events(offset=offset, limit=limit)

        for port in (-1, 70000, True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                self.tools.search_events(port=port)


class CatalogAndCandidateToolsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.catalog, cls.tools = build_tools()

    def test_get_rule(self) -> None:
        result = self.tools.get_rule("TestRule")

        self.assertTrue(result["found"])
        self.assertEqual(result["rule"]["hook"], "bprm_check")
        self.assertEqual(
            self.tools.get_rule("missing"),
            {"found": False, "name": "missing"},
        )

    def test_get_list(self) -> None:
        result = self.tools.get_list("shells")

        self.assertTrue(result["found"])
        self.assertEqual(result["items"], ["bash", "sh"])
        self.assertEqual(
            self.tools.get_list("missing"),
            {"found": False, "name": "missing"},
        )

    def test_get_macro(self) -> None:
        result = self.tools.get_macro("root")

        self.assertTrue(result["found"])
        self.assertEqual(result["expr"], "euid == 0")
        self.assertEqual(
            self.tools.get_macro("missing"),
            {"found": False, "name": "missing"},
        )

    def test_list_candidates(self) -> None:
        result = self.tools.list_candidates()

        self.assertEqual(result["total"], 3)
        self.assertEqual(result["returned"], 3)
        self.assertEqual(
            [group["index"] for group in result["groups"]],
            [1, 2, 3],
        )
        self.assertEqual(
            result["groups"][0]["process"]["filename"],
            "xargs",
        )
        self.assertEqual(
            result["groups"][0]["root_exec_ids"],
            ["X"],
        )
        self.assertIn(
            "GtfobinsShellEscape",
            result["groups"][0]["rules"],
        )

    def test_list_candidates_filter_and_pagination(self) -> None:
        result = self.tools.list_candidates(rule="GtfobinsShellEscape")

        self.assertEqual(result["total"], 1)
        self.assertEqual(result["groups"][0]["count"], 1)

        page = self.tools.list_candidates(offset=1, limit=1)

        self.assertEqual(page["total"], 3)
        self.assertEqual(page["returned"], 1)
        self.assertTrue(page["truncated"])
        self.assertEqual(page["next_offset"], 2)

    def test_list_candidates_validation(self) -> None:
        for limit in (0, 201):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.tools.list_candidates(limit=limit)


if __name__ == "__main__":
    unittest.main()
