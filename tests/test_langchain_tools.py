import unittest

from bombini_logspot.investigation.langchain_tools import create_langchain_tools
from tests.synthetic import build_tools

EXPECTED_TOOLS = {
    "search_events",
    "get_event",
    "get_process",
    "get_process_events",
    "get_ancestors",
    "get_descendants",
    "get_rule",
    "get_list",
    "get_macro",
    "list_candidates",
}


class LangchainToolsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _, _, tools = build_tools()
        cls.tools = {tool.name: tool for tool in create_langchain_tools(tools)}

    def test_tool_set(self) -> None:
        self.assertEqual(set(self.tools), EXPECTED_TOOLS)

    def test_get_event(self) -> None:
        result = self.tools["get_event"].invoke({"index": 2})

        self.assertTrue(result["found"])
        self.assertEqual(
            result["event"]["rule"],
            "GtfobinsShellEscape",
        )

    def test_search_events(self) -> None:
        result = self.tools["search_events"].invoke({"rule": "GtfobinsShellEscape"})

        self.assertEqual(result["total"], 1)
        self.assertEqual(result["events"][0]["index"], 2)

    def test_search_events_process_args(self) -> None:
        result = self.tools["search_events"].invoke({"process_args": "helper"})

        self.assertEqual(result["total"], 1)
        self.assertEqual(result["events"][0]["index"], 8)

    def test_get_process(self) -> None:
        result = self.tools["get_process"].invoke({"exec_id": "C"})

        self.assertTrue(result["pre_exec"])
        self.assertEqual(result["resolved_exec_id"], "X")

    def test_get_process_events(self) -> None:
        result = self.tools["get_process_events"].invoke({"exec_id": "C", "limit": 5})

        self.assertEqual(result["total"], 2)

    def test_get_ancestors(self) -> None:
        result = self.tools["get_ancestors"].invoke({"exec_id": "X", "max_depth": 1})

        self.assertEqual(len(result["ancestors"]), 1)
        self.assertEqual(result["ancestors"][0]["exec_id"], "P")

    def test_get_descendants(self) -> None:
        result = self.tools["get_descendants"].invoke({"exec_id": "X", "limit": 1})

        self.assertEqual(result["total"], 2)
        self.assertEqual(result["returned"], 1)

    def test_list_candidates(self) -> None:
        result = self.tools["list_candidates"].invoke({"rule": "GtfobinsShellEscape"})

        self.assertEqual(result["total"], 1)
        self.assertEqual(result["groups"][0]["count"], 1)

    def test_rule_catalog_tools(self) -> None:
        self.assertTrue(self.tools["get_rule"].invoke({"name": "TestRule"})["found"])
        self.assertTrue(self.tools["get_list"].invoke({"name": "shells"})["found"])
        self.assertTrue(self.tools["get_macro"].invoke({"name": "root"})["found"])


if __name__ == "__main__":
    unittest.main()
