import unittest

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from bombini_logspot.investigation.investigator import Investigator
from bombini_logspot.investigation.langchain_tools import create_langchain_tools
from tests.fake_llm import ScriptedChatModel
from tests.synthetic import build_tools


def tool_call(name: str, args: dict, call_id: str = "call-1") -> AIMessage:
    return AIMessage(
        content="",
        tool_calls=[{"name": name, "args": args, "id": call_id}],
    )


class InvestigatorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.catalog, cls.investigation_tools = build_tools()
        cls.tools = create_langchain_tools(cls.investigation_tools)
        cls.group = cls.investigation_tools.groups[0]

    def build(self, responses, **kwargs) -> Investigator:
        return Investigator(
            self.store,
            self.catalog,
            ScriptedChatModel(responses=responses),
            self.tools,
            **kwargs,
        )

    def test_tool_call_then_report(self) -> None:
        investigator = self.build(
            [
                tool_call("get_event", {"index": 2}),
                AIMessage(content="REPORT"),
            ]
        )

        result = investigator.investigate(self.group)

        self.assertEqual(result.report, "REPORT")
        self.assertEqual(result.iterations, 2)
        self.assertEqual(len(result.tool_calls), 1)
        self.assertEqual(result.tool_calls[0].name, "get_event")
        self.assertFalse(result.tool_calls[0].is_error)
        self.assertTrue(result.tool_calls[0].result["found"])
        self.assertEqual(
            result.tool_calls[0].result["event"]["rule"],
            "GtfobinsShellEscape",
        )
        self.assertFalse(result.hit_limit)

        types = [type(message) for message in result.messages]

        self.assertEqual(
            types,
            [
                SystemMessage,
                HumanMessage,
                AIMessage,
                ToolMessage,
                AIMessage,
            ],
        )

        brief_message = result.messages[1].content

        self.assertIn("Starting brief", brief_message)
        self.assertIn("GtfobinsShellEscape", brief_message)
        self.assertIn("pre-exec clone", brief_message)

    def test_tool_error_is_returned_to_the_model(self) -> None:
        investigator = self.build(
            [
                tool_call(
                    "get_process_events",
                    {"exec_id": "X", "limit": 0},
                ),
                AIMessage(content="REPORT"),
            ]
        )

        result = investigator.investigate(self.group)

        self.assertTrue(result.tool_calls[0].is_error)
        self.assertIn("error", result.tool_calls[0].result)
        self.assertIn("limit", result.tool_calls[0].result["error"])

        tool_message = result.messages[3]

        self.assertIn("limit must be between", tool_message.content)

    def test_unknown_tool_is_reported(self) -> None:
        investigator = self.build(
            [
                tool_call("does_not_exist", {}),
                AIMessage(content="REPORT"),
            ]
        )

        result = investigator.investigate(self.group)

        self.assertTrue(result.tool_calls[0].is_error)
        self.assertEqual(
            result.tool_calls[0].result,
            {"error": "Unknown tool: does_not_exist"},
        )

    def test_iteration_limit_forces_the_final_report(self) -> None:
        investigator = self.build(
            [
                tool_call("get_event", {"index": 2}, "call-1"),
                tool_call("get_event", {"index": 3}, "call-2"),
                AIMessage(content="FINAL"),
            ],
            max_iterations=2,
        )

        result = investigator.investigate(self.group)

        self.assertTrue(result.hit_limit)
        self.assertFalse(result.final_tools_disabled)
        self.assertEqual(result.report, "FINAL")
        self.assertEqual(result.iterations, 2)
        self.assertEqual(len(result.tool_calls), 2)
        self.assertEqual(
            result.messages[-2].content,
            "Tool budget exhausted. Do not request more tools. Write the "
            "final report using only the evidence already gathered. If the "
            "evidence is insufficient, use INCONCLUSIVE and explain what is "
            "missing.",
        )

    def test_final_answer_with_tools_disabled(self) -> None:
        investigator = self.build(
            [
                tool_call("get_event", {"index": 2}, "call-1"),
                tool_call("get_event", {"index": 3}, "call-2"),
                tool_call("get_event", {"index": 4}, "call-3"),
            ],
            max_iterations=2,
        )

        result = investigator.investigate(self.group)

        self.assertTrue(result.hit_limit)
        self.assertTrue(result.final_tools_disabled)
        self.assertEqual(result.report, "No final report was produced.")
        self.assertEqual(len(result.tool_calls), 2)

    def test_continue_keeps_the_conversation(self) -> None:
        investigator = self.build(
            [
                AIMessage(content="REPORT"),
                AIMessage(content="FOLLOW-UP"),
            ]
        )

        first = investigator.investigate(self.group)
        second = investigator.continue_(first.messages, "why?")

        self.assertEqual(second.report, "FOLLOW-UP")
        self.assertEqual(len(second.messages), 5)
        self.assertEqual(second.messages[-2].content, "why?")

    def test_trace_reports_model_and_tool_activity(self) -> None:
        trace = []

        investigator = self.build(
            [
                AIMessage(
                    content="I will check the trigger event.",
                    tool_calls=[
                        {
                            "name": "get_event",
                            "args": {"index": 2},
                            "id": "call-1",
                        }
                    ],
                ),
                AIMessage(content="REPORT"),
            ],
            trace=trace.append,
        )

        investigator.investigate(self.group)

        self.assertIn('tool: get_event({"index": 2})', trace)
        self.assertIn("assistant: I will check the trigger event.", trace)
        self.assertNotIn("assistant: REPORT", trace)

    def test_one_tool_call_per_turn_is_enforced(self) -> None:
        trace = []
        responses = [
            AIMessage(
                content="",
                tool_calls=[
                    {"name": "get_event", "args": {"index": 2}, "id": "a"},
                    {"name": "get_event", "args": {"index": 3}, "id": "b"},
                ],
            ),
            AIMessage(content="REPORT"),
        ]
        investigator = self.build(
            responses,
            max_tool_calls=1,
            trace=trace.append,
        )

        result = investigator.investigate(self.group)

        executed = [call for call in result.tool_calls if not call.is_error]
        skipped = [call for call in result.tool_calls if call.is_error]

        self.assertEqual(len(executed), 1)
        self.assertEqual(len(skipped), 1)
        self.assertIn("Not executed", skipped[0].result["error"])
        self.assertTrue(any("were not executed" in message for message in trace))

        # Every requested call has a paired tool message, as strict APIs require.
        requested = {call["id"] for call in responses[0].tool_calls}
        answered = {
            message.tool_call_id for message in result.messages if isinstance(message, ToolMessage)
        }

        self.assertEqual(answered, requested)

    def test_configuration_is_validated(self) -> None:
        with self.assertRaises(ValueError):
            self.build([AIMessage(content="x")], max_iterations=0)

        with self.assertRaises(ValueError):
            self.build([AIMessage(content="x")], max_tool_calls=0)

        with self.assertRaises(ValueError):
            self.build([AIMessage(content="x")], max_tool_calls=21)


if __name__ == "__main__":
    unittest.main()
