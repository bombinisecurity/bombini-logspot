import unittest

import httpx
import openai
from langchain_core.messages import AIMessage

from bombini_logspot.investigation.investigator import EmptyResponseError, Investigator
from bombini_logspot.investigation.langchain_tools import create_langchain_tools
from tests.fake_llm import ScriptedChatModel
from tests.synthetic import build_tools


def rate_limit_error() -> openai.RateLimitError:
    request = httpx.Request("POST", "https://example.test/v1/chat/completions")
    response = httpx.Response(429, request=request)
    return openai.RateLimitError("overloaded", response=response, body=None)


def bad_request_error() -> openai.BadRequestError:
    request = httpx.Request("POST", "https://example.test/v1/chat/completions")
    response = httpx.Response(400, request=request)
    return openai.BadRequestError("bad request", response=response, body=None)


class FlakyModel(ScriptedChatModel):
    """Raise prepared errors before returning scripted responses."""

    errors: list[Exception] = []
    invocations: int = 0

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        object.__setattr__(self, "invocations", self.invocations + 1)

        if self.errors:
            raise self.errors.pop(0)

        return super()._generate(messages, stop, run_manager, **kwargs)


class RetryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.catalog, investigation_tools = build_tools()
        cls.tools = create_langchain_tools(investigation_tools)
        cls.group = investigation_tools.groups[0]

    def build(self, model, **kwargs):
        sleeps: list[float] = []
        trace: list[str] = []
        investigator = Investigator(
            self.store,
            self.catalog,
            model,
            self.tools,
            sleep=sleeps.append,
            trace=trace.append,
            **kwargs,
        )
        return investigator, sleeps, trace

    def test_transient_errors_are_retried_with_backoff(self) -> None:
        model = FlakyModel(
            responses=[AIMessage(content="REPORT")],
            errors=[rate_limit_error(), rate_limit_error()],
        )
        investigator, sleeps, trace = self.build(
            model,
            max_retries=3,
            retry_base_delay=1.5,
        )

        result = investigator.investigate(self.group)

        self.assertEqual(result.report, "REPORT")
        self.assertEqual(sleeps, [1.5, 3.0])
        self.assertEqual(model.invocations, 3)
        self.assertEqual(
            sum("retrying after RateLimitError" in line for line in trace),
            2,
        )

    def test_retries_are_bounded(self) -> None:
        model = FlakyModel(
            responses=[AIMessage(content="REPORT")],
            errors=[rate_limit_error() for _ in range(5)],
        )
        investigator, sleeps, _ = self.build(
            model,
            max_retries=2,
            retry_base_delay=1.0,
        )

        with self.assertRaises(openai.RateLimitError):
            investigator.investigate(self.group)

        self.assertEqual(sleeps, [1.0, 2.0])
        self.assertEqual(model.invocations, 3)

    def test_non_transient_errors_are_not_retried(self) -> None:
        model = FlakyModel(
            responses=[AIMessage(content="REPORT")],
            errors=[bad_request_error()],
        )
        investigator, sleeps, _ = self.build(model, max_retries=3)

        with self.assertRaises(openai.BadRequestError):
            investigator.investigate(self.group)

        self.assertEqual(sleeps, [])
        self.assertEqual(model.invocations, 1)

    def test_named_transient_errors_are_retried(self) -> None:
        class ServiceUnavailableError(Exception):
            pass

        model = FlakyModel(
            responses=[AIMessage(content="REPORT")],
            errors=[ServiceUnavailableError("busy")],
        )
        investigator, sleeps, _ = self.build(
            model,
            max_retries=1,
            retry_base_delay=0.5,
        )

        result = investigator.investigate(self.group)

        self.assertEqual(result.report, "REPORT")
        self.assertEqual(sleeps, [0.5])

    def test_retry_disabled(self) -> None:
        model = FlakyModel(
            responses=[AIMessage(content="REPORT")],
            errors=[rate_limit_error()],
        )
        investigator, sleeps, _ = self.build(model, max_retries=0)

        with self.assertRaises(openai.RateLimitError):
            investigator.investigate(self.group)

        self.assertEqual(sleeps, [])

    def test_retry_configuration_is_validated(self) -> None:
        model = ScriptedChatModel(responses=[AIMessage(content="x")])

        with self.assertRaises(ValueError):
            self.build(model, max_retries=-1)

        with self.assertRaises(ValueError):
            self.build(model, retry_base_delay=-1)


class EmptyResponseTest(unittest.TestCase):
    """A response with no text and no tool calls is never accepted as a report."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.store, cls.catalog, investigation_tools = build_tools()
        cls.tools = create_langchain_tools(investigation_tools)
        cls.group = investigation_tools.groups[0]

    def build(self, responses, **kwargs):
        model = FlakyModel(responses=responses, errors=[])
        sleeps: list[float] = []
        trace: list[str] = []
        investigator = Investigator(
            self.store,
            self.catalog,
            model,
            self.tools,
            sleep=sleeps.append,
            trace=trace.append,
            **kwargs,
        )
        return investigator, model, sleeps, trace

    def test_empty_response_is_retried_once(self) -> None:
        investigator, model, sleeps, trace = self.build(
            [AIMessage(content=""), AIMessage(content="REPORT")],
            retry_base_delay=1.5,
        )

        result = investigator.investigate(self.group)

        self.assertEqual(result.report, "REPORT")
        self.assertEqual(model.invocations, 2)
        self.assertEqual(sleeps, [1.5])
        self.assertIn("retrying after empty model response in 1.5s", trace)

    def test_whitespace_only_response_counts_as_empty(self) -> None:
        investigator, model, _, _ = self.build(
            [AIMessage(content="  \n"), AIMessage(content="REPORT")],
        )

        self.assertEqual(investigator.investigate(self.group).report, "REPORT")
        self.assertEqual(model.invocations, 2)

    def test_repeated_empty_response_is_an_error(self) -> None:
        investigator, model, sleeps, _ = self.build(
            [AIMessage(content=""), AIMessage(content="")],
            retry_base_delay=1.0,
        )

        with self.assertRaises(EmptyResponseError):
            investigator.investigate(self.group)

        self.assertEqual(model.invocations, 2)
        self.assertEqual(sleeps, [1.0])

    def test_no_retry_when_retries_are_disabled(self) -> None:
        investigator, model, sleeps, _ = self.build(
            [AIMessage(content=""), AIMessage(content="REPORT")],
            max_retries=0,
        )

        with self.assertRaises(EmptyResponseError):
            investigator.investigate(self.group)

        self.assertEqual(model.invocations, 1)
        self.assertEqual(sleeps, [])

    def test_tool_call_without_text_is_not_empty(self) -> None:
        investigator, model, sleeps, _ = self.build(
            [
                AIMessage(
                    content="",
                    tool_calls=[{"name": "get_event", "args": {"index": 2}, "id": "c1"}],
                ),
                AIMessage(content="REPORT"),
            ],
        )

        result = investigator.investigate(self.group)

        self.assertEqual(result.report, "REPORT")
        self.assertEqual(len(result.tool_calls), 1)
        self.assertEqual(model.invocations, 2)
        self.assertEqual(sleeps, [])

    def test_empty_response_after_tool_use_is_retried(self) -> None:
        investigator, model, _, _ = self.build(
            [
                AIMessage(
                    content="",
                    tool_calls=[{"name": "get_event", "args": {"index": 2}, "id": "c1"}],
                ),
                AIMessage(content=""),
                AIMessage(content="REPORT"),
            ],
        )

        result = investigator.investigate(self.group)

        self.assertEqual(result.report, "REPORT")
        self.assertEqual(model.invocations, 3)

    def test_empty_budget_is_shared_with_transient_errors(self) -> None:
        investigator, model, sleeps, _ = self.build(
            [AIMessage(content=""), AIMessage(content="")],
            max_retries=1,
            retry_base_delay=1.0,
        )

        with self.assertRaises(EmptyResponseError):
            investigator.investigate(self.group)

        self.assertEqual(model.invocations, 2)
        self.assertEqual(sleeps, [1.0])


if __name__ == "__main__":
    unittest.main()
