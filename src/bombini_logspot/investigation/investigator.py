import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import openai
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import (
    AIMessage,
    BaseMessage,
    HumanMessage,
    SystemMessage,
    ToolMessage,
)
from langchain_core.tools import BaseTool

from bombini_logspot.investigation.brief import build_brief
from bombini_logspot.investigation.prompts import SYSTEM_PROMPT
from bombini_logspot.rules.catalog import RuleCatalog
from bombini_logspot.storage.event_store import EventStore

DEFAULT_MAX_ITERATIONS = 8
DEFAULT_MAX_TOOL_CALLS = 6
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_DELAY = 2.0
MAX_EMPTY_RETRIES = 1

TRANSIENT_EXCEPTIONS = (
    openai.RateLimitError,
    openai.APIConnectionError,
    openai.APITimeoutError,
    openai.InternalServerError,
)
TRANSIENT_STATUS_CODES = (429, 500, 502, 503, 504)
TRANSIENT_NAME_TOKENS = (
    "ratelimit",
    "timeout",
    "connection",
    "internalserver",
    "serviceunavailable",
    "overloaded",
)

FINAL_REPORT_INSTRUCTION = (
    "Tool budget exhausted. Do not request more tools. Write the final "
    "report using only the evidence already gathered. If the evidence is "
    "insufficient, use INCONCLUSIVE and explain what is missing."
)

DEFAULT_TASK = "Investigate this candidate and determine whether the activity is suspicious."


class EmptyResponseError(RuntimeError):
    """The model answered with neither text nor tool calls, even after a retry."""


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any]
    result: dict[str, Any]
    is_error: bool = False


@dataclass(frozen=True)
class InvestigationResult:
    report: str
    iterations: int
    tool_calls: list[ToolCall]
    messages: list[BaseMessage]
    hit_limit: bool = False
    final_tools_disabled: bool = False


class Investigator:
    """ReAct investigation over one Bombini candidate group."""

    def __init__(
        self,
        store: EventStore,
        catalog: RuleCatalog,
        llm: BaseChatModel,
        tools: list[BaseTool],
        *,
        max_iterations: int = DEFAULT_MAX_ITERATIONS,
        max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_base_delay: float = DEFAULT_RETRY_DELAY,
        sleep: Callable[[float], None] = time.sleep,
        trace: Callable[[str], None] | None = None,
    ) -> None:
        if max_iterations < 1:
            raise ValueError("max_iterations must be at least 1")

        if not 1 <= max_tool_calls <= 20:
            raise ValueError("max_tool_calls must be between 1 and 20")

        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")

        if retry_base_delay < 0:
            raise ValueError("retry_base_delay must be non-negative")

        self.store = store
        self.catalog = catalog
        self.llm = llm
        self.max_iterations = max_iterations
        self.max_tool_calls = max_tool_calls
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self.sleep = sleep
        self.trace = trace

        self.tools = {tool.name: tool for tool in tools}
        self.llm_with_tools = llm.bind_tools(tools)

    def investigate(
        self,
        group: dict[str, Any],
        question: str | None = None,
    ) -> InvestigationResult:
        brief = build_brief(group, self.store, self.catalog)
        task = (question or DEFAULT_TASK).strip()
        content = (
            f"{task}\n\n"
            "## Starting brief\n"
            "```json\n"
            f"{json.dumps(brief, indent=2, ensure_ascii=False)}\n"
            "```"
        )

        messages: list[BaseMessage] = [
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=content),
        ]

        return self._run(messages)

    def continue_(
        self,
        messages: list[BaseMessage],
        question: str,
    ) -> InvestigationResult:
        return self._run([*messages, HumanMessage(content=question)])

    def _invoke(
        self,
        model: Any,
        messages: list[BaseMessage],
    ) -> BaseMessage:
        """Call the model, retrying transient errors and one empty response.

        An empty response has no text and no tool calls. It is never a report:
        it is retried once (when retries are enabled) and then raised as
        ``EmptyResponseError``.
        """

        empty_retries_left = min(MAX_EMPTY_RETRIES, self.max_retries)

        for attempt in range(self.max_retries + 1):
            try:
                response = model.invoke(messages)
            except Exception as exc:
                if not _is_transient(exc) or attempt >= self.max_retries:
                    raise

                self._wait(attempt, type(exc).__name__)
                continue

            if not _is_empty_response(response):
                return response

            if empty_retries_left <= 0 or attempt >= self.max_retries:
                raise EmptyResponseError(
                    "the model returned an empty response (no text and no tool "
                    f"calls) after {attempt + 1} attempt(s)"
                )

            empty_retries_left -= 1
            self._wait(attempt, "empty model response")

        raise RuntimeError("unreachable")

    def _wait(self, attempt: int, reason: str) -> None:
        delay = self.retry_base_delay * (2**attempt)

        if self.trace is not None:
            self.trace(f"retrying after {reason} in {delay:g}s")

        self.sleep(delay)

    def _run(self, messages: list[BaseMessage]) -> InvestigationResult:
        calls: list[ToolCall] = []
        conversation = list(messages)
        iterations = 0

        for iteration in range(1, self.max_iterations + 1):
            iterations = iteration
            response = self._invoke(self.llm_with_tools, conversation)
            conversation.append(response)

            tool_calls = getattr(response, "tool_calls", None) or []

            if not tool_calls:
                return InvestigationResult(
                    report=_message_text(response),
                    iterations=iterations,
                    tool_calls=calls,
                    messages=conversation,
                )

            if self.trace is not None:
                text = _message_text(response).strip()

                if text:
                    self.trace(f"assistant: {_shorten(text, 500)}")

            conversation.extend(self._execute_tool_calls(tool_calls, calls))

        conversation.append(HumanMessage(content=FINAL_REPORT_INSTRUCTION))
        response = self._invoke(self.llm, conversation)
        conversation.append(response)

        final_calls = getattr(response, "tool_calls", None) or []

        if final_calls and self.trace is not None:
            self.trace(
                "warning: the model requested tools while producing the "
                "final report; the requests were ignored"
            )

        return InvestigationResult(
            report=_message_text(response) or "No final report was produced.",
            iterations=iterations,
            tool_calls=calls,
            messages=conversation,
            hit_limit=True,
            final_tools_disabled=bool(final_calls),
        )

    def _execute_tool_calls(
        self,
        tool_calls: list[dict[str, Any]],
        calls: list[ToolCall],
    ) -> list[ToolMessage]:
        messages = []

        for call in tool_calls[: self.max_tool_calls]:
            name = call.get("name", "")
            args = call.get("args") or {}
            call_id = call.get("id")

            if self.trace is not None:
                self.trace(f"tool: {name}({json.dumps(args, ensure_ascii=False)})")

            tool = self.tools.get(name)
            is_error = False

            if tool is None:
                result = {"error": f"Unknown tool: {name}"}
                is_error = True
            else:
                try:
                    result = tool.invoke(args)
                except Exception as exc:
                    result = {"error": f"{type(exc).__name__}: {exc}"}
                    is_error = True

            calls.append(
                ToolCall(
                    name=name,
                    args=args,
                    result=result,
                    is_error=is_error,
                )
            )
            messages.append(
                ToolMessage(
                    content=json.dumps(result, ensure_ascii=False, default=str),
                    tool_call_id=call_id,
                )
            )

        skipped = tool_calls[self.max_tool_calls :]

        # Every tool call needs a paired tool message, or strict APIs reject the next request.
        # Tell the model what happened so it can repeat the calls it still needs.
        for call in skipped:
            result = {
                "error": (
                    f"Not executed: at most {self.max_tool_calls} tool calls run per turn. "
                    "Repeat this call in a later turn if you still need it."
                )
            }
            calls.append(
                ToolCall(
                    name=call.get("name", ""),
                    args=call.get("args") or {},
                    result=result,
                    is_error=True,
                )
            )
            messages.append(ToolMessage(content=json.dumps(result), tool_call_id=call.get("id")))

        if skipped and self.trace is not None:
            self.trace(f"warning: {len(skipped)} tool call(s) were not executed")

        return messages


def _message_text(message: BaseMessage) -> str:
    if isinstance(message, AIMessage):
        return _text_from_content(message.content)
    return ""


def _text_from_content(content: Any) -> str:
    if isinstance(content, str):
        return content

    if isinstance(content, list):
        parts = []

        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") == "text":
                parts.append(str(block.get("text", "")))

        return "".join(parts)

    return str(content)


def _shorten(value: str, limit: int) -> str:
    value = " ".join(value.split())

    if len(value) <= limit:
        return value

    return value[: limit - 3] + "..."


def _is_empty_response(message: BaseMessage) -> bool:
    if getattr(message, "tool_calls", None):
        return False

    return not _message_text(message).strip()


def _is_transient(exc: Exception) -> bool:
    if isinstance(exc, TRANSIENT_EXCEPTIONS):
        return True

    status = getattr(exc, "status_code", None)

    if status in TRANSIENT_STATUS_CODES:
        return True

    name = type(exc).__name__.lower()

    return any(token in name for token in TRANSIENT_NAME_TOKENS)
