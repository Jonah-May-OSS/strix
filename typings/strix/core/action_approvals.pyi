from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import Any

from agents.tool import FunctionTool

from strix import storage

type ApprovalEventSink = Callable[[dict[str, Any]], None]
ACTION_APPROVAL_TOOLS = storage.ACTION_APPROVAL_TOOLS
CATEGORIES = storage.CATEGORIES
LLM_SYSTEM_PROMPT = storage.LLM_SYSTEM_PROMPT
PREFILTER_INSTRUCTIONS = storage.PREFILTER_INSTRUCTIONS
build_execution_facts = storage.build_execution_facts
_JudgeModelError = storage._JudgeModelError
_summary = storage.approval_summary
_context = storage.review_context
ActionApprovalGuard = storage.ActionApprovalGuard
check_action = storage.check_action

class LlmJudge(storage.ReviewPolicy):
    async def evaluate(self, state: dict[str, Any]) -> tuple[bool, str, str | None]: ...

def separate_tool_timeout(tool: FunctionTool) -> Callable[[Any, str], Awaitable[Any]]: ...
def guard_function_tool(tool: FunctionTool) -> FunctionTool: ...
def disclosure_review(
    *,
    fields: Mapping[str, Any],
    header_names: Iterable[str],
    captured_headers: Mapping[str, str],
    captured_host: str | None,
    destination_host: str | None,
    outgoing: bytes,
) -> dict[str, Any]: ...
