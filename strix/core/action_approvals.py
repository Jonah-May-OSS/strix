"""Per-agent action checks and human approvals, independent of any interface.

The check guards against an agent that is careless, not one that is working
against it: the command text, the files it names and the test-object registry
all come from the agent. It is one layer next to scope enforcement and the
sandbox, not a boundary that contains a hostile agent.
"""

from __future__ import annotations

import asyncio  # noqa: F401 - native approval retry scheduling
import logging
from collections.abc import Callable
from dataclasses import fields
from typing import TYPE_CHECKING, Any

from agents.retry import ModelRetryAdviceRequest  # noqa: F401 - native review retry policy
from agents.run_internal.model_retry import (
    _evaluate_retry,  # noqa: F401 - native review retry policy
)
from agents.tool import FunctionTool, invoke_function_tool
from litellm.exceptions import BadRequestError  # noqa: F401 - native review retry policy

from strix import storage
from strix.config import load_settings  # noqa: F401 - native safety reviewer
from strix.config.models import (  # noqa: F401 - native safety reviewer
    DEFAULT_MODEL_RETRY,
    StrixProvider,
    configure_sdk_model_defaults,
)
from strix.core.action_approval_files import command_files  # noqa: F401 - native review evidence
from strix.core.inputs import make_model_settings  # noqa: F401 - native safety reviewer
from strix.storage import approval_summary as _summary  # noqa: F401 - public review formatter
from strix.tools.test_objects.tools import (
    matching_test_objects,  # noqa: F401 - native review evidence
)


if TYPE_CHECKING:
    from collections.abc import Awaitable

    from agents.models.interface import Model

    from strix.config.settings import ActionApprovalSettings

logger = logging.getLogger(__name__)
ApprovalEventSink = Callable[[dict[str, Any]], None]
ACTION_APPROVAL_TOOLS = frozenset(
    {"exec_command", "write_stdin", "repeat_request", "call_mcp", "apply_patch"}
)


CATEGORIES = frozenset({"deletes_data", "changes_target", "disrupts_service", "safe"})

LLM_SYSTEM_PROMPT = storage.LLM_SYSTEM_PROMPT
PREFILTER_INSTRUCTIONS = storage.PREFILTER_INSTRUCTIONS
build_execution_facts = storage.build_execution_facts


class _JudgeModelError(Exception):
    def __init__(self, error: Exception, model: Model) -> None:
        super().__init__()
        self.error = error
        self.model = model


class LlmJudge:
    """SDK-native approval judge using the same provider routing as deduplication."""

    def __init__(
        self, settings: ActionApprovalSettings, *, default_model: str | None = None
    ) -> None:
        self.settings = settings
        self.default_model = default_model

    async def evaluate(self, state: dict[str, Any]) -> tuple[bool, str, str | None]:
        return await storage.judge_approval(self, state)


_context = storage.review_context


class ActionApprovalGuard(storage.ApprovalQueue):
    """One scan's judge and pending approvals. Sink callbacks run synchronously."""

    settings: ActionApprovalSettings
    judge: LlmJudge
    event_sink: ApprovalEventSink | None

    def __init__(
        self,
        settings: ActionApprovalSettings,
        *,
        event_sink: ApprovalEventSink | None = None,
        default_model: str | None = None,
    ) -> None:
        self._configure_review(settings, event_sink, default_model)


check_action = storage.check_action


def separate_tool_timeout(tool: FunctionTool) -> Callable[[Any, str], Awaitable[Any]]:
    """Keep the SDK execution deadline inside, rather than around, approval waits."""
    original = FunctionTool(
        **{field.name: getattr(tool, field.name) for field in fields(FunctionTool) if field.init}
    )
    tool.timeout_seconds = None

    async def invoke(ctx: Any, raw_input: str) -> Any:
        if original.timeout_seconds is None:
            return await original.on_invoke_tool(ctx, raw_input)
        return await invoke_function_tool(function_tool=original, context=ctx, arguments=raw_input)

    return invoke


def guard_function_tool(tool: FunctionTool) -> FunctionTool:
    """Check dispatch arguments before starting the SDK's tool execution clock."""
    invoke_tool = separate_tool_timeout(tool)

    async def invoke(ctx: Any, raw_input: str) -> Any:
        args = storage.review_arguments(tool.name, raw_input)
        if args is not None:
            blocked = await check_action(ctx, tool.name, args)
            if blocked is not None:
                return blocked
        return await invoke_tool(ctx, raw_input)

    tool.on_invoke_tool = invoke
    return tool
