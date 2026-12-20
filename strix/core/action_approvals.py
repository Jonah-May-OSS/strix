"""Per-agent action checks and human approvals, independent of any interface.

The check guards against an agent that is careless, not one that is working
against it: the command text, the files it names and the test-object registry
all come from the agent. It is one layer next to scope enforcement and the
sandbox, not a boundary that contains a hostile agent.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
from collections.abc import Callable
from dataclasses import fields
from typing import TYPE_CHECKING, Any, cast

from agents.retry import ModelRetryAdviceRequest
from agents.run_internal.model_retry import _evaluate_retry
from agents.tool import FunctionTool, invoke_function_tool
from litellm.exceptions import BadRequestError

from strix import config, storage
from strix.config import load_settings  # noqa: F401 - native safety reviewer
from strix.config.models import (  # noqa: F401 - native safety reviewer
    DEFAULT_MODEL_RETRY,
    StrixProvider,
    configure_sdk_model_defaults,
)
from strix.core.action_approval_files import command_files
from strix.core.inputs import make_model_settings  # noqa: F401 - native safety reviewer
from strix.storage import approval_summary as _summary  # noqa: F401 - public review formatter
from strix.tools.test_objects.tools import matching_test_objects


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


def _judge_error_status_code(exc: Exception) -> int | None:
    code = getattr(exc, "status_code", None)
    return code if isinstance(code, int) else None


def _permanent_judge_error(exc: Exception) -> bool:
    return isinstance(exc, BadRequestError) or _judge_error_status_code(exc) in (400, 413)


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
        reviewer = config.approval_reviewer(self.settings, self.default_model)
        model = reviewer.model

        async def ask(prompt_text: str, payload: dict[str, Any], effort: str) -> str:
            request = reviewer.request(prompt_text, payload, effort)
            try:
                response = await model.get_response(**request)
            except Exception as exc:
                raise _JudgeModelError(exc, model) from exc
            return storage.approval_text(response)

        first_pass = {k: v for k, v in state.items() if k != "registered_test_objects"}
        word = (await ask(PREFILTER_INSTRUCTIONS, first_pass, "none")).strip().strip('".`').lower()
        if word == "safe":
            return False, "safe", "First pass found no risk."
        content = await ask(LLM_SYSTEM_PROMPT, state, "medium")
        return storage.parse_approval(content, CATEGORIES)


def _context(ctx: Any) -> dict[str, Any]:
    inner = getattr(ctx, "context", ctx)
    return cast("dict[str, Any]", inner) if isinstance(inner, dict) else {}


class ActionApprovalGuard(storage.ApprovalQueue):
    """One scan's judge and pending approvals. Sink callbacks run synchronously."""

    def __init__(
        self,
        settings: ActionApprovalSettings,
        *,
        event_sink: ApprovalEventSink | None = None,
        default_model: str | None = None,
    ) -> None:
        self.settings = settings
        self.judge = LlmJudge(settings, default_model=default_model)
        self.event_sink = event_sink
        self._pending: dict[str, Any] = {}
        self._checks: dict[asyncio.Task[str | None], str] = {}
        self._stopped_agents: set[str] = set()
        self._closed = False

    async def check(self, ctx: Any, tool_name: str, args: dict[str, Any]) -> str | None:
        """Return None to execute, or a short tool result explaining why not."""
        if not self.settings.enabled or tool_name not in ACTION_APPROVAL_TOOLS:
            return None
        context = _context(ctx)
        agent_id = str(context.get("agent_id", ""))
        if self._closed or agent_id in self._stopped_agents:
            return self._blocked("the agent or scan stopped")
        task = asyncio.create_task(self._check(context, tool_name, copy.deepcopy(args)))
        self._checks[task] = agent_id
        try:
            return await task
        except asyncio.CancelledError:
            if self._closed or agent_id in self._stopped_agents:
                return self._blocked("the agent or scan stopped")
            raise
        finally:
            self._checks.pop(task, None)

    async def _evaluate(self, state: dict[str, Any]) -> tuple[bool, str, str | None] | None:
        max_retries = DEFAULT_MODEL_RETRY.max_retries or 0
        for attempt in range(1, max_retries + 2):
            try:
                return await self.judge.evaluate(state)
            except Exception as exc:  # noqa: BLE001
                error = exc.error if isinstance(exc, _JudgeModelError) else exc
                delay = None
                if attempt <= max_retries and not _permanent_judge_error(error):
                    advice = (
                        exc.model.get_retry_advice(
                            ModelRetryAdviceRequest(error=error, attempt=attempt, stream=False)
                        )
                        if isinstance(exc, _JudgeModelError)
                        else None
                    )
                    decision = await _evaluate_retry(
                        error=error,
                        attempt=attempt,
                        max_retries=max_retries,
                        retry_policy=DEFAULT_MODEL_RETRY.policy,
                        retry_backoff=DEFAULT_MODEL_RETRY.backoff,
                        stream=False,
                        replay_unsafe_request=False,
                        emitted_retry_unsafe_event=False,
                        provider_advice=advice,
                    )
                    if decision.retry:
                        delay = decision.delay or 0.0
                logger.warning(
                    "Action approval judge failed (attempt=%d, status=%s, will_retry=%s)",
                    attempt,
                    _judge_error_status_code(error),
                    delay is not None,
                )
                if delay is None:
                    break
            await asyncio.sleep(delay)
        return None

    async def _check(self, context: dict[str, Any], tool: str, args: dict[str, Any]) -> str | None:
        state = storage.approval_state(context, tool, args)
        complete_files: dict[str, str] | None = None
        if tool == "exec_command":
            files, truncated = await command_files(context.get("sandbox_session"), args)
            complete_files = storage.approval_files(state, files, truncated)
        if owned := matching_test_objects(json.dumps([args, complete_files], default=str)):
            state["registered_test_objects"] = owned
        verdict = None if args.get("body_truncated") else await self._evaluate(state)
        event, reason, result = self._review_event(context, state, verdict)
        if reason is not None:
            return await self._ask(event, reason)
        return result

    async def _ask(self, event: dict[str, Any], reason: str) -> str | None:
        approval_id, future = self._request(event)
        try:
            try:
                async with asyncio.timeout(self.settings.timeout_seconds):
                    decision = await asyncio.shield(future)
            except TimeoutError:
                self._settle(approval_id, "timed_out", None)
                decision = future.result()
            return self._decision_message(decision, event, reason)
        finally:
            self._settle(approval_id, "blocked", None)


async def check_action(ctx: Any, tool_name: str, args: dict[str, Any]) -> str | None:
    """Tool-side entry point; contexts without a scan guard remain unchanged."""
    guard: ActionApprovalGuard | None = getattr(
        _context(ctx).get("coordinator"), "action_approvals", None
    )
    if guard is None:
        return None
    return await guard.check(ctx, tool_name, args)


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
        try:
            decoded = json.loads(raw_input)
            args = cast("dict[str, Any]", decoded) if isinstance(decoded, dict) else None
            if tool.name == "call_mcp" and args is not None:
                nested = args.get("arguments")
                if isinstance(nested, str):
                    args["arguments"] = json.loads(nested.strip() or "{}")
                elif nested is None:
                    args["arguments"] = {}
        except (ValueError, TypeError):
            args = None
        if args is not None:
            blocked = await check_action(ctx, tool.name, args)
            if blocked is not None:
                return blocked
        return await invoke_tool(ctx, raw_input)

    tool.on_invoke_tool = invoke
    return tool
