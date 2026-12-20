"""SDK run hooks used by Strix orchestration."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from agents.lifecycle import RunHooks

from strix import config
from strix.core.agents import BudgetPolicy, coordinator_from_context
from strix.report.state import (  # noqa: F401 - native usage callbacks
    begin_timing,
    finish_timing,
    get_global_report_state,
    record_response_usage,
)


if TYPE_CHECKING:
    from agents import RunContextWrapper


logger = logging.getLogger(__name__)


LLM_TURN_KEY = "llm_turn"
# ``run_strix_scan(subagent_turn_limits=...)``, and the limit it gives one sub-agent.
SUBAGENT_TURN_LIMITS_KEY = "subagent_turn_limits"
TURN_LIMIT_KEY = "turn_limit"
# The effort model a sub-agent runs on.
LLM_MODEL_KEY = "llm_model"
# A sub-agent's finish tool when it is not agent_finish, set on the context it is spawned with.
FINISH_TOOL_KEY = "finish_tool"

# ``BudgetPolicy`` decides what happens when the accumulated LLM cost reaches
# ``max_budget_usd``.
#
# ``stop``: the agents are warned as the limit approaches, sub-agents are cut at
# a reserve so the root can write its report, and the scan ends at the limit.
#
# ``pause``: the agents are never told a limit exists. Every agent parks right
# before its next LLM call once the limit is reached (or an operator pauses the
# scan), keeping its session, context and sandbox alive, and continues with that
# same call when the operator raises the limit or resumes.
__all__ = [
    "FINISH_TOOL_KEY",
    "LLM_MODEL_KEY",
    "LLM_TURN_KEY",
    "SUBAGENT_TURN_LIMITS_KEY",
    "TURN_LIMIT_KEY",
    "BudgetExceededError",
    "BudgetPausedError",
    "BudgetPolicy",
    "ReportUsageHooks",
    "SubagentBudgetReservedError",
    "recomputed_budget_flags",
]


class BudgetExceededError(RuntimeError):
    """Raised when the accumulated LLM cost reaches the configured budget."""


class SubagentBudgetReservedError(RuntimeError):
    """Raised to stop a single sub-agent once the reserve threshold is crossed."""


class BudgetPausedError(RuntimeError):
    """Raised to park one agent until the scan budget is raised or the pause lifted.

    ``resume_epoch`` is the coordinator's ``resume_epoch`` at the moment the agent
    decided to park; the agent waits for a resume newer than that.
    """

    def __init__(
        self, message: str, *, resume_epoch: int = 0, operator_pause: bool = False
    ) -> None:
        super().__init__(message)
        self.resume_epoch = resume_epoch
        self.operator_pause = operator_pause


_validate_budget = config._validate_budget
recomputed_budget_flags = config.recomputed_budget_flags
_crossed_stage = config._crossed_stage


_ROOT_DIRECTIVES: tuple[str, ...] = (
    (
        "As the root agent, begin planning your wind-down of the whole scan: avoid "
        "starting large new lines of investigation, and keep your required objectives on "
        "track so you can call {finish_tool} comfortably before the limit."
    ),
    (
        "As the root agent, prioritize wrapping up the whole scan now: stop opening new "
        "lines of investigation, close out only what is essential, and move toward calling "
        "{finish_tool} to compile and deliver the final report."
    ),
    (
        "As the root agent, STOP all other work on the whole scan and finish immediately: "
        "secure your findings and call {finish_tool} now — anything left unfinished when the "
        "limit is hit is discarded."
    ),
)
_SUBAGENT_DIRECTIVES: tuple[str, ...] = (
    (
        "As a sub-agent, begin planning your wind-down: avoid starting large new subtasks, "
        "and if you are close to a confirmed, validated vulnerability, drive it to a result "
        "you can report."
    ),
    (
        "As a sub-agent, prioritize wrapping up your task now: report any confirmed, "
        "validated vulnerability, finish work that is nearly done rather than starting "
        "anything new, and prepare to call {finish_tool}."
    ),
    (
        "As a sub-agent, STOP all other work and finish immediately: report any confirmed "
        "vulnerability right now and call {finish_tool} to hand your results back to your "
        "parent before you are cut off."
    ),
)


def subagent_finish_tool(context: dict[str, Any]) -> str:
    return str(context.get(FINISH_TOOL_KEY) or "agent_finish")


def finish_tool_name(context: dict[str, Any]) -> str:
    """The tool that ends this agent's run."""
    if context.get("parent_id") is not None:
        return subagent_finish_tool(context)
    coordinator = coordinator_from_context(context)
    return coordinator.root_finish_tool if coordinator is not None else "finish_scan"


def _wrapup_directive(context: RunContextWrapper[dict[str, Any]], stage: int) -> str:
    is_root = context.context.get("parent_id") is None
    directives = _ROOT_DIRECTIVES if is_root else _SUBAGENT_DIRECTIVES
    return directives[stage].format(finish_tool=finish_tool_name(context.context))


class ReportUsageHooks(config.UsageAccounting, RunHooks[dict[str, Any]]):
    """Persist SDK-native usage and warn/stop as turn and cost budgets are consumed."""
