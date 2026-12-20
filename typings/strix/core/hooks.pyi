from typing import Any

from agents import RunContextWrapper
from agents.lifecycle import RunHooks

from strix import config
from strix.core.agents import BudgetPolicy as BudgetPolicy

LLM_TURN_KEY: str
SUBAGENT_TURN_LIMITS_KEY: str
TURN_LIMIT_KEY: str
LLM_MODEL_KEY: str
FINISH_TOOL_KEY: str
BudgetExceededError = config.BudgetExceededError
BudgetPausedError = config.BudgetPausedError
SubagentBudgetReservedError = config.SubagentBudgetReservedError
_validate_budget = config._validate_budget
recomputed_budget_flags = config.recomputed_budget_flags
_crossed_stage = config._crossed_stage

def subagent_finish_tool(context: dict[str, Any]) -> str: ...
def finish_tool_name(context: dict[str, Any]) -> str: ...
def _wrapup_directive(context: RunContextWrapper[dict[str, Any]], stage: int) -> str: ...

class ReportUsageHooks(config.UsageAccounting, RunHooks[dict[str, Any]]): ...
