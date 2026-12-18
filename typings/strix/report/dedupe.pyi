from typing import Any

from agents.models.interface import Model

from strix.config.settings import DedupeSettings

def resolve_dedupe_model(dedupe: DedupeSettings, model_name: str) -> Model: ...
async def check_duplicate(
    candidate: dict[str, Any], existing_reports: list[dict[str, Any]]
) -> dict[str, Any]: ...
