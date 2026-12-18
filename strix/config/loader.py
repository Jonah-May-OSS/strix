"""Settings loader, override switch, and disk persistence."""

from __future__ import annotations

import logging
import os
from functools import cache
from pathlib import Path
from types import UnionType
from typing import TYPE_CHECKING, Any, Union, get_args, get_origin

from pydantic import AliasChoices, BaseModel

from strix.config.settings import Settings
from strix.utils.local_policy import local_policy


if TYPE_CHECKING:
    from pydantic.fields import FieldInfo


logger = logging.getLogger(__name__)


_DEFAULT_PATH: Path = Path.home() / ".strix" / "cli-config.json"
_override: Path | None = None
_cached: Settings | None = None


def load_settings() -> Settings:
    """Resolve settings from env + JSON file + defaults. Memoized.

    Precedence: env vars win, then the JSON file, then field defaults.
    """
    global _cached  # noqa: PLW0603
    if _cached is None:
        source_path = _override or _DEFAULT_PATH
        init_kwargs: dict[str, Any] = _read_json_overrides(source_path)
        _cached = Settings(**init_kwargs)
        logger.debug(
            "load_settings: resolved (override=%s, file_used=%s, json_keys=%d)",
            _override is not None,
            source_path.exists(),
            sum(len(v) for v in init_kwargs.values()),
        )
    return _cached


def apply_config_override(path: Path) -> None:
    """Switch the JSON source to ``path`` and invalidate the cache."""
    global _override, _cached  # noqa: PLW0603
    _override = path
    _cached = None
    logger.info("config override applied: %s", path)


def persist_current() -> None:
    """Merge currently-set env vars into the active config file (0o600).

    Values already in the file survive when their env var is unset, so a
    run that gets its settings from the file does not erase them. An env
    var set to the empty string clears the field from the file. A change to
    any linked LLM connection var drops the whole stored connection first.
    """
    load_settings()
    _settings_file(_override or _DEFAULT_PATH, persist=True)


def _aliases_for(finfo: FieldInfo) -> list[str]:
    """Collect every env-var name that should populate ``finfo``."""
    aliases: list[str] = []
    if finfo.alias:
        aliases.append(finfo.alias)
    va = finfo.validation_alias
    if isinstance(va, AliasChoices):
        aliases.extend(c for c in va.choices if isinstance(c, str))
    elif isinstance(va, str):
        aliases.append(va)
    return aliases


@cache
def _schema() -> list[dict[str, Any]]:
    """Project the installed Pydantic schema without duplicating aliases in Rust."""
    fields = []
    for section, info in Settings.model_fields.items():
        model = info.annotation
        if isinstance(model, type) and issubclass(model, BaseModel):
            for name, field in model.model_fields.items():
                fields.append(
                    {
                        "section": section,
                        "name": name,
                        "aliases": [a.upper() for a in _aliases_for(field)],
                        "object": _is_dict_field(field),
                    }
                )
    return fields


def _settings_file(path: Path, *, persist: bool) -> dict[str, dict[str, Any]]:
    fields = _schema()
    keys = {alias for field in fields for alias in field["aliases"]}
    # Only connection comparisons need actual values during a read.
    compare = {
        alias
        for field in fields
        if field["section"] == "llm" and field["name"] in {"model", "api_key", "api_base"}
        for alias in field["aliases"]
    }
    env = {
        k.upper(): v if persist or k.upper() in compare else None
        for k, v in os.environ.items()
        if k.upper() in keys
    }
    result = local_policy(
        "settings",
        data={
            "path": str(path.absolute()),
            "persist": persist,
            "fields": fields,
            "environment": env,
        },
    )
    if persist:
        return {}
    if not isinstance(result, dict):
        raise OSError("Invalid native settings response")
    return result


def _read_json_overrides(path: Path) -> dict[str, dict[str, Any]]:
    return _settings_file(path, persist=False) if path.exists() else {}


def _is_dict_field(finfo: FieldInfo) -> bool:
    annotation = finfo.annotation
    candidates = (
        get_args(annotation) if get_origin(annotation) in (Union, UnionType) else (annotation,)
    )
    return any(c is dict or get_origin(c) is dict for c in candidates)
