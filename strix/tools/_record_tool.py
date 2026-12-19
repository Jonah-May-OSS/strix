"""Expose native record operations through the SDK's annotated function API."""

from __future__ import annotations

from inspect import Parameter, Signature
from typing import TYPE_CHECKING, Any

from agents import FunctionTool, RunContextWrapper, function_tool


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


def record_tool(
    name: str,
    doc: str,
    fields: list[tuple[str, Any, Any]],
    dispatch: Callable[[str, Any, dict[str, Any]], str | Awaitable[str]],
    *,
    timeout: int = 30,
    strict: bool = True,
) -> FunctionTool:
    """Keep validation, errors, schema generation and timeouts in the SDK."""
    parameters = [Parameter("ctx", Parameter.POSITIONAL_OR_KEYWORD, annotation=RunContextWrapper)]
    parameters.extend(
        Parameter(key, Parameter.POSITIONAL_OR_KEYWORD, annotation=hint, default=default)
        for key, hint, default in fields
    )
    signature = Signature(parameters, return_annotation=str)

    async def invoke(*args: Any, **kwargs: Any) -> str:
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        values = bound.arguments
        ctx = values.pop("ctx")
        result = dispatch(name, ctx, values)
        return result if isinstance(result, str) else await result

    invoke.__name__ = name
    invoke.__doc__ = doc
    invoke.__annotations__ = {p.name: p.annotation for p in parameters} | {"return": str}
    vars(invoke)["__signature__"] = signature
    return function_tool(invoke, timeout=timeout, strict_mode=strict)
