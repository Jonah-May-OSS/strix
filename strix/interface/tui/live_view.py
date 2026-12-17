"""Live terminal events and their connection to native saved history."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path

from strix.interface.viewer.native import terminal_history


class TuiLiveView:
    _history_limit = 0  # Unbounded for clients without a rolling window.

    def __init__(self) -> None:
        self.agents: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self._next_event_id = 1
        self._open_assistant_event_by_agent: dict[str, dict[str, Any]] = {}
        self._tool_event_by_agent_and_call_id: dict[tuple[str, str], dict[str, Any]] = {}
        self._user_instruction: str | None = None
        self._user_instruction_at: str | None = None
        self._user_instruction_shown = False

    def _mcp_tool_fields(self, tool_name: str, args: dict[str, Any]) -> dict[str, str]:
        """Event fields naming the MCP server a tool call went out to, if any.

        Delegates to the shared engine resolver :func:`resolve_mcp_call` so a
        dispatch call is attributed the same way here and in strix-pro's tracer.
        The projection has no live registry, so it passes none: it reports the
        connection and tool read from the call's arguments and leaves the provider
        out. Empty for every other tool, which is what tells an interface to
        render the call as one of its own rather than as a call to a user's
        server. ``describe_mcp`` resolves with an empty tool, which tells both
        renderers to present the row as inspecting the connection itself.
        """
        from strix.tools.mcp import resolve_mcp_call  # noqa: PLC0415 - live events only

        info = resolve_mcp_call(tool_name, args)
        if info is None:
            return {}
        return {"mcp_connection": info.connection, "mcp_tool": info.tool}

    def set_user_instruction(self, text: str | None, *, timestamp: str | None = None) -> None:
        """Open the transcript with what the user asked for.

        The prompt from the start screen, ``--instruction`` and
        ``--instruction-file`` all reach the agent folded into its task, which the
        transcript does not show. This replays it as their first message instead,
        once, against the root agent - which may not exist yet, so it is held
        until that agent appears.
        """
        if self._user_instruction_shown or not (text or "").strip():
            return
        self._user_instruction = str(text).strip()
        self._user_instruction_at = timestamp
        self.flush_user_instruction()

    def flush_user_instruction(self) -> bool:
        """Post the held opening message once a root agent exists, once.

        Driven from wherever the agent graph is refreshed rather than from
        ``upsert_agent``, which subclasses override without calling back here.
        Returns whether it posted, so callers can report the change.
        """
        if self._user_instruction_shown or not self._user_instruction:
            return False
        root_id = next(
            (agent_id for agent_id, agent in self.agents.items() if agent.get("parent_id") is None),
            None,
        )
        if root_id is None:
            return False
        self._user_instruction_shown = True
        self._append_event(
            root_id,
            "chat",
            {
                "role": "user",
                "content": self._user_instruction,
                "metadata": {"source": "user_instruction"},
            },
            timestamp=self._user_instruction_at,
        )
        return True

    def hydrate_from_run_dir(self, run_dir: Path) -> None:
        """Attach a native replay to the live UI's event and tool indexes."""
        agents, events, skipped, instruction = terminal_history(run_dir, self._history_limit)
        for agent in agents:
            self.upsert_agent(
                agent["id"],
                name=agent["name"],
                parent_id=agent["parent_id"],
                status=agent["status"],
                error_message=agent.get("error_message"),
            )
        self._user_instruction_shown |= instruction
        self.flush_user_instruction()
        self._next_event_id += skipped
        for saved in events:
            data = saved["data"]
            agent_id = saved["agent_id"]
            event = self._append_event(agent_id, saved["type"], data, timestamp=saved["timestamp"])
            event["version"] = saved["version"]
            if saved["type"] == "tool":
                self._tool_event_by_agent_and_call_id[agent_id, data["call_id"]] = event

    def upsert_agent(
        self,
        agent_id: str,
        *,
        name: str | None = None,
        parent_id: str | None = None,
        status: str | None = None,
        error_message: str | None = None,
    ) -> None:
        now = datetime.now(UTC).isoformat()
        current = self.agents.setdefault(
            agent_id,
            {
                "id": agent_id,
                "name": name or agent_id,
                "parent_id": parent_id,
                "status": status or "running",
                "created_at": now,
                "updated_at": now,
            },
        )
        if name is not None:
            current["name"] = name
        if parent_id is not None or "parent_id" not in current:
            current["parent_id"] = parent_id
        if status is not None:
            current["status"] = status
        if error_message is not None:
            current["error_message"] = error_message
        current["updated_at"] = now

    def record_agent_error(self, agent_id: str, error: str) -> None:
        self._append_event(
            agent_id,
            "chat",
            {
                "role": "assistant",
                "content": (f"An error occurred: {error}\nI'm now waiting for new instructions."),
                "metadata": {"source": "agent_error"},
            },
        )

    def record_user_message(self, agent_id: str, content: str) -> None:
        self._append_event(
            agent_id,
            "chat",
            {
                "role": "user",
                "content": content,
                "metadata": {"source": "tui_user"},
            },
        )

    def ingest_sdk_event(self, agent_id: str, event: Any) -> None:
        event_type = getattr(event, "type", "")
        if event_type == "raw_response_event":
            self._ingest_raw_response_event(agent_id, getattr(event, "data", None))
            return
        if event_type != "run_item_stream_event":
            return

        item = getattr(event, "item", None)
        item_type = getattr(item, "type", "")
        if item_type == "message_output_item":
            self._record_assistant_message(agent_id, _sdk_message_text(item), final=True)
        elif item_type == "tool_call_item":
            self._record_tool_call(agent_id, item)
        elif item_type == "tool_call_output_item":
            self._record_tool_output(agent_id, item)

    def events_for_agent(self, agent_id: str) -> list[dict[str, Any]]:
        return [event for event in self.events if event.get("agent_id") == agent_id]

    def has_events_for_agent(self, agent_id: str) -> bool:
        return any(event.get("agent_id") == agent_id for event in self.events)

    def _ingest_raw_response_event(self, agent_id: str, data: Any) -> None:
        data_type = getattr(data, "type", "")
        if data_type == "response.output_text.delta":
            delta = getattr(data, "delta", "")
            if delta:
                self._record_assistant_message(agent_id, str(delta), final=False)

    def _record_assistant_message(self, agent_id: str, content: str, *, final: bool) -> None:
        if not content:
            return
        existing = self._open_assistant_event_by_agent.get(agent_id)
        if existing is None:
            event = self._append_event(
                agent_id,
                "chat",
                {
                    "role": "assistant",
                    "content": content,
                    "metadata": {"source": "sdk_stream", "streaming": not final},
                },
            )
            if not final:
                self._open_assistant_event_by_agent[agent_id] = event
            return

        data = existing["data"]
        if final:
            data["content"] = content
            data["metadata"]["streaming"] = False
            self._open_assistant_event_by_agent.pop(agent_id, None)
        else:
            data["content"] = f"{data.get('content', '')}{content}"
        self._bump_event(existing)

    def _record_tool_call(self, agent_id: str, item: Any) -> None:
        self._record_tool_call_data(agent_id, _sdk_tool_call_data(item))

    def _record_tool_call_data(
        self,
        agent_id: str,
        call: dict[str, Any],
        *,
        timestamp: str | None = None,
    ) -> None:
        call_id = call["call_id"]
        event_key = (agent_id, call_id)
        existing = self._tool_event_by_agent_and_call_id.get(event_key)
        tool_data = {
            "tool_name": call["tool_name"],
            "args": call["args"],
            "status": "running",
            "agent_id": agent_id,
            "call_id": call_id,
            **self._mcp_tool_fields(call["tool_name"], call["args"]),
        }
        if existing is None:
            event = self._append_event(agent_id, "tool", tool_data, timestamp=timestamp)
            self._tool_event_by_agent_and_call_id[event_key] = event
        else:
            existing["data"].update(tool_data)
            self._bump_event(existing, timestamp=timestamp)

    def _record_tool_output(self, agent_id: str, item: Any) -> None:
        self._record_tool_output_data(agent_id, _sdk_tool_output_data(item))

    def _record_tool_output_data(
        self,
        agent_id: str,
        output: dict[str, Any],
        *,
        timestamp: str | None = None,
    ) -> None:
        call_id = output["call_id"]
        event_key = (agent_id, call_id)
        event = self._tool_event_by_agent_and_call_id.get(event_key)
        if event is None:
            # No prior call event to update, so its arguments are gone and the
            # connection an MCP call went out to cannot be recovered. The matching
            # call event, when there is one, already carries the MCP fields; this
            # arrives only when the call was never projected, so it stays generic.
            event = self._append_event(
                agent_id,
                "tool",
                {
                    "tool_name": output["tool_name"],
                    "args": {},
                    "status": "completed",
                    "agent_id": agent_id,
                    "call_id": call_id,
                },
                timestamp=timestamp,
            )
            self._tool_event_by_agent_and_call_id[event_key] = event

        result = _normalize_image_result(_parse_json_value(output["output"]))
        event["data"]["result"] = result
        event["data"]["status"] = _tool_status_from_result(result)
        self._bump_event(event, timestamp=timestamp)

    def _append_event(
        self,
        agent_id: str,
        event_type: str,
        data: dict[str, Any],
        *,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        event = {
            "id": f"{event_type}_{self._next_event_id}",
            "type": event_type,
            "agent_id": agent_id,
            "timestamp": timestamp or datetime.now(UTC).isoformat(),
            "version": 0,
            "data": data,
        }
        self._next_event_id += 1
        self.events.append(event)
        return event

    @staticmethod
    def _bump_event(event: dict[str, Any], *, timestamp: str | None = None) -> None:
        event["version"] = int(event.get("version", 0)) + 1
        event["timestamp"] = timestamp or datetime.now(UTC).isoformat()


def _sdk_tool_call_data(item: Any) -> dict[str, Any]:
    raw = getattr(item, "raw_item", None)
    call_id = str(_raw_field(raw, "call_id") or _raw_field(raw, "id") or id(item))
    tool_name = str(
        _raw_field(raw, "name") or _raw_field(raw, "type") or getattr(item, "title", None) or "tool"
    )
    return {
        "call_id": call_id,
        "tool_name": tool_name,
        "args": _parse_json_object(_raw_field(raw, "arguments")),
    }


def _sdk_tool_output_data(item: Any) -> dict[str, Any]:
    raw = getattr(item, "raw_item", None)
    call_id = str(_raw_field(raw, "call_id") or _raw_field(raw, "id") or id(item))
    return {
        "call_id": call_id,
        "tool_name": str(_raw_field(raw, "name") or _raw_field(raw, "type") or "tool"),
        "output": getattr(item, "output", _raw_field(raw, "output")),
    }


def _sdk_message_text(item: Any) -> str:
    raw = getattr(item, "raw_item", None)
    return _message_content_text(_raw_field(raw, "content", []))


def _message_content_text(content: Any) -> str:
    parts: list[str] = []
    content_items = content if isinstance(content, list) else [content]
    for part in content_items:
        if isinstance(part, str):
            parts.append(part)
            continue
        text = _raw_field(part, "text")
        if isinstance(text, str):
            parts.append(text)
    return "".join(parts)


def _raw_field(raw: Any, key: str, default: Any = None) -> Any:
    if isinstance(raw, dict):
        return raw.get(key, default)
    return getattr(raw, key, default)


def _parse_json_object(value: Any) -> dict[str, Any]:
    parsed = _parse_json_value(value)
    return parsed if isinstance(parsed, dict) else {}


def _parse_json_value(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return value


def _normalize_image_result(result: Any) -> Any:
    image_url = _image_url_from_result(result)
    if image_url is None:
        return result
    return {"type": "image", "image_url": image_url}


def _image_url_from_result(result: Any) -> str | None:
    if isinstance(result, list):
        for block in result:
            url = _image_url_from_result(block)
            if url is not None:
                return url
        return None
    if isinstance(result, dict):
        if result.get("type") in {"image", "input_image", "output_image"}:
            url = result.get("image_url")
            return url if isinstance(url, str) and url.startswith("data:image/") else None
        return None
    from agents.tool import ToolOutputImage  # noqa: PLC0415 - live SDK objects only

    if isinstance(result, ToolOutputImage) and isinstance(result.image_url, str):
        return result.image_url if result.image_url.startswith("data:image/") else None
    return None


def _tool_status_from_result(result: Any) -> str:
    if isinstance(result, dict) and result.get("success") is False:
        return "failed"
    return "completed"
