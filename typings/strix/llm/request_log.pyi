from collections.abc import AsyncIterator

from agents.agent_output import AgentOutputSchemaBase
from agents.handoffs import Handoff
from agents.items import ModelResponse, TResponseInputItem, TResponseStreamEvent
from agents.model_settings import ModelSettings
from agents.models.interface import Model, ModelTracing
from agents.tool import Tool
from openai.types.responses import ResponsePromptParam

from strix.telemetry import diagnostics

ERROR_MESSAGE_MAX_CHARS = diagnostics.ERROR_MESSAGE_MAX_CHARS
FINISH_REASON_MAX_CHARS = diagnostics.FINISH_REASON_MAX_CHARS
HttpReply = diagnostics.HttpReply
LlmCallContext = diagnostics.LlmCallContext
LlmRequestEvent = diagnostics.LlmRequestEvent
LlmRequestSink = diagnostics.LlmRequestSink
Outcome = diagnostics.Outcome
Route = diagnostics.Route
_build_litellm_logger = diagnostics._build_litellm_logger
_detail_policy = diagnostics._detail_policy
_dispatch = diagnostics._dispatch
_header_plan = diagnostics._header_plan
_http_reply = diagnostics._http_reply
_is_abandonment = diagnostics._is_abandonment
_log_line_sink = diagnostics._log_line_sink
_openai_finish_reason = diagnostics._openai_finish_reason
_OpenAiRequest = diagnostics._OpenAiRequest
_reset_http_reply = diagnostics._reset_http_reply
api_host = diagnostics.api_host
bind_call_context = diagnostics.bind_call_context
bound_details = diagnostics.bound_details
clean_error_message = diagnostics.clean_error_message
current_call_context = diagnostics.current_call_context
emit = diagnostics.emit
event_from_litellm = diagnostics.event_from_litellm
failure_text = diagnostics.failure_text
headers_from_response = diagnostics.headers_from_response
install = diagnostics.install
json_size = diagnostics.json_size
json_text = diagnostics.json_text
merge_details = diagnostics.merge_details
observe_http_client = diagnostics.observe_http_client
record_http_reply = diagnostics.record_http_reply
record_upstream_provider = diagnostics.record_upstream_provider
register_sink = diagnostics.register_sink
request_id_from_headers = diagnostics.request_id_from_headers
request_id_from_reply = diagnostics.request_id_from_reply
request_id_from_text = diagnostics.request_id_from_text
reset_call_context = diagnostics.reset_call_context
set_retry_attempt = diagnostics.set_retry_attempt
unregister_sink = diagnostics.unregister_sink
CANCEL_REASON_PREFIX: str

class _ResponseMethods(Model):
    async def close(self) -> None: ...
    async def get_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> ModelResponse: ...
    def stream_response(
        self,
        system_instructions: str | None,
        input: str | list[TResponseInputItem],  # noqa: A002
        model_settings: ModelSettings,
        tools: list[Tool],
        output_schema: AgentOutputSchemaBase | None,
        handoffs: list[Handoff],
        tracing: ModelTracing,
        *,
        previous_response_id: str | None,
        conversation_id: str | None,
        prompt: ResponsePromptParam | None,
    ) -> AsyncIterator[TResponseStreamEvent]: ...

class RequestLoggingModel(diagnostics._LoggingModel, _ResponseMethods): ...

class _NonStreamingModel(_ResponseMethods):
    _inner: Model
    def __init__(self, inner: Model) -> None: ...
