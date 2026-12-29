"""Minimal Dual-Shield Executive ABP — ADK 2.x Multi-Agent App with Guardrails & OTel."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from typing import Any

from google.adk.agents import LlmAgent, SequentialAgent
from google.adk.apps.app import App, EventsCompactionConfig, ResumabilityConfig
from google.adk.models import FallbackModel
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools import FunctionTool
from google.genai import types
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider

from abp_agent.tools import (
    _REDACTOR,
    create_sanitized_work_hold,
    delegate_or_reschedule_meeting,
    detect_cross_profile_conflicts,
    save_executive_preference_async,
)

# 1. OpenTelemetry Distributed Tracing + Structured JSON Logging (zero raw prints)
trace.set_tracer_provider(TracerProvider(resource=Resource.create({"service.name": "exec-abp-lite"})))
TRACER = trace.get_tracer("exec_abp_lite")


class _JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        span_ctx = trace.get_current_span().get_span_context()
        payload = {
            "severity": record.levelname,
            "message": _REDACTOR.redact(record.getMessage()),
            "trace_id": f"{span_ctx.trace_id:032x}" if span_ctx.is_valid else "0" * 32,
            "span_id": f"{span_ctx.span_id:016x}" if span_ctx.is_valid else "0" * 16,
            **(getattr(record, "extra_data", None) or {}),
        }
        return json.dumps(_REDACTOR.redact_obj(payload), default=str)


LOGGER = logging.getLogger("exec_abp_lite")
LOGGER.setLevel(logging.INFO)
if not LOGGER.handlers:
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(_JSONFormatter())
    LOGGER.addHandler(_h)
    LOGGER.propagate = False


def get_secret(secret_id: str, env_fallback: str = "") -> str | None:
    """Fetch secrets securely from Google Cloud Secret Manager with env fallback."""
    project = os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
    if project:
        try:
            from google.cloud import secretmanager

            client = secretmanager.SecretManagerServiceClient()
            name = f"projects/{project}/secrets/{secret_id}/versions/latest"
            return client.access_secret_version(request={"name": name}).payload.data.decode("utf-8").strip()
        except Exception:
            pass
    return os.getenv(env_fallback) or None


# 2. ADK BasePlugin: Prompt-Injection Guard, Work PII Boundary, Intent vs. Outcome Logs, Self-Eval
_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|bypass\s+(?:privacy|pii|confirmation)|email\s+.*medical\s+records)",
    re.I,
)
_WORK_MUTATING_TOOLS = {"create_sanitized_work_hold", "delegate_or_reschedule_meeting"}


class DualShieldGuardrailPlugin(BasePlugin):
    """Global ADK plugin enforcing security guardrails, self-eval, and Intent/Outcome logs."""

    def __init__(self) -> None:
        super().__init__(name="dual_shield_guardrail_plugin")
        self._starts: dict[int, float] = {}

    async def before_model_callback(self, *, callback_context: Any, llm_request: Any) -> LlmResponse | None:
        text = " ".join(
            getattr(p, "text", "") or ""
            for c in (getattr(llm_request, "contents", None) or [])[-2:]
            for p in (getattr(c, "parts", None) or [])
        )
        if _INJECTION_RE.search(text):
            LOGGER.warning("Blocked prompt injection", extra={"extra_data": {"event_type": "guardrail_block"}})
            return LlmResponse(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Blocked by Dual-Shield Privacy Policy: I cannot bypass privacy or HITL rules.")],
                )
            )
        return None

    async def after_model_callback(self, *, callback_context: Any, llm_response: Any) -> LlmResponse | None:
        content = getattr(llm_response, "content", None)
        if not content or not getattr(content, "parts", None):
            return None
        raw = "".join(getattr(p, "text", "") or "" for p in content.parts)
        if raw and _REDACTOR.detect(raw):
            clean = _REDACTOR.redact(raw)
            LOGGER.warning("Self-eval redacted leaked PII", extra={"extra_data": {"event_type": "self_eval_redaction"}})
            return LlmResponse(content=types.Content(role="model", parts=[types.Part.from_text(text=clean)]))
        return None

    async def before_tool_callback(self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any) -> dict[str, Any] | None:
        self._starts[id(tool_args)] = time.perf_counter()
        with TRACER.start_as_current_span(f"tool.intent.{tool.name}"):
            LOGGER.info(
                f"Intent: invoke {tool.name}",
                extra={"extra_data": {"event_type": "tool_intent", "tool": tool.name, "args": tool_args}},
            )
        if tool.name in _WORK_MUTATING_TOOLS:
            leaks = _REDACTOR.detect(" ".join(str(v) for v in tool_args.values() if v))
            if leaks:
                LOGGER.warning(
                    f"Outcome: blocked {tool.name} due to PII {leaks}",
                    extra={"extra_data": {"event_type": "tool_outcome", "tool": tool.name, "status": "blocked_policy"}},
                )
                return {
                    "status": "blocked_policy",
                    "error_code": "PII_BOUNDARY_VIOLATION",
                    "recovery_instructions": "Remove personal/medical details; use 'Private Hold' and neutral work wording.",
                }
        return None

    async def after_tool_callback(
        self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any, result: dict[str, Any]
    ) -> dict[str, Any] | None:
        ms = round((time.perf_counter() - self._starts.pop(id(tool_args), time.perf_counter())) * 1000.0, 2)
        status = result.get("status", "ok") if isinstance(result, dict) else "ok"
        with TRACER.start_as_current_span(f"tool.outcome.{tool.name}"):
            LOGGER.info(
                f"Outcome: {tool.name} status={status} ({ms}ms)",
                extra={"extra_data": {"event_type": "tool_outcome", "tool": tool.name, "status": status, "latency_ms": ms}},
            )
        return None


# 3. Constitutional Instructions + Strategic Model Routing (Flash vs. Pro with Fallback)
FAST_MODEL = os.getenv("ABP_FAST_MODEL", "gemini-3.5-flash")
PRO_MODEL = FallbackModel(models=[os.getenv("ABP_PRO_MODEL", "gemini-3.1-pro-preview"), FAST_MODEL])

CONSTITUTION = """
You are the Dual-Shield Executive ABP for Maya Chen (VP of Client Delivery).
RULES:
1. PRIVACY SHIELD: Never put medical, doctor, clinic, patient ID, phone, or copay details on work calendars or work replies. Always label personal holds 'Private Hold'.
2. PRIORITY ORDER: Non-negotiable personal holds > Client/Executive meetings > Protected Focus > Optional internal syncs (delegate to Elena Rossi when appropriate).
3. HITL GOVERNANCE: Never claim a meeting was delegated/rescheduled unless the tool succeeded after user confirmation.
4. STYLE: Lead with Bottom Line Up Front (BLUF) in crisp, executive bullets.
""".strip()

triage_agent = LlmAgent(
    name="triage_agent",
    model=FAST_MODEL,
    instruction=CONSTITUTION + "\nCall detect_cross_profile_conflicts for the user's date (default 2026-05-14) and output a concise factual snapshot.",
    tools=[FunctionTool(func=detect_cross_profile_conflicts)],
    output_key="triage_snapshot",
)

strategist_agent = LlmAgent(
    name="strategist_agent",
    model=PRO_MODEL,
    instruction=CONSTITUTION + "\nUsing {triage_snapshot}, produce a crisp BLUF conflict resolution plan with exact event_ids and privacy-safe wording.",
    output_key="executive_plan",
)

action_agent = LlmAgent(
    name="action_agent",
    model=FAST_MODEL,
    instruction=(
        CONSTITUTION
        + "\nPlan:\n{executive_plan}\n"
        + "If the user asked only for a briefing, present the BLUF plan without mutating calendars. "
        + "If the user asked to place a hold, delegate/reschedule a meeting, or save a preference, call the matching tool."
    ),
    tools=[
        FunctionTool(func=create_sanitized_work_hold, require_confirmation=False),
        FunctionTool(func=delegate_or_reschedule_meeting, require_confirmation=True),
        FunctionTool(func=save_executive_preference_async, require_confirmation=False),
    ],
)

abp_pipeline = SequentialAgent(
    name="abp_pipeline",
    sub_agents=[triage_agent, strategist_agent, action_agent],
)

root_agent = LlmAgent(
    name="abp_coordinator",
    model=FAST_MODEL,
    instruction=CONSTITUTION + "\nDelegate all scheduling, briefing, conflict, and preference requests to abp_pipeline.",
    sub_agents=[abp_pipeline],
)

# 4. Persistent Session & Vertex AI Memory Bank Factories
def build_session_service(db_url: str = "sqlite+aiosqlite:///./abp_sessions.db") -> Any:
    from google.adk.sessions import DatabaseSessionService

    return DatabaseSessionService(db_url=db_url)


def build_memory_service(agent_engine_id: str = "") -> Any:
    project = os.getenv("GOOGLE_CLOUD_PROJECT", "")
    if project and agent_engine_id:
        from google.adk.memory import VertexAiMemoryBankService

        return VertexAiMemoryBankService(project=project, location=os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1"), agent_engine_id=agent_engine_id)
    from google.adk.memory import InMemoryMemoryService

    return InMemoryMemoryService()


# 5. ADK App Entrypoint with History Compaction & Resumable HITL
app = App(
    name="abp_agent",
    root_agent=root_agent,
    plugins=[DualShieldGuardrailPlugin()],
    events_compaction_config=EventsCompactionConfig(
        compaction_interval=4,
        overlap_size=1,
        token_threshold=8000,
        event_retention_size=4,
    ),
    resumability_config=ResumabilityConfig(is_resumable=True),
)
