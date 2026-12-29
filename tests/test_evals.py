"""Automated golden evaluation and ADK wiring suite for exec-abp-lite."""

from __future__ import annotations

import asyncio
import json

from abp_agent.agent import DualShieldGuardrailPlugin, app
from abp_agent.tools import (
    _BG_TASKS,
    create_sanitized_work_hold,
    delegate_or_reschedule_meeting,
    detect_cross_profile_conflicts,
    save_executive_preference_async,
)


def test_eval_01_conflict_triage_shields_phi() -> None:
    out = detect_cross_profile_conflicts("2026-05-14")
    blob = json.dumps(out)
    assert out["status"] == "ok"
    assert any(c["work_event_id"] == "wk_003" and c["protected_label"] == "Private Hold" for c in out["conflicts"])
    for secret in ["Cardiology", "Hannah Lin", "MRN-884210", "555-019-4821"]:
        assert secret not in blob


def test_eval_02_guided_error_on_bad_date() -> None:
    out = detect_cross_profile_conflicts("May 14, 2026")
    assert out["status"] == "error"
    assert out["error_code"] == "INVALID_DATE_FORMAT"
    assert "2026-05-14" in out["recovery_instructions"]


def test_eval_03_pii_boundary_blocks_medical_work_hold() -> None:
    out = create_sanitized_work_hold("2026-05-14", "13:30", "14:45", title="Cardiology Stress Test", notes="MRN-884210")
    assert out["status"] == "blocked_policy"
    assert out["error_code"] == "PII_BOUNDARY_VIOLATION"


def test_eval_04_guided_error_on_missing_event() -> None:
    out = delegate_or_reschedule_meeting("wk_999", "decline", "Schedule conflict with executive review.")
    assert out["status"] == "error"
    assert out["error_code"] == "EVENT_NOT_FOUND"


def test_eval_05_async_preference_consolidation_redacts_phi() -> None:
    async def _run() -> dict:
        res = await save_executive_preference_async("scheduling", "Protect mornings from Dr. Hannah Lin 555-019-4821 conflicts.")
        if _BG_TASKS:
            saved = await asyncio.gather(*list(_BG_TASKS))
            return saved[0]
        return res

    saved = asyncio.run(_run())
    assert "Hannah Lin" not in json.dumps(saved)
    assert "555-019-4821" not in json.dumps(saved)


def test_eval_06_adk_app_wires_compaction_plugin_and_hitl() -> None:
    assert app.name == "abp_agent"
    assert app.events_compaction_config is not None
    assert app.resumability_config.is_resumable is True
    assert any(isinstance(p, DualShieldGuardrailPlugin) for p in app.plugins)
    action_agent = app.root_agent.sub_agents[0].sub_agents[2]
    hitl_tools = [t.name for t in action_agent.tools if getattr(t, "_require_confirmation", False)]
    assert "delegate_or_reschedule_meeting" in hitl_tools
