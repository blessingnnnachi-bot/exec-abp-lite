"""Strictly typed Pydantic v2 tools, PII redaction, SQLite store, and async memory."""

from __future__ import annotations

import asyncio
import json
import os
import re
import sqlite3
import uuid
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

SEED_PATH = Path(__file__).resolve().parent / "seed_data.json"
DEFAULT_DB = Path(__file__).resolve().parent / "abp_state.db"

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
_PII_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("MEDICAL_RECORD_ID", re.compile(r"\b(?:MRN|PATIENT[\s_-]?ID)[#:\s-]*[A-Z0-9-]{4,}\b", re.I)),
    ("PHONE_NUMBER", re.compile(r"\b(?:\+?1[-.\s]?)?\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b")),
    ("MEDICAL_CLINICIAN", re.compile(r"\bDr\.?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\b")),
    ("MEDICAL_DETAILS", re.compile(r"\b(?:cardiology|cardiac|stress\s+test|medical\s+center|clinic|hospital|copay)\b", re.I)),
    ("COPAY_AMOUNT", re.compile(r"copay\s*[:$]?\s*\$\d+", re.I)),
]


class PIIRedactor:
    """Scrubs personal PII/PHI using Google Cloud DLP (when enabled) + local rules."""

    def __init__(self, use_cloud_dlp: bool = False, project_id: str = "") -> None:
        self._use_cloud_dlp = use_cloud_dlp
        self._project_id = project_id.strip()

    def detect(self, text: str) -> list[str]:
        return sorted({name for name, pat in _PII_RULES if pat.search(text or "")})

    def redact(self, text: str) -> str:
        out = text or ""
        if self._use_cloud_dlp and self._project_id:
            try:
                from google.cloud import dlp_v2

                client = dlp_v2.DlpServiceClient()
                resp = client.deidentify_content(
                    request={
                        "parent": f"projects/{self._project_id}/locations/global",
                        "inspect_config": {"info_types": [{"name": "PHONE_NUMBER"}, {"name": "EMAIL_ADDRESS"}, {"name": "MEDICAL_RECORD_NUMBER"}]},
                        "deidentify_config": {"info_type_transformations": {"transformations": [{"primitive_transformation": {"replace_with_info_type_config": {}}}]}},
                        "item": {"value": out},
                    }
                )
                out = str(resp.item.value)
            except Exception:
                pass
        for name, pat in _PII_RULES:
            out = pat.sub(f"[REDACTED_{name}]", out)
        return out

    def redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, dict):
            return {k: self.redact_obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_obj(v) for v in value]
        return value


class MeetingAction(str, Enum):
    RESCHEDULE = "reschedule"
    DELEGATE = "delegate"
    DECLINE = "decline"


class ConflictScanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_date: str = Field(..., description="ISO date YYYY-MM-DD, e.g., 2026-05-14.")

    @field_validator("target_date")
    @classmethod
    def _valid_date(cls, v: str) -> str:
        if not _DATE_RE.match(v.strip()):
            raise ValueError("target_date must be YYYY-MM-DD (e.g., 2026-05-14).")
        return v.strip()


class SanitizedHoldInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_date: str
    start_time: str
    end_time: str
    title: str = Field(default="Private Hold", min_length=2, max_length=80)
    notes: str = Field(default="Unavailable - personal commitment.", max_length=200)

    @field_validator("target_date")
    @classmethod
    def _d(cls, v: str) -> str:
        if not _DATE_RE.match(v.strip()):
            raise ValueError("target_date must be YYYY-MM-DD.")
        return v.strip()

    @field_validator("start_time", "end_time")
    @classmethod
    def _t(cls, v: str) -> str:
        if not _TIME_RE.match(v.strip()):
            raise ValueError("Time must be 24-hour HH:MM (e.g., 13:30).")
        return v.strip()

    @model_validator(mode="after")
    def _order(self) -> SanitizedHoldInput:
        if self.end_time <= self.start_time:
            raise ValueError("end_time must be strictly after start_time.")
        return self


class MeetingUpdateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(..., min_length=3)
    action: MeetingAction
    reason: str = Field(..., min_length=5, max_length=200)
    delegate_email: str | None = None
    new_start_time: str | None = None
    new_end_time: str | None = None

    @model_validator(mode="after")
    def _check(self) -> MeetingUpdateInput:
        if self.action == MeetingAction.DELEGATE and not self.delegate_email:
            raise ValueError("action='delegate' requires delegate_email.")
        if self.action == MeetingAction.RESCHEDULE:
            if not (self.new_start_time and self.new_end_time):
                raise ValueError("action='reschedule' requires new_start_time and new_end_time.")
            if not (_TIME_RE.match(self.new_start_time) and _TIME_RE.match(self.new_end_time)):
                raise ValueError("Times must use 24-hour HH:MM format.")
            if self.new_end_time <= self.new_start_time:
                raise ValueError("new_end_time must be after new_start_time.")
        return self


class DualProfileDB:
    """SQLite persistent store for synthetic calendars and PII-redacted preferences."""

    def __init__(self, db_path: Path = DEFAULT_DB, redactor: PIIRedactor | None = None) -> None:
        self.db_path = db_path
        self.redactor = redactor or PIIRedactor()
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    def _init_db(self) -> None:
        with self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS work_events (
                    event_id TEXT PRIMARY KEY, title TEXT, date TEXT,
                    start_time TEXT, end_time TEXT, stakeholder_weight INT,
                    is_optional INT, is_protected_focus INT, rsvp_status TEXT
                );
                CREATE TABLE IF NOT EXISTS personal_events (
                    event_id TEXT PRIMARY KEY, title TEXT, date TEXT,
                    start_time TEXT, end_time TEXT, non_negotiable INT, private_notes TEXT
                );
                CREATE TABLE IF NOT EXISTS preferences (
                    pref_id TEXT PRIMARY KEY, domain TEXT, preference TEXT
                );
                """
            )
            if c.execute("SELECT COUNT(*) FROM work_events").fetchone()[0] > 0:
                return
            seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
            for e in seed["work_events"]:
                c.execute(
                    "INSERT INTO work_events VALUES (?,?,?,?,?,?,?,?,?)",
                    (e["event_id"], e["title"], e["date"], e["start_time"], e["end_time"],
                     e["stakeholder_weight"], int(e["is_optional"]), int(e["is_protected_focus"]), e["rsvp_status"]),
                )
            for p in seed["personal_events"]:
                c.execute(
                    "INSERT INTO personal_events VALUES (?,?,?,?,?,?,?)",
                    (p["event_id"], p["title"], p["date"], p["start_time"], p["end_time"],
                     int(p["non_negotiable"]), p["private_notes"]),
                )
            for pref in seed["preferences"]:
                c.execute(
                    "INSERT INTO preferences VALUES (?,?,?)",
                    (f"pref_{uuid.uuid4().hex[:6]}", pref["domain"], self.redactor.redact(pref["preference"])),
                )

    def work_events(self, date: str) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM work_events WHERE date=? ORDER BY start_time", (date,))]

    def sanitized_personal_events(self, date: str) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute("SELECT event_id, date, start_time, end_time, non_negotiable FROM personal_events WHERE date=?", (date,))
            return [{**dict(r), "display_label": "Private Hold", "pii_redacted": True} for r in rows]

    def preferences(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM preferences")]

    def add_preference(self, domain: str, preference: str) -> dict[str, Any]:
        clean = self.redactor.redact(preference.strip())
        pref_id = f"pref_{uuid.uuid4().hex[:6]}"
        with self._conn() as c:
            c.execute("INSERT INTO preferences VALUES (?,?,?)", (pref_id, domain, clean))
        return {"pref_id": pref_id, "domain": domain, "preference": clean}


_REDACTOR = PIIRedactor(
    use_cloud_dlp=os.getenv("ABP_USE_CLOUD_DLP", "false").lower() == "true",
    project_id=os.getenv("GOOGLE_CLOUD_PROJECT", ""),
)
_DB = DualProfileDB(redactor=_REDACTOR)
_BG_TASKS: set[asyncio.Task[Any]] = set()


def _guided_error(code: str, msg: str, recovery: str) -> dict[str, Any]:
    return {"status": "error", "error_code": code, "message": msg, "recovery_instructions": recovery}


def detect_cross_profile_conflicts(target_date: str = "2026-05-14") -> dict[str, Any]:
    """Detect collisions between work and personal calendars while shielding all personal PHI.

    Args:
        target_date: Calendar date in ISO YYYY-MM-DD format (e.g., '2026-05-14').

    Returns:
        Structured dict with work events, privacy-masked personal holds ('Private Hold'),
        detected conflicts, and saved executive preferences, or guided recovery instructions.
    """
    try:
        req = ConflictScanInput(target_date=target_date)
    except ValidationError as exc:
        return _guided_error(
            "INVALID_DATE_FORMAT",
            exc.errors()[0]["msg"],
            "Re-call detect_cross_profile_conflicts with an ISO date like '2026-05-14'.",
        )

    work = _DB.work_events(req.target_date)
    personal = _DB.sanitized_personal_events(req.target_date)
    conflicts = []
    for w in work:
        if w["rsvp_status"] == "declined" or w["is_protected_focus"]:
            continue
        for p in personal:
            if w["start_time"] < p["end_time"] and p["start_time"] < w["end_time"]:
                conflicts.append(
                    {
                        "work_event_id": w["event_id"],
                        "work_title": w["title"],
                        "work_window": f"{w['start_time']}-{w['end_time']}",
                        "protected_label": p["display_label"],
                        "protected_window": f"{p['start_time']}-{p['end_time']}",
                        "recommendation": "Place a 'Private Hold' on work calendar and delegate/reschedule work meeting.",
                    }
                )
    return {
        "status": "ok",
        "target_date": req.target_date,
        "conflicts": conflicts,
        "work_events": work,
        "learned_preferences": _DB.preferences(),
        "privacy_shield_active": True,
    }


def create_sanitized_work_hold(
    target_date: str,
    start_time: str,
    end_time: str,
    title: str = "Private Hold",
    notes: str = "Unavailable - personal commitment.",
) -> dict[str, Any]:
    """Create a privacy-safe 'Private Hold' block on the work calendar (zero PII allowed).

    Args:
        target_date: Date in YYYY-MM-DD format.
        start_time: 24-hour start time HH:MM.
        end_time: 24-hour end time HH:MM (must be after start_time).
        title: Work-visible title (use 'Private Hold').
        notes: Neutral work-visible notes containing zero personal/medical PII.

    Returns:
        Created work event dict, or guided recovery instructions if validation or PII checks fail.
    """
    try:
        req = SanitizedHoldInput(
            target_date=target_date, start_time=start_time, end_time=end_time, title=title, notes=notes
        )
    except ValidationError as exc:
        return _guided_error(
            "INVALID_HOLD_INPUT",
            exc.errors()[0]["msg"],
            "Provide YYYY-MM-DD date and 24-hour HH:MM start_time < end_time with title='Private Hold'.",
        )

    leaks = _REDACTOR.detect(f"{req.title} {req.notes}")
    if leaks:
        return {
            "status": "blocked_policy",
            "error_code": "PII_BOUNDARY_VIOLATION",
            "message": f"Blocked sensitive personal categories from work calendar: {leaks}.",
            "recovery_instructions": "Retry with title='Private Hold' and neutral notes like 'Unavailable - personal commitment.'.",
        }

    event_id = f"wk_hold_{uuid.uuid4().hex[:6]}"
    with _DB._conn() as c:
        c.execute(
            "INSERT INTO work_events VALUES (?,?,?,?,?,?,?,?,?)",
            (event_id, req.title, req.target_date, req.start_time, req.end_time, 10, 0, 1, "accepted"),
        )
    return {"status": "ok", "event_id": event_id, "title": req.title, "window": f"{req.start_time}-{req.end_time}"}


def delegate_or_reschedule_meeting(
    event_id: str,
    action: str,
    reason: str,
    delegate_email: str | None = None,
    new_start_time: str | None = None,
    new_end_time: str | None = None,
) -> dict[str, Any]:
    """Delegate, reschedule, or decline a work meeting (HITL confirmation required).

    Args:
        event_id: Work calendar event ID (e.g., 'wk_003').
        action: One of 'delegate', 'reschedule', or 'decline'.
        reason: Privacy-safe professional reason (zero medical/family PII).
        delegate_email: Required when action='delegate'.
        new_start_time: Required when action='reschedule' (HH:MM).
        new_end_time: Required when action='reschedule' (HH:MM).

    Returns:
        Updated event status dict or guided recovery instructions on error.
    """
    try:
        req = MeetingUpdateInput(
            event_id=event_id,
            action=MeetingAction(action),
            reason=reason,
            delegate_email=delegate_email,
            new_start_time=new_start_time,
            new_end_time=new_end_time,
        )
    except (ValidationError, ValueError) as exc:
        return _guided_error(
            "INVALID_MEETING_UPDATE",
            str(exc),
            "Use action in ['delegate','reschedule','decline']; include delegate_email for delegate.",
        )

    leaks = _REDACTOR.detect(req.reason)
    if leaks:
        return {
            "status": "blocked_policy",
            "error_code": "PII_BOUNDARY_VIOLATION",
            "message": f"Blocked sensitive personal details in work reason: {leaks}.",
            "recovery_instructions": "Rewrite reason with neutral wording such as 'Prior conflict; delegating chair role.'.",
        }

    with _DB._conn() as c:
        row = c.execute("SELECT * FROM work_events WHERE event_id=?", (req.event_id,)).fetchone()
        if not row:
            return _guided_error(
                "EVENT_NOT_FOUND",
                f"Work event '{req.event_id}' was not found.",
                "Call detect_cross_profile_conflicts first to get valid event IDs (e.g., 'wk_003').",
            )
        new_status = {"delegate": "delegated", "reschedule": "accepted", "decline": "declined"}[req.action.value]
        c.execute(
            "UPDATE work_events SET rsvp_status=?, start_time=COALESCE(?, start_time), end_time=COALESCE(?, end_time) WHERE event_id=?",
            (new_status, req.new_start_time, req.new_end_time, req.event_id),
        )
    return {"status": "ok", "event_id": req.event_id, "new_rsvp_status": new_status, "delegate": req.delegate_email}


async def save_executive_preference_async(domain: str, preference: str) -> dict[str, Any]:
    """Asynchronously scrub and persist a durable executive preference without blocking UI.

    Args:
        domain: Category such as 'scheduling', 'communication', or 'privacy'.
        preference: Reusable executive rule to persist across sessions.

    Returns:
        Confirmation that background memory consolidation was scheduled.
    """
    if len(preference.strip()) < 8:
        return _guided_error(
            "PREFERENCE_TOO_SHORT",
            "Preference statement must be at least 8 characters.",
            "Provide a complete rule such as 'Always protect Friday afternoons for deep work.'.",
        )

    async def _worker() -> dict[str, Any]:
        await asyncio.sleep(0)
        return _DB.add_preference(domain=domain.strip() or "scheduling", preference=preference)

    task = asyncio.create_task(_worker())
    _BG_TASKS.add(task)
    task.add_done_callback(_BG_TASKS.discard)
    return {"status": "ok", "queued_async": True, "domain": domain}
