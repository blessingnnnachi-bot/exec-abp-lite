# Dual-Shield Executive ABP Lite (ADK-Python)

A compact, multi-agent **Executive Administrative Business Partner (ABP)** built with **Google ADK-Python** (`google-adk`). It merges synthetic professional and personal calendars while preventing personal medical/PII leakage onto work calendars and requiring Human-in-the-Loop (HITL) confirmation before modifying shared meetings.

> **100% Synthetic Data:** Uses fictional persona **Maya Chen** (`abp_agent/seed_data.json`). Zero real personal data or hardcoded keys.

## Architecture & Rubric Coverage
- **Tool & Interface Design (`abp_agent/tools.py`):** Descriptive Pydantic v2 tools (`extra="forbid"`), comprehensive docstrings, and guided recovery errors.
- **Context & Memory (`abp_agent/agent.py`, `abp_agent/tools.py`):** Constitutional instructions, ADK `EventsCompactionConfig`, SQLite persistent store + `DatabaseSessionService`/`VertexAiMemoryBankService` factories, and async background preference saving.
- **Orchestration & Guardrails (`abp_agent/agent.py`):** Coordinator + `SequentialAgent` (`triage_agent` on Gemini Flash -> `strategist_agent` on Gemini Pro w/ `FallbackModel` -> `action_agent` on Gemini Flash), ADK `BasePlugin` (prompt-injection block + work PII guard + self-eval), and ADK `FunctionTool(..., require_confirmation=True)` HITL confirmation.
- **Observability & PII Redaction (`abp_agent/agent.py`, `abp_agent/tools.py`):** Structured JSON logs capturing explicit Intent vs. Outcome, OpenTelemetry tracing, and Google Cloud DLP + local regex PII scrubbing.
- **Infrastructure, Evals & CI (`tests/test_evals.py`, `terraform/main.tf`):** Automated pytest golden evals, Secret Manager helper, and keyless Terraform IaC compatible with `google-agents-cli` / `agent-starter-pack`.

## Quickstart

    python3 -m venv .venv && source .venv/bin/activate
    pip install -e ".[dev]"
    pytest -v
    adk web --host 0.0.0.0 --port 8080 .

## Terraform IaC

    cd terraform
    terraform init && terraform plan -var="project_id=YOUR_GCP_PROJECT_ID"
