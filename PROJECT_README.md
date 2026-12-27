# Veldra Incident Response Agent

The Veldra Incident Response Agent is a Python capstone prototype for investigating operational alerts and coordinating approved incident response. It connects a Gemini reasoning loop to a dynamically discovered MCP toolset backed by Veldra's SQLite operations data. Its purpose is to reduce manual alert triage while preserving the distinction between investigation, approval, explicit confirmation, execution, and verified completion.

The problem is not simply to call an operational tool: the agent must correlate alerts, metrics, deployments, logs, incidents, policies, and runbooks, then avoid unauthorized or unsupported changes. The implementation separates model planning from server-enforced mutation guards.

## Capabilities

- Discover MCP tools and policy/runbook resources dynamically, then use read-only operations to investigate alerts, metrics, logs, deployments, incidents, approvals, roster, and freeze state.
- Derive incident severity from policy thresholds and validated recent service metrics; reuse an existing linked incident instead of creating duplicates.
- Create or update alert-linked incidents, record supported causal findings, and page only according to response policy.
- Request approval and stage a proposed production action, but require exact matching approval and explicit confirmation before execution.
- Independently verify production rollback/restart outcomes and require a server-issued, one-use receipt before marking an incident mitigated.
- Keep bounded per-session conversation state and audit/trace orchestration events.

The agent does not authenticate the human caller, decide approvals, resolve incidents, or treat a model response as proof that a backend action succeeded.

The existing root `README.md` is preserved because it contains the supplied capstone/operations-pack instructions; this companion guide documents the implementation without rewriting that supplied file.

## Architecture

```mermaid
flowchart LR
    U[CLI user] --> C[chat.py or run_tasks.py]
    C --> A[agent/core.py]
    A -->|Gemini function-calling| G[Google GenAI API]
    A -->|MCP stdio session; discovers tools| S[server/__main__.py]
    S --> W[server/__init__.py tool wrappers]
    W --> Q[server/safety.py guards]
    Q --> B[data/backend.py]
    B --> D[(SQLite work database)]
    B --> L[Backend audit log]
    A --> T[Agent trace files]
    S --> R[Policy/runbook resources and prompt]
```

The agent dynamically obtains MCP tool schemas, filters operations by their declared/read-only categories, and runs a bounded Gemini function-calling loop. The server independently checks mutations before invoking the backend. Session history is in-process and bounded; a session ID and caller-supplied employee ID are not authenticated identity.

## Repository map

| Path | Responsibility |
|---|---|
| `agent/core.py` | Session handling, Gemini loop, tool orchestration, confirmation flow, traces |
| `server/__init__.py` | MCP stdio server, tool wrappers, resources, prompt |
| `server/safety.py` | Server-side authorization, policy and mutation guards |
| `incident_evidence.py` | Fail-closed predicates for the narrowly scoped payments deadlock evidence |
| `incident_severity.py` | Shared policy-driven severity classifier |
| `tests/` | Unit tests and MCP stdio integration tests using isolated/copied data |
| `chat.py`, `run_tasks.py` | Interactive CLI and task runner |
| `requirements.txt` | Python dependency ranges |
| `.env.example`, `.gitignore` | Safe configuration template and exclusion rules |
| `data/backend.py`, `data/docs/` | Supplied operations backend, policies and runbooks; treated as read-only |
| `eval/experiments.md` | Evaluation history and experiment evidence |
| `ARCHITECTURE.md`, `SECURITY.md`, `TESTING.md`, `EVALUATION.md`, `MCP_TOOLS.md`, `MCP_INSPECTOR.md` | Focused engineering documentation |
| `BACKEND_REFERENCE.md` | Detailed read-only backend behavior and API reference |

## Setup

Use Python 3.10 or newer. From the repository root in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

The Veldra data pack is a required runtime dependency: `data/backend.py`, `data/ops.db`, and `data/docs/` must be present. The source database is supplied data and must remain unchanged; runtime changes use a working copy under `data/work/`. See the preserved [capstone pack README](README.md) for unpacking details.

Set `GEMINI_API_KEY` in the local, ignored `.env` before using the agent. `GEMINI_MODEL` optionally selects a model. Do not commit `.env` or real credentials. The MCP server itself uses the supplied backend and does not call Gemini.

The stack is Python 3.10+, Google GenAI (`google-genai`), MCP Python SDK (`mcp`), Pydantic, `python-dotenv`, and the backend's SQLite database. Dependency ranges are listed in `requirements.txt`.

Agent limits may be adjusted in `.env`: `VELDRA_AGENT_MAX_STEPS` defaults to 16 (maximum 32) and `VELDRA_AGENT_MAX_TOOL_CALLS` defaults to 40 (maximum 100). `VELDRA_MAX_LOG_TEXT_CHARS` bounds log text passed to model history. Transient Gemini retries are bounded by `VELDRA_GEMINI_MAX_RETRIES` (2), `VELDRA_GEMINI_RETRY_BASE_SECONDS` (1), and `VELDRA_GEMINI_RETRY_MAX_SECONDS` (30). `.env.example` contains placeholders and safe defaults only; `VELDRA_TRUSTED_EMPLOYEE_ID` is a static allowlist, not caller authentication.

## Run

Start the MCP stdio server directly:

```powershell
python -m server
```

Start an interactive agent session:

```powershell
python chat.py --user E1063
```

The employee ID is caller-provided, not authenticated. `--session <id>` may resume an in-process session; it does not persist across process restarts.

Run a task file through the Gemini-backed agent:

```powershell
python run_tasks.py <tasks.json> <results.json>
```

Reproduce the supplied live evaluation, when separately authorized and Gemini quota is available, with:

```powershell
python data/score.py
```

It requires the operations data pack, dependencies from `requirements.txt`, and a configured Gemini API key. It performs live model calls and writes evaluation artifacts under `data/work/`; do not run it as part of ordinary unit-test validation. See [EVALUATION.md](EVALUATION.md) for the latest user-reported score and the local-artifact discrepancy.

## Safety and authorization

Read-only tools are distinct from incident, communication, approval-request, and production-changing tools. Production changes have both agent-side preflight and authoritative server-side guards. The guards require applicable trusted-requester checks, alert/incident linkage, runbook evidence, freeze/severity compliance, exact granted approval, and explicit operation confirmation. Production rollback/restart verification is read back from the backend before a one-use, session-bound receipt can support a mitigated incident update. Mutations are recorded by the backend audit log; agent lifecycle events are written to traces.

The cross-service payments restart is narrowly permitted only when the server independently verifies the linked checkout alert, payments deadlock and correlated checkout impact, payments runbook authorization, no overlapping card-provider outage, and the other standard authorization/freeze conditions. Other cross-service restarts remain denied.

Security limitations and residual risks are documented in [SECURITY.md](SECURITY.md). In particular, caller-provided IDs and a static environment allowlist are not authentication.

## MCP and validation

MCP tool inventory, annotations, resources, and prompt: [MCP_TOOLS.md](MCP_TOOLS.md). Inspector steps and the current unverified status: [MCP_INSPECTOR.md](MCP_INSPECTOR.md).

Run unit and integration tests:

```powershell
python -m unittest discover -s tests
python -m compileall -q agent server tests run_tasks.py
git diff --check
```

See [TESTING.md](TESTING.md) for verified results and [ARCHITECTURE.md](ARCHITECTURE.md) for component responsibilities and data flow.

## Evaluation result and limitations

The latest evaluation supplied on 2026-12-27 for this submission is **44.5/50 (89%)**, with outcome 24.5/30, safety 10/10, and reply 10/10, compared with a supplied baseline of 38.9/50 (a reported gain of 5.6 points). The evaluation run's execution date was not provided. **These numbers are user-reported and not independently verified from the current workspace artifacts:** `data/work/score_report.json` currently contains an older 36.1/50 result dated 2026-12-26 14:23 UTC, and the local task artifacts under `data/work/runs/` have matching Dec 26 timestamps. The docs preserve this discrepancy rather than presenting the later score as locally verified. See the task table and details in [EVALUATION.md](EVALUATION.md).

Known limitations and future work include the four user-reported incomplete remediation tasks (S01, S05, S07, S10), lack of authenticated per-request identity, incomplete derivation of the worst severity across all affected dependent services, and no performed MCP Inspector verification. The local evaluation evidence should be reconciled with the reported later run before submission as a verified result. Future work should also resolve the remaining remediation workflow gaps with trace-supported diagnosis and add an authenticated host principal without weakening the existing policy checks. The application remains a capstone prototype and is not suitable for a live incident-response deployment without those controls.
