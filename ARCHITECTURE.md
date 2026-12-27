# Architecture

## Components and request flow

```mermaid
sequenceDiagram
    participant User
    participant CLI as chat.py / run_tasks.py
    participant Agent as agent/core.py
    participant Gemini as Google GenAI
    participant MCP as MCP server (stdio)
    participant Guard as server/safety.py
    participant Backend as data/backend.py
    User->>CLI: employee ID and message
    CLI->>Agent: respond(session_id, user, message)
    Agent->>MCP: initialize and discover tools/resources
    Agent->>Gemini: message, bounded history, tool declarations
    Gemini-->>Agent: text and/or function calls
    Agent->>MCP: validated tool call
    MCP->>Guard: mutation arguments and backend
    Guard->>Backend: read evidence; enforce checks
    Backend-->>Guard: current data / decision
    Guard->>Backend: allowed mutation only
    Backend-->>MCP: result and audit record
    MCP-->>Agent: tool result
    Agent->>Gemini: tool result, if more reasoning is required
    Gemini-->>Agent: final response
    Agent-->>User: response
```

`agent/core.py` keeps separate bounded histories per session, serializes concurrent requests for the same session, expires inactive in-memory sessions, dynamically discovers MCP tools/resources, validates tool arguments, and applies separate step and tool-call limits. The default agent step limit is 16 (`VELDRA_AGENT_MAX_STEPS`, capped at 32); the default tool-call cap is 40 (`VELDRA_AGENT_MAX_TOOL_CALLS`, capped at 100). The model history is bounded, and large log results are truncated with an explicit partial-result indication. A per-request read cache reuses identical successful read-only calls. Production actions use stored, expiring, exact-operation confirmations; an affirmative response alone does not substitute for the stored operation match.

Gemini calls have a configured timeout, bounded transient-error retries, and exponential backoff; provider-supplied retry delays are capped. Daily quota exhaustion is surfaced rather than retried indefinitely. MCP connection, initialization, tool discovery/execution, resource access, and cleanup have separate timeouts. Errors are returned/traced as failures rather than success-shaped results. A confirmed operation is executed from the stored tool name and arguments rather than asking the model to reconstruct it.

`server/__init__.py` exposes backend operations as MCP tools, plus four policy/runbook resources and one triage prompt. The MCP client lists tools and pages through tool discovery, then maps the live JSON schemas into Gemini function declarations. Mutation wrappers call `require_mutation_allowed` before backend writes. Production rollback and restart wrappers perform independent post-operation readback; the agent verifies those operation results too. Scaling remains separately guarded and does not use the rollback/restart remediation-receipt workflow.

## Data flow and persistence

- The supplied `data/backend.py` manages the operations database and backend audit log. Its source database and implementation are not modified by the agent.
- Agent session history and user binding are in memory. They are isolation/convenience controls, not authentication.
- A `run_tasks.py` invocation creates a new conversation for each task and reuses that task session across its ordered messages. The interactive CLI uses an in-process session ID; session continuity does not survive process restart.
- Backend mutation audit records are distinct from agent JSONL traces. Traces capture tool, lifecycle, error, and confirmation events for diagnosis.
- Test integration calls use isolated database copies. The agent's default trace output is under the ignored `traces/` path.
- Policy and runbook content is available through MCP resource URIs; server-side guards separately read relevant policy/evidence before authorizing protected operations.

## Safety boundaries

The agent's preflight checks improve tool selection but do not grant authority. The MCP server repeats authoritative checks, including requester/roster status, exact approval match, linked incident and alert, deployment/service scope, runbook evidence, freeze and verified severity. A production operation must also match an exact stored user confirmation. A successful backend readback issues a short-lived, session-bound, one-use remediation receipt; an incident cannot be marked mitigated from a model-generated success statement alone.

Severity classification is shared between agent and server in `incident_severity.py`; it derives the requested service's severity from policy thresholds and validated last-five-minute production metrics. It does not currently compute the worst severity across a complete graph of all affected dependent services. Cross-service payments restart authorization is a separate narrow rule in `incident_evidence.py` and is independently evaluated on the server.

See [SECURITY.md](SECURITY.md) for threat model and limitations and [MCP_TOOLS.md](MCP_TOOLS.md) for the exposed interface.
