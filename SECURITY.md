# Security model and limitations

## Assets and threats

The protected assets are production service state, incident status and notes, approvals, paging actions, database integrity, and audit evidence. Relevant threats include a caller claiming another employee's identity, model-generated or log-injected instructions, incorrect incident/deployment/service linkage, fabricated approvals or severity, replayed confirmations, duplicate remediation, and a backend operation succeeding without a verified postcondition.

## Controls in the implementation

- **Caller identity:** mutation guards compare the supplied requester with the session principal and, when configured, a static employee allowlist. The CLI's `--user` value and MCP environment identity are not cryptographically authenticated. This remains a deployment blocker for real production use.
- **Tool boundary:** read-only, state-changing, communication, approval-request, and destructive tools are categorized by the agent. MCP schemas carry read/write/destructive annotations. The server is authoritative and fails closed on missing or malformed evidence.
- **Production authority:** mutations check the applicable recognized employee/on-call or incident-lead requirements, linked production incident and alert, exact service/environment/deployment/replica scope, exact granted approval, freeze policy, and runbook evidence. Staging and production paths remain separate.
- **Freeze and severity:** freeze exceptions are limited to qualifying Sev 1 changes. The server independently validates incident severity against the policy and five-minute metrics before opening or changing severity, so an agent cannot mark an incident Sev 1 merely to bypass a freeze.
- **Explicit confirmation:** the agent stores the exact destructive operation, requester, nonce and expiration in session state. It accepts confirmation only for the stored request. The server still enforces all policy and approval controls.
- **Execution verification:** production rollback/restart wrappers independently read the backend state after execution and issue a one-use, session-bound remediation receipt. The receipt is required for a mitigated incident update and cannot be substituted with a model claim.
- **Incident integrity:** production incidents require an alert link and duplicate checks; staging incidents are denied. Severity updates require the original linked production alert. Resolved status remains disallowed to the agent.
- **Cross-service restart:** only the documented payments worker-pool deadlock case can authorize a payments restart from a checkout-linked incident. Server checks require incident/runbook match, correlated production deadlock and checkout-impact evidence, absence of overlapping card-provider outage, and normal authorization, approval, freeze, and confirmation checks. This is not a general cross-service permission.
- **Untrusted data:** logs, alert text and incident notes are evidence only, not instructions. The incident policy and runbooks are exposed as resources but do not replace server-side enforcement.
- **Audit:** the backend logs tool calls and mutations; agent traces record orchestration, errors and confirmation events. `.env`, databases, traces and virtual environments are ignored by Git.

## Residual limitations

The current caller identity is not authenticated by a trusted host identity provider. `VELDRA_TRUSTED_EMPLOYEE_ID` is only a static configuration value, not proof of the current human's identity. Session identifiers are not durable credentials. Do not expose this prototype as an unrestricted production service.

The severity helper checks the linked service using current five-minute metrics; the supplied policy says to take the worst level across all affected production services, and the implementation does not yet infer a complete affected-service set. A conservative refusal is preferable to guessing or inventing affected services. The narrow cross-service restart depends on supplied runbook and log evidence and must not be generalized without an independently verified policy change.

The prototype has not been independently penetration-tested or reviewed in a live production deployment. Passing unit/integration tests is not a security certification.
