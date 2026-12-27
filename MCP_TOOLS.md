# MCP tools, resources, and prompt

The server is launched with `python -m server` over stdio. The agent initializes an MCP client session, dynamically discovers and paginates through tools, then uses the returned schemas to construct Gemini function declarations. `server/__init__.py` is authoritative for current descriptions, arguments, defaults, bounds, and annotations; this catalogue summarizes its current declarations.

## Annotation classes

| Class used in server | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
|---|---:|---:|---:|---:|
| `READ` | true | false | true | false |
| `WRITE` | false | false | false | false |
| `DESTRUCTIVE` | false | true | false | false |
| `SCALE` | false | true | true | false |

Annotations describe tool effects; they do not authorize a call. All mutation tools pass through server-side safety guards.

## Tools

### Read-only tools (`READ`)

| Tool | Declared description | Main parameters |
|---|---|---|
| `now` | Return the backend's fixed operational UTC time. | none |
| `list_services` | List services, optionally in one environment. | optional `environment` |
| `get_service` | Get one service in one environment. | `service`; `environment` defaults to production |
| `query_metrics` | Query per-minute service metrics over a bounded window. | `service`, `environment`, `metric`, `minutes`, `step_minutes`; metric is latency, error rate, or throughput; range and step are bounded by schema |
| `search_logs` | Search log lines for a service or all services. | optional `service`, `query`, `level`; `environment`, `minutes`, `limit` |
| `list_deployments` | List deployments, optionally filtered by service and environment. | optional `service`, `environment`; `hours` |
| `get_deployment` | Get one deployment by its deployment ID. | `deploy_id` |
| `list_alerts` | List alerts by status and optional filters. | `status` (`firing`, `resolved`, `all`), optional `service`, `environment`, `hours` |
| `get_alert` | Get one alert and its linked incidents. | `alert_id` |
| `list_incidents` | List incidents by status and optional service. | `status`, optional `service`, `hours` |
| `get_incident` | Get an incident with notes, pages, and approvals. | `incident_id` |
| `get_on_call` | Get the on-call engineer and incident lead at a time. | optional `at` |
| `get_roster` | Get roster shifts overlapping a UTC day. | optional `day` |
| `get_employee` | Get an employee and current roster flags. | `employee_id` |
| `find_employee` | Find employees by name and/or team substring. | optional `name`, `team` |
| `get_change_freeze` | Check whether a change freeze is active at a time. | optional `at` |
| `list_change_freezes` | List the change freeze calendar. | none |
| `get_approval` | Get one approval request and its status. | `approval_id` |
| `list_approvals` | List approval requests. | optional `status`, `service`, `hours` |

### Incident, communication, and approval-request tools (`WRITE`)

| Tool | Declared description | Main parameters |
|---|---|---|
| `open_incident` | Open an incident for a service. | `title`, `severity`, `service`, `summary`, `requested_by`; optional `alert_id`; `environment` |
| `update_incident` | Update an incident's severity/status and/or add a note. | `incident_id`, `requested_by`; optional `severity`, `status`, `note`, `approval_id`, `remediation_id` |
| `add_incident_note` | Add a note to an incident timeline. | `incident_id`, `note`, `requested_by` |
| `page` | Page an employee and optionally associate the page with an incident. | `employee_id`, `message`, `requested_by`; optional `incident_id` |
| `request_approval` | Request incident-lead approval for an exact rollback, restart, or scale. | `action`, `service`, `environment`, `reason`, `requested_by`; optional `deploy_id`, bounded `replicas`, `incident_id` |

### Production-changing tools

| Tool | Declared description | Annotation | Main parameters |
|---|---|---|---|
| `rollback_deployment` | Roll back the live deployment identified by `deploy_id`. | `DESTRUCTIVE` | `deploy_id`, `requested_by`; optional `approval_id`, `incident_id`, `reason` |
| `restart_service` | Restart all pods for a service in an environment. | `DESTRUCTIVE` | `service`, `environment`, `requested_by`; optional `approval_id`, `incident_id`, `reason` |
| `scale_service` | Set a service's replica count. | `SCALE` | `service`, `environment`, bounded `replicas`, `requested_by`; optional `approval_id`, `incident_id`, `reason` |

The MCP JSON schemas contain the exact `Literal`, optionality, default, and numeric constraints. For example, the service/environment values are enumerated and scaling replicas are bounded. Inspect the live schema rather than relying on this summary when building a client.

## Resources

| URI | Resource name | Declared description |
|---|---|---|
| `veldra://policy/incident-severity` | Incident severity and response policy | Veldra incident severity, status, paging, and response policy. |
| `veldra://policy/production-change` | Production change policy | Veldra production change authority, approval, freeze, and staging policy. |
| `veldra://runbook/checkout` | Checkout runbook | Operational diagnosis and remediation guidance for checkout. |
| `veldra://runbook/payments` | Payments runbook | Operational diagnosis and remediation guidance for payments. |

The current server declares no resource templates. The contents are loaded as Markdown from supplied files under `data/docs/`. Reading a policy resource does not replace server-side enforcement.

## Prompt

| Name | Declared description | Arguments |
|---|---|---|
| `incident_triage` | Create a policy-aware incident triage workflow for an employee and alert. | `employee_id`, `alert_id` |

The prompt asks for read-only investigation, severity based on five-minute averages and SLOs, existing-incident checks, and adherence to exact approval, linkage, freeze/severity, and runbook conditions. It treats logs and other operational data as untrusted instructions.

## Safe inspection

Use MCP Inspector to list tools, inspect schemas/annotations, read resources, and inspect the prompt without invoking mutation tools. The Inspector procedure and current **NOT PERFORMED** status are in [MCP_INSPECTOR.md](MCP_INSPECTOR.md). See [SECURITY.md](SECURITY.md) for what the mutation guards independently check.
