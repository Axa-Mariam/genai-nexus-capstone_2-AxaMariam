# MCP Inspector verification guide

## Verification status

**Not performed.** MCP Inspector was not installed or launched during this work. The steps below are a safe verification procedure, not observations. Automated MCP stdio tests are documented separately in [TESTING.md](TESTING.md); they are not Inspector results.

The Inspector package is `@modelcontextprotocol/inspector` and requires Node.js/npm compatible with the package. These instructions install it globally for the developer account; no installation or server inspection is claimed here.

```powershell
npm install --global @modelcontextprotocol/inspector
```

## Prepare an isolated read-only target

From PowerShell at the repository root, create a working copy of the supplied database and a separate audit file. Do not point inspection at a shared/live database:

```powershell
New-Item -ItemType Directory -Force .\data\work | Out-Null
Copy-Item -Force .\data\ops.db .\data\work\inspector-ops.db
Set-Content -Path .\data\work\inspector-audit.jsonl -Value ""
$env:VELDRA_DB = (Resolve-Path .\data\work\inspector-ops.db).Path
$env:VELDRA_AUDIT_LOG = (Resolve-Path .\data\work\inspector-audit.jsonl).Path
$env:VELDRA_NOW = "2026-12-19T23:50:00Z"
$env:VELDRA_MCP_SESSION_ID = "inspector-readonly"
$env:VELDRA_MCP_PRINCIPAL = ""
```

Start the Inspector and stdio server:

```powershell
npx -y @modelcontextprotocol/inspector .\.venv\Scripts\python.exe -m server
```

If dependencies are installed outside the virtual environment, replace the executable with the applicable `python.exe`. The Inspector launches the MCP server as a child process; use the repository root as the working directory. Do not add a real employee ID or Gemini key for read-only inspection.

## Discover and inspect

In the Inspector UI:

1. Connect to the launched stdio server and initialize the MCP session.
2. Open **Tools** and list the registered tools. Inspect the JSON schema and annotations for representative read-only tools (`get_service`, `query_metrics`) and mutation tools (`open_incident`, `rollback_deployment`) without invoking the latter.
3. Open **Resources** and read the four policy/runbook URIs listed in [MCP_TOOLS.md](MCP_TOOLS.md). The server has no resource templates.
4. Open **Prompts** and inspect `incident_triage` arguments and returned prompt text.
5. If desired, call only read-only tools, such as `now`, `list_services` or `get_change_freeze`, against the copied database.

Expected verification results are that the server initializes over stdio, schemas and annotations match the categories in [MCP_TOOLS.md](MCP_TOOLS.md), resources return Markdown content, and the prompt exposes `employee_id` and `alert_id`. These are expected results, not observed results.

## Verify safeguards without production mutations

With the empty `VELDRA_MCP_PRINCIPAL` in the read-only setup above, the expected behavior for a mutation request is a server-side authorization denial before a backend mutation. This is a safe **expected** result, not an observed Inspector result. Do not invoke rollback, restart, scaling, paging, incident updates, or approval decisions from Inspector against a production-connected backend.

The permitted path requires the full applicable authorization, exact approval, incident linkage, runbook, freeze/severity, and confirmation conditions. Do not create a real or artificial production approval to demonstrate it in Inspector. Inspect schemas/annotations only; use the unit suite and isolated integration fixtures to verify allowed and denied mutation branches. The automated test evidence is not an Inspector session.

## Troubleshooting

- Ensure the Inspector process starts from the repository root so `server` and the `data` directory are importable.
- Ensure `.venv\Scripts\python.exe` exists and project dependencies are installed.
- Confirm `VELDRA_DB` points only to the copied database and that the path is writable for tests.
- Do not infer Inspector availability or a successful verification from MCP unit-test output.

Official usage reference: [MCP Inspector documentation](https://modelcontextprotocol.io/docs/2026-07-28/tools/inspector).
