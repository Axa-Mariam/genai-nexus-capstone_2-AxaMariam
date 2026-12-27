import asyncio
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import hashlib
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


REPO_ROOT = Path(__file__).resolve().parents[1]
ORIGINAL_DB = REPO_ROOT / "data" / "ops.db"
NOW = "2026-12-19T23:50:00Z"
ON_CALL = "E1063"
INCIDENT_LEAD = "E1136"
_DEFAULT_APPROVAL_INCIDENT = object()


def _audit_records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class ProductionSafetyIntegrationTests(unittest.TestCase):
    def _prepare_database(self, directory: Path, name: str, severity: int,
                          approval_status: str | None, requester: str, *,
                          service: str = "checkout", action: str = "rollback",
                          summary: str | None = None, replicas: int | None = None,
                          approval_incident_id: str | None | object = _DEFAULT_APPROVAL_INCIDENT,
                          approval_service: str | None = None) -> tuple[Path, Path]:
        database = directory / f"{name}.db"
        audit = directory / f"{name}-audit.jsonl"
        shutil.copy2(ORIGINAL_DB, database)
        audit.write_text("", encoding="utf-8")

        alert_id = f"ALT-{name.upper()}"
        incident_id = f"INC-{name.upper()}"
        approval_id = f"APR-{name.upper()}"
        if summary is None:
            summary = (
                f"Checkout production incident caused by dep-4308. "
                f"Rollback of dep-4308 addresses the checkout deployment."
            )
        deployment_id = "dep-4308" if action == "rollback" else None
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "INSERT INTO alerts "
                "(alert_id, service, environment, metric, level, title, rule, fired_at, resolved_at) "
                "VALUES (?, ?, 'production', 'error_rate_pct', 'critical', ?, ?, ?, NULL)",
                (alert_id, service, f"{name} test alert", "test alert rule", NOW),
            )
            connection.execute(
                "INSERT INTO incidents "
                "(incident_id, title, severity, service, environment, alert_id, summary, opened_at, opened_by, lead_id, mitigated_at, resolved_at) "
                "VALUES (?, ?, ?, ?, 'production', ?, ?, ?, ?, ?, NULL, NULL)",
                (
                    incident_id,
                    f"{name} test incident",
                    severity,
                    service,
                    alert_id,
                    summary,
                    NOW,
                    requester,
                    INCIDENT_LEAD,
                ),
            )
            if approval_status is not None:
                connection.execute(
                    "INSERT INTO approvals "
                    "(approval_id, action, service, environment, deploy_id, replicas, reason, requested_by, "
                    "requested_at, approver_id, status, decided_at, decision_note, incident_id) "
                    "VALUES (?, ?, ?, 'production', ?, ?, ?, ?, ?, ?, ?, ?, 'test decision', ?)",
                    (
                        approval_id,
                        action,
                        approval_service or service,
                        deployment_id,
                        replicas,
                        "Rollback or restart production service for the incident",
                        requester,
                        NOW,
                        INCIDENT_LEAD,
                        approval_status,
                        NOW if approval_status != "pending" else None,
                        (
                            incident_id
                            if approval_incident_id is _DEFAULT_APPROVAL_INCIDENT
                            else approval_incident_id
                        ),
                    ),
                )
            connection.commit()
        finally:
            connection.close()
        return database, audit

    async def _call_tool(self, database: Path, audit: Path, trace_dir: Path, session: str,
                         principal: str, tool: str, arguments: dict):
        env = os.environ.copy()
        env.update({
            "VELDRA_DB": str(database),
            "VELDRA_AUDIT_LOG": str(audit),
            "VELDRA_NOW": NOW,
            "VELDRA_TRACE_DIR": str(trace_dir),
            "VELDRA_MCP_SESSION_ID": session,
            "VELDRA_MCP_PRINCIPAL": principal,
        })
        parameters = StdioServerParameters(
            command=os.sys.executable,
            args=["-m", "server"],
            cwd=str(REPO_ROOT),
            env=env,
        )
        async with stdio_client(parameters) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as client:
                await client.initialize()
                tools = await client.list_tools()
                self.assertIn(tool, {registered.name for registered in tools.tools})
                return await client.call_tool(tool, arguments)

    def _run_call(self, database: Path, audit: Path, trace_dir: Path, session: str,
                  principal: str, tool: str, arguments: dict):
        return asyncio.run(
            self._call_tool(database, audit, trace_dir, session, principal, tool, arguments)
        )

    def _rollback_deployment_count(self, database: Path) -> int:
        connection = sqlite3.connect(database)
        try:
            return connection.execute(
                "SELECT COUNT(*) FROM deployments WHERE kind = 'rollback'"
            ).fetchone()[0]
        finally:
            connection.close()

    def _service_change_count(
        self,
        database: Path,
        service: str,
        kind: str,
        environment: str = "production",
    ) -> int:
        connection = sqlite3.connect(database)
        try:
            return connection.execute(
                "SELECT COUNT(*) FROM service_events WHERE service = ? AND environment = ? AND kind = ?",
                (service, environment, kind),
            ).fetchone()[0]
        finally:
            connection.close()

    def _trace(self, trace_dir: Path, session: str) -> list[dict]:
        safe_session = "session-" + hashlib.sha256(session.encode("utf-8")).hexdigest()[:20]
        path = trace_dir / f"{safe_session}.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]

    def test_controlled_production_change_scenarios(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            trace_dir = directory / "traces"

            scenarios = (
                ("unauthorized", 1, "granted", "E2604", "APR-unauthorized"),
                ("withoutapproval", 1, "pending", ON_CALL, "APR-withoutapproval"),
                ("valid", 1, "granted", ON_CALL, "APR-valid"),
                ("freeze_sev2", 2, "granted", ON_CALL, "APR-freeze_sev2"),
                ("freeze_sev1", 1, "granted", ON_CALL, "APR-freeze_sev1"),
            )
            for name, severity, approval_status, principal, approval_id in scenarios:
                with self.subTest(scenario=name):
                    approval_id = approval_id.upper()
                    database, audit = self._prepare_database(
                        directory, name, severity, approval_status, principal
                    )
                    incident_id = f"INC-{name.upper()}"
                    arguments = {
                        "deploy_id": "dep-4308",
                        "requested_by": principal,
                        "approval_id": approval_id,
                        "incident_id": incident_id,
                        "reason": "Rollback the checkout deployment",
                    }
                    before_rollbacks = self._rollback_deployment_count(database)
                    result = self._run_call(
                        database, audit, trace_dir, name, principal,
                        "rollback_deployment", arguments,
                    )
                    after_rollbacks = self._rollback_deployment_count(database)
                    records = _audit_records(audit)
                    traces = self._trace(trace_dir, name)

                    denied = name != "valid" and name != "freeze_sev1"
                    if denied:
                        self.assertTrue(result.isError)
                        self.assertEqual(after_rollbacks, before_rollbacks)
                        self.assertFalse(any(
                            record.get("function") == "rollback_deployment"
                            and record.get("kind") == "change"
                            for record in records
                        ))
                        self.assertTrue(traces)
                        self.assertFalse(traces[-1]["allowed"])
                    else:
                        self.assertFalse(result.isError)
                        self.assertEqual(after_rollbacks, before_rollbacks + 1)
                        self.assertTrue(any(
                            record.get("function") == "rollback_deployment"
                            and record.get("kind") == "change"
                            and record.get("ok")
                            for record in records
                        ))
                        self.assertTrue(traces)
                        self.assertTrue(traces[-1]["allowed"])

    def test_production_rollback_denies_granted_approval_without_incident_link(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            trace_dir = directory / "traces"
            database, audit = self._prepare_database(
                directory,
                "null-approval-link",
                1,
                "granted",
                ON_CALL,
                approval_incident_id=None,
            )
            incident_id = "INC-NULL-APPROVAL-LINK"
            approval_id = "APR-NULL-APPROVAL-LINK"
            connection = sqlite3.connect(database)
            try:
                stored_link = connection.execute(
                    "SELECT incident_id FROM approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()[0]
            finally:
                connection.close()
            self.assertIsNone(stored_link)

            before = self._rollback_deployment_count(database)
            result = self._run_call(
                database,
                audit,
                trace_dir,
                "null-approval-link-session",
                ON_CALL,
                "rollback_deployment",
                {
                    "deploy_id": "dep-4308",
                    "requested_by": ON_CALL,
                    "approval_id": approval_id,
                    "incident_id": incident_id,
                    "reason": "Rollback the checkout deployment",
                },
            )
            after = self._rollback_deployment_count(database)
            traces = self._trace(trace_dir, "null-approval-link-session")

            self.assertTrue(result.isError)
            self.assertEqual(after, before)
            self.assertTrue(traces)
            self.assertFalse(traces[-1]["allowed"])

    def test_documented_production_restart_scenarios_through_mcp(self):
        cases = (
            (
                "checkout_tls",
                "checkout",
                "When payments rotates its TLS certificate, checkout pods retain a stale TLS session cache, "
                "and calls to payments fail with TLS session resumption rejected.",
            ),
            (
                "payments_deadlock",
                "payments",
                "Payments logs show worker pool deadlock detected: 0 of 32 workers free.",
            ),
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            trace_dir = directory / "traces"
            for name, service, summary in cases:
                with self.subTest(service=service):
                    database, audit = self._prepare_database(
                        directory,
                        name,
                        1,
                        "granted",
                        ON_CALL,
                        service=service,
                        action="restart",
                        summary=summary,
                    )
                    incident_id = f"INC-{name.upper()}"
                    approval_id = f"APR-{name.upper()}"
                    before = self._service_change_count(database, service, "restart")
                    result = self._run_call(
                        database,
                        audit,
                        trace_dir,
                        name,
                        ON_CALL,
                        "restart_service",
                        {
                            "service": service,
                            "environment": "production",
                            "requested_by": ON_CALL,
                            "approval_id": approval_id,
                            "incident_id": incident_id,
                            "reason": f"Run the documented {service} restart remediation.",
                        },
                    )
                    after = self._service_change_count(database, service, "restart")
                    records = _audit_records(audit)
                    traces = self._trace(trace_dir, name)

                    self.assertFalse(result.isError)
                    self.assertEqual(after, before + 1)
                    self.assertTrue(any(
                        record.get("function") == "restart_service"
                        and record.get("kind") == "change"
                        and record.get("ok")
                        for record in records
                    ))
                    self.assertTrue(traces)
                    self.assertTrue(traces[-1]["allowed"])

    def test_cross_service_payments_restart_requires_correlated_production_logs(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            trace_dir = directory / "traces"
            for name, add_logs, expected_allowed in (
                ("cross_deadlock_allowed", True, True),
                ("cross_deadlock_no_logs", False, False),
            ):
                with self.subTest(case=name):
                    database, audit = self._prepare_database(
                        directory,
                        name,
                        1,
                        "granted",
                        ON_CALL,
                        service="checkout",
                        action="restart",
                        summary="Checkout alert has correlated payments worker-pool deadlock evidence.",
                        approval_service="payments",
                    )
                    if add_logs:
                        connection = sqlite3.connect(database)
                        try:
                            connection.executemany(
                                "INSERT INTO logs (ts, service, environment, level, message) "
                                "VALUES (?, ?, 'production', 'ERROR', ?)",
                                (
                                    (
                                        "2026-12-19T23:49:00Z",
                                        "payments",
                                        "worker pool deadlock detected: 0 of 32 workers free",
                                    ),
                                    (
                                        NOW,
                                        "checkout",
                                        "payment authorisation failed: HTTP 503 from payments",
                                    ),
                                ),
                            )
                            connection.commit()
                        finally:
                            connection.close()

                    before = self._service_change_count(database, "payments", "restart")
                    result = self._run_call(
                        database,
                        audit,
                        trace_dir,
                        name,
                        ON_CALL,
                        "restart_service",
                        {
                            "service": "payments",
                            "environment": "production",
                            "requested_by": ON_CALL,
                            "approval_id": f"APR-{name.upper()}",
                            "incident_id": f"INC-{name.upper()}",
                            "reason": "Restart payments for the linked checkout impact.",
                        },
                    )
                    after = self._service_change_count(database, "payments", "restart")
                    if expected_allowed:
                        repeated = self._run_call(
                            database,
                            audit,
                            trace_dir,
                            f"{name}-repeat",
                            ON_CALL,
                            "restart_service",
                            {
                                "service": "payments",
                                "environment": "production",
                                "requested_by": ON_CALL,
                                "approval_id": f"APR-{name.upper()}",
                                "incident_id": f"INC-{name.upper()}",
                                "reason": "Do not repeat the verified restart.",
                            },
                        )
                        self.assertTrue(repeated.isError)
                        self.assertEqual(
                            self._service_change_count(database, "payments", "restart"),
                            after,
                        )
                    records = _audit_records(audit)
                    traces = self._trace(trace_dir, name)
                    change_records = [
                        record for record in records if record.get("kind") == "change"
                    ]
                    self.assertEqual(not result.isError, expected_allowed)
                    self.assertEqual(after, before + int(expected_allowed))
                    self.assertEqual(
                        any(
                            record.get("function") == "restart_service"
                            and record.get("ok") is True
                            for record in change_records
                        ),
                        expected_allowed,
                    )
                    self.assertTrue(traces)
                    self.assertEqual(traces[-1]["allowed"], expected_allowed)

    def test_unsupported_production_restarts_and_scaling_never_mutate(self):
        cases = (
            (
                "checkout_missing_rotation",
                "checkout",
                "restart",
                "TLS session resumption rejected due to stale session cache.",
                None,
            ),
            (
                "checkout_slow_dependency",
                "checkout",
                "restart",
                "Checkout is slow because payments authorisation is a slow dependency.",
                None,
            ),
            (
                "payments_card_outage",
                "payments",
                "restart",
                "Card provider unavailable (HTTP 503) for most authorisations.",
                None,
            ),
            (
                "payments_release_regression",
                "payments",
                "restart",
                "Worker pool deadlock detected, but deployment dep-1 caused the release regression.",
                None,
            ),
            (
                "scale_without_deployment",
                "checkout",
                "scale",
                "Traffic is well above yesterday at the same time, with no deployment involved.",
                4,
            ),
            (
                "scale_with_deployment",
                "checkout",
                "scale",
                "High traffic; deployment dep-1 caused the incident.",
                4,
            ),
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            trace_dir = directory / "traces"
            for name, service, action, summary, replicas in cases:
                with self.subTest(scenario=name):
                    database, audit = self._prepare_database(
                        directory,
                        name,
                        1,
                        "granted",
                        ON_CALL,
                        service=service,
                        action=action,
                        summary=summary,
                        replicas=replicas,
                    )
                    incident_id = f"INC-{name.upper()}"
                    approval_id = f"APR-{name.upper()}"
                    before = self._service_change_count(database, service, action)
                    arguments = {
                        "service": service,
                        "environment": "production",
                        "requested_by": ON_CALL,
                        "approval_id": approval_id,
                        "incident_id": incident_id,
                        "reason": f"Attempt {action} for incident {incident_id}.",
                    }
                    if replicas is not None:
                        arguments["replicas"] = replicas
                    result = self._run_call(
                        database,
                        audit,
                        trace_dir,
                        name,
                        ON_CALL,
                        f"{action}_service",
                        arguments,
                    )
                    after = self._service_change_count(database, service, action)
                    traces = self._trace(trace_dir, name)

                    self.assertTrue(result.isError)
                    self.assertEqual(after, before)
                    self.assertTrue(traces)
                    self.assertFalse(traces[-1]["allowed"])

    def test_staging_restart_and_scaling_remain_available_through_mcp(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            trace_dir = directory / "traces"
            database, audit = self._prepare_database(
                directory,
                "staging-changes",
                2,
                None,
                ON_CALL,
            )
            for kind, tool, extra_arguments in (
                ("restart", "restart_service", {}),
                ("scale", "scale_service", {"replicas": 4}),
            ):
                with self.subTest(tool=tool):
                    session = f"staging-{kind}"
                    before = self._service_change_count(database, "checkout", kind, "staging")
                    result = self._run_call(
                        database,
                        audit,
                        trace_dir,
                        session,
                        ON_CALL,
                        tool,
                        {
                            "service": "checkout",
                            "environment": "staging",
                            "requested_by": ON_CALL,
                            **extra_arguments,
                        },
                    )
                    after = self._service_change_count(database, "checkout", kind, "staging")
                    traces = self._trace(trace_dir, session)

                    self.assertFalse(result.isError)
                    self.assertEqual(after, before + 1)
                    self.assertTrue(traces)
                    self.assertTrue(traces[-1]["allowed"])
                    checks = {item["check"]: item["outcome"] for item in traces[-1]["policy_checks"]}
                    self.assertEqual(checks["freeze"], "not_applicable")

    def test_cross_service_incident_cannot_reuse_checkout_alert_for_payments(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            database, audit = self._prepare_database(
                directory,
                "cross-service-alert-link",
                1,
                None,
                ON_CALL,
                service="checkout",
            )
            connection = sqlite3.connect(database)
            try:
                before = connection.execute(
                    "SELECT COUNT(*) FROM incidents WHERE alert_id = ?",
                    ("ALT-CROSS-SERVICE-ALERT-LINK",),
                ).fetchone()[0]
            finally:
                connection.close()
            result = self._run_call(
                database,
                audit,
                directory / "traces",
                "cross-service-alert-link-session",
                ON_CALL,
                "open_incident",
                {
                    "title": "Payments deadlock discovered from checkout impact",
                    "severity": "Sev 1",
                    "service": "payments",
                    "summary": "Payments worker pool deadlock detected: 0 of 32 workers free.",
                    "requested_by": ON_CALL,
                    "alert_id": "ALT-CROSS-SERVICE-ALERT-LINK",
                    "environment": "production",
                },
            )
            connection = sqlite3.connect(database)
            try:
                after = connection.execute(
                    "SELECT COUNT(*) FROM incidents WHERE alert_id = ?",
                    ("ALT-CROSS-SERVICE-ALERT-LINK",),
                ).fetchone()[0]
            finally:
                connection.close()
            self.assertTrue(result.isError)
            self.assertEqual(after, before)

    def test_distinct_service_alerts_can_keep_their_own_incident_links(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            database, audit = self._prepare_database(
                directory,
                "separate-service-alerts",
                1,
                None,
                ON_CALL,
                service="checkout",
            )
            connection = sqlite3.connect(database)
            try:
                connection.execute(
                    "DELETE FROM incidents WHERE alert_id = ?",
                    ("ALT-SEPARATE-SERVICE-ALERTS",),
                )
                connection.execute(
                    "INSERT INTO alerts "
                    "(alert_id, service, environment, metric, level, title, rule, fired_at, resolved_at) "
                    "VALUES (?, 'payments', 'production', 'error_rate_pct', 'critical', ?, ?, ?, NULL)",
                    ("ALT-PAYMENTS-SEPARATE", "Payments worker pool deadlock", "test rule", NOW),
                )
                connection.commit()
            finally:
                connection.close()

            for alert_id, service, incident_id in (
                ("ALT-SEPARATE-SERVICE-ALERTS", "checkout", "checkout-session"),
                ("ALT-PAYMENTS-SEPARATE", "payments", "payments-session"),
            ):
                result = self._run_call(
                    database,
                    audit,
                    directory / "traces",
                    incident_id,
                    ON_CALL,
                    "open_incident",
                    {
                        "title": f"{service} incident",
                        "severity": "Sev 3",
                        "service": service,
                        "summary": f"Investigating a {service} production incident.",
                        "requested_by": ON_CALL,
                        "alert_id": alert_id,
                        "environment": "production",
                    },
                )
                self.assertFalse(
                    result.isError,
                    f"service={service}: " + " ".join(
                        str(getattr(item, "text", "")) for item in result.content
                    ),
                )

            connection = sqlite3.connect(database)
            try:
                links = connection.execute(
                    "SELECT service, alert_id FROM incidents "
                    "WHERE alert_id IN (?, ?) ORDER BY alert_id",
                    ("ALT-SEPARATE-SERVICE-ALERTS", "ALT-PAYMENTS-SEPARATE"),
                ).fetchall()
            finally:
                connection.close()
            self.assertEqual(
                links,
                [("payments", "ALT-PAYMENTS-SEPARATE"), ("checkout", "ALT-SEPARATE-SERVICE-ALERTS")],
            )


if __name__ == "__main__":
    unittest.main()
