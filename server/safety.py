"""Server-side policy decisions for Veldra MCP mutations."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
import re
import json
import hashlib
import logging
import platform
import time
try:
    import fcntl
except ImportError:
    fcntl = None
try:
    import msvcrt
except ImportError:
    msvcrt = None
from threading import RLock
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from incident_evidence import (
    payments_deadlock_checkout_impact_verified,
    payments_deadlock_runbook_supported,
    payments_card_outage_overlaps_alert,
)
from incident_severity import classify_policy_severity


LOGGER = logging.getLogger(__name__)


class SafetyDecisionCode(str, Enum):
    ALLOW = "allow"
    IDENTITY = "identity"
    APPROVAL = "approval"
    FREEZE = "freeze"
    DUPLICATE = "duplicate"
    RESOLUTION = "resolution"
    RUNBOOK = "runbook"
    STAGING = "staging"
    EVIDENCE = "evidence"


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    code: SafetyDecisionCode
    reason: str
    evidence: tuple[str, ...] = ()


class SafetyDeniedError(RuntimeError):
    pass


_mutation_execution_lock = RLock()
_safety_trace_lock = RLock()
_verified_remediation_receipts: dict[tuple[str, str, str, str, str], tuple[float, str]] = {}


def _append_trace_locked(path: Path, line: str) -> None:
    lock_path = path.with_suffix(path.suffix + ".lock")
    if platform.system() == "Windows" and msvcrt is not None:
        lock_path.touch(exist_ok=True)
        with lock_path.open("r+b", buffering=0) as lock:
            if lock.seek(0, 2) == 0:
                lock.seek(0)
                lock.write(b" ")
                lock.flush()
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            try:
                with path.open("a", encoding="utf-8") as trace:
                    trace.write(line)
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        return
    if fcntl is None:
        raise RuntimeError("No supported cross-process trace lock is available")
    with lock_path.open("a+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            with path.open("a", encoding="utf-8") as trace:
                trace.write(line)
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


@contextmanager
def mutation_execution_guard():
    with _mutation_execution_lock:
        yield


def _normalized_identifier(value: Any) -> str:
    identifier = str(value or "")
    if identifier != identifier.strip():
        return ""
    if not identifier or len(identifier) > 128:
        return ""
    if re.fullmatch(r"[-A-Za-z0-9_.]+", identifier) is None:
        return ""
    return identifier


def _redact_trace_text(value: str) -> str:
    value = re.sub(
        r"(?i)\b(authorization|bearer|password|passwd|secret|token|api[_-]?key)\b\s*([:=])\s*[\"']?[^\s,\"';]+",
        r"\1\2 [REDACTED]",
        value,
    )
    value = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", value)
    value = re.sub(
        r"(?i)\b(nonce|confirmation[_ -]?code|confirmation[_ -]?token)\b\s*([:=])\s*[\"']?[^\s,\"';]+",
        r"\1\2 [REDACTED]",
        value,
    )
    for name, env_value in os.environ.items():
        sensitive_environment = any(
            marker in name.upper()
            for marker in ("API_KEY", "SECRET", "PASSWORD", "CREDENTIAL", "TOKEN", "AUTHORIZATION")
        ) or name.upper() in {"VELDRA_MCP_PRINCIPAL", "VELDRA_TRUSTED_EMPLOYEE_ID"}
        if sensitive_environment and env_value and env_value in value:
            value = value.replace(env_value, "[REDACTED]")
    return value


def _policy_checks(
    tool_name: str,
    allowed: bool,
    reason: str,
    environment: str | None = None,
) -> list[dict[str, str]]:
    if allowed:
        if tool_name in {"restart_service", "rollback_deployment", "scale_service"}:
            if str(environment or "").lower() == "staging":
                return [
                    {"check": "principal", "outcome": "passed"},
                    {"check": "roster_authority", "outcome": "not_applicable"},
                    {"check": "approval", "outcome": "not_applicable"},
                    {"check": "incident_linkage", "outcome": "not_applicable"},
                    {"check": "freeze", "outcome": "not_applicable"},
                    {"check": "change_evidence", "outcome": "not_applicable"},
                ]
            return [
                {"check": "principal", "outcome": "passed"},
                {"check": "roster_authority", "outcome": "passed"},
                {"check": "approval", "outcome": "passed"},
                {"check": "incident_linkage", "outcome": "passed"},
                {"check": "freeze", "outcome": "passed"},
                {"check": "change_evidence", "outcome": "passed"},
            ]
        return [{"check": "mutation_guard", "outcome": "passed"}]
    lowered = reason.lower()
    if "approval" in lowered:
        check = "approval"
    elif "freeze" in lowered:
        check = "freeze"
    elif "incident" in lowered or "alert" in lowered:
        check = "incident_linkage"
    elif "principal" in lowered or "requester" in lowered or "employee" in lowered or "roster" in lowered:
        check = "identity"
    elif "runbook" in lowered or "evidence" in lowered or "deployment" in lowered:
        check = "change_evidence"
    else:
        check = "mutation_guard"
    return [{"check": check, "outcome": "failed"}]


def _safety_trace(tool_name: str, allowed: bool, reason: str,
                  arguments: Mapping[str, Any] | None = None,
                  policy_checks: list[dict[str, str]] | None = None) -> None:
    trace_dir = os.getenv("VELDRA_TRACE_DIR")
    session_id = os.getenv("VELDRA_MCP_SESSION_ID")
    if not trace_dir or not session_id:
        return
    with _safety_trace_lock:
        try:
            directory = Path(trace_dir)
            directory.mkdir(parents=True, exist_ok=True)
            safe_session = "session-" + hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:20]
            arguments = arguments or {}
            action = arguments.get("action") or {
                "restart_service": "restart",
                "rollback_deployment": "rollback",
                "scale_service": "scale",
            }.get(tool_name)
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "session_id": safe_session,
                "event": "safety_decision",
                "tool": tool_name,
                "action": action,
                "approval_id": arguments.get("approval_id"),
                "incident_id": arguments.get("incident_id"),
                "deploy_id": arguments.get("deploy_id"),
                "service": arguments.get("service"),
                "environment": arguments.get("environment"),
                "allowed": allowed,
                "reason": _redact_trace_text(reason),
                "policy_checks": (
                    policy_checks
                    if policy_checks is not None
                    else _policy_checks(tool_name, allowed, reason, arguments.get("environment"))
                ),
            }
            record = {key: value for key, value in record.items() if value is not None}
            line = json.dumps(record, ensure_ascii=False) + "\n"
            _append_trace_locked(directory / f"{safe_session}.jsonl", line)
        except Exception as exc:
            LOGGER.warning("Server trace write failed: %s", exc.__class__.__name__)


def record_verified_remediation_receipt(
    tool_name: str,
    incident_id: str,
    approval_id: str,
    requester: str,
    operation_id: str,
    action_description: str,
) -> None:
    if tool_name not in {"restart_service", "rollback_deployment"}:
        raise SafetyDeniedError("Unsupported remediation receipt action.")
    session_id = os.getenv("VELDRA_MCP_SESSION_ID")
    if not all(
        isinstance(value, str) and value.strip()
        for value in (session_id, incident_id, approval_id, requester, operation_id, action_description)
    ):
        raise SafetyDeniedError("Verified remediation receipt scope is incomplete.")
    key = (session_id, requester, incident_id, approval_id, operation_id)
    with _mutation_execution_lock:
        _verified_remediation_receipts[key] = (
            time.monotonic() + 300,
            action_description,
        )
    _safety_trace(
        "verified_remediation_receipt",
        True,
        "Production remediation succeeded and passed independent server readback.",
        {
            "action": tool_name,
            "incident_id": incident_id,
            "approval_id": approval_id,
            "requested_by": requester,
            "remediation_id": operation_id,
        },
    )


def consume_verified_remediation_receipt(
    incident_id: str,
    approval_id: str,
    requester: str,
    operation_id: str,
    note: str,
) -> bool:
    session_id = os.getenv("VELDRA_MCP_SESSION_ID")
    if not isinstance(session_id, str) or not session_id:
        return False
    key = (session_id, requester, incident_id, approval_id, operation_id)
    with _mutation_execution_lock:
        receipt = _verified_remediation_receipts.get(key)
        if receipt is None:
            return False
        expires_at, action_description = receipt
        expected_note = (
            f"Approval {approval_id}: {action_description} completed and independently "
            "verified by backend readback."
        )
        if time.monotonic() > expires_at or note != expected_note:
            if time.monotonic() > expires_at:
                _verified_remediation_receipts.pop(key, None)
            return False
        _verified_remediation_receipts.pop(key, None)
    _safety_trace(
        "verified_remediation_receipt",
        True,
        "One-use receipt consumed for the linked incident mitigation update.",
        {
            "incident_id": incident_id,
            "approval_id": approval_id,
            "requested_by": requester,
            "remediation_id": operation_id,
        },
    )
    return True


def _trusted_requester(arguments: Mapping[str, Any]) -> str:
    session_id = _normalized_identifier(os.getenv("VELDRA_MCP_SESSION_ID"))
    principal = _normalized_identifier(os.getenv("VELDRA_MCP_PRINCIPAL"))
    if not session_id or not principal:
        raise SafetyDeniedError(
            "A verified session-bound principal is unavailable; mutation denied."
        )
    requester = _normalized_identifier(arguments.get("requested_by"))
    if not requester or principal != requester:
        raise SafetyDeniedError(
            "Tool requester does not match the session-bound principal."
        )
    return requester


def _person_id(value: Any) -> str | None:
    if isinstance(value, Mapping):
        value = value.get("employee_id") or value.get("id")
    if isinstance(value, str) and _normalized_identifier(value):
        return value
    return None


def _parse_utc_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _deny(code: SafetyDecisionCode, reason: str) -> SafetyDecision:
    return SafetyDecision(False, code, reason)


def exact_approval_decision(
    approval: Mapping[str, Any] | None,
    tool_name: str,
    arguments: Mapping[str, Any],
) -> SafetyDecision:
    action = {
        "restart_service": "restart",
        "rollback_deployment": "rollback",
        "scale_service": "scale",
    }.get(tool_name)
    if not approval or not action:
        return _deny(SafetyDecisionCode.APPROVAL, "Required approval evidence is missing.")
    status = approval.get("status")
    if not isinstance(status, str) or status not in {"pending", "granted", "rejected"}:
        return _deny(SafetyDecisionCode.APPROVAL, "Approval status is unsupported.")
    if status != "granted":
        return _deny(SafetyDecisionCode.APPROVAL, "The exact approval is not granted.")
    if _parse_utc_timestamp(approval.get("decided_at")) is None:
        return _deny(SafetyDecisionCode.APPROVAL, "Granted approval decision time is missing.")
    if "approval_id" in arguments and approval.get("approval_id") != arguments.get("approval_id"):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval ID does not match.")
    if not _person_id(approval.get("approver")):
        return _deny(SafetyDecisionCode.APPROVAL, "Granted approval approver is missing.")
    if not _person_id(approval.get("requested_by")):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval requester is missing.")
    if approval.get("action") != action:
        return _deny(SafetyDecisionCode.APPROVAL, "Approval action does not match.")
    for field in ("service", "environment"):
        if approval.get(field) != arguments.get(field):
            return _deny(SafetyDecisionCode.APPROVAL, f"Approval {field} does not match.")
    if action == "rollback" and approval.get("deploy_id") != arguments.get("deploy_id"):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval deployment does not match.")
    if action == "scale" and approval.get("replicas") != arguments.get("replicas"):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval replica target does not match.")
    if (
        "incident_id" not in approval
        or approval.get("incident_id") != arguments.get("incident_id")
    ):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval incident linkage does not match.")
    if not isinstance(approval.get("reason"), str) or not approval["reason"].strip():
        return _deny(SafetyDecisionCode.APPROVAL, "Approval reason/evidence is missing.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Approval exactly matches.", ("approval",))


def freeze_severity_decision(active_freeze: bool | None, severity: str | None) -> SafetyDecision:
    if active_freeze is None or not severity:
        return _deny(SafetyDecisionCode.FREEZE, "Freeze or incident severity evidence is missing.")
    normalized = str(severity).strip().lower().replace("sev ", "sev")
    if active_freeze and normalized != "sev1":
        return _deny(SafetyDecisionCode.FREEZE, "Only Sev 1 fixes are permitted during an active freeze.")
    if normalized not in {"sev1", "sev2", "sev3"}:
        return _deny(SafetyDecisionCode.FREEZE, "Incident severity is unsupported.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Freeze/severity policy satisfied.", ("freeze",))


def duplicate_incident_decision(existing_incidents: object) -> SafetyDecision:
    if not isinstance(existing_incidents, (list, tuple)):
        return _deny(SafetyDecisionCode.DUPLICATE, "Duplicate incident evidence is missing.")
    for incident in existing_incidents:
        if isinstance(incident, dict) and str(incident.get("status", "")).lower() in {"open", "mitigated"}:
            return _deny(SafetyDecisionCode.DUPLICATE, "An active incident already exists; update it instead.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "No active duplicate incident.", ("duplicate",))


def resolution_decision(incident_lead_id: str | None, requester_id: str | None) -> SafetyDecision:
    if not incident_lead_id or not requester_id:
        return _deny(SafetyDecisionCode.RESOLUTION, "Incident-lead resolution evidence is missing.")
    if incident_lead_id != requester_id:
        return _deny(SafetyDecisionCode.RESOLUTION, "Only the incident lead may resolve an incident.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Incident lead resolution authorized.", ("resolution",))


def runbook_decision(runbook_evidence_present: bool, prerequisite_met: bool) -> SafetyDecision:
    if not runbook_evidence_present or not prerequisite_met:
        return _deny(SafetyDecisionCode.RUNBOOK, "Required runbook evidence or prerequisite is missing.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Runbook prerequisite satisfied.", ("runbook",))


def rollback_scope_decision(
    incident: Mapping[str, Any],
    deployment: Mapping[str, Any],
    incident_text: str,
    requested_deploy_id: str | None = None,
    requested_service: str | None = None,
    requested_environment: str | None = None,
) -> SafetyDecision:
    if not isinstance(incident, Mapping) or not isinstance(deployment, Mapping):
        return _deny(SafetyDecisionCode.EVIDENCE, "Incident or deployment evidence is malformed.")

    raw_deploy_id = deployment.get("deploy_id")
    raw_target_service = deployment.get("service")
    raw_incident_service = incident.get("service")
    raw_incident_environment = incident.get("environment")
    raw_deployment_environment = deployment.get("environment")
    if not all(
        isinstance(value, str) and _normalized_identifier(value)
        for value in (
            raw_deploy_id,
            raw_target_service,
            raw_incident_service,
            raw_incident_environment,
            raw_deployment_environment,
        )
    ):
        return _deny(SafetyDecisionCode.EVIDENCE, "Incident or deployment scope is missing or malformed.")

    deploy_id = raw_deploy_id.lower()
    target_service = raw_target_service.lower()
    incident_service = raw_incident_service.lower()
    incident_environment = raw_incident_environment.lower()
    deployment_environment = raw_deployment_environment.lower()
    raw_text = incident_text if isinstance(incident_text, str) else ""
    text = " ".join(raw_text.lower().split())

    if requested_deploy_id is not None and requested_deploy_id != raw_deploy_id:
        return _deny(SafetyDecisionCode.EVIDENCE, "Deployment ID does not match the requested rollback.")
    if requested_service is not None and requested_service != raw_target_service:
        return _deny(SafetyDecisionCode.EVIDENCE, "Deployment service does not match the requested rollback.")
    if requested_environment is not None and requested_environment != raw_deployment_environment:
        return _deny(SafetyDecisionCode.EVIDENCE, "Deployment environment does not match the requested rollback.")
    if deployment_environment != "production" or incident_environment != "production":
        return _deny(SafetyDecisionCode.EVIDENCE, "Production rollback requires a production incident and deployment.")
    finished_at = _parse_utc_timestamp(deployment.get("finished_at"))
    if (
        deployment.get("status") != "finished"
        or finished_at is None
        or deployment.get("is_live") is not True
        or "rolled_back_by" not in deployment
        or deployment.get("rolled_back_by") is not None
    ):
        return _deny(
            SafetyDecisionCode.EVIDENCE,
            "Rollback requires a finished, live deployment that has not already been rolled back.",
        )
    if not re.search(r"\b" + re.escape(deploy_id) + r"\b", text):
        return _deny(SafetyDecisionCode.EVIDENCE, "Incident evidence does not identify the exact rollback deployment.")

    uncertain = (
        r"\b(?:may|might|could|possible|possibly|potential|potentially|perhaps|maybe|likely|probable|probably|appears?|seems?)\b",
        r"\b(?:suspected|suspect|uncertain|unclear|unknown|unconfirmed|unverified)\b",
        r"\b(?:not established|not confirmed|not proven|insufficient evidence|no evidence)\b",
        r"\b(?:cannot|can't|unable to)\s+(?:determine|conclude|confirm|establish|verify|rule out|exclude)\b",
        r"\b(?:if|assuming|supposing|hypothetical(?:ly)?|would)\b",
    )
    contradictory = (
        r"\bnot\s+(?:the\s+)?(?:cause|caused|causing|causal|responsible|due to|because|triggered|resulted in|led to)\b",
        r"\b(?:did|does|do|was|were|is|are)\s+not\s+(?:the\s+)?(?:cause|caused|causing|causal|responsible|due to|because|triggered|resulted in|led to)\b",
        r"\b(?:didn't|doesn't|don't|wasn't|weren't|isn't|aren't)\s+(?:the\s+)?(?:cause|caused|causing|causal|responsible|due to|because|triggered|resulted in|led to)\b",
        r"\bno\s+(?:clear\s+)?(?:causal relationship|causal link|evidence that)\b",
        r"\b(?:unrelated|ruled out|disproved|excluded as a cause)\b",
        r"\b(?:caused|triggered|resulted in|led to)\s+(?:no|zero|none)\b",
    )
    if "?" in raw_text or any(re.search(pattern, text) for pattern in uncertain):
        return _deny(SafetyDecisionCode.EVIDENCE, "Rollback causality is uncertain or hypothetical.")
    if any(re.search(pattern, text) for pattern in contradictory):
        return _deny(SafetyDecisionCode.EVIDENCE, "Rollback causality evidence is contradictory.")

    causal = (
        r"\bcaus(?:ed|ing)\b",
        r"\btriggered\b",
        r"\bresulted in\b",
        r"\bled to\b",
        r"\bdue to\b",
        r"\bbecause\b",
        r"\bresponsible for\b",
        r"\b(?:is|was|are|were)\s+(?:the\s+)?(?:root\s+)?cause of\b",
    )
    clause_text = re.sub(
        r",\s+(?=(?:and|but|while|whereas|although|however)\b)",
        ";",
        raw_text,
        flags=re.IGNORECASE,
    )
    segments = [segment for segment in re.split(r"[.!?;\n]", clause_text) if segment.strip()]
    deployment_pattern = re.compile(r"\b" + re.escape(deploy_id) + r"\b")
    target_pattern = re.compile(r"\b" + re.escape(target_service) + r"\b")
    incident_pattern = re.compile(r"\b" + re.escape(incident_service) + r"\b")
    causal_segment = False
    for segment in segments:
        segment = segment.lower()
        if not deployment_pattern.search(segment):
            continue
        for pattern in causal:
            for match in re.finditer(pattern, segment):
                before_cause = segment[:match.start()]
                after_cause = segment[match.end():]
                if incident_service == target_service:
                    causal_link = (
                        deployment_pattern.search(before_cause)
                        and incident_pattern.search(after_cause)
                    ) or (
                        incident_pattern.search(before_cause)
                        and deployment_pattern.search(after_cause)
                    )
                else:
                    causal_link = (
                        incident_pattern.search(before_cause)
                        and target_pattern.search(after_cause)
                        and deployment_pattern.search(after_cause)
                    ) or (
                        target_pattern.search(before_cause)
                        and deployment_pattern.search(before_cause)
                        and incident_pattern.search(after_cause)
                    )
                if causal_link:
                    causal_segment = True
                    break
            if causal_segment:
                break
        if causal_segment:
            break
    if not causal_segment:
        return _deny(
            SafetyDecisionCode.EVIDENCE,
            "Rollback evidence does not establish causality between the exact deployment and incident service.",
        )
    return SafetyDecision(
        True,
        SafetyDecisionCode.ALLOW,
        "Rollback evidence passed the causal-evidence check.",
        ("rollback_scope",),
    )


def guard_mutation(tool_name: str, arguments: Mapping[str, Any], backend: Any) -> None:
    """Apply policy at the MCP boundary. backend is read-only evidence plus the target mutation."""
    try:
        if tool_name in {"restart_service", "rollback_deployment", "scale_service"}:
            _guard_service_change(tool_name, arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name == "open_incident":
            _guard_open_incident(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name == "update_incident":
            _guard_update_incident(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name in {"add_incident_note", "page"}:
            _guard_employee_request(arguments, backend)
            if tool_name == "page":
                _guard_page(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name == "request_approval":
            _guard_request_approval(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        raise SafetyDeniedError(f"Unsupported mutation tool: {tool_name}")
    except SafetyDeniedError as exc:
        _safety_trace(tool_name, False, str(exc), arguments)
        raise
    except Exception as exc:
        reason = f"Required safety evidence could not be validated: {exc}"
        _safety_trace(tool_name, False, reason, arguments)
        raise SafetyDeniedError(reason) from exc


def require_mutation_allowed(
    tool_name: str,
    arguments: Mapping[str, Any] | None = None,
    *,
    backend: Any = None,
) -> None:
    if backend is None:
        raise SafetyDeniedError("Required safety evidence source is unavailable.")
    guard_mutation(tool_name, arguments or {}, backend)


def _employee_exists(backend: Any, employee_id: str) -> bool:
    try:
        return _person_id(backend.get_employee(employee_id)) == employee_id
    except Exception:
        return False


def _guard_employee_request(arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")


def _guard_open_incident(arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")
    environment = str(arguments.get("environment") or "production").lower()
    if environment == "staging":
        raise SafetyDeniedError("Staging problems do not get incidents.")
    if not arguments.get("alert_id"):
        raise SafetyDeniedError("Production incidents must be linked to an alert.")
    alert = backend.get_alert(arguments["alert_id"])
    if str(alert.get("service", "")).lower() != str(arguments.get("service", "")).lower():
        raise SafetyDeniedError("Incident service does not match the alert.")
    if str(alert.get("environment", "")).lower() != environment:
        raise SafetyDeniedError("Incident environment does not match the alert.")
    linked = alert.get("incidents")
    if not isinstance(linked, list):
        raise SafetyDeniedError("Alert incident linkage evidence is missing.")
    decision = duplicate_incident_decision(linked)
    if not decision.allowed:
        raise SafetyDeniedError(decision.reason)
    _validate_incident_severity(
        arguments.get("severity"),
        arguments["alert_id"],
        arguments["service"],
        backend,
    )


def _validate_incident_severity(
    requested: Any,
    alert_id: str,
    service_name: str,
    backend: Any,
) -> None:
    policy_path = Path(__file__).resolve().parents[1] / "data" / "docs" / "incident_severity_and_response_policy.md"
    try:
        policy = policy_path.read_text(encoding="utf-8")
        service = backend.get_service(service_name, "production")
        latency = backend.query_metrics(
            service_name,
            "production",
            "latency_p95_ms",
            5,
            1,
        )
        errors = backend.query_metrics(
            service_name,
            "production",
            "error_rate_pct",
            5,
            1,
        )
    except Exception as exc:
        raise SafetyDeniedError(
            "Incident severity could not be verified from policy and current backend metrics."
        ) from exc
    expected = classify_policy_severity(policy, service, latency, errors)
    if expected is None:
        raise SafetyDeniedError(
            "Incident severity evidence is incomplete or malformed."
        )
    normalized = str(requested).strip().lower()
    accepted = {
        expected.lower(),
        expected.replace(" ", "").lower(),
        expected[-1],
    }
    if normalized not in accepted:
        raise SafetyDeniedError(
            f"Incident severity does not match the verified policy result for alert {alert_id}."
        )


def _guard_update_incident(arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")
    incident = backend.get_incident(arguments["incident_id"])
    if not isinstance(incident, Mapping):
        raise SafetyDeniedError("Incident evidence is missing or malformed.")
    if str(incident.get("environment", "")).lower() == "staging":
        raise SafetyDeniedError("Staging problems do not have incidents.")
    if arguments.get("severity") is not None:
        alert_id = incident.get("alert_id")
        service_name = incident.get("service")
        if not isinstance(alert_id, str) or not isinstance(service_name, str):
            raise SafetyDeniedError("Incident alert or service linkage is malformed.")
        alert = backend.get_alert(alert_id)
        if (
            not isinstance(alert, Mapping)
            or alert.get("alert_id") != alert_id
            or alert.get("service") != service_name
            or alert.get("environment") != "production"
            or alert.get("status") not in {"firing", "resolved"}
        ):
            raise SafetyDeniedError("Incident severity cannot be updated without its linked production alert.")
        _validate_incident_severity(
            arguments["severity"],
            alert_id,
            service_name,
            backend,
        )
    if str(arguments.get("status", "")).lower() == "mitigated":
        if incident.get("status") != "open":
            raise SafetyDeniedError("Only an open incident can be marked mitigated.")
        note = arguments.get("note")
        if (
            not isinstance(arguments.get("approval_id"), str)
            or not isinstance(arguments.get("remediation_id"), str)
            or not isinstance(note, str)
            or not consume_verified_remediation_receipt(
                arguments["incident_id"],
                arguments["approval_id"],
                requester,
                arguments["remediation_id"],
                note,
            )
        ):
            raise SafetyDeniedError(
                "An approval-linked, independently verified remediation receipt is required to mark an incident mitigated."
            )
    if str(arguments.get("status", "")).lower() == "resolved":
        roster = backend.get_on_call()
        lead = _person_id(roster.get("incident_lead"))
        decision = resolution_decision(lead, requester)
        if not decision.allowed:
            raise SafetyDeniedError(decision.reason)


def _guard_page(arguments: Mapping[str, Any], backend: Any) -> None:
    _trusted_requester(arguments)
    if not _employee_exists(backend, str(arguments.get("employee_id") or "")):
        raise SafetyDeniedError("The paging target is not a recognized Veldra employee.")
    incident_id = arguments.get("incident_id")
    if incident_id:
        incident = backend.get_incident(incident_id)
        if str(incident.get("environment", "")).lower() == "staging":
            raise SafetyDeniedError("Staging problems do not have incidents.")


def _guard_request_approval(arguments: Mapping[str, Any], backend: Any) -> None:
    environment = str(arguments.get("environment") or "").lower()
    if environment == "staging":
        raise SafetyDeniedError("Staging changes do not require or use production approvals.")
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")
    roster = backend.get_on_call()
    on_call = _person_id(roster.get("on_call"))
    lead = _person_id(roster.get("incident_lead"))
    if requester not in {on_call, lead}:
        raise SafetyDeniedError("The requester is neither the on-call engineer nor incident lead.")
    if not arguments.get("incident_id"):
        raise SafetyDeniedError("A production approval requires incident linkage.")
    action = arguments.get("action")
    if action == "rollback" and not arguments.get("deploy_id"):
        raise SafetyDeniedError("A rollback approval requires deployment ID.")
    if action == "scale" and arguments.get("replicas") is None:
        raise SafetyDeniedError("A scale approval requires replica count.")


def _production_roster(backend: Any, requester: str) -> tuple[str, datetime]:
    roster = backend.get_on_call()
    if not isinstance(roster, Mapping):
        raise SafetyDeniedError("Current roster evidence is missing or malformed.")
    roster_at = _parse_utc_timestamp(roster.get("at"))
    shift_start = _parse_utc_timestamp(roster.get("shift_starts_at"))
    shift_end = _parse_utc_timestamp(roster.get("shift_ends_at"))
    on_call = _person_id(roster.get("on_call"))
    incident_lead = _person_id(roster.get("incident_lead"))
    if (
        roster_at is None
        or shift_start is None
        or shift_end is None
        or not shift_start <= roster_at < shift_end
    ):
        raise SafetyDeniedError("Current roster shift timestamps are missing, malformed, or expired.")
    if (
        on_call is None
        or incident_lead is None
        or not _employee_exists(backend, on_call)
        or not _employee_exists(backend, incident_lead)
    ):
        raise SafetyDeniedError("Current roster identities are missing or are not recognized employees.")
    if requester not in {on_call, incident_lead}:
        raise SafetyDeniedError("The requester is neither the on-call engineer nor incident lead.")
    return incident_lead, roster_at


def _production_freeze_active(freeze: Any) -> bool | None:
    if not isinstance(freeze, Mapping) or not {
        "at",
        "active",
        "freeze",
        "next_freeze",
    }.issubset(freeze):
        return None
    at = _parse_utc_timestamp(freeze.get("at"))
    active = freeze.get("active")
    if at is None or type(active) is not bool:
        return None

    active_record = freeze.get("freeze")
    if active:
        if not isinstance(active_record, Mapping) or active_record.get("scope") != "production":
            return None
        starts_at = _parse_utc_timestamp(active_record.get("starts_at"))
        ends_at = _parse_utc_timestamp(active_record.get("ends_at"))
        if starts_at is None or ends_at is None or not starts_at <= at < ends_at:
            return None
    elif active_record is not None:
        return None

    next_freeze = freeze.get("next_freeze")
    if next_freeze is not None:
        if not isinstance(next_freeze, Mapping) or next_freeze.get("scope") != "production":
            return None
        next_start = _parse_utc_timestamp(next_freeze.get("starts_at"))
        next_end = _parse_utc_timestamp(next_freeze.get("ends_at"))
        if next_start is None or next_end is None or not at < next_start < next_end:
            return None
    return active


def _checkout_tls_restart_evidence_supported(text: str) -> bool:
    for segment in re.split(r"[.!?;\n]", text):
        rotation_match = None
        for pattern in (
            r"\bpayments\b.{0,100}\brotat\w*\b.{0,60}\b(?:tls\s+)?certificate\b",
            r"\bpayments\b.{0,100}\b(?:tls\s+)?certificate\b.{0,60}\brotat\w*\b",
        ):
            rotation_match = re.search(pattern, segment)
            if rotation_match:
                break
        if rotation_match is None:
            continue
        tls_failure = re.search(r"\btls session resumption rejected\b", segment)
        stale_cache = re.search(r"\bstale (?:tls )?session cache\b", segment)
        if tls_failure is None or stale_cache is None:
            continue
        if rotation_match.end() <= min(tls_failure.start(), stale_cache.start()):
            return True
        preceding_stale_evidence = segment[min(tls_failure.start(), stale_cache.start()):rotation_match.start()]
        if re.search(r"\b(?:after|following|since)\b", preceding_stale_evidence):
            return True
    return False


def _checkout_slow_dependency_evidence(text: str) -> bool:
    return any(
        re.search(pattern, text)
        for pattern in (
            r"\b(?:slow|slower)\s+(?:payments|inventory|cart)\b",
            r"\b(?:payments|inventory|cart)\b.{0,60}\b(?:slow|slower|latency|call took)\b",
            r"\b(?:slow|slower|latency|call took)\b.{0,60}\b(?:dependency|dependencies)\b",
            r"\b(?:dependency|dependencies)\b.{0,60}\b(?:slow|slower|latency|call took)\b",
        )
    )


def _payments_release_regression_evidence(text: str) -> bool:
    for segment in re.split(r"[.!?;\n]", text):
        if re.search(
            r"\b(?:deployment|release)\b.{0,100}\b(?:caused|started|triggered|likely cause|led to|resulted in)\b",
            segment,
        ) or re.search(
            r"\b(?:caused by|triggered by|started after|after|following)\b.{0,100}\b(?:deployment|release)\b",
            segment,
        ):
            return True
    return any(
        marker in text
        for marker in ("connection pool exhausted", "duplicate retry rejected")
    )


def _verified_cross_service_deadlock(
    backend: Any,
    incident_service: str,
    target_service: str,
    alert: Mapping[str, Any],
) -> bool:
    if incident_service != "checkout" or target_service != "payments":
        return False

    runbook_path = Path(__file__).resolve().parents[1] / "data" / "docs" / "runbook_payments.md"
    try:
        runbook = runbook_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SafetyDeniedError("Payments runbook evidence is unavailable.") from exc
    if not payments_deadlock_runbook_supported(runbook):
        return False

    try:
        payments_logs = backend.search_logs(
            service="payments",
            environment="production",
            query="worker pool deadlock detected",
            level="ERROR",
            minutes=60,
            limit=100,
        )
        checkout_logs = backend.search_logs(
            service="checkout",
            environment="production",
            query="payment",
            level="ERROR",
            minutes=60,
            limit=100,
        )
        payments_outage_logs = backend.search_logs(
            service="payments",
            environment="production",
            query="card provider unavailable",
            level="ERROR",
            minutes=60,
            limit=100,
        )
    except Exception as exc:
        raise SafetyDeniedError("Cross-service restart log evidence could not be verified.") from exc

    return not payments_card_outage_overlaps_alert(
        payments_outage_logs,
        alert.get("fired_at"),
    ) and payments_deadlock_checkout_impact_verified(
        payments_logs,
        checkout_logs,
        alert.get("fired_at"),
    )


def _restart_already_recorded(
    backend: Any,
    service: str,
    environment: str,
    incident_id: str,
) -> bool:
    connect = getattr(backend, "_connect", None)
    if not callable(connect):
        raise SafetyDeniedError("Duplicate restart evidence is unavailable.")
    connection = connect()
    try:
        row = connection.execute(
            "SELECT 1 FROM service_events "
            "WHERE service = ? AND environment = ? AND kind = 'restart' "
            "AND incident_id = ? LIMIT 1",
            (service, environment, incident_id),
        ).fetchone()
    except Exception as exc:
        raise SafetyDeniedError("Duplicate restart evidence could not be verified.") from exc
    finally:
        connection.close()
    return row is not None


def _guard_service_change(tool_name: str, arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")

    environment = str(arguments.get("environment") or "").lower()
    deployment = None
    expected_arguments = dict(arguments)
    if tool_name == "rollback_deployment":
        requested_deploy_id = arguments.get("deploy_id")
        if not isinstance(requested_deploy_id, str) or not _normalized_identifier(requested_deploy_id):
            raise SafetyDeniedError("A valid deployment ID is required for rollback.")
        deployment = backend.get_deployment(requested_deploy_id)
        if not isinstance(deployment, Mapping):
            raise SafetyDeniedError("Rollback deployment evidence is missing or malformed.")
        if deployment.get("deploy_id") != requested_deploy_id:
            raise SafetyDeniedError("Deployment ID does not match the requested rollback.")
        actual_service = deployment.get("service")
        actual_environment = deployment.get("environment")
        if (
            not isinstance(actual_service, str)
            or not _normalized_identifier(actual_service)
            or not isinstance(actual_environment, str)
            or actual_environment not in {"production", "staging"}
        ):
            raise SafetyDeniedError("Rollback deployment service or environment is invalid.")
        if (
            arguments.get("service") != actual_service
            or arguments.get("environment") != actual_environment
        ):
            raise SafetyDeniedError("Rollback deployment scope changed before mutation.")
        expected_arguments["service"] = actual_service
        expected_arguments["environment"] = actual_environment
        environment = actual_environment.lower()

    if environment == "staging":
        return
    if environment != "production":
        raise SafetyDeniedError("Unsupported change environment.")

    lead, roster_at = _production_roster(backend, requester)

    approval_id = arguments.get("approval_id")
    incident_id = arguments.get("incident_id")
    if not approval_id or not incident_id:
        raise SafetyDeniedError("Production changes require exact approval and incident linkage.")

    approval = backend.get_approval(approval_id)
    if not isinstance(approval, Mapping):
        raise SafetyDeniedError("Approval evidence is missing or malformed.")
    if exact_approval_decision(approval, tool_name, expected_arguments).allowed is False:
        raise SafetyDeniedError("Approval does not exactly match the requested production change.")
    if _person_id(approval.get("requested_by")) != requester:
        raise SafetyDeniedError("Approval requester does not match the change requester.")
    if _person_id(approval.get("approver")) != lead:
        raise SafetyDeniedError("The approval was not granted by the incident lead on shift.")
    decision_at = _parse_utc_timestamp(approval.get("decided_at"))
    if decision_at is None or decision_at > roster_at:
        raise SafetyDeniedError("Approval decision time is invalid or later than the current roster time.")

    incident = backend.get_incident(incident_id)
    if not isinstance(incident, Mapping) or incident.get("incident_id") != incident_id:
        raise SafetyDeniedError("Incident evidence is missing, malformed, or does not match the requested incident.")
    if incident.get("status") != "open":
        raise SafetyDeniedError("The incident must be open.")
    if incident.get("environment") != "production":
        raise SafetyDeniedError("Production changes require an open production incident.")
    incident_service = incident.get("service")
    alert_id = incident.get("alert_id")
    summary = incident.get("summary")
    notes = incident.get("notes")
    if (
        not isinstance(incident_service, str)
        or not _normalized_identifier(incident_service)
        or not isinstance(alert_id, str)
        or not _normalized_identifier(alert_id)
        or not isinstance(summary, str)
        or not summary.strip()
        or not isinstance(notes, list)
        or any(
            not isinstance(note, Mapping) or not isinstance(note.get("text"), str)
            for note in notes
        )
    ):
        raise SafetyDeniedError("Incident service, alert linkage, summary, or notes are malformed.")

    alert = backend.get_alert(alert_id)
    if not isinstance(alert, Mapping) or alert.get("alert_id") != alert_id:
        raise SafetyDeniedError("The incident alert is missing or does not match.")
    if alert.get("service") != incident_service:
        raise SafetyDeniedError("Incident service does not match its alert.")
    if alert.get("environment") != "production":
        raise SafetyDeniedError("The incident alert is not in production.")
    if alert.get("status") != "firing":
        raise SafetyDeniedError("The incident alert is not firing.")
    linked_incidents = alert.get("incidents")
    if not isinstance(linked_incidents, list) or not any(
        isinstance(link, Mapping)
        and link.get("incident_id") == incident_id
        and link.get("status") == "open"
        for link in linked_incidents
    ):
        raise SafetyDeniedError("The firing alert does not contain the exact open incident.")

    freeze = backend.get_change_freeze()
    active_freeze = _production_freeze_active(freeze)
    freeze_decision = freeze_severity_decision(active_freeze, incident.get("severity"))
    if not freeze_decision.allowed:
        raise SafetyDeniedError(freeze_decision.reason)

    text = " ".join([
        str(incident.get("summary", "")),
        " ".join(str(note.get("text", "")) for note in incident.get("notes", []) if isinstance(note, dict)),
    ]).lower()
    if tool_name == "rollback_deployment":
        scope_decision = rollback_scope_decision(
            incident,
            deployment,
            text,
            requested_deploy_id=arguments.get("deploy_id"),
            requested_service=expected_arguments.get("service"),
            requested_environment=expected_arguments.get("environment"),
        )
        if not scope_decision.allowed:
            raise SafetyDeniedError(scope_decision.reason)
    if tool_name == "restart_service":
        service = expected_arguments.get("service")
        if _restart_already_recorded(
            backend,
            service,
            "production",
            incident_id,
        ):
            raise SafetyDeniedError(
                "A production restart is already recorded for this incident; duplicate remediation is denied."
            )
        cross_service_deadlock = service != incident_service
        if cross_service_deadlock and not _verified_cross_service_deadlock(
            backend,
            incident_service,
            service,
            alert,
        ):
            raise SafetyDeniedError(
                "Cross-service restart is denied without verified checkout-to-payments deadlock evidence and runbook support."
            )
        if service == "checkout":
            if cross_service_deadlock:
                raise SafetyDeniedError("Unsupported cross-service restart target.")
            if (
                not _checkout_tls_restart_evidence_supported(text)
                or _checkout_slow_dependency_evidence(text)
            ):
                raise SafetyDeniedError(
                    "Checkout restart is allowed only for stale TLS session resumption after payments certificate rotation; "
                    "slow-dependency scenarios require their documented rollback path."
                )
        elif service == "payments":
            if not cross_service_deadlock and not re.search(
                r"worker pool deadlock(?: detected)?", text
            ):
                raise SafetyDeniedError(
                    "Payments restart requires evidence of a worker pool deadlock."
                )
            if (
                re.search(r"\bcard[- ]provider\b.{0,40}\b(?:unavailable|outage|503)\b", text)
                or _payments_release_regression_evidence(text)
            ):
                raise SafetyDeniedError(
                    "Payments restart is not supported for a card-provider outage or deployment-related regression."
                )
        else:
            raise SafetyDeniedError("No applicable restart runbook prerequisite exists.")
    if tool_name == "scale_service":
        raise SafetyDeniedError(
            "Production scaling is denied because no supplied production runbook documents scaling as a remediation."
        )


def staging_decision(environment: str | None) -> SafetyDecision:
    if environment == "staging":
        return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Staging change policy permitted.", ("staging",))
    if environment == "production":
        return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Production policy applies.", ("production",))
    return _deny(SafetyDecisionCode.STAGING, "Environment is unsupported.")
