"""Policy-driven severity classification from verified last-five-minute metrics."""

from __future__ import annotations

import math
import re
from typing import Any


def severity_thresholds(policy: str) -> tuple[float, float, float] | None:
    sev1 = re.search(
        r"\|\s*Sev\s+1\s*\|\s*Error rate\s+([0-9]+(?:\.[0-9]+)?)%\s+or more\s+on a tier\s+1 service",
        policy,
        re.IGNORECASE,
    )
    sev2 = re.search(
        r"\|\s*Sev\s+2\s*\|\s*Not Sev 1, and on any production service:\s*"
        r"error rate\s+([0-9]+(?:\.[0-9]+)?)%\s+or more,\s+or p95 latency at least\s+"
        r"([0-9]+(?:\.[0-9]+)?) times",
        policy,
        re.IGNORECASE,
    )
    if sev1 is None or sev2 is None:
        return None
    return float(sev1.group(1)), float(sev2.group(1)), float(sev2.group(2))


def classify_policy_severity(
    policy: str,
    service: Any,
    latency: Any,
    errors: Any,
) -> str | None:
    thresholds = severity_thresholds(policy)
    if thresholds is None or not isinstance(service, dict):
        return None
    service_name = service.get("service")
    environment = service.get("environment")
    tier = service.get("tier")
    slo_p95 = service.get("slo_p95_ms")
    if (
        not isinstance(service_name, str)
        or not service_name
        or environment != "production"
        or type(tier) is not int
        or isinstance(slo_p95, bool)
        or not isinstance(slo_p95, (int, float))
        or not math.isfinite(float(slo_p95))
        or slo_p95 <= 0
    ):
        return None

    def average_last_five(record: Any, metric: str) -> float | None:
        if (
            not isinstance(record, dict)
            or record.get("service") != service_name
            or record.get("environment") != "production"
            or record.get("metric") != metric
        ):
            return None
        summary = record.get("summary")
        value = summary.get("avg_last_5_minutes") if isinstance(summary, dict) else None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        numeric = float(value)
        return numeric if math.isfinite(numeric) and numeric >= 0 else None

    latency_average = average_last_five(latency, "latency_p95_ms")
    error_average = average_last_five(errors, "error_rate_pct")
    if latency_average is None or error_average is None:
        return None
    sev1_error, sev2_error, sev2_latency_multiplier = thresholds
    if tier == 1 and error_average >= sev1_error:
        return "Sev 1"
    if error_average >= sev2_error or latency_average >= float(slo_p95) * sev2_latency_multiplier:
        return "Sev 2"
    return "Sev 3"
