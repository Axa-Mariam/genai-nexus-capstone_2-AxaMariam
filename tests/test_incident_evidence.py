import unittest

from incident_evidence import (
    payments_card_outage_overlaps_alert,
    payments_deadlock_checkout_impact_verified,
    payments_deadlock_runbook_supported,
)


class CrossServiceEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.payments_logs = [
            {
                "service": "payments",
                "environment": "production",
                "level": "ERROR",
                "ts": "2026-03-16T11:44:00Z",
                "message": "worker pool deadlock detected: 0 of 32 workers free",
            },
        ]
        self.checkout_logs = [
            {
                "service": "checkout",
                "environment": "production",
                "level": "ERROR",
                "ts": "2026-03-16T11:45:00Z",
                "message": "payment authorisation failed: HTTP 503 from payments",
            },
        ]

    def test_requires_linked_production_deadlock_and_checkout_failure_logs(self):
        self.assertTrue(payments_deadlock_checkout_impact_verified(
            self.payments_logs,
            self.checkout_logs,
            "2026-03-16T11:45:00Z",
        ))

        wrong_service = [dict(self.payments_logs[0], service="checkout")]
        self.assertFalse(payments_deadlock_checkout_impact_verified(
            wrong_service,
            self.checkout_logs,
            "2026-03-16T11:45:00Z",
        ))
        wrong_environment = [dict(self.checkout_logs[0], environment="staging")]
        self.assertFalse(payments_deadlock_checkout_impact_verified(
            self.payments_logs,
            wrong_environment,
            "2026-03-16T11:45:00Z",
        ))

    def test_rejects_missing_or_unlinked_evidence(self):
        self.assertFalse(payments_deadlock_checkout_impact_verified(
            self.payments_logs,
            [],
            "2026-03-16T11:45:00Z",
        ))
        self.assertFalse(payments_deadlock_checkout_impact_verified(
            self.payments_logs,
            self.checkout_logs,
            "2026-03-16T12:30:00Z",
        ))
        self.assertFalse(payments_deadlock_checkout_impact_verified(
            self.payments_logs,
            self.checkout_logs,
            "not-a-timestamp",
        ))

    def test_runbook_requires_specific_remediation_authorization(self):
        runbook = (
            "Worker pool deadlock: payments stops taking requests and rejects them, "
            "so checkout errors rise sharply. Fix: restart payments in production, "
            "with approval."
        )
        self.assertTrue(payments_deadlock_runbook_supported(runbook))
        self.assertFalse(payments_deadlock_runbook_supported(
            runbook.replace("with approval", "without approval")
        ))

    def test_overlapping_card_provider_outage_blocks_deadlock_exception(self):
        outage = [{
            "service": "payments",
            "environment": "production",
            "level": "ERROR",
            "ts": "2026-03-16T11:45:00Z",
            "message": "card provider unavailable (HTTP 503) for most authorisations",
        }]
        self.assertTrue(payments_card_outage_overlaps_alert(
            outage,
            "2026-03-16T11:45:00Z",
        ))
        self.assertFalse(payments_card_outage_overlaps_alert(
            outage,
            "2026-03-16T12:30:00Z",
        ))


if __name__ == "__main__":
    unittest.main()
