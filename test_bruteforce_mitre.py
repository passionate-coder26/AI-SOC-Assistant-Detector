"""
Regression test suite for Windows Log Detector MITRE ATT&CK classification logic.
Tests password guessing (T1110.001) vs password spraying (T1110.003) vs generic brute force (T1110).
"""

import unittest
from windows_log_detector import WindowsLogThreatDetector, NormalizedEvent

class TestBruteForceMitreClassification(unittest.TestCase):
    def setUp(self):
        self.detector = WindowsLogThreatDetector()

    def test_single_account_failures_do_not_trigger_t1110_003(self):
        """Repeated failures against a single account (administrator) must NOT trigger T1110.003."""
        events = [
            NormalizedEvent(
                record_id=i,
                event_id="4625",
                user="administrator",
                ip_address="192.168.1.100",
                computer="DC01",
                message="An account failed to log on. Account Name: administrator"
            )
            for i in range(1, 6)
        ]

        report = self.detector.detect(events, "single_user_auth.log")
        techniques = [item["technique"] for item in report.get("mitre_matrix", [])]
        findings_techniques = [f["mitre"] for f in report.get("findings", [])]

        # Must have Password Guessing (T1110.001)
        self.assertTrue(
            any("T1110.001" in t for t in techniques),
            f"Expected T1110.001 in mitre_matrix, got: {techniques}"
        )

        # Must NOT have Password Spraying (T1110.003)
        self.assertFalse(
            any("T1110.003" in t for t in techniques),
            f"T1110.003 should NOT be in mitre_matrix for single account failures: {techniques}"
        )
        self.assertFalse(
            any("T1110.003" in f for f in findings_techniques),
            f"T1110.003 should NOT be in findings for single account failures: {findings_techniques}"
        )

        # Verify findings are classified as T1110.001 Password Guessing
        rule_ids = [f["rule_id"] for f in report["findings"]]
        self.assertIn("WIN-CORR-BRUTE-USER", rule_ids)
        self.assertIn("WIN-CORR-BRUTE-IP", rule_ids)
        self.assertNotIn("WIN-CORR-BRUTE-SPRAY", rule_ids)

    def test_single_account_with_lockout_substatus_does_not_trigger_t1110_003(self):
        """Single account lockout (0xc0000234) must NOT trigger T1110.003."""
        events = [
            NormalizedEvent(
                record_id=i,
                event_id="4625",
                status_code="0xc0000234",
                user="administrator",
                ip_address="192.168.1.100",
                computer="DC01",
                message="User account currently locked out."
            )
            for i in range(1, 6)
        ]

        report = self.detector.detect(events, "lockout.log")
        techniques = [item["technique"] for item in report.get("mitre_matrix", [])]

        self.assertFalse(
            any("T1110.003" in t for t in techniques),
            f"T1110.003 should NOT be triggered by account lockout on single account: {techniques}"
        )

        # Sub-status finding must use generic T1110 Brute Force
        substatus_findings = [f for f in report["findings"] if f["rule_id"] == "WIN-AUTH-0xc0000234"]
        self.assertTrue(len(substatus_findings) > 0)
        self.assertEqual(substatus_findings[0]["mitre"], "T1110 - Brute Force")

    def test_multiple_accounts_from_same_source_triggers_t1110_003(self):
        """Failures across multiple distinct accounts from the same source MUST trigger T1110.003."""
        target_accounts = ["user_alice", "user_bob", "user_charlie", "user_david", "user_eve"]
        events = [
            NormalizedEvent(
                record_id=i,
                event_id="4625",
                user=target_accounts[i - 1],
                ip_address="10.0.50.15",
                computer="DC01",
                message=f"Logon failure for account {target_accounts[i - 1]}"
            )
            for i in range(1, 6)
        ]

        report = self.detector.detect(events, "password_spray.log")
        techniques = [item["technique"] for item in report.get("mitre_matrix", [])]
        rule_ids = [f["rule_id"] for f in report["findings"]]

        # Must trigger T1110.003 Password Spraying
        self.assertTrue(
            any("T1110.003" in t for t in techniques),
            f"Expected T1110.003 for multi-account attack: {techniques}"
        )
        self.assertIn("WIN-CORR-BRUTE-SPRAY", rule_ids)

        spray_finding = [f for f in report["findings"] if f["rule_id"] == "WIN-CORR-BRUTE-SPRAY"][0]
        self.assertEqual(spray_finding["mitre"], "T1110.003 - Brute Force: Password Spraying")
        self.assertIn("5 accounts", spray_finding["evidence"])

        # No single account had 5 failures, so WIN-CORR-BRUTE-USER should not fire
        self.assertNotIn("WIN-CORR-BRUTE-USER", rule_ids)

    def test_insufficient_evidence_missing_account_uses_generic_classification(self):
        """Missing account information must use generic classification (T1110) without asserting T1110.003."""
        events = [
            NormalizedEvent(
                record_id=i,
                event_id="4625",
                user="",
                ip_address="192.168.1.200",
                computer="DC01",
                message="Anonymous or unspecified failed logon"
            )
            for i in range(1, 6)
        ]

        report = self.detector.detect(events, "unspecified_account.log")
        techniques = [item["technique"] for item in report.get("mitre_matrix", [])]
        rule_ids = [f["rule_id"] for f in report["findings"]]

        # Must NOT assert T1110.003
        self.assertFalse(
            any("T1110.003" in t for t in techniques),
            f"T1110.003 should NOT be emitted when account is unknown: {techniques}"
        )

        # Must maintain high-volume IP finding under generic T1110
        self.assertIn("WIN-CORR-BRUTE-IP", rule_ids)
        ip_finding = [f for f in report["findings"] if f["rule_id"] == "WIN-CORR-BRUTE-IP"][0]
        self.assertEqual(ip_finding["mitre"], "T1110 - Brute Force")

    def test_insufficient_evidence_missing_source_ip(self):
        """Missing IP address still triggers user guessing without asserting password spraying."""
        events = [
            NormalizedEvent(
                record_id=i,
                event_id="4625",
                user="finance_admin",
                ip_address="",
                computer="DC01",
                message="Failed logon with no source IP"
            )
            for i in range(1, 6)
        ]

        report = self.detector.detect(events, "missing_ip.log")
        techniques = [item["technique"] for item in report.get("mitre_matrix", [])]
        rule_ids = [f["rule_id"] for f in report["findings"]]

        self.assertFalse(any("T1110.003" in t for t in techniques))
        self.assertTrue(any("T1110.001" in t for t in techniques))
        self.assertIn("WIN-CORR-BRUTE-USER", rule_ids)
        self.assertNotIn("WIN-CORR-BRUTE-SPRAY", rule_ids)

    def test_severity_escalation(self):
        """Severity escalates to Critical at >= 20 attempts for both spraying and guessing."""
        # 20 attempts on single account
        single_events = [
            NormalizedEvent(
                record_id=i,
                event_id="4625",
                user="target_user",
                ip_address="10.0.0.1",
            )
            for i in range(1, 21)
        ]
        single_rep = self.detector.detect(single_events, "single_burst.log")
        user_finding = [f for f in single_rep["findings"] if f["rule_id"] == "WIN-CORR-BRUTE-USER"][0]
        ip_finding = [f for f in single_rep["findings"] if f["rule_id"] == "WIN-CORR-BRUTE-IP"][0]
        self.assertEqual(user_finding["severity"], "Critical")
        self.assertEqual(ip_finding["severity"], "Critical")

        # 20 attempts across multiple accounts
        spray_events = [
            NormalizedEvent(
                record_id=i,
                event_id="4625",
                user=f"user_{i}",
                ip_address="10.0.0.2",
            )
            for i in range(1, 21)
        ]
        spray_rep = self.detector.detect(spray_events, "spray_burst.log")
        spray_finding = [f for f in spray_rep["findings"] if f["rule_id"] == "WIN-CORR-BRUTE-SPRAY"][0]
        self.assertEqual(spray_finding["severity"], "Critical")

if __name__ == "__main__":
    unittest.main()
