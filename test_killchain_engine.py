"""Automated verification suite for the Autonomous Sub-5-Minute Containment Engine.

Uses Python standard library `unittest` only (zero external test dependencies).
Run via:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.correlation import KillChainCorrelator, TelemetryEvent  # noqa: E402
from core.playbooks import (  # noqa: E402
    ContainmentPlaybookEngine,
    InMemoryEnforcementAdapter,
)
from core.telemetry import AlertLogger, build_wazuh_alert  # noqa: E402
from portable.run_standalone import PortableLabRuntime  # noqa: E402


class TestKillChainCorrelator(unittest.TestCase):
    def test_velocity_math_and_three_tactic_trigger(self) -> None:
        c = KillChainCorrelator(window_seconds=300, min_distinct_tactics=3, human_velocity_threshold=0.60)
        t0 = 1_700_000_000.0

        d1 = c.ingest(TelemetryEvent(src_ip="172.30.0.55", event_type="SCAN", mitre_tactic_id="TA0007", timestamp=t0))
        self.assertFalse(d1.should_contain)
        self.assertEqual(d1.distinct_tactic_count, 1)

        d2 = c.ingest(
            TelemetryEvent(
                src_ip="172.30.0.55",
                event_type="SQLI",
                mitre_tactic_id="TA0006",
                user_account="svc-backup-api",
                token_id="tok_svc_backup_4d3e2f1a",
                timestamp=t0 + 25.0,
            )
        )
        self.assertFalse(d2.should_contain)
        self.assertEqual(d2.distinct_tactic_count, 2)

        # Lateral pivot from rotated IP using the stolen token at T+45s -> 3 tactics / 0.75 min = 4.00 tpm
        d3 = c.ingest(
            TelemetryEvent(
                src_ip="172.30.0.56",
                event_type="PIVOT",
                mitre_tactic_id="TA0008",
                user_account="svc-backup-api",
                token_id="tok_svc_backup_4d3e2f1a",
                timestamp=t0 + 45.0,
            )
        )
        self.assertTrue(d3.should_contain)
        self.assertEqual(d3.distinct_tactic_count, 3)
        self.assertAlmostEqual(d3.elapsed_seconds, 45.0, places=2)
        self.assertAlmostEqual(d3.velocity_tactics_per_min, 4.0, places=2)
        # Weighted score = 1.0 + 1.5 + 2.0 = 4.5 -> 4.5 / 0.75 min = 6.00
        self.assertAlmostEqual(d3.weighted_velocity, 6.0, places=2)
        self.assertIn("172.30.0.55", d3.linked_ips)
        self.assertIn("172.30.0.56", d3.linked_ips)
        self.assertAlmostEqual(d3.sla_margin_seconds, 255.0, places=2)

    def test_sliding_window_eviction_prevents_slow_false_positive(self) -> None:
        c = KillChainCorrelator(window_seconds=300, min_distinct_tactics=3, human_velocity_threshold=0.60)
        t0 = 1_700_000_000.0
        c.ingest(TelemetryEvent(src_ip="10.0.0.9", event_type="SCAN", mitre_tactic_id="TA0007", timestamp=t0))
        c.ingest(TelemetryEvent(src_ip="10.0.0.9", event_type="SQLI", mitre_tactic_id="TA0006", timestamp=t0 + 200.0))
        # Third tactic arrives at T+320s -> T+0s Discovery event has expired outside the 300s window
        d3 = c.ingest(TelemetryEvent(src_ip="10.0.0.9", event_type="PIVOT", mitre_tactic_id="TA0008", timestamp=t0 + 320.0))
        self.assertFalse(d3.should_contain)
        self.assertEqual(d3.distinct_tactic_count, 2)
        self.assertEqual(d3.tactics_seen, ["TA0006", "TA0008"])

    def test_safety_allowlist_blocks_self_lockout(self) -> None:
        c = KillChainCorrelator(admin_cidrs=["10.99.0.0/24"], protected_accounts=["svc-healthcheck"])
        t0 = 1_700_000_000.0
        for idx, tid in enumerate(["TA0007", "TA0006", "TA0008"]):
            dec = c.ingest(TelemetryEvent(src_ip="10.99.0.15", event_type=f"E{idx}", mitre_tactic_id=tid, timestamp=t0 + idx * 5))
        self.assertTrue(dec.allowlisted)
        self.assertFalse(dec.should_contain)
        self.assertIn("SUPPRESSED", dec.trigger_reason)

        # Protected account check from non-admin IP
        for idx, tid in enumerate(["TA0007", "TA0006", "TA0008"]):
            dec2 = c.ingest(
                TelemetryEvent(
                    src_ip="172.30.0.99",
                    user_account="svc-healthcheck",
                    event_type=f"P{idx}",
                    mitre_tactic_id=tid,
                    timestamp=t0 + idx * 5,
                )
            )
        self.assertTrue(dec2.allowlisted)
        self.assertFalse(dec2.should_contain)

    def test_dry_run_mode_does_not_mutate_enforcement(self) -> None:
        adapter = InMemoryEnforcementAdapter()
        pb = ContainmentPlaybookEngine(adapter)
        snap = pb.execute_kill_switch(
            incident_id="INC-DRY-1",
            cluster_id="CLU-1",
            ips=["172.30.0.55"],
            tokens=["tok_1"],
            accounts=["svc-backup-api"],
            tactics_seen=["TA0007", "TA0006", "TA0008"],
            velocity_tactics_per_min=4.0,
            elapsed_seconds=45.0,
            trigger_reason="test dry run",
            dry_run=True,
        )
        self.assertEqual(snap.status, "DRY_RUN_SIMULATED")
        self.assertIsNone(adapter.is_blocked(ip="172.30.0.55", token="tok_1", account="svc-backup-api"))

    def test_reversible_containment_and_rollback(self) -> None:
        adapter = InMemoryEnforcementAdapter()
        pb = ContainmentPlaybookEngine(adapter)
        snap = pb.execute_kill_switch(
            incident_id="INC-LIVE-1",
            cluster_id="CLU-1",
            ips=["172.30.0.55", "172.30.0.56"],
            tokens=["tok_svc_backup_4d3e2f1a"],
            accounts=["svc-backup-api"],
            tactics_seen=["TA0007", "TA0006", "TA0008"],
            velocity_tactics_per_min=4.0,
            elapsed_seconds=45.0,
            trigger_reason="test live",
            dry_run=False,
        )
        self.assertEqual(snap.status, "ACTIVE")
        self.assertGreaterEqual(snap.total_latency_ms, 0.0)
        self.assertIsNotNone(adapter.is_blocked(ip="172.30.0.55"))
        self.assertIsNotNone(adapter.is_blocked(token="tok_svc_backup_4d3e2f1a"))
        self.assertIsNotNone(adapter.is_blocked(account="svc-backup-api"))

        rb = pb.rollback_incident("INC-LIVE-1", operator="unit-test", reason="restore")
        self.assertIsNotNone(rb)
        self.assertEqual(rb.status, "ROLLED_BACK")
        self.assertIsNone(adapter.is_blocked(ip="172.30.0.55", token="tok_svc_backup_4d3e2f1a", account="svc-backup-api"))

    def test_ndjson_alert_logger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "alerts.json"
            logger = AlertLogger(str(log_file))
            logger.emit(
                build_wazuh_alert(
                    event_type="SOAR_KILLSWITCH_TRIGGERED",
                    severity="CRITICAL",
                    src_ip="172.30.0.55",
                    details="Contained",
                    incident_id="INC-001",
                    tactics_seen=["TA0007", "TA0006", "TA0008"],
                    distinct_tactic_count=3,
                    velocity_tactics_per_min=4.0,
                    execution_latency_ms=1.25,
                )
            )
            lines = log_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            obj = json.loads(lines[0])
            self.assertEqual(obj["program"], "soar_killswitch")
            self.assertEqual(obj["mitre"]["distinct_tactic_count"], 3)

    def test_end_to_end_portable_runtime_blocks_exfiltration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = PortableLabRuntime(Path(td))
            state = rt.launch_attack(duration_sec=0.4, blocking=True)
            self.assertTrue(state["simulator"]["exfiltration_prevented"])
            self.assertEqual(state["metrics"]["records_exposed"], 0)
            self.assertEqual(state["metrics"]["exfil_blocked"], 1)
            self.assertEqual(len(state["snapshots"]), 1)
            inc_id = state["snapshots"][0]["incident_id"]
            rb = rt.rollback(inc_id, operator="unittest")
            self.assertTrue(rb["ok"])

    def test_wazuh_xml_files_are_well_formed(self) -> None:
        rules_xml = (ROOT_DIR / "wazuh" / "rules" / "local_rules.xml").read_text(encoding="utf-8")
        ET.fromstring(rules_xml)
        mgr_xml = (ROOT_DIR / "wazuh" / "config" / "wazuh_manager.conf").read_text(encoding="utf-8")
        ET.fromstring(mgr_xml)
        dec_xml = (ROOT_DIR / "wazuh" / "decoders" / "local_decoder.xml").read_text(encoding="utf-8")
        # Wazuh decoder files may contain multiple top-level <decoder> tags
        ET.fromstring(f"<decoders>{dec_xml}</decoders>")


if __name__ == "__main__":
    unittest.main()
