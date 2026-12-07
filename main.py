"""Sub-5-Minute Kill-Chain Correlator & SOAR Kill-Switch Engine (FastAPI).

Receives telemetry events in real time, evaluates the rolling 300-second
multi-tactic MITRE ATT&CK correlation window, triggers reversible containment
playbooks automatically when velocity exceeds human thresholds, and appends
structured NDJSON alerts to /var/log/soar_killswitch/alerts.json for Wazuh.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

# Ensure shared /app/core package is importable
ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.correlation import KillChainCorrelator, TelemetryEvent  # noqa: E402
from core.playbooks import (  # noqa: E402
    ContainmentPlaybookEngine,
    HttpTargetEnforcementAdapter,
)
from core.telemetry import AlertLogger, build_wazuh_alert  # noqa: E402


def _parse_bool(val: str, default: bool = False) -> bool:
    if not val:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _parse_csv(val: str) -> List[str]:
    return [item.strip() for item in val.split(",") if item.strip()]


POLICY_PATH = Path(os.environ.get("SOAR_POLICY_PATH", "/app/config/policy.json"))
policy_data: Dict[str, Any] = {}
if POLICY_PATH.is_file():
    try:
        policy_data = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        policy_data = {}

corr_cfg = policy_data.get("correlation", {})
safe_cfg = policy_data.get("safety", {})

WINDOW_SECONDS = float(os.environ.get("SOAR_WINDOW_SECONDS", corr_cfg.get("window_seconds", 300)))
MIN_TACTICS = int(os.environ.get("SOAR_MIN_TACTICS", corr_cfg.get("min_distinct_tactics", 3)))
VELOCITY_THRESHOLD = float(
    os.environ.get("SOAR_HUMAN_VELOCITY_THRESHOLD", corr_cfg.get("human_velocity_threshold_tpm", 0.60))
)
DRY_RUN = _parse_bool(os.environ.get("SOAR_DRY_RUN", ""), bool(safe_cfg.get("dry_run", False)))
ADMIN_CIDRS = (
    _parse_csv(os.environ["SOAR_ADMIN_CIDRS"])
    if os.environ.get("SOAR_ADMIN_CIDRS")
    else list(safe_cfg.get("admin_cidrs", ["10.99.0.0/24", "172.30.0.2/32"]))
)
PROTECTED_ACCOUNTS = (
    _parse_csv(os.environ["SOAR_PROTECTED_ACCOUNTS"])
    if os.environ.get("SOAR_PROTECTED_ACCOUNTS")
    else list(safe_cfg.get("protected_accounts", ["svc-healthcheck", "wazuh-agent", "soar-admin"]))
)
TARGET_APP_URL = os.environ.get("TARGET_APP_URL", "http://target_app:8080")
SOAR_CONTROL_KEY = os.environ.get("SOAR_CONTROL_KEY", "change-me-soar-control-key-2026")
ENABLE_IPTABLES = _parse_bool(os.environ.get("ENABLE_IPTABLES", "false"))

alert_logger = AlertLogger(os.environ.get("SOAR_ALERT_LOG", "/var/log/soar_killswitch/alerts.json"))
correlator = KillChainCorrelator(
    window_seconds=WINDOW_SECONDS,
    min_distinct_tactics=MIN_TACTICS,
    human_velocity_threshold=VELOCITY_THRESHOLD,
    admin_cidrs=ADMIN_CIDRS,
    protected_accounts=PROTECTED_ACCOUNTS,
    dry_run=DRY_RUN,
)
adapter = HttpTargetEnforcementAdapter(
    target_base_url=TARGET_APP_URL,
    admin_api_key=SOAR_CONTROL_KEY,
    enable_iptables=ENABLE_IPTABLES,
)
playbook_engine = ContainmentPlaybookEngine(adapter)

app = FastAPI(
    title="Autonomous Sub-5-Minute Containment & SOAR Kill-Switch Engine",
    version="1.0.0",
)


class TelemetryIn(BaseModel):
    src_ip: str
    event_type: str
    endpoint: str = ""
    mitre_tactic_id: str = ""
    mitre_technique_id: str = ""
    user_account: Optional[str] = None
    token_id: Optional[str] = None
    severity: str = "LOW"
    details: str = ""
    timestamp: Optional[float] = None
    exfiltration_blocked: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)


class RollbackRequest(BaseModel):
    operator: str = "soc-analyst"
    reason: str = "Manual rollback via Automated IR Command Center"
    clear_window: bool = True


class PolicyUpdate(BaseModel):
    dry_run: Optional[bool] = None
    window_seconds: Optional[float] = None
    min_distinct_tactics: Optional[int] = None
    human_velocity_threshold: Optional[float] = None
    admin_cidrs: Optional[List[str]] = None
    protected_accounts: Optional[List[str]] = None


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "soar_killswitch_engine",
        "alert_log": str(alert_logger.log_path),
        "dry_run": correlator.dry_run,
    }


@app.post("/api/v1/telemetry")
def ingest_telemetry(item: TelemetryIn) -> Dict[str, Any]:
    ev = TelemetryEvent(
        src_ip=item.src_ip,
        event_type=item.event_type,
        endpoint=item.endpoint,
        mitre_tactic_id=item.mitre_tactic_id,
        mitre_technique_id=item.mitre_technique_id,
        user_account=item.user_account,
        token_id=item.token_id,
        severity=item.severity,
        details=item.details,
        timestamp=item.timestamp if item.timestamp is not None else time.time(),
        metadata=item.metadata,
    )
    decision = correlator.ingest(ev)

    # Emit primary telemetry/detection alert to /var/log/soar_killswitch/alerts.json
    base_alert = build_wazuh_alert(
        event_type=ev.event_type,
        severity="CRITICAL" if item.exfiltration_blocked else ev.severity,
        src_ip=ev.src_ip,
        details=ev.details or decision.trigger_reason,
        incident_id=decision.incident_id,
        user_account=ev.user_account,
        token_id=ev.token_id,
        endpoint=ev.endpoint,
        mitre_tactic_id=ev.mitre_tactic_id,
        mitre_tactic_name=ev.mitre_tactic_name,
        mitre_technique_id=ev.mitre_technique_id,
        tactics_seen=decision.tactics_seen,
        distinct_tactic_count=decision.distinct_tactic_count,
        window_seconds=int(decision.window_seconds),
        elapsed_seconds=decision.elapsed_seconds,
        velocity_tactics_per_min=decision.velocity_tactics_per_min,
        weighted_velocity=decision.weighted_velocity,
        sla_margin_seconds=decision.sla_margin_seconds,
        containment_status="ALREADY_CONTAINED" if decision.already_contained else "OBSERVED",
        dry_run=decision.dry_run,
        allowlisted=decision.allowlisted,
        exfiltration_blocked=item.exfiltration_blocked,
        ts=ev.timestamp,
    )
    alert_logger.emit(base_alert)

    # Emit explicit allowlist suppression audit event when threshold was hit on admin CIDR
    if decision.allowlisted and decision.distinct_tactic_count >= correlator.min_distinct_tactics:
        alert_logger.emit(
            build_wazuh_alert(
                event_type="ALLOWLIST_SUPPRESSED_CONTAINMENT",
                severity="MEDIUM",
                src_ip=ev.src_ip,
                details=decision.trigger_reason,
                user_account=ev.user_account,
                token_id=ev.token_id,
                tactics_seen=decision.tactics_seen,
                distinct_tactic_count=decision.distinct_tactic_count,
                elapsed_seconds=decision.elapsed_seconds,
                velocity_tactics_per_min=decision.velocity_tactics_per_min,
                weighted_velocity=decision.weighted_velocity,
                containment_action="SUPPRESSED",
                containment_status="ALLOWLISTED",
                allowlisted=True,
                dry_run=decision.dry_run,
            )
        )

    snapshot_dict = None
    if decision.should_contain and decision.incident_id:
        snap = playbook_engine.execute_kill_switch(
            incident_id=decision.incident_id,
            cluster_id=decision.cluster_id,
            ips=decision.linked_ips,
            tokens=decision.linked_tokens,
            accounts=decision.linked_accounts,
            tactics_seen=decision.tactics_seen,
            velocity_tactics_per_min=decision.velocity_tactics_per_min,
            elapsed_seconds=decision.elapsed_seconds,
            trigger_reason=decision.trigger_reason,
            dry_run=decision.dry_run,
            protected_accounts=list(correlator.protected_accounts),
        )
        snapshot_dict = snap.to_dict()
        total_e2e_ms = round(decision.correlation_latency_ms + snap.total_latency_ms, 3)

        alert_logger.emit(
            build_wazuh_alert(
                event_type="SOAR_KILLSWITCH_DRYRUN" if snap.dry_run else "SOAR_KILLSWITCH_TRIGGERED",
                severity="HIGH" if snap.dry_run else "CRITICAL",
                src_ip=ev.src_ip,
                details=(
                    f"{decision.trigger_reason}. Executed {len(snap.actions)} surgical playbook "
                    f"actions in {snap.total_latency_ms:.2f} ms (snapshot {snap.snapshot_id})."
                ),
                incident_id=snap.incident_id,
                user_account=",".join(snap.accounts) if snap.accounts else "anonymous",
                token_id=",".join(snap.tokens) if snap.tokens else "none",
                endpoint=ev.endpoint,
                mitre_tactic_id=ev.mitre_tactic_id,
                mitre_tactic_name=ev.mitre_tactic_name,
                mitre_technique_id=ev.mitre_technique_id,
                tactics_seen=snap.tactics_seen,
                distinct_tactic_count=len(snap.tactics_seen),
                window_seconds=int(decision.window_seconds),
                elapsed_seconds=decision.elapsed_seconds,
                velocity_tactics_per_min=decision.velocity_tactics_per_min,
                weighted_velocity=decision.weighted_velocity,
                sla_margin_seconds=decision.sla_margin_seconds,
                containment_action="REVOKE_TOKEN+ISOLATE_IP+LOCK_ACCOUNT",
                containment_status=snap.status,
                dry_run=snap.dry_run,
                execution_latency_ms=total_e2e_ms,
                extra={"snapshot_id": snap.snapshot_id, "actions": [a.playbook_id for a in snap.actions]},
            )
        )

    return {
        "decision": {
            "cluster_id": decision.cluster_id,
            "should_contain": decision.should_contain,
            "already_contained": decision.already_contained,
            "allowlisted": decision.allowlisted,
            "dry_run": decision.dry_run,
            "incident_id": decision.incident_id,
            "trigger_reason": decision.trigger_reason,
            "tactics_seen": decision.tactics_seen,
            "distinct_tactic_count": decision.distinct_tactic_count,
            "elapsed_seconds": decision.elapsed_seconds,
            "velocity_tactics_per_min": decision.velocity_tactics_per_min,
            "weighted_velocity": decision.weighted_velocity,
            "sla_margin_seconds": decision.sla_margin_seconds,
            "correlation_latency_ms": decision.correlation_latency_ms,
        },
        "containment_snapshot": snapshot_dict,
    }


@app.post("/api/v1/containment/{incident_id}/rollback")
def rollback_containment(incident_id: str, req: RollbackRequest) -> Dict[str, Any]:
    snap = playbook_engine.rollback_incident(
        incident_id, operator=req.operator, reason=req.reason
    )
    if snap is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    correlator.mark_rolled_back(incident_id, clear_events=req.clear_window)

    alert_logger.emit(
        build_wazuh_alert(
            event_type="CONTAINMENT_ROLLED_BACK",
            severity="MEDIUM",
            src_ip=snap.ips[0] if snap.ips else "0.0.0.0",
            details=f"Containment rolled back for {incident_id} by {req.operator}: {req.reason}",
            incident_id=incident_id,
            user_account=",".join(snap.accounts) if snap.accounts else "anonymous",
            token_id=",".join(snap.tokens) if snap.tokens else "none",
            tactics_seen=snap.tactics_seen,
            distinct_tactic_count=len(snap.tactics_seen),
            containment_action="ROLLBACK_ALL",
            containment_status="ROLLED_BACK",
            execution_latency_ms=snap.rollback_latency_ms or 0.0,
            operator=req.operator,
        )
    )
    return {"ok": True, "snapshot": snap.to_dict()}


@app.get("/api/v1/status")
def engine_status() -> Dict[str, Any]:
    return {
        "stats": correlator.stats(),
        "clusters": correlator.get_active_clusters(),
        "snapshots": playbook_engine.list_snapshots(),
        "alert_log": str(alert_logger.log_path),
    }


@app.get("/api/v1/alerts")
def get_alerts(limit: int = 150) -> Dict[str, Any]:
    return {"alerts": alert_logger.read_recent(limit=min(max(limit, 1), 1000))}


@app.patch("/api/v1/policy")
def update_policy(patch: PolicyUpdate) -> Dict[str, Any]:
    if patch.dry_run is not None:
        correlator.dry_run = patch.dry_run
    if patch.window_seconds is not None and patch.window_seconds >= 30:
        correlator.window_seconds = patch.window_seconds
    if patch.min_distinct_tactics is not None and 1 <= patch.min_distinct_tactics <= 5:
        correlator.min_distinct_tactics = patch.min_distinct_tactics
    if patch.human_velocity_threshold is not None and patch.human_velocity_threshold >= 0.0:
        correlator.human_velocity_threshold = patch.human_velocity_threshold
    if patch.admin_cidrs is not None:
        correlator.set_admin_cidrs(patch.admin_cidrs)
    if patch.protected_accounts is not None:
        correlator.protected_accounts = set(patch.protected_accounts)
    return {"ok": True, "stats": correlator.stats()}


@app.post("/api/v1/reset")
def reset_lab() -> Dict[str, Any]:
    correlator.reset()
    playbook_engine.reset()
    alert_logger.clear()
    adapter._post("/internal/soar/reset", {})
    return {"ok": True, "message": "SOAR engine, snapshots, alerts, and target enforcement reset."}
