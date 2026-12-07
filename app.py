"""Streamlit Automated IR Command Center (Port 8501).

Visualizes:
  - Live sub-5-minute (300s) kill-chain progression timers per identity cluster
  - Kill-Chain Velocity (tactics/min) vs human threshold
  - Containment execution latency in milliseconds (PB-01, PB-02, PB-03)
  - One-click "Rollback Containment" button per active incident
  - Safety policy controls (Dry-Run toggle, admin CIDR allowlist, thresholds)
  - Attack campaign launcher (90s full run, 12s rapid demo, admin allowlist test)
  - Live Wazuh-bound NDJSON telemetry feed (/var/log/soar_killswitch/alerts.json)
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List

import pandas as pd
import requests
import streamlit as st

SOAR_ENGINE_URL = os.environ.get("SOAR_ENGINE_URL", "http://soar_engine:8000").rstrip("/")
TARGET_APP_URL = os.environ.get("TARGET_APP_URL", "http://target_app:8080").rstrip("/")
ATTACKER_SIM_URL = os.environ.get("ATTACKER_SIM_URL", "http://attacker_sim:8090").rstrip("/")

TACTIC_ORDER = [
    ("TA0007", "Discovery"),
    ("TA0006", "Credential Access"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0010", "Exfiltration"),
]

st.set_page_config(
    page_title="SOAR Kill-Switch — Automated IR Command Center",
    page_icon="🛡️",
    layout="wide",
)

st.markdown(
    """
    <style>
      .stApp { background-color: #0b1120; color: #e2e8f0; }
      div[data-testid="stMetric"] {
        background: #111c33;
        border: 1px solid #1e3a5f;
        border-radius: 10px;
        padding: 12px 16px;
      }
      .tactic-pill {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 16px;
        font-size: 0.82rem;
        font-weight: 600;
        margin-right: 6px;
      }
      .pill-hit { background: #dc2626; color: #ffffff; }
      .pill-safe { background: #1e293b; color: #94a3b8; border: 1px solid #334155; }
      .pill-contained { background: #0f766e; color: #ffffff; }
    </style>
    """,
    unsafe_allow_html=True,
)


def api_get(url: str, default: Any = None) -> Any:
    try:
        r = requests.get(url, timeout=2.5)
        r.raise_for_status()
        return r.json()
    except Exception:
        return default


def api_post(url: str, payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    try:
        r = requests.post(url, json=payload or {}, timeout=3.0)
        return r.json()
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def api_patch(url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    try:
        r = requests.patch(url, json=payload, timeout=3.0)
        return r.json()
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


status_data = api_get(f"{SOAR_ENGINE_URL}/api/v1/status", {})
target_state = api_get(f"{TARGET_APP_URL}/internal/soar/state", {})
sim_state = api_get(f"{ATTACKER_SIM_URL}/status", {})
alerts_data = api_get(f"{SOAR_ENGINE_URL}/api/v1/alerts?limit=150", {"alerts": []})

stats = status_data.get("stats", {})
clusters: List[Dict[str, Any]] = status_data.get("clusters", [])
snapshots: List[Dict[str, Any]] = status_data.get("snapshots", [])
alerts: List[Dict[str, Any]] = alerts_data.get("alerts", [])
t_metrics = target_state.get("metrics", {})

# Sidebar — Simulation & Safety Controls
with st.sidebar:
    st.title("Kill-Switch Controls")
    auto_refresh = st.toggle("Auto-Refresh (2s)", value=True)

    st.subheader("Launch Intrusion Campaign")
    c_a, c_b = st.columns(2)
    if c_a.button("90s Attack", use_container_width=True, type="primary"):
        res = api_post(f"{ATTACKER_SIM_URL}/launch", {"duration_sec": 90, "use_ip_pivot": True})
        st.toast(res.get("message", str(res)))
    if c_b.button("12s Fast Demo", use_container_width=True):
        res = api_post(f"{ATTACKER_SIM_URL}/launch", {"duration_sec": 12, "use_ip_pivot": True})
        st.toast(res.get("message", str(res)))

    if st.button("Test Admin Allowlist (10.99.0.15)", use_container_width=True):
        res = api_post(
            f"{ATTACKER_SIM_URL}/launch",
            {"duration_sec": 12, "admin_allowlist_test": True},
        )
        st.toast(res.get("message", str(res)))

    st.divider()
    st.subheader("Policy & Safety Guardrails")
    cur_dry = bool(stats.get("dry_run", False))
    new_dry = st.toggle("Dry-Run Mode (Log Only)", value=cur_dry)
    new_win = st.number_input(
        "Sliding Window (seconds)", min_value=60, max_value=900, value=int(stats.get("window_seconds", 300)), step=30
    )
    new_min_tac = st.slider(
        "Distinct MITRE Tactics Trigger", min_value=2, max_value=5, value=int(stats.get("min_distinct_tactics", 3))
    )
    new_vel = st.number_input(
        "Velocity Threshold (tactics/min)",
        min_value=0.1,
        max_value=20.0,
        value=float(stats.get("human_velocity_threshold", 0.60)),
        step=0.1,
    )
    if st.button("Apply Policy", use_container_width=True):
        api_patch(
            f"{SOAR_ENGINE_URL}/api/v1/policy",
            {
                "dry_run": new_dry,
                "window_seconds": new_win,
                "min_distinct_tactics": new_min_tac,
                "human_velocity_threshold": new_vel,
            },
        )
        st.success("Policy updated.")

    st.caption(f"Allowlisted CIDRs: `{', '.join(stats.get('admin_cidrs', []))}`")
    st.caption(f"Protected Accounts: `{', '.join(stats.get('protected_accounts', []))}`")

    st.divider()
    if st.button("Reset Lab State", use_container_width=True):
        api_post(f"{SOAR_ENGINE_URL}/api/v1/reset")
        st.toast("Lab telemetry and enforcement reset.")

# Header
mode_badge = "DRY-RUN (SIMULATED)" if stats.get("dry_run") else "AUTONOMOUS ACTIVE"
st.title("Autonomous Sub-5-Minute Containment & SOAR Kill-Switch")
st.caption(f"Mode: **{mode_badge}** | Correlation Window: **{int(stats.get('window_seconds', 300))}s** | Alert Sink: `{status_data.get('alert_log', '/var/log/soar_killswitch/alerts.json')}`")

# Top KPI Row
active_snaps = [s for s in snapshots if s.get("status") == "ACTIVE"]
latencies = [s["total_latency_ms"] for s in snapshots if s.get("total_latency_ms") is not None]
avg_latency_ms = sum(latencies) / len(latencies) if latencies else 0.0

k1, k2, k3, k4, k5 = st.columns(5)
k1.metric("Telemetry Events", int(stats.get("total_events_ingested", 0)))
k2.metric("Active Containments", len(active_snaps))
k3.metric("Avg Containment Speed", f"{avg_latency_ms:.2f} ms")
k4.metric("Exfiltration Blocked", int(t_metrics.get("exfil_blocked", 0)))
k5.metric("Records Exposed", int(t_metrics.get("records_exposed", 0)))

# Live Kill-Chain Progression Timers
st.subheader("Live Kill-Chain Progression & 300-Second Sliding Window")
if not clusters:
    st.info("No active identity clusters observed yet. Click **90s Attack** or **12s Fast Demo** in the sidebar.")
else:
    for clu in clusters:
        seen = set(clu.get("tactics_seen", []))
        pills_html = ""
        for tid, tname in TACTIC_ORDER:
            cls = "pill-hit" if tid in seen else "pill-safe"
            pills_html += f'<span class="tactic-pill {cls}">{tid} · {tname}</span>'
        if clu.get("contained"):
            pills_html += '<span class="tactic-pill pill-contained">CONTAINED</span>'

        col_l, col_r = st.columns([3, 1])
        with col_l:
            st.markdown(
                f"**{clu['cluster_id']}** | IPs: `{', '.join(clu['ips'])}` | "
                f"Accounts: `{', '.join(clu['accounts']) or 'anonymous'}` | "
                f"Tokens: `{', '.join(clu['tokens']) or 'none'}`"
            )
            st.markdown(pills_html, unsafe_allow_html=True)
            progress_ratio = min(1.0, clu.get("elapsed_seconds", 0.0) / float(stats.get("window_seconds", 300)))
            st.progress(
                progress_ratio,
                text=(
                    f"Elapsed: {clu.get('elapsed_seconds', 0):.1f}s / {int(stats.get('window_seconds', 300))}s | "
                    f"Window TTL: {clu.get('window_remaining_seconds', 0):.1f}s | "
                    f"SLA Margin: {clu.get('sla_margin_seconds', 300):.1f}s"
                ),
            )
        with col_r:
            st.metric(
                "Velocity (tactics/min)",
                f"{clu.get('velocity_tactics_per_min', 0):.2f}",
                delta=f"Weighted: {clu.get('weighted_velocity', 0):.2f}",
            )

# Containment Snapshots & One-Click Rollback
st.subheader("Surgical Containment Incidents & One-Click Rollback")
if not snapshots:
    st.caption("No containment playbooks triggered yet.")
else:
    for snap in snapshots:
        inc_id = snap["incident_id"]
        with st.expander(
            f"{inc_id} — {snap['status']} | Latency: {snap['total_latency_ms']:.2f} ms | "
            f"Velocity: {snap['velocity_tactics_per_min']:.2f} tpm | Snapshot: {snap['snapshot_id']}",
            expanded=(snap["status"] == "ACTIVE"),
        ):
            st.write(f"**Trigger Reason:** {snap['trigger_reason']}")
            st.write(
                f"**Targets:** IPs `{snap['ips']}` · Tokens `{snap['tokens']}` · Accounts `{snap['accounts']}`"
            )
            act_df = pd.DataFrame(snap.get("actions", []))
            if not act_df.empty:
                st.dataframe(
                    act_df[["playbook_id", "action_type", "target", "status", "latency_ms", "details"]],
                    use_container_width=True,
                    hide_index=True,
                )
            if snap["status"] == "ACTIVE":
                if st.button(f"Rollback Containment ({inc_id})", key=f"rb_{inc_id}", type="primary"):
                    rb = api_post(
                        f"{SOAR_ENGINE_URL}/api/v1/containment/{inc_id}/rollback",
                        {"operator": "streamlit-ir-lead", "reason": "One-click analyst rollback"},
                    )
                    if rb.get("ok"):
                        st.success(f"Rolled back {inc_id} successfully.")
                        st.rerun()
                    else:
                        st.error(str(rb))
            elif snap["status"] == "ROLLED_BACK":
                st.caption(
                    f"Rolled back at {snap.get('rolled_back_at_utc')} by {snap.get('rollback_operator')} "
                    f"in {snap.get('rollback_latency_ms', 0):.2f} ms."
                )

# Simulator Campaign Timeline
if sim_state and sim_state.get("timeline"):
    st.subheader(f"Attacker Simulator Timeline — {sim_state.get('current_stage', '')}")
    st.dataframe(pd.DataFrame(sim_state["timeline"]), use_container_width=True, hide_index=True)

# Wazuh NDJSON Alert Stream
st.subheader("Live Structured JSON Alerts (Wazuh SIEM Feed)")
if alerts:
    rows = []
    for a in alerts[:60]:
        rows.append(
            {
                "timestamp": a.get("timestamp", ""),
                "event_type": a.get("event_type", ""),
                "severity": a.get("severity", ""),
                "src_ip": a.get("src_ip", ""),
                "account": a.get("user_account", ""),
                "tactic": a.get("mitre", {}).get("tactic_id", ""),
                "tactics_n": a.get("mitre", {}).get("distinct_tactic_count", 0),
                "vel_tpm": a.get("correlation", {}).get("velocity_tactics_per_min", 0),
                "soar_status": a.get("soar", {}).get("status", ""),
                "latency_ms": a.get("soar", {}).get("execution_latency_ms", 0),
                "details": a.get("details", ""),
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
else:
    st.caption("Waiting for telemetry events...")

if auto_refresh:
    time.sleep(2.0)
    st.rerun()
