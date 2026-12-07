Autonomous Sub-5-Minute Containment & SOAR Kill-Switch Engine
=============================================================

Real-Time Multi-Tactic MITRE ATT&CK Correlation | Sub-Millisecond In-Process Containment | Reversible LIFO Rollback | Wazuh 4.9.2 SIEM

An end-to-end Incident Response, Detection Engineering, and SOAR Kill-Switch Lab designed to detect machine-speed multi-stage intrusions (Discovery -> Credential Access -> Lateral Movement -> Collection -> Exfiltration) within a rolling 300-second sliding window and execute surgical, reversible containment playbooks before data exfiltration occurs.

| Metric | Verified Result | Notes |
| :--- | :---: | :--- |
| Containment Trigger Time | `T+43.0 s` | Fires at Stage 3 (`TA0008` lateral pivot) during 90s attack |
| SLA Margin Remaining | `257.0 s` | Inside the 300-second (5-minute) correlation window |
| Kill-Chain Velocity at Trigger | `4.19 tpm` | ~7x the `0.60 tpm` human baseline (`V_weighted = 6.28`) |
| Median In-Process Containment | `0.034 ms` | `p95: 0.044 ms` across 100 real trigger cycles |
| Median LIFO Rollback | `0.009 ms` | `p95: 0.010 ms` full snapshot state restoration |
| Customer Records Exposed | `0 / 120` | Collection & Exfiltration dropped with `HTTP 403` |
| Automated Test Suite | `8 / 8 PASS` | Includes XML rule checks & 4 validated YAML manifests |

Key Capabilities
----------------

- Dual-Mode Identical Engine: Runs either as a full multi-container Docker Compose + Wazuh Single-Node SIEM stack or as a zero-dependency Portable Standalone app (Python 3.8+ standard library only—no `pip install`, no Docker) across Windows 7/8/10/11, Windows Server, macOS, and Linux.
- Cross-Pivot Identity Cluster Tracking: Automatically merges `ip`, `token`, and `account` keys when an adversary steals a bearer token and pivots from a rotated source IP (`172.30.0.55` -> `172.30.0.56`), preserving prior tactics inside the sliding window.
- Surgical, Reversible Playbooks (`PB-01` -> `PB-03`): Revokes stolen session tokens, isolates linked source IPs (API firewall + optional Linux `iptables`), and locks compromised service accounts while capturing a pre-containment snapshot (`SNAP-<8HEX>`) for one-click LIFO rollback.
- Anti-Lockout Safety Guardrails: Protects administrative CIDR subnets (`10.99.0.0/24`, `172.30.0.2/32`, `192.168.250.0/24`), excludes critical service accounts (`svc-healthcheck`, `wazuh-agent`, `soar-admin`), and includes a live Dry-Run Mode (`SOAR_DRY_RUN=true`).
- Native Wazuh SIEM Integration: Emits atomic NDJSON alerts to `/var/log/soar_killswitch/alerts.json` decoded by custom `local_decoder.xml` and 14 MITRE ATT&CK-mapped rules (`100100–100113`).
- Automated IR Command Center (`:8501`): Real-time Streamlit dashboard (Docker mode) and embedded HTML5 console (Portable mode) showing live 300s countdown bars, velocity metrics, millisecond execution latency, and one-click rollback controls.

System Architecture
-------------------

All Docker containers run on an isolated internal bridge network (`soar_internal`, `172.30.0.0/24`). Wazuh Single-Node components are gated behind `--profile wazuh` so low-RAM hosts can boot the core stack independently.

```mermaid
flowchart LR
  A["attacker_sim (172.30.0.55 / .56 pivot)"] -->|"90s attack + baseline"| B["target_app (:8080)"]
  B -.->|"HTTP 403 post-containment"| A
  B -->|"SQL"| C["target_db (PostgreSQL 16)"]
  B -->|"POST telemetry"| D["soar_engine (:8000)"]
  D -->|"PB-01 / PB-02 / PB-03"| B
  D -->|"NDJSON append"| E["/var/log/soar_killswitch/alerts.json"]
  E -->|"read-only mount"| F["wazuh.manager (.102)"]
  F --> G["wazuh.indexer (:9200)"] --> H["wazuh.dashboard (:443)"]
  I["ir_dashboard (:8501)"] <-->|"REST & rollback"| D
```

Service Matrix

| Service | Static IP | Exposed Port | Stack | Profile | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `target_db` | `172.30.0.10` | `5432` (internal) | PostgreSQL 16 Alpine | default | Stores 120 synthetic customer PII records |
| `target_app` | `172.30.0.20` | `127.0.0.1:8080` | Python 3.11 + FastAPI | default | Vulnerable lab API, telemetry emitter & enforcement gate |
| `soar_engine` | `172.30.0.30` | `127.0.0.1:8000` | Python 3.11 + FastAPI | default | 300s correlator, playbook executor & rollback API |
| `attacker_sim` | `172.30.0.55` | `127.0.0.1:8090` | Python 3.11 (stdlib) | default | 90s autonomous kill-chain simulator + benign baseline |
| `ir_dashboard` | `172.30.0.40` | `8501` | Streamlit 1.41 + Pandas | default | Automated IR Command Center UI |
| `wazuh.indexer` | `172.30.0.101` | `127.0.0.1:9200` | Wazuh Indexer 4.9.2 | `wazuh` | OpenSearch indexing node (`-Xms1g -Xmx1g`) |
| `wazuh.manager` | `172.30.0.102` | `1514`, `1515`, `55000` | Wazuh Manager 4.9.2 | `wazuh` | Ingests `alerts.json` with custom XML decoders/rules |
| `wazuh.dashboard` | `172.30.0.103` | `443 -> 5601` | Wazuh Dashboard 4.9.2 | `wazuh` | HTTPS SIEM hunting & MITRE ATT&CK dashboard |

Kill-Chain Velocity Mathematics
-------------------------------

For each identity cluster inside the rolling $W = 300\text{ s}$ window (`core/correlation.py`), expired events older than $300\text{ s}$ are evicted before computing raw velocity, severity-weighted velocity, and remaining SLA margin (with span floor $\epsilon = 1.0\text{ s}$):

$$V_{\text{raw}} = \frac{60 \cdot N_{\text{tactics}}}{\max(t_{\text{last}} - t_{\text{first}},\, 1.0)}, \qquad V_{\text{weighted}} = \frac{60 \cdot \sum_{\tau \in T} w_\tau}{\max(t_{\text{last}} - t_{\text{first}},\, 1.0)}$$

$$M_{\text{SLA}} = \max\!\bigl(0,\; W - (t_{\text{last}} - t_{\text{first}})\bigr), \qquad \text{Trigger} \iff (\neg A) \land (N_{\text{tactics}} \ge 3) \land (V_{\text{raw}} \ge 0.60)$$

- Tactic Weights ($w_\tau$): `TA0007` Discovery (`1.0`), `TA0006` Credential Access (`1.5`), `TA0008` Lateral Movement (`2.0`), `TA0009` Collection (`2.5`), `TA0010` Exfiltration (`3.0`).
- False-Positive Resistance: Slow events spanning > 300 s (for example `T+0s`, `T+190s`, `T+340s`) evict the earliest tactic before the third arrives, keeping $N = 2$ and suppressing automated containment.

Worked 90-Second Attack Trace

| T+ (s) | Source IP | MITRE Tactic (Technique) | Endpoint | Distinct Tactics | Raw Vel (tpm) | Weighted Vel | Engine Action |
| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `0.0` | `172.30.0.55` | `TA0007` (`T1083`) | `/api/v1/debug/routes` | 1 | `60.00` (1) | `60.00` (1) | Observed |
| `5.0` | `172.30.0.55` | `TA0007` (`T1083`) | `/admin/.env` | 1 | `12.00` | `12.00` | Observed |
| `10.0` | `172.30.0.55` | `TA0007` (`T1083`) | `/.git/config` | 1 | `6.00` | `6.00` | Observed |
| `15.0` | `172.30.0.55` | `TA0007` (`T1046`) | `/api/v1/internal-ports` | 1 | `4.00` | `4.00` | Observed |
| `21.0` | `172.30.0.55` | `TA0006` (`T1528`) | `/api/v1/customers/search` | 2 | `5.71` | `7.14` | Observed |
| `31.0` | `172.30.0.55` | `TA0006` (`T1528`) | `/api/v1/customers/search` | 2 | `3.87` | `4.84` | Observed |
| `43.0` | `172.30.0.56` | `TA0008` (`T1550.001`) | `/internal/api/pivot` | 3 | `4.19` | `6.28` | `KILL-SWITCH` |
| `59.0` | `172.30.0.56` | `TA0009` (`T1213`) | `/internal/api/records/stage` | 4 (2) | `4.07` (2) | `7.12` (2) | `HTTP 403 BLOCKED` |
| `74.0` | `172.30.0.56` | `TA0010` (`T1041`) | `/internal/api/records/export` | 5 (2) | `4.05` (2) | `8.11` (2) | `HTTP 403 BLOCKED` |

Notes: (1) 1.0 s span floor applies at T+0.0 s (`N=1 < 3`). (2) Uncontained counterfactual values; live requests are rejected with `HTTP 403`.

Reversible Containment Playbooks
--------------------------------

| ID | Action | Exec Order | Rollback Order (LIFO) | Effect |
| :--- | :--- | :---: | :---: | :--- |
| `PB-01` | Revoke Session Tokens | 1st | 3rd | Invalidates stolen bearer/JWT tokens across active API sessions |
| `PB-02` | Isolate Source IP(s) | 2nd | 2nd | Blocks all linked cluster IPs (`.55` & `.56`) + optional Linux `iptables` |
| `PB-03` | Lock Service Account | 3rd | 1st | Transitions compromised account (`svc-backup-api`) to `LOCKED` |

Quick Start
-----------

1. Clone and enter the repository:

```bash
git clone <your-repo-url>
cd "Autonomous Sub-5-Minute Containment & SOAR Kill-Switch Engine"
```

2. Option A — Zero-Dependency Portable Mode (Windows / macOS / Linux, under 80 MB RAM; Python 3.8+ only, no Docker, no `pip install`):

Windows interactive launcher:

```bat
start_windows.bat
```

Windows PowerShell:

```powershell
.\start_windows.ps1 -Mode portable
```

Linux or macOS:

```bash
python3 portable/run_standalone.py --host 127.0.0.1 --port 8501
```

Open `http://127.0.0.1:8501` and click Launch 90s Full Attack (or 12s Fast Demo).

3. Option B — Docker Compose Core Stack (~1.5 GB RAM):

```bash
cp .env.example .env
docker compose up -d --build
```

- Streamlit IR Command Center: `http://localhost:8501`
- SOAR Engine API Docs: `http://localhost:8000/docs`
- Target Microservice Health: `http://localhost:8080/health`

4. Option C — Full Docker Compose + Wazuh 4.9.2 Single-Node SIEM (6+ GB RAM):

Set the OpenSearch memory map prerequisite first.

Linux:

```bash
sudo sysctl -w vm.max_map_count=262144
```

Windows (Docker Desktop WSL2):

```powershell
wsl -d docker-desktop sysctl -w vm.max_map_count=262144
```

Generate TLS certificates (first run only) and launch the full stack:

```bash
cp .env.example .env
docker compose --profile certs run --rm wazuh.certs
docker compose --profile wazuh up -d --build
```

- Wazuh SIEM Dashboard: `https://localhost` (credentials in `.env`)
- Streamlit IR Command Center: `http://localhost:8501`

5. Trigger attack, tail alerts, and verify rollback via CLI:

Launch 90-second autonomous attack with IP pivot:

```bash
curl -X POST [http://127.0.0.1:8090/launch](http://127.0.0.1:8090/launch) \
  -H "Content-Type: application/json" \
  -d '{"duration_sec": 90, "use_ip_pivot": true}'
```

Watch structured NDJSON alerts written for Wazuh:

```bash
docker exec -it soar_killswitch_engine tail -f /var/log/soar_killswitch/alerts.json
```

Roll back an active containment snapshot:

```bash
curl -X POST [http://127.0.0.1:8000/api/v1/containment/](http://127.0.0.1:8000/api/v1/containment/)<INCIDENT_ID>/rollback \
  -H "Content-Type: application/json" \
  -d '{"operator": "ir-architect", "reason": "Post-test recovery"}'
```

Custom Wazuh Rules (100100–100113)
----------------------------------

<details>
<summary>Click to expand full MITRE ATT&CK rule mapping</summary>

| Rule ID | Level | Matched `event_type` | MITRE ID(s) | Description |
| :---: | :---: | :--- | :--- | :--- |
| `100100` | 2 | Any `soar_killswitch` | — | Parent JSON telemetry rule |
| `100101` | 1 | `BASELINE_` prefix | — | Benign background traffic (informational) |
| `100102` | 6 | `RECON_DIRECTORY_PORT_SCAN` | `T1046`, `T1083` | Stage 1 Discovery probe |
| `100103` | 10 | `SQLI_CREDENTIAL_TOKEN_THEFT` | `T1528`, `T1212` | Stage 2 SQLi bearer token theft |
| `100104` | 11 | `INTERNAL_LATERAL_PIVOT` | `T1550.001` | Stage 3 Internal lateral API pivot |
| `100105` | 12 | `BULK_RECORD_COLLECTION` | `T1213` | Stage 4 Bulk synthetic PII staging |
| `100106` | 15 | `BULK_DATABASE_EXFILTRATION` | `T1041` | Stage 5 Uncontained exfiltration |
| `100107` | 8 | 3x Rule `100102` in 30s | `T1046` | High-velocity recon burst frequency rule |
| `100108` | 14 | `SOAR_KILLSWITCH_TRIGGERED` | `T1046`, `T1528`, `T1550.001` | Live autonomous containment triggered |
| `100109` | 9 | `SOAR_KILLSWITCH_DRYRUN` | — | Simulated containment (dry-run mode) |
| `100110` | 7 | `ALLOWLIST_SUPPRESSED_CONTAINMENT` | — | Safety guardrail suppressed admin lockout |
| `100111` | 12 | `EXFILTRATION_BLOCKED` | `T1041` | Post-containment bulk export blocked (`403`) |
| `100112` | 7 | `CONTAINMENT_ROLLED_BACK` | — | One-click LIFO containment rollback audit |
| `100113` | 4 | `CONTAINED_REQUEST_DROPPED` | — | Repeated request dropped post-containment |

</details>

Automated Tests & Benchmarks
----------------------------

Run the zero-dependency `unittest` suite and end-to-end self-test on any OS:

```bash
python3 -m unittest discover -s tests -v
python3 portable/run_standalone.py --self-test
```

Measured across 100 consecutive in-process trigger and rollback cycles (Python 3.11.2; Docker multi-container mode adds local bridge HTTP latency):

| Engine Stage | Mean (ms) | Median p50 (ms) | p95 (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: |
| Correlation Gate (300s Window + Merge) | `0.0162` | `0.0160` | `0.0171` | `0.0360` |
| Playbook Execution (`PB-01` -> `PB-03`) | `0.0197` | `0.0180` | `0.0261` | `0.0600` |
| End-to-End Kill-Switch (In-Process) | `0.0358` | `0.0340` | `0.0440` | `0.0770` |
| LIFO Rollback (Full State Restore) | `0.0093` | `0.0090` | `0.0100` | `0.0160` |

Repository Structure
--------------------

| Path | Description |
| :--- | :--- |
| `docker-compose.yml` | Multi-container lab stack on `soar_internal` (`172.30.0.0/24`) |
| `core/` | Shared zero-dependency Python 3.8+ engine (`correlation.py`, `playbooks.py`, `telemetry.py`) |
| `config/policy.json` | Thresholds, admin CIDR allowlists, protected accounts & dry-run flag |
| `services/target_app/` | Vulnerable mock web app + synthetic 120-customer vault + SOAR control hooks |
| `services/soar_engine/` | FastAPI telemetry ingestion, correlator, containment & rollback REST API |
| `services/attacker_sim/` | 90-second machine-speed kill-chain simulator + benign traffic generator |
| `services/dashboard/` | Streamlit Automated IR Command Center (`:8501`) |
| `wazuh/` | `local_decoder.xml`, `local_rules.xml`, `wazuh_manager.conf`, indexer/dashboard configs & active-response hook |
| `portable/run_standalone.py` | Zero-pip, zero-Docker standalone runtime + embedded HTML5 IR console |
| `tests/test_killchain_engine.py` | 8 automated unit/integration tests + XML syntax checks |
| `start_windows.bat` / `.ps1` / `start_unix.sh` | Cross-platform interactive & CLI launchers |
| `docs/` | `ARCHITECTURE.md` (with ASCII diagram) & `TEST_WALKTHROUGH.md` |
| `Autonomous_Sub5Min_Containment_SOAR_KillSwitch_Report.pdf` | Full technical PDF report with Data Flow Diagrams & benchmark charts |

Safety Disclaimer & Lab Limitations
-----------------------------------

- All customer records are 100% synthetic (`@synthetic.example.invalid`); intentional vulnerability endpoints exist strictly for isolated lab testing (`172.30.0.0/24` / `127.0.0.1`). Do not expose lab containers to the public internet.
- Sliding-window state and snapshots run in memory for lab portability; production deployments should replace in-memory sets with Redis/PostgreSQL persistence, disable the `X-Simulated-Src-IP` lab header, enforce mTLS instead of a static control key, and keep revoked tokens permanently invalidated on rollback.

License: Rushikesh Kulkarni
-------

Released under the [MIT License](LICENSE).
