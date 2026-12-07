# Autonomous Sub-5-Minute Containment & SOAR Kill-Switch Engine

An end-to-end **Autonomous Sub-5-Minute Incident Response, Multi-Tactic Kill-Chain Correlator, and Reversible SOAR Kill-Switch Lab** built to detect machine-speed multi-stage intrusions (Discovery -> Credential Access -> Lateral Movement -> Collection -> Exfiltration) inside a rolling **300-second sliding window** and execute surgical containment in milliseconds—before data exfiltration completes.

Designed to run across **all Windows OS versions (Windows 7/8/10/11, Server), macOS, and Linux** in two identical-logic execution modes:
1. **Unified Docker Compose Lab** (`docker-compose.yml`): Full microservice stack with PostgreSQL 16, Vulnerable Target API (FastAPI), Machine-Speed Intrusion Simulator (Python), SOAR Kill-Switch Engine (FastAPI), Streamlit Automated IR Command Center (`:8501`), and optional **Wazuh 4.9.2 Single-Node SIEM** (`wazuh.indexer`, `wazuh.manager`, `wazuh.dashboard`).
2. **Portable Standalone Mode** (`portable/run_standalone.py`): **Zero `pip install` and zero Docker required**—runs directly on Python 3.8+ standard library with an embedded SQLite synthetic vault, built-in interactive HTML5 IR Command Center on `http://127.0.0.1:8501`, and Wazuh-compatible NDJSON alert sink (`./logs/alerts.json`).

## Quick Start

### Windows (Double-Click or Terminal)
- Double-click **`start_windows.bat`** and choose:
  - `[1]` Portable Standalone Mode (instant launch, zero dependencies)
  - `[2]` Docker Compose — Core Stack
  - `[3]` Docker Compose — Full Stack + Wazuh Single-Node SIEM
  - `[4]` Run Automated Unit Tests & End-to-End Self-Test
- Or via PowerShell:
  ```powershell
  .\start_windows.ps1 -Mode portable
  .\start_windows.ps1 -Mode docker-core
  .\start_windows.ps1 -Mode docker-wazuh
  .\start_windows.ps1 -Mode test
  ```

### Linux / macOS
```bash
chmod +x start_unix.sh wazuh/active_response/soar_killswitch_ar.sh
./start_unix.sh portable      # Zero-dependency instant UI on :8501
./start_unix.sh docker-core   # Target App + DB + Simulator + SOAR + Streamlit
./start_unix.sh docker-wazuh  # Full stack with Wazuh Single-Node SIEM
./start_unix.sh test          # Unit + end-to-end tests
```

## Host Prerequisites (Wazuh Indexer / OpenSearch)
Wazuh Indexer requires an elevated virtual memory map limit:
- **Linux**: `sudo sysctl -w vm.max_map_count=262144` (persist in `/etc/sysctl.conf`)
- **Windows (Docker Desktop / WSL2)**: `wsl -d docker-desktop sysctl -w vm.max_map_count=262144`
- **RAM**: ~1.5 GB for Core Stack; >= 6 GB allocated to Docker for full Wazuh Single-Node SIEM; < 80 MB for Portable Standalone Mode.

## Directory Layout
| Path | Purpose |
| :--- | :--- |
| `docker-compose.yml` | Unified multi-container stack on `soar_internal` (`172.30.0.0/24`) |
| `core/correlation.py` | Rolling 300s sliding-window correlator, IP/token cluster merge, velocity math |
| `core/playbooks.py` | Surgical reversible playbooks (`PB-01`, `PB-02`, `PB-03`) & LIFO rollback |
| `core/telemetry.py` | Thread-safe NDJSON alert writer (`/var/log/soar_killswitch/alerts.json`) |
| `config/policy.json` | Thresholds, admin CIDR allowlists, protected accounts, dry-run toggle |
| `services/target_app/` | Vulnerable mock web app + synthetic 120-customer vault + SOAR hooks |
| `services/attacker_sim/` | 90-second machine-speed kill-chain simulator + benign baseline generator |
| `services/soar_engine/` | FastAPI telemetry ingestion, correlator, containment & rollback REST API |
| `services/dashboard/` | Streamlit Automated IR Command Center (port `8501`) |
| `wazuh/` | `local_decoder.xml`, `local_rules.xml` (`100100–100113`), `ossec.conf`, active-response |
| `portable/run_standalone.py` | Python 3.8+ zero-dependency standalone runtime + built-in web UI (`:8501`) |
| `tests/test_killchain_engine.py` | Automated `unittest` suite (8 tests covering math, eviction, allowlist, rollback, XML) |
| `docs/ARCHITECTURE.md` | Full ASCII system diagram, correlation math, and security design |
| `docs/TEST_WALKTHROUGH.md` | Step-by-step verification guide for the 90-second simulation & rollback |
| `Autonomous_Sub5Min_Containment_SOAR_KillSwitch_Report.pdf` | Publication-grade PDF Project Report with Data Flow Diagrams & benchmark charts |

## Safety & Lab Disclaimer
All customer records are 100% synthetic (`@synthetic.example.invalid`), and intentional vulnerability endpoints (`SQLi`, discovery routes) run exclusively inside the isolated internal bridge network (`172.30.0.0/24`) or localhost (`127.0.0.1`). Do not expose lab containers directly to the public internet.
