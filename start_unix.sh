#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${PROJECT_DIR}"

MODE="${1:-portable}"

case "${MODE}" in
  portable)
    echo "Launching Portable Standalone IR Command Center on http://127.0.0.1:8501 ..."
    python3 "portable/run_standalone.py" --host 127.0.0.1 --port 8501
    ;;
  docker-core)
    [ -f .env ] || cp .env.example .env
    docker compose up -d --build
    echo "Streamlit IR Command Center: http://localhost:8501"
    echo "SOAR Engine API Docs:        http://localhost:8000/docs"
    ;;
  docker-wazuh)
    [ -f .env ] || cp .env.example .env
    if [ "$(uname -s)" = "Linux" ]; then
      CUR_MAP="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
      if [ "${CUR_MAP}" -lt 262144 ]; then
        echo "[INFO] Setting vm.max_map_count=262144 (requires sudo)..."
        sudo sysctl -w vm.max_map_count=262144
      fi
    fi
    if [ ! -f "wazuh/certs/root-ca.pem" ]; then
      docker compose --profile certs run --rm wazuh.certs
    fi
    docker compose --profile wazuh up -d --build
    echo "Streamlit IR Command Center: http://localhost:8501"
    echo "Wazuh SIEM Dashboard:        https://localhost"
    ;;
  test)
    python3 -m unittest discover -s "tests" -v
    python3 "portable/run_standalone.py" --self-test
    ;;
  down)
    docker compose --profile wazuh down
    ;;
  *)
    echo "Usage: ./start_unix.sh [portable|docker-core|docker-wazuh|test|down]"
    exit 1
    ;;
esac
