#!/usr/bin/env bash
# Optional Wazuh Active-Response Hook for Rule 100108 (SOAR Kill-Switch Audit)
# Logs defense-in-depth corroboration to /var/ossec/logs/active-responses.log.
set -euo pipefail

read -r INPUT_JSON || exit 0
LOG_FILE="/var/ossec/logs/active-responses.log"
TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "${TS} soar-killswitch-ar invoked payload=${INPUT_JSON}" >> "${LOG_FILE}"
exit 0
