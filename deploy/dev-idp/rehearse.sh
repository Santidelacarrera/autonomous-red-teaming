#!/usr/bin/env bash
# Isolated production-composition pilot. No customer DSNs or shared fixed project.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
arguments=("$@")
if [ "${KEEP:-0}" = "1" ]; then arguments+=(--keep); fi
exec "${PYTHON:-python}" scripts/rehearse_mvp_pilot.py "${arguments[@]}"
