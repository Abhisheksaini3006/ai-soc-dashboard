#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 normalize_wazuh_exports.py
python3 export_results.py
exec python3 app.py
