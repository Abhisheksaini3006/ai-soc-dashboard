#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 src/ingest/normalize_wazuh_exports.py
python3 src/evaluation/export_results.py
exec python3 src/app.py
