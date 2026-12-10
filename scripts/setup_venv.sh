#!/usr/bin/env bash
# Batcave - Linux (Debian 13) gelistirme ortami kurulumu.
# Root gerektirmez. Debian 13'te once: sudo apt install python3-venv
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
echo "Hazir. Calistirmak icin: .venv/bin/batcave"
