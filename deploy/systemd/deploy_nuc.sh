#!/usr/bin/env bash
set -euo pipefail

# TailGuard-SOC Ubuntu 24.04 Intel NUC (Tailscale Exit Node) Deployment Helper
APP_DIR="${APP_DIR:-/opt/tailguard-soc}"
PYTHON_BIN="${APP_DIR}/.venv/bin/python"

echo "[1/5] Installing Linux telemetry prerequisites (conntrack, auditd)..."
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq python3-venv python3-pip conntrack auditd || true
fi

echo "[2/5] Creating virtualenv and installing TailGuard-SOC package..."
mkdir -p "${APP_DIR}"
python3 -m venv "${APP_DIR}/.venv"
"${PYTHON_BIN}" -m pip install --upgrade pip setuptools
"${PYTHON_BIN}" -m pip install -e "${APP_DIR}" --no-build-isolation

if [ ! -f "${APP_DIR}/.env" ]; then
  echo "[2/4] Creating .env from .env.example (set SOC_BIND_HOST=100.64.0.10 for Tailscale-only bind)..."
  cp "${APP_DIR}/.env.example" "${APP_DIR}/.env"
fi

echo "[3/4] Installing systemd units with strict cgroup MemoryMax guardrails..."
sudo cp "${APP_DIR}/deploy/systemd/tailguard-core.service" /etc/systemd/system/
sudo cp "${APP_DIR}/deploy/systemd/tailguard-sensor.service" /etc/systemd/system/

echo "[4/4] Enabling and starting services..."
sudo systemctl daemon-reload
sudo systemctl enable --now tailguard-core.service tailguard-sensor.service
sudo systemctl status tailguard-core.service tailguard-sensor.service --no-pager
