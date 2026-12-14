#!/usr/bin/env bash
# setup.sh - One-time setup for Ubuntu.
# Run it from inside the project folder with:   bash setup.sh
set -e
cd "$(dirname "$0")"

echo "=== Linux Firewall Manager: setup ==="
echo
echo "[1/4] Installing system packages (asks for your Ubuntu password)..."
sudo apt update
sudo apt install -y python3 python3-venv python3-pip ufw

echo
echo "[2/4] Creating the Python virtual environment (folder: venv)..."
python3 -m venv venv

echo
echo "[3/4] Installing Python requirements inside the virtual environment..."
# shellcheck disable=SC1091
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo
echo "[4/4] Preparing folders and permissions..."
mkdir -p logs data
chmod +x run.sh setup.sh

echo
echo "Python version : $(python --version)"
echo "UFW version    : $(ufw --version | head -n 1)"
echo
echo "Setup finished. Next steps:"
echo "  bash run.sh --test     (run the automatic tests)"
echo "  bash run.sh --demo     (safe practice mode)"
echo "  bash run.sh            (real firewall mode)"
