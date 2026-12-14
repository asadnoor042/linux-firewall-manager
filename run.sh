#!/usr/bin/env bash
# run.sh - Starts the Linux Firewall Manager.
#
#   bash run.sh --demo     safe practice mode (nothing real is changed)
#   bash run.sh            real mode (controls the real UFW firewall)
#   bash run.sh --test     run the automatic tests
#   bash run.sh --reset-demo   reset the demo firewall
cd "$(dirname "$0")" || exit 1

# Use the virtual environment if setup.sh created one.
if [ -f venv/bin/activate ]; then
    # shellcheck disable=SC1091
    source venv/bin/activate
fi

if [ "$1" = "--test" ]; then
    exec python3 -m unittest -v test_firewall
fi

exec python3 main.py "$@"
