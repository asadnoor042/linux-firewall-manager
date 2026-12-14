#!/usr/bin/env python3
"""
main.py - START HERE. This is the file you run.

    python3 main.py --demo     safe practice mode (no real firewall changes)
    python3 main.py            real mode (controls the real UFW firewall)
    python3 main.py --reset-demo   wipe the demo firewall and exit

main.py wires the parts together:
    backend (real or demo)  ->  FirewallManager  ->  FirewallCLI (menu)
"""

from __future__ import annotations

import argparse
import sys

from config import APP_NAME, DEMO_STATE_FILE
from firewall.cli import FirewallCLI
from firewall.demo_backend import DemoBackend
from firewall.exceptions import FirewallError
from firewall.logger import setup_logging
from firewall.manager import FirewallManager
from firewall.ufw_backend import UfwBackend


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME}: manage the Ubuntu UFW firewall from a simple menu."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="safe demo mode: simulate a firewall, change nothing real",
    )
    parser.add_argument(
        "--reset-demo",
        action="store_true",
        help="reset the simulated demo firewall to its starting state and exit",
    )
    return parser


def main(argv=None) -> int:
    if sys.version_info < (3, 8):
        print("This program needs Python 3.8 or newer.")
        return 1

    args = build_parser().parse_args(argv)
    setup_logging()

    if args.reset_demo:
        DemoBackend(DEMO_STATE_FILE).reset()
        print("Demo firewall reset: it is now switched off with no blocked IPs.")
        return 0

    if args.demo:
        backend = DemoBackend(DEMO_STATE_FILE)
    else:
        if not sys.platform.startswith("linux"):
            print("Real mode only works on Linux (Ubuntu). Use:  python3 main.py --demo")
            return 1
        backend = UfwBackend()

    try:
        backend.prepare()
    except FirewallError as exc:
        print(f"\n[ERROR] {exc}")
        return 1

    return FirewallCLI(FirewallManager(backend)).run()


if __name__ == "__main__":
    sys.exit(main())
