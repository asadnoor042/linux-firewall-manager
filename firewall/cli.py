"""
cli.py - The text menu the user sees and types into.

CLI = Command Line Interface. This file only handles talking to the user
(printing text, asking questions, confirming dangerous actions). All real work
is passed to the FirewallManager.

`input_func` and `output_func` can be replaced, which lets the automatic
tests "type" into the menu without a human.
"""

from __future__ import annotations

from config import APP_NAME, APP_VERSION, LOG_FILE, LOG_LINES_TO_SHOW
from firewall.exceptions import FirewallError
from firewall.logger import get_logger, read_recent_log
from firewall.manager import FirewallManager
from firewall.validators import (
    parse_menu_choice,
    parse_yes_no,
    validate_ip_for_blocking,
    normalize_ip,
)

MENU_TEXT = """
================ MAIN MENU ================
  1. Show firewall status
  2. List firewall rules
  3. Block an IP address
  4. Unblock an IP address
  5. View blocked IP addresses
  6. Enable firewall
  7. Disable firewall
  8. View activity log
  0. Exit
==========================================="""


class FirewallCLI:
    """Interactive menu for the firewall manager."""

    def __init__(self, manager: FirewallManager, input_func=input, output_func=print):
        self._manager = manager
        self._input = input_func
        self._print = output_func
        self._logger = get_logger()
        self._handlers = {
            "1": self._show_status,
            "2": self._list_rules,
            "3": self._block_ip,
            "4": self._unblock_ip,
            "5": self._view_blocked,
            "6": self._enable,
            "7": self._disable,
            "8": self._view_log,
        }

    # ------------------------------------------------------------ main loop
    def run(self) -> int:
        """Show the menu until the user exits. Returns the exit code (0 = fine)."""
        self._show_banner()
        try:
            while True:
                self._print(MENU_TEXT)
                raw = self._input("Enter your choice (0-8): ")
                try:
                    choice = parse_menu_choice(raw, ["0"] + list(self._handlers))
                except FirewallError as exc:
                    self._print(f"\n[!] {exc}")
                    continue
                if choice == "0":
                    self._print("\nGoodbye! Stay safe.")
                    return 0
                self._run_action(self._handlers[choice])
        except (EOFError, KeyboardInterrupt):
            self._print("\n\nInput closed. Exiting. Goodbye!")
            return 0

    def _run_action(self, handler) -> None:
        """Run one menu action; show friendly errors instead of crashing."""
        try:
            handler()
        except FirewallError as exc:
            self._print(f"\n[ERROR] {exc}")
        except (EOFError, KeyboardInterrupt):
            raise
        except Exception as exc:  # last safety net: never crash the menu
            self._logger.exception("Unexpected error")
            self._print(f"\n[ERROR] Something unexpected went wrong: {exc}")
            self._print(f"        Details were saved in {LOG_FILE}")

    # --------------------------------------------------------- small helpers
    def _show_banner(self) -> None:
        self._print("=" * 60)
        self._print(f"  {APP_NAME}  v{APP_VERSION}")
        self._print(f"  Mode: {self._manager.mode_name}")
        if not self._manager.is_real_mode:
            self._print("  *** DEMO MODE: safe practice, no real firewall changes ***")
        self._print("=" * 60)

    def _confirm(self, question: str) -> bool:
        """Keep asking until the user answers yes or no."""
        while True:
            answer = parse_yes_no(self._input(f"{question} [y/n]: "))
            if answer is not None:
                return answer
            self._print("Please type 'y' for yes or 'n' for no.")

    # ---------------------------------------------------------- menu actions
    def _show_status(self) -> None:
        self._print("\n--- Firewall status ---")
        self._print(self._manager.get_status())

    def _list_rules(self) -> None:
        self._print("\n--- Firewall rules ---")
        self._print(self._manager.list_rules())

    def _view_blocked(self) -> None:
        blocked = self._manager.get_blocked_ips()
        self._print("\n--- Blocked IP addresses ---")
        if not blocked:
            self._print("No IP addresses are blocked.")
            return
        for number, ip in enumerate(blocked, start=1):
            self._print(f"  {number}. {ip}")

    def _block_ip(self) -> None:
        raw = self._input("\nIP address to block (e.g. 192.168.1.50) or Enter to cancel: ")
        if not raw.strip():
            self._print("Cancelled.")
            return

        ip = validate_ip_for_blocking(raw)  # raises ValidationError if bad
        if self._manager.is_blocked(ip):
            self._print(f"\n{ip} is already blocked. Nothing to do.")
            return

        if self._manager.is_own_address(ip):
            self._print("\n[WARNING] This includes YOUR OWN computer's address!")
        if not self._manager.is_enabled():
            self._print("[NOTE] The firewall is currently OFF. The rule will be saved "
                        "but only takes effect after you enable the firewall (option 6).")

        if not self._confirm(f"Really block all traffic from {ip}?"):
            self._print("Cancelled. Nothing was changed.")
            return
        blocked_ip = self._manager.block_ip(ip)
        self._print(f"\n[OK] {blocked_ip} is now blocked.")

    def _unblock_ip(self) -> None:
        raw = self._input("\nIP address to unblock or Enter to cancel: ")
        if not raw.strip():
            self._print("Cancelled.")
            return

        ip = normalize_ip(raw)  # raises ValidationError if bad
        if not self._manager.is_blocked(ip):
            self._print(f"\n{ip} is not blocked. Nothing to do.")
            return

        if not self._confirm(f"Really unblock {ip}?"):
            self._print("Cancelled. Nothing was changed.")
            return
        unblocked_ip = self._manager.unblock_ip(ip)
        self._print(f"\n[OK] {unblocked_ip} is no longer blocked.")

    def _enable(self) -> None:
        if self._manager.is_enabled():
            self._print("\nThe firewall is already enabled.")
            return
        if not self._confirm("Enable the firewall now?"):
            self._print("Cancelled. Nothing was changed.")
            return
        self._manager.enable_firewall()
        self._print("\n[OK] The firewall is now ENABLED.")

    def _disable(self) -> None:
        if not self._manager.is_enabled():
            self._print("\nThe firewall is already disabled.")
            return
        self._print("\n[WARNING] Disabling the firewall removes your protection "
                    "from network attacks.")
        if not self._confirm("Are you sure you want to DISABLE the firewall?"):
            self._print("Cancelled. Nothing was changed.")
            return
        self._manager.disable_firewall()
        self._print("\n[OK] The firewall is now DISABLED.")

    def _view_log(self) -> None:
        self._print(f"\n--- Last {LOG_LINES_TO_SHOW} log entries ---")
        lines = read_recent_log(LOG_LINES_TO_SHOW)
        if not lines:
            self._print("The log is empty (or could not be read).")
            return
        for line in lines:
            self._print(line)
