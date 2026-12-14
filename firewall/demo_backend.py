"""
demo_backend.py - A SAFE, pretend firewall.

Demo mode never touches your real firewall and does not need sudo. It keeps a
tiny fake firewall (on/off + a list of blocked IPs) in the file
data/demo_state.json so that it remembers things between runs.

Use it to practise, to demonstrate the program, and for automatic tests.
Its output is formatted like real UFW output.
"""

from __future__ import annotations

import json
from pathlib import Path

from config import DEMO_STATE_FILE
from firewall.base import FirewallBackend
from firewall.exceptions import BackendError


class DemoBackend(FirewallBackend):
    """Simulated firewall stored in a JSON file."""

    name = "DEMO mode (simulated - your real firewall is NOT touched)"
    is_real = False

    def __init__(self, state_file=DEMO_STATE_FILE):
        self._state_file = Path(state_file)
        self._state = self._load()

    # ------------------------------------------------------------- saving
    @staticmethod
    def _default_state() -> dict:
        return {"enabled": False, "blocked": []}

    def _load(self) -> dict:
        """Read the saved state; fall back to a fresh one if missing/corrupt."""
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self._default_state()

        valid = (
            isinstance(data, dict)
            and isinstance(data.get("enabled"), bool)
            and isinstance(data.get("blocked"), list)
            and all(isinstance(item, str) for item in data["blocked"])
        )
        return data if valid else self._default_state()

    def _save(self) -> None:
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            temp_file = self._state_file.with_suffix(".tmp")
            temp_file.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
            temp_file.replace(self._state_file)
        except OSError as exc:
            raise BackendError(f"Could not save the demo firewall state: {exc}") from None

    def reset(self) -> None:
        """Forget everything and start with a fresh, switched-off firewall."""
        self._state = self._default_state()
        self._save()

    # ------------------------------------------------------ the public methods
    def is_enabled(self) -> bool:
        return self._state["enabled"]

    def get_status(self) -> str:
        if not self.is_enabled():
            return "Status: inactive"
        lines = [
            "Status: active",
            "Logging: on (low)",
            "Default: deny (incoming), allow (outgoing), disabled (routed)",
            "New profiles: skip",
            "",
            f"{'To':<26} {'Action':<11} From",
            f"{'--':<26} {'------':<11} ----",
        ]
        for ip in self._state["blocked"]:
            lines.append(f"{'Anywhere':<26} {'DENY IN':<11} {ip}")
        return "\n".join(lines)

    def list_rules(self) -> str:
        if not self.is_enabled():
            return "Status: inactive"
        lines = [
            "Status: active",
            "",
            f"     {'To':<26} {'Action':<11} From",
            f"     {'--':<26} {'------':<11} ----",
        ]
        for number, ip in enumerate(self._state["blocked"], start=1):
            lines.append(f"[{number:>2}] {'Anywhere':<26} {'DENY IN':<11} {ip}")
        if not self._state["blocked"]:
            lines.append("(no rules)")
        return "\n".join(lines)

    def enable(self) -> None:
        self._state["enabled"] = True
        self._save()

    def disable(self) -> None:
        self._state["enabled"] = False
        self._save()

    def get_blocked_ips(self) -> list:
        return list(self._state["blocked"])

    def block_ip(self, ip: str) -> None:
        if ip not in self._state["blocked"]:
            self._state["blocked"].insert(0, ip)  # newest rule first, like "insert 1"
            self._save()

    def unblock_ip(self, ip: str) -> None:
        if ip in self._state["blocked"]:
            self._state["blocked"].remove(ip)
            self._save()
