"""
base.py - The "contract" every firewall backend must follow.

A backend is the part that actually talks to a firewall. We have two:

    UfwBackend   - controls the real UFW firewall
    DemoBackend  - a pretend firewall used for safe practice and testing

Both promise to offer exactly the methods listed below, so the rest of the
program (manager.py and cli.py) does not care which one it is using.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class FirewallBackend(ABC):
    """Abstract (incomplete) class: it only lists the required methods."""

    #: Text shown to the user, e.g. "REAL mode (UFW)".
    name = "base"

    #: True if changes affect a real firewall.
    is_real = False

    def prepare(self) -> None:
        """Get ready to work (check requirements). Default: nothing to do."""

    @abstractmethod
    def is_enabled(self) -> bool:
        """Return True if the firewall is switched on."""

    @abstractmethod
    def get_status(self) -> str:
        """Return a text description of the firewall status."""

    @abstractmethod
    def list_rules(self) -> str:
        """Return a numbered text listing of the rules."""

    @abstractmethod
    def enable(self) -> None:
        """Switch the firewall on."""

    @abstractmethod
    def disable(self) -> None:
        """Switch the firewall off."""

    @abstractmethod
    def block_ip(self, ip: str) -> None:
        """Add a rule that denies all traffic coming from `ip`."""

    @abstractmethod
    def unblock_ip(self, ip: str) -> None:
        """Remove the rule that denies traffic from `ip`."""

    @abstractmethod
    def get_blocked_ips(self) -> list:
        """Return a list of the IP addresses that are currently blocked."""
