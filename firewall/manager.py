"""
manager.py - The "brain" of the program.

The menu (cli.py) never talks to the firewall directly. It asks the
FirewallManager, and the manager:

    1. validates the input        (validators.py)
    2. applies the business rules (no duplicates, rule must exist, ...)
    3. asks the backend to do it  (ufw_backend.py or demo_backend.py)
    4. writes the result to the log (logger.py)
"""

from __future__ import annotations

import ipaddress
import socket

from firewall.base import FirewallBackend
from firewall.exceptions import FirewallError, RuleExistsError, RuleNotFoundError
from firewall.logger import get_logger
from firewall.validators import normalize_ip, validate_ip_for_blocking


def get_own_addresses() -> set:
    """Best-effort list of this computer's own IP addresses."""
    addresses = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addresses.add(info[4][0])
    except OSError:
        pass
    try:
        # Connecting a UDP socket sends no data; it just reveals which local
        # address the system would use to reach the internet.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            addresses.add(sock.getsockname()[0])
    except OSError:
        pass
    return addresses


class FirewallManager:
    """High-level firewall operations used by the menu."""

    def __init__(self, backend: FirewallBackend, logger=None, own_addresses=get_own_addresses):
        self._backend = backend
        self._logger = logger or get_logger()
        self._own_addresses = own_addresses

    # --------------------------------------------------------------- helpers
    @property
    def mode_name(self) -> str:
        return self._backend.name

    @property
    def is_real_mode(self) -> bool:
        return self._backend.is_real

    def _logged(self, description: str, action):
        """Run `action`, writing success or failure to the log."""
        try:
            result = action()
        except FirewallError as exc:
            self._logger.error("%s FAILED: %s", description, exc)
            raise
        self._logger.info("%s OK", description)
        return result

    # --------------------------------------------------------------- reading
    def get_status(self) -> str:
        return self._logged("Show status", self._backend.get_status)

    def list_rules(self) -> str:
        return self._logged("List rules", self._backend.list_rules)

    def is_enabled(self) -> bool:
        return self._backend.is_enabled()

    def get_blocked_ips(self) -> list:
        return self._logged("List blocked IPs", self._backend.get_blocked_ips)

    def is_blocked(self, raw_ip: str) -> bool:
        """True if the (valid) address is already blocked."""
        wanted = normalize_ip(raw_ip)
        return wanted in self._normalized_blocked()

    def _normalized_blocked(self) -> list:
        result = []
        for entry in self._backend.get_blocked_ips():
            try:
                result.append(normalize_ip(entry))
            except FirewallError:
                result.append(entry)
        return result

    def is_own_address(self, raw_ip: str) -> bool:
        """True if blocking this target would include this computer's own address."""
        target = ipaddress.ip_network(normalize_ip(raw_ip), strict=False)
        for text in self._own_addresses():
            try:
                address = ipaddress.ip_address(text.split("%")[0])
            except ValueError:
                continue
            if address in target:
                return True
        return False

    # -------------------------------------------------------------- changing
    def enable_firewall(self) -> bool:
        """Switch the firewall on. Returns False if it was already on."""
        def action():
            if self._backend.is_enabled():
                return False
            self._backend.enable()
            return True
        return self._logged("Enable firewall", action)

    def disable_firewall(self) -> bool:
        """Switch the firewall off. Returns False if it was already off."""
        def action():
            if not self._backend.is_enabled():
                return False
            self._backend.disable()
            return True
        return self._logged("Disable firewall", action)

    def block_ip(self, raw_ip: str) -> str:
        """Block an IP address. Returns the cleaned address that was blocked."""
        def action():
            ip = validate_ip_for_blocking(raw_ip)
            if ip in self._normalized_blocked():
                raise RuleExistsError(f"{ip} is already blocked.")
            self._backend.block_ip(ip)
            return ip
        label = f"Block IP '{raw_ip}'"
        ip = self._logged(label, action)
        self._logger.info("Blocked %s", ip)
        return ip

    def unblock_ip(self, raw_ip: str) -> str:
        """Remove the block on an IP address. Returns the cleaned address."""
        def action():
            ip = normalize_ip(raw_ip)
            blocked = self._normalized_blocked()
            if ip not in blocked:
                raise RuleNotFoundError(f"{ip} is not in the blocked list, nothing to remove.")
            # Use the exact text the firewall stored for this entry.
            original = self._backend.get_blocked_ips()[blocked.index(ip)]
            self._backend.unblock_ip(original)
            return ip
        label = f"Unblock IP '{raw_ip}'"
        ip = self._logged(label, action)
        self._logger.info("Unblocked %s", ip)
        return ip
