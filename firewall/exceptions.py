"""
exceptions.py - Our own error types.

Using custom errors lets every layer of the program say exactly what went
wrong, and lets the menu show a friendly message instead of a Python crash.

            FirewallError            (parent of all our errors)
                 |
   +-------------+-----------------+-----------------+
   |             |                 |                 |
ValidationError  BackendError   RuleExistsError  RuleNotFoundError
                     |
              UfwNotInstalledError
"""

from __future__ import annotations


class FirewallError(Exception):
    """Base class for every error raised by this program."""


class ValidationError(FirewallError):
    """The user typed something that is not acceptable."""


class BackendError(FirewallError):
    """The firewall (UFW or the demo) failed to do what we asked."""


class UfwNotInstalledError(BackendError):
    """UFW is not installed on this computer."""


class RuleExistsError(FirewallError):
    """We tried to block an IP address that is already blocked."""


class RuleNotFoundError(FirewallError):
    """We tried to unblock an IP address that is not blocked."""
