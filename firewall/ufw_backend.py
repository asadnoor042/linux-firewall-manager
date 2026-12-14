"""
ufw_backend.py - Controls the REAL UFW firewall.

UFW ("Uncomplicated Firewall") is the firewall tool that comes with Ubuntu.
We control it by running its commands from Python using `subprocess`
(the Python way of starting another program, like typing in a terminal).

UFW needs administrator rights, so when you are not root we put `sudo`
in front of every command.

SAFETY: commands are always passed as a LIST of words (never one long string
built from user text), so a malicious input can never run extra commands.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess

from config import COMMAND_TIMEOUT_SECONDS
from firewall.base import FirewallBackend
from firewall.exceptions import BackendError, UfwNotInstalledError

UFW_FALLBACK_PATH = "/usr/sbin/ufw"

# Matches lines from `ufw show added` such as:  ufw deny from 1.2.3.4
_BLOCK_RULE_PATTERN = re.compile(
    r"^ufw\s+(?:insert\s+\d+\s+)?deny\s+from\s+(\S+)(?:\s+to\s+any)?\s*$"
)


class UfwBackend(FirewallBackend):
    """Real firewall control through the `ufw` command."""

    name = "REAL mode (UFW)"
    is_real = True

    def __init__(self, runner=None):
        # `runner` is a function that runs one UFW command and returns its
        # output. Normal use: our own _run_ufw. Tests pass a fake one.
        self._runner = runner or self._run_ufw

    # ------------------------------------------------------------------ setup
    @staticmethod
    def _find_ufw():
        """Return the path to the ufw program, or None if not installed."""
        found = shutil.which("ufw")
        if found:
            return found
        if os.path.exists(UFW_FALLBACK_PATH):
            return UFW_FALLBACK_PATH
        return None

    @staticmethod
    def _needs_sudo() -> bool:
        """True if we are not already running as the administrator (root)."""
        return hasattr(os, "geteuid") and os.geteuid() != 0

    @staticmethod
    def build_command(ufw_path: str, args: list) -> list:
        """Build the full command list, adding `sudo` when needed."""
        command = [ufw_path] + list(args)
        if UfwBackend._needs_sudo():
            command = ["sudo"] + command
        return command

    def prepare(self) -> None:
        """Check UFW exists and ask for the sudo password once, up front."""
        if self._find_ufw() is None:
            raise UfwNotInstalledError(
                "UFW is not installed. Install it with:  sudo apt install ufw\n"
                "   (or start the program in safe mode:  ./run.sh --demo)"
            )
        if self._needs_sudo():
            if shutil.which("sudo") is None:
                raise BackendError("The 'sudo' command was not found on this system.")
            print("Administrator rights are needed to control the firewall.")
            print("Please enter your Ubuntu password if asked (nothing shows while typing).")
            try:
                code = subprocess.run(["sudo", "-v"]).returncode
            except OSError as exc:
                raise BackendError(f"Could not run sudo: {exc}") from None
            if code != 0:
                raise BackendError("Could not get administrator (sudo) rights.")

    # -------------------------------------------------------- running commands
    def _run_ufw(self, args: list) -> str:
        """Run one ufw command and return what it printed."""
        ufw_path = self._find_ufw()
        if ufw_path is None:
            raise UfwNotInstalledError("UFW is not installed (sudo apt install ufw).")

        command = self.build_command(ufw_path, args)
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=COMMAND_TIMEOUT_SECONDS,
                check=False,
            )
        except FileNotFoundError:
            raise UfwNotInstalledError("UFW or sudo could not be found.") from None
        except subprocess.TimeoutExpired:
            raise BackendError(
                "The firewall command took too long and was stopped "
                "(was sudo waiting for a password?)."
            ) from None
        except OSError as exc:
            raise BackendError(f"Could not run the firewall command: {exc}") from None

        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()
            if not detail:
                detail = f"exit code {completed.returncode}"
            raise BackendError(f"UFW command failed: {detail}")
        return completed.stdout

    # ------------------------------------------------------ the public methods
    def is_enabled(self) -> bool:
        return "Status: active" in self._runner(["status"])

    def get_status(self) -> str:
        return self._runner(["status", "verbose"]).strip()

    def list_rules(self) -> str:
        return self._runner(["status", "numbered"]).strip()

    def enable(self) -> None:
        # --force skips UFW's own "are you sure?" question, because our menu
        # has already asked the user for confirmation.
        self._runner(["--force", "enable"])

    def disable(self) -> None:
        self._runner(["disable"])

    def _added_rule_lines(self) -> list:
        """Rules the user added, as UFW prints them (works even if UFW is off)."""
        output = self._runner(["show", "added"])
        return [line.strip() for line in output.splitlines() if line.strip().startswith("ufw ")]

    def get_blocked_ips(self) -> list:
        blocked = []
        for line in self._added_rule_lines():
            match = _BLOCK_RULE_PATTERN.match(line)
            if match:
                blocked.append(match.group(1))
        return blocked

    def block_ip(self, ip: str) -> None:
        # If other rules exist, try to put the block at position 1 so that it
        # is checked FIRST (UFW uses the first rule that matches). If UFW
        # refuses (e.g. IPv6 numbering), fall back to a normal append.
        if self._added_rule_lines():
            try:
                self._runner(["insert", "1", "deny", "from", ip])
                return
            except BackendError:
                pass
        self._runner(["deny", "from", ip])

    def unblock_ip(self, ip: str) -> None:
        self._runner(["delete", "deny", "from", ip])
