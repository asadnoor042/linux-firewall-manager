"""
test_firewall.py - Automatic tests for the Linux Firewall Manager.

Run them with:      python3 -m unittest -v test_firewall
or:                 ./run.sh --test

IMPORTANT: these tests NEVER touch your real firewall. They use either the
simulated DemoBackend (with a temporary file) or a fake command runner.
"""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from firewall.cli import FirewallCLI
from firewall.demo_backend import DemoBackend
from firewall.exceptions import (
    BackendError,
    RuleExistsError,
    RuleNotFoundError,
    UfwNotInstalledError,
    ValidationError,
)
from firewall.logger import read_recent_log, setup_logging
from firewall.manager import FirewallManager
from firewall.ufw_backend import UfwBackend
from firewall.validators import (
    normalize_ip,
    parse_menu_choice,
    parse_yes_no,
    validate_ip_for_blocking,
)


# ================================================================ validators
class TestValidators(unittest.TestCase):
    def test_valid_ipv4(self):
        self.assertEqual(normalize_ip("192.168.1.50"), "192.168.1.50")

    def test_spaces_are_trimmed(self):
        self.assertEqual(normalize_ip("  10.0.0.5  "), "10.0.0.5")

    def test_valid_ipv6_is_compressed(self):
        self.assertEqual(normalize_ip("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8::1")

    def test_valid_cidr_range(self):
        self.assertEqual(normalize_ip("192.168.1.0/24"), "192.168.1.0/24")

    def test_single_host_cidr_becomes_plain_address(self):
        self.assertEqual(normalize_ip("1.2.3.4/32"), "1.2.3.4")

    def test_invalid_inputs_are_rejected(self):
        bad_values = [
            "", "   ", "abc", "256.1.1.1", "1.2.3", "1.2.3.4.5", "1.2.3.-4",
            "192.168.1.1; rm -rf /", "$(whoami)", "1.2.3.4 5.6.7.8",
            "192.168.1.5/24",       # host bits set
            "1.2.3.4/33", "fe80::1%eth0", "a" * 200, None, 12345,
        ]
        for value in bad_values:
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    normalize_ip(value)

    def test_blocking_rejects_dangerous_targets(self):
        dangerous = [
            "127.0.0.1", "127.0.0.0/8", "::1", "0.0.0.0", "::",
            "224.0.0.1", "0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/4",
        ]
        for value in dangerous:
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    validate_ip_for_blocking(value)

    def test_blocking_accepts_normal_targets(self):
        for value in ["8.8.4.4", "10.0.0.0/8", "203.0.113.0/24", "2001:db8::1"]:
            with self.subTest(value=value):
                self.assertEqual(validate_ip_for_blocking(value), normalize_ip(value))

    def test_parse_yes_no(self):
        for yes in ["y", "Y", "yes", " YES "]:
            self.assertIs(parse_yes_no(yes), True)
        for no in ["n", "N", "no", " No "]:
            self.assertIs(parse_yes_no(no), False)
        for unclear in ["", "maybe", "yep", None]:
            self.assertIsNone(parse_yes_no(unclear))

    def test_parse_menu_choice(self):
        self.assertEqual(parse_menu_choice(" 3 ", ["0", "3"]), "3")
        for bad in ["", "9", "abc", None]:
            with self.assertRaises(ValidationError):
                parse_menu_choice(bad, ["0", "3"])


# =============================================================== demo backend
class TestDemoBackend(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_file = Path(self._tmp.name) / "state.json"
        self.backend = DemoBackend(self.state_file)

    def tearDown(self):
        self._tmp.cleanup()

    def test_starts_disabled_and_empty(self):
        self.assertFalse(self.backend.is_enabled())
        self.assertEqual(self.backend.get_blocked_ips(), [])
        self.assertEqual(self.backend.get_status(), "Status: inactive")

    def test_enable_and_disable(self):
        self.backend.enable()
        self.assertTrue(self.backend.is_enabled())
        self.assertIn("Status: active", self.backend.get_status())
        self.backend.disable()
        self.assertFalse(self.backend.is_enabled())

    def test_block_and_unblock(self):
        self.backend.enable()
        self.backend.block_ip("1.2.3.4")
        self.assertEqual(self.backend.get_blocked_ips(), ["1.2.3.4"])
        self.assertIn("1.2.3.4", self.backend.list_rules())
        self.backend.unblock_ip("1.2.3.4")
        self.assertEqual(self.backend.get_blocked_ips(), [])

    def test_state_is_remembered_between_runs(self):
        self.backend.enable()
        self.backend.block_ip("5.6.7.8")
        second_run = DemoBackend(self.state_file)
        self.assertTrue(second_run.is_enabled())
        self.assertEqual(second_run.get_blocked_ips(), ["5.6.7.8"])

    def test_corrupt_state_file_is_ignored(self):
        self.state_file.write_text("{ this is not json", encoding="utf-8")
        backend = DemoBackend(self.state_file)
        self.assertFalse(backend.is_enabled())
        self.assertEqual(backend.get_blocked_ips(), [])

    def test_wrong_shape_state_file_is_ignored(self):
        self.state_file.write_text('{"enabled": "yes", "blocked": 5}', encoding="utf-8")
        self.assertEqual(DemoBackend(self.state_file).get_blocked_ips(), [])

    def test_reset(self):
        self.backend.enable()
        self.backend.block_ip("1.2.3.4")
        self.backend.reset()
        self.assertFalse(self.backend.is_enabled())
        self.assertEqual(self.backend.get_blocked_ips(), [])


# ================================================================== manager
class TestManager(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        backend = DemoBackend(Path(self._tmp.name) / "state.json")
        self.manager = FirewallManager(backend, own_addresses=lambda: {"192.168.1.20"})

    def tearDown(self):
        self._tmp.cleanup()

    def test_enable_twice(self):
        self.assertTrue(self.manager.enable_firewall())
        self.assertFalse(self.manager.enable_firewall())   # already on
        self.assertTrue(self.manager.is_enabled())

    def test_disable_twice(self):
        self.manager.enable_firewall()
        self.assertTrue(self.manager.disable_firewall())
        self.assertFalse(self.manager.disable_firewall())  # already off

    def test_block_returns_clean_address(self):
        self.assertEqual(self.manager.block_ip("  8.8.8.8 "), "8.8.8.8")
        self.assertEqual(self.manager.get_blocked_ips(), ["8.8.8.8"])

    def test_block_duplicate_raises(self):
        self.manager.block_ip("8.8.8.8")
        with self.assertRaises(RuleExistsError):
            self.manager.block_ip("8.8.8.8")

    def test_block_invalid_raises(self):
        with self.assertRaises(ValidationError):
            self.manager.block_ip("not-an-ip")
        with self.assertRaises(ValidationError):
            self.manager.block_ip("127.0.0.1")
        self.assertEqual(self.manager.get_blocked_ips(), [])

    def test_unblock(self):
        self.manager.block_ip("8.8.8.8")
        self.assertEqual(self.manager.unblock_ip("8.8.8.8"), "8.8.8.8")
        self.assertEqual(self.manager.get_blocked_ips(), [])

    def test_unblock_missing_raises(self):
        with self.assertRaises(RuleNotFoundError):
            self.manager.unblock_ip("9.9.9.9")

    def test_unblock_invalid_raises(self):
        with self.assertRaises(ValidationError):
            self.manager.unblock_ip("hello")

    def test_ipv6_block_and_unblock(self):
        self.manager.block_ip("2001:0db8::0001")
        self.assertTrue(self.manager.is_blocked("2001:db8::1"))
        self.manager.unblock_ip("2001:db8::1")
        self.assertFalse(self.manager.is_blocked("2001:db8::1"))

    def test_is_own_address(self):
        self.assertTrue(self.manager.is_own_address("192.168.1.20"))
        self.assertTrue(self.manager.is_own_address("192.168.1.0/24"))
        self.assertFalse(self.manager.is_own_address("8.8.8.8"))

    def test_actions_are_logged(self):
        with tempfile.TemporaryDirectory() as folder:
            log_file = Path(folder) / "test.log"
            setup_logging(log_file)
            try:
                self.manager.block_ip("8.8.8.8")
                lines = read_recent_log(10, log_file)
            finally:
                import logging
                logger = logging.getLogger("firewall_manager")
                for handler in list(logger.handlers):
                    if isinstance(handler, logging.FileHandler):
                        handler.close()
                        logger.removeHandler(handler)
        self.assertTrue(any("8.8.8.8" in line for line in lines))


# ============================================================== UFW backend
class FakeUfw:
    """A pretend `ufw` that records the commands it was given."""

    def __init__(self, added_output="Added user rules (see 'ufw status' for running firewall):\n(None)",
                 status_output="Status: inactive", fail_insert=False):
        self.calls = []
        self.added_output = added_output
        self.status_output = status_output
        self.fail_insert = fail_insert

    def __call__(self, args):
        self.calls.append(list(args))
        if args == ["show", "added"]:
            return self.added_output
        if args and args[0] == "status":
            return self.status_output
        if self.fail_insert and args[:1] == ["insert"]:
            raise BackendError("Invalid position")
        return ""


class TestUfwBackend(unittest.TestCase):
    def test_enable_disable_commands(self):
        fake = FakeUfw()
        backend = UfwBackend(runner=fake)
        backend.enable()
        backend.disable()
        self.assertEqual(fake.calls, [["--force", "enable"], ["disable"]])

    def test_status_commands(self):
        fake = FakeUfw(status_output="Status: active\n")
        backend = UfwBackend(runner=fake)
        self.assertTrue(backend.is_enabled())
        backend.get_status()
        backend.list_rules()
        self.assertEqual(fake.calls, [["status"], ["status", "verbose"], ["status", "numbered"]])

    def test_inactive_status_is_not_enabled(self):
        self.assertFalse(UfwBackend(runner=FakeUfw(status_output="Status: inactive")).is_enabled())

    def test_block_with_no_existing_rules_appends(self):
        fake = FakeUfw()
        UfwBackend(runner=fake).block_ip("1.2.3.4")
        self.assertEqual(fake.calls[-1], ["deny", "from", "1.2.3.4"])

    def test_block_with_existing_rules_inserts_first(self):
        fake = FakeUfw(added_output="Added user rules:\nufw allow 22/tcp")
        UfwBackend(runner=fake).block_ip("1.2.3.4")
        self.assertEqual(fake.calls[-1], ["insert", "1", "deny", "from", "1.2.3.4"])

    def test_block_falls_back_when_insert_fails(self):
        fake = FakeUfw(added_output="Added user rules:\nufw allow 22/tcp", fail_insert=True)
        UfwBackend(runner=fake).block_ip("2001:db8::1")
        self.assertEqual(fake.calls[-1], ["deny", "from", "2001:db8::1"])

    def test_unblock_command(self):
        fake = FakeUfw()
        UfwBackend(runner=fake).unblock_ip("1.2.3.4")
        self.assertEqual(fake.calls, [["delete", "deny", "from", "1.2.3.4"]])

    def test_blocked_ips_are_parsed(self):
        added = (
            "Added user rules (see 'ufw status' for running firewall):\n"
            "ufw allow 22/tcp\n"
            "ufw deny from 1.2.3.4\n"
            "ufw deny from 10.0.0.0/24 to any\n"
            "ufw deny from 2001:db8::1\n"
            "ufw deny from 5.5.5.5 to any port 80\n"   # port rule: NOT an IP block
        )
        blocked = UfwBackend(runner=FakeUfw(added_output=added)).get_blocked_ips()
        self.assertEqual(blocked, ["1.2.3.4", "10.0.0.0/24", "2001:db8::1"])

    def test_sudo_is_added_for_normal_users(self):
        with mock.patch("os.geteuid", return_value=1000, create=True):
            self.assertEqual(UfwBackend.build_command("/usr/sbin/ufw", ["status"]),
                             ["sudo", "/usr/sbin/ufw", "status"])

    def test_sudo_is_not_added_for_root(self):
        with mock.patch("os.geteuid", return_value=0, create=True):
            self.assertEqual(UfwBackend.build_command("/usr/sbin/ufw", ["status"]),
                             ["/usr/sbin/ufw", "status"])

    def test_failed_command_raises_backend_error(self):
        done = subprocess.CompletedProcess(["ufw"], 1, stdout="", stderr="ERROR: bad rule")
        with mock.patch.object(UfwBackend, "_find_ufw", return_value="/usr/sbin/ufw"), \
             mock.patch("subprocess.run", return_value=done):
            with self.assertRaises(BackendError) as ctx:
                UfwBackend().enable()
        self.assertIn("bad rule", str(ctx.exception))

    def test_timeout_raises_backend_error(self):
        with mock.patch.object(UfwBackend, "_find_ufw", return_value="/usr/sbin/ufw"), \
             mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("ufw", 1)):
            with self.assertRaises(BackendError):
                UfwBackend().disable()

    def test_ufw_missing_raises(self):
        with mock.patch.object(UfwBackend, "_find_ufw", return_value=None):
            with self.assertRaises(UfwNotInstalledError):
                UfwBackend().enable()
            with self.assertRaises(UfwNotInstalledError):
                UfwBackend().prepare()

    def test_command_is_a_list_never_a_shell_string(self):
        done = subprocess.CompletedProcess(["ufw"], 0, stdout="", stderr="")
        with mock.patch.object(UfwBackend, "_find_ufw", return_value="/usr/sbin/ufw"), \
             mock.patch("subprocess.run", return_value=done) as run:
            UfwBackend().unblock_ip("1.2.3.4")
        command = run.call_args[0][0]
        self.assertIsInstance(command, list)
        self.assertNotIn("shell", run.call_args[1])


# ===================================================================== CLI
class ScriptedConsole:
    """Pretends to be a person typing answers, and records everything printed."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.output = []

    def input(self, prompt=""):
        self.output.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)

    def print(self, text=""):
        self.output.append(str(text))

    @property
    def text(self):
        return "\n".join(self.output)


class TestCLI(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.backend = DemoBackend(Path(self._tmp.name) / "state.json")
        self.manager = FirewallManager(self.backend, own_addresses=lambda: set())

    def tearDown(self):
        self._tmp.cleanup()

    def run_cli(self, answers):
        console = ScriptedConsole(answers)
        code = FirewallCLI(self.manager, console.input, console.print).run()
        return code, console

    def test_exit(self):
        code, console = self.run_cli(["0"])
        self.assertEqual(code, 0)
        self.assertIn("Goodbye", console.text)

    def test_end_of_input_exits_cleanly(self):
        code, _ = self.run_cli([])
        self.assertEqual(code, 0)

    def test_invalid_menu_choice(self):
        _, console = self.run_cli(["99", "abc", "", "0"])
        self.assertIn("not a menu option", console.text)
        self.assertIn("did not choose anything", console.text)

    def test_status_shows_inactive(self):
        _, console = self.run_cli(["1", "0"])
        self.assertIn("Status: inactive", console.text)

    def test_enable_with_confirmation(self):
        self.run_cli(["6", "y", "0"])
        self.assertTrue(self.backend.is_enabled())

    def test_enable_declined(self):
        self.run_cli(["6", "n", "0"])
        self.assertFalse(self.backend.is_enabled())

    def test_confirmation_repeats_until_valid(self):
        _, console = self.run_cli(["6", "maybe", "", "y", "0"])
        self.assertIn("Please type 'y'", console.text)
        self.assertTrue(self.backend.is_enabled())

    def test_disable_with_confirmation(self):
        self.backend.enable()
        self.run_cli(["7", "yes", "0"])
        self.assertFalse(self.backend.is_enabled())

    def test_disable_declined(self):
        self.backend.enable()
        self.run_cli(["7", "no", "0"])
        self.assertTrue(self.backend.is_enabled())

    def test_block_flow(self):
        _, console = self.run_cli(["3", "203.0.113.9", "y", "5", "0"])
        self.assertEqual(self.backend.get_blocked_ips(), ["203.0.113.9"])
        self.assertIn("now blocked", console.text)

    def test_block_declined(self):
        self.run_cli(["3", "203.0.113.9", "n", "0"])
        self.assertEqual(self.backend.get_blocked_ips(), [])

    def test_block_invalid_ip_shows_error(self):
        _, console = self.run_cli(["3", "999.1.1.1", "0"])
        self.assertIn("not a valid IP address", console.text)
        self.assertEqual(self.backend.get_blocked_ips(), [])

    def test_block_cancel_with_empty_input(self):
        _, console = self.run_cli(["3", "", "0"])
        self.assertIn("Cancelled", console.text)

    def test_block_duplicate_message(self):
        self.backend.block_ip("203.0.113.9")
        _, console = self.run_cli(["3", "203.0.113.9", "0"])
        self.assertIn("already blocked", console.text)

    def test_unblock_flow(self):
        self.backend.block_ip("203.0.113.9")
        _, console = self.run_cli(["4", "203.0.113.9", "y", "0"])
        self.assertEqual(self.backend.get_blocked_ips(), [])
        self.assertIn("no longer blocked", console.text)

    def test_unblock_not_blocked_message(self):
        _, console = self.run_cli(["4", "203.0.113.9", "0"])
        self.assertIn("is not blocked", console.text)

    def test_view_blocked_lists(self):
        self.backend.block_ip("203.0.113.9")
        _, console = self.run_cli(["5", "0"])
        self.assertIn("203.0.113.9", console.text)

    def test_view_blocked_empty(self):
        _, console = self.run_cli(["5", "0"])
        self.assertIn("No IP addresses are blocked", console.text)

    def test_backend_error_does_not_crash_menu(self):
        with mock.patch.object(self.backend, "get_status", side_effect=BackendError("boom")):
            code, console = self.run_cli(["1", "0"])
        self.assertEqual(code, 0)
        self.assertIn("boom", console.text)

    def test_unexpected_error_does_not_crash_menu(self):
        with mock.patch.object(self.backend, "get_status", side_effect=RuntimeError("weird")):
            code, console = self.run_cli(["1", "0"])
        self.assertEqual(code, 0)
        self.assertIn("unexpected", console.text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
