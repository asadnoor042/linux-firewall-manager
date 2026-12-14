"""
validators.py - Checks that user input is valid and safe.

Nothing the user types is trusted. Every value passes through one of these
functions before it gets anywhere near the firewall.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

from firewall.exceptions import ValidationError

MAX_INPUT_LENGTH = 64

# An IP address or CIDR range can only contain these characters.
_ALLOWED_CHARACTERS = re.compile(r"^[0-9A-Fa-f:./]+$")

# Smallest "prefix" we allow for ranges. A smaller prefix = a bigger range.
# e.g. 10.0.0.0/8 is allowed, 0.0.0.0/1 (half the internet) is not.
_MIN_PREFIX = {4: 8, 6: 16}


def normalize_ip(text: str) -> str:
    """
    Check that `text` is a correctly written IPv4/IPv6 address (or CIDR range
    like 192.168.1.0/24) and return it in a standard, clean form.

    Raises ValidationError if it is not.
    """
    if not isinstance(text, str):
        raise ValidationError("Please type an IP address.")

    cleaned = text.strip()
    if not cleaned:
        raise ValidationError(
            "You did not type anything. Enter an IP address such as 192.168.1.50."
        )
    if len(cleaned) > MAX_INPUT_LENGTH:
        raise ValidationError("That input is far too long to be an IP address.")
    if not _ALLOWED_CHARACTERS.match(cleaned):
        raise ValidationError(
            f"'{cleaned}' contains characters that are not allowed. "
            "Use only digits, dots, colons and '/'."
        )

    try:
        if "/" in cleaned:
            network = ipaddress.ip_network(cleaned, strict=True)
            # A range with exactly one address (like /32) is just an address.
            if network.num_addresses == 1:
                return str(network.network_address)
            return str(network)
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        raise ValidationError(
            f"'{cleaned}' is not a valid IP address. "
            "Examples of valid input: 192.168.1.50, 10.0.0.0/24, 2001:db8::1"
        ) from None


def validate_ip_for_blocking(text: str) -> str:
    """
    Do everything normalize_ip() does, PLUS refuse addresses that would be
    dangerous or meaningless to block (loopback, 0.0.0.0, multicast, or a
    range so large it would cut off most of the internet).
    """
    normalized = normalize_ip(text)
    target = ipaddress.ip_network(normalized, strict=False)
    first = target.network_address

    if target.prefixlen == 0:
        raise ValidationError("Blocking every address (/0) is not allowed.")
    if target.prefixlen < _MIN_PREFIX[target.version]:
        raise ValidationError(
            f"The range {normalized} is too large to block safely "
            f"(prefix must be /{_MIN_PREFIX[target.version]} or longer)."
        )
    if first.is_loopback:
        raise ValidationError(
            f"{normalized} is a loopback address (this computer talking to "
            "itself). Blocking it would break local programs."
        )
    if first.is_unspecified:
        raise ValidationError(f"{normalized} is not a real host address.")
    if first.is_multicast:
        raise ValidationError(f"{normalized} is a multicast address and cannot be blocked.")

    return normalized


def parse_yes_no(text: str):
    """Return True for yes, False for no, None if the answer is not understood."""
    if not isinstance(text, str):
        return None
    answer = text.strip().lower()
    if answer in ("y", "yes"):
        return True
    if answer in ("n", "no"):
        return False
    return None


def parse_menu_choice(text: str, valid_choices: Iterable[str]) -> str:
    """Return the cleaned menu choice, or raise ValidationError if invalid."""
    valid = list(valid_choices)
    choice = text.strip() if isinstance(text, str) else ""
    if not choice:
        raise ValidationError("You did not choose anything. Type a number from the menu.")
    if choice not in valid:
        raise ValidationError(
            f"'{choice}' is not a menu option. Choose one of: {', '.join(valid)}."
        )
    return choice
