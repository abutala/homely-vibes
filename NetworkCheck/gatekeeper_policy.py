#!/usr/bin/env python3
"""Which clients the gatekeeper blocks. Pure: no network, no clock, no I/O.

The whole risk of the gatekeeper is a wrong block -- a household device that
drops off the network until a human notices. So every rule here leans toward
"block nothing and say so": an empty allowlist, a bad interface config, an
enforced network that looks empty, and more strangers in one tick than the cap
all refuse the whole tick.
"""

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import Any, Optional

IOT_INTERFACE = "iot"
# The Deco's `interface` values. Config names anything else -> block nothing.
KNOWN_INTERFACES = frozenset({"main", "guest", IOT_INTERFACE})
_HEX12 = re.compile(r"^[0-9A-F]{12}$")


def canonical_mac(raw: object) -> str:
    """``AA-BB-CC-DD-EE-FF`` from any separator or case. Raises on anything else.

    A non-string is rejected outright: YAML reads an unquoted all-digit MAC
    written with colons as a base-60 integer, which would silently stop matching.
    """
    if not isinstance(raw, str):
        raise ValueError(f"MAC must be a quoted string, got {type(raw).__name__}: {raw!r}")
    digits = raw.replace(":", "").replace("-", "").upper()
    if not _HEX12.match(digits):
        raise ValueError(f"Not a MAC address: {raw!r}")
    return "-".join(digits[i : i + 2] for i in range(0, 12, 2))


def canonical_allowlist(raw: list[object]) -> frozenset[str]:
    """The allowlist as canonical MACs. One malformed entry fails the whole load."""
    return frozenset(canonical_mac(entry) for entry in raw)


@dataclass(frozen=True)
class Plan:
    """What one tick will do.

    ``refusal`` set means block nothing this tick; ``strangers`` still lists who
    would have been blocked so the alert can name them.
    """

    to_block: list[dict[str, Any]] = field(default_factory=list)
    strangers: list[dict[str, Any]] = field(default_factory=list)
    # Unknown on an enforced (or shadow) network but also on a network that is
    # not enforced (or not guarded), or wired. The blocklist is mesh-wide by MAC, so a block would
    # also cut it there.
    shared: list[dict[str, Any]] = field(default_factory=list)
    # Unknown on a shadow network: would be blocked there, only reported.
    shadow: list[dict[str, Any]] = field(default_factory=list)
    refusal: Optional[str] = None


def _is_live_wireless(client: dict[str, Any]) -> bool:
    return bool(client.get("online", True)) and client.get("connection_type") != "wired"


def interface_error(enforce: frozenset[str], shadow: frozenset[str]) -> Optional[str]:
    """Why this interface config is unsafe to act on, or None."""
    if not enforce:
        return "no enforced interface"
    unknown = sorted((enforce | shadow) - KNOWN_INTERFACES)
    if unknown:
        return f"unknown interface(s) {unknown}"
    both = sorted(enforce & shadow)
    if both:
        return f"interface(s) {both} both enforced and shadowed"
    return None


def _unknown_on(
    clients: list[dict[str, Any]],
    interfaces: frozenset[str],
    allowed: frozenset[str],
    blocked: frozenset[str],
) -> list[dict[str, Any]]:
    """Live wireless clients on `interfaces` not allowed or blocked, one row per MAC."""
    rows: dict[str, dict[str, Any]] = {}
    for c in clients:
        mac = canonical_mac(c["mac"])
        if (
            c.get("interface") in interfaces
            and _is_live_wireless(c)
            and mac not in allowed
            and mac not in blocked
        ):
            rows.setdefault(mac, c)
    return list(rows.values())


def plan_blocks(
    clients: list[dict[str, Any]],
    allowed: frozenset[str],
    blocked: frozenset[str],
    max_blocks: int,
    enforce: frozenset[str] = frozenset({IOT_INTERFACE}),
    shadow: frozenset[str] = frozenset(),
    max_unknown_share: float = 0.0,
) -> Plan:
    """Decide this tick's blocks from one client list and one blocklist.

    `enforce` networks get their strangers blocked; `shadow` networks only get
    them reported. Every other network is never touched.

    More strangers than `max_blocks` refuses the whole tick only when they are
    also more than `max_unknown_share` of the live wireless clients on the
    enforced networks: that looks like a broken allowlist. Fewer looks like
    intruders (perhaps spoofing several MACs to trip the cap), so the first
    `max_blocks` are blocked and the rest wait for the next tick.
    """
    if not allowed:
        return Plan(refusal="the allowlist is empty")
    bad = interface_error(enforce, shadow)
    if bad:
        return Plan(refusal=bad)

    clients = [c for c in clients if c.get("mac")]
    for iface in sorted(enforce):
        if not any(c.get("interface") == iface for c in clients):
            return Plan(refusal=f"no clients on the {iface} network (interface renamed?)")

    # The blocklist is mesh-wide by MAC: a block also cuts every other network.
    # Wired rows count on any network: the gatekeeper never blocks a wired client.
    elsewhere = {
        canonical_mac(c["mac"])
        for c in clients
        if c.get("interface") not in enforce or c.get("connection_type") == "wired"
    }
    unknown = _unknown_on(clients, enforce, allowed, blocked)
    seen = {canonical_mac(c["mac"]) for c in unknown}
    # A shadow stranger previews what enforcing its network would do: a MAC also
    # on a network outside enforce and shadow, or wired, would be shared, not blocked.
    guarded = enforce | shadow
    outside = {
        canonical_mac(c["mac"])
        for c in clients
        if c.get("interface") not in guarded or c.get("connection_type") == "wired"
    }
    shadow_unknown = [
        c
        for c in _unknown_on(clients, shadow, allowed, blocked)
        if canonical_mac(c["mac"]) not in seen
    ]
    shadowed = [c for c in shadow_unknown if canonical_mac(c["mac"]) not in outside]
    shared = sorted(
        [c for c in unknown if canonical_mac(c["mac"]) in elsewhere]
        + [c for c in shadow_unknown if canonical_mac(c["mac"]) in outside],
        key=lambda c: canonical_mac(c["mac"]),
    )
    strangers = [c for c in unknown if canonical_mac(c["mac"]) not in elsewhere]

    live = sum(1 for c in clients if c.get("interface") in enforce and _is_live_wireless(c))
    if len(strangers) > max_blocks and len(strangers) > max_unknown_share * live:
        return Plan(
            strangers=strangers,
            shared=shared,
            shadow=shadowed,
            refusal=f"{len(strangers)} unknown devices is more than the cap of {max_blocks}",
        )
    strangers.sort(key=lambda c: canonical_mac(c["mac"]))
    return Plan(
        to_block=strangers[:max_blocks], strangers=strangers, shared=shared, shadow=shadowed
    )


def decode_name(raw: object) -> str:
    """Client names arrive base64-encoded; fall back to the raw value."""
    try:
        return base64.b64decode(str(raw), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return str(raw)
