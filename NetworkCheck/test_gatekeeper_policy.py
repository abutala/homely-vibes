"""Tests for the IoT gatekeeper's block policy. Pure function, so no fakes."""

from typing import Any

import pytest

from NetworkCheck.gatekeeper_policy import Plan, canonical_allowlist, canonical_mac, plan_blocks

KNOWN = "AA-AA-AA-AA-AA-01"
STRANGER = "BB-BB-BB-BB-BB-02"
OTHER = "CC-CC-CC-CC-CC-03"


def client(mac: str, interface: str = "iot", **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "mac": mac,
        "interface": interface,
        "connection_type": "band2_4",
        "online": True,
        "client_type": "phone",
    }
    row.update(extra)
    return row


def plan(clients: list[dict[str, Any]], blocked: frozenset[str] = frozenset(), cap: int = 3):  # type: ignore[no-untyped-def]
    return plan_blocks(clients, frozenset({KNOWN}), blocked, cap)


class TestCanonicalMac:
    @pytest.mark.parametrize(
        "raw", ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabbccddeeff", "Aa-bB:cc-DD:ee-FF"]
    )
    def test_any_separator_or_case(self, raw: str) -> None:
        assert canonical_mac(raw) == "AA-BB-CC-DD-EE-FF"

    @pytest.mark.parametrize(
        "raw", ["", "AA-BB-CC-DD-EE", "GG-BB-CC-DD-EE-FF", "AA-BB-CC-DD-EE-FF-00"]
    )
    def test_malformed_raises(self, raw: str) -> None:
        with pytest.raises(ValueError):
            canonical_mac(raw)

    def test_a_number_is_rejected(self) -> None:
        """YAML reads an unquoted all-digit MAC with colons as a base-60 int."""
        with pytest.raises(ValueError, match="quoted string"):
            canonical_mac(374_865_225_011)

    def test_one_bad_entry_fails_the_whole_allowlist(self) -> None:
        with pytest.raises(ValueError):
            canonical_allowlist([KNOWN, "not-a-mac"])


class TestPlan:
    def test_blocks_a_stranger_on_the_iot_network(self) -> None:
        result = plan([client(KNOWN), client(STRANGER)])
        assert [c["mac"] for c in result.to_block] == [STRANGER]
        assert result.refusal is None

    def test_matches_the_allowlist_across_formats(self) -> None:
        assert plan([client("aa:aa:aa:aa:aa:01")]).to_block == []

    def test_never_touches_the_main_or_guest_network(self) -> None:
        result = plan([client(KNOWN), client(STRANGER, "main"), client(OTHER, "guest")])
        assert result.to_block == []

    def test_an_unknown_interface_value_is_never_blocked(self) -> None:
        assert plan([client(KNOWN), client(STRANGER, "mlo")]).to_block == []

    def test_skips_already_blocked_offline_and_wired_clients(self) -> None:
        clients = [
            client(KNOWN),
            client(STRANGER),
            client(OTHER, online=False),
            client("DD-DD-DD-DD-DD-04", connection_type="wired"),
        ]
        assert plan(clients, blocked=frozenset({STRANGER})).to_block == []

    def test_a_mac_also_on_another_network_is_reported_not_blocked(self) -> None:
        """The blocklist is mesh-wide, so this block would also cut main."""
        result = plan([client(KNOWN), client(STRANGER), client(STRANGER, "main")])
        assert result.to_block == []
        assert [c["mac"] for c in result.shared] == [STRANGER]

    def test_an_empty_allowlist_blocks_nothing(self) -> None:
        result = plan_blocks([client(STRANGER)], frozenset(), frozenset(), 3)
        assert result.to_block == []
        assert result.refusal == "the allowlist is empty"

    def test_an_empty_iot_network_blocks_nothing(self) -> None:
        result = plan([client(STRANGER, "main")])
        assert result.refusal is not None and "no clients on the iot network" in result.refusal

    def test_more_strangers_than_the_cap_blocks_none(self) -> None:
        strangers = [client(f"BB-BB-BB-BB-BB-{i:02X}") for i in range(4)]
        result = plan([client(KNOWN), *strangers], cap=3)
        assert result.to_block == []
        assert len(result.strangers) == 4
        assert result.refusal is not None and "cap of 3" in result.refusal

    def test_exactly_the_cap_is_blocked(self) -> None:
        strangers = [client(f"BB-BB-BB-BB-BB-{i:02X}") for i in range(3)]
        assert len(plan([client(KNOWN), *strangers], cap=3).to_block) == 3

    def test_a_client_without_a_mac_is_ignored(self) -> None:
        assert plan([client(KNOWN), {"interface": "iot"}]).to_block == []


def plan_on(
    clients: list[dict[str, Any]],
    enforce: frozenset[str] = frozenset({"iot"}),
    shadow: frozenset[str] = frozenset(),
    cap: int = 3,
) -> Plan:
    return plan_blocks(clients, frozenset({KNOWN}), frozenset(), cap, enforce, shadow)


class TestInterfaces:
    def test_a_stranger_on_a_shadow_network_is_reported_not_blocked(self) -> None:
        result = plan_on([client(KNOWN), client(STRANGER, "main")], shadow=frozenset({"main"}))
        assert result.to_block == []
        assert [c["mac"] for c in result.shadow] == [STRANGER]

    def test_an_enforced_main_network_blocks_its_strangers(self) -> None:
        clients = [client(KNOWN), client(STRANGER, "main")]
        result = plan_on(clients, enforce=frozenset({"iot", "main"}))
        assert [c["mac"] for c in result.to_block] == [STRANGER]

    def test_a_mac_on_iot_and_a_shadow_network_is_shared_not_blocked(self) -> None:
        """The block is mesh-wide: it would cut the shadow network too."""
        clients = [client(KNOWN), client(STRANGER), client(STRANGER, "main")]
        result = plan_on(clients, shadow=frozenset({"main"}))
        assert result.to_block == []
        assert [c["mac"] for c in result.shared] == [STRANGER]
        assert result.shadow == []

    def test_a_mac_on_two_enforced_networks_is_blocked_once(self) -> None:
        clients = [client(KNOWN), client(STRANGER), client(STRANGER, "main")]
        result = plan_on(clients, enforce=frozenset({"iot", "main"}))
        assert [c["mac"] for c in result.to_block] == [STRANGER]

    def test_a_mac_also_wired_on_an_enforced_network_is_shared(self) -> None:
        clients = [
            client(KNOWN),
            client(STRANGER),
            client(STRANGER, "main", connection_type="wired"),
        ]
        result = plan_on(clients, enforce=frozenset({"iot", "main"}))
        assert result.to_block == []
        assert [c["mac"] for c in result.shared] == [STRANGER]

    def test_a_shadow_stranger_also_on_guest_previews_as_shared(self) -> None:
        """Enforcing main would not block it (mesh-wide), so shadow must not say it would."""
        clients = [client(KNOWN), client(STRANGER, "main"), client(STRANGER, "guest")]
        result = plan_on(clients, shadow=frozenset({"main"}))
        assert result.shadow == []
        assert [c["mac"] for c in result.shared] == [STRANGER]

    def test_the_guest_network_is_never_touched_by_default(self) -> None:
        result = plan_on([client(KNOWN), client(STRANGER, "guest")], shadow=frozenset({"main"}))
        assert result.to_block == [] and result.shadow == []

    def test_shadow_strangers_do_not_count_toward_the_cap(self) -> None:
        shadows = [client(f"DD-DD-DD-DD-DD-{i:02X}", "main") for i in range(5)]
        result = plan_on([client(KNOWN), client(STRANGER), *shadows], shadow=frozenset({"main"}))
        assert [c["mac"] for c in result.to_block] == [STRANGER]
        assert len(result.shadow) == 5

    def test_an_empty_enforced_network_blocks_nothing(self) -> None:
        result = plan_on([client(KNOWN)], enforce=frozenset({"iot", "main"}))
        assert result.refusal is not None and "no clients on the main network" in result.refusal

    @pytest.mark.parametrize(
        "enforce,shadow",
        [
            ({"iot", "nosuchnet"}, set()),
            ({"iot"}, {"nosuchnet"}),
            ({"iot", "main"}, {"main"}),
            (set(), set()),
        ],
    )
    def test_a_bad_interface_config_blocks_nothing(
        self, enforce: set[str], shadow: set[str]
    ) -> None:
        result = plan_on([client(KNOWN), client(STRANGER)], frozenset(enforce), frozenset(shadow))
        assert result.to_block == [] and result.refusal is not None


class TestCapShare:
    def test_a_few_strangers_among_many_known_block_up_to_the_cap(self) -> None:
        """4 spoofed MACs must not stop the gatekeeper: block 3 now, the rest next tick."""
        known = [client(f"AA-AA-AA-AA-00-{i:02X}") for i in range(20)]
        strangers = [client(f"BB-BB-BB-BB-BB-{i:02X}") for i in range(4)]
        allowed = frozenset(c["mac"] for c in known)
        result = plan_blocks([*known, *strangers], allowed, frozenset(), 3, max_unknown_share=0.25)
        assert result.refusal is None
        assert [c["mac"] for c in result.to_block] == [c["mac"] for c in strangers[:3]]
        assert len(result.strangers) == 4

    def test_strangers_that_are_a_large_share_still_refuse(self) -> None:
        """Most of the network unknown is a broken allowlist, not intruders."""
        known = [client(f"AA-AA-AA-AA-00-{i:02X}") for i in range(4)]
        strangers = [client(f"BB-BB-BB-BB-BB-{i:02X}") for i in range(4)]
        allowed = frozenset(c["mac"] for c in known)
        result = plan_blocks([*known, *strangers], allowed, frozenset(), 3, max_unknown_share=0.25)
        assert result.to_block == [] and result.refusal is not None
        assert "cap of 3" in result.refusal
