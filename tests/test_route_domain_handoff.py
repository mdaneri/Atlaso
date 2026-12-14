"""Verify held DHCP/RA route evidence and guarded source-domain activation."""

import json
import subprocess
from pathlib import Path

import pytest

from tests.test_appliance_helper import load_helper_module


def test_held_management_link_becoming_lab_gets_guard_before_lookup(monkeypatch, tmp_path):
    """Candidate ingress cannot reach main while its old listener is held.

    Args:
        monkeypatch: Isolated native and configuration boundary replacements.
        tmp_path: Disposable candidate Network configuration location.
    """
    helper = load_helper_module()
    network = tmp_path / "candidate-network.conf"
    network.write_text("candidate\n", encoding="utf-8")
    wan = tmp_path / "applied-wan.conf"
    wan.write_text("[feature_settings]\nrouting_enabled=true\n", encoding="utf-8")
    monkeypatch.setattr(helper, "WAN_RUNTIME_CONFIG_PATH", wan)
    monkeypatch.setattr(helper, "_wan_config_errors", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(helper, "_parse_wan_config", lambda _path: {"feature_settings": [{"routing_enabled": "true"}]})
    monkeypatch.setattr(helper, "_wan_feature_settings", lambda _parsed: {"routing_enabled": True})
    monkeypatch.setattr(helper, "_parse_network_config", lambda _path: ([
        {"name": "eth0", "role": "access", "mode": "access", "admin_state": "up"},
        {"name": "eth1", "role": "route", "mode": "access", "admin_state": "up"},
    ], [], []))

    desired = helper._route_domain_ingress_desired_rules(
        network, held_management_interfaces={"eth0"},
    )
    assert {(row["family"], row["table"]) for row in desired if row["incoming_interface"] == "eth0"} == {
        (4, None), (6, None),
    }
    assert {(row["family"], row["table"]) for row in desired if row["incoming_interface"] == "eth1"} == {
        (4, 200), (4, None), (6, 200), (6, None),
    }
    commands = []
    monkeypatch.setattr(helper, "_snapshot_route_domain_rules", lambda: [])
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    helper._stage_candidate_ingress_guards(network, held_management_interfaces={"eth0"})
    assert {command[5] for command in commands} == {"eth0", "eth1"}
    assert all("unreachable" in command for command in commands)


def test_removed_vlan_capture_accepts_dual_stack_holds_above_interface_limit(monkeypatch, tmp_path):
    """The readback bound admits every source from an admitted bulk removal.

    Args:
        monkeypatch: Isolated native inventory replacement.
        tmp_path: Disposable candidate Network configuration location.
    """
    helper = load_helper_module()
    network = tmp_path / "candidate-network.conf"
    network.write_text("candidate\n", encoding="utf-8")
    holds = [{"name": "eth1.120", "mac": "02:00:00:00:01:20", "table": 200,
              "address": f"2001:db8::{index:x}"} for index in range(1, 259)]
    monkeypatch.setattr(helper, "_parse_network_config", lambda _path: (
        [], [], [{"name": "eth1.120", "parent": "eth1", "vlan_id": "120"}]))
    monkeypatch.setattr(helper, "_network_transaction_state", lambda: {"previous_route_domain_rules": []})
    def observe(command, payload, **_kwargs):
        """Verify the delegated program and its bounded identity payload.

        Args:
            command: Python command containing the delegated program.
            payload: JSON identity inventory passed to the program.
            **_kwargs: Unused process execution options.
        """
        compile(command[-1], "<removed-vlan-preflight>", "exec")
        assert json.loads(payload)["removed"] == [
            {"name": "eth1.120", "parent": "eth1", "vlan_id": "120"}]
        return subprocess.CompletedProcess([], 0, json.dumps(holds), "")

    monkeypatch.setattr(helper, "_run_with_input", observe)

    assert len(helper._removed_vlan_source_holds(network)) == 258


def observe_snapshot(helper, monkeypatch, *, v4_routes=None, v6_routes=None, addresses=None, nexthops=None):
    """Provide bounded native route/address snapshots without touching the host.

    Args:
        helper: Loaded appliance helper with isolated test dependencies.
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
        v4_routes: Observed IPv4 routes for the previous management path.
        v6_routes: Observed IPv6 routes for the previous management path.
        addresses: Assigned native address records.
        nexthops: Observed native next-hop rows.
    """
    if addresses is None:
        addresses = [{"local": "192.0.2.10", "prefixlen": 24, "scope": "global"},
                     {"local": "2001:db8::10", "prefixlen": 64, "scope": "global"}]
    if v4_routes is None:
        v4_routes = [{"dst": "192.0.2.0/24", "dev": "eth0", "scope": "link", "protocol": "kernel"},
                     {"dst": "default", "dev": "eth0", "gateway": "192.0.2.1", "metric": 1024, "protocol": "dhcp"}]
    if v6_routes is None:
        v6_routes = [{"dst": "2001:db8::/64", "dev": "eth0", "metric": 256, "protocol": "ra"},
                     {"dst": "default", "dev": "eth0", "gateway": "fe80::1", "metric": 1024, "protocol": "ra"}]
    if nexthops is None:
        nexthops = {}
    commands = []

    def observation(command):
        """Return only the exact interface or family requested by the helper.

        Args:
            command: Native command being recorded or simulated.
        """
        commands.append(command)
        if "nexthop" in command:
            rows = nexthops.get(int(command[-1]), [])
        elif "address" in command:
            rows = [{"ifname": "eth0", "address": "02:00:00:00:00:01", "addr_info": addresses}]
        else:
            rows = v4_routes if "-4" in command else v6_routes
        return subprocess.CompletedProcess(command, 0, json.dumps(rows), "")

    monkeypatch.setattr(helper, "_network_observation_command", observation)
    return commands


def test_legacy_dhcp_and_ra_routes_gain_disjoint_standby_metrics(monkeypatch):
    """Native main-only routes can support old source rules in table100.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
    """
    helper = load_helper_module()
    commands = observe_snapshot(helper, monkeypatch)
    evidence = helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})["eth0"]
    assert evidence["cidrs"] == ["192.0.2.10/24", "2001:db8::10/64"]
    assert evidence["table"] == 100
    assert evidence["mac"] == "02:00:00:00:00:01"
    assert len(evidence["routes"]) == 4
    assert all(route["holdover_metric"] == route["metric"] + 1025 for route in evidence["routes"])
    assert min(route["holdover_metric"] for route in evidence["routes"]) > max(route["metric"] for route in evidence["routes"])
    assert all(command[-2:] == ["dev", "eth0"] for command in commands)
    held = helper._management_handoff_held_addresses({"previous_management_routing": {"eth0": evidence}})
    assert {row["address"] for row in held} == {"192.0.2.10", "2001:db8::10"}
    assert all(row["table"] == 100 for row in held)


def test_transition_route_observation_accepts_empty_numeric_table(monkeypatch):
    """An absent table is empty, while the all-table query still detects peers.

    Args:
        monkeypatch: Replace the native route observation with bounded JSON.
    """
    helper = load_helper_module()
    commands = []

    def observe(command):
        """Return a main-table route while recording the queried table.

        Args:
            command: Native route inventory command.
        """
        commands.append(command)
        if "100" in command:
            return subprocess.CompletedProcess(command, 2, "", "")
        rows = [{"dst": "192.0.2.0/24", "dev": "eth0", "protocol": "kernel"}]
        return subprocess.CompletedProcess(command, 0, json.dumps(rows), "")

    monkeypatch.setattr(helper, "_network_observation_command", observe)
    assert helper._transition_route_rows("eth0", 4, 100) == []
    assert commands == [
        ["ip", "-j", "-details", "-4", "route", "show", "table", "100", "dev", "eth0"],
        ["ip", "-j", "-details", "-4", "route", "show", "table", "all", "dev", "eth0"],
    ]


def test_transition_route_observation_binds_omitted_json_table_and_device(monkeypatch):
    """A numeric table selector proves owner fields omitted from route JSON.

    Args:
        monkeypatch: Replace the native route observation with bounded JSON.
    """
    helper = load_helper_module()
    commands = []

    def observe(command):
        """Return a held route with omitted table and device fields.

        Args:
            command: Numeric-table inventory command.
        """
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, json.dumps([{
            "dst": "default", "gateway": "192.0.2.1", "metric": 1, "protocol": "boot",
        }]), "")

    monkeypatch.setattr(helper, "_network_observation_command", observe)
    rows = helper._transition_route_rows("eth0", 4, 100)
    assert rows == [{"dst": "default", "gateway": "192.0.2.1", "metric": 1,
                     "protocol": "boot", "dev": "eth0", "table": 100}]
    assert commands == [["ip", "-j", "-details", "-4", "route", "show", "table", "100", "dev", "eth0"]]


@pytest.mark.parametrize("destination,gateway,source", [
    ("192.0.2.0/24", "", "192.0.2.10"),
    ("0.0.0.0/0", "192.0.2.1", "192.0.2.10"),
    ("::/0", "fe80::1", "2001:db8::10"),
])
def test_transition_seeds_missing_old_route_before_source_guard_and_retires_after_replacement(
    monkeypatch, tmp_path, destination, gateway, source,
):
    """An absent table-100 route gets a journaled standby before exact rules.

    Args:
        monkeypatch: Isolated native route operations.
        tmp_path: Task-owned transaction marker location.
        destination: Connected or default route copied from the old path.
        gateway: Proven old next hop, if any.
        source: Assigned old address used by the route.
    """
    helper = load_helper_module()
    family = 6 if ":" in destination else 4
    route = {"destination": destination, "gateway": gateway, "metric": 0,
             "scope": "link" if not gateway else "global", "table": 100,
             "preferred_source": source if not gateway else "", "preference": "medium",
             "holdover_metric": 1}
    evidence = {"eth0": {"mac": "02:00:00:00:00:01", "table": 100,
                         "cidrs": [f"{source}/64" if family == 6 else f"{source}/24"],
                         "routes": [route]}}
    state = {"previous_management_routing": evidence}
    observed = []
    events = []
    marker = tmp_path / "state.json"
    monkeypatch.setattr(helper, "_snapshot_management_handoff_routing", lambda *_args: evidence)
    monkeypatch.setattr(helper, "_transition_route_rows", lambda *_args: list(observed))
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write",
                        lambda _state, _marker: events.append("journal"))

    def run(command):
        """Model only exact route addition and deletion, recording their order.

        Args:
            command: Route command being simulated.
        """
        events.append(command[3])
        if command[3] == "add":
            observed.append({"dst": destination, "dev": "eth0", "gateway": gateway,
                             "metric": 2, "protocol": 2})
        else:
            observed.clear()
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(helper, "_run", run)
    helper._seed_transition_routes(state, [{"name": "eth0", "table": 100}], marker)
    assert events == ["journal", "add"]
    assert state["transition_seed_routes"][0]["seed_metric"] == 2
    assert "table" in helper._transition_route_command("add", state["transition_seed_routes"][0])
    # Networkd later installs the connected/default path at its own metric.
    observed.append({"dst": destination, "dev": "eth0", "gateway": gateway,
                     "metric": 1, "protocol": "static"})
    helper._retire_transition_routes(state, marker, require_replacement=True)
    assert events == ["journal", "add", "del", "journal"]
    assert state["transition_seed_routes"] == []


def test_transition_route_seed_refuses_changed_old_route_before_any_mutation(monkeypatch, tmp_path):
    """A stale snapshot cannot authorize a route and then a source-rule guard.

    Args:
        monkeypatch: Pytest fixture for replacing helper operations.
        tmp_path: Pytest fixture for the transition marker location.
    """
    helper = load_helper_module()
    evidence = {"eth0": {"mac": "02:00:00:00:00:01", "table": 100, "cidrs": ["192.0.2.10/24"],
                         "routes": [{"destination": "192.0.2.0/24", "gateway": "", "metric": 0,
                                     "scope": "link", "table": 100, "preferred_source": "192.0.2.10",
                                     "preference": "medium", "holdover_metric": 1}]}}
    state = {"previous_management_routing": evidence}
    monkeypatch.setattr(helper, "_snapshot_management_handoff_routing", lambda *_args: {})
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write",
                        lambda *_args: pytest.fail("stale routing was journaled"))
    monkeypatch.setattr(helper, "_run", lambda *_args: pytest.fail("stale routing was mutated"))
    with pytest.raises(ValueError, match="changed before transition"):
        helper._seed_transition_routes(state, [{"name": "eth0", "table": 100}], tmp_path / "state.json")


@pytest.mark.parametrize("flags", [["dead"], ["linkdown"]])
def test_transition_seed_ignores_unusable_same_destination_route(monkeypatch, tmp_path, flags):
    """A stale table route cannot stand in for the old management source.

    Args:
        monkeypatch: Replace native route observations.
        tmp_path: Isolated transaction marker directory.
        flags: Native route flags that make the observed route unusable.
    """
    helper = load_helper_module()
    route = {"destination": "192.0.2.0/24", "gateway": "", "metric": 0,
             "scope": "link", "table": 100, "preferred_source": "192.0.2.10",
             "preference": "medium", "holdover_metric": 1}
    evidence = {"eth0": {"mac": "02:00:00:00:00:01", "table": 100,
                         "cidrs": ["192.0.2.10/24"], "routes": [route]}}
    observed = [{"dst": "192.0.2.0/24", "dev": "eth0", "metric": 20,
                 "protocol": "kernel", "flags": flags}]
    monkeypatch.setattr(helper, "_snapshot_management_handoff_routing", lambda *_args: evidence)
    monkeypatch.setattr(helper, "_transition_route_rows", lambda *_args: observed)
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write", lambda *_args: None)
    commands = []
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    state = {"previous_management_routing": evidence}
    helper._seed_transition_routes(state, [{"name": "eth0", "table": 100}], tmp_path / "state.json")
    assert len(state["transition_seed_routes"]) == 1
    assert len(commands) == 1


@pytest.mark.parametrize("successor,old_address_present,allowed", [
    ({"dst": "default", "dev": "eth0", "gateway": "192.0.2.1",
      "metric": 1, "protocol": "boot"}, True, True),
    ({"dst": "default", "dev": "eth0", "gateway": "192.0.2.2",
      "metric": 1024, "protocol": "dhcp"}, True, True),
    ({"dst": "198.51.100.0/24", "dev": "eth0", "metric": 1024,
      "protocol": "dhcp"}, True, False),
    (None, False, True),
])
def test_transition_retirement_requires_successor_or_disappeared_old_source(
    monkeypatch, tmp_path, successor, old_address_present, allowed,
):
    """A changed gateway is valid, but an unrelated route cannot replace old reachability.

    Args:
        monkeypatch: Pytest fixture for replacing helper operations.
        tmp_path: Pytest fixture for the transition marker location.
        successor: Candidate successor route for the old destination.
        old_address_present: Whether the old source remains on the link.
        allowed: Whether retirement is expected to succeed.
    """
    helper = load_helper_module()
    route = {"destination": "0.0.0.0/0", "gateway": "192.0.2.1", "metric": 0,
             "scope": "global", "table": 100, "preferred_source": "",
             "preference": "medium", "holdover_metric": 1}
    evidence = {"eth0": {"mac": "02:00:00:00:00:01", "table": 100,
                         "cidrs": ["192.0.2.10/24"], "routes": [route]}}
    seeded = {"name": "eth0", **route, "seed_metric": 2}
    state = {"previous_management_routing": evidence, "transition_seed_routes": [seeded]}
    observed = [{"dst": "default", "dev": "eth0", "gateway": "192.0.2.1",
                 "metric": 2, "protocol": "kernel"}]
    if successor:
        observed.append(successor)
    commands = []
    monkeypatch.setattr(helper, "_transition_route_rows", lambda *_args: observed)
    monkeypatch.setattr(helper, "_network_observation_command", lambda _command:
                        subprocess.CompletedProcess([], 0, json.dumps([{
                            "ifname": "eth0", "address": "02:00:00:00:00:01",
                            "addr_info": [{"local": "192.0.2.10" if old_address_present else "198.51.100.10"}],
                        }]), ""))
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write", lambda *_args: None)
    if allowed:
        helper._retire_transition_routes(state, tmp_path / "state.json",
                                         require_replacement=True, allow_disappeared_source=True)
        assert len(commands) == 1
        assert state["transition_seed_routes"] == []
    else:
        with pytest.raises(ValueError, match="replacement management route is not ready"):
            helper._retire_transition_routes(state, tmp_path / "state.json",
                                             require_replacement=True, allow_disappeared_source=True)
        assert commands == []


def test_transition_retirement_refuses_missing_seed_without_replacement(monkeypatch, tmp_path):
    """A vanished seed does not prove that the old source has a safe route.

    Args:
        monkeypatch: Replace native observations with a missing route table.
        tmp_path: Task-owned transaction marker location.
    """
    helper = load_helper_module()
    route = {"destination": "192.0.2.0/24", "gateway": "", "metric": 0,
             "scope": "link", "table": 100, "preferred_source": "192.0.2.10",
             "preference": "medium", "holdover_metric": 1}
    evidence = {"eth0": {"mac": "02:00:00:00:00:01", "table": 100,
                         "cidrs": ["192.0.2.10/24"], "routes": [route]}}
    state = {"previous_management_routing": evidence,
             "transition_seed_routes": [{"name": "eth0", **route, "seed_metric": 2}]}
    monkeypatch.setattr(helper, "_transition_route_rows", lambda *_args: [])
    monkeypatch.setattr(helper, "_run", lambda *_args: pytest.fail("missing seed was mutated"))
    with pytest.raises(ValueError, match="replacement management route is not ready"):
        helper._retire_transition_routes(state, tmp_path / "state.json", require_replacement=True)
    assert state["transition_seed_routes"]


@pytest.mark.parametrize("selector_present", [False, True])
def test_legacy_rollback_retires_seed_only_without_table_selector(
    monkeypatch, tmp_path, selector_present,
):
    """A restored selector-free baseline can fall back to main after guard removal.

    Args:
        monkeypatch: Replace native rule and route observations.
        tmp_path: Isolated prior-intent path.
        selector_present: Whether a live rule still selects the old table.
    """
    helper = load_helper_module()
    route = {"destination": "fe80::/64", "gateway": "", "metric": 0,
             "scope": "link", "table": 100, "preferred_source": "",
             "preference": "medium", "holdover_metric": 1}
    state = {"previous_management_routing": {"eth0": {
        "mac": "02:00:00:00:00:01", "table": 100,
        "cidrs": ["fe80::10/64"], "routes": [route]}},
        "transition_seed_routes": [{"name": "eth0", **route, "seed_metric": 2}]}
    observed = [{"dst": "fe80::/64", "dev": "eth0", "metric": 2,
                 "protocol": "kernel"}]
    monkeypatch.setattr(helper, "_transition_route_rows", lambda *_args: observed)
    rules = [{"priority": 0, "table": "local"}, {"priority": 32766, "table": "main"}]
    if selector_present:
        rules.append({"priority": 6004, "table": "100"})
    monkeypatch.setattr(helper, "_network_observation_command", lambda _command:
                        subprocess.CompletedProcess([], 0, json.dumps(rules), ""))
    commands = []
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write", lambda *_args: None)
    if selector_present:
        with pytest.raises(ValueError, match="replacement management route is not ready"):
            helper._retire_transition_routes(
                state, tmp_path / "state.json", require_replacement=True,
                allow_unselected_legacy=True,
            )
        assert not commands
        assert state["transition_seed_routes"]
    else:
        helper._retire_transition_routes(
            state, tmp_path / "state.json", require_replacement=True,
            allow_unselected_legacy=True,
        )
        assert len(commands) == 1
        assert state["transition_seed_routes"] == []


@pytest.mark.parametrize("seeds_present", [True, False])
@pytest.mark.parametrize("with_default", [True, False])
@pytest.mark.parametrize(
    "failure", [None, "missing_restored_route", "missing_main_rule", "foreign_selector", "changed_reserved_rule"],
)
def test_dhcp_legacy_rollback_accepts_only_canonical_source_discovery_pair(
    monkeypatch, tmp_path, failure, seeds_present, with_default,
):
    """A DHCP rollback may retire its route seeds with the exact safe discovery pair.

    Args:
        monkeypatch: Replace native route and rule observations.
        tmp_path: Isolated prior-intent path.
        failure: Optional defect in the reserved rule shape or another table selector.
        seeds_present: Whether the captured table still contains its seed routes.
        with_default: Whether DHCP previously provided a default gateway.
    """
    helper = load_helper_module()
    journal_routes = [
        {"destination": "192.0.2.0/24", "gateway": "", "metric": 1024,
         "scope": "link", "table": 100, "preferred_source": "192.0.2.177",
         "protocol": "kernel", "holdover_metric": 2049},
        {"destination": "192.0.2.1/32", "gateway": "", "metric": 1024,
         "scope": "link", "table": 100, "preferred_source": "192.0.2.177",
         "protocol": "dhcp", "holdover_metric": 2049},
    ]
    if with_default:
        journal_routes.insert(0, {
            "destination": "0.0.0.0/0", "gateway": "192.0.2.1", "metric": 1024,
            "scope": "global", "table": 100, "preferred_source": "192.0.2.177",
            "protocol": "dhcp", "holdover_metric": 2049,
        })
    state = {
        "previous_management_routing": {"eth0": {
            "mac": "02:00:00:00:00:01", "table": 100,
            "cidrs": ["192.0.2.177/24"], "routes": journal_routes,
        }},
        "transition_seed_routes": [
            {"name": "eth0", **route, "seed_metric": 2050 + index}
            for index, route in enumerate(journal_routes)
        ],
        "previous_source_transition_guard": False,
    }
    seed_rows = [
        {"dst": route["destination"], "dev": "eth0", "table": 100,
         "gateway": route["gateway"], "metric": 2050 + index,
         "protocol": "2", "scope": route["scope"], "prefsrc": "192.0.2.177"}
        for index, route in enumerate(journal_routes)
    ]
    main_rows = [
        {"dst": route["destination"], "dev": "eth0", "table": 254,
         "gateway": route["gateway"], "metric": route["metric"], "protocol": route["protocol"],
         "scope": route["scope"], "prefsrc": route["preferred_source"]}
        for route in journal_routes
    ]
    observed_seeds = seed_rows if seeds_present else []
    monkeypatch.setattr(
        helper, "_transition_route_rows",
        lambda _name, _family, table: observed_seeds if table == 100 else main_rows if table == 254 else [],
    )

    source_rule = {"priority": 4998, "src": "0.0.0.0", "iif": "lo",
                   "table": "main", "protocol": 2}
    successor_rule = {"priority": 4999, "src": "0.0.0.0", "iif": "lo",
                      "table": "100", "suppress_prefixlen": 0, "protocol": 2}
    if failure == "changed_reserved_rule":
        successor_rule["suppress_prefixlen"] = 1
    if failure == "missing_main_rule":
        source_rule = None
    if failure == "missing_restored_route":
        main_rows = main_rows[1:]
    rules = [
        {"priority": 0, "table": "local"},
        *([source_rule] if source_rule else []),
        *([successor_rule] if successor_rule else []),
        *([{"priority": 6004, "table": "100"}] if failure == "foreign_selector" else []),
        {"priority": 32766, "table": "main"},
        {"priority": 32767, "table": "default"},
    ]
    monkeypatch.setattr(helper, "_network_observation_command", lambda _command:
                        subprocess.CompletedProcess([], 0, json.dumps(rules), ""))
    commands = []
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write", lambda *_args: None)

    if failure is None:
        helper._retire_transition_routes(
            state, tmp_path / "state.json", require_replacement=True,
            allow_unselected_legacy=True,
        )
        assert len(commands) == (len(journal_routes) if seeds_present else 0)
        assert state["transition_seed_routes"] == []
    else:
        with pytest.raises(ValueError, match="replacement management route is not ready"):
            helper._retire_transition_routes(
                state, tmp_path / "state.json", require_replacement=True,
                allow_unselected_legacy=True,
            )
        assert commands == []
        assert state["transition_seed_routes"]


@pytest.mark.parametrize("selector", ["fallback", "source", "ingress", "unsafe_fallback"])
@pytest.mark.parametrize("main_connected", [True, False])
def test_same_address_ipv4_handoff_retires_seeds_with_unbound_fallback(
    monkeypatch, tmp_path, selector, main_connected,
):
    """Retire old DHCP seeds after exact source migration to the Access table.

    Args:
        monkeypatch: Replace native route and rule observations.
        tmp_path: Isolated handoff journal path.
        selector: Remaining lookup policy for old table 100.
        main_connected: Whether the new on-link prefix covers the old DHCP host route.
    """
    helper = load_helper_module()
    source = "192.0.2.177"
    gateway = "192.0.2.1"
    routes = [
        {"destination": destination, "gateway": via, "scope": scope, "protocol": protocol,
         "metric": 1024, "table": 100, "preferred_source": source, "holdover_metric": 2049}
        for destination, via, scope, protocol in (
            ("192.0.2.0/24", "", "link", "kernel"),
            (f"{gateway}/32", "", "link", "dhcp"),
            ("0.0.0.0/0", gateway, "global", "dhcp"),
        )
    ]
    seeds = [{"name": "eth0", **route, "seed_metric": 2050 + index}
             for index, route in enumerate(routes)]
    state = {
        "previous_management_routing": {"eth0": {"cidrs": [f"{source}/24"], "table": 100,
                                                "mac": "02:00:00:00:00:01", "routes": routes}},
        "transition_seed_routes": seeds,
    }
    rules = [
        {"priority": 4998, "src": "0.0.0.0", "iif": "lo", "table": "254", "protocol": "2"},
        {"priority": 4999, "src": "0.0.0.0", "iif": "lo", "table": "100", "protocol": "2",
         "suppress_prefixlen": 0 if selector != "unsafe_fallback" else 1},
        {"priority": 5000, "src": source, "iif": "lo", "table": "200", "protocol": "2"},
        {"priority": 6004, "src": "all", "iif": "lo", "action": "7", "protocol": "2"},
    ]
    if selector == "source":
        rules[2]["table"] = "100"
    if selector == "ingress":
        rules.append({"priority": 1000, "iif": "eth1", "table": "100", "protocol": "2"})
    observed = [
        {"dst": row["destination"], "gateway": row["gateway"], "dev": "eth0",
         "table": 100, "protocol": "kernel", "metric": row["seed_metric"]}
        for row in seeds
    ]
    main = [
        {"dst": "192.0.2.0/24", "dev": "eth0", "table": 254, "scope": "link",
         "prefsrc": source, "protocol": "kernel"}
    ] if main_connected else []
    monkeypatch.setattr(helper, "_transition_route_rows",
                        lambda _name, _family, table: observed if table == 100 else main)
    addresses = [{"ifname": "eth0", "address": "02:00:00:00:00:01", "addr_info": [{"local": source}]}]

    def observe(command):
        """Report the same address on the original MAC and the supplied rules.

        Args:
            command: Fixed native address or policy rule inventory request.
        """
        rows = addresses if command[2] == "address" else rules
        return subprocess.CompletedProcess(command, 0, json.dumps(rows), "")

    monkeypatch.setattr(helper, "_network_observation_command", observe)
    commands = []
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write", lambda *_args: None)

    if selector == "fallback" and main_connected:
        helper._wait_and_retire_transition_routes(state, tmp_path / "state.json", attempts=1)
        assert commands == [helper._transition_route_command("del", row) for row in seeds]
        assert state["transition_seed_routes"] == []
    else:
        with pytest.raises(ValueError, match="replacement management route is not ready"):
            helper._wait_and_retire_transition_routes(state, tmp_path / "state.json", attempts=1)
        assert not commands
        assert state["transition_seed_routes"] == seeds


@pytest.mark.parametrize("selector_present", [False, True])
def test_same_address_domain_migration_retires_only_after_old_selector_disappears(
    monkeypatch, tmp_path, selector_present,
):
    """The old address may remain on the same link after moving to Access.

    Args:
        monkeypatch: Replace native route and rule observations.
        tmp_path: Isolated transaction marker directory.
        selector_present: Whether a live rule can still select the old table.
    """
    helper = load_helper_module()
    route = {"destination": "fe80::/64", "gateway": "", "metric": 0,
             "scope": "link", "table": 100, "preferred_source": "",
             "preference": "medium", "holdover_metric": 1}
    state = {"previous_management_routing": {"eth0": {
        "mac": "02:00:00:00:00:01", "table": 100,
        "cidrs": ["fe80::10/64"], "routes": [route]}},
        "transition_seed_routes": [{"name": "eth0", **route, "seed_metric": 2}]}
    observed = [{"dst": "fe80::/64", "dev": "eth0", "metric": 2,
                 "protocol": "kernel"}]
    monkeypatch.setattr(helper, "_transition_route_rows", lambda *_args: observed)
    monkeypatch.setattr(helper, "_transition_old_source_absent", lambda *_args: False)
    rules = [{"priority": 5000, "src": "fe80::10", "table": "100" if selector_present else "200",
              "iif": "lo", "protocol": "2"}]
    monkeypatch.setattr(helper, "_network_observation_command", lambda command:
                        subprocess.CompletedProcess(command, 0, json.dumps(rules), ""))
    commands = []
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write", lambda *_args: None)
    if selector_present:
        with pytest.raises(ValueError, match="replacement management route is not ready"):
            helper._wait_and_retire_transition_routes(state, tmp_path / "state.json", attempts=1)
        assert state["transition_seed_routes"]
        assert not commands
    else:
        helper._wait_and_retire_transition_routes(state, tmp_path / "state.json", attempts=1)
        assert state["transition_seed_routes"] == []
        assert len(commands) == 1


def test_legacy_rollback_requires_restored_marker_free_baseline(monkeypatch, tmp_path):
    """Selector-free retirement is unavailable while old domain intent existed.

    Args:
        monkeypatch: Redirect the prior-intent path.
        tmp_path: Isolated prior-intent path.
    """
    helper = load_helper_module()
    path = tmp_path / "route-domains.json"
    monkeypatch.setattr(helper, "ROUTE_DOMAIN_CONFIG_PATH", path)
    state = {"previous_route_domain_service": {"active": False, "enabled": False},
             "snapshots": [{"path": str(path), "existed": False}]}
    assert helper._restored_legacy_route_baseline(state)
    path.write_text("{}", encoding="utf-8")
    assert not helper._restored_legacy_route_baseline(state)
    path.unlink()
    state["previous_route_domain_service"]["active"] = True
    assert not helper._restored_legacy_route_baseline(state)


def test_transition_refusal_diagnostics_exclude_dead_and_unsupported_routes(monkeypatch, tmp_path):
    """The receipt distinguishes a matching destination from a usable successor.

    Args:
        monkeypatch: Replace native route observations.
        tmp_path: Isolated transaction marker directory.
    """
    helper = load_helper_module()
    route = {"destination": "::/0", "gateway": "fe80::1", "metric": 0,
             "scope": "global", "table": 100, "preferred_source": "",
             "preference": "medium", "holdover_metric": 1}
    evidence = {"eth0": {"mac": "02:00:00:00:00:01", "table": 100,
                         "cidrs": ["2001:db8::10/64"], "routes": [route]}}
    state = {"previous_management_routing": evidence,
             "transition_seed_routes": [{"name": "eth0", **route, "seed_metric": 2}]}
    observed = [
        {"dst": "default", "dev": "eth0", "gateway": "fe80::1", "metric": 2, "protocol": "kernel"},
        {"dst": "default", "dev": "eth0", "gateway": "fe80::1", "metric": 1,
         "protocol": "boot", "flags": ["linkdown"]},
        {"dst": "default", "dev": "eth0", "gateway": "fe80::2", "metric": 1024,
         "protocol": "boot"},
    ]
    monkeypatch.setattr(helper, "_transition_route_rows", lambda *_args: observed)
    monkeypatch.setattr(helper, "_transition_old_source_absent", lambda *_args: False)
    monkeypatch.setattr(helper, "_run", lambda *_args: pytest.fail("unproven seed was deleted"))
    with pytest.raises(ValueError, match="destination_matches=3, live_matches=2, supported_matches=1, "
                                               "nonseed_matches=0, holdover_metric_matches=0"):
        helper._retire_transition_routes(
            state, tmp_path / "state.json", require_replacement=True, allow_disappeared_source=True,
        )


def test_transition_retirement_waits_for_final_route_without_weakening_proof(monkeypatch, tmp_path):
    """A late RA successor may settle, while an unrelated error must fail immediately.

    Args:
        monkeypatch: Replace retirement and time helpers.
        tmp_path: Isolated transaction marker directory.
    """
    helper = load_helper_module()
    attempts = []

    def retire(_state, _marker, **kwargs):
        """Simulate a delayed replacement route.

        Args:
            _state: Unused transaction state.
            _marker: Unused marker path.
            **kwargs: Retirement options recorded for the assertion.
        """
        attempts.append(kwargs)
        if len(attempts) == 1:
            raise ValueError("replacement management route is not ready (family=6)")

    monkeypatch.setattr(helper, "_retire_transition_routes", retire)
    monkeypatch.setattr(helper.time, "sleep", lambda _seconds: None)
    helper._wait_and_retire_transition_routes({}, tmp_path / "state.json", attempts=2)
    assert attempts == [
        {"require_replacement": True, "allow_disappeared_source": True,
         "allow_unselected_after_reconcile": True},
        {"require_replacement": True, "allow_disappeared_source": True,
         "allow_unselected_after_reconcile": True},
    ]

    attempts.clear()
    monkeypatch.setattr(helper, "_retire_transition_routes", lambda *_args, **_kwargs:
                        (_ for _ in ()).throw(ValueError("transition route seed ownership is invalid")))
    with pytest.raises(ValueError, match="ownership is invalid"):
        helper._wait_and_retire_transition_routes({}, tmp_path / "state.json", attempts=2)


def test_snapshot_never_invents_gateway_or_ipv6_onlink_prefix(monkeypatch):
    """An RA prefix without the on-link flag must retain only observed routes.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
    """
    helper = load_helper_module()
    observe_snapshot(helper, monkeypatch,
                     v4_routes=[{"dst": "192.0.2.0/24", "dev": "eth0", "scope": "link"}],
                     v6_routes=[{"dst": "default", "dev": "eth0", "gateway": "fe80::1", "metric": 1024}])
    evidence = helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})["eth0"]
    assert len(evidence["routes"]) == 2
    assert not any(row["destination"] == "2001:db8::/64" for row in evidence["routes"])
    assert not any(row["destination"] == "0.0.0.0/0" for row in evidence["routes"])


def test_snapshot_ignores_other_domains_local_routes_and_duplicate_native_copies(monkeypatch):
    """Only the old device's main/old-domain unicast routes enter its holdover.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
    """
    helper = load_helper_module()
    route = {"dst": "192.0.2.0/24", "dev": "eth0", "scope": "link"}
    observe_snapshot(helper, monkeypatch, v4_routes=[route, {**route, "table": 100},
                     {"dst": "198.51.100.0/24", "dev": "eth0", "table": 200},
                     {"dst": "203.0.113.0/24", "dev": "eth1"},
                     {"dst": "192.0.2.10", "dev": "eth0", "table": "local", "type": "local"}])
    evidence = helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})["eth0"]
    assert [row["destination"] for row in evidence["routes"] if ":" not in row["destination"]] == ["192.0.2.0/24"]


def test_device_filtered_snapshot_accepts_omitted_dev_but_rejects_explicit_other_dev(monkeypatch):
    """An omitted JSON device is allowed only because the native query filters by it.

    Args:
        monkeypatch: Pytest fixture replacing external dependencies.
    """
    helper = load_helper_module()
    commands = observe_snapshot(
        helper, monkeypatch,
        v4_routes=[{"dst": "192.0.2.0/24", "scope": "link"},
                   {"dst": "203.0.113.0/24", "dev": "eth1"}],
        v6_routes=[],
        addresses=[{"local": "192.0.2.10", "prefixlen": 24, "scope": "global"}],
    )
    evidence = helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})["eth0"]
    assert [route["destination"] for route in evidence["routes"]] == ["192.0.2.0/24"]
    assert all(command[-2:] == ["dev", "eth0"] for command in commands)


def test_snapshot_resolves_single_ipv6_nexthop_on_previous_device(monkeypatch):
    """A native nexthop ID may represent the RA gateway held during Apply.

    Args:
        monkeypatch: Pytest fixture replacing external dependencies.
    """
    helper = load_helper_module()
    commands = observe_snapshot(
        helper, monkeypatch,
        v6_routes=[{"dst": "default", "nhid": 7, "metric": 1024, "protocol": "ra"}],
        nexthops={7: [{"id": 7, "dev": "eth0", "gateway": "fe80::1"}]},
    )
    evidence = helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})["eth0"]
    assert any(route["gateway"] == "fe80::1" and route["destination"] == "::/0"
               for route in evidence["routes"])
    assert ["ip", "-j", "nexthop", "show", "id", "7"] in commands


@pytest.mark.parametrize("nexthop", [
    {"id": 7, "dev": "eth1", "gateway": "fe80::1"},
    {"id": 7, "dev": "eth0", "group": [{"id": 8}]},
    {"id": 7, "dev": "eth0", "blackhole": None},
])
def test_snapshot_refuses_unsupported_ipv6_nexthop(monkeypatch, nexthop):
    """An unresolved or non-single-device nexthop cannot authorize holdover.

    Args:
        monkeypatch: Pytest fixture replacing external dependencies.
        nexthop: Native next-hop row under test.
    """
    helper = load_helper_module()
    observe_snapshot(helper, monkeypatch,
                     v6_routes=[{"dst": "default", "nhid": 7, "metric": 1024}],
                     nexthops={7: [nexthop]})
    with pytest.raises(ValueError, match="nexthop cannot be preserved"):
        helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})


@pytest.mark.parametrize("bad_route", [
    {"metric": 0xFFFFFFFF}, {"metric": -1}, {"metric": True},
    {"nhid": 12}, {"multipath": [{"gateway": "192.0.2.1"}]}, {"from": "192.0.2.10/32"},
    {"gateway": "2001:db8::1"},
])
def test_snapshot_refuses_unrepresentable_routes_before_mutation(monkeypatch, bad_route):
    """Overflow and unsupported route semantics cannot silently alter the old path.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
        bad_route: Unsupported native route shape that must be rejected.
    """
    helper = load_helper_module()
    route = {"dst": "default", "dev": "eth0", "gateway": "192.0.2.1", **bad_route}
    observe_snapshot(helper, monkeypatch, v4_routes=[route])
    with pytest.raises(ValueError):
        helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})


@pytest.mark.parametrize("address", [
    {"local": "192.0.2.10", "scope": "global"},
    {"local": "192.0.2.10", "prefixlen": 24, "scope": "global", "tentative": True},
    {"local": "192.0.2.10", "prefixlen": 24, "scope": "global", "flags": ["dadfailed"]},
])
def test_snapshot_requires_assigned_prefix_complete_old_addresses(monkeypatch, address):
    """Tentative or prefix-less addresses cannot authorize new held routing rules.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
        address: Native address record used to test prefix completeness.
    """
    helper = load_helper_module()
    observe_snapshot(helper, monkeypatch, addresses=[address])
    with pytest.raises(ValueError):
        helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})


def test_holdover_renders_snapshotted_standby_routes_without_changing_candidate_domain(monkeypatch):
    """The old DHCP path keeps table100 alongside the candidate lab table200.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
    """
    helper = load_helper_module()
    observe_snapshot(helper, monkeypatch)
    evidence = helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})["eth0"]
    previous = "[Match]\nName=eth0\n[Network]\nDHCP=ipv4\n[DHCPv4]\nSendRelease=no\n"
    candidate = "[Match]\nName=eth0\n[Network]\n[Address]\nAddress=198.51.100.10/24\n[Route]\nDestination=198.51.100.0/24\nTable=200\n"
    text = helper._networkd_handoff_text(previous, candidate, held_routes=evidence["routes"])
    assert "DHCP=ipv4" in text
    assert "Table=200" in text
    assert "Destination=192.0.2.0/24\nTable=100\nMetric=1025\nScope=link" in text
    assert "Destination=0.0.0.0/0\nTable=100\nMetric=2049\nGateway=192.0.2.1\nGatewayOnLink=yes" in text
    assert "Destination=::/0\nTable=100\nMetric=2049\nGateway=fe80::1\nGatewayOnLink=yes" in text


@pytest.mark.parametrize("include_dev", [True, False])
def test_route_readiness_requires_standby_copy_not_merely_previous_native_route(monkeypatch, include_dev):
    """Existing native route presence cannot race standby installation.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
        include_dev: Whether the native route observation includes a device.
    """
    helper = load_helper_module()
    observe_snapshot(helper, monkeypatch, v6_routes=[], addresses=[{"local": "192.0.2.10", "prefixlen": 24, "scope": "global"}])
    evidence = helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})
    snapshots = [
        [{"dst": "192.0.2.0/24", "dev": "eth0"}, {"dst": "default", "dev": "eth0", "gateway": "192.0.2.1", "metric": 1024}],
        [{"dst": "192.0.2.0/24", "dev": "eth0", "metric": 1025},
         {"dst": "default", "dev": "eth0", "gateway": "192.0.2.1", "metric": 2049}],
    ]
    if not include_dev:
        snapshots = [[{key: value for key, value in row.items() if key != "dev"} for row in rows]
                     for rows in snapshots]
    snapshots = iter(snapshots)
    commands = []
    monkeypatch.setattr(helper, "_network_observation_command", lambda command: commands.append(command) or
                        subprocess.CompletedProcess(command, 0, json.dumps(next(snapshots)), ""))
    monkeypatch.setattr(helper.time, "sleep", lambda _seconds: None)
    helper._wait_management_handoff_routes({"previous_management_routing": evidence}, attempts=2)
    assert len(commands) == 2
    assert all(command[-4:] == ["table", "100", "dev", "eth0"] for command in commands)


def test_missing_standby_route_blocks_activation(monkeypatch):
    """Do not publish source selectors that would choose an empty old table.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
    """
    helper = load_helper_module()
    observe_snapshot(helper, monkeypatch)
    state = {"previous_management_routing": helper._snapshot_management_handoff_routing(["eth0"], {"eth0": 100})}
    monkeypatch.setattr(helper, "_network_observation_command", lambda command: subprocess.CompletedProcess(command, 0, "[]", ""))
    with pytest.raises(ValueError, match="did not become ready"):
        helper._wait_management_handoff_routes(state, attempts=1)


@pytest.mark.parametrize("destination,native_destination", [
    ("192.168.167.2/32", "192.168.167.2"),
    ("2001:db8::2/128", "2001:0db8:0:0:0:0:0:2"),
    ("0.0.0.0/0", "default"),
    ("::/0", "default"),
])
def test_route_readiness_normalizes_native_host_and_default_destinations(monkeypatch, destination, native_destination):
    """iproute2 omits host prefix lengths and prints both family defaults alike.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
        destination: Desired canonical route destination.
        native_destination: Equivalent destination spelling returned by iproute2.
    """
    helper = load_helper_module()
    route = {"destination": destination, "gateway": "", "holdover_metric": 1025,
             "table": 100, "scope": "link", "preferred_source": "", "preference": "medium"}
    evidence = {"eth0": {"table": 100, "routes": [route]}}
    native = [{"dst": native_destination, "dev": "eth0", "metric": 1025}]
    monkeypatch.setattr(helper, "_network_observation_command", lambda command:
                        subprocess.CompletedProcess(command, 0, json.dumps(native), ""))
    helper._wait_management_handoff_routes({"previous_management_routing": evidence}, attempts=1)
    rendered = helper._networkd_handoff_text("[Match]\nName=eth0\n[Network]\n", "[Match]\nName=eth0\n[Network]\n", held_routes=[route])
    assert f"Destination={destination}\nTable=100\nMetric=1025\n" in rendered


def test_candidate_reconfiguration_waits_routes_without_installing_source_rules(monkeypatch):
    """Source intent is deferred until the caller proves candidate address readiness.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
    """
    helper = load_helper_module()
    calls = []
    monkeypatch.setattr(helper, "_install_systemd_networkd_files", lambda *_args, **_kwargs: (0, [], [], []))
    monkeypatch.setattr(helper, "_apply_vlan_interfaces", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(helper, "_parse_network_config", lambda _path: ([{"name": "eth1", "role": "management"}], [], []))
    monkeypatch.setattr(helper, "_link_exists", lambda _name: True)
    monkeypatch.setattr(helper, "_run", lambda command: calls.append(command) or subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(helper, "_wait_management_handoff_routes", lambda _state: calls.append("routes-ready"))
    monkeypatch.setattr(helper, "_install_route_domain_intent", lambda *_args, **_kwargs: pytest.fail("source activation ran too early"))
    helper._apply_management_candidate_network(Path("candidate.conf"), {"previous_management_interfaces": ["eth0"]})
    assert calls == [["networkctl", "reconfigure", "eth0"], ["networkctl", "reconfigure", "eth1"], "routes-ready"]


@pytest.mark.parametrize("management_ui", [False, True])
def test_candidate_new_address_never_becomes_a_held_old_source(monkeypatch, tmp_path, management_ui):
    """Publishing after DHCP/RA acquisition uses only immutable pre-mutation holds.

    Args:
        monkeypatch: Pytest fixture replacing native operations with controlled observations.
        tmp_path: Isolated temporary directory for test-owned state.
        management_ui: Validated candidate access-listener eligibility to publish.
    """
    helper = load_helper_module()
    candidate = tmp_path / "candidate.conf"
    candidate.write_text(
        "# Network identity pins: reviewed-mac-v1.\n"
        "[physical_interfaces]\ninterface=eth0\n  mac=02:00:00:00:00:01\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(helper, "ROUTE_DOMAIN_CONFIG_PATH", tmp_path / "route-domains.json")
    monkeypatch.setattr(helper, "ROUTE_DOMAIN_SERVICE_PATH", tmp_path / "route-domains.service")
    monkeypatch.setattr(helper, "_parse_network_config", lambda _path: ([{"name": "eth0", "mac": "02:00:00:00:00:01", "role": "access",
                        "access_management_ui_enabled": str(management_ui).lower()}], [], []))
    monkeypatch.setattr(helper, "_read_existing_management_network_values", lambda: {"Name": ["eth0"]})
    inventory = [{"ifname": "eth0", "address": "02:00:00:00:00:01", "addr_info": [
        {"scope": "global", "local": "192.0.2.10"}, {"scope": "global", "local": "198.51.100.10"}]}]
    monkeypatch.setattr(helper, "_network_observation_command", lambda command: subprocess.CompletedProcess(command, 0, json.dumps(inventory), ""))
    commands = []
    monkeypatch.setattr(helper, "_run", lambda command: commands.append(command) or subprocess.CompletedProcess(command, 0, "", ""))
    monkeypatch.setattr(helper, "_fsync_file", lambda _path: None)
    monkeypatch.setattr(helper, "_fsync_directory", lambda _path: None)
    published = []
    monkeypatch.setattr(helper, "_durable_management_handoff_state_write", lambda value, _path: published.append(value))
    old = {"name": "eth0", "mac": "02:00:00:00:00:01", "address": "192.0.2.10", "table": 100}
    helper._install_route_domain_intent(candidate, held_addresses=[old])
    assert published[0]["held_addresses"] == [old]
    assert published[0]["interfaces"] == [{"name": "eth0", "mac": "02:00:00:00:00:01", "table": 200, "management_ui": management_ui}]
    unit = (tmp_path / "route-domains.service").read_text(encoding="utf-8")
    assert "DefaultDependencies=no" in unit
    assert "Before=systemd-networkd.service" in unit
    assert unit.index("ExecStartPre=/opt/atlaso/.venv/bin/python -I -m atlaso.route_domains --transition-start") < unit.index(
        "ExecStartPre=/opt/atlaso/.venv/bin/python -I -m atlaso.route_domains --once")
    assert commands[:4] == [["/opt/atlaso/.venv/bin/python", "-I", "-m", "atlaso.route_domains", "--once"],
                            ["systemctl", "daemon-reload"],
                            ["systemctl", "enable", "--now", "route-domains.service"],
                            ["systemctl", "restart", "route-domains.service"]]
