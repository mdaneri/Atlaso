"""Verify routing denials at the nftables enforcement and upgrade boundaries."""

from ipaddress import ip_network

import pytest
from sqlalchemy import create_engine, inspect, text

from atlaso.app.database import _reconcile_routing_permission_columns
from atlaso.app.models import (
    FirewallRule,
    FirewallSettings,
    PhysicalInterface,
    PortForward,
    RoutingRule,
    VlanInterface,
)
from atlaso.app.services.firewall import (
    managed_routing_firewall_rules,
    render_nftables_config,
    validate_firewall_state,
)
from atlaso.app.services.port_forwarding import port_forward_firewall_projection


def topology():
    """Return management, overlapping route networks and a dual-stack VLAN."""
    return [
        PhysicalInterface(name="mgmt", role="management", mode="access", ip_cidr="192.0.2.1/24"),
        PhysicalInterface(name="a", role="route", mode="access", ip_cidr="10.0.0.1/24", ipv6_cidr="2001:db8:a::1/64"),
        PhysicalInterface(name="b", role="route", mode="access", ip_cidr="10.0.1.1/24", ipv6_cidr="2001:db8:b::1/64"),
        PhysicalInterface(name="other", role="route", mode="access", ip_cidr="10.0.1.2/24"),
        PhysicalInterface(name="trunk", role="unused", mode="trunk"),
    ], [VlanInterface(name="trunk.20", parent_interface="trunk", vlan_id=20, enabled=True,
                      role="route", ip_cidr="10.20.0.1/24", ipv6_cidr="2001:db8:20::1/64")]


def settings():
    """Enable broad diagnostics and established traffic for precedence checks."""
    return FirewallSettings(enabled=True, allow_established=True, allow_icmp=True,
                            default_input_policy="drop", default_forward_policy="drop", default_output_policy="accept")


@pytest.mark.parametrize("role", ["access", "route"])
def test_gateway_permission_is_explicit_family_scoped_and_default_denied(role):
    """A gateway rule admits remote destinations only on its exact hairpin path.

    Args:
        role: Lab role, which must never imply automatic self-pair admission.
    """
    interfaces, vlans = topology()
    interfaces[1].role = role
    allow = RoutingRule(id=80, name="Gateway", source_interface="a", destination_interface="a",
                        enabled=True, policy="allow", ip_family=4, priority=100)
    generated = managed_routing_firewall_rules(interfaces, vlans, [allow])
    config = render_nftables_config(settings(), [], generated, replace_atlaso_service_rules=True)
    forward = config.split("table inet atlaso {", 1)[1].split("chain forward {", 1)[1].split("chain output {", 1)[0]
    assert 'oifname "a" iifname "a" ip saddr 10.0.0.0/24 ip daddr 0.0.0.0/0 accept comment "routing-80-gateway"' in config
    assert 'ip6 saddr 2001:db8:a::/64 ip6 daddr ::/0 accept comment "routing-80-gateway"' not in config
    assert not any(rule.routing_policy_phase == "automatic" and rule.interface_name == rule.routing_destination_interface for rule in generated)
    if role == "route":
        assert forward.index("jump route_boundary") < forward.index("ct state established,related accept")
    else:
        ipv6_deny = default_deny_name(generated, "a", "a", 6)
        assert forward.index(f'comment "{ipv6_deny}"') < forward.index("ct state established,related accept")
    allow.enabled = False
    disabled = managed_routing_firewall_rules(interfaces, vlans, [allow])
    disabled_config = render_nftables_config(settings(), [], disabled, replace_atlaso_service_rules=True)
    disabled_forward = disabled_config.split("table inet atlaso {", 1)[1].split("chain forward {", 1)[1].split("chain output {", 1)[0]
    assert 'comment "routing-80-gateway"' not in disabled_config
    if role == "route":
        assert 'ct status & dnat == 0 iifname "a" drop' in disabled_config
        assert disabled_forward.index("jump route_boundary") < disabled_forward.index("ct state established,related accept")
    else:
        ipv4_deny = default_deny_name(disabled, "a", "a", 4)
        assert f'oifname "a" iifname "a" ip saddr 10.0.0.0/24 ip daddr 0.0.0.0/0 drop comment "{ipv4_deny}"' in disabled_config
        assert disabled_forward.index(f'comment "{ipv4_deny}"') < disabled_forward.index("ct state established,related accept")
    allow.enabled = True
    deny = RoutingRule(id=81, name="Block gateway", source_interface="a", destination_interface="a",
                       enabled=True, policy="deny", ip_family=4, priority=999)
    denied = render_nftables_config(settings(), [], managed_routing_firewall_rules(interfaces, vlans, [allow, deny]), replace_atlaso_service_rules=True)
    deny_forward = denied.split("table inet atlaso {", 1)[1].split("chain forward {", 1)[1]
    assert deny_forward.index('comment "routing-81-block-gateway"') < deny_forward.index('comment "routing-80-gateway"')
    if role == "route":
        assert deny_forward.index('comment "routing-81-block-gateway"') < deny_forward.index("jump route_boundary")
    assert not any(rule.name == "routing-80-gateway" for rule in managed_routing_firewall_rules(interfaces, vlans, [allow], routing_enabled=False))


def default_deny_name(rules: list[FirewallRule], source: str, destination: str, family: int) -> str:
    """Find one generated default denial by its exact directed family.

    Args:
        rules: Renderable firewall rules to search.
        source: Source interface in the directed pair.
        destination: Destination interface in the directed pair.
        family: Address family version to match.
    """
    return next(
        rule.name
        for rule in rules
        if rule.routing_policy_phase == "deny"
        and rule.interface_name == source
        and rule.routing_destination_interface == destination
        and ip_network(rule.source).version == family
    )


@pytest.mark.parametrize("family", [4, 6])
def test_gateway_default_denial_preserves_owned_dnat_admission(family):
    """Default gateway isolation defers only owned DNAT to its exact admission.

    Args:
        family: Address family of the independently reviewed port forward.
    """
    interfaces, vlans = topology()
    interfaces[1].role = "access"
    generated = managed_routing_firewall_rules(interfaces, vlans)
    base = render_nftables_config(settings(), [], generated, replace_atlaso_service_rules=True)
    name = default_deny_name(generated, "a", "a", family)
    drops = [line.strip() for line in base.splitlines() if f'comment "{name}"' in line]
    assert len(drops) == 2
    assert drops[0].startswith('ct status & dnat == 0 oifname "a" iifname "a" ')
    assert drops[1].startswith('ct mark & 0xff000000 != 0xa7000000 oifname "a" iifname "a" ')
    assert all(" drop comment " in line for line in drops)
    mapping = PortForward(
        id=7, name="Hairpin", enabled=True, priority=100, ip_family=family,
        ingress_interface="a", listener_address="10.0.0.1" if family == 4 else "2001:db8:a::1",
        target_address="10.0.0.20" if family == 4 else "2001:db8:a::20",
        protocol="tcp", external_port_start=12000, external_port_end=12000,
        target_port_start=13000, target_port_end=13000, source="any", reply_mode="preserve",
    )
    composed, _ = port_forward_firewall_projection(base, [mapping], [], routing_enabled=True)
    assert 'ct mark 0xa7000007 ct status dnat ct direction original iifname "a"' in composed
    assert 'ct mark 0xa7000007 ct status dnat ct direction reply oifname "a"' in composed
    assert composed.index(drops[0]) < composed.index("ct state established,related accept", composed.index("chain forward", composed.index("table inet atlaso {")))
    assert composed.index(drops[1]) < composed.index("# BEGIN ATLASO PORT FORWARD ADMISSION")
    deny = RoutingRule(id=88, name="Block hairpin", enabled=True, source_interface="a",
                       destination_interface="a", policy="deny", ip_family=family, priority=999)
    denied = render_nftables_config(settings(), [], managed_routing_firewall_rules(interfaces, vlans, [deny]), replace_atlaso_service_rules=True)
    explicit = [line.strip() for line in denied.splitlines() if 'comment "routing-88-block-hairpin"' in line]
    assert len(explicit) == 1
    assert explicit[0].startswith('oifname "a" iifname "a" ')


def test_deny_precedes_established_diagnostics_and_overlapping_accepts():
    """An exact directed denial must block even pre-existing connections."""
    interfaces, vlans = topology()
    deny = RoutingRule(id=41, name="Deny VLAN", enabled=True, source_interface="a",
                       destination_interface="trunk.20", policy="deny", ip_family=4, priority=999)
    allow = RoutingRule(id=42, name="Allow VLAN", enabled=True, source_interface="a",
                        destination_interface="trunk.20", policy="allow", ip_family=0, priority=0)
    broad = FirewallRule(name="Broad", direction="forward", action="accept", protocol="any",
                         source="any", destination="any", destination_port="", interface_name="",
                         enabled=True, priority=0)
    generated = managed_routing_firewall_rules(interfaces, vlans, [allow, deny])
    config = render_nftables_config(settings(), [broad], generated, replace_atlaso_service_rules=True)
    forward = config.split("table inet atlaso {", 1)[1].split("chain forward {", 1)[1].split("chain output {", 1)[0]
    denial = 'oifname "trunk.20" iifname "a" ip saddr 10.0.0.0/24 ip daddr 0.0.0.0/0 drop comment "routing-41-deny-vlan"'
    assert denial in forward
    assert forward.index(denial) < forward.index("ct state established")
    assert forward.index(denial) < forward.index("Atlaso ICMP diagnostics")
    assert forward.index(denial) < forward.index('comment "Broad"')
    assert 'ip6 saddr 2001:db8:a::/64 ip6 daddr ::/0 drop' not in forward
    assert forward.index(denial) < forward.index("jump route_boundary")
    assert 'oifname "trunk.20" iifname "a" ip6 saddr 2001:db8:a::/64 ip6 daddr ::/0 accept' in forward
    assert 'comment "routing-41-deny-vlan"' not in config.split("table inet atlaso {", 1)[1].split("chain forward {", 1)[0]


def test_long_permission_name_has_bounded_unique_nft_comment():
    """Maximum-length names still render distinct nftables comments."""
    interfaces, vlans = topology()
    first = RoutingRule(id=41, name="x" * 120, enabled=True, source_interface="a",
                        destination_interface="b", policy="deny", ip_family=4, priority=100)
    second = RoutingRule(id=42, name="x" * 119 + "y", enabled=True, source_interface="a",
                         destination_interface="b", policy="deny", ip_family=4, priority=101)
    generated = managed_routing_firewall_rules(interfaces, vlans, [first, second])
    names = [rule.name for rule in generated if rule.name.startswith(("routing-41-", "routing-42-"))]
    assert len(names) == 2
    assert len(set(names)) == 2
    assert all(len(name.encode()) <= 128 for name in names)
    config = render_nftables_config(settings(), [], generated, replace_atlaso_service_rules=True)
    assert all(f'comment "{name}"' in config for name in names)


@pytest.mark.parametrize("policy", ["allow", "automatic"])
def test_operator_forward_drop_priority_precedes_routing_accepts(policy):
    """An operator restriction retains its ordinary lower-priority-first ordering.

    Args:
        policy: Explicit allow or inherited Access authorization.
    """
    interfaces, vlans = topology()
    if policy == "automatic":
        interfaces[1].role = interfaces[2].role = "access"
    permission = RoutingRule(id=11, name="Allow path", enabled=True, source_interface="a", destination_interface="b",
                             policy=policy, ip_family=4, priority=100)
    drop = FirewallRule(name="Operator restriction", direction="forward", action="drop", protocol="tcp",
                        source="10.0.0.0/24", destination="10.0.1.0/24", destination_port="443",
                        interface_name="a", enabled=True, priority=0)
    generated = managed_routing_firewall_rules(interfaces, vlans, [permission])
    config = render_nftables_config(settings(), [drop], generated, replace_atlaso_service_rules=True)
    forward = config.split("table inet atlaso {", 1)[1].split("chain forward {", 1)[1].split("chain output {", 1)[0]
    permission_rule = next(item for item in generated if item.interface_name == "a"
                           and item.routing_destination_interface == "b" and item.action == "accept")
    assert forward.index('comment "Operator restriction"') < forward.index(f'comment "{permission_rule.name}"')


@pytest.mark.parametrize("policy,expected", [("allow", True), ("automatic", False), ("deny", True)])
def test_automatic_revert_and_dual_stack_are_exact(policy, expected):
    """Inheritance requires explicit Route admission for each configured family.

    Args:
        policy: Explicit policy or automatic inheritance under test.
        expected: Whether an explicit override should appear in the config.
    """
    interfaces, vlans = topology()
    rule = RoutingRule(id=10, name="Override", enabled=True, source_interface="a", destination_interface="b",
                       policy=policy, ip_family=0, priority=100)
    generated = managed_routing_firewall_rules(interfaces, vlans, [rule])
    config = render_nftables_config(settings(), [], generated, replace_atlaso_service_rules=True)
    assert ('comment "routing-10-override"' in config) is expected
    assert ('ip saddr 10.0.0.0/24 ip daddr 0.0.0.0/0' in config) is expected
    assert ('ip6 saddr 2001:db8:a::/64 ip6 daddr ::/0' in config) is expected
    assert 'ct status & dnat == 0 iifname "a" drop' in config
    assert not any(item.routing_policy_phase == "automatic" for item in generated)


def test_suspension_keeps_management_isolation_and_disabled_firewall_rejects_deny():
    """Routing off suspends lab intent while management remains isolated."""
    interfaces, vlans = topology()
    rule = RoutingRule(id=10, name="Override", enabled=True, source_interface="a", destination_interface="b",
                       policy="deny", ip_family=0, priority=100)
    generated = managed_routing_firewall_rules(interfaces, vlans, [rule], routing_enabled=False)
    assert generated and all(item.routing_policy_phase == "isolation" for item in generated)
    generated = managed_routing_firewall_rules(interfaces, vlans, [rule])
    disabled = settings()
    disabled.enabled = False
    assert any("Enable Firewall" in error for error in validate_firewall_state(disabled, [], generated))


def test_upgrade_adds_defaults_without_losing_existing_permissions():
    """Serialized additive startup reconciliation is repeatable and preserves legacy data."""
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE routing_rules (id INTEGER PRIMARY KEY, name TEXT)"))
        connection.execute(text("INSERT INTO routing_rules VALUES (1, 'Legacy')"))
        _reconcile_routing_permission_columns(connection)
        _reconcile_routing_permission_columns(connection)
        assert {column["name"] for column in inspect(connection).get_columns("routing_rules")} >= {"policy", "ip_family"}
        assert connection.execute(text("SELECT name, policy, ip_family FROM routing_rules")).one() == ("Legacy", "allow", 0)


@pytest.mark.parametrize("destination_role", ["route", "access"])
@pytest.mark.parametrize("saved_automatic", [False, True])
def test_only_access_pairs_automatically_allow_even_with_accept_forward_policy(destination_role, saved_automatic):
    """Enforce Route isolation before established traffic and broad accepts.

    Args:
        destination_role: Other lab endpoint role.
        saved_automatic: Include a saved automatic permission or use defaults.
    """
    interfaces, vlans = topology()
    interfaces[1].role = "access"
    interfaces[2].role = destination_role
    permissions = [RoutingRule(name="Inherit", enabled=True, source_interface="a", destination_interface="b", policy="automatic", ip_family=4)] if saved_automatic else []
    generated = managed_routing_firewall_rules(interfaces, vlans, permissions)
    firewall = settings()
    firewall.default_forward_policy = "accept"
    broad = FirewallRule(name="Broad", direction="forward", action="accept", protocol="any", source="any", destination="any", destination_port="", interface_name="", enabled=True, priority=0)
    config = render_nftables_config(firewall, [broad], generated, replace_atlaso_service_rules=True)
    forward = config.split("table inet atlaso {", 1)[1].split("chain forward {", 1)[1].split("chain output {", 1)[0]
    pair_allows = [item for item in generated if item.routing_policy_phase == "automatic"
                   and item.interface_name == "a" and item.routing_destination_interface == "b"]
    assert bool(pair_allows) is (destination_role == "access")
    if destination_role == "route":
        boundary = config.split("chain route_boundary {", 1)[1].split("  }", 1)[0]
        assert 'ct status & dnat == 0 oifname "b" drop' in boundary
        assert 'ct status & dnat == 0 iifname "b" drop' in boundary
        assert forward.index("jump route_boundary") < forward.index("ct state established")
        assert forward.index("jump route_boundary") < forward.index("Atlaso ICMP diagnostics")
        assert forward.index("jump route_boundary") < forward.index('comment "Broad"')
    firewall.enabled = False
    assert any("Enable Firewall" in error for error in validate_firewall_state(firewall, [], generated))
    suspended = managed_routing_firewall_rules(interfaces, vlans, permissions, routing_enabled=False)
    assert not any(item.routing_policy_phase == "deny" for item in suspended)
    assert validate_firewall_state(firewall, [], suspended) == []


def test_access_gateway_default_deny_names_are_stable_and_unique():
    """Keep generated Access gateway denials distinct despite slug collisions."""
    interface_names = ["lab-a", "lab.a", "Lab-a", "LAB-A", "a", "a-to-b", "b", "b-to-c", "c"]
    interfaces = [
        PhysicalInterface(
            name=name,
            role="access",
            mode="access",
            ip_cidr=f"10.{index}.0.1/24",
            ipv6_cidr=f"2001:db8:{index}::1/64",
        )
        for index, name in enumerate(interface_names, start=1)
    ]

    generated = managed_routing_firewall_rules(interfaces, [])
    repeated = managed_routing_firewall_rules(interfaces, [])
    generated_names = [rule.name for rule in generated]
    assert generated_names == [rule.name for rule in repeated]
    assert len(generated_names) == len(set(name.lower() for name in generated_names))

    names_by_identity = {}
    for rule in generated:
        if rule.routing_policy_phase != "deny":
            continue
        family = ip_network(rule.source).version
        identity = (rule.interface_name, rule.routing_destination_interface, family)
        assert identity not in names_by_identity
        assert len(rule.name) <= 120
        assert rule.name.startswith(f"routing-default-deny-ipv{family}-")
        assert len(rule.name.rsplit("-", 1)[-1]) == 64
        names_by_identity[identity] = rule.name

    assert names_by_identity[("lab-a", "lab-a", 4)] != names_by_identity[("lab.a", "lab.a", 4)]
    assert names_by_identity[("lab-a", "lab-a", 4)] != names_by_identity[("LAB-A", "LAB-A", 4)]
    assert names_by_identity[("lab-a", "lab-a", 4)] != names_by_identity[("lab-a", "lab-a", 6)]
    assert validate_firewall_state(settings(), [], generated) == []


@pytest.mark.parametrize("network_type", ["physical", "vlan"])
def test_access_and_management_isolation_names_are_collision_free(network_type):
    """Access and isolation names distinguish colliding physical and VLAN endpoints.

    Args:
        network_type: Physical-interface or VLAN topology to exercise.
    """
    route_names = ["lab-a", "lab.a", "Lab-a", "LAB-A", "a", "a-to-b", "b", "b-to-c", "c"]
    if network_type == "physical":
        interfaces = [PhysicalInterface(
            name="MGMT.A", role="management", mode="access",
            ip_cidr="192.0.2.1/24", ipv6_cidr="2001:db8:ffff::1/64",
        )] + [
            PhysicalInterface(
                name=name, role="access", mode="access",
                ip_cidr=f"10.{index}.0.1/24", ipv6_cidr=f"2001:db8:{index}::1/64",
            )
            for index, name in enumerate(route_names, start=1)
        ]
        vlans = []
    else:
        interfaces = [PhysicalInterface(name="trunk", role="unused", mode="trunk")]
        vlans = [VlanInterface(
            name="MGMT.A", parent_interface="trunk", vlan_id=100, enabled=True,
            role="management", ip_cidr="192.0.2.1/24", ipv6_cidr="2001:db8:ffff::1/64",
        )] + [
            VlanInterface(
                name=name, parent_interface="trunk", vlan_id=index, enabled=True,
                role="access", ip_cidr=f"10.{index}.0.1/24", ipv6_cidr=f"2001:db8:{index}::1/64",
            )
            for index, name in enumerate(route_names, start=1)
        ]

    generated = managed_routing_firewall_rules(interfaces, vlans)
    repeated = managed_routing_firewall_rules(interfaces, vlans)
    reordered = managed_routing_firewall_rules(list(reversed(interfaces)), list(reversed(vlans)))

    def names_by_semantics(rules):
        """Index generated names by their packet matches and policy.

        Args:
            rules: Generated Firewall rules to index.
        """
        names = {}
        for rule in rules:
            identity = (
                rule.interface_name,
                rule.routing_destination_interface,
                tuple(rule.source.splitlines()),
                tuple(rule.destination.splitlines()),
                rule.routing_policy_phase,
                rule.action,
            )
            assert identity not in names
            names[identity] = rule.name
        return names

    names = names_by_semantics(generated)
    assert [rule.name for rule in generated] == [rule.name for rule in repeated]
    assert names == names_by_semantics(reordered)
    assert len(names) == len(set(name.lower() for name in names.values()))
    assert all(len(name) <= 120 for name in names.values())
    assert validate_firewall_state(settings(), [], generated) == []

    def route_rule(source, destination):
        """Find one automatic directed Access admission.

        Args:
            source: Exact ingress interface name.
            destination: Exact egress interface name.
        """
        return next(
            rule for rule in generated
            if rule.interface_name == source
            and rule.routing_destination_interface == destination
            and rule.routing_policy_phase == "automatic"
            and rule.action == "accept"
        )

    route_slug_collision_a = route_rule("lab-a", "c")
    route_slug_collision_b = route_rule("lab.a", "c")
    pair_boundary_a = route_rule("a", "b-to-c")
    pair_boundary_b = route_rule("a-to-b", "c")
    assert route_slug_collision_a.name != route_slug_collision_b.name
    assert pair_boundary_a.name != pair_boundary_b.name

    rendered = render_nftables_config(settings(), [], generated, replace_atlaso_service_rules=True)
    for rule in (pair_boundary_a, pair_boundary_b):
        for family, family_name in ((4, "ip"), (6, "ip6")):
            source_network = next(
                network for network in rule.source.splitlines() if ip_network(network).version == family
            )
            destination_network = next(
                network for network in rule.destination.splitlines() if ip_network(network).version == family
            )
            assert (
                f'oifname "{rule.routing_destination_interface}" iifname "{rule.interface_name}" '
                f'{family_name} saddr {source_network} {family_name} daddr {destination_network} '
                f'accept comment "{rule.name}"'
            ) in rendered

    suspended = managed_routing_firewall_rules(interfaces, vlans, routing_enabled=False)
    assert suspended and all(rule.routing_policy_phase == "isolation" for rule in suspended)
    assert {rule.name for rule in suspended} == {
        rule.name for rule in generated if rule.routing_policy_phase == "isolation"
    }
    assert validate_firewall_state(settings(), [], suspended) == []
    suspended_config = render_nftables_config(settings(), [], suspended, replace_atlaso_service_rules=True)
    isolation = next(
        rule for rule in suspended
        if rule.interface_name == "lab-a" and rule.action == "drop"
        and "192.0.2.0/24" in rule.destination
    )
    assert f'iifname "lab-a" ip saddr 10.1.0.0/24 ip daddr 192.0.2.0/24 drop comment "{isolation.name}"' in suspended_config
    assert f'iifname "lab-a" ip6 saddr 2001:db8:1::/64 ip6 daddr 2001:db8:ffff::/64 drop comment "{isolation.name}"' in suspended_config
    assert not any(rule.routing_policy_phase == "automatic" for rule in suspended)


@pytest.mark.parametrize("enabled", [False, True])
def test_explicit_route_vlan_allow_uses_exact_access_uplink_for_routed_destinations(enabled):
    """Require a directed and family-scoped Allow for a Route VLAN's gateway.

    Args:
        enabled: Whether the explicit IPv4 allow is active.
    """
    interfaces, vlans = topology()
    interfaces[2].role = "access"
    allow = RoutingRule(id=50, name="Allow IPv4", enabled=enabled, source_interface="trunk.20",
                        destination_interface="b", policy="allow", ip_family=4, priority=100)
    generated = managed_routing_firewall_rules(interfaces, vlans, [allow])
    config = render_nftables_config(settings(), [], generated, replace_atlaso_service_rules=True)
    boundary = config.split("chain route_boundary {", 1)[1].split("  }", 1)[0]
    outgoing = 'oifname "b" iifname "trunk.20" ip saddr 10.20.0.0/24 ip daddr 0.0.0.0/0 return'
    reply = 'iifname "b" oifname "trunk.20" ct direction reply ct state established,related ip daddr 10.20.0.0/24 return'
    assert (outgoing in boundary) is enabled
    assert (reply in boundary) is enabled
    assert 'ip6 saddr 2001:db8:20::/64 ip6 daddr ::/0 return' not in boundary
    assert 'ct status & dnat == 0 iifname "trunk.20" drop' in boundary
    assert 'ct status & dnat == 0 oifname "trunk.20" drop' in boundary
    assert 'oifname "trunk.20" iifname "b" ip saddr 10.0.1.0/24' not in boundary
