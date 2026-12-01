"""Test public services behavior."""

import pytest

from atlaso.app.models import (
    CaSettings,
    OidcProviderSettings,
    PhysicalInterface,
    VcfOfflineDepotSettings,
    VcfPrivateRegistrySettings,
)
from atlaso.app.services.public_services import (
    public_service_entries,
    render_public_services_nginx_config,
)


@pytest.mark.parametrize("service_id", ["ca", "oidc"])
@pytest.mark.parametrize("management_ui,service_port", [(True, 443), (False, 443), (True, 8443)])
def test_service_hostname_terminal_upgrade_respects_management_cohosting(service_id, management_ui, service_port):
    """Check the selected hostname block, not upgrade directives in a sibling server.

    Args:
        service_id: Public service whose hostname server is rendered.
        management_ui: Whether the Access interface also exposes management.
        service_port: Service HTTPS port used to test same-port cohosting.
    """
    config = render_public_services_nginx_config(
        [dict(interface="eth0", role="access", address="192.168.87.32",
              management_ui=management_ui, web_terminal=True,
              services=[dict(id=service_id, port=service_port, dns_names=["service.example.test"])])],
        ca_certificate_path="/ca.crt", ca_key_path="/ca.key",
        oidc_certificate_path="/oidc.crt", oidc_key_path="/oidc.key",
        management_certificate_path="/management.crt", management_key_path="/management.key",
        terminal_certificate_path="/terminal.crt", terminal_key_path="/terminal.key",
    )
    hostname_server = next(block for block in config.split("\nserver {") if "server_name service.example.test;" in block)
    # OIDC on another port does not cohost management; CA uses its fixed HTTPS port.
    eligible = management_ui and (service_id == "ca" or service_port == 443)
    assert ("error_page 502 = @atlaso_management_bad_gateway;" in hostname_server) == eligible
    for path in ("/terminal/ws", "/ui/management/terminal/ws"):
        location = f"location = {path} {{"
        if not eligible:
            assert location not in hostname_server
            assert "return 404;" in hostname_server
            continue
        assert hostname_server.count(location) == 1
        body = hostname_server.split(location, 1)[1].split("}", 1)[0]
        for directive in (
            "proxy_set_header Upgrade $http_upgrade;",
            'proxy_set_header Connection "upgrade";',
            "proxy_http_version 1.1;",
            "proxy_set_header Host $host;",
            "proxy_set_header X-Forwarded-Proto https;",
            "proxy_set_header X-Atlaso-Listener-Address $server_addr;",
        ):
            assert directive in body


@pytest.mark.parametrize("address", ["192.168.87.32", "fd00::32"])
@pytest.mark.parametrize("management_ui", [True, False])
@pytest.mark.parametrize("layout", ["management", "terminal", "depot"])
def test_flagged_address_has_one_management_certificate_default(address, management_ui, layout):
    """Bind the default certificate to management in every shared listener layout.

    Args:
        address: IPv4 or IPv6 address shared by service and management listeners.
        management_ui: Whether the Access address exposes management.
        layout: IP-scoped server layout emitted alongside hostname services.
    """
    services = [dict(id="ca", dns_names=["ca.example.test"]),
                dict(id="oidc", port=443, dns_names=["identity.example.test"])]
    if layout == "depot":
        services.append(dict(id="vcf_offline_depot", port=443))
    config = render_public_services_nginx_config(
        [dict(interface="eth0", role="access", address=address, management_ui=management_ui,
              web_terminal=layout == "terminal", services=services)],
        ca_certificate_path="/ca.crt", ca_key_path="/ca.key",
        oidc_certificate_path="/oidc.crt", oidc_key_path="/oidc.key",
        management_certificate_path="/management.crt", management_key_path="/management.key",
        terminal_certificate_path="/terminal.crt", terminal_key_path="/terminal.key",
    )
    assert config.count("default_server") == int(management_ui)
    assert config.count("error_page 502 = @atlaso_management_bad_gateway;") == (3 if management_ui else 0)
    if management_ui:
        default_block = next(block for block in config.split("\nserver {") if "default_server" in block)
        assert "ssl_certificate /management.crt;" in default_block
        assert "ssl_certificate_key /management.key;" in default_block
        assert "location @atlaso_management_bad_gateway {" in default_block
    for hostname, certificate in (("ca.example.test", "/ca.crt"), ("identity.example.test", "/oidc.crt")):
        service_block = next(block for block in config.split("\nserver {") if f"server_name {hostname};" in block)
        assert "default_server" not in service_block
        assert f"ssl_certificate {certificate};" in service_block


def test_public_service_entries_scope_services_to_matching_address():
    """Verify that public service entries scope services to matching address."""
    interfaces = [
        PhysicalInterface(name="eth0", role="management", mode="access", ip_cidr="192.168.167.10/24"),
        PhysicalInterface(name="eth2", role="access", mode="access", ip_cidr="192.168.87.32/24"),
        PhysicalInterface(name="eth3", role="access", mode="access", ip_cidr="192.168.88.32/24"),
    ]
    ca_settings = CaSettings(enabled=True, listen_interface="eth2", listen_address="192.168.87.32", root_certificate_pem="root")
    depot_settings = VcfOfflineDepotSettings(enabled=True, listen_interface="eth2", listen_address="192.168.87.32", port=8443)
    registry_settings = VcfPrivateRegistrySettings(
        enabled=True,
        hostname="registry.atlaso.internal",
        listen_interface="eth3",
        listen_address="192.168.88.32",
        port=9443,
    )

    entries = public_service_entries(
        interfaces=interfaces,
        vlans=[],
        ca_settings=ca_settings,
        esxi_pxe_boot={"enabled": True, "listen_interface": "eth2", "listen_address": "192.168.87.32", "http_port": 8081},
        vcf_depot_settings=depot_settings,
        vcf_registry_settings=registry_settings,
    )

    by_address = {entry["address"]: {service["id"] for service in entry["services"]} for entry in entries}
    assert "192.168.167.10" not in by_address
    assert by_address["192.168.87.32"] == {"ca", "esxi_pxe", "vcf_offline_depot"}
    assert by_address["192.168.88.32"] == {"vcf_private_registry"}
    services_by_id = {service["id"]: service for entry in entries for service in entry["services"]}
    assert services_by_id["ca"]["dns_names"] == ["ca.atlaso.internal"]
    assert services_by_id["ca"]["port"] == 443
    assert services_by_id["esxi_pxe"]["dns_names"] == ["esxi-pxe.atlaso.internal"]
    assert services_by_id["esxi_pxe"]["scheme"] == "http"
    assert services_by_id["esxi_pxe"]["port"] == 8081
    assert services_by_id["vcf_offline_depot"]["dns_names"] == ["depot.atlaso.internal"]
    assert services_by_id["vcf_offline_depot"]["scheme"] == "https"
    assert services_by_id["vcf_offline_depot"]["port"] == 8443
    assert services_by_id["vcf_offline_depot"]["allow_unauthenticated_access"] is False
    assert "allow_unauthenticated_access" not in services_by_id["esxi_pxe"]
    assert services_by_id["vcf_private_registry"]["dns_names"] == ["registry.atlaso.internal"]
    assert services_by_id["vcf_private_registry"]["port"] == 9443

    depot_settings.allow_unauthenticated_access = True
    open_entries = public_service_entries(
        interfaces=interfaces,
        vlans=[],
        ca_settings=ca_settings,
        esxi_pxe_boot={"enabled": True, "listen_interface": "eth2", "listen_address": "192.168.87.32", "http_port": 8081},
        vcf_depot_settings=depot_settings,
        vcf_registry_settings=registry_settings,
    )
    open_services_by_id = {service["id"]: service for entry in open_entries for service in entry["services"]}
    assert open_services_by_id["vcf_offline_depot"]["allow_unauthenticated_access"] is True
    assert "allow_unauthenticated_access" not in open_services_by_id["esxi_pxe"]


def test_public_service_entries_render_effective_dhcp_and_slaac_addresses():
    """Render public service listeners on the observed DHCP and SLAAC addresses."""
    interface = PhysicalInterface(
        name="eth2",
        role="access",
        mode="access",
        admin_state="up",
        oper_state="up",
        ipv4_method="dhcp",
        ip_cidr=None,
        host_ip_cidr="192.0.2.20/24",
        ipv6_enabled=True,
        ipv6_cidr=None,
        host_ipv6_cidr="2001:db8::20/64",
    )
    ca_settings = CaSettings(
        enabled=True,
        listen_interface="eth2",
        listen_address="192.0.2.20\n2001:db8::20",
        root_certificate_pem="root",
    )
    entries = public_service_entries(
        interfaces=[interface],
        vlans=[],
        ca_settings=ca_settings,
        esxi_pxe_boot=None,
        vcf_depot_settings=VcfOfflineDepotSettings(enabled=False),
        vcf_registry_settings=VcfPrivateRegistrySettings(enabled=False),
    )

    assert {(entry["interface"], entry["address"]) for entry in entries} == {
        ("eth2", "192.0.2.20"),
        ("eth2", "2001:db8::20"),
    }
    assert all([service["id"] for service in entry["services"]] == ["ca"] for entry in entries)
    config = render_public_services_nginx_config(
        entries,
        ca_certificate_path="/ca.crt",
        ca_key_path="/ca.key",
    )
    assert "listen 192.0.2.20:443 ssl;" in config
    assert "listen [2001:db8::20]:443 ssl;" in config


def test_public_service_entries_exclude_down_missing_and_disabled_ipv6_addresses():
    """Exclude inactive physical links and IPv6 observations when IPv6 is disabled."""
    interfaces = [
        PhysicalInterface(
            name="down0",
            role="access",
            mode="access",
            admin_state="down",
            oper_state="up",
            ipv4_method="dhcp",
            host_ip_cidr="192.0.2.30/24",
            ipv6_enabled=True,
            host_ipv6_cidr="2001:db8::30/64",
        ),
        PhysicalInterface(
            name="missing0",
            role="access",
            mode="access",
            admin_state="up",
            oper_state="missing",
            ipv4_method="dhcp",
            host_ip_cidr="192.0.2.31/24",
            ipv6_enabled=True,
            host_ipv6_cidr="2001:db8::31/64",
        ),
        PhysicalInterface(
            name="ipv4-only0",
            role="access",
            mode="access",
            admin_state="up",
            oper_state="up",
            ipv4_method="dhcp",
            host_ip_cidr="192.0.2.32/24",
            ipv6_enabled=False,
            ipv6_cidr="2001:db8::32/64",
            host_ipv6_cidr="2001:db8::33/64",
        ),
    ]

    entries = public_service_entries(
        interfaces=interfaces,
        vlans=[],
        ca_settings=CaSettings(enabled=False),
        esxi_pxe_boot=None,
        vcf_depot_settings=VcfOfflineDepotSettings(enabled=False),
        vcf_registry_settings=VcfPrivateRegistrySettings(enabled=False),
    )

    assert [(entry["interface"], entry["address"]) for entry in entries] == [
        ("ipv4-only0", "192.0.2.32"),
    ]


def test_flagged_access_ip_front_door_proxies_management_namespace_with_management_certificate():
    """Verify that an exact access-IP server does not hide its enabled management UI."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "management_ui": True,
                "services": [
                    {"id": "ca"},
                    {"id": "vcf_offline_depot", "port": 443},
                ],
            }
        ],
        ca_certificate_path="/ca.crt",
        ca_key_path="/ca.key",
        management_certificate_path="/management.crt",
        management_key_path="/management.key",
    )

    assert "ssl_certificate /management.crt;" in config
    assert "ssl_certificate_key /management.key;" in config
    assert "location = /ui/management" in config
    assert "location ^~ /ui/management/" in config
    assert "location / {\n    proxy_pass http://127.0.0.1:8000;" in config
    assert "location / {\n    return 404;" not in config


def test_flagged_ca_only_access_keeps_hostname_routes_and_adds_complete_ip_management_front_door():
    """Verify that a CA hostname cannot shadow the management front door on its flagged address."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "management_ui": True,
                "services": [{"id": "ca"}],
            }
        ],
        ca_certificate_path="/ca.crt",
        ca_key_path="/ca.key",
        management_certificate_path="/management.crt",
        management_key_path="/management.key",
    )

    assert "# CA portal HTTPS front door." in config
    assert "# IP-scoped management HTTPS front door." in config
    assert "server_name ca.atlaso.internal;" in config
    assert "server_name _ 192.168.87.32;" in config
    assert "ssl_certificate /ca.crt;" in config
    assert "ssl_certificate /management.crt;" in config
    assert config.count("location / {\n    proxy_pass http://127.0.0.1:8000;") == 2
    assert "location / {\n    return 404;" not in config


def test_flagged_oidc_access_keeps_identity_routes_and_adds_complete_ip_management_front_door():
    """Verify that an OIDC hostname cannot shadow the management front door on its flagged address."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "management_ui": True,
                "services": [{"id": "oidc", "port": 443}],
            }
        ],
        oidc_certificate_path="/oidc.crt",
        oidc_key_path="/oidc.key",
        management_certificate_path="/management.crt",
        management_key_path="/management.key",
    )

    assert "# OIDC HTTPS front door." in config
    assert "# IP-scoped management HTTPS front door." in config
    assert "location ^~ /identity/ {" in config
    assert "ssl_certificate /oidc.crt;" in config
    assert "ssl_certificate /management.crt;" in config
    assert config.count("location / {\n    proxy_pass http://127.0.0.1:8000;") == 2
    assert "location / {\n    return 404;" not in config


def test_flagged_terminal_access_uses_management_certificate_and_complete_front_door():
    """Verify that terminal sharing preserves the management certificate and all stable routes."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "management_ui": True,
                "services": [],
                "web_terminal": True,
            }
        ],
        terminal_certificate_path="/terminal.crt",
        terminal_key_path="/terminal.key",
        management_certificate_path="/management.crt",
        management_key_path="/management.key",
    )

    assert "# Terminal-only HTTPS front door." in config
    assert "ssl_certificate /management.crt;" in config
    assert "ssl_certificate_key /management.key;" in config
    assert "ssl_certificate /terminal.crt;" not in config
    assert "location = /terminal {" in config
    assert "location = /terminal/ws {" in config
    assert "location = /ui/management/terminal/ws {" in config
    assert config.count("proxy_set_header Upgrade $http_upgrade;") >= 2
    assert "location / {\n    proxy_pass http://127.0.0.1:8000;" in config
    assert "location / {\n    return 404;" not in config


def test_enabled_ca_without_listen_address_is_not_publicly_exposed():
    """Verify that enabled ca without listen address is not publicly exposed."""
    entries = public_service_entries(
        interfaces=[PhysicalInterface(name="eth2", role="access", mode="access", ip_cidr="192.168.87.32/24")],
        vlans=[],
        ca_settings=CaSettings(enabled=True, listen_interface="", listen_address="", root_certificate_pem="root"),
        esxi_pxe_boot=None,
        vcf_depot_settings=VcfOfflineDepotSettings(enabled=False),
        vcf_registry_settings=VcfPrivateRegistrySettings(enabled=False),
    )

    assert all(service["id"] != "ca" for entry in entries for service in entry["services"])


def test_public_services_nginx_config_contains_per_ip_scoped_locations():
    """Verify that public services nginx config contains per ip scoped locations."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "services": [
                    {"id": "ca"},
                    {"id": "esxi_pxe"},
                    {"id": "vcf_offline_depot"},
                ],
            },
            {
                "interface": "eth3",
                "role": "access",
                "address": "192.168.88.32",
                "services": [{"id": "vcf_private_registry"}],
            },
        ],
        depot_store_path="/mnt/atlaso-vcf-offline-depot",
        ca_certificate_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.crt",
        ca_key_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.key",
    )

    assert "listen 192.168.87.32:443 ssl;" in config
    assert "server_name ca.atlaso.internal;" in config
    assert "ssl_certificate /etc/atlaso/ca-portal/certs/ca.atlaso.internal.crt;" in config
    assert "ssl_certificate_key /etc/atlaso/ca-portal/certs/ca.atlaso.internal.key;" in config


    assert "IP-scoped HTTPS public services front door." in config
    assert "server_name _ 192.168.87.32;" in config
    assert "location = /ui/public {" in config
    assert "location ^~ /ui/public/ {" in config
    assert "location = /ca {" in config
    assert "location ^~ /ca/ {" in config
    assert "location = /requests {" in config
    assert "location ^~ /requests/ {" in config
    assert "location ^~ /static/ {" in config
    assert "location = /favicon.ico {" in config
    assert "location = /manifest.webmanifest {" not in config
    assert "location = /service-worker.js {" not in config
    assert "/ui/management" not in config
    assert "proxy_set_header X-Forwarded-Proto https;" in config
    assert "listen 192.168.87.32:80;" in config
    assert "server_name _ 192.168.87.32;" in config
    assert "listen 192.168.88.32:80;" not in config
    assert "server_name _ 192.168.88.32;" not in config
    assert "location = /requests/login {" not in config
    assert "location = /requests/logout {" not in config
    assert "\n  location = /login {" not in config
    assert "\n  location = /logout {" not in config
    assert "location /pxe/esxi/ks/" in config
    assert "location /pxe/esxi/claim/" in config
    assert config.count("access_log off;") >= 3
    assert "location /pxe/esxi/attempts/" in config
    assert "alias /var/lib/atlaso/pxe/http/esxi/attempts/;" in config
    assert "location = /pxe/boot.ipxe" in config
    assert "location /pxe/inventory/" in config
    assert "location /pxe/media/" in config
    assert "location = /pxe/esxi/boot.ipxe" in config
    assert config.count("proxy_set_header Host $http_host;") == 6
    assert "location = /pxe/esxi {" in config
    assert "return 301 /pxe/esxi/;" in config
    assert "location = /pxe/esxi/ {" in config
    assert "Atlaso ESXi PXE HTTP root" in config
    assert "alias /var/lib/atlaso/pxe/http/esxi/;" in config
    assert "location = /PROD" in config
    assert "return 301 /PROD/;" in config
    assert "location = /PROD/login {" in config
    assert "location = /PROD/logout {" in config
    assert "location = /PROD/session/activity {" in config
    assert "location = /_atlaso_depot_auth {" in config
    assert "proxy_pass http://127.0.0.1:8000/PROD/auth-check;" in config
    assert "location = /_atlaso_depot_login {" in config
    assert "proxy_pass http://127.0.0.1:8000/PROD/auth-failure;" in config
    assert "location = /PROD/ {" in config
    assert "location ~ ^/PROD/.*/$ {" in config
    assert "location ~ ^/PROD/(?!login$|logout$|auth-check$)(.+[^/])$ {" in config
    assert "auth_request /_atlaso_depot_auth;" in config
    assert "error_page 401 = /_atlaso_depot_login;" in config
    assert "satisfy any;" in config
    assert 'auth_basic "VCF Offline Depot";' in config
    assert "auth_basic_user_file /etc/atlaso/nginx/htpasswd/vcf-offline-depot.htpasswd;" in config
    assert "proxy_set_header X-Atlaso-Depot-Basic-User $remote_user;" in config
    assert "alias /mnt/atlaso-vcf-offline-depot/PROD/$1;" in config
    assert "autoindex off;" in config
    assert "/registry" not in config


def test_oidc_public_service_uses_dedicated_hostname_port_and_closed_routes():
    """Verify that oidc public service uses dedicated hostname port and closed routes."""
    entries = public_service_entries(
        interfaces=[
            PhysicalInterface(
                name="eth0",
                role="management",
                mode="access",
                ip_cidr="192.168.49.10/24",
            ),
            PhysicalInterface(
                name="eth2",
                role="routed",
                mode="access",
                ip_cidr="192.168.87.32/24",
            ),
        ],
        vlans=[],
        ca_settings=CaSettings(enabled=False),
        esxi_pxe_boot=None,
        vcf_depot_settings=VcfOfflineDepotSettings(enabled=False),
        vcf_registry_settings=VcfPrivateRegistrySettings(enabled=False),
        oidc_settings=OidcProviderSettings(
            enabled=True,
            hostname="oidc.atlaso.internal",
            listen_interface="eth2",
            listen_address="192.168.87.32",
            port=8443,
        ),
    )
    assert [entry["address"] for entry in entries] == ["192.168.87.32"]
    oidc_service = entries[0]["services"][0]
    assert oidc_service["id"] == "oidc"
    assert oidc_service["dns_names"] == ["oidc.atlaso.internal"]
    assert oidc_service["port"] == 8443

    config = render_public_services_nginx_config(
        entries,
        oidc_certificate_path="/etc/atlaso/oidc/certs/oidc.atlaso.internal.crt",
        oidc_key_path="/etc/atlaso/oidc/certs/oidc.atlaso.internal.key",
    )
    assert "OIDC HTTPS front door." in config
    assert "listen 192.168.87.32:8443 ssl;" in config
    assert "server_name oidc.atlaso.internal;" in config
    assert "location ^~ /identity/ {" in config
    assert "proxy_set_header X-Atlaso-Listener-Address $server_addr;" in config
    assert "location / {\n    return 404;" in config
    assert "location = /settings" not in config


def test_public_services_nginx_config_brackets_ipv6_https_and_http_listeners():
    """Verify that public services nginx config brackets ipv6 https and http listeners."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "fd87::254",
                "services": [
                    {"id": "ca"},
                    {"id": "esxi_pxe"},
                    {"id": "vcf_offline_depot"},
                ],
                "web_terminal": True,
            }
        ],
        depot_store_path="/mnt/atlaso-vcf-offline-depot",
        ca_certificate_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.crt",
        ca_key_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.key",
        terminal_certificate_path="/etc/atlaso/https/certs/appliance.crt",
        terminal_key_path="/etc/atlaso/https/private/appliance.key",
    )

    assert "listen [fd87::254]:443 ssl;" in config
    assert "listen [fd87::254]:80;" in config
    assert "listen fd87::254:443 ssl;" not in config
    assert "listen fd87::254:80;" not in config


def test_public_services_nginx_config_skips_non_pxe_http_services():
    """Verify that public services nginx config skips non pxe http services."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "services": [{"id": "vcf_offline_depot", "allow_unauthenticated_access": True}],
            },
        ],
        depot_store_path="/mnt/atlaso-vcf-offline-depot",
    )

    assert "server {" not in config
    assert "/PROD/" not in config
    assert "auth_basic" not in config


def test_public_services_nginx_config_omits_ip_depot_routes_when_depot_uses_different_port():
    """Verify that public services nginx config omits ip depot routes when depot uses different port."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "services": [
                    {"id": "ca"},
                    {"id": "vcf_offline_depot", "port": 8443},
                ],
            },
        ],
        depot_store_path="/mnt/atlaso-vcf-offline-depot",
        ca_certificate_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.crt",
        ca_key_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.key",
    )

    assert "CA portal HTTPS front door." in config
    assert "listen 192.168.87.32:443 ssl;" in config
    assert "IP-scoped HTTPS public services front door." not in config
    assert "/PROD/" not in config


def test_public_services_nginx_config_can_expose_terminal_only_on_selected_address():
    """Verify that public services nginx config can expose terminal only on selected address."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth2",
                "role": "access",
                "address": "192.168.87.32",
                "services": [],
                "web_terminal": True,
            }
        ],
        terminal_certificate_path="/etc/atlaso/ca/certs/appliance.crt",
        terminal_key_path="/etc/atlaso/ca/private/appliance.key",
    )

    assert "# Terminal-only HTTPS front door." in config
    assert "listen 192.168.87.32:443 ssl;" in config
    assert "ssl_certificate /etc/atlaso/ca/certs/appliance.crt;" in config
    assert "ssl_certificate_key /etc/atlaso/ca/private/appliance.key;" in config
    assert "location = /ui/public {" in config
    assert "location ^~ /ui/public/ {" in config
    assert "location = /login {" in config
    assert "location = /terminal {" in config
    assert "location = /terminal/tickets {" in config
    assert "location = /terminal/ws {" in config
    assert "proxy_set_header Upgrade $http_upgrade;" in config
    assert "proxy_set_header X-Atlaso-Listener-Address $server_addr;" in config
    assert "location ^~ /static/ {" in config
    assert "location = /dashboard {" not in config
    assert "/ui/management" not in config
    assert "location = /api/" not in config


def test_public_services_nginx_config_merges_terminal_without_duplicate_static_location():
    """Verify that public services nginx config merges terminal without duplicate static location."""
    config = render_public_services_nginx_config(
        [
            {
                "interface": "eth1",
                "role": "access",
                "address": "192.168.87.22",
                "services": [
                    {"id": "ca"},
                    {"id": "vcf_offline_depot"},
                ],
                "web_terminal": True,
            }
        ],
        ca_certificate_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.crt",
        ca_key_path="/etc/atlaso/ca-portal/certs/ca.atlaso.internal.key",
        terminal_certificate_path="/etc/atlaso/https/certs/appliance.crt",
        terminal_key_path="/etc/atlaso/https/private/appliance.key",
    )

    assert "# Terminal-only HTTPS front door." not in config
    assert "location = /terminal {" in config
    assert "location = /terminal/ws {" in config
    assert config.count("location ^~ /static/ {") == 2
