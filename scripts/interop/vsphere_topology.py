"""Evaluate fresh standard_network_evidence from the VMware vSphere plugin."""

from datetime import UTC, datetime


def inspect_pair(row: dict, plan: dict) -> None:
    """Refuse incomplete evidence or any path outside the authorized two-VM lab.

    Args:
        row: Unmodified result of the plugin's double inventory observation.
        plan: Independently admitted creation and first-boot identities.
    """
    observed = datetime.fromisoformat(row["observed_at"])
    if not 0 <= (datetime.now(UTC) - observed).total_seconds() <= 30:
        raise ValueError("stale vSphere observation")
    network, host = plan["network_id"], plan["host_id"]
    switch = row["switch"]
    if (row["vcenter_uuid"] != plan["intent"]["vcenter_uuid"] or not row["build"]
            or row["host_id"] != host or row["network_id"] != network
            or switch["key"] != plan["switch_key"] or switch["bridge"] is not None
            or any(switch[k] != [] for k in ("uplinks", "physical_keys", "bridge_devices"))
            or list(row["groups"]) != [network]):
        raise ValueError("vSphere placement or switch changed")
    group = row["groups"][network]
    if (group["key"] != plan["portgroup_key"] or group["switch_key"] != switch["key"]
            or group["host_ids"] != [host] or type(group["vlan"]) is not int or group["vlan"] != 0):
        raise ValueError("private port group changed")
    for kind in ("vmkernel", "service_console"):
        for adapter in row[kind]:
            if ("switch_uuid" not in adapter
                    and (adapter["group_key"] == group["key"] or adapter["group"] == group["name"])):
                raise ValueError("host adapter on private network")
    expected = {plan[r]["vm_id"]: plan[r] for r in ("appliance", "peer")}
    if (len(expected) != 2 or group["vm_ids"] != sorted(expected)
            or [v["vm_id"] for v in group["vms"]] != sorted(expected)):
        raise ValueError("private network membership changed")
    for vm in group["vms"]:
        original = expected[vm["vm_id"]]
        if (any(vm[k] != original[k] for k in ("instance_uuid", "bios_uuid", "change_version"))
                or vm["host_id"] != host or vm["power"] != "poweredOn"
                or vm["tools"] != "guestToolsRunning" or vm["guest_operations_ready"] is not True):
            raise ValueError("guest identity or readiness changed")
        nic, = vm["nics"]
        if (nic["mac"].lower() != original["mac"] or nic["network_id"] != network
                or nic["group"] != group["name"] or nic["connected"] is not True
                or nic["start_connected"] is not True
                or nic["model"] not in {"VirtualVmxnet3", "VirtualE1000", "VirtualE1000e"}):
            raise ValueError("guest network adapter changed")
        for device in vm["other_devices"]:
            if any(t in device["model"] for t in ("Passthrough", "SerialPort", "ParallelPort", "USBDevice")):
                raise ValueError("additional guest device path")
            if device["model"] == "VirtualUSB":
                raise ValueError("USB passthrough")
