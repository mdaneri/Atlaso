"""Exercise the vSphere plugin's standard network evidence contract."""

from datetime import UTC, datetime

import pytest

from scripts.interop.vsphere_topology import inspect_pair


def inventory(plan):
    """Build a complete two-guest standard network observation.

    Args:
        plan: Admitted fixture identities and source expectations.
    """
    vms = []
    for role in ("appliance", "peer"):
        vm = plan[role]
        nic = dict(model="VirtualVmxnet3", mac=vm["mac"], group="private", network_id=plan["network_id"],
                   connected=True, start_connected=True)
        vms.append(dict(vm, nics=[nic], other_devices=[], host_id=plan["host_id"], power="poweredOn",
                        tools="guestToolsRunning", guest_operations_ready=True))
    group = dict(name="private", key=plan["portgroup_key"], switch_key=plan["switch_key"], vlan=0,
                 host_ids=[plan["host_id"]], vm_ids=[vm["vm_id"] for vm in vms], vms=vms)
    return dict(observed_at=datetime.now(UTC).isoformat(), vcenter_uuid=plan["intent"]["vcenter_uuid"],
                build="123", network_id=plan["network_id"], host_id=plan["host_id"],
                switch=dict(key=plan["switch_key"], bridge=None, bridge_devices=[], physical_keys=[], uplinks=[]),
                groups={plan["network_id"]: group}, vmkernel=[], service_console=[])


@pytest.mark.parametrize("fault", ["none", "stale", "extra", "vlan", "bridge", "uplink", "host", "device",
                                   "nic", "disconnected", "identity", "tools", "group", "path"])
def test_pair(fault):
    """Check isolation against a single inventory change.

    Args:
        fault: Scenario selecting the expected outcome or injected failure.
    """
    plan = dict(intent=dict(vcenter_uuid="vc"), host_id="host", network_id="net", switch_key="sw",
                portgroup_key="pg")
    for index, role in enumerate(("appliance", "peer")):
        plan[role] = dict(vm_id=str(index), instance_uuid=str(index), bios_uuid=str(index),
                          change_version="1", mac=str(index))
    row = inventory(plan)
    group = row["groups"]["net"]
    vm = group["vms"][0]
    if fault == "none":
        inspect_pair(row, plan)
        return
    if fault == "stale":
        row["observed_at"] = "2000-01-01T00:00:00+00:00"
    if fault == "extra":
        group["vm_ids"].append("extra")
    if fault == "vlan":
        group["vlan"] = 42
    if fault == "bridge":
        row["switch"]["bridge"] = "SimpleBridge"
    if fault == "uplink":
        row["switch"]["uplinks"].append("vmnic0")
    if fault == "host":
        row["vmkernel"].append(dict(group="private", group_key="pg"))
    if fault == "device":
        vm["other_devices"].append(dict(model="VirtualPCIPassthrough"))
    if fault == "nic":
        vm["nics"] *= 2
    if fault == "disconnected":
        vm["nics"][0]["connected"] = False
    if fault == "identity":
        vm["instance_uuid"] = "another"
    if fault == "tools":
        vm["guest_operations_ready"] = False
    if fault == "group":
        row["groups"]["sibling"] = {}
    if fault == "path":
        group["host_ids"].append("second")
    with pytest.raises(ValueError):
        inspect_pair(row, plan)
