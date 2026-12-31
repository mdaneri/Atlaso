"""Verify a narrowly scoped vSphere private test-pair topology.

This module checks live inventory facts only. Callers remain responsible for
creation receipts, certificate trust, observation freshness, and rechecks at
mutation boundaries.
"""

from __future__ import annotations

from typing import Any

from pyVmomi import vim


def _managed_object(object_type: type[Any], object_id: str, stub: Any) -> Any:
    if not isinstance(object_id, str) or not object_id:
        raise ValueError("managed object ID is invalid")
    return object_type(object_id, stub)


def _verify_vm(vm: vim.VirtualMachine, expected: dict[str, Any], host_id: str, network_id: str) -> None:
    config = vm.config
    if (
        vm._moId != expected["vm_id"]
        or config.instanceUuid != expected["instance_uuid"]
        or config.uuid != expected["bios_uuid"]
        or config.changeVersion != expected["change_version"]
    ):
        raise ValueError("VM identity changed")
    if vm.runtime.host._moId != host_id or vm.runtime.powerState != vim.VirtualMachinePowerState.poweredOn:
        raise ValueError("VM host or power state changed")
    if vm.guest.toolsRunningStatus != "guestToolsRunning":
        raise ValueError("VMware Tools is not running")

    nics = [device for device in config.hardware.device if isinstance(device, vim.vm.device.VirtualEthernetCard)]
    if len(nics) != 1:
        raise ValueError("VM must have exactly one virtual network adapter")
    nic = nics[0]
    if nic.macAddress.lower() != expected["mac"].lower():
        raise ValueError("VM adapter identity changed")
    if not isinstance(nic.backing, vim.vm.device.VirtualEthernetCard.NetworkBackingInfo):
        raise ValueError("VM adapter uses an unsupported network backing")
    if nic.backing.network._moId != network_id:
        raise ValueError("VM adapter left the admitted network")
    if not nic.connectable.connected or not nic.connectable.startConnected:
        raise ValueError("VM network adapter is not connected")
    forbidden = (
        vim.vm.device.VirtualSriovEthernetCard,
        vim.vm.device.VirtualPCIPassthrough,
        vim.vm.device.VirtualUSB,
        vim.vm.device.VirtualSerialPort,
    )
    if any(isinstance(device, forbidden) for device in config.hardware.device):
        raise ValueError("VM has a passthrough network path")


def inspect_pair(content: Any, plan: dict[str, Any]) -> tuple[vim.VirtualMachine, vim.VirtualMachine]:
    """Verify exact VM identities and an isolated host-local standard port group.

    ``plan`` binds ``host_id``, ``network_id``, ``switch_key``, ``portgroup_key``,
    and ``appliance`` and ``peer`` dictionaries. Each VM dictionary binds
    ``vm_id``, ``instance_uuid``, ``bios_uuid``, ``mac``, and ``change_version``.
    The function uses the authenticated content stub to bind object IDs and
    checks provider-reported host and network membership. It does not verify
    creation receipts, image provenance, certificate trust, or observation
    freshness. Callers must recheck before each mutation.
    """
    try:
        stub = content.rootFolder._stub
        host = _managed_object(vim.HostSystem, plan["host_id"], stub)
        network = _managed_object(vim.Network, plan["network_id"], stub)
        if not isinstance(host, vim.HostSystem) or not isinstance(network, vim.Network):
            raise ValueError("host or network has an unsupported managed object type")
        if [item._moId for item in network.host] != [host._moId]:
            raise ValueError("network host membership is not exactly the selected host")

        host_network = host.config.network
        switches = [item for item in host_network.vswitch if item.key == plan["switch_key"]]
        groups = [item for item in host_network.portgroup if item.key == plan["portgroup_key"]]
        if len(switches) != 1 or len(groups) != 1:
            raise ValueError("standard switch or port group is ambiguous")
        switch, group = switches[0], groups[0]
        group_switch_key = str(group.vswitch)
        switch_group_keys = [str(item) for item in switch.portgroup]
        if group_switch_key != switch.key or switch_group_keys != [group.key]:
            raise ValueError("port group and standard switch membership disagree")
        if group.spec.vswitchName != switch.name or group.spec.vlanId != 0 or network.name != group.spec.name:
            raise ValueError("network is not the admitted untagged standard port group")
        if switch.pnic or switch.spec.bridge is not None:
            raise ValueError("standard switch has an external uplink or bridge")
        for host_nic in host_network.vnic:
            if host_nic.portgroup == group.spec.name:
                raise ValueError("host adapter is connected to the private port group")

        expected = (plan["appliance"], plan["peer"])
        expected_ids = {item["vm_id"] for item in expected}
        host_vms = list(host.vm)
        host_vm_ids = {item._moId for item in host_vms}
        network_vm_ids = {item._moId for item in network.vm}
        if not expected_ids <= host_vm_ids:
            raise ValueError("one or more pair VMs are not registered on the selected host")
        if network_vm_ids != expected_ids or len(network_vm_ids) != 2:
            raise ValueError("private network membership is not exactly the appliance and peer")
        host_network_vm_ids = set()
        for vm in host_vms:
            config = vm.config
            for device in config.hardware.device:
                if isinstance(device, vim.vm.device.VirtualEthernetCard) and isinstance(
                    device.backing, vim.vm.device.VirtualEthernetCard.NetworkBackingInfo
                ) and device.backing.network._moId == network._moId:
                    host_network_vm_ids.add(vm._moId)
        if host_network_vm_ids != expected_ids:
            raise ValueError("host VM inventory disagrees with private network membership")

        appliance, peer = (
            _managed_object(vim.VirtualMachine, item["vm_id"], stub) for item in expected
        )
        _verify_vm(appliance, expected[0], plan["host_id"], plan["network_id"])
        _verify_vm(peer, expected[1], plan["host_id"], plan["network_id"])
        return appliance, peer
    except (AttributeError, KeyError, TypeError, IndexError) as exc:
        raise ValueError("vSphere topology evidence is incomplete") from exc
