"""Focused tests for vSphere private pair topology admission."""

from __future__ import annotations

from typing import Any

import pytest
from pyVmomi import vim
from pyVmomi.VmomiSupport import Link

from scripts.interop.vsphere_topology import inspect_pair


class Stub:
    def __init__(self) -> None:
        self.values: dict[tuple[str, str, str], Any] = {}

    def set(self, obj: Any, name: str, value: Any) -> None:
        self.values[(type(obj).__name__, obj._moId, name)] = value

    def InvokeAccessor(self, obj: Any, info: Any) -> Any:
        return self.values[(type(obj).__name__, obj._moId, info.name)]


def _vm(stub: Stub, host: vim.HostSystem, network: vim.Network, vm_id: str, mac: str) -> vim.VirtualMachine:
    vm = vim.VirtualMachine(vm_id, stub)
    nic = vim.vm.device.VirtualVmxnet3(
        key=4000,
        macAddress=mac,
        backing=vim.vm.device.VirtualEthernetCard.NetworkBackingInfo(network=network),
        connectable=vim.vm.device.VirtualDevice.ConnectInfo(connected=True, startConnected=True),
    )
    config = vim.vm.ConfigInfo(
        instanceUuid=f"instance-{vm_id}",
        uuid=f"bios-{vm_id}",
        changeVersion=f"version-{vm_id}",
        hardware=vim.vm.VirtualHardware(device=[nic]),
    )
    stub.set(vm, "config", config)
    stub.set(vm, "runtime", vim.vm.RuntimeInfo(host=host, powerState=vim.VirtualMachinePowerState.poweredOn))
    stub.set(vm, "guest", vim.vm.GuestInfo(toolsRunningStatus="guestToolsRunning"))
    return vm


def _fixture() -> tuple[Any, dict[str, Any], vim.VirtualMachine, vim.VirtualMachine, Stub]:
    stub = Stub()
    content = type("Content", (), {})()
    root = vim.Folder("root", stub)
    content.rootFolder = root
    host = vim.HostSystem("host-1", stub)
    network = vim.Network("network-1", stub)
    appliance = _vm(stub, host, network, "vm-1", "00:50:56:aa:00:01")
    peer = _vm(stub, host, network, "vm-2", "00:50:56:aa:00:02")
    switch = vim.host.VirtualSwitch(
        key="switch-key",
        name="vSwitch-test",
        pnic=[],
        portgroup=[Link("group-key")],
        spec=vim.host.VirtualSwitch.Specification(),
    )
    group = vim.host.PortGroup(
        key="group-key",
        vswitch=Link("switch-key"),
        spec=vim.host.PortGroup.Specification(name="private-test", vlanId=0, vswitchName="vSwitch-test"),
    )
    host_network = vim.host.NetworkInfo(vswitch=[switch], portgroup=[group], vnic=[])
    stub.set(host, "config", vim.host.ConfigInfo(network=host_network))
    stub.set(host, "vm", [appliance, peer])
    stub.set(network, "name", "private-test")
    stub.set(network, "host", [host])
    stub.set(network, "vm", [appliance, peer])
    plan = {
        "host_id": "host-1",
        "network_id": "network-1",
        "switch_key": "switch-key",
        "portgroup_key": "group-key",
        "appliance": {"vm_id": "vm-1", "instance_uuid": "instance-vm-1", "bios_uuid": "bios-vm-1", "mac": "00:50:56:aa:00:01", "change_version": "version-vm-1"},
        "peer": {"vm_id": "vm-2", "instance_uuid": "instance-vm-2", "bios_uuid": "bios-vm-2", "mac": "00:50:56:aa:00:02", "change_version": "version-vm-2"},
    }
    return content, plan, appliance, peer, stub


def test_accepts_exact_private_pair() -> None:
    content, plan, appliance, peer, _ = _fixture()
    assert inspect_pair(content, plan) == (appliance, peer)


def test_rejects_extra_vm_even_when_its_adapter_is_disconnected() -> None:
    content, plan, _, _, stub = _fixture()
    host = vim.HostSystem("host-1", stub)
    network = vim.Network("network-1", stub)
    extra = _vm(stub, host, network, "vm-3", "00:50:56:aa:00:03")
    nic = extra.config.hardware.device[0]
    nic.connectable.connected = False
    stub.set(extra, "config", vim.vm.ConfigInfo(
        instanceUuid=extra.config.instanceUuid,
        uuid=extra.config.uuid,
        changeVersion=extra.config.changeVersion,
        hardware=vim.vm.VirtualHardware(device=[nic]),
    ))
    stub.set(network, "vm", [vim.VirtualMachine("vm-1", stub), vim.VirtualMachine("vm-2", stub), extra])
    with pytest.raises(ValueError, match="membership"):
        inspect_pair(content, plan)


def test_rejects_external_uplink() -> None:
    content, plan, _, _, stub = _fixture()
    host = vim.HostSystem("host-1", stub)
    host_network = host.config.network
    host_network.vswitch[0].pnic = [Link("vmnic0")]
    stub.set(host, "config", vim.host.ConfigInfo(network=host_network))
    with pytest.raises(ValueError, match="uplink"):
        inspect_pair(content, plan)


def test_rejects_switch_bridge() -> None:
    content, plan, _, _, stub = _fixture()
    host = vim.HostSystem("host-1", stub)
    host_network = host.config.network
    switch = host_network.vswitch[0]
    switch.spec = vim.host.VirtualSwitch.Specification(
        bridge=vim.host.VirtualSwitch.SimpleBridge(nicDevice="vmnic0")
    )
    stub.set(host, "config", vim.host.ConfigInfo(network=host_network))
    with pytest.raises(ValueError, match="bridge"):
        inspect_pair(content, plan)


def test_rejects_host_virtual_nic_on_private_group() -> None:
    content, plan, _, _, stub = _fixture()
    host = vim.HostSystem("host-1", stub)
    host_network = host.config.network
    host_network.vnic = [vim.host.VirtualNic(portgroup="private-test")]
    stub.set(host, "config", vim.host.ConfigInfo(network=host_network))
    with pytest.raises(ValueError, match="host adapter"):
        inspect_pair(content, plan)


def test_rejects_passthrough_device() -> None:
    content, plan, appliance, _, stub = _fixture()
    config = appliance.config
    config.hardware.device.append(vim.vm.device.VirtualPCIPassthrough(key=4001))
    stub.set(appliance, "config", config)
    with pytest.raises(ValueError, match="passthrough"):
        inspect_pair(content, plan)


def test_rejects_disconnected_target_adapter() -> None:
    content, plan, appliance, _, stub = _fixture()
    config = appliance.config
    config.hardware.device[0].connectable.connected = False
    stub.set(appliance, "config", config)
    with pytest.raises(ValueError, match="not connected"):
        inspect_pair(content, plan)


def test_rejects_changed_vm_identity() -> None:
    content, plan, appliance, _, stub = _fixture()
    config = appliance.config
    config.changeVersion = "changed"
    stub.set(appliance, "config", config)
    with pytest.raises(ValueError, match="identity"):
        inspect_pair(content, plan)
