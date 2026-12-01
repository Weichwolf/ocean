#!/usr/bin/env python3
"""Exercise the workplace virtual-machine contract with the stock Azure CLI."""

import argparse
import ipaddress
import json
import sys
import tempfile
import time
from pathlib import Path
from uuid import UUID

from arm_cli import load_matrix
from workplace_cli import commands, expect_arm_denial, provision_tenants, session, write_private


def provision(owner, neighbor, matrix, scope, name, disk, deadline):
    call = commands(owner, matrix, "VM-01")
    base = f"{owner.origin}/subscriptions/{scope['subscriptionId']}/resourceGroups/{scope['group']}/providers/"
    image = base + "Microsoft.Compute/images/" + disk["name"]
    nic = base + "Microsoft.Network/networkInterfaces/" + name
    vm = base + "Microsoft.Compute/virtualMachines/" + name
    os_disk = name + "-os"
    disk_id = base + "Microsoft.Compute/disks/" + os_disk
    location = owner.cli.config["location"]
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-compute-") as directory:
        image_body = Path(directory) / "image.json"
        nic_body = Path(directory) / "nic.json"
        vm_body = Path(directory) / "vm.json"
        write_private(image_body, {"location": location, "properties": {"hyperVGeneration": "V2", "storageProfile": {
            "osDisk": {"osType": disk["osType"], "osState": "Specialized", "blobUri": disk["blobUri"]},
        }}})
        write_private(nic_body, {"location": location, "properties": {"ipConfigurations": [{"name": "primary", "properties": {
            "subnet": {"id": scope["subnetId"]}, "privateIPAllocationMethod": "Dynamic",
        }}]}})
        write_private(vm_body, {"location": location, "properties": {
            "hardwareProfile": {"vmSize": "Standard_B1ms" if disk["osType"] == "Windows" else "Standard_B1s"},
            "storageProfile": {"imageReference": {"id": image.removeprefix(owner.origin)}, "osDisk": {
                "name": os_disk, "createOption": "FromImage", "deleteOption": "Delete",
                "managedDisk": {"storageAccountType": "Standard_LRS"},
            }},
            "networkProfile": {"networkInterfaces": [{"id": nic.removeprefix(owner.origin)}]},
        }})
        started = time.monotonic()
        call("vm-image-put", imageId=image, imageBody=image_body)
        call("vm-private-nic-put", nicId=nic, nicBody=nic_body)
        call("vm-put-replay", vmId=vm, vmBody=vm_body)
        original = call("vm-get", vmId=vm)["properties"]["vmId"]
        call("vm-put-replay", vmId=vm, vmBody=vm_body)
    while time.monotonic() - started <= deadline / 1000:
        statuses = {status["code"] for status in call("vm-power-state", vmId=vm)["statuses"]}
        if {"ProvisioningState/Succeeded", "PowerState/running"} <= statuses:
            break
        time.sleep(3)
    else:
        raise RuntimeError("the CLI VM did not reach running within the declared limit")
    elapsed = round((time.monotonic()-started)*1000)
    if elapsed > deadline:
        raise RuntimeError("the CLI VM boot exceeded its deadline")
    vm_view = call("vm-get", vmId=vm)["properties"]
    network = call("vm-private-nic-get", nicId=nic)["properties"]
    backing = call("vm-os-disk-get", diskId=disk_id)["properties"]
    registered = call("vm-image-get", imageId=image)["properties"]["storageProfile"]["osDisk"]
    if (vm_view["vmId"] != original or network["virtualMachine"]["id"].lower() != vm.removeprefix(owner.origin).lower() or
            backing["osType"] != disk["osType"] or registered["osType"] != disk["osType"] or
            backing["diskSizeGB"] != disk["sizeGiB"] or registered["diskSizeGB"] != disk["sizeGiB"]):
        raise RuntimeError("the regional VM, NIC, disk and image views do not match the original creation")
    address = ipaddress.IPv4Address(network["ipConfigurations"][0]["properties"]["privateIPAddress"])
    if address not in ipaddress.IPv4Network(scope["subnetPrefix"]):
        raise RuntimeError("the management view did not assign a private workplace address")
    denial = load_matrix(matrix, "WORKPLACE-67")["workplace-foreign-vm-get"]
    expect_arm_denial(neighbor, denial, vm, "SubscriptionNotFound")
    return {"name": name, "vm": vm.removeprefix(owner.origin), "vmUUID": str(UUID(original)), "address": str(address),
            "image": image.removeprefix(owner.origin), "nic": nic.removeprefix(owner.origin), "disk": disk_id.removeprefix(owner.origin),
            "osType": disk["osType"], "foreignVMDenied": True, "readyMilliseconds": elapsed, "readyLimitMilliseconds": deadline}


def desktop(owner, neighbor, matrix, scope, vm, staff):
    call = commands(owner, matrix, "WORKPLACE-33", "WORKPLACE-68")
    identifier = (f"/subscriptions/{scope['subscriptionId']}/resourceGroups/{scope['group']}/"
                  f"providers/Ocean.Desktop/personalDesktops/{vm['name']}")
    policy = {"virtualMachineId": vm["vm"], "principalType": "Group", "principalId": staff["groupId"]}
    request = {"location": owner.cli.config["location"], "properties": policy}
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-desktop-") as directory:
        path = Path(directory) / "assignment.json"
        write_private(path, request)
        initial = call("workplace-desktop-put", arm=owner.origin, desktopId=identifier, desktopPolicyJson=path)
        replay = call("workplace-desktop-put", arm=owner.origin, desktopId=identifier, desktopPolicyJson=path)
    view = call("desktop-assignment-get", arm=owner.origin, desktopId=identifier)
    if any(reply["id"].lower() != identifier.lower() or
           reply["properties"]["virtualMachineId"].lower() != policy["virtualMachineId"].lower() or
           str(UUID(reply["properties"]["machineId"])) != vm["vmUUID"] or
           any(reply["properties"][key] != policy[key] for key in ("principalType", "principalId"))
           for reply in (initial, replay, view)):
        raise RuntimeError("the regional desktop assignment differs from the requested VM and staff group")
    foreign = load_matrix(matrix, "WORKPLACE-68")["workplace-foreign-desktop-get"]
    expect_arm_denial(neighbor, foreign, owner.origin + identifier, "SubscriptionNotFound")
    return vm | {"desktop": identifier, "groupId": staff["groupId"], "role": staff["role"], "foreignAssignmentDenied": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "matrix", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    arguments = parser.parse_args()
    request = json.load(sys.stdin)
    state = json.loads(arguments.fixture.read_text())
    tenants = provision_tenants(json.loads(arguments.settings.read_text()), state["requests"])
    scope = request["scope"] | {"group": state["group"]}
    if tenants["workplace"]["tenant"] != scope["tenantId"] or tenants["workplace"]["subscription"] != scope["subscriptionId"]:
        raise RuntimeError("the VM fixture does not belong to the selected directory")
    with session(tenants["workplace"], arguments.matrix) as owner, session(tenants["neighbor"], arguments.matrix) as neighbor:
        if "desktops" in request:
            output = []
            for staff in request["desktops"]:
                vm = provision(owner, neighbor, arguments.matrix, scope, staff["role"]+"-desktop", request["disk"], request["deadline"])
                output.append(desktop(owner, neighbor, arguments.matrix, scope, vm, staff))
        else:
            output = provision(owner, neighbor, arguments.matrix, scope, request["name"], request["disk"], request["deadline"])
        print(json.dumps(output))


if __name__ == "__main__":
    main()
