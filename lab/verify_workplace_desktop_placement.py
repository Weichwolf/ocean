#!/usr/bin/env python3
"""Provision and join two independent personal desktops under the shared tenant."""

import argparse
import base64
import json
import shlex
import tempfile
import time
from datetime import datetime
from pathlib import Path
from uuid import UUID, uuid4

from region import NODES, OPERATOR, ROOT, etcdctl, eventually, run, ssh
from verify_onboarding import prepare_operator_client
from verify_workplace_debian import GUEST
from verify_workplace_tenants import POLICY, client_join, operator_arguments


def private_ssh(state, address, known_hosts):
    relay = [ROOT / "bin/ocean-lab", "ssh", "-state", state, GUEST, "--", "nc -N %h %p"]
    options = {"BatchMode": "yes", "ConnectTimeout": "4", "StrictHostKeyChecking": "yes",
               "UserKnownHostsFile": str(known_hosts), "HostKeyAlias": "workplace-image",
               "ProxyCommand": shlex.join(map(str, relay))}
    return (["ssh", "-i", str(state / "desktop-image/ssh")] +
            [entry for key, value in options.items() for entry in ("-o", f"{key}={value}")] + ["debian@" + address])


def pin_desktop_key(state, destination):
    keys = [line.split()[1:3] for line in (state / "desktop-image/known_hosts").read_text().splitlines()
            if line.strip() and not line.startswith("#")]
    if len(keys) != 1 or len(keys[0]) != 2 or keys[0][0] != "ssh-ed25519":
        raise RuntimeError("the desktop image requires one pinned ED25519 host key")
    destination.write_text("workplace-image " + " ".join(keys[0]) + "\n")
    return destination


def vm_records(state, scope):
    base = f"/ocean/v1/regions/farm-1/tenants/{scope['tenantId']}/arm/{scope['subscriptionId']}/virtual-machines/"
    snapshot = ssh(state, OPERATOR, etcdctl(f"get {base} --prefix --write-out=json", NODES.values()), timeout=12)
    rows = [json.loads(base64.b64decode(item["value"])) for item in json.loads(snapshot).get("kvs", [])]
    return {row["machineId"]: row for row in rows}


def creation_timing(state, scope, vm):
    record = vm_records(state, scope)[vm["vmUUID"]]
    base = f"/ocean/v1/regions/farm-1/operations/records/{scope['tenantId']}/{scope['subscriptionId']}/"
    command = etcdctl(f"get {base}{record['creation']} --write-out=json", NODES.values())
    snapshot = json.loads(ssh(state, OPERATOR, command, timeout=12))
    event, = snapshot["kvs"]
    operation = json.loads(base64.b64decode(event["value"]))
    if operation["kind"] != "CreateVirtualMachine" or operation["status"] != "Succeeded":
        raise RuntimeError("the VM has no completed regional creation operation")
    start, stop = (datetime.fromisoformat(operation[key]) for key in ("startTime", "endTime"))
    elapsed = round((stop-start).total_seconds()*1000)
    if not 0 <= elapsed <= vm["readyLimitMilliseconds"]:
        raise RuntimeError("the recorded native creation operation exceeded the VM readiness limit")
    return {"creationMilliseconds": elapsed, "creationLimitMilliseconds": vm["readyLimitMilliseconds"]}


def check_guest(state, vm, scope, employees, host_file, limit):
    commands = private_ssh(state, vm["address"], host_file)

    def guest(command, payload=None, timeout=45):
        return run([*commands, command], payload, timeout=timeout)

    def native_identity():
        result = guest("systemctl is-active --quiet xrdp && sudo cat "
                       "/sys/class/dmi/id/product_uuid /etc/machine-id /proc/sys/kernel/random/boot_id", timeout=10)
        uid, machine_id, boot = result.decode().splitlines()
        if str(UUID(uid)) != vm["vmUUID"]:
            raise RuntimeError("the native desktop hardware UUID did not match its ARM inventory")
        return machine_id, boot

    machine_id, boot = eventually(native_identity, 90)
    interfaces = json.loads(guest("ip -j -4 addr show scope global"))
    interface, = [link["ifname"] for link in interfaces
                  if any(address["local"] == vm["address"] for address in link["addr_info"])]
    script = ROOT / "lab/workplace_debian_client.py"
    guest("sudo install -d -m 0700 /opt/ocean-workplace-client && "
          "sudo sh -c 'umask 077; cat > /opt/ocean-workplace-client/client.py'", script.read_bytes())

    def apply(phase, values):
        command = shlex.join(["sudo", "python3", "-B", "/opt/ocean-workplace-client/client.py", phase])
        return json.loads(guest(command, json.dumps(scope | values | {"interface": interface}).encode(), 80))

    machine = ("W-" + vm["role"]).upper()
    started = time.monotonic()
    handoff = f"/tmp/ocean-workplace-desktop-{uuid4().hex[:12]}.secret"
    try:
        authorization = client_join(state, machine, handoff, "join")
        request = json.loads(ssh(state, OPERATOR, shlex.join(["cat", handoff])))
        apply("join", {"machine": machine, "joinPrincipal": authorization["userPrincipalName"], "joinPassword": request["password"]})
    finally:
        client_join(state, machine, handoff, "close-join")
    observed = eventually(lambda: apply("desktop", {"employees": employees}), 35)
    elapsed = round((time.monotonic() - started)*1000)
    if elapsed > limit or len(observed["staff"]) != 2 or not observed["machineSecureChannel"]:
        raise RuntimeError("the managed desktop did not verify both workforce identities within the join budget")
    return vm | creation_timing(state, scope, vm) | {
                 "bootId": boot, "linuxMachineId": machine_id, "secureChannel": True, "joinAuthorizationClosed": True,
                 "joinMilliseconds": elapsed, "joinLimitMilliseconds": limit, "workforceGroups": observed["staff"]}


def verify(state):
    directory = state / "evidence"
    scope = json.loads((directory / "workplace-directory.json").read_text())["directory"]
    catalog = json.loads((directory / "workplace-vm-catalog.json").read_text())
    linux = next(disk for disk in catalog if disk["osType"] == "Linux")
    limits = json.loads(POLICY.read_text())
    name = "workplace_compute_cli.py"
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", name, "testdata/arm-contract.tsv"))
    arguments = operator_arguments(state, name)
    deadline = limits["desktopVMReadyMilliseconds"]
    request = {"scope": scope, "disk": linux | {"name": "debian-desktop"}, "deadline": deadline, "desktops": scope["accounts"]}
    vms = json.loads(ssh(state, OPERATOR, shlex.join(arguments), json.dumps(request).encode(), timeout=2*deadline/1000+130))
    fixture = (state / "workplace-fixture").read_text().strip()
    employees = json.loads(ssh(state, OPERATOR, shlex.join(["cat", fixture])))["employees"]
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-ssh-") as path:
        known_hosts = pin_desktop_key(state, Path(path) / "known_hosts")
        observed = [check_guest(state, vm, scope, employees, known_hosts, limits["desktopJoinMilliseconds"]) for vm in vms]
    if len(observed) != 2 or any(len({vm[key] for vm in observed}) != 2 for key in ("vmUUID", "address", "bootId", "linuxMachineId")):
        raise RuntimeError("the two personal desktops did not report distinct native instances")
    (directory / "workplace-desktop-placement.json").write_text(json.dumps({"desktops": observed}, indent=2) + "\n")
    print("Both personal desktops match their regional group assignments and run distinct domain-joined Debian guests.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
