#!/usr/bin/env python3
"""Verify a regional Server Core VM, scoped join, reboot, and secure channel."""

import argparse
import json
import shlex
import time
from pathlib import Path
from uuid import UUID, uuid4

from prepare_workplace_vm_catalog import prepare as prepare_catalog
from region import OPERATOR, ROOT, eventually, ssh, upload
from verify_onboarding import prepare_operator_client
from verify_workplace_debian import GUEST, GUEST_PROGRAM
from verify_workplace_desktop_placement import creation_timing
from verify_workplace_tenants import POLICY, client_join, operator_arguments


def verify(state):
    evidence = state / "evidence"
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    catalog_path = evidence / "workplace-vm-catalog.json"
    if not catalog_path.exists():
        prepare_catalog(state)
    catalog = json.loads(catalog_path.read_text())
    core = next(disk for disk in catalog if disk["osType"] == "Windows")
    limits = json.loads(POLICY.read_text())
    program = "workplace_compute_cli.py"
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", program, "testdata/arm-contract.tsv"))
    args = operator_arguments(state, program)
    deadline = limits["serverCoreVMReadyMilliseconds"]
    specification = {"scope": scope, "name": "server-core", "disk": core | {"name": "server-core"}, "deadline": deadline}
    vm = json.loads(ssh(state, OPERATOR, shlex.join(args), json.dumps(specification).encode(), timeout=deadline/1000+120))
    client = "workplace_windows_client.py"
    upload(state, GUEST, {client: (ROOT / "lab" / client).read_bytes()}, GUEST_PROGRAM)
    secret = json.loads((state / "server-core-install/fixture.secret").read_text())
    writer = next(controller for controller in scope["controllers"] if controller["writer"])
    domain = {"domain": scope["domain"], "controller": writer["dnsName"]}

    def probe(action, response_seconds=14, **values):
        config = {"address": vm["address"], "probePassword": secret["password"], "responseSeconds": response_seconds,
                  "request": {"action": action} | values}
        args = ["python3", "-B", f"{GUEST_PROGRAM}/{client}"]
        return json.loads(ssh(state, GUEST, shlex.join(args), json.dumps(config).encode(), timeout=response_seconds+18))

    probe_started = time.monotonic()
    probe_limit = limits["serverCoreProbeReadyMilliseconds"]
    before = eventually(lambda: probe("identity"), probe_limit/1000)
    probe_elapsed = round((time.monotonic()-probe_started)*1000)
    if probe_elapsed > probe_limit:
        raise RuntimeError("the native Windows probe did not become available within its readiness limit")
    machine = "WORKPLACECORE"
    if before["machine"] != machine or str(UUID(before["machineUUID"])) != vm["vmUUID"] or before["build"] != "26100":
        raise RuntimeError("the native Server Core identity differs from the regional VM identity")
    if before["member"] and before["domain"].lower() != scope["domain"]:
        raise RuntimeError("the Server Core VM is a member of a different domain")
    started = time.monotonic()
    handoff = f"/tmp/ocean-workplace-core-{uuid4().hex[:10]}.secret"
    if not before["member"]:
        try:
            authorization = client_join(state, machine, handoff, "join")
            request = json.loads(ssh(state, OPERATOR, shlex.join(["cat", handoff])))
            probe("join", 60, **domain, dns=writer["privateIPv4"], principal=authorization["userPrincipalName"],
                  password=request["password"])
        except Exception as failure:
            try:
                client_join(state, machine, handoff, "close-join")
            except Exception as cleanup:
                failure.add_note(f"closing the scoped machine join also failed: {cleanup}")
            raise
    else:
        raise RuntimeError("use a fresh Server Core VM for the timed join and reboot acceptance")

    def confirmed():
        after = probe("verify-domain", **domain)
        if after["bootTime"] == before["bootTime"]:
            raise RuntimeError("the native Server Core guest has not rebooted after joining")
        return after

    try:
        after = eventually(confirmed, limits["serverCoreJoinMilliseconds"]/1000)
    finally:
        client_join(state, machine, handoff, "close-join")
    elapsed = round((time.monotonic() - started)*1000)
    if (elapsed > limits["serverCoreJoinMilliseconds"] or before["machineUUID"] != after["machineUUID"] or
            not after["secureChannel"] or after["domain"].lower() != scope["domain"] or vm["address"] not in after["privateAddresses"]):
        raise RuntimeError("Server Core did not preserve its identity and secure channel within the join limit")
    fixture = (state / "workplace-fixture").read_text().strip()
    employees = json.loads(ssh(state, OPERATOR, shlex.join(["cat", fixture])))["employees"]
    grants = [account | {"password": employees[account["role"]]["password"]} for account in scope["accounts"]]
    observed = probe("verify-staff", 40, domain=scope["domain"], accounts=grants)["staff"]
    if ({(item["userPrincipalName"], item["groupSID"]) for item in observed if item["nativeLogon"]} !=
            {(item["userPrincipalName"], item["groupSID"]) for item in grants}):
        raise RuntimeError("the OS did not return both scoped Windows workforce grants")
    media = json.loads((state / "server-core/media.json").read_text())
    proof = vm | creation_timing(state, scope, vm) | {
                  "probeReadyMilliseconds": probe_elapsed, "probeReadyLimitMilliseconds": probe_limit,
                  "build": after["build"], "installationMediaSHA256": media["installationMediaSHA256"],
                  "bootChanged": True, "machineSecureChannel": True, "sharedDomain": True,
                  "staff": observed, "joinAuthorizationClosed": True, "joinMilliseconds": elapsed,
                  "joinLimitMilliseconds": limits["serverCoreJoinMilliseconds"]}
    (evidence / "workplace-windows-core.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("The regional Windows VM preserved its identity and proved the private Samba secure channel after reboot.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
