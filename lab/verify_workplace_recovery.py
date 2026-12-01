#!/usr/bin/env python3
"""Observe the live workplace under independent local service and host faults."""

import argparse
import base64
import hashlib
import json
import secrets
import shlex
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

from fencing import sign_terminal_states
from prepare_storage_provider import WORKERS
from prepare_workplace_sso import controllers
from region import NODES, OPERATOR, ROOT, VIP, etcdctl, eventually, run, ssh
from verify_enrollment import agent_command, wait_ready
from verify_onboarding import prepare_operator_client
from verify_storage_mounts import clear_partition, partition, send_fence
from verify_workplace_debian import GUEST, GUEST_PROGRAM
from verify_workplace_desktop_placement import pin_desktop_key, private_ssh, vm_records
from verify_workplace_desktop_smb import login
from verify_workplace_live_access import web_check
from verify_workplace_tenants import POLICY, operator_arguments


PROFILE = ROOT / "lab/profiles/workplace.yaml"
CHECKPOINT = "/var/lib/ocean-workplace/recovery-checkpoint"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_time(start, limit, message):
    elapsed = round((time.monotonic()-start)*1000)
    require(elapsed <= limit, message)
    return elapsed


def active_fault(workloads, inject, outage_limit):
    halt = threading.Event()
    evidence = {}
    begun = time.monotonic()

    def load(probe):
        samples = []
        while not halt.is_set():
            started = time.monotonic()
            try:
                probe()
                succeeded = True
            except (RuntimeError, subprocess.TimeoutExpired):
                succeeded = False
            samples.append((started, time.monotonic(), succeeded))
            halt.wait(max(0, 1 - (time.monotonic()-started)))
        return samples

    with ThreadPoolExecutor(max_workers=len(workloads)) as executor:
        tasks = {name: executor.submit(load, probe) for name, probe in workloads.items()}
        try:
            result = inject()
            time.sleep(1)
        finally:
            halt.set()
        for name, task in tasks.items():
            samples = task.result()
            last = begun
            outages = []
            for start, stop, succeeded in samples:
                if succeeded:
                    last = stop
                else:
                    outages.append(round((stop-last)*1000))
            require(len(samples) >= 2 and any(sample[2] for sample in samples),
                    f"the concurrent {name} workload did not observe the fault and recovery")
            gap = max(outages, default=0)
            require(gap <= outage_limit[name], f"the concurrent {name} workload exceeded its fault budget")
            evidence[name] = {"requests": len(samples), "succeeded": sum(sample[2] for sample in samples),
                              "outageMilliseconds": gap, "outageLimitMilliseconds": outage_limit[name]}
    return result | {"concurrentWorkloads": evidence}


def directory_fault(state, scope, limit, sign_in):
    replica = next(peer for peer in scope["controllers"] if not peer["writer"])
    host, container = controllers(state, scope)[replica["dnsName"]]
    started = time.monotonic()
    agent_command(state, host, "podman", "pause", container)
    try:
        result = ssh(state, GUEST, f"dig +short +time=2 +tries=1 @{replica['privateIPv4']} "
                     f"_kerberos._tcp.{scope['domain']} SRV >/dev/null 2>&1; printf '%s' \"$?\"")
        require(result != b"0", "the paused directory controller still answered DNS")
        eventually(sign_in, limit/1000)
        elapsed = check_time(started, limit, "authentication exceeded the directory fault limit")
    finally:
        agent_command(state, host, "podman", "unpause", container)
    return {"pausedController": replica["dnsName"], "survivingSignInMilliseconds": elapsed, "limitMilliseconds": limit}


def gateway_fault(state, web, limit):
    gateways = list(NODES)[:2]

    def owners():
        return [node for node in gateways
                if any(row["local"] == VIP for row in json.loads(ssh(state, node, "ip -4 -j address show dev mgmt0"))[0]["addr_info"])]

    failed, = owners()
    survivor, = [node for node in gateways if node != failed]
    started = time.monotonic()
    ssh(state, failed, "sudo systemctl stop ocean-gateway.service")
    try:
        def healthy():
            require(owners() == [survivor], "the standby did not take the regional management address")
            web()

        eventually(healthy, limit/1000)
        elapsed = check_time(started, limit, "the OAuth gateway handover exceeded its limit")
    finally:
        ssh(state, failed, "sudo systemctl start ocean-gateway.service")
    return {"formerGateway": failed, "survivor": survivor, "sameAddress": True, "recoveryMilliseconds": elapsed, "limitMilliseconds": limit}


def file_fault(state, member, read, limit):
    host = member["host"]
    pid = ssh(state, host, "systemctl show smbd --property=MainPID --value").strip()
    require(pid != b"0", "the Samba file service has no worker to interrupt")
    started = time.monotonic()
    ssh(state, host, "sudo systemctl kill --signal=SIGKILL smbd.service")
    try:
        def healthy():
            current = ssh(state, host, "systemctl show smbd --property=MainPID --value").strip()
            require(current not in (b"0", pid), "Samba has not replaced the failed process")
            read()

        eventually(healthy, limit/1000)
        elapsed = check_time(started, limit, "the Samba worker exceeded its service recovery limit")
    finally:
        ssh(state, host, "sudo systemctl is-active --quiet smbd.service || sudo systemctl start smbd.service")
    return {"host": host, "newSambaProcess": True, "sameCheckpoint": True, "recoveryMilliseconds": elapsed, "limitMilliseconds": limit}


def live_count(state, node):
    key = "/ocean/v1/regions/farm-1/hosts/live/" + node
    snapshot = ssh(state, OPERATOR, etcdctl(f"get {key} --write-out=json", NODES.values()), timeout=8)
    return json.loads(snapshot).get("count", 0)


def vm_fault(state, scope, desktops, member, employees, limits, inspect):
    records = vm_records(state, scope)
    writer, = [host for peer, (host, _) in controllers(state, scope).items()
               if any(item["writer"] and item["dnsName"] == peer for item in scope["controllers"])]
    candidates = [vm for vm in desktops if records[vm["vmUUID"]]["reservation"]["hostId"] not in (member["host"], writer)]
    require(candidates, "no desktop can lose its compute host independently from the writer and file service")
    vm = candidates[0]
    machine = vm["vmUUID"]
    lost = records[machine]["reservation"]["hostId"]
    survivor, = [peer for peer in WORKERS if peer != lost]
    affected = [record for record in records.values() if record["reservation"]["hostId"] == lost]
    for record in affected:
        require(record.get("prepared") and not record.get("fenced"), "a selected VM lacks its active encrypted disk grant")
    marker = secrets.token_bytes(4096)
    digest = hashlib.sha256(marker).hexdigest()
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-recovery-") as directory:
        known_hosts = pin_desktop_key(state, Path(directory) / "known_hosts")
        client = private_ssh(state, vm["address"], known_hosts)

        def boot_id():
            return run([*client, "cat /proc/sys/kernel/random/boot_id"], timeout=7).decode().strip()

        boot_before = boot_id()
        run([*client, "sudo install -d -m 0700 /var/lib/ocean-workplace && sudo sh -c " +
             shlex.quote(f"umask 077; cat > {CHECKPOINT} && sync -f {CHECKPOINT}")], marker, timeout=15)
        started = time.monotonic()
        stopped = False
        partition(state, lost)
        try:
            eventually(lambda: require(live_count(state, lost) == 0, "the partitioned host still owns its live lease"), 28)
            prior = vm_records(state, scope)
            require(all(prior[row["machineId"]]["reservation"] == row["reservation"] for row in affected),
                    "a VM disk moved before the host power fence")
            require(inspect(vm)["powerState"] == "unknown", "the external CLI did not report the lost VM host as unknown")
            assignments = [{"tenantId": scope["tenantId"], "subscriptionId": scope["subscriptionId"], "hostId": lost,
                            "volumeId": record["disk"]["id"], "placementId": record["reservation"]["id"],
                            "generation": record["reservation"]["generation"]} for record in affected]
            proofs = sign_terminal_states(state, assignments)
            stopped = True
            forged = proofs[0] | {"signature": base64.b64encode(bytes(64)).decode()}
            require(send_fence(state, forged) == 403, "the region accepted a forged VM fence")
            for proof in proofs:
                require(send_fence(state, proof) == 204 and send_fence(state, proof) == 204,
                        "the region did not accept and replay the verified powered-off fence")

            def recovered():
                current = vm_records(state, scope)
                require(all(current[row["machineId"]]["reservation"]["hostId"] == survivor and
                            current[row["machineId"]]["reservation"]["pool"] == row["reservation"]["pool"] and
                            current[row["machineId"]]["disk"]["id"] == row["disk"]["id"] and
                            current[row["machineId"]].get("observed") == "Running" for row in affected),
                        "the replacement VM placement has not recovered on the permitted peer")
                require(boot_id() != boot_before, "the replacement desktop did not start a fresh boot")
                current_digest = run([*client, f"sudo sha256sum {CHECKPOINT}"], timeout=8).decode().split()[0]
                require(current_digest == digest, "the recovered VM did not retain the checkpoint bytes")

            eventually(recovered, limits["hostRecovery"]/1000)
            require(inspect(vm)["powerState"] == "running", "the external CLI did not report the recovered VM as running")
            pin_text = run([*client, "sudo openssl x509 -in /etc/xrdp/cert.pem -noout -fingerprint -sha256"], timeout=10).decode()
            pin = pin_text.strip().split("=", 1)[1].replace(":", "").lower()
            account, = [item for item in scope["accounts"] if item["role"] == vm["role"]]
            connected = login(state, client, vm, account, employees[vm["role"]]["password"], pin, True, limits["reconnect"])
            elapsed = check_time(started, limits["hostRecovery"], "fenced VM recovery and file reconnection exceeded their limit")
        finally:
            if stopped or not (state / "nodes" / lost / "qmp").is_socket():
                run([ROOT / "bin/ocean-lab", "up", "-state", state, "-profile", PROFILE, "-only", lost], timeout=110)
                wait_ready(state, lost)
            else:
                clear_partition(state, lost)
        old_maps = json.loads(ssh(state, lost, "sudo rbd device list --format json"))
        require(not any(mapping["name"] in {item["disk"]["id"] for item in affected} for mapping in old_maps),
                "the retired compute worker still owns a relocated disk map")
    return {"fencedHost": lost, "survivor": survivor, "fencedVMs": len(affected), "sameCheckpoint": True,
            "placementRetained": True, "recoveryMilliseconds": elapsed, "limitMilliseconds": limits["hostRecovery"],
            "rdpReconnectMilliseconds": connected["elapsedMilliseconds"]}


def verify(state):
    evidence = state / "evidence"
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    file_proof = json.loads((evidence / "workplace-files.json").read_text())
    desktops = json.loads((evidence / "workplace-desktop-placement.json").read_text())["desktops"]
    server = json.loads((evidence / "workplace-windows-core.json").read_text())
    employees = json.loads(ssh(state, OPERATOR, shlex.join(["cat", (state / "workplace-fixture").read_text().strip()])))["employees"]
    profile = json.loads(POLICY.read_text())
    thresholds = profile["recoveryMilliseconds"]
    member = file_proof["member"]
    writer = next(peer for peer in scope["controllers"] if peer["writer"])
    account = next(item for item in scope["accounts"] if item["role"] == "support") | employees["support"]
    checkpoint = next(item for item in file_proof["observations"] if item["role"] == "support")
    smb = {"member": member, "controller": writer["privateIPv4"], "domain": scope["domain"], "account": account, "checkpoint": checkpoint}

    def read():
        command = shlex.join(["python3", "-B", f"{GUEST_PROGRAM}/workplace_smb_client.py"])
        reply = json.loads(ssh(state, GUEST, command, json.dumps(smb).encode(), timeout=25))
        require(reply["sameCheckpoint"], "the Support share did not return its acknowledged data")

    def web():
        require(web_check(state, scope["tenantId"], "support")["allowed"], "the active Support web session lost its grant")

    def sign_in():
        verified = ssh(state, GUEST, shlex.join(["sudo", "python3", "-B", f"{GUEST_PROGRAM}/workplace_debian_client.py", "verify"]),
                       json.dumps(scope | {"employees": employees}).encode(), timeout=24)
        require(json.loads(verified)["machineSecureChannel"], "the client lost its trust during the replica fault")

    web()
    read()
    protocols = {"web": web, "smb": read}
    program = "workplace_policy_cli.py"
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", program, "testdata/arm-contract.tsv"))
    cache = "/tmp/ocean-workplace-recovery-" + uuid4().hex
    operator = operator_arguments(state, program) + ["--cache", cache, "--action"]

    def inspect(vm):
        return json.loads(ssh(state, OPERATOR, shlex.join(operator + ["inspect"]), json.dumps(vm).encode(), timeout=15))

    try:
        ssh(state, OPERATOR, shlex.join(operator + ["open"]), timeout=120)
        faults = {
            "directory": lambda: directory_fault(state, scope, thresholds["directory"], sign_in),
            "gateway": lambda: gateway_fault(state, web, thresholds["gateway"]),
            "fileService": lambda: file_fault(state, member, read, thresholds["fileService"]),
        }
        proof = {}
        for name, execute in faults.items():
            proof[name] = active_fault(protocols, execute, thresholds["concurrent"][name])
            print(f"{name} {json.dumps(proof[name])}", flush=True)
        limit = profile["cleanupMilliseconds"]
        release = {"resource": server, "limitMilliseconds": limit}
        released = json.loads(ssh(state, OPERATOR, shlex.join(operator + ["release-server-core"]),
                                  json.dumps(release).encode(), timeout=limit/1000+35))
        require(released["serverCoreFixtureReleased"], "the completed Server Core fixture still reserves failover capacity")
        proof["vmHost"] = active_fault(
            protocols, lambda: vm_fault(state, scope, desktops, member, employees, thresholds, inspect),
            thresholds["concurrent"]["vmHost"]) | released
    finally:
        ssh(state, OPERATOR, shlex.join(["rm", "-rf", "--", cache]))
    (evidence / "workplace-recovery.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("The concurrent workplace campaign observed each independent directory, gateway, Samba and fenced compute fault.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
