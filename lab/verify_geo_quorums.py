#!/usr/bin/env python3
"""Expand the four-farm KVM lab through first-boot enrollment and fail a gateway."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import time

from bootstrap_host import prepare_bootstrap, verify_bootstrap
from enrollment import publish
from region import DEST, Farm, etcdctl, eventually, run, ssh
from verify_lab_topology import LAB, PROFILES, inspect_guest, qemu_processes, require


FARMS = tuple(Farm(number) for number in range(1, 5))
SMALL = PROFILES / "geo-4x3.yaml"
EXPANDED = PROFILES / "geo-4x4.yaml"


def snapshot(state, profile):
    planned = json.loads(run([LAB, "plan", "-profile", profile]))["guests"]
    observed = {item["guest"]["name"]: item for item in json.loads(run([LAB, "status", "-state", state]))}
    processes = qemu_processes(state)
    require(set(observed) == set(processes) == {guest["name"] for guest in planned},
            f"the lab does not have exactly the running guests in {profile.stem}")
    for guest in planned:
        row = observed[guest["name"]]
        require(row["running"] and row["guest"] == guest, f"unexpected running profile for {guest['name']}")
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(lambda guest: inspect_guest(state, guest, processes[guest["name"]]), planned))


def management(state, farm):
    command = (f"curl -fsS --max-time 1 --cacert {DEST}/pki/ingress-ca.pem -o /dev/null "
               f"-w '%{{http_code}}' https://{farm.arm}/readyz")
    require(ssh(state, farm.operator, command, timeout=8) == b"204", f"the management endpoint for {farm.name} is unhealthy")


def quorum(state, farm):
    endpoints = farm.nodes.values()

    def query(arguments):
        return json.loads(ssh(state, farm.operator, etcdctl(arguments, endpoints)))

    members = query("member list -w json")
    health = query("endpoint health --cluster -w json")
    voters = {member["name"]: str(member["ID"]) for member in members["members"] if not member.get("isLearner")}
    require(set(voters) == set(farm.nodes) and len(members["members"]) == 3,
            f"{farm.name} does not have its expected three voters")
    require(len(health) == 3 and all(endpoint["health"] for endpoint in health), f"an etcd voter in {farm.name} is unhealthy")
    return {"clusterID": str(members["header"]["cluster_id"]), "voters": voters}


def expand(state, package):
    guests = json.loads(run([LAB, "plan", "-profile", EXPANDED]))["guests"]
    workers = [guest for guest in guests if guest["name"].endswith("-node-04")]
    require(len(workers) == 4, "the expanded profile needs one new worker per farm")
    command = [LAB, "up", "-state", state, "-profile", EXPANDED]
    for guest in workers:
        manifest = prepare_bootstrap(state, guest, package)
        command.extend(["-only", guest["name"], "-enrollment-file", manifest])
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda farm: publish(state, farm=farm), FARMS))
    run(command)
    with ThreadPoolExecutor(max_workers=4) as pool:
        enrolled = list(pool.map(lambda guest: verify_bootstrap(state, guest), workers))
    require(len({host["certificateSHA256"] for host in enrolled}) == 4, "two farms shared a worker certificate")
    return enrolled


def fail_gateway(state, farm):
    owners = [node for node in list(farm.nodes)[:2]
              if farm.vip + "/24" in ssh(state, node, "ip -4 -o addr show dev mgmt0").decode()]
    require(len(owners) == 1, f"{farm.name} does not have a unique management VIP owner")
    failed = owners[0]
    failures = 0
    started = time.monotonic()
    try:
        run([LAB, "stop", "-state", state, failed])

        def recovered():
            nonlocal failures
            try:
                management(state, farm)
            except RuntimeError:
                failures += 1
                raise

        eventually(recovered, 15)
        elapsed = round((time.monotonic() - started) * 1000)
        require(elapsed <= 15_000, f"management recovery exceeded the lab deadline in {farm.name}")
        live = [ip for name, ip in farm.nodes.items() if name != failed]
        health = json.loads(ssh(state, farm.operator, etcdctl("endpoint health -w json", live)))
        require(len(health) == 2 and all(endpoint["health"] for endpoint in health), f"{farm.name} lost voting quorum")
        for peer in FARMS:
            if peer.name != farm.name:
                management(state, peer)
        return {"failedNode": failed, "readyAfterMilliseconds": elapsed, "failedReadinessProbes": failures,
                "healthyVotersDuringFailure": len(health), "otherManagementEndpointsReady": True}
    finally:
        run([LAB, "up", "-state", state, "-profile", EXPANDED, "-only", failed])
        eventually(lambda: quorum(state, farm), 60)


def verify(state, package):
    small = snapshot(state, SMALL)
    for farm in FARMS:
        management(state, farm)
    original = {farm.name: quorum(state, farm) for farm in FARMS}
    require(len({row["clusterID"] for row in original.values()}) == 4, "the farms do not have isolated etcd clusters")
    trust = {farm.name: {name: hashlib.sha256((state / farm.pki_dir / name).read_bytes()).hexdigest()
                         for name in ("peer-ca.pem", "storage-ca.pem", "ingress-ca.pem")} for farm in FARMS}
    require(len({digest for row in trust.values() for digest in row.values()}) == 12, "farms share a regional trust root")
    enrolled = expand(state, package)
    expanded = snapshot(state, EXPANDED)
    initial_pids = {guest["node"]: guest["qemuPID"] for guest in small}
    require({guest["node"]: guest["qemuPID"] for guest in expanded if guest["node"] in initial_pids} == initial_pids,
            "the expansion restarted a previously running guest")
    require({farm.name: quorum(state, farm) for farm in FARMS} == original, "compute enrollment changed the voting members")
    outages = {farm.name: fail_gateway(state, farm) for farm in FARMS}
    require({farm.name: quorum(state, farm) for farm in FARMS} == original, "gateway recovery changed the voting members")
    return {"topologyBefore": small, "topologyAfter": expanded, "quorums": original,
            "regionalTrustSHA256": trust, "firstBootWorkers": enrolled, "gatewayOutages": outages}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("state", "package"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    state = args.state.resolve(strict=True)
    proof = verify(state, args.package.resolve(strict=True))
    destination = state / "evidence"
    destination.mkdir(mode=0o700, exist_ok=True)
    (destination / "geo-quorums.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("Four workers enrolled on first boot across four independent KVM farm quorums.")


if __name__ == "__main__":
    main()
