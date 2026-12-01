#!/usr/bin/env python3
"""Exercise approved cross-farm allocations on a paired KVM lab and a real worker."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import tempfile
import time

from enrollment import publish
from geo_kvm_mesh import DEST, PATHS, discovery_name, gateway, node, overlay
from prepare_container_groups import NETWORK, SERVICE
from region import DEST as REGION, ROOT, Farm, etcdctl, eventually, run, ssh, upload
from verify_enrollment import agent_command, wait_ready
from verify_container_groups import pinned_image
from verify_farm_pairing import PAIR_PORT
from verify_lab_topology import require


HOME, TARGET, OTHER = 1, 2, 3
GRANT = "lab-http"
TENANT = "36deade0-afb2-4f09-8543-35ae00e106a8"
HOME_SUB = "a5d7d593-bba6-4f84-bbe3-3e205ec71f12"
TARGET_SUB = "62bb0121-f6c1-42c0-9bf8-8acb70c4cdf8"
GROUP = "ocean-geo-placement-lab"
SUBNET = f"/subscriptions/{TARGET_SUB}/resourceGroups/{GROUP}/providers/Microsoft.Network/virtualNetworks/workload/subnets/apps"
PREFIX = "10.232.2.0/24"
ETCD_ROOT = "/ocean/v1/regions/farm-2"


def fixture(state):
    grant = {"home": "farm-1", "homeTenant": TENANT, "homeSubscription": HOME_SUB, "targetTenant": TENANT, "targetSubscription": TARGET_SUB,
             "resourceGroup": GROUP, "subnetId": SUBNET, "prefix": PREFIX, "limit": 1,
             "container": {"image": pinned_image("aci-helloworld"), "ports": [{"port": 80, "protocol": "TCP"}],
                           "resources": {"requests": {"cpu": 0.25, "memoryInGB": 0.125}}}}
    seed_target(state, Farm(TARGET), grant)
    return grant


def seed_target(state, farm, grant):
    with tempfile.TemporaryDirectory(prefix="ocean-route-placement-") as directory:
        binary = Path(directory) / "inputs.test"
        run(["go", "test", "-mod=readonly", "-tags=e2e", "-trimpath", "-c", "-o", binary, "./internal/controlplane"], timeout=180)
        upload(state, farm.operator, {"bin/placement-inputs.test": binary.read_bytes()})
    endpoints = ",".join(f"https://{address}:2379" for address in farm.nodes.values())
    command = ["env", f"OCEAN_E2E_ETCD_ENDPOINTS={endpoints}", f"OCEAN_E2E_ETCD_PKI={REGION}/pki",
               f"OCEAN_E2E_PLACEMENT_FARM={farm.name}", f"{REGION}/bin/placement-inputs.test", "-test.run=^TestSeedFederatedPlacementLab$"]
    capture = f"result=$({shlex.join(command)}) || {{ printf '%s\\n' \"$result\" >&2; exit 1; }}; printf '%s\\n' \"$result\""
    output = ssh(state, farm.operator, capture, json.dumps(grant).encode())
    require(b"PASS" in output, f"the target fixtures failed: {output.decode(errors='replace')}")


def prepare(state, grant):
    prepare_target(state, TARGET, {GRANT: grant})


def prepare_target(state, number, grants, *, workers=()):
    farm = Farm(number)
    sealing_key = state / farm.enrollment_dir / "geo-workload-secrets.key"
    if not sealing_key.exists():
        with os.fdopen(os.open(sealing_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(secrets.token_bytes(32))
    publish(state, workloads={"defaultPlacement": {"pools": ["lab-default"], "quota": {"cpuMillis": 500, "memoryMiB": 256}}},
            workload_key=sealing_key, farm=farm)
    config = {**NETWORK, "protectedPrefixes": [prefix for prefix in NETWORK["protectedPrefixes"] if prefix != "10.232.0.0/16"]}
    for worker in workers or (node(number, 4),):
        upload(state, worker, {"workload-network.json": json.dumps(config).encode()}, "/etc/ocean-agent")
        ssh(state, worker, f"sudo systemctl enable --now {SERVICE}")
        wait_ready(state, worker)
    federation = (ROOT / "bin/ocean-federation").read_bytes()
    configurations = {path: json.loads(ssh(state, gateway(number, path), f"cat {DEST}/federation.json")) for path in PATHS}
    catalogue = dict(grants)
    for configuration in configurations.values():
        for name, entry in configuration.get("placementGrants", {}).items():
            require(catalogue.setdefault(name, entry) == entry, "the test cannot replace an existing placement grant")
    for path in PATHS:
        target = gateway(number, path)
        configuration = configurations[path]
        configuration["placementGrants"] = catalogue
        upload(state, target, {"bin/ocean-federation.next": federation, "federation.json": json.dumps(configuration).encode()}, DEST)
        ssh(state, target, f"sudo mv {DEST}/bin/ocean-federation.next {DEST}/bin/ocean-federation && sudo systemctl restart ocean-mesh-federation")


def peer(state, path, allocation, *, source=HOME, claimed=HOME, generation=0, mode="", subscription=HOME_SUB):
    host = discovery_name(TARGET)
    name = f"farm-{source}-{path}"
    command = ["curl", "--noproxy", "*", "-sS", "--max-time", "4", "--interface", overlay(path, source),
               "--resolve", f"{host}:{PAIR_PORT}:{overlay(path, TARGET)}", "--cacert", f"{DEST}/pki/federation.pem",
               "--cert", f"{DEST}/pki/{name}.pem", "--key", f"{DEST}/pki/{name}.key", "-w", "\n%{http_code}"]
    if generation:
        intent = {"grant": GRANT, "tenant": TENANT, "subscription": subscription, "generation": generation, "mode": mode}
        command.extend(["-X", "PUT", "-H", "Content-Type: application/json", "--data", json.dumps(intent)])
    command.append(f"https://{host}:{PAIR_PORT}/ocean/federation/v1/placements/farm-{claimed}/{allocation}")
    received = ssh(state, gateway(source, path), shlex.join(command), timeout=8).decode()
    body, status = received.rsplit("\n", 1)
    return int(status), json.loads(body) if int(status) < 300 else body.strip()


def expect(state, expected, path, allocation, **kwargs):
    status, output = peer(state, path, allocation, **kwargs)
    require(status == expected, f"allocation request returned HTTP {status} instead of {expected}: {output}")
    return output


def observed(state, allocation, status):
    view = expect(state, 200, PATHS[0], allocation)
    require(view["state"] == status, f"allocation state is {view['state']}, waiting for {status}")
    return view


def store(state, arguments):
    farm = Farm(TARGET)
    return json.loads(ssh(state, farm.operator, etcdctl(arguments + " -w json", farm.nodes.values())))


def workload_count(state):
    return len(workload_rows(state, "--keys-only"))


def workload_prefix():
    return f"{ETCD_ROOT}/tenants/{TENANT}/arm/{TARGET_SUB}/containers/{GROUP}/"


def workload_rows(state, options=""):
    prefix = workload_prefix()
    rows = store(state, f"get {prefix} --prefix {options}").get("kvs", [])
    return [row for row in rows if re.fullmatch(r"microsoft\.containerinstance/containergroups/ocean-geo-[a-f0-9]{32}",
                                               base64.b64decode(row["key"]).decode().removeprefix(prefix))]


def usage(state):
    base = f"{ETCD_ROOT}/tenants/{TENANT}/arm/{TARGET_SUB}"
    counters = ((f"{base}/placement-usage", {"cpuMillis": 0, "memoryMiB": 0}),
                (f"{ETCD_ROOT}/federation/placement-usage/{GRANT}", 0))
    sampled = []
    for key, empty in counters:
        rows = store(state, f"get {key}").get("kvs", [])
        sampled.append(json.loads(base64.b64decode(rows[0]["value"])) if rows else empty)
    return sampled


def reservation(state):
    rows = workload_rows(state)
    require(len(rows) == 1, "the target must hold exactly one regional workload")
    return json.loads(base64.b64decode(rows[0]["value"]))["reservation"]


def http(state, endpoint):
    command = ["curl", "--noproxy", "*", "-fsS", "--max-time", "2", f"http://{endpoint}/"]
    body = ssh(state, node(TARGET, 3), shlex.join(command), timeout=6)
    require(b"<title>Welcome to Azure Container Instances!</title>" in body, "the private endpoint did not return the pinned HTTP fixture")


def block_outbound_heartbeats(state, path):
    rules = f"""table ip ocean_placement_fault {{
  chain outgoing {{
    type filter hook output priority 0; policy accept;
    oifname "mesh0" ip daddr {overlay(path, HOME)} tcp dport {PAIR_PORT} counter drop
  }}
}}
"""
    ssh(state, gateway(TARGET, path), "sudo nft -f -", rules.encode())


def withdraw_authority(state, allocation, endpoint):
    configured = []
    try:
        for path in PATHS:
            block_outbound_heartbeats(state, path)
            configured.append(path)
        def expired():
            paths = store(state, f"get {ETCD_ROOT}/federation/paths/farm-1/ --prefix --keys-only")
            require(paths.get("count", 0) == 0, "the home farm path leases have not expired")

        eventually(expired, 30)
        for path in PATHS:
            expect(state, 503, path, allocation, generation=3, mode="Retire")
        require(workload_count(state) == 1, "partitioned control changed target allocations")
        http(state, endpoint)
    finally:
        for path in configured:
            ssh(state, gateway(TARGET, path), "sudo nft delete table ip ocean_placement_fault")
    eventually(lambda: observed(state, allocation, "Ready"), 30)


def exercise(state, ids):
    eventually(lambda: expect(state, 404, PATHS[0], ids[0]), 40)
    initial_usage = usage(state)
    require(initial_usage == [{"cpuMillis": 0, "memoryMiB": 0}, 0], "the disposable target quota is already in use")
    expect(state, 403, PATHS[0], ids[0], source=OTHER, claimed=OTHER, generation=1, mode="Active")
    expect(state, 403, PATHS[0], ids[0], subscription=TARGET_SUB, generation=1, mode="Active")
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = [pool.submit(peer, state, path, allocation, generation=1, mode="Standby")
                 for path, allocation in zip(PATHS, ids, strict=True)]
        statuses = [task.result()[0] for task in tasks]
    require(sorted(statuses) == [202, 429], f"concurrent allocations exceeded the grant limit: {statuses}")
    winner, next_id = ids[statuses.index(202)], ids[statuses.index(429)]
    start = time.monotonic()
    standby = eventually(lambda: observed(state, winner, "Reserved"), 90)
    standby_ms = round((time.monotonic() - start) * 1000)
    require("endpoint" not in standby, "standby exposed a service endpoint")
    reserved = reservation(state)
    held_usage = usage(state)
    require(held_usage == [{"cpuMillis": 250, "memoryMiB": 128}, 1], "the standby did not reserve regional and federation quota")
    for path in PATHS:
        expect(state, 202, path, winner, generation=1, mode="Standby")
    expect(state, 409, PATHS[1], winner, generation=1, mode="Active")
    expect(state, 202, PATHS[1], winner, generation=2, mode="Active")
    start = time.monotonic()
    active = eventually(lambda: observed(state, winner, "Ready"), 180)
    eventually(lambda: http(state, active["endpoint"]), 25)
    ready_ms = round((time.monotonic() - start) * 1000)
    require(reservation(state) == reserved, "promotion changed the regional workload reservation")
    require(usage(state) == held_usage, "promotion changed the quota reservation")
    runtime = agent_command(state, reserved["hostId"], "podman", "info", "--format", "{{.Host.Security.Rootless}}")
    require(runtime.strip() == b"true", "the target worker is not running rootless Podman")
    withdraw_authority(state, winner, active["endpoint"])
    expect(state, 202, PATHS[0], winner, generation=3, mode="Retire")
    eventually(lambda: observed(state, winner, "Retired"), 90)
    require(workload_count(state) == 0, "retirement retained the regional workload")
    expect(state, 409, PATHS[0], winner, generation=99, mode="Active")
    expect(state, 202, PATHS[0], next_id, generation=1, mode="Standby")
    eventually(lambda: observed(state, next_id, "Reserved"), 90)
    expect(state, 202, PATHS[0], next_id, generation=2, mode="Retire")
    eventually(lambda: observed(state, next_id, "Retired"), 90)
    final_usage = usage(state)
    require(workload_count(state) == 0 and final_usage == initial_usage, "retirement retained workload or quota state")
    return {"homeFarm": "farm-1", "targetFarm": "farm-2", "unapprovedFarmHTTP": 403, "wrongSubscriptionHTTP": 403,
            "concurrentAdmissionsHTTP": statuses, "standbyMilliseconds": standby_ms, "promotedToHTTPMilliseconds": ready_ms,
            "privateEndpoint": active["endpoint"], "singleRegionalAllocation": True, "rootlessPodman": True, "partitionMutationHTTP": 503,
            "continuedHTTPDuringPartition": True, "retiredAllocationReplayHTTP": 409, "quotaReusedAfterRetirement": True,
            "quotaWhileReserved": held_usage, "quotaAfterRetirement": final_usage}


def verify(state):
    prepare(state, fixture(state))
    allocations = [secrets.token_hex(16), secrets.token_hex(16)]
    try:
        return exercise(state, allocations)
    except Exception as error:
        for allocation in allocations:
            try:
                status, existing = peer(state, PATHS[0], allocation)
                if status != 200 or existing["state"] == "Retired":
                    continue
                if existing["mode"] != "Retire":
                    expect(state, 202, PATHS[0], allocation, generation=existing["generation"] + 1, mode="Retire")
                eventually(lambda: observed(state, allocation, "Retired"), 90)
            except RuntimeError as cleanup:
                error.add_note(f"Failed to clean up allocation {allocation}: {cleanup}")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    state = args.state.resolve(strict=True)
    evidence = verify(state)
    destination = state / "evidence"
    destination.mkdir(mode=0o700, exist_ok=True)
    (destination / "geo-placement.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print("The target farm enforced the grant, activated a reserved workload, held it through partition, and released quota after retirement.")


if __name__ == "__main__":
    main()
