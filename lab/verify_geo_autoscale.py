#!/usr/bin/env python3
"""Measure geo autoscaling on two enrolled and instrumented KVM target farms."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import re
import secrets
import shlex
import sys
import time

from enrollment import approval, publish
from geo_kvm_mesh import DEST as MESH, node
from keycloak import TENANT
from prepare_telemetry import SERVICE as TELEMETRY, deploy_store
from region import DEST, ROOT, Farm, etcdctl, eventually, ssh, upload
from verify_agent_package import INSTALL
from verify_enrollment import CONFIG_DIR, agent_command, wait_ready
from verify_geo_placements import prepare_target, seed_target
from verify_geo_replica_sets import TARGETS, cli, configure_source, queue, without_target_authority
from verify_container_groups import pinned_image
from verify_identity import SUBSCRIPTION
from verify_lab_topology import require

sys.path.append(str(ROOT / "tests/e2e"))
from replicas_cli import PROGRAM

GRANT = "geo-auto"
PROXY_UNIT = "ocean-geo-load-probe"
PROXY_PORT = 9080


def prepare_workers(state, number, package_path):
    farm = Farm(number)
    package = package_path.read_bytes()
    tokens = {node(number, index): approval(state, node(number, index), profile="lab-kvm", farm=farm)[1]
              for index in (1, 2)}
    publish(state, farm=farm)

    def configure(guest):
        installed = ssh(state, guest, "test -s /etc/ocean-agent/config.json && echo yes || true").strip()
        if installed:
            config = json.loads(ssh(state, guest, f"cat {CONFIG_DIR}/config.json"))
        else:
            ssh(state, guest, INSTALL, package, timeout=480)
            config = {"listenAddress": "127.0.0.1:8081", "enrollment": {
                "origin": f"https://{farm.arm}", "hostId": guest, "managementInterface": "mgmt0",
                "caFile": f"{DEST}/pki/ingress-ca.pem", "tokenFile": f"{CONFIG_DIR}/enrollment.secret",
                "stateDirectory": "/var/lib/ocean-agent/host-enrollment"}}
            upload(state, guest, {"enrollment.secret": tokens[guest].read_bytes()}, CONFIG_DIR, "ocean-agent")
        config["enrollment"]["telemetryBufferBytes"] = 64 << 10
        upload(state, guest, {"config.json": json.dumps(config).encode()}, CONFIG_DIR)
        agent_command(state, guest, "systemctl", "--user", "restart", "ocean-agent.service")
        wait_ready(state, guest)

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(configure, (*tokens, node(number, 4))))
    deploy_store(state, farm=farm)


def configure_target(state, number, package):
    prepare_workers(state, number, package)
    subscription = TARGETS[number]
    group = "ocean-geo-arm-lab"
    subnet = f"/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Network/virtualNetworks/workload/subnets/apps"
    grant = {"home": "farm-1", "homeTenant": TENANT, "homeSubscription": SUBSCRIPTION, "targetTenant": TENANT,
             "targetSubscription": subscription, "resourceGroup": group, "subnetId": subnet, "prefix": f"10.232.{number}.0/24", "limit": 3,
             "container": {"image": pinned_image("busybox"), "ports": [{"port": 8080, "protocol": "TCP"}],
                           "command": ["/bin/sh", "-c", PROGRAM], "resources": {"requests": {"cpu": 0.15, "memoryInGB": 0.0625}}}}
    seed_target(state, Farm(number), grant)
    prepare_target(state, number, {GRANT: grant}, workers=tuple(node(number, index) for index in (1, 2, 4)))


def placement_host(state, number, endpoint):
    farm = Farm(number)
    prefix = f"/ocean/v1/regions/{farm.name}/tenants/{TENANT}/arm/{TARGETS[number]}/containers/ocean-geo-arm-lab/"
    rows = json.loads(ssh(state, farm.operator, etcdctl(f"get {prefix} --prefix -w json", farm.nodes.values()))).get("kvs", [])
    address = endpoint.split(":")[0]
    for row in rows:
        if base64.b64decode(row["key"]).endswith(b"/logs"):
            continue
        reservation = json.loads(base64.b64decode(row["value"]))["reservation"]
        if reservation["privateIPv4"] == address:
            return reservation["hostId"]
    raise RuntimeError(f"the ready endpoint in {farm.name} has no local reservation")


@contextmanager
def customer_proxies(state, members):
    installed, clients = [], []
    try:
        for member in members:
            if member["state"] != "Ready":
                continue
            number = int(member["farm"].removeprefix("farm-"))
            index = 2 if placement_host(state, number, member["endpoint"]) == node(number, 1) else 1
            edge, interface = node(number, index), f"10.233.{number}.{10+index}"
            proxy = f"""global
  nbthread 1
defaults
  mode http
  timeout connect 2s
  timeout client 5s
  timeout server 5s
frontend probe
  bind {interface}:{PROXY_PORT}
  default_backend fixture
backend fixture
  server replica {member['endpoint']}
""".encode()
            upload(state, edge, {"scale-test-haproxy.cfg": proxy}, MESH)
            config = f"{MESH}/scale-test-haproxy.cfg"
            ssh(state, edge, f"sudo haproxy -c -f {config} && sudo systemd-run --collect --unit={PROXY_UNIT} -p Nice=10 /usr/sbin/haproxy -db -f {config}")
            installed.append(edge)
            clients.append((f"farm-{number}-customer", f"http://{interface}:{PROXY_PORT}"))
        require(len(clients) == 2, "the baseline did not provide two independent workload probes")
        yield clients
    finally:
        for edge in installed:
            ssh(state, edge, f"sudo systemctl stop {PROXY_UNIT}")


LOAD = r'''
import json, re, sys, time
from urllib.request import Request, build_opener, ProxyHandler
uri, duration = sys.argv[1], float(sys.argv[2])
opener = build_opener(ProxyHandler({}))
deadline = time.monotonic() + duration
results = {"succeeded": 0, "failed": 0}
while time.monotonic() < deadline:
    try:
        with opener.open(Request(uri + "/cgi-bin/load", data=b"", method="POST"), timeout=3) as reply:
            body = reply.read(256).decode().strip()
            if reply.status != 200 or not re.fullmatch(r"[a-zA-Z0-9-]{4,64}", body):
                raise ValueError("wrong fixture response")
        results["succeeded"] += 1
    except (OSError, ValueError):
        results["failed"] += 1
    time.sleep(0.5)
print(json.dumps(results))
'''


def demand(state, client, duration):
    name, url = client
    command = shlex.join(["python3", "-c", LOAD, url, str(duration)])
    data = json.loads(ssh(state, name, command, timeout=duration+12))
    require(data["succeeded"] >= duration / 2 and data["failed"] == 0, f"workload demand failed in {name}: {data}")
    return {"client": name, **data}


def quota_usage(state, number):
    farm = Farm(number)
    key = f"/ocean/v1/regions/{farm.name}/federation/placement-usage/{GRANT}"
    return ssh(state, farm.operator, etcdctl(f"get {key} --print-value-only", farm.nodes.values())).strip()


def read_profile(state, name, ready, standbys):
    view = cli(state, name, "read", autoscale=True)
    members = view["members"]
    require(view["provisioningState"] == "Succeeded" and view["scalingMode"] == "Geo" and
            view["readyReplicas"] == view["desiredReplicas"] == ready and view["reservedStandbys"] == standbys,
            f"geo autoscale is waiting for {ready} ready and {standbys} standbys: {view}")
    for farm in TARGETS:
        local = [member for member in members if member["farm"] == f"farm-{farm}"]
        require(len(local) == 3 and any(member["state"] == "Reserved" for member in local) and
                sum(member["state"] == "Ready" for member in local) == ready // 2, "the farm lost its reserved failover slot or minimum")
        require(quota_usage(state, farm) == b"3",
                "the active and standby slots exceeded or released the configured quota")
    return view


def verify_ready_endpoints(state, view):
    for member in view["members"]:
        if member["state"] == "Ready":
            guest = member["farm"] + "-node-03"
            command = shlex.join(["curl", "--noproxy", "*", "-fsS", "--max-time", "3", f"http://{member['endpoint']}/"])
            body = ssh(state, guest, command, timeout=6).strip()
            require(re.fullmatch(rb"[a-zA-Z0-9-]{4,64}", body), f"{guest} could not read the ready workload")


def verify_missing_telemetry(state, name, expected):
    stopped = []
    try:
        for member in Farm(4).nodes:
            ssh(state, member, f"sudo systemctl stop {TELEMETRY}")
            stopped.append(member)
        start = time.monotonic()
        while time.monotonic() - start < 36:
            require(queue(state, GRANT) == expected, "missing target metrics changed the desired placement")
            time.sleep(1)
        read_profile(state, name, 4, 2)
    finally:
        for member in stopped:
            ssh(state, member, f"sudo systemctl start --no-block {TELEMETRY}")


def exercise(state, name):
    cli(state, name, "apply", autoscale=True)
    baseline = eventually(lambda: read_profile(state, name, 2, 4), 45)
    original = set(queue(state, GRANT))
    require(len(original) == 6, "the home farm did not allocate all six slot identities")
    with customer_proxies(state, baseline["members"]) as clients, ThreadPoolExecutor(max_workers=2) as pool:
        loads = [pool.submit(demand, state, client, 50) for client in clients]
        started = time.monotonic()
        expanded = eventually(lambda: read_profile(state, name, 4, 2), 65)
        out_ms = round((time.monotonic() - started)*1000)
        eventually(lambda: verify_ready_endpoints(state, expanded), 15)
        requests = [load.result() for load in loads]
        expanded_slots = queue(state, GRANT)
        require(set(expanded_slots) == original, "scale-out changed the allocation identities")
        verify_missing_telemetry(state, name, expanded_slots)
        started = time.monotonic()
        idle = eventually(lambda: read_profile(state, name, 2, 4), 70)
        in_ms = round((time.monotonic() - started)*1000)
        stable = queue(state, GRANT)
        require(set(stable) == original, "scale-in changed the allocation identities")
        with without_target_authority(state):
            requests_while_partitioned = [pool.submit(demand, state, client, 24) for client in clients]
            view = cli(state, name, "replay", autoscale=True)
            require(view["provisioningState"] == "WaitingForPeer", "the home scheduler did not expose its partition hold")
            partition = [load.result() for load in requests_while_partitioned]
            require(queue(state, GRANT) == stable, "partition or replay changed an allocation generation")
        recovery_loads = [pool.submit(demand, state, client, 45) for client in clients]
        resumed = eventually(lambda: read_profile(state, name, 4, 2), 60)
        recovery = [load.result() for load in recovery_loads]
        require(set(queue(state, GRANT)) == original, "WAN recovery changed the allocation identities")
    require(cli(state, name, "retire", autoscale=True)["absent"] and not queue(state, GRANT), "retirement retained the geo autoscale profile")
    for farm in TARGETS:
        require(quota_usage(state, farm) == b"0", "a target retained quota after geo autoscale retirement")
    return {"azureCLI": "2.93.0", "mode": "Geo", "baselineReady": baseline["readyReplicas"],
            "expandedReady": expanded["readyReplicas"], "expandedReservedStandbys": expanded["reservedStandbys"],
            "idleReady": idle["readyReplicas"], "scaleOutMilliseconds": out_ms, "scaleInAfterMetricsRestoredMilliseconds": in_ms,
            "loadRequests": requests, "partitionRequests": partition, "recoveryRequests": recovery, "resumedReady": resumed["readyReplicas"],
            "allExpandedEndpointsServedHTTP": True, "telemetryOutageHeldPlacement": True, "partitionReplayHeldPlacement": True,
            "slotIdentitiesPreserved": True, "targetQuotaReleased": True}


def verify(state, package):
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(configure_target, state, number, package) for number in TARGETS]
        configure_source(state)
        for job in jobs:
            job.result()
    name = "geo-auto-" + secrets.token_hex(4)
    try:
        return exercise(state, name)
    except Exception as error:
        try:
            cli(state, name, "retire", autoscale=True)
        except RuntimeError as cleanup:
            error.add_note(f"Failed to clean up {name}: {cleanup}")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--package", type=Path, required=True)
    args = parser.parse_args()
    state = args.state.resolve(strict=True)
    proof = verify(state, args.package.resolve(strict=True))
    directory = state / "evidence"
    directory.mkdir(mode=0o700, exist_ok=True)
    (directory / "geo-autoscale.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("Observed two-farm scale-out, reserved capacity, telemetry and WAN holds, and scale-in on the real KVM workload.")


if __name__ == "__main__":
    main()
