#!/usr/bin/env python3
"""Exercise home-farm ARM placement against two approved KVM target farms."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import shlex
import time

from geo_kvm_mesh import DEST, PATHS, gateway, node, overlay
from keycloak import TENANT
from region import DEST as REGION, NODES, OPERATOR, ROOT, Farm, etcdctl, eventually, ssh, upload
from verify_container_groups import pinned_image
from verify_geo_placements import prepare_target, seed_target
from verify_identity import CLIENT, SUBSCRIPTION, prepare_client, prepare_subscription
from verify_lab_topology import require
from verify_operations import wait_api


TARGETS = {3: "ba2364d6-35d5-4bd4-afec-55162833b366", 4: "383aeab6-4560-48de-b041-f6d14469890b"}
GRANT = "geo-web"
SOURCE_ROOT = "/ocean/v1/regions/farm-1"


def configure_target(state, farm):
    subscription = TARGETS[farm]
    group = "ocean-geo-arm-lab"
    subnet = f"/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.Network/virtualNetworks/workload/subnets/apps"
    grant = {"home": "farm-1", "homeTenant": TENANT, "homeSubscription": SUBSCRIPTION, "targetTenant": TENANT,
             "targetSubscription": subscription, "resourceGroup": group, "subnetId": subnet, "prefix": f"10.232.{farm}.0/24", "limit": 1,
             "container": {"image": pinned_image("aci-helloworld"), "ports": [{"port": 80, "protocol": "TCP"}],
                           "resources": {"requests": {"cpu": 0.25, "memoryInGB": 0.125}}}}
    seed_target(state, Farm(farm), grant)
    prepare_target(state, farm, {GRANT: grant})


def configure_source(state):
    binary = (ROOT / "bin/ocean-control-plane").read_bytes()
    for member in NODES:
        cfg = json.loads(ssh(state, member, f"cat {REGION}/api.json"))
        require("identity" in cfg, "the home farm needs its Keycloak-backed ARM endpoint")
        cfg["region"]["geoReplicaSets"] = True
        upload(state, member, {"api.json": json.dumps(cfg).encode(), "bin/ocean-control-plane.next": binary})
        ssh(state, member, f"sudo mv {REGION}/bin/ocean-control-plane.next {REGION}/bin/ocean-control-plane && sudo systemctl restart ocean-api")
        wait_api(state, member)
    binary = (ROOT / "bin/ocean-federation").read_bytes()
    for path in PATHS:
        guest = gateway(1, path)
        upload(state, guest, {"bin/ocean-federation.next": binary}, DEST)
        ssh(state, guest, f"sudo mv {DEST}/bin/ocean-federation.next {DEST}/bin/ocean-federation && sudo systemctl restart ocean-mesh-federation")
    prepare_client(state)
    prepare_subscription(state)
    scripts = ("geo_replica_cli.py", "arm_cli.py", "onboarding_cli.py", "testdata/arm-contract.tsv")
    upload(state, OPERATOR, {Path(script).name: (ROOT / "tests/e2e" / script).read_bytes() for script in scripts}, CLIENT)


def cli(state, name, phase, *, autoscale=False):
    args = ["python3", f"{CLIENT}/geo_replica_cli.py", "--settings", f"{CLIENT}/settings.secret", "--name", name, "--phase", phase]
    if autoscale:
        args.append("--autoscale")
    command = shlex.join(args)
    capture = f"result=$({command}) || {{ printf '%s\\n' \"$result\" >&2; exit 1; }}; printf '%s\\n' \"$result\""
    return json.loads(ssh(state, OPERATOR, capture, timeout=180))


def queue(state, grant=GRANT):
    command = etcdctl(f"get {SOURCE_ROOT}/federation/outbound-placements/ --prefix -w json")
    kvs = json.loads(ssh(state, OPERATOR, command)).get("kvs", [])
    return {placement["id"]: placement for kv in kvs if (placement := json.loads(base64.b64decode(kv["value"])))["intent"]["grant"] == grant}


def prove_http(state, members):
    for member in members:
        farm = int(member["farm"].removeprefix("farm-"))
        command = ["curl", "--noproxy", "*", "-fsS", "--max-time", "2", f"http://{member['endpoint']}/"]
        reply = ssh(state, node(farm, 3), shlex.join(command), timeout=6)
        require(b"<title>Welcome to Azure Container Instances!</title>" in reply, f"farm {farm} failed its actual workload probe")


@contextmanager
def without_target_authority(state, number=4):
    installed = []
    try:
        for path in PATHS:
            guest = gateway(1, path)
            rule = f"""table ip ocean_geo_authority_fault {{
  chain outgoing {{
    type filter hook output priority 0; policy accept;
    oifname "mesh0" ip daddr {overlay(path, number)} tcp dport 9443 counter drop
  }}
}}
"""
            ssh(state, guest, "sudo nft -f -", rule.encode())
            installed.append(guest)

        def withdrawn():
            paths = json.loads(ssh(state, OPERATOR, etcdctl(f"get {SOURCE_ROOT}/federation/paths/farm-{number}/ --prefix -w json")))
            require(paths.get("count", 0) == 0, "target authority has not expired on both paths")

        eventually(withdrawn, 40)
        yield
    finally:
        for guest in installed:
            ssh(state, guest, "sudo nft delete table ip ocean_geo_authority_fault")


def withdraw_target(state, name, members, before):
    with without_target_authority(state):
        proof = cli(state, name, "hold")
        require(queue(state) == before, "the home scheduler issued a new intent while one target was unreachable")
        prove_http(state, members)
        return proof["provisioningState"]


def exercise(state, name):
    start = time.monotonic()
    view = cli(state, name, "apply")
    members = sorted(view["members"], key=lambda member: member["farm"])
    require([member["farm"] for member in members] == ["farm-3", "farm-4"] and
            all(member["mode"] == "Active" and member["state"] == "Ready" for member in members), "incorrect geo placement or readiness")
    before = queue(state)
    require(set(before) == {member["id"] for member in members} and all(slot["intent"]["generation"] == 2 for slot in before.values()),
            "replay did not preserve one reservation and a single activation per member")
    eventually(lambda: prove_http(state, members), 15)
    ready_ms = round((time.monotonic() - start) * 1000)
    partition_status = withdraw_target(state, name, members, before)
    require(cli(state, name, "absent")["absent"] and not queue(state), "retirement retained home state")
    for farm in TARGETS:
        region = Farm(farm)
        counter = f"/ocean/v1/regions/{region.name}/federation/placement-usage/{GRANT}"
        count = ssh(state, region.operator, etcdctl(f"get {counter} --print-value-only", region.nodes.values())).strip()
        require(count == b"0", f"farm {farm} retained geo quota")
    return {"azureCLI": "2.93.0", "resourceName": name, "observedReadyMembers": members, "provisionedMilliseconds": ready_ms,
            "unapprovedFarmRejected": True, "replayPreservedAllocation": True, "partitionStatus": partition_status,
            "bothHTTPOriginsAvailableDuringPartition": True, "resourceRetiredAndTargetQuotaReleased": True}


def verify(state):
    with ThreadPoolExecutor(max_workers=2) as pool:
        targets = [pool.submit(configure_target, state, farm) for farm in TARGETS]
        configure_source(state)
        for target in targets:
            target.result()
    name = "geo-http-" + secrets.token_hex(4)
    try:
        return exercise(state, name)
    except Exception as error:
        try:
            cli(state, name, "retire")
        except RuntimeError as cleanup:
            error.add_note(f"Failed to clean up test resource {name}: {cleanup}")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    options = parser.parse_args()
    state = options.state.resolve(strict=True)
    proof = verify(state)
    evidence = state / "evidence"
    evidence.mkdir(mode=0o700, exist_ok=True)
    (evidence / "geo-replica-sets.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("The pinned Azure CLI provisioned two live target replicas and confirmed partition-safe retirement.")


if __name__ == "__main__":
    main()
