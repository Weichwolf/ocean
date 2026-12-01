#!/usr/bin/env python3
"""Deploy host enrollment authority and one approved lab host."""

import argparse
import datetime
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from region import DEFAULT_FARM, DEST, NODES, ROOT, ca, leaf, ssh, upload
from verify_operations import wait_api


def approval(state, node, *, mac=None, address=None, profile="identity-support", roles=None, require_kvm=None, farm=DEFAULT_FARM):
    directory = state / farm.enrollment_dir
    directory.mkdir(mode=0o700, exist_ok=True)
    credential = directory / f"{node}.secret"
    if not credential.exists():
        fd = os.open(credential, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(secrets.token_urlsafe(32))
    inventory = directory / f"{node}-inventory.json"
    if not inventory.exists():
        if mac is None:
            mac = ssh(state, node, "cat /sys/class/net/mgmt0/address").decode().strip()
        address = address or farm.nodes[node]
        now = datetime.datetime.now(datetime.timezone.utc)
        data = {"hosts": [{"hostId": node, "mac": mac, "address": address, "profile": profile,
                           "cell": "cell-1", "pool": "lab-default", "roles": roles or ["compute"], "minimumCPU": 1,
                           "minimumMemoryMiB": 768, "requireKVM": bool(require_kvm),
                           "tokenSHA256": hashlib.sha256(credential.read_bytes()).hexdigest(),
                           "expiresAt": (now + datetime.timedelta(minutes=30)).isoformat()}]}
        inventory.write_text(json.dumps(data) + "\n")
    else:
        saved = json.loads(inventory.read_text())["hosts"][0]
        if (roles is not None and saved["roles"] != roles or
                require_kvm is not None and saved["requireKVM"] != require_kvm):
            raise RuntimeError(f"{node} already has a different approved host profile")
    return directory, credential, inventory


def deploy(state, node, public_ips=None):
    approval(state, node)
    publish(state, public_ips)


def publish(state, public_ips=None, gateway_slots=None, gateway_key=None, wireguard=None, workloads=None, workload_key=None, storage=None, storage_key=None, fence_public=None, function_plans=None, function_domain=None, function_registry=None, telemetry=None, function_scm_domain=None, cost_management=None, *, farm=DEFAULT_FARM):
    directory = state / farm.enrollment_dir
    hosts = [host for path in sorted(directory.glob("*-inventory.json")) for host in json.loads(path.read_text())["hosts"]]
    inventory = json.dumps({"hosts": hosts}).encode()
    cert, key = ca(directory, "host-enrollment")
    for member in farm.nodes:
        config = json.loads(ssh(state, member, f"cat {DEST}/api.json"))
        extra = {}
        if gateway_slots is not None:
            config["region"]["applicationGateways"] = {
                "certificateKeyFile": f"{DEST}/pki/application-gateway.key", "slots": gateway_slots,
            }
            extra["pki/application-gateway.key"] = gateway_key.read_bytes()
        if wireguard is not None:
            config["region"]["wireGuard"] = wireguard
        if function_plans is not None:
            config["region"]["functionPlans"] = function_plans
            cloud = config["identity"]["cloud"]
            if function_plans:
                cloud["storageEndpoint"] = "storage." + farm.domain
            else:
                cloud.pop("storageEndpoint", None)
        if function_domain is not None:
            config["region"]["functionDomain"] = function_domain
        if function_registry is not None:
            config["region"]["functionRegistry"] = function_registry
        if telemetry is not None:
            config["region"]["telemetry"], telemetry_files = telemetry[member]
            extra.update(telemetry_files)
        if cost_management is not None:
            config["region"]["costManagement"] = cost_management
        if storage is not None:
            config["region"]["storage"] = {**storage, "keyFile": f"{DEST}/pki/storage-envelope.key"}
            extra["pki/storage-envelope.key"] = storage_key.read_bytes()
            if fence_public is not None:
                config["region"]["storage"]["fencePublicKeyFile"] = f"{DEST}/pki/storage-fencer.pub"
                extra["pki/storage-fencer.pub"] = fence_public.read_bytes()
        if workloads is not None:
            config["region"]["workloads"] = {**workloads, "secretsKeyFile": f"{DEST}/pki/workload-secrets.key"}
            extra["pki/workload-secrets.key"] = workload_key.read_bytes()
        if function_scm_domain is not None:
            config["region"].update(functionScmDomain=function_scm_domain, functionSlots=True)
            pki = state / farm.pki_dir
            ingress = (pki / "ingress-ca.pem", pki / "ingress-ca.key")
            name = member + "-api-functions-scm"
            extra.update(leaf(pki, name, ingress, "serverAuth",
                              f"DNS:{farm.arm},DNS:id.{farm.domain},DNS:graph.{farm.domain},DNS:*.{function_scm_domain},IP:{farm.nodes[member]}"))
            config["tls"].update(certificateFile=f"{DEST}/pki/{name}.pem", keyFile=f"{DEST}/pki/{name}.key")
        if public_ips is not None:
            config["region"]["publicIPv4Addresses"] = public_ips
        config["tls"]["clientCAFile"] = f"{DEST}/pki/host-enrollment.pem"
        config["tls"]["optionalClientCA"] = True
        config["hostEnrollment"] = {"certificateFile": f"{DEST}/pki/host-enrollment.pem",
                                    "keyFile": f"{DEST}/pki/host-enrollment.key",
                                    "inventoryFile": f"{DEST}/host-inventory.json"}
        upload(state, member, {"pki/host-enrollment.pem": cert.read_bytes(), "pki/host-enrollment.key": key.read_bytes(),
                               "host-inventory.json": inventory, "api.json": json.dumps(config).encode(),
                               "bin/ocean-control-plane.next": (ROOT / "bin/ocean-control-plane").read_bytes(), **extra})
        ssh(state, member, f"sudo mv {DEST}/bin/ocean-control-plane.next {DEST}/bin/ocean-control-plane && "
            "sudo systemctl restart ocean-api.service")
        wait_api(state, member, farm)
    print(f"Host certificate enrollment is ready on all three API replicas in {farm.name}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--node", choices=NODES, required=True)
    parser.add_argument("--public-ipv4", action="append", help="approved regional public IP address; repeat for each pool entry")
    args = parser.parse_args()
    deploy(args.state.resolve(), args.node, args.public_ipv4)


if __name__ == "__main__":
    main()
