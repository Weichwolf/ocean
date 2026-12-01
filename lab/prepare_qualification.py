#!/usr/bin/env python3
"""Prepare the native regional services for development platform qualification."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path

from enrollment import approval, publish
from keycloak import deploy as deploy_identity
from postgres import deploy as deploy_database
from prepare_application_gateway import prepare as prepare_ingress
from prepare_container_groups import prepare as prepare_containers
from prepare_functions import ensure_boot_capacity
from prepare_functions import prepare as prepare_functions
from prepare_storage_provider import WORKERS, prepare as prepare_storage
from prepare_telemetry import configure_worker, deploy_store, live_compute_hosts
from region import ARM, DEST, NODES, deploy as deploy_region, eventually, ssh, upload
from storage import prepare as prepare_ceph, prepare_client_tools
from storage_recovery import RECOVERY
from verify_agent_package import INSTALL
from verify_container_groups import pinned_image
from verify_enrollment import agent_command, wait_ready
from verify_identity import prepare_client


def enroll_workers(state, package, *, require_kvm=False):
    tokens = {host: approval(state, host, address=f"10.231.1.{10 + int(host[-2:])}", profile="lab-kvm",
                             roles=["compute"], require_kvm=require_kvm)[1] for host in WORKERS}
    publish(state, public_ips=[f"198.51.100.{number}" for number in range(20, 30)])
    payload = package.read_bytes()

    def enroll(host):
        ssh(state, host, INSTALL, payload, timeout=600)
        directory = "/etc/ocean-agent"
        config = {"listenAddress": "127.0.0.1:8081", "enrollment": {
            "origin": f"https://{ARM}", "hostId": host, "managementInterface": "mgmt0",
            "caFile": f"{DEST}/pki/ingress-ca.pem", "tokenFile": directory + "/enrollment.secret",
            "stateDirectory": "/var/lib/ocean-agent/host-enrollment"}}
        trust = state / "region-pki/ingress-ca.pem"
        upload(state, host, {"pki/ingress-ca.pem": trust.read_bytes()}, DEST, owner="root")
        upload(state, host, {"config.json": json.dumps(config).encode(), "enrollment.secret": tokens[host].read_bytes()},
               directory, owner="ocean-agent")
        if require_kvm:
            ssh(state, host, 'sudo test -c /dev/kvm && sudo usermod -aG kvm ocean-agent && '
                'sudo systemctl restart "user@$(id -u ocean-agent).service"')
        agent_command(state, host, "systemctl", "--user", "restart", "ocean-agent.service")
        wait_ready(state, host)

    with ThreadPoolExecutor(max_workers=len(WORKERS)) as pool:
        list(pool.map(enroll, WORKERS))


def prepare(state, etcd, keycloak, azure_cli, package, registry_port):
    def grow_boot_disk(node):
        eventually(lambda: ssh(state, node, "cloud-init status --wait", timeout=25), 100)
        ensure_boot_capacity(state, node)

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(grow_boot_disk, (*NODES, RECOVERY)))

        def storage():
            for host in ("farm-1-node-07", "farm-1-node-08", "farm-1-node-09"):
                eventually(lambda: ssh(state, host, "cloud-init status --wait", timeout=25), 100)
            prepare_ceph(state, True)

        backend = pool.submit(storage)
        recovery = pool.submit(prepare_client_tools, state, RECOVERY)
        deploy_region(state, etcd)
        deploy_database(state)
        deploy_identity(state, keycloak)
        prepare_client(state, azure_cli)
        enroll_workers(state, package)
        prepare_ingress(state, package)
        prepare_containers(state, package, WORKERS)
        backend.result()
        recovery.result()
    prepare_storage(state, package)
    prepare_functions(state, package, None, registry_port, node_only=True)
    image = pinned_image("nginx")
    with ThreadPoolExecutor(max_workers=len(WORKERS)) as pool:
        list(pool.map(lambda node: agent_command(state, node, "nice", "-n", "10", "podman", "pull", "--quiet", image), WORKERS))
    deploy_store(state)
    hosts = live_compute_hosts(state)
    package_bytes = package.read_bytes()
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(lambda node: configure_worker(state, node, package_bytes, 64 << 10), hosts))
    print("The regional management, identity, workloads, ingress, replicated storage and telemetry surfaces are ready.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("state", "etcd", "keycloak", "azure-cli", "package"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--registry-port", default=5445, type=int)
    args = parser.parse_args()
    prepare(args.state.resolve(strict=True), args.etcd.resolve(strict=True), args.keycloak.resolve(strict=True),
            args.azure_cli.resolve(strict=True), args.package.resolve(strict=True), args.registry_port)


if __name__ == "__main__":
    main()
