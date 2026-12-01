#!/usr/bin/env python3
"""Prepare native control, identity, storage, and directory services for the workplace lab."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from keycloak import deploy as deploy_identity
from postgres import deploy as deploy_database
from prepare_container_groups import prepare as prepare_containers
from prepare_qualification import enroll_workers
from prepare_storage_provider import WORKERS, prepare as prepare_storage
from prepare_workplace_directory import prepare as prepare_directory
from region import deploy as deploy_region, eventually, ssh
from storage import NODES as STORAGE_NODES, prepare as prepare_ceph
from verify_identity import prepare_client


def prepare(state, etcd, keycloak, azure_cli, package, image):
    def storage():
        for node in STORAGE_NODES:
            eventually(lambda: ssh(state, node, "cloud-init status --wait", timeout=25), 100)
        prepare_ceph(state, True, install_timeout=420)

    def client():
        guest = "farm-1-node-04"
        eventually(lambda: ssh(state, guest, "cloud-init status --wait", timeout=25), 100)
        ssh(state, guest, "sudo apt-get -qq update && sudo env DEBIAN_FRONTEND=noninteractive apt-get -yqq "
            "install --no-install-recommends adcli sssd-ad sssd-tools libnss-sss libpam-sss krb5-user smbclient "
            "bind9-dnsutils netcat-openbsd socat freerdp3-x11 xvfb xauth chromium firefox-esr libnss3-tools nodejs "
            "python3-cryptography cifs-utils keyutils "
            "&& sudo apt-get clean", timeout=300)

    with ThreadPoolExecutor(max_workers=3) as pool:
        backend = pool.submit(storage)
        client_ready = pool.submit(client)
        deploy_region(state, etcd)
        deploy_database(state)
        deploy_identity(state, keycloak)
        prepare_client(state, azure_cli)
        enroll_workers(state, package, require_kvm=True)
        prepare_containers(state, package, WORKERS, quota={"cpuMillis": 4500, "memoryMiB": 5120})
        backend.result()
        client_ready.result()
    prepare_storage(state, package)
    prepare_directory(state, image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("state", "etcd", "keycloak", "azure-cli", "package"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--samba-image", required=True)
    args = parser.parse_args()
    paths = (args.state, args.etcd, args.keycloak, args.azure_cli, args.package)
    prepare(*(path.resolve(strict=True) for path in paths), args.samba_image)


if __name__ == "__main__":
    main()
