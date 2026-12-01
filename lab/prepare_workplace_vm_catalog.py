#!/usr/bin/env python3
"""Stage the pinned native workplace images on both enrolled KVM workers."""

import argparse
import json
import os
import shlex
import socket
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from prepare_storage_provider import WORKERS
from prepare_workplace_debian_desktop import digest
from region import DEST, NODES, ROOT, eventually, run, ssh, upload
from verify_enrollment import region_record, wait_ready
from verify_operations import wait_api


AGENT = "/etc/ocean-agent"
CATALOG = "/var/lib/ocean-vm/catalog"


def server_core(state):
    source = state / "server-core"
    endpoint = source / "qmp"
    if endpoint.is_socket():
        with socket.socket(socket.AF_UNIX) as monitor:
            try:
                monitor.connect(str(endpoint))
            except ConnectionRefusedError:
                pass
            else:
                raise RuntimeError("shut down the Server Core source guest before pinning its disk")
    lines = (source / "guest-serial.log").read_text(errors="replace").splitlines()
    if not any(line.startswith("OCEAN-WORKPLACE-CORE-BASE ") for line in lines):
        raise RuntimeError("the Server Core base did not publish its native installation checkpoint")
    raw = source / "disk.raw"
    if not raw.exists():
        run(["qemu-img", "convert", "-O", "raw", source / "disk.qcow2", raw], timeout=300)
    return raw, source / "OVMF_VARS.fd", "Windows"


def catalog_files(state, scope):
    desktop = state / "desktop-image"
    sources = {
        "server-core": server_core(state),
        "debian-desktop": (desktop / "disk.raw", desktop / "firmware.fd", "Linux"),
    }
    entries, files = [], {}
    for name, (raw, firmware, os_type) in sources.items():
        image, variables = digest(raw), digest(firmware)
        if raw.stat().st_size % (1 << 30):
            raise RuntimeError("the prepared VM disk size must be a whole number of GiB")
        entries.append({"tenantId": scope["tenantId"], "subscriptionId": scope["subscriptionId"],
                        "blobUri": f"https://images.workplace.ocean.test/{name}.raw", "sizeGiB": raw.stat().st_size >> 30,
                        "imageSha256": image, "firmwareSha256": variables, "osType": os_type})
        files.update({image+".raw": raw, variables+".fd": firmware})
    return entries, files


def stage_worker(state, node, staged):
    ssh(state, node, "sudo apt-get -qq update && sudo env DEBIAN_FRONTEND=noninteractive apt-get -yqq "
        "install --no-install-recommends qemu-system-x86 qemu-utils ovmf dnsmasq-base iputils-arping zstd && sudo apt-get clean",
        timeout=380)
    ssh(state, node, "sudo test -c /dev/kvm && sudo usermod -aG kvm ocean-agent && sudo usermod -aG kvm ocean-vm "
        f"&& sudo install -d -o root -g root -m 0700 {CATALOG}")
    files = sorted(staged.iterdir())
    # The VM worker verifies the digest while importing the disk. Check
    # transfer completion here without scanning tens of GiB of sparse zeros
    # twice inside each nested guest.
    expected = [(entry.name, str(entry.stat().st_size)) for entry in files]
    check = " && ".join(f"test \"$(stat -c %s {CATALOG}/{name})\" = {size}" for name, size in expected)
    check = shlex.join(["sudo", "sh", "-c", check])
    try:
        ssh(state, node, check, timeout=12)
        return
    except RuntimeError:
        pass
    extract = shlex.join(["sudo", "nice", "-n", "10", "tar", "--zstd", "-xf", "-", "--no-same-owner", "-C", CATALOG])
    pack = ["nice", "-n", "10", "tar", "--sparse", "-I", "zstd -T2 --fast=3", "-cf", "-", "-C", staged, "."]
    with subprocess.Popen(pack, stdout=subprocess.PIPE) as archive:
        try:
            subprocess.run([ROOT / "bin/ocean-lab", "ssh", "-state", state, node, "--", extract],
                           stdin=archive.stdout, check=True, timeout=480)
        finally:
            archive.stdout.close()
        if archive.wait(15) != 0:
            raise RuntimeError("could not stage the sparse VM images")
    ssh(state, node, check, timeout=12)


def activate_worker(state, node, authorities):
    upload(state, node, {"vm.json": json.dumps({"imageDirectory": CATALOG, "dnsServers": authorities}).encode()}, AGENT, owner="root")
    ssh(state, node, 'sudo systemctl restart "user@$(id -u ocean-agent).service" && '
        "sudo systemctl enable --now ocean-vm-agent.service", timeout=55)
    wait_ready(state, node)

    def qualified():
        _, row = region_record(state, f"live/{node}")
        if not json.loads(row).get("vmRuntime"):
            raise RuntimeError(f"{node} has not advertised the native VM worker")

    eventually(qualified, 45)


def prepare(state):
    data = json.loads((state / "evidence/workplace-directory.json").read_text())["directory"]
    entries, files = catalog_files(state, data)
    dns = [item["privateIPv4"] for item in data["controllers"]]
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-vm-catalog-", dir=state) as directory:
        staged = Path(directory)
        for name, path in files.items():
            os.link(path, staged / name)
            (staged / name).chmod(0o600)
        with ThreadPoolExecutor(max_workers=len(WORKERS)) as executor:
            list(executor.map(lambda node: stage_worker(state, node, staged), WORKERS))
    # Recycle one enrolled worker at a time so the directory retains a
    # reachable controller while the service receives updated KVM groups.
    for node in WORKERS:
        activate_worker(state, node, dns)
    for node in NODES:
        config = json.loads(ssh(state, node, f"sudo cat {DEST}/api.json"))
        config["region"]["virtualMachines"] = {"images": entries, "diskQuotaGiB": 128}
        upload(state, node, {"api.json": json.dumps(config).encode()}, DEST)
        ssh(state, node, "sudo systemctl restart ocean-api.service")
        wait_api(state, node)
    (state / "evidence/workplace-vm-catalog.json").write_text(json.dumps(entries, indent=2) + "\n")
    print("The KVM workers and regional catalog are ready for the private workplace images.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    prepare(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
