#!/usr/bin/env python3
"""Enable the native managed directory in a disposable workplace region."""

import argparse
import json
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from prepare_container_groups import SERVICE as NETWORK_SERVICE
from prepare_managed_directory import LOAD
from prepare_storage_provider import WORKERS
from region import DEST, NODES, eventually, run, ssh, upload
from verify_enrollment import agent_command, region_record, wait_ready
from verify_operations import wait_api


AGENT = "/etc/ocean-agent"
DIRECTORY_CAPACITY = {"cpuMillis": 400, "memoryMiB": 512}


def prepare(state, image):
    configurations = {node: json.loads(ssh(state, node, f"sudo cat {DEST}/api.json")) for node in NODES}
    for config in configurations.values():
        quota = config["region"]["workloads"]["defaultPlacement"]["quota"]
        if any(quota[resource] < 2*required for resource, required in DIRECTORY_CAPACITY.items()):
            raise RuntimeError("prepare the workplace quota before the regional workload policy is initialized")
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-samba-") as directory:
        archive = Path(directory) / "samba.tar"
        run(["nice", "-n", "10", "podman", "save", "--output", archive, image], timeout=180)
        payload = archive.read_bytes()
    digest = run(["podman", "image", "inspect", "--format", "{{.Id}}", image]).decode().strip()
    image_id = "sha256:" + digest.removeprefix("sha256:")

    def prepare_worker(node):
        ssh(state, node, LOAD, payload, timeout=180)
        agent_command(state, node, "podman", "image", "exists", image_id)
        config = json.loads(ssh(state, node, f"sudo cat {AGENT}/config.json"))
        config["enrollment"]["directoryImage"] = image_id
        upload(state, node, {"config.json": json.dumps(config).encode()}, AGENT, owner="ocean-agent")
        agent_command(state, node, "systemctl", "--user", "restart", "ocean-agent.service")
        ssh(state, node, f"sudo systemctl restart {NETWORK_SERVICE}")
        wait_ready(state, node)

        def qualified():
            _, record = region_record(state, f"live/{node}")
            if not json.loads(record).get("directoryRuntime"):
                raise RuntimeError(f"{node} has not advertised the native directory runtime")

        eventually(qualified, 30)

    with ThreadPoolExecutor(max_workers=len(WORKERS)) as pool:
        list(pool.map(prepare_worker, WORKERS))
    fence = (state / "storage-pki/lab-fencer.pub").read_bytes()
    for node, config in configurations.items():
        region = config["region"]
        region["managedDirectories"] = DIRECTORY_CAPACITY
        region["directoryFencePublicKeyFile"] = f"{DEST}/pki/directory-fencer.pub"
        upload(state, node, {"api.json": json.dumps(config).encode(), "pki/directory-fencer.pub": fence}, DEST)
        ssh(state, node, "sudo systemctl restart ocean-api.service")
        wait_api(state, node)
    print(f"Both enrolled workers qualified the managed Samba runtime {image_id}.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    prepare(args.state.resolve(strict=True), args.image)


if __name__ == "__main__":
    main()
