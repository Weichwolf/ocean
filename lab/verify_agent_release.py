#!/usr/bin/env python3
"""Qualify the exact Debian agent release against a disposable regional KVM lab."""

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import monotonic
from uuid import uuid4

from enrollment import approval, publish
from keycloak import deploy as deploy_identity
from postgres import deploy as deploy_database
from prepare_container_groups import NETWORK, SERVICE
from region import ARM, DEST, OPERATOR, deploy as deploy_region, eventually, run, ssh, upload
from verify_agent_package import INSTALL, PROBE
from verify_container_groups import PROBE as NAMESPACE
from verify_container_groups import assignment, pinned_image, request, runtime
from verify_enrollment import HOST_STATE, agent_command, region_record, wait_ready
from verify_identity import CLIENT, prepare_client
from verify_onboarding import prepare_operator_client
from verify_wireguard_hosts import macvlan


WORKER = "farm-1-node-04"
OBSERVER = "farm-1-node-03"
CONFIG = "/etc/ocean-agent/config.json"
REMOVE = """set -eu
sudo env DEBIAN_FRONTEND=noninteractive apt-get -yqq remove ocean-agent
test ! -e /usr/bin/ocean-agent
uid=$(id -u ocean-agent)
if sudo runuser -u ocean-agent -- env XDG_RUNTIME_DIR="/run/user/$uid" systemctl --user is-active --quiet ocean-agent.service; then
    exit 1
fi
test -z "$(systemctl list-units --state=active --no-legend 'ocean-*-agent.service' 'ocean-container-network.service')"
"""


def prepare(state, etcd, keycloak, azure_cli):
    deploy_region(state, etcd)
    deploy_database(state)
    deploy_identity(state, keycloak)
    prepare_client(state, azure_cli)
    directory, _, _ = approval(state, WORKER, address="10.231.1.14", profile="release-worker")
    key = directory / "workload-secrets.key"
    with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(os.urandom(32))
    publish(state, public_ips=["198.51.100.20"], workloads={
        "defaultPlacement": {"pools": ["lab-default"], "quota": {"cpuMillis": 1000, "memoryMiB": 416}},
    }, workload_key=key)


def package_identity(path):
    version = run(["dpkg-deb", "-f", path, "Version"]).decode().strip()
    name = run(["dpkg-deb", "-f", path, "Package"]).decode().strip()
    architecture = run(["dpkg-deb", "-f", path, "Architecture"]).decode().strip()
    if (name, architecture) != ("ocean-agent", "amd64"):
        raise RuntimeError("the fixture needs an amd64 ocean-agent package")
    with path.open("rb") as stream:
        return version, hashlib.file_digest(stream, "sha256").hexdigest()


def install(state, package, version):
    ssh(state, WORKER, INSTALL, package.read_bytes(), timeout=240)
    lines = eventually(lambda: ssh(state, WORKER, PROBE, timeout=12).decode().splitlines(), 40)
    if len(lines) != 6 or lines[0] != version or lines[2:] != ["enabled", "active", "true systemd", "204"]:
        raise RuntimeError("the package did not start the rootless agent at its expected version")
    return int(lines[1])


def identity(state):
    installed = ssh(state, WORKER, "sudo sha256sum " + shlex.join([CONFIG, f"{HOST_STATE}/identity.key"])).decode()
    record, _ = region_record(state, f"registered/{WORKER}")
    return installed, record["mod_revision"]


def verify(state, package, baseline):
    version, digest = package_identity(package)
    prior, prior_digest = package_identity(baseline)
    run(["dpkg", "--compare-versions", prior, "lt", version])
    ssh(state, WORKER, "test ! -e /usr/bin/ocean-agent && test ! -d /var/lib/ocean-agent")
    fresh_uid = install(state, package, version)
    ssh(state, WORKER, REMOVE)
    uid = install(state, baseline, prior)
    if uid != fresh_uid:
        raise RuntimeError("reinstallation changed the dedicated system account")
    enrollment = {"origin": f"https://{ARM}", "hostId": WORKER, "managementInterface": "mgmt0",
                  "caFile": f"{DEST}/pki/ingress-ca.pem", "tokenFile": "/etc/ocean-agent/enrollment.secret",
                  "stateDirectory": HOST_STATE}
    trust = state / "region-pki/ingress-ca.pem"
    token = state / f"enrollment-pki/{WORKER}.secret"
    upload(state, WORKER, {"pki/ingress-ca.pem": trust.read_bytes()}, DEST, owner="root")
    upload(state, WORKER, {"config.json": (json.dumps({"listenAddress": "127.0.0.1:8081", "enrollment": enrollment},
                                                       indent=2) + "\n").encode(),
                           "enrollment.secret": token.read_bytes(),
                           "workload-network.json": json.dumps(NETWORK).encode()}, "/etc/ocean-agent", owner="ocean-agent")
    agent_command(state, WORKER, "systemctl", "--user", "restart", "ocean-agent.service")
    ssh(state, WORKER, f"sudo systemctl enable --now {SERVICE}")
    wait_ready(state, WORKER)
    registered = identity(state)
    prepare_operator_client(state, ("arm_cli.py", "container_cli.py", "testdata/arm-contract.tsv"))
    fixture = f"/tmp/ocean-agent-release-{uuid4().hex}.secret"
    args = ["python3", "-B", f"{CLIENT}/container_cli.py", "--settings", f"{CLIENT}/operator.secret",
            "--matrix", f"{CLIENT}/arm-contract.tsv", "--fixture", fixture, "--phase"]

    def cli(phase, *extra):
        return json.loads(ssh(state, OPERATOR, shlex.join(args + [phase, *extra]), timeout=150))

    ssh(state, OBSERVER, f"sudo test ! -e /run/netns/{NAMESPACE}")
    ssh(state, OBSERVER, f"set -e\nsudo ip netns add {NAMESPACE}\n" +
        macvlan(NAMESPACE, "work0", "external0", "198.51.100.33/24"))
    try:
        cli("setup")
        image = pinned_image("nginx")
        workload = cli("public-create", "--image", image)
        host, name = assignment(state, workload)
        if host != WORKER:
            raise RuntimeError("the container was placed on another worker")
        runtime(state, host, name)
        content = eventually(lambda: request(state, OBSERVER, workload["address"], 80), 20)
        if b"Welcome to nginx" not in content:
            raise RuntimeError("the deployed container returned unexpected content")

        def check_workload():
            if request(state, OBSERVER, workload["address"], 80) != content:
                raise RuntimeError("the container response changed")

        halt = threading.Event()

        def load():
            started = last_success = monotonic()
            failures = samples = 0
            longest = 0.0
            while not halt.is_set():
                try:
                    check_workload()
                except (RuntimeError, subprocess.TimeoutExpired):
                    failures += 1
                    longest = max(longest, monotonic() - last_success)
                else:
                    last_success = monotonic()
                samples += 1
                halt.wait(0.5)
            return {"samples": samples, "failedAttempts": failures, "longestObservedFailureMs": round(longest * 1000),
                    "durationMs": round((monotonic() - started) * 1000)}

        with ThreadPoolExecutor(max_workers=1) as pool:
            activity = pool.submit(load)
            try:
                if install(state, package, version) != uid:
                    raise RuntimeError("the upgrade changed the service UID")
                eventually(check_workload, 8)
            finally:
                halt.set()
            observations = activity.result()
        if observations["samples"] < 2 or observations["longestObservedFailureMs"] > 8000 or identity(state) != registered:
            raise RuntimeError("the active upgrade exceeded its interruption budget or changed the enrollment")
        if install(state, package, version) != uid or identity(state) != registered:
            raise RuntimeError("the release package reinstall changed the host identity")
        boot = ssh(state, WORKER, "cat /proc/sys/kernel/random/boot_id").strip()
        ssh(state, WORKER, "sudo systemctl reboot --no-block", timeout=10)

        def rebooted():
            if ssh(state, WORKER, "cat /proc/sys/kernel/random/boot_id", timeout=8).strip() == boot:
                raise RuntimeError("the worker has not rebooted")

        eventually(rebooted, 90)
        wait_ready(state, WORKER)
        eventually(check_workload, 30)
        observed = cli("public-show")
        if observed["id"] != workload["id"] or observed["address"] != workload["address"] or identity(state) != registered:
            raise RuntimeError("reboot changed the workload, network address or enrollment")
        runtime(state, host, name)
    finally:
        try:
            cli("cleanup")
        finally:
            ssh(state, OBSERVER, f"sudo ip netns delete {NAMESPACE}")
    ssh(state, WORKER, REMOVE)
    if identity(state) != registered:
        raise RuntimeError("package removal did not preserve the configuration and host identity")
    return {"packageVersion": version, "packageSHA256": digest, "baselineVersion": prior, "baselineSHA256": prior_digest,
            "freshInstall": True, "rootless": True, "serviceUID": uid, "mTLSEnrollment": True,
            "upgrade": observations, "upgradeFailureLimitMs": 8000, "reinstall": True, "reboot": True,
            "azureCLI": workload["azureCLI"], "workloadImage": image, "removed": True, "configurationPreserved": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("state", "package", "baseline", "output"):
        parser.add_argument("--" + option, required=True, type=Path)
    for option in ("etcd", "keycloak", "azure-cli"):
        parser.add_argument("--" + option, type=Path)
    args = parser.parse_args()
    archives = (args.etcd, args.keycloak, args.azure_cli)
    if any(archives) and not all(archives):
        parser.error("provide all three archives when preparing a new region")
    state = args.state.resolve(strict=True)
    if all(archives):
        prepare(state, *(path.resolve(strict=True) for path in archives))
    result = verify(state, args.package.resolve(strict=True), args.baseline.resolve(strict=True))
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print("The released Debian agent passed fresh install, enrollment, active upgrade, reinstall, reboot and removal.")


if __name__ == "__main__":
    main()
