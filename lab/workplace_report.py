#!/usr/bin/env python3
"""Write sanitized workplace timings from captured native probes."""

import argparse
import csv
import json
import shlex
from pathlib import Path

from keycloak import DEST as KEYCLOAK, REPLICAS
from prepare_storage_provider import WORKERS
from prepare_workplace_sso import controllers, directory_exec
from region import DEST, NODES, OPERATOR, ssh
from storage import NODES as STORAGE_NODES
from verify_workplace_debian import GUEST


def native_versions(state, scope):
    def packages(node, names):
        query = shlex.join(["dpkg-query", "-W", "-f=${Package}\t${Version}\n", *names])
        for line in ssh(state, node, query, timeout=12).decode().splitlines():
            package, version = line.split("\t", maxsplit=1)
            yield node, package, version

    for node, names in (
        (OPERATOR, ("azure-cli",)),
        (GUEST, ("adcli", "chromium", "firefox-esr", "freerdp3-x11", "krb5-user", "smbclient", "sssd-ad")),
        (WORKERS[0], ("qemu-system-x86", "samba", "winbind")),
        (next(iter(STORAGE_NODES)), ("ceph-common",)),
        (next(iter(NODES)), ("patroni", "postgresql-17")),
    ):
        yield from packages(node, names)
    debian = ssh(state, GUEST, "cat /etc/debian_version", timeout=12).decode().strip()
    yield GUEST, "Debian", debian
    keycloak = next(iter(REPLICAS))
    artifact = ssh(state, keycloak, f"find {KEYCLOAK}/keycloak-*/lib -name 'org.keycloak.keycloak-core-*.jar' -printf '%f\\n'",
                   timeout=12).decode().strip()
    if not artifact.startswith("org.keycloak.keycloak-core-") or not artifact.endswith(".jar") or "\n" in artifact:
        raise RuntimeError("the native Keycloak distribution has no versioned server core artifact")
    yield keycloak, "Keycloak", artifact.removeprefix("org.keycloak.keycloak-core-").removesuffix(".jar")
    management = next(iter(NODES))
    version = ssh(state, management, f"{DEST}/bin/etcd --version", timeout=12).decode().splitlines()[0]
    yield management, "etcd", version.removeprefix("etcd Version: ")
    writer = next(peer for peer in scope["controllers"] if peer["writer"])
    worker, container = controllers(state, scope)[writer["dnsName"]]
    version = directory_exec(state, worker, container,
                             'import subprocess; subprocess.run(["/usr/sbin/smbd", "--version"], check=True)', "")
    yield worker, "Samba AD", version.decode().strip().removeprefix("Version ")


def report(state, capture_versions=False):
    evidence = state / "evidence"
    rows = []

    def evidence_file(name):
        path = evidence / f"workplace-{name}.json"
        return json.loads(path.read_text()) if path.is_file() else None

    def metric(case, name, data, measured, limit):
        elapsed, maximum = data.get(measured), data.get(limit)
        if isinstance(elapsed, int) and isinstance(maximum, int):
            rows.append((case, name, elapsed, maximum, "PASS" if 0 <= elapsed <= maximum else "FAIL"))

    for case, name in (("64", "tenants"), ("66", "debian"), ("67", "windows-core"), ("74", "cleanup")):
        data = evidence_file(name)
        if data:
            if case == "64":
                metric(case, "tenant onboarding", data, "tenantProvisionMilliseconds", "limitMilliseconds")
            elif case == "67":
                metric(case, "Server Core VM created", data, "creationMilliseconds", "creationLimitMilliseconds")
                metric(case, "Server Core probe available", data, "probeReadyMilliseconds", "probeReadyLimitMilliseconds")
                metric(case, "Windows machine join and reboot", data, "joinMilliseconds", "joinLimitMilliseconds")
            else:
                metric(case, name, data, "elapsedMilliseconds", "limitMilliseconds")
    directory = evidence_file("directory")
    if directory:
        view = directory["directory"]
        timing = "directory ready" if view.get("initialProvision") else "directory readiness replay"
        metric("65", timing, view, "directoryReadyMilliseconds", "directoryReadyLimitMilliseconds")
    desktops = evidence_file("desktop-placement")
    if desktops:
        for vm in desktops["desktops"]:
            metric("68", vm["role"]+" desktop created", vm, "creationMilliseconds", "creationLimitMilliseconds")
            metric("68", vm["role"]+" desktop joined", vm, "joinMilliseconds", "joinLimitMilliseconds")
    web = evidence_file("web-sso")
    if web:
        metric("69", "app policy publication", web, "elapsedMilliseconds", "publishLimitMilliseconds")
        browsers = web["browsers"]
        for browser in browsers["mfa"] if isinstance(browsers, dict) else browsers:
            metric("69", browser["role"]+" Chromium MFA", browser, "elapsedMilliseconds", "limitMilliseconds")
        if isinstance(browsers, dict):
            metric("69", "Firefox Kerberos", browsers["kerberos"], "elapsedMilliseconds", "limitMilliseconds")
    shares = evidence_file("files")
    if shares:
        for share in shares["shares"]:
            metric("70", share["name"]+" published", share, "publicationMilliseconds", "publicationLimitMilliseconds")
        for observed in shares["observations"]:
            metric("70", observed["share"]+" acknowledged readback", observed, "elapsedMilliseconds", "limitMilliseconds")
    sessions = evidence_file("desktop-smb")
    if sessions:
        for session in sessions["observations"]:
            if session["allowed"]:
                metric("71", session["desktop"]+" "+session["role"]+" admission", session, "elapsedMilliseconds", "limitMilliseconds")
    policy = evidence_file("live-access")
    if policy:
        for change in policy["observations"]:
            for protocol, proof in change["enforcement"].items():
                metric("72", change["action"]+" "+protocol+" enforcement", proof, "milliseconds", "limitMilliseconds")
    recovery = evidence_file("recovery")
    if recovery:
        for fault, result in recovery.items():
            name = "survivingSignInMilliseconds" if fault == "directory" else "recoveryMilliseconds"
            metric("73", fault+" recovery", result, name, "limitMilliseconds")
            for workload, observation in result["concurrentWorkloads"].items():
                metric("73", fault+" "+workload+" request gap", observation, "outageMilliseconds", "outageLimitMilliseconds")

    with (evidence / "workplace-measurements.tsv").open("w", newline="") as stream:
        table = csv.writer(stream, delimiter="\t", lineterminator="\n")
        table.writerow(("case_id", "measurement", "milliseconds", "limit_ms", "timing_status"))
        table.writerows(("WORKPLACE-"+case, name, time, maximum, status) for case, name, time, maximum, status in sorted(rows))
    lines = ["# Workplace development measurements", "",
             "These timings are from captured probes. The acceptance report records case verdicts, commands and evidence.", "",
             "| Case | Measurement | Time (ms) | Limit (ms) | Timing |", "| --- | --- | ---: | ---: | --- |"]
    lines.extend(f"| WORKPLACE-{case} | {name} | {time} | {maximum} | {status} |"
                 for case, name, time, maximum, status in sorted(rows))
    if capture_versions or (evidence / "workplace-versions.tsv").is_file():
        versions = evidence / "workplace-versions.tsv"
        if capture_versions:
            components = list(native_versions(state, directory["directory"]))
            windows = evidence_file("windows-core")
            if windows:
                components.append(("server-core", "Windows Server 2025 Core", windows["build"]))
            with versions.open("w", newline="") as stream:
                table = csv.writer(stream, delimiter="\t", lineterminator="\n")
                table.writerow(("lab_role", "component", "version"))
                table.writerows(components)
        with versions.open(newline="") as stream:
            table = csv.reader(stream, delimiter="\t")
            next(table)
            lines += ["", "## Native components", "", "| Lab role | Component | Version |", "| --- | --- | --- |"]
            lines.extend(f"| {role} | {component} | {version} |" for role, component, version in table)
    (evidence / "workplace-measurements.md").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--capture-versions", action="store_true")
    args = parser.parse_args()
    report(args.state.resolve(strict=True), args.capture_versions)


if __name__ == "__main__":
    main()
