#!/usr/bin/env python3
"""Measure regional client and state recovery throughout the development fault campaign."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import csv
import json
from pathlib import Path
import shlex
from threading import Barrier
import time

from keycloak import REPLICAS, SERVICE as IDENTITY_SERVICE, provider_health
from postgres import DEST as DATABASE_DIRECTORY, SERVICE as DATABASE_SERVICE, cluster_health, primary, sql
from prepare_application_gateway import NAMESPACE
from qualification_external import configure as configure_external, fail_dns, fail_uplink, rejoin, request
from region import NODES, OPERATOR, ROOT, etcdctl, eventually, run, ssh
from verify_agent_package import INSTALL
from verify_egress_hosts import require
from verify_enrollment import wait_ready
from verify_identity import verify as verify_identity
from verify_qualification_load import Fixture, POLICY, p95
from verify_region import active_gateway, lab, management_probe, powered_on, ready, verify as verify_management
from verify_storage_mounts import verify as verify_storage
from verify_workload_quorum import fault_probe as verify_quorums


PROFILE = ROOT / "lab/profiles/storage-ha.yaml"
GATEWAYS = tuple(list(NODES)[:2])


def timestamp():
    return round(time.time()*1000)


class Traffic:
    def __init__(self, fixture, limits):
        self.fixture = fixture
        self.limits = limits
        self.windows = {}
        self.samples = {}

    @contextmanager
    def observe(self):
        f = self.fixture
        start = Barrier(len(f.requests) + 1)
        with ThreadPoolExecutor(max_workers=len(f.requests)) as pool:
            jobs = {kind: pool.submit(f.load, kind, start, continuous_seconds=self.limits["maxLoadSeconds"])
                    for kind in f.requests}
            try:
                start.wait(15)
                for guest, _, _, _ in f.requests.values():
                    eventually(lambda: ssh(f.state, guest, f"sudo test -f {f.directory}/load.ready"), 20)
                yield self
            finally:
                for guest, _, _, _ in f.requests.values():
                    ssh(f.state, guest, f"sudo touch {f.directory}/load.stop")
            self.samples = {kind: job.result()["samples"] for kind, job in jobs.items()}

    @contextmanager
    def phase(self, name):
        started = timestamp()
        print(f"Fault campaign phase {name}.", flush=True)
        yield
        # Allow an independent client to observe the recovered path before
        # moving the next failure boundary.
        time.sleep(1)
        self.windows[name] = (started, timestamp())

    def evidence(self):
        measurements = {}
        rate = self.fixture.limits["requestsPerSecondPerWorkload"]
        for phase, (begin, end) in self.windows.items():
            result = {}
            for kind, samples in self.samples.items():
                selected = [s for s in samples if begin <= s["scheduledUnixMs"] < end]
                successes = [s for s in selected if s["success"]]
                require(successes and len(selected) >= max(2, int((end-begin)*rate/1000) - 2),
                        f"{kind} did not drive its declared load during {phase}")
                p95_ms = p95([s["milliseconds"] + s["dispatchDelayMilliseconds"] for s in successes])
                max_ms = max(s["milliseconds"] + s["dispatchDelayMilliseconds"] for s in successes)
                longest, streak = 0, 0
                for sample in selected:
                    streak = 0 if sample["success"] else streak + 1
                    longest = max(longest, streak)
                gap = round(longest * 1000/rate)
                limit = self.limits["maxUnavailabilityMilliseconds"][phase]
                require(gap <= limit and p95_ms <= self.fixture.limits["httpP95Milliseconds"] and
                        max_ms <= self.fixture.limits["httpMaxMilliseconds"],
                        f"{kind} exceeded {phase} bounds: unavailable for {gap} ms, p95 {p95_ms} ms, max {max_ms} ms")
                result[kind] = {"attempted": len(selected), "succeeded": len(successes), "failed": len(selected)-len(successes),
                                "p95Milliseconds": round(p95_ms, 2), "maxMilliseconds": round(max_ms, 2),
                                "maxUnavailabilityMilliseconds": gap,
                                "unavailabilityLimitMilliseconds": limit}
            measurements[phase] = result
        return measurements


def assert_elapsed(value, limit, description):
    require(0 <= value <= limit, f"{description} took {value} ms with a {limit} ms limit")


def management(state, limits):
    with management_probe(state, True) as (phase, fault, report):
        verify_management(state, PROFILE, phase, fault, report)
    for phase in ("gateway", "api", "leader"):
        assert_elapsed(round(report[phase]["elapsedSeconds"] * 1000), limits["controlPhaseMilliseconds"], phase)
    return report


def identity(state, limits):
    verify_identity(state)
    report = json.loads((state / "evidence/identity-failover.json").read_text())
    for name, field in (("Keycloak instance failure", "keycloakRecoveryMilliseconds"),
                        ("PostgreSQL primary failure", "postgresIdentityRecoveryMilliseconds")):
        assert_elapsed(round(report[name]["durationSeconds"]*1000), limits[field], name)
    return report


def package_version(state, guest):
    return ssh(state, guest, "dpkg-query -W -f='${Version}' ocean-agent").decode()


def healthy_quorum(state):
    response = json.loads(ssh(state, OPERATOR, etcdctl("endpoint health --cluster -w json")))
    require(len(response) == len(NODES) and all(row["health"] for row in response), "rolling maintenance requires three healthy voters")


def identity_members_ready(state):
    primary(state, next(reversed(NODES)))
    for node in REPLICAS:
        provider_health(state, node)


def drain_identity(state, node):
    observer = next(reversed(NODES))
    leader = primary(state, observer)
    if leader == node:
        def synchronous_standby():
            synchronous = sql(state, node, "SELECT application_name FROM pg_stat_replication WHERE sync_state = 'sync';").decode().splitlines()
            require(len(synchronous) == 1 and synchronous[0] in NODES and synchronous[0] != node,
                    "rolling maintenance requires a synchronous PostgreSQL handover target")
            target = synchronous[0]
            cluster_health(state, observer, target, "sync")
            return target

        target = eventually(synchronous_standby, 20)
        command = shlex.join(["sudo", "-u", "postgres", "patronictl", "-c", f"{DATABASE_DIRECTORY}/patroni.secret",
                              "switchover", "identity", "--leader", node, "--candidate", target, "--force"])
        ssh(state, node, command, timeout=35)
        eventually(lambda: require(primary(state, observer) == target, "the standby did not take the PostgreSQL leader lock"), 20)
        leader = target
    # The database process can consult its DCS before the reboot shuts down
    # networking and stops the local etcd member.
    try:
        ssh(state, node, f"sudo systemctl stop {IDENTITY_SERVICE}", timeout=25)
        ssh(state, node, f"sudo systemctl stop {DATABASE_SERVICE}", timeout=30)
        sql(state, leader, "SELECT 1;")
        ssh(state, node, "sudo systemctl reboot --no-block", timeout=10)
    except Exception:
        ssh(state, node, f"sudo systemctl start --no-block {DATABASE_SERVICE} {IDENTITY_SERVICE}", timeout=10)
        raise
    return leader


def rolling(fixture, fixed, package, limits):
    state = fixture.state
    version = run(["dpkg-deb", "-f", package, "Version"]).decode().strip()
    payload = package.read_bytes()
    before = active_gateway(state)
    order = [node for node in GATEWAYS if node != before] + [before]
    evidence = []
    for node in order:
        healthy_quorum(state)
        old_version = package_version(state, node)
        run(["dpkg", "--compare-versions", version, "gt", old_version])
        boot_id = ssh(state, node, "cat /proc/sys/kernel/random/boot_id").strip()
        started = time.monotonic()
        ssh(state, node, INSTALL, payload, timeout=120)
        require(package_version(state, node) == version, "the validated agent package was not installed")
        database_primary = drain_identity(state, node)
        for survivor in NODES:
            if survivor != node:
                require(powered_on(state, survivor), "rolling maintenance stopped a second member")
        eventually(lambda: ready(state), 12)
        eventually(lambda: require(request(fixture, source=True) == fixed,
                                    "the active egress gateway did not preserve the address during maintenance"), 15)
        eventually(lambda: require(ssh(state, node, "cat /proc/sys/kernel/random/boot_id", timeout=7).strip() != boot_id,
                                   "the upgraded node did not reboot"), 90)
        wait_ready(state, node)
        eventually(lambda: healthy_quorum(state), 50)
        eventually(lambda: identity_members_ready(state), 100)
        rejoin(fixture, fixed, (node,))
        elapsed = round((time.monotonic() - started)*1000)
        assert_elapsed(elapsed, limits["maintenanceNodeMilliseconds"], node)
        evidence.append({"node": node, "priorVersion": old_version, "version": version, "rebootVerified": True,
                         "databasePrimaryDuringReboot": database_primary, "recoveredMs": elapsed})
    return evidence


def fail_gateway_guest(fixture, fixed, limits):
    state = fixture.state
    address = fixture.ingress["httpsIPv4"]
    owners = [node for node in GATEWAYS
              if (address + "/24").encode() in ssh(state, node, f"sudo ip -n {NAMESPACE} -4 -o addr show dev public0")]
    require(len(owners) == 1, "expected one active ingress owner before power loss")
    failed = owners[0]
    survivor = next(node for node in GATEWAYS if node != failed)
    start = time.monotonic()
    try:
        lab(state, "stop", failed)
        eventually(lambda: require(not powered_on(state, failed), "the ingress guest still runs"), 8)
        marker = fixture.requests["function"][3]

        def recovered():
            output = ssh(state, survivor, f"sudo ip -n {NAMESPACE} -4 -o addr show dev public0")
            require((address + "/24").encode() in output and request(fixture, fresh=True) == marker,
                    "the surviving gateway has not recovered the public workload")

        eventually(recovered, limits["domainRecoveryMilliseconds"]/1000)
        milliseconds = round((time.monotonic()-start)*1000)
        assert_elapsed(milliseconds, limits["domainRecoveryMilliseconds"], "gateway power loss")
        eventually(lambda: require(request(fixture, source=True) == fixed, "the survivor did not preserve the egress IP"), 12)
        outcome = {"poweredOffGuest": failed, "survivor": survivor, "unchangedAddress": address, "recoveryMilliseconds": milliseconds,
                   "unchangedEgressIPv4": fixed}
    finally:
        lab(state, "up", "-profile", PROFILE, "-only", failed)
        wait_ready(state, failed)
        eventually(lambda: healthy_quorum(state), 60)
        eventually(lambda: ssh(state, failed, "systemctl is-active --quiet ocean-https-agent.service"), 30)
        rejoin(fixture, fixed, (failed,))
        eventually(lambda: identity_members_ready(state), 100)
    outcome["identityReadyMilliseconds"] = round((time.monotonic()-start)*1000)
    assert_elapsed(outcome["identityReadyMilliseconds"], limits["postgresIdentityRecoveryMilliseconds"], "identity after gateway rejoin")
    return outcome


def rack_evidence(directory):
    with (directory / "results.tsv").open(newline="") as stream:
        results = {row["case_id"]: row["status"] for row in csv.DictReader(stream, delimiter="\t")}
    require(all(results.get(case) == "PASS" for case in ("PROD-03", "RACK-01", "RACK-02")),
            "the upstream rack qualification did not pass")
    install = json.loads((directory / "evidence/rack-debian-install-join-rack-debian-install.json").read_text())
    inventory = json.loads((directory / "evidence/regional-rack-inventory-dns-rack-inventory-dns.json").read_text())
    require(install["readyHTTP"] == 204 and install["enrollmentBeforeActivationHTTP"] == 401 and
            install["firstBootToReadyMilliseconds"] > 0 and install["diskRebootToReadyMilliseconds"] > 0 and
            inventory["mismatchedAndUnsignedAbsent"], "the rack evidence did not establish qualification and safe rejection")
    return {"firstBootToReadyMilliseconds": install["firstBootToReadyMilliseconds"],
            "diskRebootToReadyMilliseconds": install["diskRebootToReadyMilliseconds"],
            "unidentifiedHostDenied": inventory["mismatchedAndUnsignedAbsent"], "backend": install["backend"],
            "source": str(directory / "report.md")}


def verify(state, archive, package, rack):
    limits = json.loads(POLICY.read_text())
    policy = limits["resilience"]
    qualified_rack = rack_evidence(rack)
    fixture = Fixture(state, limits)
    traffic = Traffic(fixture, policy)
    report = {"profile": limits, "rack": qualified_rack}
    try:
        fixture.provision()
        report["azVersion"] = fixture.aci_state["azureCLI"]
        with configure_external(fixture) as fixed, traffic.observe():
            with traffic.phase("externalPaths"):
                report["egress"] = fail_uplink(fixture, fixed, policy["egressRecoveryMilliseconds"])
                report["dns"] = fail_dns(fixture, policy["dnsRecoveryMilliseconds"])
            with traffic.phase("virtualDomain"):
                report["virtualDomain"] = fail_gateway_guest(fixture, fixed, policy)
            with traffic.phase("management"):
                report["management"] = management(state, policy)
                rejoin(fixture, fixed)
                eventually(lambda: identity_members_ready(state), 100)
            with traffic.phase("identity"):
                report["identity"] = identity(state, policy)
                rejoin(fixture, fixed)
            with traffic.phase("quorums"):
                quorum = verify_storage(state, "farm-1-node-04", False, fault_probe=verify_quorums)
                assert_elapsed(quorum["managementQuorum"]["faultAndRecoveryMs"], policy["managementQuorumRecoveryMilliseconds"], "management quorum")
                assert_elapsed(quorum["storageReplicaQuorum"]["faultAndRecoveryMs"], policy["storageQuorumRecoveryMilliseconds"], "storage quorum")
                report["quorums"] = quorum
            with traffic.phase("writerFence"):
                writer = verify_storage(state, "farm-1-node-04", True)
                require(writer["powerOffConfirmed"] and writer["storageWriteDuringPartition"] and writer["oldVolumeMapAbsentAfterReboot"],
                        "the independent host failure did not prove one writer")
                assert_elapsed(writer["recoveryMsIncludingAzureCLI"], policy["writerRecoveryMilliseconds"], "fenced writer")
                require(eventually(lambda: request(fixture), 50) == "node:configured", "the Function workload did not return after host recovery")
                report["writerFence"] = writer
            with traffic.phase("backupRestore"):
                restored = verify_storage(state, "farm-1-node-03", False, archive=archive, drain_writer=True)
                require(restored["persistentDataMatched"] and restored["restoredDataVerified"] and restored["separateWrappingKeyRequired"],
                        "the independent backup did not preserve the data and key authorization")
                assert_elapsed(restored["recoveryMs"], policy["backupRestoreMilliseconds"], "backup restore")
                report["backupRestore"] = restored
            with traffic.phase("maintenance"):
                report["rolling"] = rolling(fixture, fixed, package, policy)
                report["isolationUnderLoad"] = fixture.containers("isolation")

        report["traffic"] = traffic.evidence()
    except Exception as failure:
        try:
            fixture.cleanup()
        except Exception as cleanup:
            failure.add_note(f"resilience cleanup failed: {cleanup}")
        raise
    return report | {"cleanup": fixture.cleanup()}


def evidence(state, proof):
    directory = state / "evidence"
    directory.mkdir(mode=0o700, exist_ok=True)
    (directory / "qualification-resilience.json").write_text(json.dumps(proof, indent=2) + "\n")
    with (directory / "qualification-resilience-measurements.tsv").open("w", newline="") as stream:
        table = csv.writer(stream, delimiter="\t", lineterminator="\n")
        table.writerow(["case_id", "scenario", "surface", "measurement", "value"])
        for scenario, kinds in proof["traffic"].items():
            for kind, measurements in kinds.items():
                for metric, value in measurements.items():
                    table.writerow(["PROD-01", scenario, kind, metric, value])
        for scenario in ("dns", "egress", "virtualDomain"):
            table.writerow(["PROD-01", scenario, "regional", "recoveryMilliseconds", proof[scenario]["recoveryMilliseconds"]])
        for scenario in ("gateway", "api", "leader"):
            table.writerow(["PROD-01", scenario, "management", "recoveryMilliseconds",
                            round(proof["management"][scenario]["elapsedSeconds"] * 1000)])
        for scenario in ("Keycloak instance failure", "PostgreSQL primary failure"):
            table.writerow(["PROD-01", scenario, "identity", "recoveryMilliseconds",
                            round(proof["identity"][scenario]["durationSeconds"] * 1000)])
        for scenario, result in proof["quorums"].items():
            if scenario in ("managementQuorum", "storageReplicaQuorum"):
                table.writerow(["PROD-01", scenario, "regional", "recoveryMilliseconds", result["faultAndRecoveryMs"]])
        table.writerow(["PROD-01", "writerFence", "storage", "recoveryMilliseconds", proof["writerFence"]["recoveryMsIncludingAzureCLI"]])
        table.writerow(["PROD-01", "backupRestore", "storage", "recoveryMilliseconds", proof["backupRestore"]["recoveryMs"]])
        for node in proof["rolling"]:
            table.writerow(["PROD-01", "maintenance", node["node"], "recoveredMs", node["recoveredMs"]])
        for metric in ("firstBootToReadyMilliseconds", "diskRebootToReadyMilliseconds"):
            table.writerow(["PROD-03", "rackEnrollment", "regional", metric, proof["rack"][metric]])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("state", "etcd-archive", "package", "rack-report"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    root, archive, package, rack = (path.resolve(strict=True) for path in (args.state, args.etcd_archive, args.package, args.rack_report))
    evidence(root, verify(root, archive, package, rack))
    print("Application traffic, local failover, independent restoration and rolling maintenance met the development profile.")


if __name__ == "__main__":
    main()
