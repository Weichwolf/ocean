#!/usr/bin/env python3
"""Qualify the local ARM and workload surfaces under sustained mixed traffic."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime
import json
import math
from pathlib import Path
import shlex
from threading import Barrier
import time
from uuid import uuid4

from region import OPERATOR, ROOT, etcdctl, eventually, ssh, upload
from verify_container_groups import assignment, pinned_image
from verify_egress_hosts import require
from verify_functions import CUSTOMER
from verify_https_hosts import DEST as HTTPS_FILES, PROBE as HTTPS_PROBE, cleanup_probe, configure_probe
from verify_identity import CLIENT
from verify_onboarding import prepare_operator_client
from verify_wireguard_hosts import macvlan


ACI_PROBE = "ocean-qualification-aci"
OBSERVER = "farm-1-node-04"
POLICY = ROOT / "tests/e2e/testdata/development-profile.json"
SCRIPTS = ("arm_cli.py", "arm_rbac_cli.py", "functions_cli.py", "application_gateway_cli.py",
           "insights_cli.py", "qualification_cli.py", "testdata/arm-contract.tsv")


class Fixture:
    def __init__(self, state, limits):
        self.state = state
        self.limits = limits
        name = f"ocean-qualification-{uuid4().hex[:12]}"
        self.aci = f"/tmp/{name}.aci.secret"
        self.app = f"/tmp/{name}.app.secret"
        self.directory = f"/opt/{name}"
        self.function_key = self.directory + "/function.curl.secret"
        self.aci_probe = self.https_probe = False

    def invoke(self, script, fixture, phase, *args, timeout=190):
        command = ["python3", "-B", f"{CLIENT}/{script}", "--settings", f"{CLIENT}/operator.secret",
                   "--matrix", f"{CLIENT}/arm-contract.tsv", "--fixture", fixture, "--phase", phase, *args]
        return json.loads(ssh(self.state, OPERATOR, shlex.join(command), timeout=timeout))

    def containers(self, phase, *args, timeout=190):
        return self.invoke("qualification_cli.py", self.aci, phase, "--function", self.app,
                           "--image", pinned_image("nginx"), *args, timeout=timeout)

    def function(self, phase):
        return self.invoke("functions_cli.py", self.app, phase, "--images", f"{CLIENT}/function-images.json", "--runtime", "node")

    def provision(self):
        prepare_operator_client(self.state, SCRIPTS)
        images = self.state / "functions-registry/images.json"
        upload(self.state, OPERATOR, {"function-images.json": images.read_bytes()}, CLIENT)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.containers, "stage")
            self.function("stage")
            first.result()
            batch = pool.submit(self.containers, "create")
            self.application = self.function("create")
            self.aci_state = batch.result()
        require(self.aci_state["azureCLI"] == self.application["azureCLI"], "the workload clients used different CLI versions")
        require(self.aci_state["tenant"] != self.application["tenant"], "the test needs independent tenant quotas")
        deployments = [*self.aci_state["containers"], self.application]
        windows = [(item["startedUnixMs"], item["finishedUnixMs"]) for item in deployments]
        overlap = min(end for _, end in windows) - max(start for start, _ in windows)
        require(overlap > 0, f"the four native CLI provisioning operations did not overlap: {windows}")
        require(all(0 < end - start <= self.limits["maxProvisionMilliseconds"] for start, end in windows),
                f"a native workload missed its provisioning deadline: {windows}")
        self.function("integrate")
        self.ingress = self.function("publish")
        self.public = self.aci_state["containers"][0]
        for item in self.aci_state["containers"]:
            host, _ = assignment(self.state, self.aci_state | item)
            require(host not in (OBSERVER, CUSTOMER), "load clients and workload placement share a host")
        self.provision_probes()
        return {"overlapMilliseconds": overlap,
                "containersMilliseconds": [end - start for start, end in windows[:-1]],
                "functionMilliseconds": windows[-1][1] - windows[-1][0]}

    def provision_probes(self):
        ssh(self.state, OBSERVER, f"""set -eu
sudo ip netns add {ACI_PROBE}
{macvlan(ACI_PROBE, 'work0', 'external0', '198.51.100.33/24')}
sudo ip -n {ACI_PROBE} link set lo up
""")
        self.aci_probe = True
        configure_probe(self.state, self.ingress["certificate"].encode(), CUSTOMER, "customer0", self.ingress["httpsIPv4"])
        self.https_probe = True
        script = "import json,sys; print(json.load(open(sys.argv[1]))['key'])"
        key = ssh(self.state, OPERATOR, shlex.join(["python3", "-c", script, self.app])).strip()
        upload(self.state, CUSTOMER, {Path(self.function_key).name: b'header = "x-functions-key: ' + key + b'"\n'}, self.directory)
        self.requests = {
            "container": (OBSERVER, ACI_PROBE, [f"http://{self.public['address']}:80/"], "Welcome to nginx!"),
            "function": (CUSTOMER, HTTPS_PROBE, ["--cacert", f"{HTTPS_FILES}/ca.pem", "--resolve",
                         f"{self.application['host']}:443:{self.ingress['httpsIPv4']}", "--config", self.function_key,
                         f"https://{self.application['host']}/api/hello?mode=success"], "node:unset"),
        }
        driver = (ROOT / "lab/qualification_load.py").read_bytes()
        for guest in (OBSERVER, CUSTOMER):
            upload(self.state, guest, {"load.py": driver}, self.directory)
        # Exercise an unauthorized native invocation without passing a client
        # credential and without including it in the measured success window.
        guest, netns, function_args, _ = self.requests["function"]
        status = ssh(self.state, guest, shlex.join(["sudo", "ip", "netns", "exec", netns, "curl", "--noproxy", "*", "-sS",
                     "--max-time", "4", "-o", "/dev/null", "-w", "%{http_code}", *function_args[:4], function_args[-1]]))
        require(status == b"401", "the Functions host accepted an unauthorized keyless invocation")

    def load(self, kind, ready, *, continuous_seconds=None):
        guest, netns, args, marker = self.requests[kind]
        traffic = {"profile": self.limits, "curl": args, "marker": marker}
        duration = self.limits["steadySeconds"]
        if continuous_seconds:
            duration = continuous_seconds
            traffic.update(profile={**self.limits, "steadySeconds": duration}, readyFile=self.directory + "/load.ready",
                           stopFile=self.directory + "/load.stop")
        config = json.dumps(traffic).encode()
        command = shlex.join(["sudo", "ip", "netns", "exec", netns, "nice", "-n", "10", "python3", "-B", self.directory + "/load.py"])
        ready.wait(15)
        return json.loads(ssh(self.state, guest, command, config, timeout=duration + 45))

    def cleanup(self):
        for guest in (OBSERVER, CUSTOMER):
            ssh(self.state, guest, shlex.join(["sudo", "rm", "-rf", "--", self.directory]))
        if self.https_probe:
            cleanup_probe(self.state, CUSTOMER)
        if self.aci_probe:
            ssh(self.state, OBSERVER, f"sudo ip netns delete {ACI_PROBE}")
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.containers, "cleanup")
            self.function("cleanup")
            return first.result()


def p95(data):
    return sorted(data)[math.ceil(len(data) * .95) - 1]


def measure(traffic, limits):
    samples = traffic["samples"]
    latencies = [row["milliseconds"] + row["dispatchDelayMilliseconds"] for row in samples]
    completed = sum(row["success"] for row in samples)
    count = limits["steadySeconds"] * limits["requestsPerSecondPerWorkload"]
    observed = {"completed": completed, "errors": len(samples) - completed,
                "requestsPerSecond": round(completed / traffic["durationSeconds"], 3),
                "p95Milliseconds": round(p95(latencies), 2), "maxMilliseconds": round(max(latencies), 2)}
    require(len(samples) == count and observed["errors"] <= limits["maxRequestErrors"] and
            observed["requestsPerSecond"] >= limits["minimumThroughputPerWorkload"] and
            observed["p95Milliseconds"] <= limits["httpP95Milliseconds"] and observed["maxMilliseconds"] <= limits["httpMaxMilliseconds"],
            f"the live traffic did not meet the development profile: {observed}")
    return observed


def verify(state):
    limits = json.loads(POLICY.read_text())
    fixture = Fixture(state, limits)
    try:
        provision = fixture.provision()
        print("The three container operations and native Function creation overlapped. Starting both external load clients.", flush=True)
        ready = Barrier(3)
        with ThreadPoolExecutor(max_workers=3) as pool:
            probes = {kind: pool.submit(fixture.load, kind, ready) for kind in fixture.requests}
            ready.wait(15)
            time.sleep(2)
            check = pool.submit(fixture.containers, "during")
            traffic = {kind: job.result() for kind, job in probes.items()}
            during = check.result()
        canary = during.pop("canary")
        begin, end = max(item["begin"] for item in traffic.values()), min(item["end"] for item in traffic.values())
        milliseconds = lambda value: round(datetime.fromisoformat(value).timestamp() * 1000)
        require(milliseconds(begin) <= canary["startedUnixMs"] <= canary["finishedUnixMs"] <= during["verifiedUnixMs"] <= milliseconds(end),
                "the canary creation, scoped reads and quota checks did not finish during the shared HTTP load")
        require(canary["finishedUnixMs"] - canary["startedUnixMs"] <= limits["maxProvisionMilliseconds"],
                "the fourth workload exceeded the provisioning limit")
        reads = {kind: p95(samples) for kind, samples in during["armReadMs"].items()}
        require(all(value <= limits["apiReadP95Milliseconds"] for value in reads.values()), f"CLI read percentile exceeded the limit: {reads}")
        stats = {kind: measure(result, limits) for kind, result in traffic.items()}
        start = time.monotonic()
        telemetry = fixture.containers("telemetry", "--begin", min(item["begin"] for item in traffic.values()),
                                       "--end", max(item["end"] for item in traffic.values()),
                                       "--minimum", str(stats["function"]["completed"]), timeout=90)
        delay = round((time.monotonic() - start)*1000)
        require(delay <= limits["telemetryDelayMilliseconds"], f"telemetry convergence took {delay} ms")
        result = {"profile": limits, "azureCLI": during["azureCLI"], "provisioning": provision, "armReadP95Milliseconds": reads,
                "quota": during["reserved"], "quotaExceededDenied": during["quotaDenied"], "foreignReadsDenied": during["foreignReadsDenied"],
                "keylessInvocationDenied": True, "telemetryMilliseconds": delay, "telemetry": telemetry, "traffic": stats,
                "canaryProvisionMilliseconds": canary["finishedUnixMs"] - canary["startedUnixMs"]}
    except Exception as failure:
        try:
            fixture.cleanup()
        except Exception as cleanup:
            failure.add_note(f"qualification cleanup failed: {cleanup}")
        raise
    return result | {"cleanup": fixture.cleanup()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    state = parser.parse_args().state.resolve(strict=True)
    proof = verify(state)
    evidence = state / "evidence"
    evidence.mkdir(mode=0o700, exist_ok=True)
    (evidence / "qualification-load.json").write_text(json.dumps(proof, indent=2) + "\n")
    with (evidence / "qualification-load-measurements.tsv").open("w", newline="") as output:
        tab = csv.writer(output, delimiter="\t", lineterminator="\n")
        tab.writerow(["case_id", "surface", "measurement", "value"])
        for kind, result in proof["traffic"].items():
            for key, value in result.items():
                tab.writerow(["PROD-02", kind, key, value])
            tab.writerow(["PROD-02", kind, "armReadP95Milliseconds", proof["armReadP95Milliseconds"][kind]])
        for key in ("telemetryMilliseconds", "canaryProvisionMilliseconds"):
            tab.writerow(["PROD-02", "regional", key, proof[key]])
    print("The pinned Azure CLI, concurrent provisioning, both external HTTP paths and regional telemetry met the development limits.")


if __name__ == "__main__":
    main()
