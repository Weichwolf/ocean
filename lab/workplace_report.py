#!/usr/bin/env python3
"""Write sanitized workplace timings from captured native probes."""

import argparse
import csv
import json
from pathlib import Path


def report(state):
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
                metric(case, "Server Core VM available", data, "readyMilliseconds", "readyLimitMilliseconds")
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
            metric("68", vm["role"]+" desktop available", vm, "readyMilliseconds", "readyLimitMilliseconds")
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
    (evidence / "workplace-measurements.md").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    report(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
