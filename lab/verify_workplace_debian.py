#!/usr/bin/env python3
"""Verify the scoped Debian join and live workplace workforce groups."""

import argparse
import json
import shlex
import time
from pathlib import Path
from uuid import uuid4

from region import OPERATOR, ROOT, eventually, ssh, upload
from verify_workplace_tenants import POLICY, client_join


GUEST = "farm-1-node-04"
GUEST_PROGRAM = "/opt/ocean-workplace-client"


def verify(state):
    directory = state / "evidence"
    configuration = json.loads((directory / "workplace-directory.json").read_text())["directory"]
    fixture = (state / "workplace-fixture").read_text().strip()
    limit = json.loads(POLICY.read_text())["debianJoinMilliseconds"]
    handoff = f"/tmp/ocean-workplace-join-{uuid4().hex[:12]}.secret"
    machine = "WORKPLACEDEB"
    def cli(phase):
        return client_join(state, machine, handoff, phase)

    def client(phase, source):
        command = shlex.join(["sudo", "python3", "-B", f"{GUEST_PROGRAM}/workplace_debian_client.py", phase])
        return json.loads(ssh(state, GUEST, command, json.dumps(source).encode(), timeout=85))

    upload(state, GUEST, {"workplace_debian_client.py": (ROOT / "lab/workplace_debian_client.py").read_bytes()}, GUEST_PROGRAM)
    started = time.monotonic()
    before = ssh(state, GUEST, "cat /proc/sys/kernel/random/boot_id").strip()
    try:
        authorization = cli("join")
        request = json.loads(ssh(state, OPERATOR, shlex.join(["cat", handoff])))
        client("join", configuration | {"address": "10.84.56.61/26", "machine": machine,
                                        "joinPrincipal": authorization["userPrincipalName"], "joinPassword": request["password"]})
    except Exception as failure:
        try:
            cli("close-join")
        except Exception as cleanup:
            failure.add_note(f"closing the scoped join authorization also failed: {cleanup}")
        raise
    cli("close-join")
    ssh(state, GUEST, "sudo systemctl reboot --no-block", timeout=10)

    def booted():
        if ssh(state, GUEST, "cat /proc/sys/kernel/random/boot_id", timeout=6).strip() == before:
            raise RuntimeError("the joined Debian guest has not rebooted")

    eventually(booted, 50)
    base = json.loads(ssh(state, OPERATOR, shlex.join(["cat", fixture])))
    observed = eventually(lambda: client("verify", configuration | {"employees": base["employees"]}), 35)
    elapsed = round((time.monotonic()-started)*1000)
    if elapsed > limit or not observed["machineSecureChannel"] or len(observed["staff"]) != 2:
        raise RuntimeError("the Debian join and workforce checks exceeded the profile")
    proof = observed | {"bootChanged": True, "joinAuthorizationClosed": True, "elapsedMilliseconds": elapsed, "limitMilliseconds": limit}
    (directory / "workplace-debian.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("The native Debian guest kept its scoped machine trust and verified both workplace Kerberos group grants after reboot.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
