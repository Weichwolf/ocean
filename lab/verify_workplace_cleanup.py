#!/usr/bin/env python3
"""Release the workplace assets and verify that regional writer mappings are gone."""

import argparse
import json
import shlex
from pathlib import Path

from prepare_storage_provider import WORKERS
from region import OPERATOR, eventually, ssh
from verify_onboarding import prepare_operator_client
from verify_workplace_debian import GUEST
from verify_workplace_tenants import POLICY, operator_arguments
from workplace_report import report


def verify(state):
    evidence = state / "evidence"
    guests = json.loads((evidence / "workplace-desktop-placement.json").read_text())["desktops"]
    guests.append(json.loads((evidence / "workplace-windows-core.json").read_text()))
    shares = json.loads((evidence / "workplace-files.json").read_text())["shares"]
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    limit = json.loads(POLICY.read_text())["cleanupMilliseconds"]
    program = "workplace_cleanup_cli.py"
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", program, "testdata/arm-contract.tsv"))
    args = operator_arguments(state, program)
    data = json.dumps({"guests": guests, "shares": shares, "limit": limit}).encode()
    result = json.loads(ssh(state, OPERATOR, shlex.join(args), data, timeout=limit/1000+95))
    disks = {"vm-"+guest["vmUUID"] for guest in guests}

    def released():
        for worker in WORKERS:
            rows = json.loads(ssh(state, worker, "sudo rbd device list --format json", timeout=8))
            if any(row["name"] in disks for row in rows):
                raise RuntimeError("an enrolled worker retained a released writable VM disk")
            vault = ssh(state, worker, "findmnt -n -o TARGET --list", timeout=8).decode().splitlines()
            if any(path.startswith("/srv/ocean-smb/volumes/vol-") for path in vault):
                raise RuntimeError("the file service retained an unpublished personal share mount")

    eventually(released, 25)
    cookie = f"/tmp/ocean-workplace-web-{scope['tenantId']}"
    ssh(state, GUEST, shlex.join(["rm", "-f", "--", cookie+".secret", cookie+".support.secret"]))
    ssh(state, GUEST, "if sudo systemctl is-active --quiet ocean-workplace-desktop-relay.service; "
        "then sudo systemctl stop ocean-workplace-desktop-relay.service; fi")
    proof = result | {"noWritableVMMaps": True, "noMountedShares": True, "browserFixturesCleared": True}
    (evidence / "workplace-cleanup.json").write_text(json.dumps(proof, indent=2) + "\n")
    report(state, capture_versions=True)
    print("Azure CLI removed the workplace compute and file assets. Both workers released their writer mappings.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
