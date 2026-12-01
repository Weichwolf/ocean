#!/usr/bin/env python3
"""Release the workplace VM and personal share resources through their ARM contracts."""

import argparse
import json
import sys
import time
from pathlib import Path

from arm_cli import load_matrix
from workplace_cli import commands, expect_arm_denial, provision_tenants, session


def exercise(owner, matrix, fixture):
    dispatch = commands(owner, matrix, "VM-01", "WORKPLACE-27", "WORKPLACE-33")
    status = load_matrix(matrix, "WORKPLACE-74")
    arm = owner.origin
    guests = fixture["guests"]
    shares = fixture["shares"]
    started = time.monotonic()
    deadline = started + fixture["limit"]/1000

    def remove(label, **bindings):
        dispatch(label, **bindings)

    def absent(route, resource):
        while time.monotonic() < deadline:
            try:
                expect_arm_denial(owner, status[route], arm + resource, "ResourceNotFound")
                return
            except RuntimeError:
                time.sleep(1)
        raise RuntimeError("a removed workplace asset remained in the regional inventory")

    for vm in guests:
        if vm.get("desktop"):
            remove("desktop-assignment-delete", arm=arm, desktopId=vm["desktop"])
            absent("workplace-cleanup-personal-get", vm["desktop"])
        remove("vm-delete", vmId=arm+vm["vm"])
    for share in shares:
        remove("smb-share-delete", arm=arm, shareId=share["id"])
    for vm in guests:
        absent("workplace-cleanup-vm-get", vm["vm"])
        absent("workplace-cleanup-disk-get", vm["disk"])
        remove("vm-private-nic-delete", nicId=arm+vm["nic"])
        absent("workplace-cleanup-nic-get", vm["nic"])
    for image in sorted({vm["image"] for vm in guests}):
        remove("vm-image-delete", imageId=arm+image)
        absent("workplace-cleanup-image-get", image)
    for share in shares:
        absent("workplace-cleanup-personal-get", share["id"])
    elapsed = round((time.monotonic()-started)*1000)
    if elapsed > fixture["limit"]:
        raise RuntimeError("workplace resource cleanup exceeded its declared limit")
    return {"guestsReleased": len(guests), "personalSharesReleased": len(shares), "privateNICsReleased": len(guests),
            "elapsedMilliseconds": elapsed, "limitMilliseconds": fixture["limit"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "matrix", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    arguments = parser.parse_args()
    data = json.load(sys.stdin)
    original = json.loads(arguments.fixture.read_text())
    settings = json.loads(arguments.settings.read_text())
    tenants = provision_tenants(settings, original["requests"])
    with session(tenants["workplace"], arguments.matrix) as owner:
        print(json.dumps(exercise(owner, arguments.matrix, data)))


if __name__ == "__main__":
    main()
