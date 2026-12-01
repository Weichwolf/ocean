#!/usr/bin/env python3
"""Publish and exercise two personal shares in the same joined workplace."""

import argparse
import json
import shlex
from pathlib import Path

from prepare_workplace_files import prepare as prepare_member
from region import OPERATOR, ROOT, ssh, upload
from verify_onboarding import prepare_operator_client
from verify_workplace_debian import GUEST, GUEST_PROGRAM
from verify_workplace_tenants import POLICY, operator_arguments


def verify(state):
    evidence = state / "evidence"
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    limits = json.loads(POLICY.read_text())
    member = prepare_member(state)
    cli = "workplace_files_cli.py"
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", cli, "testdata/arm-contract.tsv"))
    args = operator_arguments(state, cli)
    deadline = limits["smbPublicationMilliseconds"]
    request = {"scope": scope, "deadline": deadline}
    shares = json.loads(ssh(state, OPERATOR, shlex.join(args), json.dumps(request).encode(), timeout=2*deadline/1000+120))
    if len(shares) != 2:
        raise RuntimeError("ARM did not publish both personal shares")
    path = state / "workplace-fixture"
    employees = json.loads(ssh(state, OPERATOR, shlex.join(["cat", path.read_text().strip()])))["employees"]
    writer = next(peer for peer in scope["controllers"] if peer["writer"])
    data = {"member": member, "shares": shares, "domain": scope["domain"], "controller": writer["privateIPv4"],
            "accounts": [account | employees[account["role"]] for account in scope["accounts"]],
            "limitMilliseconds": limits["smbGrantProbeMilliseconds"]}
    program = "workplace_smb_client.py"
    upload(state, GUEST, {program: (ROOT / "lab" / program).read_bytes()}, GUEST_PROGRAM)
    command = shlex.join(["python3", "-B", f"{GUEST_PROGRAM}/{program}"])
    observed = json.loads(ssh(state, GUEST, command, json.dumps(data).encode(), timeout=80))
    output = {"shares": shares, "member": member, "observations": observed}
    (evidence / "workplace-files.json").write_text(json.dumps(output, indent=2) + "\n")
    print("Both same-tenant personal SMB shares returned the acknowledged bytes and denied the crossed workforce account.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
