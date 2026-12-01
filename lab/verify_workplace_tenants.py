#!/usr/bin/env python3
"""Verify the workplace tenant bootstrap against the prepared native region."""

import argparse
import json
import shlex
from pathlib import Path
from uuid import uuid4

from region import OPERATOR, ROOT, ssh
from verify_identity import CLIENT
from verify_onboarding import prepare_operator_client


POLICY = ROOT / "tests/e2e/testdata/workplace-profile.json"


def operator_arguments(state, program):
    fixture = (state / "workplace-fixture").read_text().strip()
    return ["python3", "-B", f"{CLIENT}/{program}", "--settings", f"{CLIENT}/operator.secret",
            "--matrix", f"{CLIENT}/arm-contract.tsv", "--fixture", fixture]


def client_join(state, machine, handoff, phase):
    options = ["--machine", machine, "--handoff", handoff, "--phase", phase]
    args = operator_arguments(state, "workplace_cli.py") + options
    return json.loads(ssh(state, OPERATOR, shlex.join(args), timeout=120))


def verify(state, directory=False):
    limits = json.loads(POLICY.read_text())
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", "testdata/arm-contract.tsv"))
    fixture = f"/tmp/ocean-workplace-{uuid4().hex[:12]}.secret"
    if directory:
        reference = state / "workplace-fixture"
        if reference.exists():
            fixture = reference.read_text().strip()
        else:
            reference.write_text(fixture + "\n")
    args = ["python3", "-B", f"{CLIENT}/workplace_cli.py", "--settings", f"{CLIENT}/operator.secret",
            "--matrix", f"{CLIENT}/arm-contract.tsv", "--fixture", fixture,
            "--directory-deadline", str(limits["directoryReadyMilliseconds"]), "--phase"]

    def phase(name):
        return json.loads(ssh(state, OPERATOR, shlex.join(args + [name]), timeout=360 if directory else 150))

    evidence = state / "evidence"
    evidence.mkdir(mode=0o700, exist_ok=True)
    if directory:
        proof = phase("directory")
        (evidence / "workplace-directory.json").write_text(json.dumps(proof, indent=2) + "\n")
        print("Both tenant directory controllers became available and Graph resolved two separate Samba users and group SIDs.")
        return

    try:
        proof = phase("prepare")
        if proof["tenantCount"] != 2 or proof["tenantProvisionMilliseconds"] > limits["tenantBootstrapMilliseconds"]:
            raise RuntimeError("workplace tenant bootstrap exceeded its profile")
    except Exception as failure:
        try:
            phase("cleanup")
        except Exception as cleanup:
            failure.add_note(f"cleanup of the workplace fixture failed: {cleanup}")
        raise
    cleanup = phase("cleanup")
    if not cleanup["removed"]:
        raise RuntimeError("the workplace bootstrap groups were not removed")
    (evidence / "workplace-tenants.json").write_text(json.dumps(proof | {
        "limitMilliseconds": limits["tenantBootstrapMilliseconds"], "cleanup": cleanup,
    }, indent=2) + "\n")
    print("Two isolated subscriptions, idempotent onboarding, and resource group cleanup were verified with Azure CLI.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--directory", action="store_true")
    args = parser.parse_args()
    verify(args.state.resolve(strict=True), args.directory)


if __name__ == "__main__":
    main()
