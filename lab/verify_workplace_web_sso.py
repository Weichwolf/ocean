#!/usr/bin/env python3
"""Publish two workplace applications and verify each native browser grant."""

import argparse
import json
import shlex
from pathlib import Path

from keycloak import REPLICAS
from prepare_workplace_sso import prepare as prepare_sso
from region import OPERATOR, ROOT, leaf, resolver_unit, ssh, upload
from verify_onboarding import prepare_operator_client
from verify_workplace_debian import GUEST, GUEST_PROGRAM
from verify_workplace_tenants import POLICY, operator_arguments


CALLBACK = "https://127.0.0.1:18869"


def verify(state):
    evidence = state / "evidence"
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    accounts = scope["accounts"]
    groups = {account["role"]: account["groupId"] for account in accounts}
    limits = json.loads(POLICY.read_text())
    authority, bundle = prepare_sso(state)
    apps = [{"name": "Workplace Staff Portal", "callback": CALLBACK + "/staff/callback", "groups": sorted(groups.values())},
            {"name": "Workplace Finance Ledger", "callback": CALLBACK + "/finance/callback", "groups": [groups["finance"]]}]
    cli = "workplace_apps_cli.py"
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", cli, "testdata/arm-contract.tsv"))
    args = operator_arguments(state, cli)
    payload = json.dumps({"scope": scope, "apps": apps}).encode()
    published = json.loads(ssh(state, OPERATOR, shlex.join(args), payload, timeout=160))
    approval = limits["webApplicationPublishMilliseconds"]
    if published["elapsedMilliseconds"] > approval or len(published["apps"]) != 2:
        raise RuntimeError("both CLI application policies did not publish within the declared limit")
    certificate = leaf(state / "region-pki", "workplace-callback-rsa", authority, "serverAuth", "IP:127.0.0.1", "rsa:2048")
    browser = "web_mfa_browser.mjs"
    program = "workplace_web_client.py"
    upload(state, GUEST, certificate | {
        "pki/lab-ca.pem": bundle,
        "pki/browser-ca.pem": authority[0].read_bytes(),
        "ocean-workplace-region-dns.service": resolver_unit(),
        browser: (ROOT / "tests/e2e" / browser).read_bytes(),
        program: (ROOT / "lab" / program).read_bytes(),
    }, GUEST_PROGRAM)
    unit = "ocean-workplace-region-dns.service"
    ssh(state, GUEST, f"sudo install -m 0644 {GUEST_PROGRAM}/{unit} /etc/systemd/system/{unit} && "
        f"sudo systemctl daemon-reload && sudo systemctl enable --now {unit}")
    fixture = (state / "workplace-fixture").read_text().strip()
    employees = json.loads(ssh(state, OPERATOR, shlex.join(["cat", fixture])))["employees"]
    input_data = {"apps": published["apps"], "tenantId": scope["tenantId"], "directoryId": scope["directoryId"],
                  "accounts": [account | employees[account["role"]] for account in accounts],
                  "admin": f"https://{next(iter(REPLICAS.values()))}:8444",
                  "bootstrapPassword": (state / "identity-pki/bootstrap.secret").read_text().strip(),
                  "ca": f"{GUEST_PROGRAM}/pki/lab-ca.pem", "browserCA": f"{GUEST_PROGRAM}/pki/browser-ca.pem",
                  "browser": f"{GUEST_PROGRAM}/{browser}",
                  "callbackKey": f"{GUEST_PROGRAM}/pki/workplace-callback-rsa.key",
                  "callbackCertificate": f"{GUEST_PROGRAM}/pki/workplace-callback-rsa.pem",
                  "activeSession": f"/tmp/ocean-workplace-web-{scope['tenantId']}.secret",
                  "browserLimitMilliseconds": limits["webBrowserLoginMilliseconds"],
                  "kerberosLimitMilliseconds": limits["webKerberosLoginMilliseconds"]}
    command = shlex.join(["python3", "-B", f"{GUEST_PROGRAM}/{program}"])
    observations = json.loads(ssh(state, GUEST, command, json.dumps(input_data).encode(), timeout=205))
    proof = published | {"publishLimitMilliseconds": approval, "browsers": observations}
    (evidence / "workplace-web-sso.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("Chromium verified MFA, both audiences and the Finance denial. Firefox verified native workplace Kerberos SSO.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
