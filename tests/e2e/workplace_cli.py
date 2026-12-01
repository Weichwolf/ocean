#!/usr/bin/env python3
"""Bootstrap the disposable tenant pair for the workplace acceptance profile."""

import argparse
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from arm_cli import GroupContract, command_args, load_matrix, verify_group
from identity_cli import AzureCLI
from onboarding_cli import fixture, put


def write_private(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        json.dump(value, stream)


def tenant_requests(path):
    if not path.exists():
        write_private(path, {"group": "workplace-" + uuid4().hex[:10],
                             "requests": {role: fixture() for role in ("workplace", "neighbor")},
                             "employees": {role: {"password": "Oc9-" + secrets.token_urlsafe(24)}
                                           for role in ("finance", "support")}})
    return json.loads(path.read_text())


@contextmanager
def session(config, matrix):
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-member-") as cache:
        cli = AzureCLI(config, cache)
        cli.check_version()
        cli.login_device()
        cli.check_subscription()
        yield GroupContract(cli, load_matrix(matrix))


def provision_tenants(settings, requests):
    public = {name: settings[name] for name in ("ca", "arm", "graph", "provider", "authority")}
    tenants = {}
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-operator-") as cache:
        operator = AzureCLI(settings, cache)
        operator.check_version()
        operator.login_service_principal(settings["app"], settings["secret"])
        body = Path(cache) / "request.json"
        for role, (tenant, data) in requests.items():
            allocation = put(operator, tenant, data, body)
            replay = put(operator, tenant, data, body)
            if any(allocation[field] != replay[field] for field in ("tenantId", "subscriptionId", "administratorId")):
                raise RuntimeError("a replay allocated a different workplace tenant")
            if allocation["tenantId"] != tenant:
                raise RuntimeError("onboarding returned a different tenant")
            tenants[role] = dict(public, tenant=tenant, subscription=allocation["subscriptionId"], location="farm-1",
                                 administrator=allocation["administratorId"], user=data["administratorUserPrincipalName"],
                                 password=data["administratorPassword"])
    if len({tenant["subscription"] for tenant in tenants.values()}) != 2:
        raise RuntimeError("the workplace and adjacent tenant share a subscription")
    return tenants


def expect_arm_denial(contract, row, resource, expected):
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-foreign-") as path:
        headers = Path(path) / "headers.secret"
        write_private(headers, {"Authorization": "Bearer " + contract.token})
        args = command_args(row, contract.version, resource=resource, headers=headers)
        result = subprocess.run(["az", *args], env=contract.cli.env, capture_output=True, text=True, timeout=32)
    codes = set(re.findall(r'(?m)(?:^Code:\s*|^ERROR:\s*\(|"code"\s*:\s*")([A-Za-z][A-Za-z0-9]+)', result.stderr))
    if result.returncode == 0 or expected not in codes:
        diagnostic = ", ".join(sorted(codes)) or f"CLI exit {result.returncode}"
        raise RuntimeError(f"the foreign resource read reported {diagnostic}. Expected {expected}.")


def commands(contract, matrix, *cases):
    rows = {}
    for case in cases:
        rows.update(load_matrix(matrix, case))

    def call(label, **bindings):
        output = contract.cli.run(*command_args(rows[label], contract.version, **bindings))
        return json.loads(output) if output else None

    return call


def configure_office(contract, state, matrix, deadline):
    tenant = contract.cli.config
    call = commands(contract, matrix, "NETWORK-01", "WORKPLACE-05", "WORKPLACE-10", "WORKPLACE-11")
    network = {"group": state["group"], "vnet": "office", "location": tenant["location"], "subnet": "staff",
               "vnet_prefix": "10.84.56.0/24", "subnet_prefix": "10.84.56.0/26"}
    call("vnet-create", **network)
    subnet = call("subnet-show", **network)
    name = "ad." + state["group"] + ".ocean.test"
    spec = {"dnsName": name, "netbiosName": "W" + state["group"][-10:].upper(), "subnetId": subnet["id"]}
    parameters = {"arm": contract.origin, "tenant": tenant["tenant"]}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-domain-") as directory:
        body = Path(directory) / "directory.json"
        write_private(body, spec)
        original = call("managed-directory-request", **parameters, directory_request_json=body)
        retry = call("managed-directory-request", **parameters, directory_request_json=body)
        if not original["directoryId"] or retry["directoryId"] != original["directoryId"]:
            raise RuntimeError("a repeated directory request allocated additional controllers")
    while time.monotonic()-started <= deadline/1000:
        view = call("managed-directory-status", **parameters)
        if view["availability"] == "Available" and view["provisioningState"] == "Succeeded":
            break
        time.sleep(2)
    else:
        raise RuntimeError("both managed directory controllers did not become available")
    controllers = view["controllers"]
    if (view["directoryId"] != original["directoryId"] or view["properties"]["dnsName"] != name or len(controllers) != 2 or
            len({controller["privateIPv4"] for controller in controllers}) != 2 or
            sum(controller["writer"] for controller in controllers) != 1 or not all(c["ready"] for c in controllers)):
        raise RuntimeError("directory inventory differs from the original redundant placement")
    elapsed = round((time.monotonic()-started)*1000)
    if elapsed > deadline:
        raise RuntimeError("directory readiness exceeded its deadline")
    accounts = []
    for role, employee in state["employees"].items():
        upn = f"{role}@{name}"
        user_parameters = {"workforce_upn": upn, "display_name": f"Workplace {role.title()}", "alias": role,
                           "password": employee["password"]}
        prior = call("workforce-user-filter-upn", **user_parameters)
        user = prior[0] if len(prior) == 1 else call("workforce-user-create", **user_parameters)
        shown = call("workforce-user-show", upn_or_object_id=user["id"])
        if shown["userPrincipalName"] != upn or not shown["accountEnabled"]:
            raise RuntimeError("the workforce user did not resolve to its active Samba identity")
        title = "Workplace " + role.title() + " Staff"
        group_parameters = {"display_name": title, "alias": role+"-staff", "description": "Workplace acceptance access"}
        prior = call("workforce-group-list", display_prefix=title)
        group = prior[0] if len(prior) == 1 else call("workforce-group-create", **group_parameters)
        arguments = {"group_id": group["id"], "user_id": user["id"]}
        membership = call("workforce-group-member-list", **arguments)
        if not membership:
            call("workforce-group-member-add", **arguments)
            membership = call("workforce-group-member-list", **arguments)
        if [member["id"] for member in membership] != [user["id"]]:
            raise RuntimeError("a workplace group exposes an unexpected directory member")
        identity = call("workforce-group-show", **arguments)
        accounts.append({"role": role, "userId": user["id"], "groupId": group["id"], "userPrincipalName": upn,
                         "groupSID": identity["onPremisesSecurityIdentifier"]})
    if len({account["groupSID"] for account in accounts if account["groupSID"]}) != 2:
        raise RuntimeError("the workplace groups did not resolve to separate Samba security identifiers")
    return {"domain": name, "netbiosName": view["properties"]["netbiosName"],
            "directoryId": view["directoryId"], "tenantId": tenant["tenant"],
            "subscriptionId": tenant["subscription"], "subnetId": subnet["id"], "subnetPrefix": network["subnet_prefix"],
            "controllers": controllers,
            "initialProvision": original["provisioningState"] == "Creating", "directoryReadyMilliseconds": elapsed,
            "directoryReadyLimitMilliseconds": deadline, "accounts": accounts}


def join_authorization(contract, matrix, handoff, machine, close):
    if close and not handoff.exists():
        return {"closed": True}
    if not handoff.exists():
        if not re.fullmatch(r"[A-Z](?:[A-Z0-9-]{0,13}[A-Z0-9])?", machine):
            raise RuntimeError("use an uppercase disposable NetBIOS machine name")
        write_private(handoff, {"authorization": str(uuid4()), "machineName": machine,
                                "password": "Oc9-" + secrets.token_urlsafe(32), "expiresAt": int(time.time()) + 300})
    request = json.loads(handoff.read_text())
    call = commands(contract, matrix, "WORKPLACE-09")
    bindings = {"arm": contract.origin, "tenant": contract.cli.config["tenant"], "authorization": request["authorization"]}
    if close:
        call("directory-join-close", **bindings)
        target = "Closed"
    else:
        if request["machineName"] != machine:
            raise RuntimeError("the join authorization targets a different machine")
        target = "Ready"
        with tempfile.TemporaryDirectory(prefix="ocean-workplace-join-") as directory:
            body = Path(directory) / "join.json"
            write_private(body, {name: request[name] for name in ("machineName", "password", "expiresAt")})
            call("directory-join-request", **bindings, join_authorization_json=body)
    stop = time.monotonic() + 30
    while time.monotonic() < stop:
        view = call("directory-join-status", **bindings)
        if view["requestId"] != request["authorization"] or view["machineName"] != request["machineName"]:
            raise RuntimeError("the directory join status describes a different machine authorization")
        if view["state"] == target:
            if close:
                handoff.unlink()
                return {"closed": True}
            if not view.get("userPrincipalName"):
                raise RuntimeError("the directory join authorization has no logon principal")
            return {"authorization": view["requestId"], "userPrincipalName": view["userPrincipalName"], "machineName": view["machineName"]}
        time.sleep(1)
    raise RuntimeError(f"the directory join authorization did not reach {target}")


def exercise(settings, matrix, path, phase, directory_deadline=0, handoff=None, machine=""):
    if phase == "cleanup" and not path.exists():
        return {"removed": True}
    started = time.monotonic()
    if phase in ("join", "close-join") and not path.exists():
        raise RuntimeError("prepare the workplace domain before authorizing client joins")
    state = tenant_requests(path)
    tenants = provision_tenants(settings, state["requests"])
    group = state["group"]
    if phase in ("join", "close-join"):
        with session(tenants["workplace"], matrix) as owner:
            return join_authorization(owner, matrix, handoff, machine, phase == "close-join")
    with session(tenants["workplace"], matrix) as owner, session(tenants["neighbor"], matrix) as neighbor:
        if phase == "cleanup":
            for contract in (owner, neighbor):
                contract.command("group-delete", group)
                if contract.command("group-exists", group) is not False:
                    raise RuntimeError("workplace resource group cleanup did not complete")
            path.unlink()
            return {"removed": True}
        cross_read = load_matrix(matrix, "WORKPLACE-64")["workplace-foreign-group-get"]
        for role, contract in (("workplace", owner), ("neighbor", neighbor)):
            address = contract.collection + "/" + group
            verify_group(contract.command("group-create", group, role), address, group, role)
            verify_group(contract.command("group-show", group), address, group, role)
            if contract.cli.resource_subject() != tenants[role]["administrator"]:
                raise RuntimeError("a fresh session did not resolve to its tenant administrator")
        expect_arm_denial(owner, cross_read, neighbor.collection + "/" + group, "SubscriptionNotFound")
        expect_arm_denial(neighbor, cross_read, owner.collection + "/" + group, "SubscriptionNotFound")
        result = {"azureCLI": owner.version["azure-cli"], "tenantCount": len(tenants), "replayRetainedIdentity": True,
                  "foreignGroupsDenied": True, "tenantProvisionMilliseconds": round((time.monotonic()-started)*1000)}
        if phase == "directory":
            result["directory"] = configure_office(owner, state, matrix, directory_deadline)
            cross_read = load_matrix(matrix, "WORKPLACE-65")["workplace-foreign-directory-get"]
            resource = f"{owner.origin}/ocean/tenants/{tenants['workplace']['tenant']}/directory"
            expect_arm_denial(neighbor, cross_read, resource, "AuthorizationFailed")
            result["directory"]["foreignDirectoryDenied"] = True
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "matrix", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--phase", choices=("prepare", "directory", "cleanup", "join", "close-join"), required=True)
    parser.add_argument("--directory-deadline", type=int, default=0)
    parser.add_argument("--handoff", type=Path)
    parser.add_argument("--machine", default="")
    args = parser.parse_args()
    if args.phase in ("join", "close-join") and args.handoff is None:
        parser.error("client joins require an operator-only handoff file")
    print(json.dumps(exercise(json.loads(args.settings.read_text()), args.matrix, args.fixture, args.phase,
                              args.directory_deadline, args.handoff, args.machine)))


if __name__ == "__main__":
    main()
