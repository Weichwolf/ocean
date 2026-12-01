#!/usr/bin/env python3
"""Apply workload access changes with one authenticated regional Azure CLI cache."""

import argparse
import json
import sys
import time
from pathlib import Path

from arm_cli import GroupContract, load_matrix
from identity_cli import AzureCLI
from workplace_cli import commands, expect_arm_denial, provision_tenants, write_private


def open_cache(settings, fixture, cache):
    tenant = provision_tenants(settings, fixture["requests"])["workplace"]
    cache.mkdir(mode=0o700)
    cli = AzureCLI(tenant, cache)
    cli.check_version()
    cli.login_device()
    cli.check_subscription()
    public = {name: tenant[name] for name in ("ca", "arm", "graph", "provider", "authority", "tenant", "subscription")}
    write_private(cache / "scope.secret", public)
    return {"ready": True}


def mutate(cache, matrix, account, mode):
    scope = json.loads((cache / "scope.secret").read_text())
    cli = AzureCLI(scope, cache, register=False)
    contract = GroupContract(cli, load_matrix(matrix))
    dispatch = commands(contract, matrix, "WORKPLACE-10", "WORKPLACE-11", "WORKPLACE-72")

    def call(label, **bindings):
        deadline = time.monotonic() + 8
        while True:
            try:
                return dispatch(label, **bindings)
            except RuntimeError as error:
                if "code TooManyRequests" not in str(error) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.2)

    selected = {"group_id": account["groupId"], "user_id": account["userId"]}
    membership = mode in ("remove", "restore")
    if membership:
        wanted = mode == "restore"
        current = call("workforce-group-member-list", **selected)
        active = account["userId"] in {member["id"] for member in current}
    else:
        wanted = mode == "enable"
        active = call("workforce-user-show", upn_or_object_id=account["userId"])["accountEnabled"]
    started = time.time_ns()
    if active != wanted:
        if membership:
            call("workforce-group-member-add" if wanted else "workforce-group-member-remove", **selected)
        else:
            call("workplace-workforce-enabled", user_id=account["userId"], enabled=str(wanted).lower())
    committed = time.time_ns()
    if membership:
        current = call("workforce-group-member-list", **selected)
        observed = account["userId"] in {member["id"] for member in current}
    else:
        observed = call("workforce-user-show", upn_or_object_id=account["userId"])["accountEnabled"]
    if observed is not wanted:
        raise RuntimeError("the live workforce access change did not round-trip through Azure CLI")
    return {"action": mode, "desiredState": wanted, "changed": active != wanted, "startedNs": started,
            "committedNs": committed, "confirmedNs": time.time_ns()}


def inspect(cache, matrix, resource):
    scope = json.loads((cache / "scope.secret").read_text())
    cli = AzureCLI(scope, cache, register=False)
    contract = GroupContract(cli, load_matrix(matrix))
    call = commands(contract, matrix, "VM-01")
    view = call("vm-power-state", vmId=contract.origin + resource["vm"])
    values = [item["code"].removeprefix("PowerState/") for item in view["statuses"] if item["code"].startswith("PowerState/")]
    power, = values
    return {"powerState": power}


def release_server_core(cache, matrix, request):
    scope = json.loads((cache / "scope.secret").read_text())
    cli = AzureCLI(scope, cache, register=False)
    contract = GroupContract(cli, load_matrix(matrix))
    call = commands(contract, matrix, "VM-01")
    routes = load_matrix(matrix, "WORKPLACE-74")
    resource = request["resource"]
    deadline = time.monotonic() + request["limitMilliseconds"]/1000
    call("vm-delete", vmId=contract.origin + resource["vm"])
    while time.monotonic() < deadline:
        try:
            expect_arm_denial(contract, routes["workplace-cleanup-vm-get"], contract.origin + resource["vm"], "ResourceNotFound")
            expect_arm_denial(contract, routes["workplace-cleanup-disk-get"], contract.origin + resource["disk"], "ResourceNotFound")
            return {"serverCoreFixtureReleased": True}
        except RuntimeError:
            time.sleep(1)
    raise RuntimeError("the Server Core fixture did not return its compute and disk reservation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "matrix", "fixture", "cache"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--action", required=True, choices=("open", "remove", "restore", "disable", "enable", "inspect", "release-server-core"))
    options = parser.parse_args()
    if options.action == "open":
        output = open_cache(json.loads(options.settings.read_text()), json.loads(options.fixture.read_text()), options.cache)
    elif options.action == "inspect":
        output = inspect(options.cache, options.matrix, json.load(sys.stdin))
    elif options.action == "release-server-core":
        output = release_server_core(options.cache, options.matrix, json.load(sys.stdin))
    else:
        output = mutate(options.cache, options.matrix, json.load(sys.stdin), options.action)
    print(json.dumps(output))


if __name__ == "__main__":
    main()
