#!/usr/bin/env python3
"""Provision two Samba shares with distinct native workforce group SIDs."""

import argparse
import json
import sys
import time
from pathlib import Path

from arm_cli import load_matrix
from workplace_cli import commands, expect_arm_denial, provision_tenants, session


def publish(owner, neighbor, matrix, request, group):
    scope = request["scope"]
    call = commands(owner, matrix, "WORKPLACE-27")
    prefix = (f"/subscriptions/{scope['subscriptionId']}/resourceGroups/{group}/"
              "providers/Ocean.Storage/smbShares/")
    base = {"arm": owner.origin, "subscription": scope["subscriptionId"]}
    provider = call("smb-provider", **base)
    if not any(kind["resourceType"] == "smbShares" and "2026-11-01" in kind["apiVersions"]
               for kind in provider["resourceTypes"]):
        raise RuntimeError("ARM did not advertise the supported Samba share contract")
    result = []
    for account in scope["accounts"]:
        name = account["role"] + "-personal"
        identifier = prefix + name
        policy = {"location": owner.cli.config["location"], "properties": {"quotaGiB": 1, "writerSids": [account["groupSID"]]}}
        options = base | {"shareId": identifier}
        started = time.monotonic()
        call("smb-share-put", sharePolicyJson=json.dumps(policy), **options)
        call("smb-share-put", sharePolicyJson=json.dumps(policy), **options)
        while time.monotonic()-started <= request["deadline"]/1000:
            view = call("smb-share-get", **options)
            if view["properties"]["provisioningState"] == "Succeeded":
                break
            time.sleep(2)
        else:
            raise RuntimeError("the native Samba share did not publish within its declared limit")
        elapsed = round((time.monotonic()-started)*1000)
        if (elapsed > request["deadline"] or view["id"].lower() != identifier.lower() or
                view["properties"]["writerSids"] != [account["groupSID"]] or view["properties"]["quotaGiB"] != 1):
            raise RuntimeError("the published Samba share differs from the exact ARM policy")
        denial = load_matrix(matrix, "WORKPLACE-70")["workplace-foreign-smb-get"]
        expect_arm_denial(neighbor, denial, owner.origin+identifier, "SubscriptionNotFound")
        result.append({"id": identifier, "name": name, "role": account["role"], "endpoint": view["properties"]["endpoint"],
                       "publicationMilliseconds": elapsed, "publicationLimitMilliseconds": request["deadline"],
                       "foreignShareDenied": True})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "matrix", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    arguments = parser.parse_args()
    specification = json.load(sys.stdin)
    fixture = json.loads(arguments.fixture.read_text())
    tenants = provision_tenants(json.loads(arguments.settings.read_text()), fixture["requests"])
    scope = specification["scope"]
    if tenants["workplace"]["tenant"] != scope["tenantId"] or tenants["workplace"]["subscription"] != scope["subscriptionId"]:
        raise RuntimeError("the requested share policies belong to another directory")
    with session(tenants["workplace"], arguments.matrix) as owner, session(tenants["neighbor"], arguments.matrix) as neighbor:
        print(json.dumps(publish(owner, neighbor, arguments.matrix, specification, fixture["group"])))


if __name__ == "__main__":
    main()
