#!/usr/bin/env python3
"""Register and publish workplace OIDC applications using the matrix commands."""

import argparse
import json
import sys
import time
from pathlib import Path

from arm_cli import load_matrix
from workplace_cli import commands, expect_arm_denial, provision_tenants, session


def configure(owner, neighbor, matrix, scope, requests):
    call = commands(owner, matrix, "WORKPLACE-17", "WORKPLACE-20", "WORKPLACE-69")
    published = []
    for app in requests:
        options = {"name": app["name"], "callback": app["callback"]}
        matches = call("workplace-web-app-find", filter=f"displayName eq '{app['name']}'")
        if len(matches) > 1:
            raise RuntimeError("more than one directory registration matched the application name")
        registered = matches[0] if matches else call("web-app-register", **options)
        view = call("web-app-show", appId=registered["id"])
        if view["web"]["redirectUris"] != [app["callback"]] or view["appId"] != registered["appId"]:
            raise RuntimeError("the OIDC client's registered return address differs")
        binding = {"arm": owner.origin, "tenant": scope["tenantId"], "applicationObjectId": registered["id"],
                   "groupPolicyJson": json.dumps({"groupIds": app["groups"]})}
        first = call("web-policy-put", **binding)
        again = call("web-policy-put", **binding)
        confirmed = call("web-policy-get", **binding)
        if (first != again or confirmed != first or first["appId"] != registered["appId"] or
                first["properties"]["directoryId"] != scope["directoryId"] or
                first["properties"]["groupIds"] != sorted(app["groups"]) or
                first["properties"]["provisioningState"] != "Succeeded"):
            raise RuntimeError("the signed-in tenant did not publish the requested durable OIDC policy")
        deny = load_matrix(matrix, "WORKPLACE-69")["workplace-foreign-web-get"]
        expect_arm_denial(neighbor, deny, owner.origin+first["id"], "AuthorizationFailed")
        published.append(app | {"objectId": registered["id"], "clientId": registered["appId"],
                                "issuer": first["properties"]["issuer"], "foreignPolicyDenied": True})
    return published


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "matrix", "fixture"):
        parser.add_argument("--" + name, type=Path, required=True)
    arguments = parser.parse_args()
    request = json.load(sys.stdin)
    fixture = json.loads(arguments.fixture.read_text())
    scope = request["scope"]
    tenants = provision_tenants(json.loads(arguments.settings.read_text()), fixture["requests"])
    if tenants["workplace"]["tenant"] != scope["tenantId"]:
        raise RuntimeError("the web directory belongs to a different workplace")
    started = time.monotonic()
    with session(tenants["workplace"], arguments.matrix) as owner, session(tenants["neighbor"], arguments.matrix) as neighbor:
        apps = configure(owner, neighbor, arguments.matrix, scope, request["apps"])
    print(json.dumps({"apps": apps, "elapsedMilliseconds": round((time.monotonic()-started)*1000)}))


if __name__ == "__main__":
    main()
