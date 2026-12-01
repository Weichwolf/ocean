#!/usr/bin/env python3
"""Run the geo replica set management contract with the pinned Azure CLI."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time

from identity_cli import AzureCLI
from arm_cli import command_args, load_matrix


def deny(cli, arguments, code):
    result = subprocess.run(["az", *arguments], env=cli.env,
                            capture_output=True, text=True, timeout=32, check=False)
    if result.returncode == 0 or code not in result.stderr:
        raise RuntimeError(f"expected ARM rejection {code}")


def verify(settings, name, phase, autoscale=False):
    base = settings["arm"] + f"/subscriptions/{settings['subscription']}/resourceGroups/ocean-geo-arm-lab"
    resource = base + f"/providers/Ocean.Compute/geoReplicaSets/{name}"
    targets = [{"farm": farm, "grant": "geo-web", "replicas": 1, "standby": 0} for farm in ("farm-3", "farm-4")]
    spec = {"location": "farm-1", "properties": {"targets": targets}}
    if autoscale:
        for target in targets:
            target.update(grant="geo-auto", standby=2, failoverReserve=1)
        spec["properties"]["cpu"] = {"scaleOutAbove": 40, "scaleInBelow": 15, "windowSeconds": 10, "cooldownSeconds": 12}
    body = json.dumps(spec)
    with tempfile.TemporaryDirectory(prefix="ocean-geo-az-") as cache:
        cli = AzureCLI(settings, cache)
        cli.check_version()
        cli.login_service_principal(settings["app"], settings["secret"])
        version = json.loads(cli.run("version", "-o", "json"))
        matrix = load_matrix(Path(__file__).with_name("arm-contract.tsv"), "PROFILE-06" if autoscale else "FED-07")

        def arguments(command, content=body):
            return command_args(matrix[command], version, resource=resource, group=base, body=content)

        if phase in ("apply", "replay"):
            if phase == "replay":
                cli.run(*arguments("geo-set-put"))
                return json.loads(cli.run(*arguments("geo-set-get")))["properties"]
            cli.run(*arguments("geo-group-put", '{"location":"farm-1"}'))
            invalid = {**spec, "properties": {**spec["properties"], "targets": [targets[0], {**targets[1], "farm": "unapproved"}]}}
            deny(cli, arguments("geo-set-put", json.dumps(invalid)), "UnapprovedTargetFarm")
            for _ in range(2):
                cli.run(*arguments("geo-set-put"))
        if phase == "hold":
            deny(cli, arguments("geo-group-delete"), "ResourceGroupInUse")
            cli.run(*arguments("geo-set-delete"))
        if phase == "read":
            return json.loads(cli.run(*arguments("geo-set-get")))["properties"]
        if phase == "retire":
            cli.run(*arguments("geo-set-delete"))
        if phase in ("absent", "retire"):
            error = None
            until = time.monotonic() + 70
            while time.monotonic() < until:
                try:
                    deny(cli, arguments("geo-set-get"), "ResourceNotFound")
                except RuntimeError as rejected:
                    error = rejected
                    time.sleep(0.6)
                else:
                    return {"absent": True}
            raise RuntimeError("the geo replica set did not finish retirement") from error
        expected = "WaitingForPeer" if phase == "hold" else "Succeeded"
        until = time.monotonic() + 100
        view = {}
        while time.monotonic() < until:
            try:
                view = json.loads(cli.run(*arguments("geo-set-get")))["properties"]
            except RuntimeError:
                # The resource write is replay-safe and the read can straddle a
                # home-quorum leader change. Require the exact final state.
                time.sleep(0.6)
                continue
            if view["provisioningState"] == expected:
                return view
            time.sleep(0.6)
        raise RuntimeError(f"the geo replica set did not reach {expected}: {view}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--phase", required=True, choices=("apply", "hold", "absent", "retire", "read", "replay"))
    parser.add_argument("--autoscale", action="store_true")
    args = parser.parse_args()
    result = verify(json.loads(args.settings.read_text()), args.name, args.phase, args.autoscale)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
