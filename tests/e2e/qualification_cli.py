#!/usr/bin/env python3
"""Exercise the development qualification resource contract on the CLI guest."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import time
from uuid import uuid4

from arm_cli import GroupContract, create_customers, load_matrix
from functions_cli import command
from identity_cli import AzureCLI
from insights_cli import QUERIES


CONTAINERS = ("load-1", "load-2", "load-3")
CANARY = "load-4"


@contextmanager
def session(config, matrix):
    with tempfile.TemporaryDirectory(prefix="ocean-qualification-cli-") as directory:
        cli = AzureCLI(config, directory)
        cli.login_device()
        yield cli, GroupContract(cli, load_matrix(matrix))


def deploy(call, name):
    started = round(time.time() * 1000)
    result = call("container-public-create", name=name)
    finished = round(time.time() * 1000)
    observed = call("container-show", name=name)
    if observed["id"] != result["id"] or observed["instanceView"]["state"] != "Running":
        raise RuntimeError("a provisioned container was absent from the runtime view")
    return {"id": observed["id"], "address": observed["ipAddress"]["ip"],
            "startedUnixMs": started, "finishedUnixMs": finished}


def time_reads(call, label):
    samples = []
    for _ in range(6):
        started = time.monotonic()
        view = call(label)
        state = view.get("properties", view)
        running = state.get("state") or state.get("instanceView", {}).get("state")
        if running != "Running":
            raise RuntimeError(f"{label} reported an unavailable workload under load")
        samples.append(round((time.monotonic() - started) * 1000))
    return samples


def function_resource(function):
    return (f"/subscriptions/{function['tenant']['subscription']}/resourceGroups/{function['group']}"
            f"/providers/Microsoft.Web/sites/{function['app']}")


def function_reads(matrix, fixture):
    with session(fixture["tenant"], matrix) as (cli, contract):
        rows = load_matrix(matrix, "FUNCTION-01")
        return time_reads(lambda label: command(cli, rows, contract.version, fixture, label), "function-app-show")


def check_isolation(matrix, foreign, values, function):
    with tempfile.TemporaryDirectory(prefix="ocean-qualification-foreign-") as directory, session(foreign, matrix) as (cli, contract):
        rows = load_matrix(matrix, "PROD-02")
        headers = Path(directory) / "headers.json"
        fd = os.open(headers, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as file:
            json.dump({"Authorization": "Bearer " + contract.token}, file)
        for resource, version in ((values["id"], "2024-05-01-preview"), (function_resource(function), "2025-05-01")):
            command(cli, rows, contract.version, {"origin": contract.origin, "id": resource, "version": version, "headers": str(headers)},
                    "qualification-foreign-read", expected="SubscriptionNotFound")


def observe_telemetry(matrix, call, values, function, begin, end, minimum, limit):
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="ocean-qualification-query-") as directory, session(function["tenant"], matrix) as (cli, contract):
        query = Path(directory) / "query.json"
        query.write_text(json.dumps({"query": QUERIES["summary"], "timespan": f"{begin}/{end}"}))
        rows = load_matrix(matrix, "OBS-02")
        reference = {"origin": contract.origin, "id": function_resource(function), "body": str(query)}
        while True:
            metrics = call("container-metrics-list", id=values["id"], start=begin, end=end)
            series = {item["name"]["value"]: [entry["average"] for window in item["timeseries"] for entry in window["data"]
                                             if entry.get("average") is not None] for item in metrics["value"]}
            table = command(cli, rows, contract.version, reference, "insights-query")["tables"][0]
            columns = [column["name"] for column in table["columns"]]
            summary = dict(zip(columns, table["rows"][0], strict=True))
            if (summary["Requests"] >= minimum and summary["Errors"] == 0 and
                    all(any(value > 0 for value in series.get(name, [])) for name in ("CpuUsage", "MemoryUsage"))):
                return {"requests": summary["Requests"], "errors": summary["Errors"], "functionP95Ms": summary["P95"],
                        "containerSampleCounts": {name: len(series[name]) for name in ("CpuUsage", "MemoryUsage")}}
            if time.monotonic() - started >= limit:
                raise RuntimeError(f"telemetry did not converge to {minimum} successful Function requests and container metrics: {summary}")
            time.sleep(1)


def exercise(args):
    fixture = args.fixture
    if args.phase == "stage":
        tenant, foreign = create_customers(json.loads(args.settings.read_text()))
        record = {"tenant": tenant, "foreign": foreign, "group": "qualification-" + uuid4().hex[:10], "image": args.image}
        fd = os.open(fixture, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as destination:
            json.dump(record, destination)
    elif fixture.exists():
        record = json.loads(fixture.read_text())
    elif args.phase == "cleanup":
        return {"removed": True}
    else:
        raise RuntimeError("qualification fixture is unavailable")

    matrix = args.matrix
    with session(record["tenant"], matrix) as (cli, contract):
        group = record["group"]
        tenant = record["tenant"]
        values = {"origin": contract.origin, "group": group, "name": CONTAINERS[0], "image": record["image"],
                  "subscription": tenant["subscription"], "location": tenant["location"], "port": 80,
                  "id": f"/subscriptions/{tenant['subscription']}/resourceGroups/{group}/providers/Microsoft.ContainerInstance/containerGroups/{CONTAINERS[0]}"}
        rows = load_matrix(matrix, "CONTAINER-01") | load_matrix(matrix, "OBS-03") | load_matrix(matrix, "OBS-02")

        def call(label, *, expected=None, **overrides):
            return command(cli, rows, contract.version, values | overrides, label, expected=expected)

        if args.phase == "stage":
            contract.command("group-create", group)
            return {"staged": True}
        if args.phase == "create":
            with ThreadPoolExecutor(max_workers=3) as pool:
                workloads = list(pool.map(lambda name: deploy(call, name), CONTAINERS))
            return {"containers": workloads, "tenant": tenant["tenant"], "subscription": tenant["subscription"],
                    "azureCLI": contract.version["azure-cli"], "id": values["id"]}
        if args.phase == "cleanup":
            for name in (*CONTAINERS, CANARY):
                call("container-delete", name=name)
            usage = call("regional-usage-show")["value"]
            if any(row["currentValue"] != 0 for row in usage):
                raise RuntimeError("stopping and removing the fixture left reserved capacity")
            contract.command("group-delete", group)
            fixture.unlink()
            return {"removed": True, "quotaReleased": True}

        function = json.loads(args.function.read_text())
        if args.phase == "telemetry":
            return observe_telemetry(matrix, call, values, function, args.begin, args.end, args.minimum, args.limit)
        if args.phase == "isolation":
            check_isolation(matrix, record["foreign"], values, function)
            return {"foreignReadsDenied": True, "azureCLI": contract.version["azure-cli"]}

        with ThreadPoolExecutor(max_workers=3) as pool:
            other = pool.submit(function_reads, matrix, function)
            isolation = pool.submit(check_isolation, matrix, record["foreign"], values, function)
            canary = deploy(call, CANARY)
            used = {row["name"]["value"]: (row["currentValue"], row["limit"]) for row in call("regional-usage-show")["value"]}
            if used["ContainerGroups"][0] != 4 or used["ReservedCPUMillis"] != (1000, 1000) or used["ReservedMemoryMiB"] != (256, 416):
                raise RuntimeError(f"the live reservation did not reach the declared quota: {used}")
            call("container-public-create", name="over-quota", expected="QuotaExceeded")
            samples = time_reads(call, "container-show")
            isolation.result()
            reads = {"container": samples, "function": other.result()}
            return {"canary": canary, "azureCLI": contract.version["azure-cli"], "reserved": used, "quotaDenied": True,
                    "foreignReadsDenied": True, "armReadMs": reads, "verifiedUnixMs": round(time.time() * 1000)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("settings", "matrix", "fixture", "function"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--image")
    parser.add_argument("--phase", required=True, choices=("stage", "create", "during", "isolation", "telemetry", "cleanup"))
    parser.add_argument("--begin")
    parser.add_argument("--end")
    parser.add_argument("--minimum", type=int)
    parser.add_argument("--limit", type=int, default=60)
    print(json.dumps(exercise(parser.parse_args())))


if __name__ == "__main__":
    main()
