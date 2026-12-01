#!/usr/bin/env python3
"""Measure HTTP workload traffic from an isolated observer network."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import subprocess
import sys
import time


def probe(args, marker, scheduled):
    started = time.monotonic()
    result = subprocess.run(["curl", "--noproxy", "*", "--silent", "--show-error", "--max-time", "4",
                             "--max-filesize", "65536", "-w", "\n%{http_code}", *args], capture_output=True, timeout=5)
    body, _, code = result.stdout.rpartition(b"\n")
    return {"milliseconds": round((time.monotonic() - max(started, scheduled))*1000, 2),
            "dispatchDelayMilliseconds": round(max(0, started - scheduled)*1000, 2),
            "success": result.returncode == 0 and code == b"200" and marker.encode() in body}


def exercise(config):
    arguments, marker = config["curl"], config["marker"]
    if any(not probe(arguments, marker, time.monotonic())["success"] for _ in range(2)):
        raise RuntimeError("the observer did not reach the warm workload")
    limits = config["profile"]
    rate = limits["requestsPerSecondPerWorkload"]
    started = time.monotonic()
    begin = datetime.now(timezone.utc).isoformat()
    with ThreadPoolExecutor(max_workers=limits["httpWorkersPerWorkload"]) as pool:
        work = []
        for index in range(limits["steadySeconds"] * rate):
            at = started + index / rate
            time.sleep(max(0, at - time.monotonic()))
            work.append(pool.submit(probe, arguments, marker, at))
        samples = [result.result() for result in work]
    duration = max(limits["steadySeconds"], time.monotonic() - started)
    time.sleep(max(0, started + limits["steadySeconds"] - time.monotonic()))
    return {"begin": begin, "end": datetime.now(timezone.utc).isoformat(), "durationSeconds": duration, "samples": samples}


if __name__ == "__main__":
    print(json.dumps(exercise(json.load(sys.stdin))))
