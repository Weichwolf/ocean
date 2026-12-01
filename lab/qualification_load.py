#!/usr/bin/env python3
"""Measure HTTP workload traffic from an isolated observer network."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
from threading import BoundedSemaphore
import time


def probe(args, marker, scheduled, limit_ms):
    started = time.monotonic()
    scheduled_wall = round((time.time() + scheduled - started) * 1000)
    delay = max(0, started - scheduled)
    budget = limit_ms/1000 - delay
    success = False
    if budget >= 0.001:
        try:
            result = subprocess.run(["curl", "--noproxy", "*", "--silent", "--show-error", "--max-time", f"{budget:.3f}",
                                     "--max-filesize", "65536", "-w", "\n%{http_code}", *args], capture_output=True, timeout=budget)
        except subprocess.TimeoutExpired:
            pass
        else:
            body, _, code = result.stdout.rpartition(b"\n")
            success = result.returncode == 0 and code == b"200" and marker.encode() in body
    execution_ms = round((time.monotonic() - max(started, scheduled))*1000, 2)
    delay_ms = round(delay*1000, 2)
    success = success and execution_ms + delay_ms <= limit_ms
    return {"scheduledUnixMs": scheduled_wall, "milliseconds": execution_ms, "dispatchDelayMilliseconds": delay_ms,
            "success": success}


def exercise(config):
    arguments, marker = config["curl"], config["marker"]
    limits = config["profile"]
    deadline_ms = limits["httpMaxMilliseconds"]
    if any(not probe(arguments, marker, time.monotonic(), deadline_ms)["success"] for _ in range(2)):
        raise RuntimeError("the observer did not reach the warm workload")
    rate = limits["requestsPerSecondPerWorkload"]
    ready = config.get("readyFile")
    stop = Path(config["stopFile"]) if "stopFile" in config else None
    if ready:
        Path(ready).touch()
    started = time.monotonic()
    wall_started = time.time()
    begin = datetime.now(timezone.utc).isoformat()
    workers = limits["httpWorkersPerWorkload"]
    capacity = BoundedSemaphore(workers * 2)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        work = []
        samples = []
        for index in range(limits["steadySeconds"] * rate):
            if stop and stop.exists():
                break
            at = started + index / rate
            time.sleep(max(0, at - time.monotonic()))
            if stop and stop.exists():
                break
            if stop and not capacity.acquire(blocking=False):
                samples.append({"scheduledUnixMs": round((wall_started + index / rate) * 1000),
                                "milliseconds": 0, "dispatchDelayMilliseconds": 0, "success": False})
                continue
            job = pool.submit(probe, arguments, marker, at, deadline_ms)
            if stop:
                job.add_done_callback(lambda _: capacity.release())
            work.append(job)
        samples.extend(result.result() for result in work)
    samples.sort(key=lambda sample: sample["scheduledUnixMs"])
    if stop is None:
        time.sleep(max(0, started + limits["steadySeconds"] - time.monotonic()))
    elif not stop.exists():
        raise RuntimeError("the fault campaign exceeded its maximum load duration")
    duration = time.monotonic() - started
    return {"begin": begin, "end": datetime.now(timezone.utc).isoformat(), "durationSeconds": duration, "samples": samples}


if __name__ == "__main__":
    print(json.dumps(exercise(json.load(sys.stdin))))
