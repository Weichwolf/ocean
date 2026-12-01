#!/usr/bin/env python3
"""Check real KVM farm pairs, routed HTTPS, WAN failover and complete farm loss."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import base64
import json
from pathlib import Path
import shlex
from threading import Barrier
import time

from geo_kvm_mesh import CLIENT_FARMS, DEST, FARMS, HOST, ORIGIN_PORT, PATHS, PORT, deploy_routing, deploy_service
from geo_kvm_mesh import edge_address, exports, farm_name, gateway, node, overlay, policy, work
from region import Farm, etcdctl, eventually, run, ssh, upload
from verify_farm_pairing import PAIR_PORT, pair_id
from verify_geo_quorums import management, quorum
from verify_lab_topology import LAB, PROFILES, require


def plan(state, profile):
    names = json.loads(run([LAB, "status", "-state", state]))
    active = {item["guest"]["name"]: item["guest"] for item in names if item["running"]}
    planned = json.loads(run([LAB, "plan", "-profile", profile]))["guests"]
    require(active == {guest["name"]: guest for guest in planned}, "the KVM lab differs from the requested running geo profile")
    wan = {(guest["farm"], link["segment"]): link["address"].split("/")[0] for guest in planned
           for link in guest["interfaces"] if link["name"] == "wan0"}
    require(set(wan) == {(farm, path) for farm in FARMS for path in PATHS}, "expected two independent WAN links per farm")
    return planned, wan


def rows(state, farm, kind):
    region = Farm(farm)
    root = f"/ocean/v1/regions/{region.name}/federation/{kind}/"
    records = json.loads(ssh(state, region.operator, etcdctl(f"get {root} --prefix -w json", region.nodes.values())))
    return {base64.b64decode(row["key"]).decode().removeprefix(root): row for row in records.get("kvs", [])}


def live_paths(state, farms, exclude=None):
    for farm in farms:
        expected = {f"{farm_name(peer)}/{path}" for peer in farms if peer != farm for path in PATHS
                    if not (exclude and path == exclude[1] and exclude[0] in (farm, peer))}
        observed = set(rows(state, farm, "paths"))
        require(observed == expected, f"{farm_name(farm)} path leases differ: missing {sorted(expected - observed)}, extra {sorted(observed - expected)}")


def durable_pairs(state):
    pairs = {farm: rows(state, farm, "pairs") for farm in FARMS}
    for farm, records in pairs.items():
        require(set(records) == {farm_name(peer) for peer in FARMS if peer != farm}, f"unexpected pairing count in {farm_name(farm)}")
        for peer in FARMS:
            if peer != farm:
                pair = json.loads(base64.b64decode(records[farm_name(peer)]["value"]))
                require(pair["id"] == pair_id(farm, peer) and pair["routes"] == [exports(peer)], "a pairing differs from its approved policy")
    return pairs


def route(state, source, target):
    reply = ssh(state, node(source, 3), f"ip -4 -j route get {work(target, 13)} from {work(source, 13)}", timeout=6)
    return json.loads(reply)[0].get("gateway")


def check_routes(state):
    def check(source):
        for target in FARMS:
            if target == source:
                continue
            require(route(state, source, target) == f"10.231.{source}.11", "the primary farm path is absent")
            ssh(state, node(source, 3), f"ping -q -c 1 -W 1 -I {work(source, 13)} {work(target, 13)}", timeout=6)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(check, FARMS))


def origin(state, source, target):
    ip = work(target, 13)
    certificate = f"{DEST}/pki/origin-ca-{target}.pem"
    command = ["curl", "--noproxy", "*", "-fsS", "--max-time", "1", "--interface", work(source, 13),
               "--cacert", certificate, "--resolve", f"{HOST}:{ORIGIN_PORT}:{ip}", "-o", "/dev/null",
               "-w", "%{http_code}", f"https://{HOST}:{ORIGIN_PORT}/readyz"]
    require(ssh(state, node(source, 3), shlex.join(command), timeout=6) == b"200", "the origin TLS probe failed")


def customer_address(state, farm):
    customer = f"{farm_name(farm)}-customer"
    command = "sudo resolvectl flush-caches && " + shlex.join([
        "timeout", "6", "python3", "-c", "import socket,sys; print(socket.gethostbyname(sys.argv[1]))", HOST])
    address = ssh(state, customer, command, timeout=9).decode().strip()
    require(address == edge_address(farm), f"the authoritative address changed for {customer}")
    return address


def request(state, farm, address):
    customer = f"{farm_name(farm)}-customer"
    command = ["curl", "--noproxy", "*", "-fsS", "--max-time", "2", "--cacert", f"{DEST}/pki/front.pem",
               "--resolve", f"{HOST}:{PORT}:{address}", "-H", "X-Forwarded-For: 192.0.2.200",
               "-H", "Forwarded: for=192.0.2.200", f"https://{HOST}:{PORT}/payload?lab=geo"]
    return ssh(state, customer, shlex.join(command), timeout=6).decode().strip()


def reject_unapproved(state):
    lane = PATHS[0]
    source, target = 3, 1
    guest = gateway(source, lane)
    identity = f"{farm_name(source)}-{lane}"
    dns = policy(target)["dnsName"]
    common = ["curl", "--noproxy", "*", "-sS", "--max-time", "3", "--interface", overlay(lane, source),
              "--cacert", f"{DEST}/pki/federation.pem", "--cert", f"{DEST}/pki/{identity}.pem",
              "--key", f"{DEST}/pki/{identity}.key", "--resolve", f"{dns}:{PAIR_PORT}:{overlay(lane, target)}",
              "-o", "/dev/null", "-w", "%{http_code}", "-H", "Content-Type: application/json"]
    for claimed, claimed_routes in ((source, ["10.250.99.0/24"]), (4, [exports(4)])):
        payload = {"farm": farm_name(claimed), "pairId": pair_id(claimed, target), "path": lane, "routes": claimed_routes}
        command = common + ["--data", json.dumps(payload), f"https://{dns}:{PAIR_PORT}/ocean/federation/v1/pairings/{farm_name(claimed)}"]
        require(ssh(state, guest, shlex.join(command), timeout=6) == b"403", "the peer accepted an unauthorized route or claimed identity")


def fail_path(state):
    failed = gateway(1, PATHS[0])
    attempts = 0
    started = time.monotonic()

    def recovered(path):
        nonlocal attempts
        attempts += 1
        origin(state, 3, 1)
        require(route(state, 3, 1) == f"10.231.3.{11 + PATHS.index(path)}", "the TLS probe did not use the expected path")

    try:
        ssh(state, failed, "sudo ip link set wan0 down")
        eventually(lambda: recovered(PATHS[1]), 8)
        milliseconds = round((time.monotonic() - started) * 1000)
        require(milliseconds <= 8_000, "the routed TLS probe exceeded its WAN failover deadline")
        eventually(lambda: live_paths(state, FARMS, (1, PATHS[0])), 30)
        result = {"failedGateway": failed, "tlsRecoveredMilliseconds": milliseconds, "tlsAttempts": attempts,
                  "failedPathLeaseWithdrawn": True, "backupRoute": "10.231.3.12"}
    finally:
        ssh(state, failed, "sudo ip link set wan0 up")
    eventually(lambda: recovered(PATHS[0]), 20)
    eventually(lambda: live_paths(state, FARMS), 30)
    return result


def edge_owns_address(state, farm, guest):
    return edge_address(farm) + "/24" in ssh(state, guest, "ip -4 -o addr show dev customer0", timeout=6).decode()


def edge_owner(state, farm, edges):
    owners = [guest for guest in edges if edge_owns_address(state, farm, guest)]
    require(len(owners) == 1, "the customer HTTPS address must have a unique owner")
    return owners[0]


def fail_edge(state, profile, cached):
    farm = CLIENT_FARMS[0]
    region = Farm(farm)
    edges = [gateway(farm, path) for path in PATHS]
    primary = edge_owner(state, farm, edges)
    secondary = next(guest for guest in edges if guest != primary)
    resolvers = [edge_address(farm, edges.index(guest) + 1) for guest in (primary, secondary)]
    ssh(state, f"{farm_name(farm)}-customer", f"sudo resolvectl dns customer0 {' '.join(resolvers)}")
    require(customer_address(state, farm) == cached[farm], "the primary resolver changed the customer address")
    ssh(state, secondary, "systemctl is-active ocean-geo-edge.service ocean-geo-edge-dns.service ocean-geo-edge-vip.service")
    ready = Barrier(3)
    stopped = False
    offline_at = None
    started = None

    def continuity(fresh):
        attempts, failed, recovered = 0, 0, None
        require(request(state, farm, cached[farm]) in ("farm-1", "farm-2"), "the customer service was unavailable before gateway loss")
        ready.wait(12)
        while offline_at is None or time.monotonic() - offline_at < 10:
            began = time.monotonic()
            try:
                address = customer_address(state, farm) if fresh else cached[farm]
                served = request(state, farm, address) in ("farm-1", "farm-2")
            except RuntimeError:
                served = False
            if offline_at is not None and began >= offline_at:
                attempts += 1
                if served and recovered is None:
                    recovered = round((time.monotonic() - started)*1000)
                if not served:
                    failed += 1
                    require(recovered is None, "the customer service failed again after gateway recovery")
            time.sleep(0.2)
        require(attempts >= 3 and recovered is not None and recovered <= 10_000,
                f"local gateway loss exceeded the HTTPS recovery budget for {'fresh' if fresh else 'cached'} DNS")
        return {"dns": "fresh" if fresh else "cached", "attemptsAfterPowerOff": attempts,
                "failedAfterPowerOff": failed, "firstHTTPSMilliseconds": recovered}

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            probes = [pool.submit(continuity, fresh) for fresh in (False, True)]
            ready.wait(12)
            started = time.monotonic()
            try:
                run([LAB, "stop", "-state", state, primary])
                stopped = True
            finally:
                offline_at = time.monotonic()
            eventually(lambda: management(state, region), 12)
            clients = [probe.result() for probe in probes]
        require(edge_owns_address(state, farm, secondary), "the surviving gateway did not take the customer address")
        require(request(state, CLIENT_FARMS[1], cached[CLIENT_FARMS[1]]) in ("farm-1", "farm-2"),
                "gateway loss affected the other access farm")
        return {"failedGateway": primary, "survivingGateway": secondary, "serviceAddress": cached[farm],
                "clientProbes": clients, "regionalManagementRecovered": True, "otherAccessFarmReady": True}
    finally:
        if stopped:
            run([LAB, "up", "-state", state, "-profile", profile, "-only", primary])
            eventually(lambda: quorum(state, region), 60)
            eventually(lambda: live_paths(state, FARMS), 45)
            eventually(lambda: edge_owner(state, farm, edges), 20)


def fail_farm(state, profile, planned, cached):
    victims = [guest["name"] for guest in planned if guest["farm"] == 1]
    stopped = []
    ready = Barrier(5)
    powered_off = None
    try:
        def continuity(lane):
            farm, fresh = lane
            attempts, failures, concurrent_attempts, concurrent_failures = 0, 0, 0, 0
            recovery = None
            require(request(state, farm, cached[farm]) in ("farm-1", "farm-2"), "the customer service was unavailable before the fault")
            ready.wait(15)
            while powered_off is None or time.monotonic() - powered_off < 8:
                began = time.monotonic()
                try:
                    address = customer_address(state, farm) if fresh else cached[farm]
                    body = request(state, farm, address)
                except RuntimeError:
                    body = None
                if powered_off is None or began < powered_off:
                    concurrent_attempts += 1
                    concurrent_failures += body is None
                else:
                    attempts += 1
                    if body is None:
                        failures += 1
                        require(recovery is None, "the customer service failed a request after recovery")
                    else:
                        require(body == "farm-2", "the service replied from a farm that is powered off")
                        if recovery is None:
                            recovery = round((time.monotonic() - powered_off) * 1000)
                time.sleep(0.2)
            require(concurrent_attempts > 0 and recovery is not None and recovery <= 4_000 and attempts >= 4,
                    "the customer service missed the farm-loss deadline")
            return {"customerFarm": farm_name(farm), "dns": "fresh" if fresh else "cached", "attempts": attempts,
                    "failedAfterPowerOff": failures, "requestsDuringShutdown": concurrent_attempts,
                    "failedDuringShutdown": concurrent_failures, "firstHTTPSMilliseconds": recovery}

        with ThreadPoolExecutor(max_workers=4) as pool:
            probes = [pool.submit(continuity, (farm, fresh)) for farm in CLIENT_FARMS for fresh in (False, True)]
            try:
                ready.wait(15)
                for guest in victims:
                    run([LAB, "stop", "-state", state, guest])
                    stopped.append(guest)
            finally:
                powered_off = time.monotonic()
            clients = [probe.result() for probe in probes]
        live = tuple(farm for farm in FARMS if farm != 1)
        eventually(lambda: live_paths(state, live), 30)
        for farm in live:
            management(state, Farm(farm))
            routes = json.loads(ssh(state, node(farm, 3), f"ip -j route show exact {exports(1)}"))
            require(len(routes) == 1 and routes[0].get("type") == "unreachable", "the failed farm prefix could escape to a default route")
        return {"poweredOffGuests": stopped, "customers": clients, "survivingManagementReady": [farm_name(farm) for farm in live],
                "failedFarmRouteUnreachable": True}
    finally:
        if stopped:
            run([LAB, "up", "-state", state, "-profile", profile, *(part for guest in stopped for part in ("-only", guest))])
        eventually(lambda: quorum(state, Farm(1)), 90)
        eventually(lambda: live_paths(state, FARMS), 45)


def verify(state, profile, *, configure=True):
    planned, wan = plan(state, profile)
    pki = state / "geo-mesh-pki"
    pki.mkdir(mode=0o700, exist_ok=True)
    if configure:
        deploy_routing(state, pki, wan)
    eventually(lambda: live_paths(state, FARMS), 60)
    pairs = durable_pairs(state)
    eventually(lambda: check_routes(state), 25)
    print("All six farm pairs have both paths and all twelve routed directions respond.", flush=True)
    if configure:
        deploy_service(state, pki)
        upload(state, node(3, 3), {"pki/origin-ca-1.pem": (pki / "origin-ca-1.pem").read_bytes()}, DEST)
    cached = {farm: eventually(lambda: customer_address(state, farm), 20) for farm in CLIENT_FARMS}

    def both_origins():
        for farm in CLIENT_FARMS:
            require({request(state, farm, cached[farm]) for _ in range(6)} == {"farm-1", "farm-2"},
                    "both origins must serve each customer before fault injection")

    eventually(both_origins, 25)
    reject_unapproved(state)
    one_edge = fail_edge(state, profile, cached)
    print("The local HTTPS address moved with the cached value unchanged and a second authoritative DNS server available.", flush=True)
    one_path = fail_path(state)
    print("The backup WAN carried origin TLS and the preferred WAN recovered.", flush=True)
    whole_farm = fail_farm(state, profile, planned, cached)
    require(durable_pairs(state) == pairs, "recovery changed a durable pairing")
    eventually(both_origins, 25)
    identities = {farm_name(farm): {peer: {"id": json.loads(base64.b64decode(row["value"]))["id"],
                                          "createdRevision": row["create_revision"], "modifiedRevision": row["mod_revision"]}
                                   for peer, row in rows.items()} for farm, rows in pairs.items()}
    return {"profile": profile.stem, "kvmFarms": len(FARMS), "pairedFarmPairs": 6, "initialLivePaths": 24,
            "routedPairs": 12, "unapprovedRouteHTTPStatus": 403, "unapprovedIdentityHTTPStatus": 403,
            "clientAddressesBeforeLoss": cached, "accessGatewayLoss": one_edge, "wanFailover": one_path,
            "farmLoss": whole_farm, "durablePairingReused": True, "pairRecords": identities}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--profile", choices=("geo-4x3", "geo-4x4", "geo-recovery-4x4"), default="geo-4x4")
    args = parser.parse_args()
    state = args.state.resolve(strict=True)
    evidence = verify(state, PROFILES / f"{args.profile}.yaml")
    destination = state / "evidence"
    destination.mkdir(mode=0o700, exist_ok=True)
    (destination / "geo-kvm-mesh.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print("All KVM farm pairs restored their paths and the geo HTTPS service survived origin farm loss.")


if __name__ == "__main__":
    main()
