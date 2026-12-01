#!/usr/bin/env python3
"""Exercise a WAN partition and a whole-farm failure on the live geo stack."""

import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import secrets
import shlex
import tempfile
from threading import Barrier, Event
import time

from geo_kvm_mesh import CLIENT_FARMS, PATHS, WORKLOAD_MTU, exports, gateway, node, work
from region import Farm, eventually, run, ssh, upload
from storage import farm_cluster, pool_ready
from verify_geo_checkpoint import RecordService, StorageGuest, exercise
from verify_geo_kvm_mesh import customer_address, durable_pairs, live_paths, plan, request
from verify_geo_quorums import management, quorum
from verify_geo_recovery_authority import LabAuthority
from verify_lab_topology import LAB, PROFILES, require


SURVIVORS = (2, 3, 4)
HTTPS_LIMIT_MS = 4000


class SiteFailure:
    def __init__(self, state, profile, planned):
        self.state = state
        self.profile = profile
        self.victims = [guest["name"] for guest in planned if guest["farm"] == 1]
        self.partitioned = []
        self.powered_off = []
        self.clients = [(farm, fresh) for farm in CLIENT_FARMS for fresh in (False, True)]
        self.cached = {farm: eventually(lambda: customer_address(state, farm), 15) for farm in CLIENT_FARMS}
        self.stop = Event()
        self.ready = Barrier(len(self.clients) + 1)
        self.phase = "baseline"
        self.pool = ThreadPoolExecutor(max_workers=len(self.clients))
        self.probes = []
        self.shutdown_ms = None
        self.wireguard_bytes = 0

    def client(self, farm, fresh):
        attempts, retry_count, max_latency = {}, 0, 0
        require(request(self.state, farm, self.cached[farm]) in ("farm-1", "farm-2"), "baseline HTTPS request failed")
        self.ready.wait(25)
        while not self.stop.is_set():
            phase = self.phase
            started = time.monotonic()
            while True:
                try:
                    ip = customer_address(self.state, farm) if fresh else self.cached[farm]
                    body = request(self.state, farm, ip)
                except RuntimeError:
                    require((time.monotonic() - started)*1000 < HTTPS_LIMIT_MS, f"{farm} HTTPS exceeded retry budget during {phase}")
                    retry_count += 1
                    time.sleep(0.1)
                    continue
                break
            elapsed = round((time.monotonic() - started)*1000)
            require(elapsed <= HTTPS_LIMIT_MS, f"{farm} HTTPS exceeded {HTTPS_LIMIT_MS} ms during {phase}")
            require(body in ("farm-1", "farm-2") and (phase != "farmOff" or body == "farm-2"),
                    f"unexpected HTTPS origin {body!r} during {phase}")
            max_latency = max(max_latency, elapsed)
            attempts[phase] = attempts.get(phase, 0) + 1
            self.stop.wait(0.15)
        return {"farm": farm, "dns": "fresh" if fresh else "cached", "completedRequests": attempts,
                "retries": retry_count, "maxMilliseconds": max_latency}

    def partition(self):
        self.probes = [self.pool.submit(self.client, farm, fresh) for farm, fresh in self.clients]
        self.ready.wait(30)
        self.phase = "wanPartition"
        for path in PATHS:
            guest = gateway(1, path)
            self.partitioned.append(guest)
            ssh(self.state, guest, "sudo ip link set wan0 down")
        eventually(lambda: live_paths(self.state, (1,)), 30)
        eventually(lambda: live_paths(self.state, SURVIVORS), 30)
        self.local_control((1, *SURVIVORS))
        print("Both origin uplinks are partitioned and all four regional quorums still serve management.", flush=True)

    def local_control(self, farms):
        for farm in farms:
            region = Farm(farm)
            management(self.state, region)
            quorum(self.state, region)

    def power_off(self, writer):
        self.phase = "farmShutdown"
        started = time.monotonic()
        self.powered_off.append(writer)
        for guest in self.victims:
            if guest != writer:
                self.powered_off.append(guest)
                run([LAB, "stop", "-state", self.state, guest])
        def all_stopped():
            listed = json.loads(run([LAB, "status", "-state", self.state]))
            require(not any(g["running"] for g in listed if g["guest"]["name"] in self.victims), "the origin site is still on")
        eventually(all_stopped, 7)
        self.shutdown_ms = round((time.monotonic() - started)*1000)
        self.phase = "farmOff"
        print("The writer is interlocked and all guests in the origin farm are powered off.", flush=True)

    def record_services(self, source, target):
        observer = node(4, 3)
        return (RecordService(source, observer, work(4, 13)), RecordService(target, observer, work(4, 13)))

    def require_live_origin(self, service, marker):
        observed = service.request(local_observer=node(1, 3))
        require(observed == marker.encode(), "the isolated original writer stopped serving its local client")

    def evidence(self):
        self.local_control(SURVIVORS)
        live_paths(self.state, SURVIVORS)
        # Verify the routing contract after the independent site loss.
        for farm in SURVIVORS:
            routes = json.loads(ssh(self.state, node(farm, 3), f"ip -j route show exact {exports(1)}"))
            require(len(routes) == 1 and routes[0].get("type") == "unreachable", "a failed site route could escape to a default gateway")
        time.sleep(3)
        self.stop.set()
        customers = [job.result(timeout=20) for job in self.probes]
        require(all(customer["completedRequests"].get("wanPartition", 0) >= 2 and
                    customer["completedRequests"].get("farmOff", 0) >= 2 for customer in customers),
                "each DNS mode must succeed during the partition and whole-farm loss")
        return {"partitionedUplinks": self.partitioned.copy(), "poweredOffGuests": self.powered_off.copy(),
                "farmShutdownMilliseconds": self.shutdown_ms, "httpsLimitMilliseconds": HTTPS_LIMIT_MS,
                "customers": customers, "allManagementReadyDuringPartition": True, "survivingManagementReady": list(SURVIVORS),
                "originRouteUnreachable": True, "wireGuardSentBytes": self.wireguard_bytes}

    def sent_bytes(self):
        total = 0
        for path in PATHS:
            guest = gateway(1, path)
            addresses = ssh(self.state, guest, "sudo wg show mesh0 allowed-ips").decode().splitlines()
            peer = next(row.split()[0] for row in addresses if exports(2) in row.split())
            traffic = ssh(self.state, guest, "sudo wg show mesh0 transfer").decode().splitlines()
            total += int(next(row.split()[2] for row in traffic if row.split()[0] == peer))
        return total

    def transfer(self, directory, source, target, digest):
        """Stream the captured bytes directly between the two KVM workloads."""
        key = directory / "transfer.key"
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key])
        suffix = source.scratch.rsplit("-", 1)[-1]
        label = f"ocean-ciphertext-{suffix}"
        staging = f"/home/ocean/.{label}"
        address = work(2, 14)
        host_key = target.run("cat", "/etc/ssh/ssh_host_ed25519_key.pub").split()[:2]
        upload(self.state, source.node,
               {"transfer.key": key.read_bytes(), "target.host": address.encode() + b" " + b" ".join(host_key) + b"\n"},
               source.scratch, owner="root")
        authorized = f'restrict,from="{work(1, 14)}",command="/usr/bin/install -m 0600 /dev/stdin {staging}" '.encode()
        authorized += b" ".join(key.with_suffix(".key.pub").read_bytes().split()[:2]) + b" " + label.encode() + b"\n"
        target.run("bash", "-ec", "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys", payload=authorized)
        try:
            command = ["ssh", "-T", "-b", work(1, 14), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                       "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=6", "-o", "Compression=no",
                       "-o", f"UserKnownHostsFile={source.scratch}/target.host",
                       "-i", source.scratch + "/transfer.key", "ocean@" + address]
            before = self.sent_bytes()
            source.run("sudo", "bash", "-ec", shlex.join(command) + " < " + shlex.quote(source.scratch + "/encrypted.raw"), timeout=120)
            self.wireguard_bytes = self.sent_bytes() - before
            size = int(target.run("stat", "-c", "%s", staging))
            require(self.wireguard_bytes >= size > 0, "WireGuard did not carry the transferred ciphertext")
            target.run("sudo", "install", "-m", "0600", staging, target.scratch + "/encrypted.raw")
            observed = target.run("sudo", "sha256sum", target.scratch + "/encrypted.raw").split()[0].decode()
            require(observed == digest, "the routed transfer changed the checkpoint bytes")
        finally:
            target.run("bash", "-ec", f'sed -i "/ {label}$/d" ~/.ssh/authorized_keys; rm -f -- {staging}')

    def restore(self, writer=None):
        self.stop.set()
        if self.powered_off or writer:
            guests = dict.fromkeys([*self.powered_off, *([writer] if writer else [])])
            run([LAB, "up", "-state", self.state, "-profile", self.profile,
                 *(argument for guest in guests for argument in ("-only", guest))])
            self.powered_off.clear()
        for guest in self.partitioned:
            eventually(lambda: ssh(self.state, guest, "sudo ip link set wan0 up", timeout=8), 60)
        self.partitioned.clear()
        self.pool.shutdown(wait=True, cancel_futures=True)


def configure_worker(state, farm):
    cluster = farm_cluster(farm)
    guest = node(farm, 4)
    conf = ssh(state, cluster.first, "sudo cat /etc/ceph/ceph.conf")
    key = state / ("storage-pki" + cluster.suffix) / "admin.key"
    upload(state, guest, {"ceph.conf": conf, "ceph.client.admin.key": key.read_bytes()}, "/etc/ceph", owner="root")
    ssh(state, guest, "sudo install -m 0600 /etc/ceph/ceph.client.admin.key /etc/ceph/ceph.client.admin.keyring && "
                      "sudo rm /etc/ceph/ceph.client.admin.key")
    # Route outgoing worker traffic through the local BIRD router. The
    # workload source stays intact so the peer gateway can route the reply.
    ssh(state, node(farm, 3), "sudo sysctl -q -w net.ipv4.ip_forward=1 "
                            "net.ipv4.conf.mgmt0.rp_filter=2 net.ipv4.conf.work0.rp_filter=2 "
                            "net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.mgmt0.send_redirects=0")
    commands = [f"sudo ip link set work0 mtu {WORKLOAD_MTU}"]
    commands.extend(f"sudo ip route replace {exports(peer)} via 10.231.{farm}.13 dev mgmt0 "
                    f"src {work(farm, 14)} mtu {WORKLOAD_MTU}" for peer in (1, 2, 3, 4) if peer != farm)
    ssh(state, guest, " && ".join(commands))
    require(ssh(state, guest, "sudo ceph fsid").decode().strip() == (key.parent / "cluster-id").read_text(), "worker Ceph identity differs")


def verify(state, profile):
    planned, _ = plan(state, profile)
    for farm in (1, 2):
        pool_ready(state, farm_cluster(farm))
        configure_worker(state, farm)
    all_farms = (1, *SURVIVORS)
    eventually(lambda: live_paths(state, all_farms), 30)
    pairings = durable_pairs(state)
    suffix = secrets.token_hex(6)
    scratch = "/opt/ocean-lab-geo-site-" + suffix
    source = StorageGuest(state, node(1, 4), scratch)
    target = StorageGuest(state, node(2, 4), scratch)
    source_image, target_image, snapshot = "vol-" + suffix, "replica-" + suffix, "point-" + suffix
    site = SiteFailure(state, profile, planned)
    with tempfile.TemporaryDirectory(prefix="geo-site-pki-", dir=state) as pki:
        lab = LabAuthority(state, Path(pki), workload_api=True)
        try:
            lab.start()
            proof = exercise(lab, Path(pki), source, target, lab.origin(2), source_image, target_image, snapshot, profile, site)
        finally:
            try:
                site.restore()
                source.cleanup(source_image, snapshot)
            finally:
                try:
                    target.cleanup(target_image, snapshot)
                finally:
                    lab.close()
    eventually(lambda: live_paths(state, all_farms), 60)
    require(durable_pairs(state) == pairings, "a site failure replaced a durable farm pairing")
    proof["samePairingsAfterRestore"] = True
    proof["ciphertextTransferredOverWireGuard"] = True
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    args = parser.parse_args()
    state = args.state.resolve(strict=True)
    proof = verify(state, PROFILES / "geo-recovery-4x4.yaml")
    directory = state / "evidence"
    directory.mkdir(mode=0o700, exist_ok=True)
    (directory / "geo-site-recovery.json").write_text(json.dumps(proof, indent=2) + "\n")
    with (directory / "geo-site-recovery-measurements.tsv").open("w", newline="") as stream:
        measurements = csv.writer(stream, delimiter="\t", lineterminator="\n")
        measurements.writerow(["case", "measurement", "value", "unit"])
        for key in ("writerRecoveryMilliseconds", "checkpointAgeMilliseconds"):
            measurements.writerow(["PROFILE-05", key, proof[key], "ms"])
        measurements.writerow(["PROFILE-05", "wireGuardSentBytes", proof["siteFailure"]["wireGuardSentBytes"], "bytes"])
        for client in proof["siteFailure"]["customers"]:
            name = f'farm-{client["farm"]}-{client["dns"]}-maxHTTPS'
            measurements.writerow(["PROFILE-05", name, client["maxMilliseconds"], "ms"])
    print("The KVM site partition and power loss preserved customer HTTPS and recovered the encrypted writer.")


if __name__ == "__main__":
    main()
