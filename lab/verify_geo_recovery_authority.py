#!/usr/bin/env python3
"""Exercise the independent geo writer quorum across the KVM lab farms."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import shlex
import tempfile
import time

from geo_kvm_mesh import node, work
from region import DEST, ROOT, ca, eventually, leaf, run, ssh, upload
from verify_geo_quorums import EXPANDED
from verify_lab_topology import LAB, require


FARMS = (2, 3, 4)
SOURCE = node(1, 3)
VOLUME = {"tenantId": "lab-tenant", "subscriptionId": "lab-subscription", "volumeId": "replicated-volume"}
RESOURCE = "/ocean/recovery/v1/tenants/lab-tenant/subscriptions/lab-subscription/volumes/replicated-volume"


def address(farm):
    return f"10.234.1.{10 + farm}"


def endpoint(farm, port):
    return f"https://{address(farm)}:{port}"


def transient(state, guest, unit, args):
    command = ["sudo", "systemd-run", "--quiet", "--collect", "--uid=ocean", "-p", "Nice=10", "--unit", unit, *args]
    ssh(state, guest, shlex.join(command))


class LabAuthority:
    def __init__(self, state, pki, *, relayed_address=None, workload_api=False):
        self.state = state
        self.id = "geo-recovery-" + secrets.token_hex(4)
        self.root = "/opt/ocean-" + self.id
        self.store = self.id + "-store"
        self.api = self.id + "-api"
        self.started = []
        self.peer = ca(pki, "geo-peer")
        self.client = ca(pki, "geo-store")
        self.request = ca(pki, "geo-request")
        self.pki = pki
        self.relayed_address = relayed_address
        self.workload_api = workload_api

    def api_address(self, farm):
        return work(farm, 11) if self.workload_api else address(farm)

    def origin(self, farm):
        return f"https://{self.api_address(farm)}:32443"

    def start(self):
        for farm in FARMS:
            self.prepare(farm)
        for farm in FARMS:
            client, peer = endpoint(farm, 32379), endpoint(farm, 32380)
            cluster = ",".join(f"farm-{peer_farm}={endpoint(peer_farm, 32380)}" for peer_farm in FARMS)
            root = self.root + "/pki"
            guest = node(farm, 1)
            transient(self.state, guest, self.store, [f"{DEST}/bin/etcd", f"--name=farm-{farm}", f"--data-dir={self.root}/store",
                      f"--initial-cluster={cluster}", f"--initial-cluster-token={self.id}", f"--listen-peer-urls={peer}",
                      f"--initial-advertise-peer-urls={peer}", f"--listen-client-urls={client}", f"--advertise-client-urls={client}",
                      "--peer-client-cert-auth", f"--peer-trusted-ca-file={root}/peer-ca.pem", f"--peer-cert-file={root}/peer.pem",
                      f"--peer-key-file={root}/peer.key", "--client-cert-auth", f"--trusted-ca-file={root}/store-ca.pem",
                      f"--cert-file={root}/store.pem", f"--key-file={root}/store.key"])
            self.started.append((guest, self.store))
        for farm in FARMS:
            guest = node(farm, 1)
            eventually(lambda: self.etcd(farm, "endpoint", "health"), 35)
            transient(self.state, guest, self.api, [f"{self.root}/bin/ocean-geo-recovery", "-config", f"{self.root}/config.json"])
            self.started.append((guest, self.api))
        for farm in FARMS:
            eventually(lambda: self.expect(farm, farm, "GET", "/readyz", 204), 25)

    def prepare(self, farm):
        address_san = "IP:" + address(farm)
        server_san = "IP:" + self.api_address(farm)
        if farm == 2 and self.relayed_address:
            server_san += ",IP:" + self.relayed_address
        keys = {"peer": (self.peer, "serverAuth,clientAuth", address_san), "store": (self.client, "serverAuth", address_san),
                "reader": (self.client, "clientAuth", ""), "server": (self.request, "serverAuth", server_san),
                "farm": (self.request, "clientAuth", f"URI:spiffe://ocean/farms/farm-{farm}")}
        if farm == 2:
            keys["admin"] = (self.request, "clientAuth", "URI:spiffe://ocean/geo-recovery/admin")
        files = {f"pki/{name}-ca.pem": material[0].read_bytes() for name, material in
                 (("peer", self.peer), ("store", self.client), ("request", self.request))}
        for role, (authority, usage, subject) in keys.items():
            name = f"farm-{farm}-{role}"
            identity = leaf(self.pki, name, authority, usage, subject)
            files.update({f"pki/{role}.{suffix}": identity[f"pki/{name}.{suffix}"] for suffix in ("pem", "key")})
        root = self.root + "/pki"
        config = {"listenAddress": f"{self.api_address(farm)}:32443", "tls": {"certificateFile": root+"/server.pem", "keyFile": root+"/server.key",
                  "clientCAFile": root+"/request-ca.pem"}, "etcd": {"endpoints": [endpoint(peer, 32379) for peer in FARMS],
                  "caFile": root+"/store-ca.pem", "certificateFile": root+"/reader.pem", "keyFile": root+"/reader.key"}}
        files.update({"config.json": json.dumps(config).encode(), "bin/ocean-geo-recovery": (ROOT / "bin/ocean-geo-recovery").read_bytes()})
        guest = node(farm, 1)
        upload(self.state, guest, files, self.root)
        ssh(self.state, guest, f"sudo install -d -m 0700 -o ocean -g ocean {self.root}/store")

    def etcd(self, farm, *args):
        root = self.root + "/pki"
        command = [f"{DEST}/bin/etcdctl", f"--endpoints={endpoint(farm, 32379)}", "--command-timeout=3s", f"--cacert={root}/store-ca.pem",
                   f"--cert={root}/reader.pem", f"--key={root}/reader.key", *args]
        return ssh(self.state, node(farm, 1), shlex.join(command), timeout=8)

    def request_status(self, client, server, method, path, body=None, role="farm"):
        root = self.root + "/pki"
        command = ["curl", "--noproxy", "*", "--silent", "--show-error", "--max-time", "10", "--cacert", root+"/request-ca.pem",
                   "--cert", f"{root}/{role}.pem", "--key", f"{root}/{role}.key", "-w", "\n%{http_code}", "-X", method]
        if body is not None:
            command.extend(["--data-binary", "@-"])
        if self.workload_api:
            command.extend(["--interface", self.api_address(client)])
        command.append(self.origin(server) + path)
        data, _, code = ssh(self.state, node(client, 1), shlex.join(command), body, timeout=15).rpartition(b"\n")
        return int(code), data

    def expect(self, client, server, method, path, expected, body=None, role="farm"):
        status, data = self.request_status(client, server, method, path, body, role)
        require(status == expected, f"geo authority returned HTTP {status} for {method} {path}, expected {expected}: {data!r}")
        return json.loads(data) if status == 200 else None

    @contextmanager
    def suspended_members(self, *farms):
        paused = []
        try:
            for farm in farms:
                self.signal(farm, "STOP")
                paused.append(farm)
            yield
        finally:
            for farm in paused:
                self.signal(farm, "CONT")

    def signal(self, farm, signal):
        ssh(self.state, node(farm, 1), f"sudo systemctl kill --kill-whom=main --signal={signal} {self.store}")

    def close(self):
        for guest, unit in reversed(self.started):
            ssh(self.state, guest, f"sudo systemctl stop {unit}")


def b64(value):
    return base64.b64encode(value).decode()


def signer(directory, name):
    private = directory / (name + ".key")
    run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", private])
    private.chmod(0o600)
    public = run(["openssl", "pkey", "-in", private, "-pubout", "-outform", "DER"])
    require(len(public) == 44, "unexpected Ed25519 public key encoding")
    return private, b64(public[-32:])


def sign(directory, data, key):
    with tempfile.NamedTemporaryFile(dir=directory) as source:
        source.write(data)
        source.flush()
        return b64(run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", source.name]))


def writer(number):
    return {"farm": f"farm-{number}", "hostId": node(number, 3), "placementId": f"placement-{number}", "generation": f"generation-{number}"}


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def signed_request(directory, secrets, target, fence_at, checkpoint_at):
    proof = encode({"volume": VOLUME, "writerEpoch": 1, "writer": writer(1), "interlockId": "isolated-qemu-writer", "observedAt": fence_at.isoformat()})
    checkpoint = encode({"volume": VOLUME, "writerEpoch": 1, "source": writer(1), "replacement": writer(target), "imageId": f"staged-{target}",
                         "snapshotId": "snapshot-one", "encryptedSHA256": hashlib.sha256(b"signed checkpoint fixture").hexdigest(),
                         "capturedAt": checkpoint_at.isoformat()})
    return {"writerEpoch": 1, "replacement": writer(target), "fence": {"attestation": b64(proof), "signature": sign(directory, proof, secrets[1][0])},
            "checkpoint": {"attestation": b64(checkpoint), "sourceSignature": sign(directory, checkpoint, secrets[1][1]),
                           "targetSignature": sign(directory, checkpoint, secrets[target][1])}}


def transfer_when_ready(authority, farm, path, body):
    status, response = authority.request_status(farm, farm, "POST", path, body)
    require(status != 503, f"farm-{farm} has not regained writer quorum reachability")
    return status, response


def exercise(authority, directory):
    trust, keys = {}, {}
    for farm in (1, 2, 3, 4):
        fence, fence_public = signer(directory, f"farm-{farm}-fence")
        checkpoint, checkpoint_public = signer(directory, f"farm-{farm}-checkpoint")
        keys[farm] = (fence, checkpoint)
        if farm != 4:
            trust[f"farm-{farm}"] = {"fencePublicKey": fence_public, "checkpointPublicKey": checkpoint_public}
    policy = encode({"initialWriter": writer(1), "maxDataLossSeconds": 30, "farms": trust})
    initial = authority.expect(2, 2, "PUT", RESOURCE, 200, policy, "admin")
    require(initial["writerEpoch"] == 1 and initial["writer"] == writer(1), "incorrect initial writer")
    authority.expect(2, 3, "PUT", RESOURCE, 403, policy)
    authority.expect(4, 3, "GET", RESOURCE, 403)
    transfer = RESOURCE + "/transfer"
    captured = datetime.now(timezone.utc)
    unsigned = {"writerEpoch": 1, "replacement": writer(2), "fence": {}, "checkpoint": {}}
    authority.expect(2, 2, "POST", transfer, 403, encode(unsigned))
    run([LAB, "stop", "-state", authority.state, SOURCE])
    try:
        guests = json.loads(run([LAB, "status", "-state", authority.state]))
        require(any(item["guest"]["name"] == SOURCE and not item["running"] for item in guests), "the source QEMU writer is still running")
        observed = datetime.now(timezone.utc)
        requests = {farm: encode(signed_request(directory, keys, farm, observed, captured)) for farm in FARMS}
        authority.expect(4, 3, "POST", transfer, 403, requests[4])
        authority.expect(3, 2, "POST", transfer, 403, requests[2])
        old = signed_request(directory, keys, 2, observed, observed - timedelta(seconds=31))
        authority.expect(2, 2, "POST", transfer, 403, encode(old))
        bad = json.loads(requests[2])
        bad["checkpoint"]["targetSignature"] = bad["checkpoint"]["sourceSignature"]
        authority.expect(2, 2, "POST", transfer, 403, encode(bad))
        with authority.suspended_members(3, 4):
            authority.expect(2, 2, "POST", transfer, 503, requests[2])
        restored = eventually(lambda: authority.expect(2, 3, "GET", RESOURCE, 200), 30)
        require(restored == initial, "a transfer lost its quorum and still changed ownership")
        with authority.suspended_members(4):
            started = time.monotonic()
            with ThreadPoolExecutor(max_workers=2) as pool:
                def compete(farm):
                    return eventually(lambda: transfer_when_ready(authority, farm, transfer, requests[farm]), 20)

                jobs = {farm: pool.submit(compete, farm) for farm in (2, 3)}
                results = {farm: job.result() for farm, job in jobs.items()}
            recovery_ms = round((time.monotonic() - started)*1000)
            require(sorted(status for status, _ in results.values()) == [200, 409], f"competing transfers returned {[(farm, value[0]) for farm, value in results.items()]}")
            owner = next(farm for farm, (status, _) in results.items() if status == 200)
            accepted = json.loads(results[owner][1])
            require(accepted["writerEpoch"] == 2 and accepted["writer"] == writer(owner), "the accepted writer differs from the promoted writer")
            replay = eventually(lambda: authority.expect(owner, 5-owner, "POST", transfer, 200, requests[owner]), 20)
            require(replay == accepted, "replay changed the committed writer")
        require(eventually(lambda: authority.expect(2, 4, "GET", RESOURCE, 200), 20) == accepted, "the returning voter served stale ownership")
        history = json.loads(authority.etcd(4, "get", "/ocean/v1/geo-recovery/volumes/lab-tenant/lab-subscription/replicated-volume/transfers/", "--prefix", "-w", "json"))
        require(history.get("count") == 1, "the accepted transfer did not leave exactly one durable evidence record")
        return {"threeVotingFarms": list(FARMS), "originPoweredOff": SOURCE, "owner": f"farm-{owner}", "writerEpoch": 2,
                "unapprovedFarmHTTPStatus": 403, "staleCheckpointHTTPStatus": 403, "missingProofHTTPStatus": 403,
                "minorityHTTPStatus": 503, "competingTransfers": {f"farm-{farm}": result[0] for farm, result in results.items()},
                "quorumTransferMilliseconds": recovery_ms, "replayPreservedResult": True, "committedEvidenceRecords": 1}
    finally:
        run([LAB, "up", "-state", authority.state, "-profile", EXPANDED, "-only", SOURCE])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    state = parser.parse_args().state.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="geo-recovery-pki-", dir=state) as pki:
        lab = LabAuthority(state, Path(pki))
        try:
            lab.start()
            proof = exercise(lab, Path(pki))
        finally:
            lab.close()
    evidence = state / "evidence"
    evidence.mkdir(mode=0o700, exist_ok=True)
    (evidence / "geo-recovery-authority.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("One replacement won the writer epoch while a separate authority quorum and the origin failure were exercised.")


if __name__ == "__main__":
    main()
