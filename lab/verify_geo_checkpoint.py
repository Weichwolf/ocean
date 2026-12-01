#!/usr/bin/env python3
"""Copy and verify a native encrypted RBD checkpoint on independent KVM storage pools."""

import argparse
import base64
from contextlib import contextmanager
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
import tempfile
import time

from region import ROOT, eventually, leaf, run, ssh, upload
from verify_geo_recovery_authority import LabAuthority, address, encode, node, sign, signer, transient, writer
from verify_lab_topology import LAB, require


SOURCE_NODE = "farm-1-node-05"
TARGET_NODE = "farm-1-node-07"
HOST_GATEWAY = "10.0.2.2"
VOLUME_PATH = "/ocean/recovery/v1/tenants/lab-tenant/subscriptions/lab-subscription/volumes/"
RECOVERY_LIMIT_MS = 30_000
DATA_LOSS_LIMIT_SECONDS = 90


@contextmanager
def relay(state):
    guest = node(2, 1)
    guests = json.loads(run([LAB, "status", "-state", state]))
    port = next(item["sshPort"] for item in guests if item["guest"]["name"] == guest and item["running"])
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        relay_port = probe.getsockname()[1]
    args = ["ssh", "-NT", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"HostKeyAlias={guest}", "-o", f"UserKnownHostsFile={state}/known-hosts",
            "-i", state / "ssh-key", "-p", str(port), "-L", f"127.0.0.1:{relay_port}:{address(2)}:32443", "ocean@127.0.0.1"]
    with subprocess.Popen(args, stderr=subprocess.PIPE) as child:
        try:
            deadline = time.monotonic() + 10
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", relay_port), timeout=1):
                        break
                except ConnectionError:
                    time.sleep(0.2)
            else:
                raise RuntimeError("could not open the lab authority TCP relay")
            yield f"https://{HOST_GATEWAY}:{relay_port}"
        finally:
            child.terminate()
            child.wait(timeout=5)


FILESYSTEM = r"""
set -euo pipefail
mode=$1
image=$2
directory=$3
mapping=${image%%@*}
marker=${4:-}
mountpoint="$directory/mount"
mkdir -p "$mountpoint"
device=
cleanup() {
    if mountpoint -q "$mountpoint"; then umount "$mountpoint"; fi
    if test -b "/dev/mapper/$mapping"; then cryptsetup close "$mapping"; fi
    if test -n "$device"; then rbd device unmap "$device"; fi
}
trap cleanup EXIT
if test "$mode" = serve; then
    device=$(rbd device map --exclusive --options ms_mode=secure "ocean/$image")
    cryptsetup open --key-file "$directory/volume.key" "$device" "$mapping"
    mount -t ext4 -o nodev,nosuid,noexec "/dev/mapper/$mapping" "$mountpoint"
    chown ocean:ocean "$mountpoint"
    trap - EXIT
elif test "$mode" = write; then
    rbd create --size 128M --image-feature layering,exclusive-lock "ocean/$image"
    device=$(rbd device map --exclusive --options ms_mode=secure "ocean/$image")
    cryptsetup luksFormat --batch-mode --type luks2 --pbkdf-memory 32768 --iter-time 500 --key-file "$directory/volume.key" "$device"
    cryptsetup open --key-file "$directory/volume.key" "$device" "$mapping"
    mkfs.ext4 -q "/dev/mapper/$mapping"
    mount "/dev/mapper/$mapping" "$mountpoint"
    printf '%s' "$marker" > "$mountpoint/customer-record"
    sync -f "$mountpoint/customer-record"
else
    device=$(rbd device map --read-only --options ms_mode=secure "ocean/$image")
    cryptsetup open --readonly --key-file "$directory/volume.key" "$device" "$mapping"
    mount -t ext4 -o ro,noload,nodev,nosuid,noexec "/dev/mapper/$mapping" "$mountpoint"
    cat "$mountpoint/customer-record"
fi
"""

RECORD_SERVICE = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import sys
import tempfile

record = Path(sys.argv[3]) / "customer-record"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/record":
            self.send_error(404)
            return
        value = record.read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(value)))
        self.end_headers()
        self.wfile.write(value)

    def do_PUT(self):
        if self.path != "/record" or self.headers.get("Content-Length") != "64":
            self.send_error(400)
            return
        with tempfile.NamedTemporaryFile(dir=record.parent, delete=False) as pending:
            pending.write(self.rfile.read(64))
            pending.flush()
            os.fsync(pending.fileno())
        os.replace(pending.name, record)
        directory = os.open(record.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        self.send_response(204)
        self.end_headers()

HTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
"""

FLIP_BYTE = """
import sys
with open(sys.argv[1], "r+b") as data:
    data.seek(32 * (1 << 20))
    value = data.read(1)
    data.seek(-1, 1)
    data.write(bytes([value[0] ^ 1]))
"""


class StorageGuest:
    def __init__(self, state, node_name, scratch):
        self.state = state
        self.node = node_name
        self.scratch = scratch

    def run(self, *args, payload=None, check=True, timeout=180):
        if check:
            return ssh(self.state, self.node, shlex.join(args), payload, timeout=timeout)
        return subprocess.run(self.command(*args), input=payload, capture_output=True, timeout=timeout)

    def command(self, *args):
        return [LAB, "ssh", "-state", self.state, self.node, "--", shlex.join(args)]

    def prepare(self, authority, origin, assignment, private_key, *, test_other_host=False):
        farm = assignment["farm"]
        name = f"worker-{farm}"
        identity = f"URI:spiffe://ocean/farms/{farm}/hosts/"
        files = leaf(authority.pki, name, authority.request, "clientAuth", identity + assignment["hostId"])
        config = {"writer": assignment, "authority": {"origin": origin, "caFile": f"{self.scratch}/ca.pem",
                  "certificateFile": f"{self.scratch}/pki/{name}.pem", "keyFile": f"{self.scratch}/pki/{name}.key"},
                  "storage": {"pool": "ocean", "client": "admin", "cephConfig": "/etc/ceph/ceph.conf",
                              "keyring": "/etc/ceph/ceph.client.admin.keyring", "mountRoot": self.scratch + "/mount"},
                  "signingKeyFile": self.scratch + "/signer.key"}
        files.update({"config.json": encode(config), "ca.pem": authority.request[0].read_bytes(),
                      "signer.key": private_key.read_bytes(), "record-service.py": RECORD_SERVICE.encode(),
                      "bin/ocean-geo-checkpoint": (ROOT / "bin/ocean-geo-checkpoint").read_bytes()})
        if test_other_host:
            files.update(leaf(authority.pki, "other-host", authority.request, "clientAuth", identity + "unassigned"))
            wrong_authority = {**config["authority"], "certificateFile": f"{self.scratch}/pki/other-host.pem",
                               "keyFile": f"{self.scratch}/pki/other-host.key"}
            files["other-host.json"] = encode({**config, "authority": wrong_authority})
        self.run("sudo", "install", "-d", "-m", "0711", self.scratch)
        upload(self.state, self.node, files, self.scratch, owner="root")

    def checkpoint(self, mode, *, check=True, config="config.json"):
        command = ["sudo", "nice", "-n", "10", self.scratch + "/bin/ocean-geo-checkpoint", "-mode", mode,
                   "-config", self.scratch + "/" + config, "-record", self.scratch + "/record.json"]
        if mode in ("capture", "stage"):
            command.extend(["-data", self.scratch + "/encrypted.raw"])
        if mode == "activate":
            command.extend(["-volume-key", self.scratch + "/volume.key"])
        return self.run(*command, check=check)

    def record(self, value):
        self.run("sudo", "install", "-m", "0600", "/dev/stdin", self.scratch + "/record.json", payload=value)

    def volume_key(self, value):
        self.run("sudo", "install", "-m", "0600", "/dev/stdin", self.scratch + "/volume.key", payload=value)

    def filesystem(self, mode, image, *args):
        return self.run("sudo", "bash", "-s", "--", mode, image, self.scratch, *args, payload=FILESYSTEM.encode())

    def cleanup(self, image, snapshot):
        self.run("sudo", "rbd", "snap", "rm", f"ocean/{image}@{snapshot}", check=False, timeout=45)
        self.run("sudo", "rbd", "rm", f"ocean/{image}", check=False, timeout=45)
        self.run("sudo", "rm", "-rf", "--one-file-system", "--", self.scratch, timeout=15)

    def clean_storage(self):
        health = json.loads(self.run("sudo", "ceph", "status", "--format", "json", timeout=6))
        groups = health["pgmap"]["pgs_by_state"]
        require(groups and all(item["state_name"] == "active+clean" for item in groups), "source Ceph is still recovering")


class RecordService:
    def __init__(self, guest, observer, observer_address=""):
        self.guest = guest
        self.observer = observer
        self.observer_address = observer_address
        self.unit = "geo-record-" + guest.scratch.rsplit("-", 1)[-1]
        self.port = 18000 + secrets.randbelow(12000)
        links = json.loads(guest.run("ip", "-4", "-j", "addr", "show", "dev", "work0"))
        self.address = links[0]["addr_info"][0]["local"]

    def start(self, path):
        args = ["python3", "-B", self.guest.scratch + "/record-service.py", self.address, str(self.port), path]
        transient(self.guest.state, self.guest.node, self.unit, args)

    def stop(self):
        self.guest.run("sudo", "systemctl", "stop", self.unit, check=False, timeout=10)

    def request(self, value=None, *, local_observer=None):
        command = ["curl", "--noproxy", "*", "--fail", "--silent", "--show-error", "--max-time", "2",
                   f"http://{self.address}:{self.port}/record"]
        if self.observer_address and not local_observer:
            command.extend(["--interface", self.observer_address])
        if value is not None:
            command.extend(["-X", "PUT", "--data-binary", "@-"])
        return ssh(self.guest.state, local_observer or self.observer, shlex.join(command), value, timeout=5)


def recover(authority, directory, source, target, profile, resource, checkpoint, point, current, fence_key, marker, site=None):
    destination = point["replacement"]
    activation = {"volume": point["volume"], "writerEpoch": 2,
                  "uid": int(target.run("id", "-u", "ocean")), "gid": int(target.run("id", "-g", "ocean"))}
    target.record(encode(activation))
    denied = target.checkpoint("activate", check=False)
    require(denied.returncode and b"HTTP 403" in denied.stderr, "staging granted an early writable mount")
    request = {"writerEpoch": current["writerEpoch"], "replacement": destination, "fence": {}, "checkpoint": checkpoint}
    authority.expect(2, 2, "POST", resource + "/transfer", 403, encode(request))
    authority.expect(4, 2, "POST", resource + "/transfer", 403, encode({**request, "replacement": writer(4)}))
    source_service, target_service = site.record_services(source, target) if site else (
        RecordService(source, "farm-1-node-06"), RecordService(target, "farm-1-node-08"))
    image = point["volume"]["volumeId"]
    source.filesystem("serve", image)
    armed = False
    target_active = None
    interlock = "power-" + image
    try:
        source_service.start(source.scratch + "/mount")
        require(eventually(source_service.request, 15) == marker.encode(), "the origin did not serve the checkpointed record")
        if site:
            site.partition()
            site.require_live_origin(source_service, marker)
            still_denied = target.checkpoint("activate", check=False)
            require(still_denied.returncode and b"HTTP 403" in still_denied.stderr,
                    "a WAN partition conferred an early writable mount")
            require(authority.expect(2, 3, "GET", resource, 200) == current, "the partition changed the writer")
        started = time.monotonic()
        armed = True
        observed = json.loads(run([LAB, "interlock", "-state", source.state, "-id", interlock, source.node]))
        if site:
            site.power_off(source.node)
        unchanged = json.loads(run([LAB, "status", "-state", source.state]))
        require(any(item["guest"]["name"] == source.node and not item["running"] and
                    item["powerInterlock"]["id"] == interlock for item in unchanged), "the origin was not persistently fenced")
        restart = [LAB, "up", "-state", source.state, "-profile", profile, "-only", source.node]
        rejected = subprocess.run(restart, capture_output=True, timeout=20)
        require(rejected.returncode and b"is held by power interlock" in rejected.stderr, "the old writer rebooted without releasing the interlock")
        try:
            source_service.request()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("the interlocked origin still serves requests")
        witness = encode({"volume": point["volume"], "writerEpoch": current["writerEpoch"], "writer": current["writer"],
                          "interlockId": observed["id"], "observedAt": observed["poweredOffAt"]})
        request["fence"] = {"attestation": base64.b64encode(witness).decode(), "signature": sign(directory, witness, fence_key)}
        committed = authority.expect(2, 3, "POST", resource + "/transfer", 200, encode(request))
        require(committed["writerEpoch"] == 2 and committed["writer"] == destination and committed["checkpoint"] == point,
                "the committed checkpoint and replacement differ from the staged snapshot")
        wrong_host = target.checkpoint("activate", check=False, config="other-host.json")
        require(wrong_host.returncode and b"replacement farm is not authorized" in wrong_host.stderr, "a different host was able to activate the volume")
        target_active = json.loads(target.checkpoint("activate"))
        target_service.start(target_active["mountPath"])
        require(eventually(target_service.request, 15) == marker.encode(), "the replacement did not serve the checkpointed record")
        recovery_ms = round((time.monotonic() - started) * 1000)
        lag_ms = round((datetime.fromisoformat(observed["poweredOffAt"]) - datetime.fromisoformat(point["capturedAt"])).total_seconds() * 1000)
        require(recovery_ms <= RECOVERY_LIMIT_MS and 0 <= lag_ms <= DATA_LOSS_LIMIT_SECONDS * 1000,
                f"recovery missed the published bounds ({recovery_ms} ms elapsed, {lag_ms} ms checkpoint age)")
        after = secrets.token_hex(32).encode()
        target_service.request(after)
        require(target_service.request() == after, "the replacement did not acknowledge and read back a write")
        target_service.stop()
        target.checkpoint("deactivate")
        require(json.loads(target.checkpoint("activate")) == target_active, "reactivation did not retain the same writer disk")
        target_service.start(target_active["mountPath"])
        require(eventually(target_service.request, 15) == after, "the acknowledged replacement write was lost after remount")
        require(target.filesystem("read", f"{point['imageId']}@{point['snapshotId']}") == marker.encode(),
                "replacement writes changed the original immutable snapshot")
        require(authority.expect(2, 4, "GET", resource, 200) == committed, "a separate witness reports a different writer")
        evidence = {"writerEpoch": 2, "interlockRetained": True, "originRestartRejected": True, "unfencedTransferRejected": True,
                "otherHostCertificateRejected": True,
                "unapprovedTransferRejected": True, "writePreservedAcrossRemount": True, "snapshotStayedImmutable": True,
                "writerRecoveryMilliseconds": recovery_ms, "checkpointAgeMilliseconds": lag_ms,
                "writerRecoveryLimitMilliseconds": RECOVERY_LIMIT_MS, "maxDataLossSeconds": DATA_LOSS_LIMIT_SECONDS}
        if site:
            evidence["siteFailure"] = site.evidence()
            evidence["isolatedWriterServedLocally"] = True
            evidence["partitionDuringActivationRejected"] = True
        return evidence
    finally:
        try:
            target_service.stop()
            if target_active:
                target.checkpoint("deactivate")
                target.run("sudo", "rbd", "rm", "ocean/" + target_active["imageId"])
        finally:
            if armed:
                run([LAB, "release-interlock", "-state", source.state, "-id", interlock, source.node])
                if site:
                    site.restore(source.node)
                else:
                    run([LAB, "up", "-state", source.state, "-profile", profile, "-only", source.node])
                eventually(lambda: source.run("sudo", "true", timeout=5), 55)
                eventually(source.clean_storage, 100)
            source_service.stop()
            source.run("sudo", "umount", source.scratch + "/mount", check=False)
            source.run("sudo", "cryptsetup", "close", image, check=False)
            source.run("sudo", "rbd", "device", "unmap", f"ocean/{image}", check=False)


def enroll(authority, directory, resource, initial):
    trust, keys, fences = {}, {}, {}
    for farm in (1, 2):
        fences[farm], fence = signer(directory, f"farm-{farm}-checkpoint-fence")
        keys[farm], checkpoint = signer(directory, f"farm-{farm}-replica-signer")
        trust[f"farm-{farm}"] = {"fencePublicKey": fence, "checkpointPublicKey": checkpoint}
    policy = encode({"initialWriter": initial, "maxDataLossSeconds": DATA_LOSS_LIMIT_SECONDS, "farms": trust})
    return keys, fences[1], authority.expect(2, 2, "PUT", resource, 200, policy, "admin")


def transfer_on_host(directory, source, target, digest):
    with tempfile.TemporaryFile(dir=directory) as raw:
        subprocess.run(source.command("sudo", "cat", source.scratch + "/encrypted.raw"), stdout=raw, check=True, timeout=120)
        raw.seek(0)
        require(hashlib.file_digest(raw, "sha256").hexdigest() == digest, "source digest did not match the exported bytes")
        raw.seek(0)
        subprocess.run(target.command("sudo", "install", "-m", "0600", "/dev/stdin", target.scratch + "/encrypted.raw"),
                       stdin=raw, check=True, timeout=120)


def exercise(authority, directory, source, target, origin, source_image, target_image, snapshot, source_profile=None, site=None):
    source_fsid = source.run("sudo", "ceph", "fsid").decode().strip()
    target_fsid = target.run("sudo", "ceph", "fsid").decode().strip()
    require(source_fsid and target_fsid and source_fsid != target_fsid, "checkpoint requires two independent Ceph clusters")
    resource = VOLUME_PATH + source_image
    source_writer = {**writer(1), "hostId": source.node}
    target_writer = {**writer(2), "hostId": target.node}
    keys, fence_key, initial = enroll(authority, directory, resource, source_writer)
    key = secrets.token_bytes(32)
    source.prepare(authority, origin, source_writer, keys[1])
    target.prepare(authority, origin, target_writer, keys[2], test_other_host=bool(source_profile))
    source.volume_key(key)
    marker = secrets.token_hex(32)
    source.filesystem("write", source_image, marker)
    volume = {"tenantId": "lab-tenant", "subscriptionId": "lab-subscription", "volumeId": source_image}
    request = {"volume": volume, "replacement": target_writer, "imageId": target_image, "snapshotId": snapshot}
    source.record(encode({**request, "replacement": writer(4)}))
    denied = source.checkpoint("capture", check=False)
    require(denied.returncode and b"403" in denied.stderr, f"an unenrolled replacement was not rejected: {denied.stderr.decode()}")

    source.record(encode(request))
    started = time.monotonic()
    receipt = source.checkpoint("capture")
    capture_ms = round((time.monotonic() - started) * 1000)
    signed = json.loads(receipt)
    attestation = json.loads(base64.b64decode(signed["attestation"]))
    require(attestation["encryptedBytes"] == 128 << 20, "source worker reported an incorrect snapshot size")
    started = time.monotonic()
    if site:
        site.transfer(directory, source, target, attestation["encryptedSHA256"])
    else:
        transfer_on_host(directory, source, target, attestation["encryptedSHA256"])
    transfer_ms = round((time.monotonic() - started) * 1000)
    target.record(receipt)
    target.run("sudo", "python3", "-c", FLIP_BYTE, target.scratch + "/encrypted.raw")
    corrupted = target.checkpoint("stage", check=False)
    require(corrupted.returncode and b"invalid fencing or checkpoint evidence" in corrupted.stderr,
            "the target accepted corrupted ciphertext")
    missing = target.run("sudo", "rbd", "info", f"ocean/{target_image}", check=False)
    require(b"No such file or directory" in missing.stderr, "a corrupted replica was published")
    target.run("sudo", "python3", "-c", FLIP_BYTE, target.scratch + "/encrypted.raw")
    started = time.monotonic()
    staged = json.loads(target.checkpoint("stage"))
    stage_ms = round((time.monotonic() - started) * 1000)
    require(staged["attestation"] == signed["attestation"] and staged["sourceSignature"] == signed["sourceSignature"] and
            len(base64.b64decode(staged["targetSignature"])) == 64, "the target did not sign the same checkpoint")
    require(json.loads(target.checkpoint("stage")) == staged, "retry changed the published checkpoint receipt")
    target.run("sudo", "test", "!", "-e", target.scratch + "/volume.key")
    target.volume_key(key)
    require(target.filesystem("read", f"{target_image}@{snapshot}") == marker.encode(), "the target checkpoint did not preserve the source record")
    require(authority.expect(2, 3, "GET", resource, 200) == initial, "staging changed the writer epoch")
    evidence = {"sourceCephFSID": source_fsid, "targetCephFSID": target_fsid, "encryptedBytes": attestation["encryptedBytes"],
            "encryptedSHA256": attestation["encryptedSHA256"], "captureMilliseconds": capture_ms, "relayMilliseconds": transfer_ms,
            "stageMilliseconds": stage_ms, "writerEpoch": initial["writerEpoch"], "corruptionRejected": True,
            "unapprovedReplacementRejected": True, "receiptReplayPreserved": True, "keyWithheldDuringStaging": True,
            "readOnlyRecordMatched": True}
    if source_profile:
        evidence.update(recover(authority, directory, source, target, source_profile, resource, staged, attestation, initial, fence_key, marker, site))
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path, help="prepared 4x4 lab with three active authority voters")
    parser.add_argument("--source-storage", required=True, type=Path)
    parser.add_argument("--target-storage", required=True, type=Path)
    parser.add_argument("--source-profile", type=Path, help="enable writer failover using this source lab profile")
    args = parser.parse_args()
    state, source_state, target_state = (path.resolve(strict=True) for path in (args.state, args.source_storage, args.target_storage))
    require(len({state, source_state, target_state}) == 3, "use separate states for both storage pools and the witness quorum")
    suffix = secrets.token_hex(6)
    scratch = "/opt/ocean-lab-geo-checkpoint-" + suffix
    source, target = StorageGuest(source_state, SOURCE_NODE, scratch), StorageGuest(target_state, TARGET_NODE, scratch)
    source_image, target_image, snapshot = "vol-" + suffix, "replica-" + suffix, "point-" + suffix
    with tempfile.TemporaryDirectory(prefix="geo-checkpoint-pki-", dir=state) as pki:
        directory = Path(pki)
        lab = LabAuthority(state, directory, relayed_address=HOST_GATEWAY)
        try:
            lab.start()
            with relay(state) as origin:
                proof = exercise(lab, directory, source, target, origin, source_image, target_image, snapshot, args.source_profile)
        finally:
            try:
                lab.close()
            finally:
                try:
                    source.cleanup(source_image, snapshot)
                finally:
                    target.cleanup(target_image, snapshot)
    evidence = state / "evidence"
    evidence.mkdir(mode=0o700, exist_ok=True)
    name = "geo-writer-recovery" if args.source_profile else "geo-checkpoint"
    case = "FED-10" if args.source_profile else "FED-09"
    (evidence / (name + ".json")).write_text(json.dumps(proof, indent=2) + "\n")
    with (evidence / (name + "-measurements.tsv")).open("w", newline="") as output:
        measurements = csv.writer(output, delimiter="\t", lineterminator="\n")
        measurements.writerow(["case", "measurement", "value", "unit"])
        for label, unit in (("encryptedBytes", "bytes"), ("captureMilliseconds", "ms"),
                            ("relayMilliseconds", "ms"), ("stageMilliseconds", "ms"),
                            ("writerRecoveryMilliseconds", "ms"), ("checkpointAgeMilliseconds", "ms")):
            if label in proof:
                measurements.writerow([case, label, proof[label], unit])
    if args.source_profile:
        print(f"Verified an interlocked writer replacement with persistent client writes in {proof['writerRecoveryMilliseconds']} ms.")
    else:
        print("Verified an encrypted checkpoint on independent Ceph pools and read the destination snapshot with the lab tenant key.")


if __name__ == "__main__":
    main()
