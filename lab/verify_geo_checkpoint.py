#!/usr/bin/env python3
"""Copy and verify a native encrypted RBD checkpoint on independent KVM storage pools."""

import argparse
import base64
from contextlib import contextmanager
import csv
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
from verify_geo_recovery_authority import LabAuthority, address, encode, node, signer, writer
from verify_lab_topology import LAB, require


SOURCE_NODE = "farm-1-node-05"
TARGET_NODE = "farm-1-node-07"
HOST_GATEWAY = "10.0.2.2"
VOLUME_PATH = "/ocean/recovery/v1/tenants/lab-tenant/subscriptions/lab-subscription/volumes/"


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
if test "$mode" = write; then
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

    def prepare(self, authority, origin, number, private_key):
        name = f"worker-farm-{number}"
        files = leaf(authority.pki, name, authority.request, "clientAuth", f"URI:spiffe://ocean/farms/farm-{number}")
        config = {"writer": writer(number), "authority": {"origin": origin, "caFile": f"{self.scratch}/ca.pem",
                  "certificateFile": f"{self.scratch}/pki/{name}.pem", "keyFile": f"{self.scratch}/pki/{name}.key"},
                  "storage": {"pool": "ocean", "client": "admin", "cephConfig": "/etc/ceph/ceph.conf",
                              "keyring": "/etc/ceph/ceph.client.admin.keyring", "mountRoot": self.scratch + "/mount"},
                  "signingKeyFile": self.scratch + "/signer.key"}
        files.update({"config.json": encode(config), "ca.pem": authority.request[0].read_bytes(),
                      "signer.key": private_key.read_bytes(),
                      "bin/ocean-geo-checkpoint": (ROOT / "bin/ocean-geo-checkpoint").read_bytes()})
        self.run("sudo", "install", "-d", "-m", "0700", self.scratch)
        upload(self.state, self.node, files, self.scratch, owner="root")

    def checkpoint(self, mode, *, check=True):
        return self.run("sudo", "nice", "-n", "10", self.scratch + "/bin/ocean-geo-checkpoint", "-mode", mode,
                        "-config", self.scratch + "/config.json", "-record", self.scratch + "/record.json",
                        "-data", self.scratch + "/encrypted.raw", check=check)

    def record(self, value):
        self.run("sudo", "install", "-m", "0600", "/dev/stdin", self.scratch + "/record.json", payload=value)

    def volume_key(self, value):
        self.run("sudo", "install", "-m", "0600", "/dev/stdin", self.scratch + "/volume.key", payload=value)

    def filesystem(self, mode, image, *args):
        return self.run("sudo", "bash", "-s", "--", mode, image, self.scratch, *args, payload=FILESYSTEM.encode())

    def cleanup(self, image, snapshot):
        self.run("sudo", "rbd", "snap", "rm", f"ocean/{image}@{snapshot}", check=False, timeout=15)
        self.run("sudo", "rbd", "rm", f"ocean/{image}", check=False, timeout=15)
        self.run("sudo", "rm", "-rf", "--", self.scratch, timeout=15)


def enroll(authority, directory, resource):
    trust, keys = {}, {}
    for farm in (1, 2):
        _, fence = signer(directory, f"farm-{farm}-checkpoint-fence")
        keys[farm], checkpoint = signer(directory, f"farm-{farm}-replica-signer")
        trust[f"farm-{farm}"] = {"fencePublicKey": fence, "checkpointPublicKey": checkpoint}
    policy = encode({"initialWriter": writer(1), "maxDataLossSeconds": 300, "farms": trust})
    return keys, authority.expect(2, 2, "PUT", resource, 200, policy, "admin")


def exercise(authority, directory, source, target, origin, source_image, target_image, snapshot):
    source_fsid = source.run("sudo", "ceph", "fsid").decode().strip()
    target_fsid = target.run("sudo", "ceph", "fsid").decode().strip()
    require(source_fsid and target_fsid and source_fsid != target_fsid, "checkpoint requires two independent Ceph clusters")
    resource = VOLUME_PATH + source_image
    keys, initial = enroll(authority, directory, resource)
    key = secrets.token_bytes(32)
    source.prepare(authority, origin, 1, keys[1])
    target.prepare(authority, origin, 2, keys[2])
    source.volume_key(key)
    marker = secrets.token_hex(32)
    source.filesystem("write", source_image, marker)
    volume = {"tenantId": "lab-tenant", "subscriptionId": "lab-subscription", "volumeId": source_image}
    request = {"volume": volume, "replacement": writer(2), "imageId": target_image, "snapshotId": snapshot}
    source.record(encode({**request, "replacement": writer(4)}))
    denied = source.checkpoint("capture", check=False)
    require(denied.returncode and b"403" in denied.stderr, "an unenrolled replacement was not rejected")

    source.record(encode(request))
    started = time.monotonic()
    receipt = source.checkpoint("capture")
    capture_ms = round((time.monotonic() - started) * 1000)
    signed = json.loads(receipt)
    attestation = json.loads(base64.b64decode(signed["attestation"]))
    require(attestation["encryptedBytes"] == 128 << 20, "source worker reported an incorrect snapshot size")
    started = time.monotonic()
    with tempfile.TemporaryFile(dir=directory) as raw:
        subprocess.run(source.command("sudo", "cat", source.scratch + "/encrypted.raw"), stdout=raw, check=True, timeout=120)
        raw.seek(0)
        require(hashlib.file_digest(raw, "sha256").hexdigest() == attestation["encryptedSHA256"], "source digest did not match the exported bytes")
        raw.seek(0)
        subprocess.run(target.command("sudo", "install", "-m", "0600", "/dev/stdin", target.scratch + "/encrypted.raw"),
                       stdin=raw, check=True, timeout=120)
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
    return {"sourceCephFSID": source_fsid, "targetCephFSID": target_fsid, "encryptedBytes": attestation["encryptedBytes"],
            "encryptedSHA256": attestation["encryptedSHA256"], "captureMilliseconds": capture_ms, "relayMilliseconds": transfer_ms,
            "stageMilliseconds": stage_ms, "writerEpoch": initial["writerEpoch"], "corruptionRejected": True,
            "unapprovedReplacementRejected": True, "receiptReplayPreserved": True, "keyWithheldDuringStaging": True,
            "readOnlyRecordMatched": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path, help="prepared 4x4 lab with three active authority voters")
    parser.add_argument("--source-storage", required=True, type=Path)
    parser.add_argument("--target-storage", required=True, type=Path)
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
                proof = exercise(lab, directory, source, target, origin, source_image, target_image, snapshot)
        finally:
            lab.close()
            source.cleanup(source_image, snapshot)
            target.cleanup(target_image, snapshot)
    evidence = state / "evidence"
    evidence.mkdir(mode=0o700, exist_ok=True)
    (evidence / "geo-checkpoint.json").write_text(json.dumps(proof, indent=2) + "\n")
    with (evidence / "geo-checkpoint-measurements.tsv").open("w", newline="") as output:
        measurements = csv.writer(output, delimiter="\t", lineterminator="\n")
        measurements.writerow(["case", "measurement", "value", "unit"])
        for label, unit in (("encryptedBytes", "bytes"), ("captureMilliseconds", "ms"),
                            ("relayMilliseconds", "ms"), ("stageMilliseconds", "ms")):
            measurements.writerow(["FED-09", label, proof[label], unit])
    print("Verified an encrypted checkpoint on independent Ceph pools and read the destination snapshot with the lab tenant key.")


if __name__ == "__main__":
    main()
