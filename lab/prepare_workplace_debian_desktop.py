#!/usr/bin/env python3
"""Prepare a private Debian RDP image for the workplace VM catalog."""

import argparse
import hashlib
import json
import shutil
import socket
import subprocess
from pathlib import Path

from region import ROOT, eventually, run


FIRMWARE = Path("/usr/share/OVMF")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare(directory, image):
    directory.mkdir(mode=0o700)
    key, disk, firmware = (directory / name for name in ("ssh", "working.qcow2", "firmware.fd"))
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key])
    run(["qemu-img", "convert", "-O", "qcow2", image, disk])
    run(["qemu-img", "resize", disk, "8G"])
    shutil.copyfile(FIRMWARE / "OVMF_VARS_4M.fd", firmware)
    private = key.with_suffix(".pub").read_text().strip()
    (directory / "user-data").write_text("#cloud-config\nssh_authorized_keys:\n  - " + private + "\n")
    (directory / "meta-data").write_text("instance-id: workplace-desktop-image\nlocal-hostname: workplace-desktop\n")
    seed = directory / "seed.img"
    run(["cloud-localds", seed, directory / "user-data", directory / "meta-data"])
    with socket.socket() as endpoint:
        endpoint.bind(("127.0.0.1", 0))
        port = endpoint.getsockname()[1]
    command = [
        "nice", "-n", "10", "qemu-system-x86_64", "-accel", "kvm", "-cpu", "host", "-machine", "q35",
        "-m", "1536", "-smp", "2", "-display", "none", "-monitor", "none",
        "-serial", f"file:{directory / 'console.log'}",
        "-drive", f"if=pflash,format=raw,readonly=on,file={FIRMWARE / 'OVMF_CODE_4M.fd'}",
        "-drive", f"if=pflash,format=raw,file={firmware}",
        "-drive", f"if=ide,format=qcow2,file={disk}", "-drive", f"if=ide,format=raw,readonly=on,media=cdrom,file={seed}",
        "-nic", f"user,model=e1000e,hostfwd=tcp:127.0.0.1:{port}-:22",
    ]
    host_file = directory / "known_hosts"
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o", "StrictHostKeyChecking=yes",
           "-o", f"UserKnownHostsFile={host_file}", "-i", key, "-p", str(port), "debian@127.0.0.1"]
    with (directory / "qemu.log").open("wb") as log, subprocess.Popen(command, stdout=log, stderr=log) as guest:
        try:
            host_file.write_bytes(eventually(lambda: run(["ssh-keyscan", "-T", "3", "-t", "ed25519", "-p", str(port), "127.0.0.1"]), 100))
            eventually(lambda: run([*ssh, "cloud-init status --wait"], timeout=20), 100)
            setup = (ROOT / "lab/prepare_debian_desktop.sh").read_bytes()
            run([*ssh, "sudo sh -s"], setup, timeout=300)
            # These are specialized copies of one fixture. Let systemd derive
            # a per-VM machine ID from the native DMI UUID when first booted.
            run([*ssh, "sudo cp /dev/null /etc/machine-id && sudo systemctl poweroff --no-block"], timeout=10)
            if guest.wait(60) != 0:
                raise RuntimeError("the Debian image guest did not shut down cleanly")
        finally:
            if guest.poll() is None:
                guest.terminate()
    raw = directory / "disk.raw"
    run(["qemu-img", "convert", "-O", "raw", disk, raw], timeout=120)
    evidence = {"imageSHA256": digest(raw), "firmwareSHA256": digest(firmware), "sizeGiB": 8, "osType": "Linux"}
    (directory / "image.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print("Prepared the digest-pinned Debian desktop disk and UEFI variables.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.destination.resolve(), args.image.resolve(strict=True))


if __name__ == "__main__":
    main()
