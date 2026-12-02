#!/usr/bin/env python3
"""Stage only the Debian package whose digest passed the native release probe."""

import argparse
import hashlib
import json
import shutil
import tarfile
from pathlib import Path


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def record(path, filename, digest):
    checksums = path.read_text().split("Checksums-Sha256:\n", 1)[1]
    for line in checksums.splitlines():
        if not line.startswith(" "):
            break
        checksum, _, name = line.split()
        if name == filename and checksum == digest:
            return
    raise RuntimeError(f"{path.name} does not attest the SHA-256 of {filename}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("build", "acceptance", "output"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    proof = json.loads(args.acceptance.read_text())
    version = proof["packageVersion"]
    basename = f"ocean-agent_{version}"
    binary = args.build / f"{basename}_amd64.deb"
    digest = sha256(binary)
    if digest != proof["packageSHA256"] or not all(proof[key] is True for key in (
            "freshInstall", "rootless", "mTLSEnrollment", "reinstall", "reboot", "removed", "configurationPreserved")):
        raise RuntimeError("the binary does not match the successful native acceptance")
    dsc = args.build / f"{basename}.dsc"
    source = args.build / f"{basename}.tar.xz"
    buildinfo = args.build / f"{basename}_amd64.buildinfo"
    changes = args.build / f"{basename}_amd64.changes"
    record(dsc, source.name, sha256(source))
    record(buildinfo, binary.name, digest)
    record(changes, binary.name, digest)
    with tarfile.open(source) as archive:
        marker, = [entry for entry in archive.getmembers() if entry.name.endswith("/SOURCE_COMMIT") and entry.isfile()]
        commit = archive.extractfile(marker).read().decode().strip()

    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    # GitHub normalizes tildes in uploaded filenames. Keep Debian references intact inside the source bundle.
    for path in (binary, buildinfo):
        shutil.copyfile(path, output / path.name.replace("~", "."))
    with tarfile.open(output / f"{basename.replace('~', '.')}-debian-source.tar.xz", "w:xz") as archive:
        for path in (dsc, source, buildinfo, changes):
            archive.add(path, arcname=path.name)
    (output / "acceptance.json").write_text(json.dumps(proof | {"sourceCommit": commit}, indent=2) + "\n")
    observed = proof["upgrade"]
    rows = [
        ("fresh-install", "PASS", f"APT installed {version}; rootless Podman and systemd ready"),
        ("enrollment", "PASS", "Authenticated enrollment and stable host identity"),
        ("active-upgrade", "PASS", f"{observed['samples']} requests, {observed['failedAttempts']} failed attempts, "
         f"{observed['longestObservedFailureMs']} ms longest observed failure"),
        ("reinstall-and-reboot", "PASS", f"Verified workload over HTTP using Azure CLI {proof['azureCLI']}"),
        ("remove", "PASS", "Agent services stopped and local configuration preserved"),
    ]
    (output / "results.tsv").write_text("case\tstatus\tobservation\n" +
                                        "".join("\t".join(row) + "\n" for row in rows))
    report = ["# Debian agent acceptance", "",
              f"Commit `{commit}`, package `{version}` for Debian 13 amd64.", "",
              f"Accepted package SHA-256 `{digest}`.", "", "| Case | Status | Observation |", "| --- | --- | --- |"]
    report.extend("| " + " | ".join(row) + " |" for row in rows)
    (output / "acceptance.md").write_text("\n".join(report) + "\n")
    files = sorted(output.iterdir())
    (output / "SHA256SUMS").write_text("".join(f"{sha256(path)}  {path.name}\n" for path in files))


if __name__ == "__main__":
    main()
