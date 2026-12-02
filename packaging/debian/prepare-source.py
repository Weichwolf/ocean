#!/usr/bin/env python3
"""Build a Debian source package from an exact Git revision and the Go lock."""

import argparse
import io
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", args.commit + "^{commit}"],
        cwd=ROOT, text=True).strip()
    archive = subprocess.check_output(["git", "archive", commit], cwd=ROOT)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="ocean-source-") as scratch:
        source = Path(scratch) / "ocean-agent"
        source.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
            bundle.extractall(source, filter="data")
        epoch = subprocess.check_output(["dpkg-parsechangelog", "-S", "Timestamp"], cwd=source, text=True).strip()
        subprocess.run(["go", "mod", "verify"], cwd=source, check=True)
        subprocess.run(["go", "mod", "vendor"], cwd=source, check=True)
        (source / "SOURCE_COMMIT").write_text(commit + "\n")
        subprocess.run(["dpkg-source", "--build", str(source)], cwd=output,
                       env=dict(os.environ, SOURCE_DATE_EPOCH=epoch), check=True)
    print(f"Staged the Debian source for {commit} in {output}")


if __name__ == "__main__":
    main()
