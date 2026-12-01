#!/usr/bin/env python3
"""Qualify customer and management continuity before and after KVM farm expansion."""

import argparse
import json
from pathlib import Path

from verify_geo_kvm_mesh import verify as verify_mesh
from verify_geo_quorums import EXPANDED, SMALL, verify as verify_expansion
from verify_lab_topology import require


def verify(state, package):
    print("Checking customer continuity on four three-node farms.", flush=True)
    initial = verify_mesh(state, SMALL)
    print("Enrolling one new node per farm and checking regional management failover.", flush=True)
    enrollment = verify_expansion(state, package)
    print("Repeating the mesh and customer faults on four four-node farms.", flush=True)
    expanded = verify_mesh(state, EXPANDED, configure=False)
    require(initial["pairRecords"] == expanded["pairRecords"], "expansion replaced a durable farm pairing")
    return {"beforeExpansion": initial, "enrollmentAndQuorums": enrollment, "afterExpansion": expanded}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--package", type=Path, required=True)
    args = parser.parse_args()
    state = args.state.resolve(strict=True)
    proof = verify(state, args.package.resolve(strict=True))
    directory = state / "evidence"
    directory.mkdir(mode=0o700, exist_ok=True)
    (directory / "geo-continuity.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("Verified the same durable federation through expansion, gateway and WAN failures, and origin farm loss.")


if __name__ == "__main__":
    main()
