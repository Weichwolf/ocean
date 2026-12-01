#!/usr/bin/env python3
"""Verify acknowledged writes and crossed ACL denials using native SMB3 and Kerberos."""

import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def connection(config, account):
    member, controller = config["member"], config["controller"]
    realm = config["domain"].upper()
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-smb-") as directory:
        private = Path(directory)
        cache = "FILE:" + str(private / "kerberos")
        kerberos = private / "krb5.conf"
        kerberos.write_text(f"[libdefaults]\n default_realm = {realm}\n rdns = false\n"
                            f" dns_lookup_kdc = false\n[realms]\n {realm} = {{\n  kdc = {controller}\n }}\n")
        environment = {"KRB5_CONFIG": str(kerberos), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        principal = account["userPrincipalName"].split("@", 1)[0] + "@" + realm
        subprocess.run(["kinit", "-c", cache, principal], input=account["password"]+"\n", text=True,
                       capture_output=True, env=environment, check=True, timeout=10)

        def connect(share, command):
            args = ["smbclient", f"//{member['server']}/{share}", "-I", member["privateIPv4"],
                    "--use-kerberos=required", "--use-krb5-ccache=" + cache, "--client-protection=encrypt",
                    "-m", "SMB3", "-t", "5", "-c", command]
            return subprocess.run(args, capture_output=True, timeout=10, env=environment)

        yield private, connect


def probe(config):
    results = []
    for account in config["accounts"]:
        started = time.monotonic()
        with connection(config, account) as (private, connect):
            source = private / "source"
            marker = "ocean-probe-" + secrets.token_hex(12)
            source.write_bytes(secrets.token_bytes(4096))
            expected, denied = (next(item["name"] for item in config["shares"] if (item["role"] == account["role"]) == allowed)
                                for allowed in (True, False))
            restored = private / "readback"
            outcome = connect(expected, f"put {source} {marker}; get {marker} {restored}")
            if outcome.returncode or not restored.is_file() or source.read_bytes() != restored.read_bytes():
                raise RuntimeError("the assigned workforce account could not read back its acknowledged SMB write")
            foreign = connect(denied, "ls")
            if not foreign.returncode or b"NT_STATUS_ACCESS_DENIED" not in foreign.stdout + foreign.stderr:
                raise RuntimeError("the workforce principal did not receive an explicit denial on the crossed share")
            elapsed = round((time.monotonic()-started)*1000)
            if elapsed > config["limitMilliseconds"]:
                raise RuntimeError("the known native SMB grant and denial did not complete within the declared limit")
            results.append({"role": account["role"], "share": expected, "marker": marker,
                            "sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "crossedShareDenied": True,
                            "elapsedMilliseconds": elapsed, "limitMilliseconds": config["limitMilliseconds"]})
    return results


def checkpoint(config):
    observation = config["checkpoint"]
    with connection(config, config["account"]) as (private, connect):
        path = private / "restored"
        result = connect(observation["share"], f"get {observation['marker']} {path}")
        if result.returncode or not path.is_file():
            raise RuntimeError("the active Samba service did not return the retained checkpoint")
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        if checksum != observation["sha256"]:
            raise RuntimeError("the active Samba service returned a different checkpoint")
    return {"sameCheckpoint": True}


if __name__ == "__main__":
    inputs = json.load(sys.stdin)
    print(json.dumps(checkpoint(inputs) if "checkpoint" in inputs else probe(inputs)))
