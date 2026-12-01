#!/usr/bin/env python3
"""Verify live private RDP admission and personal SMB access from each desktop."""

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from region import ARM, DEST, NODES, OPERATOR, ROOT, VIP, ca, leaf, run, ssh, upload
from verify_operations import wait_api
from verify_workplace_debian import GUEST
from verify_workplace_desktop_placement import private_ssh
from verify_workplace_tenants import POLICY


GUEST_CONFIG = "/etc/ocean-desktop"
SESSION_PROGRAM = "/usr/local/libexec/ocean-workplace-session"
RELAY_ADDRESS = "10.84.56.61"
RELAY_PORT = 18446


def seed(state):
    path = state / "workplace-desktop-signing.key"
    if not path.exists():
        key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as target:
            target.write(key)
    return path.read_bytes()


def native_guests(state, scope, desktops, signing):
    local = state / "workplace-desktop-pki"
    local.mkdir(exist_ok=True, mode=0o700)
    hardware = state / "enrollment-pki"
    authority = (hardware / "host-enrollment.pem", hardware / "host-enrollment.key")
    public = Ed25519PrivateKey.from_private_bytes(signing).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    bindings, configurations = [], {}
    for vm in desktops:
        name = vm["name"]
        material = leaf(local, name, authority, "clientAuth")
        certificate = material[f"pki/{name}.pem"]
        machine = vm["vmUUID"].replace("-", "")
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.decode())).hexdigest()
        bindings.append({"tenantId": scope["tenantId"], "subscriptionId": scope["subscriptionId"],
                         "machineId": machine, "desktopId": vm["desktop"], "certificateSha256": fingerprint})
        conf = {"machineId": machine, "publicKey": base64.b64encode(public).decode(), "native": {
            "region": f"https://{ARM}:{RELAY_PORT}", "caFile": f"{GUEST_CONFIG}/ca.pem",
            "certificateFile": f"{GUEST_CONFIG}/guest.pem", "keyFile": f"{GUEST_CONFIG}/guest.key",
        }}
        configurations[vm["name"]] = {f"{GUEST_CONFIG}/guest.json": json.dumps(conf).encode(),
                                      f"{GUEST_CONFIG}/guest.pem": certificate,
                                      f"{GUEST_CONFIG}/guest.key": material[f"pki/{name}.key"]}
    return bindings, configurations


def region_admission(state, scope, desktops):
    signing = seed(state)
    bindings, settings = native_guests(state, scope, desktops, signing)
    policy = {"signingKeyFile": f"{DEST}/pki/workplace-desktop-signing.key",
              "gateways": list(NODES)[:2], "nativeGuests": bindings}
    for node in NODES:
        config = json.loads(ssh(state, node, f"sudo cat {DEST}/api.json"))
        if config["region"].get("desktopLaunch") == policy:
            continue
        config["region"]["desktopLaunch"] = policy
        upload(state, node, {"api.json": json.dumps(config).encode(), "pki/workplace-desktop-signing.key": signing}, DEST)
        ssh(state, node, "sudo systemctl restart ocean-api.service")
        wait_api(state, node)
    # The private observer exposes the regional TLS endpoint to these test
    # guests. End-to-end TLS and the per-desktop certificate remain in use.
    relay = shlex.join(["sudo", "systemd-run", "--collect", "--unit=ocean-workplace-rdp-relay", "--property=Nice=10",
                        "/usr/bin/socat", f"TCP-LISTEN:{RELAY_PORT},bind={RELAY_ADDRESS},fork,reuseaddr", f"TCP:{VIP}:443"])
    ssh(state, GUEST, "sudo systemctl is-active --quiet ocean-workplace-rdp-relay.service || " + relay)
    return settings


def configure_guest(ssh_command, files, ingress, member):
    def guest(command, payload=None, timeout=25):
        return run([*ssh_command, command], payload, timeout=timeout)

    def stage(path, contents, mode):
        setup = shlex.join(["sudo", "sh", "-c", f"umask 077; cat > {path}; chmod {mode} {path}"])
        guest(setup, contents)

    guest(f"sudo install -d -m 0700 {GUEST_CONFIG} && sudo install -d -m 0755 /usr/libexec/ocean /usr/local/libexec")
    files[f"{GUEST_CONFIG}/ca.pem"] = ingress
    for path, contents in files.items():
        stage(path, contents, "0600")
    stage("/usr/libexec/ocean/ocean-desktop-guest", (ROOT / "bin/ocean-desktop-guest").read_bytes(), "0755")
    program = (ROOT / "lab/workplace_desktop_session.sh").read_bytes()
    stage(SESSION_PROGRAM, program, "0755")
    default = f"#!/bin/sh\nexec {SESSION_PROGRAM} {shlex.quote(member['server'])}\n"
    stage("/etc/skel/.xsession", default.encode(), "0755")
    new_hosts = f"{RELAY_ADDRESS} {ARM}\n{member['privateIPv4']} {member['server']}\n"
    if new_hosts not in guest("cat /etc/hosts").decode():
        guest("sudo sh -c 'cat >> /etc/hosts'", new_hosts.encode())
    path = "/etc/pam.d/xrdp-sesman"
    prior = guest(f"sudo cat {path}")
    if b"-mode require-native" not in prior:
        stack, session = b"@include common-auth\n", b"@include common-session\n"
        if prior.count(stack) != 1 or prior.count(session) != 1:
            raise RuntimeError("the disposable desktop does not have Debian's expected XRDP PAM stack")
        files = ROOT / "packaging/debian"
        combined = prior.replace(stack, (files / "ocean-desktop-pam").read_bytes() + stack)
        combined = combined.replace(session, session + (files / "ocean-desktop-pam-session").read_bytes())
        stage(path, combined, "0644")
    fingerprint = guest("sudo systemctl restart xrdp-sesman xrdp && "
                        "sudo openssl x509 -in /etc/xrdp/cert.pem -noout -fingerprint -sha256").decode()
    return fingerprint.strip().split("=", 1)[1].replace(":", "").lower()


def login(state, client, vm, account, password, pin, allowed, limit):
    def guest(command):
        return run([*client, command], timeout=8).decode().strip()

    user = account["userPrincipalName"]
    passwd = guest(shlex.join(["getent", "passwd", user])).split(":")
    home = Path(passwd[5])
    if passwd[0] != user or not home.is_relative_to("/home") or ".." in home.parts:
        raise RuntimeError("SSSD did not resolve the signed-in workforce home directory")
    proof = shlex.quote(str(home / ".ocean-workplace/proof.tsv"))
    guest(f"sudo rm -f -- {proof}")
    since = guest("date +%s.%N")
    command = ["timeout", "-k", "2s", "18s", "xvfb-run", "-a", "xfreerdp3", f"/v:{vm['address']}:3389",
               f"/u:{user}", "/from-stdin:force", "/sec:tls", "/cert:fingerprint:sha256:"+pin, "/size:800x600", "/log-level:WARN"]
    command = shlex.join(command) + '; status=$?; test "$status" -eq 0 || test "$status" -eq 124'
    started = time.monotonic()
    remote = (password + "\n").encode()
    with ThreadPoolExecutor(max_workers=1) as background:
        connection = background.submit(ssh, state, GUEST, command, remote, timeout=28)
        observed = ""
        while time.monotonic()-started < limit/1000 and not connection.done():
            observed = guest(shlex.join(["sudo", "sh", "-c", f"test ! -f {proof} || cat {proof}"]))
            if observed:
                break
            time.sleep(0.3)
        elapsed = round((time.monotonic()-started)*1000)
        connection.result()
    journal = guest("sudo journalctl --no-pager -o cat -u xrdp-sesman --since=" + shlex.quote("@"+since))
    request = "Received system login request from xrdp for user: " + user
    if request not in journal or "authentication success" not in journal:
        raise RuntimeError("the joined desktop did not authenticate the native RDP login")
    if allowed:
        expected = re.escape(user + "\t" + account["role"] + "-personal\t")
        if "pam_acct_mgmt failed" in journal or not re.fullmatch(expected+"[0-9a-f]{64}", observed) or elapsed > limit:
            raise RuntimeError("the assigned native desktop did not deliver the personal Kerberos SMB checkpoint")
    elif observed or "pam_acct_mgmt failed" not in journal:
        raise RuntimeError("the crossed RDP login did not receive an explicit admission denial")
    return {"desktop": vm["name"], "role": account["role"], "allowed": allowed, "personalSMB": bool(observed),
            "elapsedMilliseconds": elapsed, "limitMilliseconds": limit}


def verify(state):
    evidence = state / "evidence"
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    desktops = json.loads((evidence / "workplace-desktop-placement.json").read_text())["desktops"]
    shares = json.loads((evidence / "workplace-files.json").read_text())
    accounts = {item["role"]: item for item in scope["accounts"]}
    fixture = (state / "workplace-fixture").read_text().strip()
    employees = json.loads(ssh(state, OPERATOR, shlex.join(["cat", fixture])))["employees"]
    limit = json.loads(POLICY.read_text())["desktopInteractiveMilliseconds"]
    configs = region_admission(state, scope, desktops)
    key = (state / "desktop-image/known_hosts").read_text().split()
    ingress = ca(state / "region-pki", "ingress-ca")[0].read_bytes()
    observed = []
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-rdp-") as name:
        known_hosts = Path(name) / "known_hosts"
        known_hosts.write_text("workplace-image " + " ".join(key[1:3]) + "\n")
        for vm in desktops:
            client = private_ssh(state, vm["address"], known_hosts)
            pin = configure_guest(client, configs[vm["name"]], ingress, shares["member"])
            for role, account in accounts.items():
                observed.append(login(state, client, vm, account, employees[role]["password"], pin, vm["role"] == role, limit))
    (evidence / "workplace-desktop-smb.json").write_text(json.dumps({"observations": observed}, indent=2) + "\n")
    print("Both native RDP sessions used their signed-in Kerberos identity on the assigned personal share and rejected crossed assignments.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
