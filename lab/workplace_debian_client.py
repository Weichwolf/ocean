#!/usr/bin/env python3
"""Join and inspect the disposable Debian workplace client."""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def run(*args, password=None):
    # The commands consume fixture credentials on stdin. Their output stays on
    # this guest until the verified, credential-free result is returned.
    result = subprocess.run(args, input=None if password is None else password + "\n", capture_output=True,
                            text=True, timeout=25, env=dict(os.environ, LC_ALL="C"))
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed with exit {result.returncode}")
    return result.stdout


def configure(config):
    domain = config["domain"]
    ips = [entry["privateIPv4"] for entry in config["controllers"]]
    interface = config.get("interface", "work0")
    source = next(line.split(":", 1)[1].strip() for line in run("networkctl", "status", interface, "--no-pager").splitlines()
                  if line.strip().startswith("Network File:"))
    dropin = Path("/etc/systemd/network") / (Path(source).name + ".d")
    dropin.mkdir(exist_ok=True)
    fixed = f"\n[Address]\nAddress={config['address']}\n" if "address" in config else ""
    (dropin / "90-ocean-workplace.conf").write_text(
        "[Network]\n" + "".join(f"DNS={address}\n" for address in ips) + f"Domains=~{domain}\n" + fixed)
    run("networkctl", "reload")
    run("networkctl", "reconfigure", interface)
    for controller in config["controllers"]:
        for _ in range(6):
            try:
                records = run("dig", "+time=1", "+tries=1", "+short", "@" + controller["privateIPv4"],
                              f"_ldap._tcp.dc._msdcs.{domain}", "SRV")
            except RuntimeError:
                records = ""
            if controller["dnsName"] + "." in records:
                break
            time.sleep(1)
        else:
            raise RuntimeError("a native controller did not answer its directory service record")
    Path("/etc/krb5.conf").write_text(f"[libdefaults]\ndefault_realm = {domain.upper()}\ndns_lookup_kdc = true\nrdns = false\n")
    sssd = Path("/etc/sssd/sssd.conf")
    sssd.touch(mode=0o600)
    sssd.chmod(0o600)
    sssd.write_text(f"[sssd]\nservices = nss, pam\ndomains = {domain}\n\n[domain/{domain}]\n"
                    f"id_provider = ad\nauth_provider = ad\nad_domain = {domain}\n"
                    "ad_server = " + ", ".join(entry["dnsName"] for entry in config["controllers"]) +
                    "\nuse_fully_qualified_names = true\ncache_credentials = false\n")


def exercise(action, config):
    domain = config["domain"]
    writer = next(controller["dnsName"] for controller in config["controllers"] if controller["writer"])
    if action == "join":
        configure(config)
        machine = config["machine"].lower() + "." + domain
        run("hostnamectl", "set-hostname", machine)
        run("adcli", "join", "--domain", domain, "--domain-controller", writer, "--computer-name", config["machine"],
            "--host-fqdn", machine, "--login-user", config["joinPrincipal"].split("@", 1)[0], "--stdin-password",
            password=config["joinPassword"])
        run("systemctl", "enable", "--now", "sssd.service")
        return {"joinedMachine": config["machine"]}
    if action == "desktop":
        configure(config)
        run("pam-auth-update", "--enable", "sss", "--enable", "mkhomedir")
        Path("/etc/skel/.xsession").write_text("exec openbox-session\n")
    run("adcli", "testjoin", "--domain", domain, "--domain-controller", writer)
    groups = {role: run("getent", "group", f"{role}-staff@{domain}").split(":")[2] for role in config["employees"]}
    authenticated = []
    for role, employee in config["employees"].items():
        account = f"{role}@{domain}"
        identity = set(run("id", "-G", account).split())
        if {group for group in groups.values() if group in identity} != {groups[role]}:
            raise RuntimeError("the Debian domain identity has incorrect workplace group grants")
        with tempfile.TemporaryDirectory(prefix="ocean-workplace-ticket-") as cache:
            principal = f"{role}@{domain.upper()}"
            ticket = "FILE:" + str(Path(cache) / "credential")
            run("kinit", "-c", ticket, principal, password=employee["password"])
            if f"Default principal: {principal}" not in run("klist", "-c", ticket):
                raise RuntimeError("the fresh Debian Kerberos ticket identifies another workforce account")
            run("kdestroy", "-c", ticket)
        authenticated.append({"userPrincipalName": account, "group": role + "-staff", "freshKerberos": True})
    return {"machineSecureChannel": True, "staff": authenticated}


if __name__ == "__main__":
    print(json.dumps(exercise(sys.argv[1], json.load(sys.stdin))))
