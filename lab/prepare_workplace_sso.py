#!/usr/bin/env python3
"""Configure both native Keycloak replicas for the managed workplace directory."""

import argparse
import json
import os
import secrets
import shlex
from pathlib import Path

from keycloak import ACCOUNT, DEST as KEYCLOAK, REPLICAS, RUNTIME, SERVICE, provider_health
from prepare_storage_provider import WORKERS
from region import DEST, NODES, OAUTH, ca, eventually, leaf, ssh, upload
from verify_enrollment import agent_command
from verify_operations import wait_api


CONTROLLER_SCRIPT = r"""
import json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0, "/usr/local/lib/ocean-directory")
from controller import STATE, directory_settings, read_checkpoint
from domain_join import open_directory, replace
from samba import enable_net_export_keytab
from samba.net import Net
from samba.param import LoadParm

settings = directory_settings()
root = read_checkpoint(STATE / "controller.json", settings)
if sys.argv[1] == "trust":
    sys.stdout.buffer.write((root / "private/tls/ca.pem").read_bytes())
    raise SystemExit
inputs = json.load(sys.stdin)
if settings["writer"] != int(os.environ["OCEAN_AD_CONTROLLER"]):
    raise RuntimeError("configure credentials only on the authorized directory writer")
config = root / "etc/smb.conf"
database = open_directory(config)
service = "HTTP/" + inputs["issuerHost"]

def provision(name, password):
    records = database.search(base=database.domain_dn(), expression="(sAMAccountName="+name+")", attrs=["sAMAccountName"])
    if not records:
        database.newuser(name, password)
        records = database.search(base=database.domain_dn(), expression="(sAMAccountName="+name+")", attrs=["sAMAccountName"])
    account, = records
    return account.dn

provision("ocean-sso-reader", inputs["reader"])
identity = provision("OceanWebSso", inputs["service"])
replace(database, identity, **{"servicePrincipalName": service, "msDS-SupportedEncryptionTypes": "24"})
with tempfile.TemporaryDirectory(prefix="ocean-workplace-keytab-") as temporary:
    keytab = Path(temporary) / "service.keytab"
    enable_net_export_keytab()
    parameters = LoadParm()
    parameters.load(str(config))
    Net(None, parameters).export_keytab(samdb=database, keytab=str(keytab),
                                      principal=service+"@"+settings["domain"].upper(), only_current_keys=True)
    sys.stdout.buffer.write(keytab.read_bytes())
"""


def controllers(state, scope):
    result = {}
    for peer in scope["controllers"]:
        target = f"OCEAN_AD_ADDRESS={peer['privateIPv4']}"
        identity = f"OCEAN_AD_DIRECTORY_ID={scope['directoryId']}"
        for worker in WORKERS:
            entries = agent_command(state, worker, "podman", "ps", "--format", "{{.Names}}").decode().splitlines()
            for entry in entries:
                environment = agent_command(state, worker, "podman", "inspect", "--format",
                                            "{{range .Config.Env}}{{println .}}{{end}}", entry).decode().splitlines()
                if target in environment and identity in environment:
                    result[peer["dnsName"]] = worker, entry
    if len(result) != 2:
        raise RuntimeError("both managed directory containers must be present for LDAPS trust setup")
    return result


def directory_exec(state, worker, container, script, action, payload=None):
    command = shlex.join(["podman", "exec", "-i", container, "/usr/bin/python3", "-c", script, action])
    prefix = 'cd /; uid=$(id -u ocean-agent); sudo runuser -u ocean-agent -- env XDG_RUNTIME_DIR="/run/user/$uid" '
    return ssh(state, worker, prefix + command, payload, timeout=35)


def provision(state, scope):
    private = state / "workplace-sso.secret"
    if not private.exists():
        with os.fdopen(os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            json.dump({name: "Oc9-"+secrets.token_urlsafe(32) for name in ("reader", "service")}, stream)
    secrets_by_role = json.loads(private.read_text())
    placements = controllers(state, scope)

    def container(peer, action, payload=None):
        worker, name = placements[peer["dnsName"]]
        return directory_exec(state, worker, name, CONTROLLER_SCRIPT, action, payload)

    peers = scope["controllers"]
    writer = next(peer for peer in peers if peer["writer"])
    material = secrets_by_role | {"issuerHost": OAUTH}
    keytab = container(writer, "provision", json.dumps(material).encode())
    roots = {f"truststores/ocean-workplace-{index}.pem": container(peer, "trust") for index, peer in enumerate(peers)}
    return secrets_by_role["reader"].encode(), keytab, roots


def configure_keycloak(state, scope, keytab, roots):
    realm = scope["domain"].upper()
    peers = scope["controllers"]
    hosts = "".join(f"{peer['privateIPv4']} {peer['dnsName']}\n" for peer in peers)
    configuration = (f"[libdefaults]\n default_realm = {realm}\n dns_lookup_kdc = false\n"
                     f" rdns = false\n[realms]\n {realm} = {{\n" +
                     "".join(f"  kdc = {peer['dnsName']}\n" for peer in peers) + " }\n").encode()
    for node, address in zip(REPLICAS, ("10.84.56.60/26", "10.84.56.62/26"), strict=True):
        ssh(state, node, f"sudo ip address replace {address} dev work0")
        ssh(state, node, f"sudo install -d -m 0750 -o {ACCOUNT} {RUNTIME}/data && "
            f"sudo install -d -m 0755 {RUNTIME}/conf/truststores")
        if ssh(state, node, "cat /etc/hosts").decode().count(hosts) == 0:
            ssh(state, node, "sudo sh -c 'cat >> /etc/hosts'", hosts.encode())
        upload(state, node, roots, f"{RUNTIME}/conf", ACCOUNT)
        upload(state, node, {"workplace-krb5.conf": configuration, "workplace-keytab.secret": keytab}, KEYCLOAK, ACCOUNT)
        update = f"""set -eu
grep -Fq 'java.security.krb5.conf={KEYCLOAK}/workplace-krb5.conf' {KEYCLOAK}/environment.secret ||
    sed -i '/^JAVA_OPTS_APPEND=/s|"$| -Djava.security.krb5.conf={KEYCLOAK}/workplace-krb5.conf"|' {KEYCLOAK}/environment.secret
systemctl restart {SERVICE}
"""
        ssh(state, node, "sudo sh -s", update.encode())
        eventually(lambda: provider_health(state, node), 140)


def browser_tls(state):
    pki = state / "region-pki"
    authority = ca(pki, "workplace-browser-ca", "rsa:3072")
    bundle = (pki / "ingress-ca.pem").read_bytes() + authority[0].read_bytes()
    for node in NODES:
        material = {"pki/ingress-ca.pem": bundle}
        if node in REPLICAS:
            name = node + "-workplace-browser"
            keypair = leaf(pki, name, authority, "serverAuth", f"DNS:{OAUTH}", "rsa:2048")
            material["pki/oauth-ingress.key"] = keypair[f"pki/{name}.pem"] + keypair[f"pki/{name}.key"]
        upload(state, node, material, DEST)
        if node in REPLICAS:
            ssh(state, node, f"sudo /usr/sbin/haproxy -c -f {DEST}/haproxy.cfg && sudo systemctl restart ocean-gateway.service")
    upload(state, "farm-1-operator", {"pki/ingress-ca.pem": bundle}, DEST)
    return authority, bundle


def prepare(state, desktop_application=None):
    scope = json.loads((state / "evidence/workplace-directory.json").read_text())["directory"]
    sids = {account["groupSID"].rsplit("-", 1)[0] for account in scope["accounts"]}
    domain_sid, = sids
    reader, keytab, roots = provision(state, scope)
    configure_keycloak(state, scope, keytab, roots)
    authority, bundle = browser_tls(state)
    directory = {"directoryId": scope["directoryId"], "domainSid": domain_sid,
                 "connectors": ["ldaps://" + peer["dnsName"] + ":636" for peer in scope["controllers"]],
                 "readerSecretFile": f"{DEST}/workplace-reader.secret", "kerberosKeytab": f"{KEYCLOAK}/workplace-keytab.secret"}
    if desktop_application:
        directory["desktopApplicationId"] = desktop_application
    for node in NODES:
        api = json.loads(ssh(state, node, f"sudo cat {DEST}/api.json"))
        api["identity"]["onboarding"].setdefault("webDirectories", {})[scope["tenantId"]] = directory
        upload(state, node, {"api.json": json.dumps(api).encode(), "workplace-reader.secret": reader}, DEST)
        ssh(state, node, "sudo systemctl restart ocean-api.service")
        wait_api(state, node)
    print("Both Keycloak replicas trust the private directory and have the tenant HTTP service keytab.", flush=True)
    return authority, bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--desktop-application")
    args = parser.parse_args()
    prepare(args.state.resolve(strict=True), args.desktop_application)


if __name__ == "__main__":
    main()
