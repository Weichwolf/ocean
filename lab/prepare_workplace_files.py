#!/usr/bin/env python3
"""Join and enroll the native workplace SMB file service."""

import argparse
import json
import secrets
import shlex
from pathlib import Path
from uuid import uuid4

from prepare_storage_provider import DEST as AGENT, WORKERS
from prepare_workplace_sso import controllers, directory_exec
from region import DEST, NODES, ROOT, ssh, upload
from verify_operations import wait_api
from verify_workplace_debian import GUEST


PACKAGE_SETUP = r"""set -eu
apt-get -qq update
DEBIAN_FRONTEND=noninteractive apt-get -yqq --no-install-recommends install \
    samba winbind libnss-winbind krb5-user cifs-utils keyutils acl quota
apt-get clean
systemctl disable --now smbd winbind nmbd
for database in passwd group; do
    if ! grep -Eq "^$database:.*[[:space:]]winbind([[:space:]]|$)" /etc/nsswitch.conf; then
        sed -i "/^$database:/s/$/ winbind/" /etc/nsswitch.conf
    fi
done
for name in smbd winbind; do
    install -d "/etc/systemd/system/$name.service.d"
    printf '%s\n' '[Service]' 'Nice=10' > "/etc/systemd/system/$name.service.d/70-ocean-workplace.conf"
done
systemctl daemon-reload
"""

JOIN = """set -eu
umask 077
identity=$1
writer=$2
authority=$3
host=$4
if net ads testjoin -S "$writer" >/dev/null 2>&1; then exit 0; fi
private=$(mktemp -d /run/ocean-workplace-smb-XXXXXX)
trap 'rm -r -- "$private"' EXIT
realm=${identity#*@}
export KRB5_CONFIG="$private/krb5.conf"
printf '%s\n' '[libdefaults]' "default_realm = $realm" 'rdns = false' 'dns_lookup_kdc = false' \
    '[realms]' "$realm = {" "kdc = $authority" '}' > "$KRB5_CONFIG"
export KRB5CCNAME="FILE:$private/join"
kinit "$identity"
net ads join -S "$writer" --option="password server=$writer" --option="dns hostname=$host" --no-dns-updates \
    --use-kerberos=required --use-krb5-ccache="$KRB5CCNAME"
kdestroy
unset KRB5CCNAME
for attempt in $(seq 1 8); do
    if net ads testjoin -S "$writer" --option="password server=$writer"; then exit 0; fi
    sleep 2
done
exit 1
"""


BOOTSTRAP_OPERATOR = r"""
import json, re, sys, time
sys.path.insert(0, "/usr/local/lib/ocean-directory")
from controller import STATE, directory_settings, is_writer, read_checkpoint
from domain_join import open_directory, principal, replace, transaction
from samba import unix2nttime

config = directory_settings()
if not is_writer(config) or not re.fullmatch(r"ad\.workplace-[0-9a-f]{10}\.ocean\.test", config["domain"]):
    raise RuntimeError("the bootstrap account requires the writer of a disposable workplace domain")
root = read_checkpoint(STATE / "controller.json", config)
database = open_directory(root / "etc/smb.conf")
request = json.load(sys.stdin)
name = request["name"]
if not re.fullmatch(r"wpfileinit[0-9a-f]{8}", name):
    raise RuntimeError("invalid disposable SMB bootstrap account")
if sys.argv[1] == "open":
    with transaction(database):
        database.newuser(name, request["password"])
        user = principal(database, name, "distinguishedName")
        replace(database, user.dn, accountExpires=unix2nttime(int(time.time())+180))
        database.add_remove_group_members("Domain Admins", [name], add_members_operation=True)
elif sys.argv[1] == "close":
    user = principal(database, name, "distinguishedName")
    if user:
        database.delete(user.dn)
    if principal(database, name, "distinguishedName"):
        raise RuntimeError("the disposable bootstrap account was not removed")
else:
    raise RuntimeError("unknown disposable account operation")
"""


def prepare(state):
    evidence = state / "evidence"
    path = evidence / "workplace-smb-member.json"
    if path.exists():
        return json.loads(path.read_text())
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    label = state / "workplace-smb-bootstrap-name"
    hostname = label.read_text().strip() if label.exists() else "WFILES" + uuid4().hex[:8].upper()
    address = "10.84.56.54"
    name = hostname.lower() + "." + scope["domain"]
    writer = next(peer for peer in scope["controllers"] if peer["writer"])
    domain_sid, = {entry["groupSID"].rsplit("-", 1)[0] for entry in scope["accounts"]}
    netbios = scope.get("netbiosName") or "W" + scope["domain"].split(".")[1].removeprefix("workplace-").upper()
    membership = {"dnsDomain": scope["domain"], "netbiosDomain": netbios, "domainSid": domain_sid,
                  "serverName": hostname, "address": address, "shares": []}
    node = WORKERS[0]
    ssh(state, node, "sudo sh -s", PACKAGE_SETUP.encode(), timeout=270)
    ssh(state, node, f"sudo ip address del {address}/26 dev work0 2>/dev/null || true; "
        "ip link show workplace-files >/dev/null 2>&1 || sudo ip link add link work0 name workplace-files type macvlan mode bridge; "
        f"sudo ip link set workplace-files up && sudo ip address replace {address}/26 dev workplace-files")
    resolvers = shlex.join(["sudo", "resolvectl", "dns", "workplace-files", *[peer["privateIPv4"] for peer in scope["controllers"]]])
    dns_domain = shlex.join(["sudo", "resolvectl", "domain", "workplace-files", "~"+scope["domain"]])
    ssh(state, node, resolvers + " && " + dns_domain + " && sudo resolvectl default-route workplace-files no")
    private_dns = "".join(f"{peer['privateIPv4']} {peer['dnsName']}\n" for peer in scope["controllers"])
    ssh(state, node, "sudo sh -c 'cat >> /etc/hosts'", private_dns.encode())
    realm = scope["domain"].upper()
    kerberos = (f"[libdefaults]\n default_realm = {realm}\n rdns = false\n dns_lookup_kdc = true\n"
                f"[domain_realm]\n .{scope['domain']} = {realm}\n {scope['domain']} = {realm}\n"
                f"[realms]\n {realm} = {{\n" + "".join(f"  kdc = {peer['dnsName']}\n" for peer in scope["controllers"]) + " }\n")
    upload(state, node, {"smb-krb5.conf": kerberos.encode(), "smb-member.json": json.dumps(membership).encode(),
                         "bin/ocean-smb-member": (ROOT / "bin/ocean-smb-member").read_bytes()}, AGENT)
    if not label.exists():
        saved = "/var/lib/ocean-smb/private.failed-" + uuid4().hex[:12]
        ssh(state, node, "if sudo test -d /var/lib/ocean-smb/private; then "
            f"sudo mv -T /var/lib/ocean-smb/private {saved}; fi")
    ssh(state, node, f"sudo install -m 0644 {AGENT}/smb-krb5.conf /etc/krb5.conf && "
        f"sudo {AGENT}/bin/ocean-smb-member -config {AGENT}/smb-member.json")
    controller, container = controllers(state, scope)[writer["dnsName"]]
    operator = {"name": "wpfileinit"+uuid4().hex[:8], "password": "Oc9-"+secrets.token_urlsafe(32)}
    directory_exec(state, controller, container, BOOTSTRAP_OPERATOR, "open", json.dumps(operator).encode())
    try:
        command = shlex.join(["sudo", "sh", "-c", JOIN, "--", operator["name"]+"@"+realm,
                              writer["dnsName"], writer["privateIPv4"], name])
        ssh(state, node, command, (operator["password"] + "\n").encode(), timeout=75)
        label.write_text(hostname + "\n")
    finally:
        directory_exec(state, controller, container, BOOTSTRAP_OPERATOR, "close", json.dumps({"name": operator["name"]}).encode())
    storage = json.loads(ssh(state, node, f"sudo cat {AGENT}/storage.json"))
    storage["mountRoot"] = "/srv/ocean-smb/volumes"
    upload(state, node, {"smb-storage.json": json.dumps(storage).encode()}, AGENT)
    binding = {"tenantId": scope["tenantId"], "subscriptionId": scope["subscriptionId"], "hostId": node, "member": membership}
    for replica in NODES:
        configuration = json.loads(ssh(state, replica, f"sudo cat {DEST}/api.json"))
        configuration["region"]["smbMembers"] = [binding]
        upload(state, replica, {"api.json": json.dumps(configuration).encode()}, DEST)
        ssh(state, replica, "sudo systemctl restart ocean-api.service")
        wait_api(state, replica)
    ssh(state, node, "sudo systemctl enable --now ocean-smb-agent.service")
    ssh(state, GUEST, "sudo sh -c 'cat >> /etc/hosts'", f"{address} {name}\n".encode())
    output = {"server": name, "privateIPv4": address, "host": node, "secureChannel": True, "bootstrapAccountRemoved": True}
    path.write_text(json.dumps(output, indent=2) + "\n")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    print(json.dumps(prepare(parser.parse_args().state.resolve(strict=True))))


if __name__ == "__main__":
    main()
