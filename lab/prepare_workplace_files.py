#!/usr/bin/env python3
"""Join and enroll the native workplace SMB file service."""

import argparse
import json
import shlex
from pathlib import Path
from uuid import uuid4

from prepare_storage_provider import DEST as AGENT, WORKERS
from prepare_workplace_sso import controllers, directory_exec
from region import DEST, NODES, OPERATOR, ROOT, ssh, upload
from verify_operations import wait_api
from verify_workplace_debian import GUEST
from verify_workplace_tenants import client_join


PACKAGE_SETUP = r"""set -eu
apt-get -qq update
DEBIAN_FRONTEND=noninteractive apt-get -yqq --no-install-recommends install \
    samba winbind libnss-winbind krb5-user adcli cifs-utils keyutils acl quota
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
machine=$5
metadata=$6
domain=$7
if net ads testjoin -S "$writer" >/dev/null 2>&1; then exit 0; fi
private=$(mktemp -d /run/ocean-workplace-smb-XXXXXX)
trap 'rm -r -- "$private"' EXIT
realm=${identity#*@}
export KRB5_CONFIG="$private/krb5.conf"
printf '%s\n' '[libdefaults]' "default_realm = $realm" 'rdns = false' 'dns_lookup_kdc = false' \
    '[realms]' "$realm = {" "kdc = $authority" '}' > "$KRB5_CONFIG"
adcli join --domain "$domain" --domain-controller "$writer" --login-user "${identity%@*}" \
    --computer-name "$machine" --host-fqdn "$host" --service-name cifs --host-keytab "$private/member.keytab" \
    --show-password --show-details --stdin-password > "$private/member.adcli"
/usr/bin/python3 -B "$(dirname "$metadata")/workplace_smb_membership.py" "$private" "$metadata"
net offlinejoin requestodj "loadfile=$private/member.odj"
for attempt in $(seq 1 8); do
    if net ads testjoin -S "$writer" --option="password server=$writer"; then exit 0; fi
    sleep 2
done
exit 1
"""


DIRECTORY_IDENTITY = r"""
import json, sys
from uuid import UUID
from ldb import SCOPE_BASE
from samba.dcerpc.security import dom_sid
from samba.ndr import ndr_unpack

sys.path.insert(0, "/usr/local/lib/ocean-directory")
from controller import STATE, directory_settings, is_writer, read_checkpoint
from domain_join import open_directory

config = directory_settings()
if not is_writer(config) or config["domain"] != sys.argv[1]:
    raise RuntimeError("the SMB member must use the assigned directory writer")
root = read_checkpoint(STATE / "controller.json", config)
database = open_directory(root / "etc/smb.conf")
entry, = database.search(base=database.domain_dn(), scope=SCOPE_BASE, attrs=["objectGUID", "objectSid"])
print(json.dumps({"domainGuid": str(UUID(bytes_le=bytes(entry["objectGUID"][0]))),
                  "domainSid": str(ndr_unpack(dom_sid, bytes(entry["objectSid"][0])))}))
"""


def prepare(state):
    evidence = state / "evidence"
    path = evidence / "workplace-smb-member.json"
    if path.exists():
        return json.loads(path.read_text())
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    label = state / "workplace-smb-bootstrap-name"
    if not label.exists():
        label.write_text("WFILES" + uuid4().hex[:8].upper() + "\n")
    hostname = label.read_text().strip()
    address = "10.84.56.54"
    name = hostname.lower() + "." + scope["domain"]
    writer = next(peer for peer in scope["controllers"] if peer["writer"])
    domain_sid, = {entry["groupSID"].rsplit("-", 1)[0] for entry in scope["accounts"]}
    netbios = scope.get("netbiosName") or "W" + scope["domain"].split(".")[1].removeprefix("workplace-").upper()
    membership = {"dnsDomain": scope["domain"], "netbiosDomain": netbios, "domainSid": domain_sid,
                  "serverName": hostname, "address": address, "shares": []}
    node, container = controllers(state, scope)[writer["dnsName"]]
    if node not in WORKERS:
        raise RuntimeError("the directory writer is outside the enrolled workplace file workers")
    ssh(state, node, "sudo sh -s", PACKAGE_SETUP.encode(), timeout=270)
    ssh(state, node, f"sudo ip address del {address}/26 dev work0 2>/dev/null || true; "
        "ip link show workplace-files >/dev/null 2>&1 || sudo ip link add link work0 name workplace-files type macvlan mode bridge; "
        f"sudo ip link set workplace-files up && sudo ip address replace {address}/26 dev workplace-files")
    resolvers = shlex.join(["sudo", "resolvectl", "dns", "workplace-files", *[peer["privateIPv4"] for peer in scope["controllers"]]])
    dns_domain = shlex.join(["sudo", "resolvectl", "domain", "workplace-files", "~"+scope["domain"]])
    ssh(state, node, resolvers + " && " + dns_domain + " && sudo resolvectl default-route workplace-files no")
    realm = scope["domain"].upper()
    kerberos = (f"[libdefaults]\n default_realm = {realm}\n rdns = false\n dns_lookup_kdc = true\n"
                f"[domain_realm]\n .{scope['domain']} = {realm}\n {scope['domain']} = {realm}\n"
                f"[realms]\n {realm} = {{\n" + "".join(f"  kdc = {peer['dnsName']}\n" for peer in scope["controllers"]) + " }\n")
    identity = json.loads(directory_exec(state, node, container, DIRECTORY_IDENTITY, scope["domain"]))
    if identity["domainSid"] != domain_sid:
        raise RuntimeError("the directory identity does not match the workforce security groups")
    identity.update(domain=scope["domain"], netbios=netbios, machine=hostname, controller=writer["dnsName"],
                    controllerAddress=writer["privateIPv4"])
    upload(state, node, {"smb-krb5.conf": kerberos.encode(), "smb-member.json": json.dumps(membership).encode(),
                         "smb-membership.json": json.dumps(identity).encode(),
                         "workplace_smb_membership.py": (ROOT / "lab/workplace_smb_membership.py").read_bytes(),
                         "bin/ocean-smb-member": (ROOT / "bin/ocean-smb-member").read_bytes()}, AGENT)
    ssh(state, node, f"sudo install -m 0644 {AGENT}/smb-krb5.conf /etc/krb5.conf && "
        f"sudo {AGENT}/bin/ocean-smb-member -config {AGENT}/smb-member.json")
    handoff = f"/tmp/ocean-workplace-file-join-{uuid4().hex[:12]}.secret"

    def authorize(phase):
        return client_join(state, hostname, handoff, phase)

    try:
        authorization = authorize("join")
        request = json.loads(ssh(state, OPERATOR, shlex.join(["cat", handoff])))
        command = shlex.join(["sudo", "sh", "-c", JOIN, "--", authorization["userPrincipalName"],
                              writer["dnsName"], writer["privateIPv4"], name, hostname, f"{AGENT}/smb-membership.json",
                              scope["domain"]])
        ssh(state, node, command, (request["password"] + "\n").encode(), timeout=75)
    except Exception as failure:
        try:
            authorize("close-join")
        except Exception as cleanup:
            failure.add_note(f"closing the SMB machine join authorization also failed: {cleanup}")
        raise
    authorize("close-join")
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
    output = {"server": name, "privateIPv4": address, "host": node, "secureChannel": True, "joinAuthorizationClosed": True}
    path.write_text(json.dumps(output, indent=2) + "\n")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    print(json.dumps(prepare(parser.parse_args().state.resolve(strict=True))))


if __name__ == "__main__":
    main()
