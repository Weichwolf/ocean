"""Deploy a disposable, approved federation mesh on the four-farm KVM lab."""

from concurrent.futures import ThreadPoolExecutor
import json
import shlex
import tempfile

from region import DEST as REGION, ROOT, Farm, ca, leaf, run, ssh, unit, upload
from verify_farm_pairing import FARMS, PAIR_PORT, PATHS, farm_name, overlay
from verify_geo_ingress import HOST, ORIGIN, ORIGIN_PORT, PORT, WORKLOAD_MTU, ZONE


DEST = "/opt/ocean-geo-mesh"
DISCOVERY = "mesh.ocean.test"
CLIENT_FARMS = (3, 4)
ORIGIN_FARMS = (1, 2)
GATEWAYS = tuple((farm, path) for farm in FARMS for path in PATHS)
ROUTING_PACKAGES = ("/usr/sbin/bird", "/usr/bin/wg", "/usr/sbin/nft")


def node(farm, index):
    return f"{farm_name(farm)}-node-{index:02d}"


def gateway(farm, path):
    return node(farm, PATHS.index(path) + 1)


def work(farm, tail):
    return f"10.232.{farm}.{tail}"


def exports(farm):
    return work(farm, 0) + "/24"


def discovery_name(farm):
    return f"{farm_name(farm)}.{DISCOVERY}"


def policy(farm):
    paths = lambda peer: {path: f"{overlay(path, peer)}:{PAIR_PORT}" for path in PATHS}
    return {"farm": farm_name(farm), "dnsName": discovery_name(farm), "exports": [exports(farm)], "localPaths": paths(farm),
            "peers": {farm_name(peer): {"dnsName": discovery_name(peer), "imports": [exports(peer)], "paths": paths(peer)}
                      for peer in FARMS if peer != farm}}


def routing(farm):
    region = Farm(farm)
    return {"policy": policy(farm), "farmAS": 64512 + farm, "fabricAS": 64700 + farm,
            "peerAS": {farm_name(peer): 64512 + peer for peer in FARMS if peer != farm},
            "fabricNetwork": region.subnet + ".0/24", "fabricLink": "mgmt0", "exportLinks": ["work0"],
            "routers": [region.nodes[node(farm, 3)]], "preferredPath": PATHS[0],
            "gateways": {path: {"fabricAddress": region.nodes[gateway(farm, path)], "wireGuardLink": "mesh0"} for path in PATHS}}


def install_units(state, guest, files, services, *, verify_bird=False):
    upload(state, guest, files, DEST)
    names = " ".join(services)
    check = f"sudo /usr/sbin/bird -p -c {DEST}/routing.conf && " if verify_bird else ""
    ssh(state, guest, check + f"sudo install -m 0644 {DEST}/units/*.service /etc/systemd/system/ && "
        f"sudo systemctl daemon-reload && sudo systemctl enable {names} && sudo systemctl restart --no-block {names}")


def prepare_packages(state, guest):
    installed = " && ".join(f"test -x {name}" for name in ROUTING_PACKAGES)
    ssh(state, guest, f"if ! ( {installed} ); then sudo apt-get -qq update && "
        "sudo env DEBIAN_FRONTEND=noninteractive apt-get -yqq --no-install-recommends install bird2 wireguard-tools nftables; fi && "
        "sudo systemctl disable --now bird.service", timeout=220)


def wg_public_key(state, guest):
    return ssh(state, guest, f"sudo install -d '{DEST}/pki' && "
               f"sudo sh -ec 'umask 077; test -s {DEST}/pki/mesh.key || wg genkey > {DEST}/pki/mesh.key; "
               f"wg pubkey < {DEST}/pki/mesh.key'").decode().strip()


def wg_script(farm, path, public, wan):
    commands = [
        "#!/bin/sh", "set -eu", "ip link show mesh0 >/dev/null 2>&1 || ip link add mesh0 type wireguard",
        f"ip address replace {overlay(path, farm)}/32 dev mesh0",
        "for peer in $(wg show mesh0 peers); do wg set mesh0 peer \"$peer\" remove; done",
    ]
    args = ["wg", "set", "mesh0", "listen-port", "51820", "private-key", f"{DEST}/pki/mesh.key"]
    for peer in FARMS:
        if peer != farm:
            args.extend(["peer", public[peer, path], "endpoint", f"{wan[peer, path]}:51820",
                         "allowed-ips", f"{overlay(path, peer)}/32,{exports(peer)}", "persistent-keepalive", "10"])
    commands.extend([shlex.join(args), f"ip link set mesh0 mtu {WORKLOAD_MTU} up"])
    commands.extend(f"ip route replace {overlay(path, peer)}/32 dev mesh0" for peer in FARMS if peer != farm)
    commands.extend([f"ip link set work0 mtu {WORKLOAD_MTU}",
                     "sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.conf.mgmt0.rp_filter=2 "
                     "net.ipv4.conf.work0.rp_filter=2 net.ipv4.conf.mesh0.rp_filter=2",
                     "nft delete table ip ocean_lab_mesh 2>/dev/null || true", f"nft -f {DEST}/forward.nft"])
    return ("\n".join(commands) + "\n").encode()


def forwarding(farm):
    remote = ", ".join(exports(peer) for peer in FARMS if peer != farm)
    return f"""table ip ocean_lab_mesh {{
  chain forward {{
    type filter hook forward priority 0; policy accept;
    iifname "mgmt0" oifname "mesh0" ip saddr {exports(farm)} ip daddr {{ {remote} }} accept
    iifname "mesh0" oifname "work0" ip saddr {{ {remote} }} ip daddr {exports(farm)} accept
    iifname "mesh0" drop
    oifname "mesh0" drop
  }}
}}
""".encode()


def discovery_dns(path, address):
    peer_records = "\n".join(f"host-record={discovery_name(farm)},{overlay(lane, farm)}" for farm, lane in GATEWAYS)
    return f"""port=5353
no-resolv
no-hosts
bind-interfaces
listen-address={address}
auth-server=ns-{path}.{DISCOVERY},mgmt0
auth-zone={DISCOVERY},10.245.0.0/16
{peer_records}
""".encode()


def render_routing(cfg, *choice):
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json") as spec:
        json.dump(cfg, spec)
        spec.flush()
        return run([ROOT / "bin/ocean-federation-routes", "-config", spec.name, *choice])


def deploy_routing(state, pki, wan):
    guests = [gateway(farm, path) for farm, path in GATEWAYS] + [node(farm, 3) for farm in FARMS]
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda guest: prepare_packages(state, guest), guests))
        public = dict(zip(GATEWAYS, pool.map(lambda pair: wg_public_key(state, gateway(*pair)), GATEWAYS), strict=True))
    authority = ca(pki, "federation")
    binary = (ROOT / "bin/ocean-federation").read_bytes()
    def files_for_gateway(farm, path):
        region, guest = Farm(farm), gateway(farm, path)
        identity = f"{region.name}-{path}"
        storage = (state / region.pki_dir / "storage-ca.pem", state / region.pki_dir / "storage-ca.key")
        configuration = {"listenAddress": f"{overlay(path, farm)}:{PAIR_PORT}", "path": path, "policy": policy(farm),
                         "dnsServers": [f"{ip}:5353" for ip in list(region.nodes.values())[:2]],
                         "tls": {"certificateFile": f"{DEST}/pki/{identity}.pem", "keyFile": f"{DEST}/pki/{identity}.key",
                                 "clientCAFile": f"{DEST}/pki/federation.pem"},
                         "etcd": {"endpoints": [f"https://{ip}:2379" for ip in region.nodes.values()],
                                  "caFile": f"{REGION}/pki/storage-ca.pem", "certificateFile": f"{DEST}/pki/{identity}-store.pem",
                                  "keyFile": f"{DEST}/pki/{identity}-store.key"}}
        mesh_unit = f"""[Unit]
Wants=network-online.target
After=network-online.target
Before=ocean-mesh-routing.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={DEST}/bin/wireguard-setup
[Install]
WantedBy=multi-user.target
""".encode()
        files = {"bin/ocean-federation": binary, "bin/wireguard-setup": wg_script(farm, path, public, wan),
                 "forward.nft": forwarding(farm), "discovery.conf": discovery_dns(path, region.nodes[guest]),
                 "pki/federation.pem": authority[0].read_bytes(), "federation.json": json.dumps(configuration).encode(),
                 "routing.conf": render_routing(routing(farm), "-path", path), "units/ocean-mesh-link.service": mesh_unit,
                 "units/ocean-mesh-dns.service": unit(f"/usr/sbin/dnsmasq --keep-in-foreground --conf-file={DEST}/discovery.conf"),
                 "units/ocean-mesh-federation.service": unit(f"/usr/bin/nice -n 10 {DEST}/bin/ocean-federation -config {DEST}/federation.json",
                                                            "ocean", "network-online.target ocean-mesh-routing.service ocean-mesh-dns.service")}
        files.update(leaf(pki, identity, authority, "serverAuth,clientAuth", f"DNS:{discovery_name(farm)},URI:spiffe://ocean/farms/{region.name}"))
        files.update(leaf(pki, identity + "-store", storage, "clientAuth"))
        return guest, files

    def router(farm):
        guest = node(farm, 3)
        address = Farm(farm).nodes[guest]
        files = {"routing.conf": render_routing(routing(farm), "-router", address),
                 "units/ocean-mesh-path-mtu.service": f"""[Unit]
Wants=network-online.target
After=network-online.target
Before=ocean-mesh-routing.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip link set work0 mtu {WORKLOAD_MTU}
[Install]
WantedBy=multi-user.target
""".encode()}
        return guest, files

    deploy = [(files_for_gateway(*pair), ["ocean-mesh-link", "ocean-mesh-dns", "ocean-mesh-federation"]) for pair in GATEWAYS]
    deploy += [(router(farm), ["ocean-mesh-path-mtu"]) for farm in FARMS]
    def configure(job):
        (guest, files), services = job
        files["units/ocean-mesh-routing.service"] = unit(f"/usr/sbin/bird -f -c {DEST}/routing.conf -s /run/ocean-mesh-bird.ctl")
        install_units(state, guest, files, [*services, "ocean-mesh-routing"], verify_bird=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(configure, deploy))


def edge_address(farm, index=0):
    return f"10.233.{farm}.{10 + index}"


def edge_vrrp(farm, index):
    return f"""global_defs {{
  script_user root
  enable_script_security
}}
vrrp_script check_https {{
  script "/usr/bin/systemctl is-active --quiet ocean-geo-edge.service"
  interval 1
}}
vrrp_instance GEO_HTTPS {{
  state BACKUP
  interface customer0
  virtual_router_id 52
  priority {120 if index == 1 else 100}
  nopreempt
  advert_int 1
  unicast_src_ip {edge_address(farm, index)}
  unicast_peer {{
    {edge_address(farm, 3 - index)}
  }}
  virtual_ipaddress {{
    {edge_address(farm)}/24 dev customer0
  }}
  track_script {{
    check_https
  }}
}}
""".encode()


def deploy_edge(state, pki, front_ca, origin_cas, farm, index):
    guest, address = node(farm, index), edge_address(farm)
    resolver = edge_address(farm, index)
    name = f"edge-{farm}-{index}"
    certificate = leaf(pki, name, front_ca, "serverAuth", f"DNS:{HOST}")
    configuration = {"policy": policy(farm), "listen": f"{address}:{PORT}", "sourceIPv4": work(farm, 10 + index),
                     "hostname": HOST, "certificateFile": f"{DEST}/pki/edge.key", "healthPath": "/readyz",
                     "origins": {farm_name(peer): {"address": f"{work(peer, 13)}:{ORIGIN_PORT}",
                                                   "caFile": f"{DEST}/pki/{authority[0].name}"
                                                   } for peer, authority in origin_cas.items()}}
    files = {"bin/ocean-geo-ingress": (ROOT / "bin/ocean-geo-ingress").read_bytes(), "edge.json": json.dumps(configuration).encode(),
             "pki/edge.key": certificate[f"pki/{name}.pem"] + certificate[f"pki/{name}.key"],
             "edge-vrrp.conf": edge_vrrp(farm, index), "edge-sysctl.conf": b"net.ipv4.ip_nonlocal_bind=1\n",
             "edge-dns.conf": f"""no-resolv
no-hosts
bind-interfaces
listen-address={resolver}
auth-server=ns{index}.{ZONE},customer0
auth-zone={ZONE},10.233.{farm}.0/24
auth-ttl=60
auth-sec-servers=ns{3 - index}.{ZONE}
host-record={HOST},{address}
host-record=ns1.{ZONE},{edge_address(farm, 1)}
host-record=ns2.{ZONE},{edge_address(farm, 2)}
""".encode()}
    files.update({f"pki/{cert.name}": cert.read_bytes() for cert, _ in origin_cas.values()})
    upload(state, guest, files, DEST)
    ssh(state, guest, f"{DEST}/bin/ocean-geo-ingress -config {DEST}/edge.json > $HOME/ocean-geo-edge.cfg && "
        f"sudo install -m 0644 $HOME/ocean-geo-edge.cfg {DEST}/edge.conf && rm $HOME/ocean-geo-edge.cfg && "
        f"/usr/sbin/haproxy -c -f {DEST}/edge.conf && "
        f"sudo install -m 0644 {DEST}/edge-sysctl.conf /etc/sysctl.d/90-ocean-geo-edge.conf && "
        f"sudo sysctl -q -p /etc/sysctl.d/90-ocean-geo-edge.conf")
    install_units(state, guest, {
        "units/ocean-geo-edge.service": unit(f"/usr/bin/nice -n 10 /usr/sbin/haproxy -db -f {DEST}/edge.conf", "ocean"),
        "units/ocean-geo-edge-dns.service": unit(f"/usr/sbin/dnsmasq --keep-in-foreground --conf-file={DEST}/edge-dns.conf"),
        "units/ocean-geo-edge-vip.service": unit(f"/usr/sbin/keepalived --vrrp --dont-fork --log-console --use-file {DEST}/edge-vrrp.conf "
                                                 f"--pid=/run/ocean-geo-edge.pid --vrrp_pid=/run/ocean-geo-edge-vrrp.pid",
                                                 after="network-online.target ocean-geo-edge.service"),
    }, ["ocean-geo-edge", "ocean-geo-edge-dns", "ocean-geo-edge-vip"])


def deploy_service(state, pki):
    front_ca = ca(pki, "front")
    origin_cas = {farm: ca(pki, f"origin-ca-{farm}") for farm in ORIGIN_FARMS}
    clients = ",".join(f"10.233.{farm}.101" for farm in CLIENT_FARMS)
    for farm, authority in origin_cas.items():
        name = f"origin-{farm}"
        files = leaf(pki, name, authority, "serverAuth", f"DNS:{HOST}")
        files["origin.py"] = ORIGIN.encode()
        files["units/ocean-geo-origin.service"] = unit(f"/usr/bin/nice -n 10 /usr/bin/python3 -B {DEST}/origin.py {work(farm, 13)} "
                                                       f"{DEST}/pki/{name}.pem {DEST}/pki/{name}.key {farm_name(farm)} {HOST} {clients}", "ocean")
        install_units(state, node(farm, 3), files, ["ocean-geo-origin"])

    for farm in CLIENT_FARMS:
        for index in (1, 2):
            deploy_edge(state, pki, front_ca, origin_cas, farm, index)
        customer = f"{farm_name(farm)}-customer"
        upload(state, customer, {"pki/front.pem": front_ca[0].read_bytes()}, DEST)
        ssh(state, customer, f"sudo resolvectl dns customer0 {edge_address(farm, 1)} {edge_address(farm, 2)} && "
            f"sudo resolvectl domain customer0 '~{ZONE}'")
