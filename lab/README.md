# Rootless ocean development lab

Use a Debian host with access to `/dev/kvm`, a Debian generic AMD64 QCOW2 cloud image, QEMU, cloud-image-utils, VDE, and OpenSSH. The launcher runs QEMU with hardware acceleration and adjusts its niceness by +10. Node disks use QCOW2 overlays over the supplied image. The launcher keeps the image path and SHA-256 digest in the local state and checks them when the lab starts again.

## Start and inspect guests

```sh
make build
OCEAN_LAB_STATE=$(mktemp -d /tmp/ocean-lab.XXXXXX)
OCEAN_LAB_IMAGE="$HOME/.cache/ocean/images/debian-13-generic-amd64.qcow2"

./bin/ocean-lab plan -profile lab/profiles/single-farm-3.yaml
./bin/ocean-lab up -state "$OCEAN_LAB_STATE" -profile lab/profiles/single-farm-3.yaml -image "$OCEAN_LAB_IMAGE"
./bin/ocean-lab status -state "$OCEAN_LAB_STATE"
./bin/ocean-lab ssh -state "$OCEAN_LAB_STATE" farm-1-node-01 -- 'cloud-init status --wait'
```

`status` reports the QEMU process state. Use the guest's cloud-init status for boot readiness. The launcher generates an SSH key for the lab and supplies it through a private NoCloud seed. SSH forwarding is bound to the host loopback address. Use `stop` with an inventoried guest name to simulate sudden loss of one guest. Use `down` to stop QEMU and the VDE switches while retaining the state and guest disks. [QEMU monitor command](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#qapidoc-89)

```sh
./bin/ocean-lab down -state "$OCEAN_LAB_STATE"
```

Use `ocean-lab shutdown -state "$OCEAN_LAB_STATE"` to stop the lab between
acceptance profiles. It waits for the guests to flush their data and power
off before stopping the switches.

## Profiles and networking

The `single-farm-3` and `scale-16` profiles use the same addresses and hardware identities for the first three nodes. Run `up` with the larger profile in the same state directory to add nodes. The `geo-4x3` and `geo-4x4` profiles work the same way for four farms. Three nodes per farm carry the control-plane role and two carry the gateway role. Each farm also has separate operator and customer clients.

Every farm has its own VDE management, workload, and customer segments. The four-farm profiles add two separate VDE segments for the WAN gateway paths. The operator client attaches to management, and the customer client attaches to the customer segment. The client bootstrap interfaces provide only loopback SSH access. Ocean nodes also have bootstrap egress for package and image downloads. Guests with a management interface resolve their farm's `arm.farm-N.ocean.test` and `id.farm-N.ocean.test` names to `10.231.N.10` using data in the NoCloud seed. This address is reserved for the management virtual IP.

Copy a profile to customize node sizing. Overrides use the guest name printed by `plan`. Start a separate lab directory to adopt changes to an existing guest's declared sizing or interfaces.

```yaml
farms: 1
nodesPerFarm: 3
defaults:
  memoryMiB: 1024
  vcpus: 1
overrides:
  farm-1-node-03:
    memoryMiB: 2048
    vcpus: 2
```

The launcher checks requested memory for new guests against host `MemAvailable` and retains the memory headroom specified by `-reserve-mib`. The default is 2048 MiB. Record measured host headroom, CPU allocation, and disk use for acceptance runs. The lab provisions the guests, addresses, and network segments used by the protocol. Product readiness, quorum, join, and workload results come from the corresponding acceptance checks on a deployed ocean build.

### Four-farm management and enrollment

Start `geo-4x3` in a new private state directory. Deploy a regional
management stack for each farm and supply the pinned etcd archive. Each
deployment creates independent peer, client, and ingress trust roots, a
three-voter quorum, and the farm's management address and DNS servers.

```sh
make deb-agent
./bin/ocean-lab up -state "$OCEAN_LAB_STATE" -profile lab/profiles/geo-4x3.yaml -image "$OCEAN_LAB_IMAGE"
for farm in 1 2 3 4; do
  python3 -B lab/region.py --state "$OCEAN_LAB_STATE" --etcd-archive "$OCEAN_ETCD_ARCHIVE" --farm "$farm" || exit 1
done
OCEAN_E2E_PROFILE=geo-kvm-quorums OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  OCEAN_E2E_PACKAGE="$PWD/bin/ocean-agent_0.1.0~dev12_amd64.deb" \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The acceptance probe approves the planned MAC and IPv4 of each fourth
node before starting it. These four compute-only guests install the agent
from their private NoCloud seeds and redeem distinct enrollment credentials
against their respective regions. It records the original and expanded
QEMU topologies, voter identities, and management recovery after an active
gateway loses power. The lab ends with all 16 Ocean nodes available for the
remaining geo integration checks. [Acceptance protocol](../tests/e2e/protocol.md#four-farm-kvm-quorums)

## Farm federation over WireGuard

Run one `ocean-federation` instance per gateway path. Each instance listens
on its own WireGuard overlay address. Use independent underlays and keys
for the two gateways, and limit WireGuard AllowedIPs to each peer's overlay
address and approved routed prefixes. Configure routes to the overlay
endpoints through their respective interfaces. Preserve the peer overlay
source address for incoming federation sessions.
[WireGuard cryptokey routing](https://www.wireguard.com/#cryptokey-routing)

Provision a federation CA separately from ARM ingress and node enrollment.
Give each gateway its own server and client keypair. Both gateway
certificates for a farm include its discovery DNS name and the URI SAN
`spiffe://ocean/farms/<farm-id>`. Publish both overlay addresses as A records
under that DNS name. Use independent DNS readers for the two paths.

Both gateway instances share the same policy and connect to their farm's
existing regional etcd quorum. Use the same farm ID as the regional
control plane. Their `path` and listener address select different
entries in `localPaths`. The following example is the first gateway for
farm 1 with one approved peer.

```json
{
  "listenAddress": "10.245.1.1:9443",
  "tls": {
    "certificateFile": "/etc/ocean/federation-a.pem",
    "keyFile": "/etc/ocean/federation-a.key",
    "clientCAFile": "/etc/ocean/federation-ca.pem"
  },
  "path": "wan-a",
  "dnsServers": ["10.231.1.90:53", "10.231.1.91:53"],
  "policy": {
    "farm": "farm-1",
    "dnsName": "farm-1.ocean.example.net",
    "exports": ["10.246.1.0/24"],
    "localPaths": {"wan-a": "10.245.1.1:9443", "wan-b": "10.245.2.1:9443"},
    "peers": {
      "farm-2": {
        "dnsName": "farm-2.ocean.example.net",
        "imports": ["10.246.2.0/24"],
        "paths": {"wan-a": "10.245.1.2:9443", "wan-b": "10.245.2.2:9443"}
      }
    }
  },
  "etcd": {
    "endpoints": ["https://10.231.1.11:2379", "https://10.231.1.12:2379", "https://10.231.1.13:2379"],
    "caFile": "/etc/ocean/storage-ca.pem",
    "certificateFile": "/etc/ocean/federation-etcd.pem",
    "keyFile": "/etc/ocean/federation-etcd.key"
  }
}
```

After `make build`, run `bin/ocean-federation -config /etc/ocean/federation.json`
on each gateway once its local WireGuard address and the local regional store
exist. Set the reciprocal peer policy at the other farm. A successful
exchange validates the DNS answer, certificate identity, path addresses, and
matching import and export prefixes before storing the farm pair. A
failure stops renewal of the affected path's 15-second lease. Local
readiness and the durable farm pair survive a WAN partition. Operators
can inspect `/ocean/v1/regions/<farm-id>/federation/pairs/` and
`/ocean/v1/regions/<farm-id>/federation/paths/` in local etcd.

Run `FED-01` with the `farm-pairing` acceptance profile. It exercises
native WireGuard, live DNS and four independent etcd quorums in an
isolated Linux network. The KVM and physical geo profiles cover service
ingress, workload placement, recovery, and autoscaling.
[Federation probe protocol](../tests/e2e/protocol.md#farm-pairing)

### Routed fabric and gateway failover

Use BIRD 2 for the regional fabric router and both WireGuard gateways.
Connect the gateways and fabric routers to a dedicated transit LAN.
Enable IPv4 forwarding on each router and gateway. Keep management and
storage interfaces outside that transit LAN. On each gateway, keep the
WireGuard peer's overlay host route and exact AllowedIPs. Let BIRD own
the imported workload routes in the Linux routing table.
Permit BGP and BFD on the authorized routing links. Use loose reverse-path
validation where the two farms prefer different return paths.

Create a routing JSON file with the federation `policy` from the prior
example as its `policy` member. Add these fields for the first farm.
Each connected farm and fabric requires a distinct private AS number.
List one or two fabric routers. Each listed router must have a connected
path to the exported workload network on the specified export interface.

```json
{
  "farmAS": 64513,
  "peerAS": {"farm-2": 64514},
  "fabricAS": 64701,
  "fabricNetwork": "10.247.1.0/24",
  "fabricLink": "fabric0",
  "exportLinks": ["work0"],
  "routers": ["10.247.1.20", "10.247.1.21"],
  "preferredPath": "wan-a",
  "gateways": {
    "wan-a": {"fabricAddress": "10.247.1.11", "wireGuardLink": "mesh0"},
    "wan-b": {"fabricAddress": "10.247.1.12", "wireGuardLink": "mesh0"}
  }
}
```

Render and validate a BIRD configuration for each host before enabling
its BIRD service. Select `-path wan-b` on the second gateway and the
appropriate `-router` address on each fabric router.

```sh
bin/ocean-federation-routes -config /etc/ocean/routing.json -path wan-a > gateway.conf
bin/ocean-federation-routes -config /etc/ocean/routing.json -router 10.247.1.20 > fabric.conf
bird -p -c gateway.conf
bird -p -c fabric.conf
```

The gateways exchange exact approved prefixes only with their configured
peer over WireGuard. The fabric router prefers the first path and switches
to the available backup on withdrawal. BFD probes the routing sessions
independently of the federation service's mTLS pairing leases. An
unavailable peer prefix receives an unreachable route, which prevents
the host default route from capturing that traffic. Workload clients
keep using their local LAN gateway. Provide a redundant LAN first hop
when deploying redundant fabric routers.
[BIRD 2 BGP and BFD guide](https://bird.nic.cz/doc/bird-2.17.2.html)

The `farm-routing` acceptance profile runs these generated configurations
on real WireGuard interfaces. It verifies the selected kernel next hop
and HTTP responses from separate workload namespaces.
[Routing acceptance protocol](../tests/e2e/protocol.md#farm-routing)

### Integrated KVM mesh and origin failover

Deploy the four independent regional stacks in `geo-4x3` or complete the
first-boot expansion to `geo-4x4`. Run `FED-05` on the prepared topology.
This probe installs Debian BIRD, WireGuard and nftables on the dedicated
lab guests. The two gateways in each farm use the separate VDE WANs. A
disposable BGP fabric carries workload routes between those gateways and
the farm's third node. Gateway forwarding over WireGuard is limited to
the configured private workload prefixes. Probe DNS discovery and peer
authentication use a dedicated zone and certificates.

```sh
OCEAN_E2E_PROFILE=geo-4x4 OCEAN_E2E_CASES=FED-05 OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

Select `geo-4x3` to exercise the same probe before enrollment. Each customer
subnet in farms 3 and 4 has two HTTPS gateway instances and two authoritative
DNS servers. The DNS record points to a stable customer address that
Keepalived moves to the surviving gateway. The HTTPS gateway connects to
healthy origins in farms 1 and 2 through the private fabric. The test
powers off the active gateway, cuts the preferred WAN at farm 1, then
powers off every guest in farm 1. Customers use fresh DNS lookups and
addresses recorded before the faults. Measurements are written to
`evidence/geo-kvm-mesh.json`. [Acceptance protocol](../tests/e2e/protocol.md#integrated-kvm-farm-mesh)

Run `PROFILE-04` from a fresh `geo-4x3` management deployment to qualify
the two topologies in one run. It repeats the faults after adding the
four enrolled workers and verifies that the same farm pair records and
regional voting members survived the transition.

```sh
OCEAN_E2E_PROFILE=geo-continuity OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  OCEAN_E2E_PACKAGE="$OCEAN_AGENT_DEB" \
  go test -timeout 25m -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

### Public HTTPS across farms

Place public HTTPS edges in two access failure domains, each with a stable
address and routed access to the service's approved origin farms. Deploy the
edges independently of the origins. Publish both edge addresses through
redundant authoritative DNS. Each edge can serve through every configured
origin, so a cached address remains usable through an origin farm outage.

Create a JSON configuration for each edge. Copy `policy` from the routing
configuration of its access farm. List one origin address and its trust
bundle per approved origin farm. The fleet operator controls this map, the
edge private key, and the origin trust bundles. Each origin serves TLS for
the same public hostname with a TLS key of its own and returns HTTP 200 from
its configured readiness path when it can serve the workload.

```sh
jq '.policy as $policy | {
  policy: $policy,
  listen: "192.0.2.13:443",
  sourceIPv4: "10.246.3.101",
  hostname: "app.example.net",
  certificateFile: "/etc/ocean/tls/app-edge.pem",
  healthPath: "/readyz",
  origins: {
    "farm-1": {address: "10.246.1.100:9443", caFile: "/etc/ocean/tls/farm-1-ca.pem"},
    "farm-2": {address: "10.246.2.100:9443", caFile: "/etc/ocean/tls/farm-2-ca.pem"}
  }
}' /etc/ocean/routing.json > /etc/ocean/geo-ingress.json

bin/ocean-geo-ingress -config /etc/ocean/geo-ingress.json > geo-ingress.cfg
haproxy -c -f geo-ingress.cfg
```

Run the validated configuration under an independently supervised HAProxy
service at each edge. Run the renderer and HAProxy as a dedicated service
user that owns the private PEM bundle with mode `0600`. Grant HAProxy
`CAP_NET_BIND_SERVICE` when binding port 443. Match the routed private path
MTU to the smallest tunnel along the path. Set `sourceIPv4` when the edge
requires an explicit private origin connection address. The renderer
checks that address and each origin address against its approved prefix.
HAProxy verifies origin TLS and DNS names, selects
origins using application health checks, and retries failed connection
establishment. Applications govern retry semantics after a request is
delivered. Workloads backing both edges need their own replication and
writer ownership policy. The `geo-ingress` profile measures a new HTTPS
connection after origin farm loss for each cached and fresh DNS address.
Recovery of a cached address after loss of its edge requires address failover
at the public routing layer. [Acceptance protocol](../tests/e2e/protocol.md#geo-https-ingress) · [HAProxy configuration reference](https://docs.haproxy.org/3.0/configuration.html)

### Federated target admission

On both target gateways, configure identical `placementGrants`. Each
grant maps one approved home farm, tenant and subscription to a local
tenant, subscription, resource group and delegated container subnet.
Its `prefix` must be covered by a target export. Set `limit` to the
number of slots the home subscription may reserve on this target. The
`container` template specifies a digest-pinned image, its single port,
its CPU and memory requests, and an optional command chosen by the target
operator. Install the local workload scheduler and qualify the delegated
subnet before enabling a grant. The catalogue is bound to the target
quorum. An updated configuration may add grants and must retain every
installed entry unchanged.

The home authority uses the peer mTLS endpoint
`/ocean/federation/v1/placements/<home-farm>/<32-hex-allocation-id>`.
`PUT` accepts the grant name, home tenant and subscription, a positive
generation and an intent of `Standby`, `Active` or `Retire`. `GET`
returns the current intent generation and provisioning state. The
target accepts a retry of the same intent and rejects stale generations
or changes of grant. A standby reserves host capacity and tenant quota
without serving traffic. Activation uses the same regional allocation
and publishes its private endpoint after the worker reports readiness.
Retirement returns quota after workload removal and retains a terminal
record to reject delayed activation requests. A loss of both authority
leases holds existing workloads and quota until federation recovers.
[Target placement protocol](../tests/e2e/protocol.md#federated-target-placement)

### Home-farm geo replica sets

Enable `region.geoReplicaSets` on the home ARM replicas. The tenant
creates `Ocean.Compute/geoReplicaSets` with API version `2026-11-01`.
Use the home farm for `location` and name two to four paired target
farms with their grants in `properties.targets`. The `replicas` and
`standby` fields define the fixed distribution and reserved capacity.
The target configuration maps each grant to the home subscription and
qualifies its approved runtime template and private subnet. Tenant
ARM permissions apply at the home resource group.

```json
{
  "location": "farm-1",
  "properties": {
    "targets": [
      {"farm": "farm-3", "grant": "geo-web", "replicas": 1, "standby": 1},
      {"farm": "farm-4", "grant": "geo-web", "replicas": 1, "standby": 1}
    ]
  }
}
```

The controller reserves all slots before promotion. A fixed distribution
update can rebalance active and standby slots within the admitted capacity.
Promotions must take effect before any corresponding demotions. The home
quorum stores the intents, and both gateways deliver them with the same
allocation IDs and generations. Fresh target observations are required
before changing placements. Deletion waits for confirmed retirement in
every target. The public provider and the local test matrix exercise the
fixed profile. [Home-farm ARM protocol](../tests/e2e/protocol.md#geo-replica-sets-through-arm)

### Geo autoscaling

Add `properties.cpu` to enable CPU-driven scaling on the same ARM resource.
Set `failoverReserve` on every target in this mode. The target's `replicas`
count is its minimum and the peak live count is `replicas + standby -
failoverReserve`. At least one standby must remain reserved per target.
The policy requires at least one additional slot available for scaling.

```json
{
  "location": "farm-1",
  "properties": {
    "targets": [
      {"farm": "farm-3", "grant": "geo-auto", "replicas": 1, "standby": 2, "failoverReserve": 1},
      {"farm": "farm-4", "grant": "geo-auto", "replicas": 1, "standby": 2, "failoverReserve": 1}
    ],
    "cpu": {"scaleOutAbove": 40, "scaleInBelow": 15, "windowSeconds": 10, "cooldownSeconds": 12}
  }
}
```

Install the telemetry store in each target farm and enable runtime samples
on the enrolled workers. A target summarizes CPU as a percentage of the
reserved CPU for its own active allocation. The home controller requires
fresh samples from every active allocation and fresh authoritative placement
observations before changing a slot. It applies the thresholds to the mean
of those replica percentages and observes the cooldown between changes.
The ARM response reports `scalingMode`, `desiredReplicas`, `readyReplicas`
and `reservedStandbys`. [Geo autoscaling protocol](../tests/e2e/protocol.md#geo-autoscaling)

### Geo writer authority

Deploy `ocean-geo-recovery` replicas with one dedicated etcd cluster and a
store CA used by that cluster. Place the voters across separate virtual
failure domains on a coordination path that remains reachable when the
writer farm is down. Configure `listenAddress`, the `tls` listener and its
dedicated client CA, and the voter HTTPS `etcd.endpoints` with their CA and
client certificate files. Grant only the authority service access to its
etcd keys.

Use the `spiffe://ocean/geo-recovery/admin` identity to enroll a scoped
volume and its allowed farms on `/ocean/recovery/v1/tenants/{tenant}/subscriptions/{subscription}/volumes/{volume}`.
Each farm has distinct Ed25519 fencing and checkpoint keys. An approved
farm can read the epoch using its `spiffe://ocean/farms/{farm}` identity.
The replacement farm submits the signed request to `/transfer` on that
resource. The fence binds the old assignment and epoch to a persistent
power interlock. The checkpoint binds both assignments to the identified
encrypted snapshot, its digest and capture time. Both farms sign the
checkpoint bytes. Consumers use the committed epoch as their authorization
input and must still verify the staged data and enforce the writer grant.
[Authority acceptance protocol](../tests/e2e/protocol.md#geo-writer-authority)

### Encrypted recovery checkpoints

Build `ocean-geo-checkpoint` with `make build` and run it in each farm
with its mTLS identity, its enrolled checkpoint signing key, and its own
Ceph credentials. The configuration holds `writer` (farm, host, placement,
and generation), `authority` (`origin`, `caFile`, `certificateFile`, and
`keyFile`), `storage` (`pool`, `client`, `cephConfig`, `keyring`, and
`mountRoot`), and `signingKeyFile` (an owner-only Ed25519 PKCS#8 PEM file).
Use separate Ceph pools and restrict the Ceph identity to its assigned pool.

Coordinate the application flush before capturing its LUKS2 RBD volume.
The capture request holds `volume` (tenant, subscription, and volume IDs),
`replacement` (the target writer assignment), a fresh `snapshotId`, and
a fresh target `imageId`. Set up a private working directory on each farm.
The source refuses to overwrite an existing export.

```sh
umask 077
ocean-geo-checkpoint -mode capture -config source.json -record request.json -data encrypted.raw > source-receipt.json
```

Transfer the ciphertext and its signed receipt to the target over an
authenticated channel. Use the enrolled replacement assignment in its config.

```sh
umask 077
ocean-geo-checkpoint -mode stage -config target.json -record source-receipt.json -data encrypted.raw > staged-receipt.json
```

Staging checks the source signature, writer epoch, LUKS2 header, and
SHA-256 digest. It publishes the image after reading back and verifying the
immutable target snapshot. Replaying the same request verifies the existing
snapshot and returns the same receipt. Preserve the staged snapshot until
ownership transfer resolves. A staged receipt is evidence for a later
fenced ownership transfer. The staging operation keeps the writer epoch
unchanged and requires only ciphertext, farm credentials, and signing keys.
[Checkpoint acceptance protocol](../tests/e2e/protocol.md#encrypted-geo-checkpoints)

After the old writer has been fenced and the authority has committed the
replacement epoch, use the replacement host certificate
`spiffe://ocean/farms/{farm}/hosts/{host}` and its configuration to activate
the volume. The request JSON has `volume`, `writerEpoch`, `uid`,
and `gid`. Supply the raw 32-byte tenant key in an owner-only local file.

```sh
ocean-geo-checkpoint -mode activate -config target.json -record activation.json -volume-key volume.key
ocean-geo-checkpoint -mode deactivate -config target.json -record activation.json
```

Activation checks the exact farm, host, placement, generation, and epoch.
It verifies the authorized snapshot and mounts its exclusive-lock writable
RBD child. An authorized retry opens the same child and preserves its new
writes. Deactivation closes the local writer without needing the quorum.

For KVM fault tests, `ocean-lab interlock -state DIR -id ID GUEST` arms a
persistent power-on guard and returns the terminal QEMU observation.
The host kernel must support Unix peer pidfds. A targeted `up -only GUEST`
is rejected while the guard is present and untargeted `up` skips held
guests. Lab cleanup can run `release-interlock -state DIR -id ID GUEST`
with the same ID after retiring the old writer. Keep the guard in place
until recovery and retirement are complete.
[Writer recovery acceptance protocol](../tests/e2e/protocol.md#interlocked-geo-writer-recovery)

### Integrated geo site recovery

Start a fresh `geo-recovery-4x4` lab with `ocean-lab`. Deploy the
regional management stack to each of its four farms using `lab/region.py`
and the pinned etcd archive. The profile allocates a dedicated Ceph data
disk to the first three nodes of farms 1 and 2. Provision the two
clusters with `lab/storage.py`. Install `ceph-common`, `cryptsetup-bin`,
and `e2fsprogs` on both fourth nodes. The probe configures those workers
with the corresponding lab Ceph identity and workload routes.

```sh
make build
bin/ocean-lab up -state "$OCEAN_LAB_STATE" -profile lab/profiles/geo-recovery-4x4.yaml -image "$OCEAN_LAB_IMAGE"
for farm in 1 2 3 4; do
  python3 -B lab/region.py --state "$OCEAN_LAB_STATE" --etcd-archive "$OCEAN_ETCD_ARCHIVE" --farm "$farm"
done
for farm in 1 2; do
  python3 -B lab/storage.py --state "$OCEAN_LAB_STATE" --farm "$farm"
  bin/ocean-lab ssh -state "$OCEAN_LAB_STATE" "farm-$farm-node-04" -- \
    'sudo apt-get update && sudo apt-get install -y ceph-common cryptsetup-bin e2fsprogs'
done
python3 -B lab/verify_geo_kvm_mesh.py --state "$OCEAN_LAB_STATE" --profile geo-recovery-4x4
```

The mesh preparer brings up the two WireGuard paths and the HTTPS edges.
The recovery probe runs on that same state directory and returns the
interlocked origin to service after cleaning up the test workload.
[Site recovery acceptance protocol](../tests/e2e/protocol.md#geo-site-recovery)

## Regional management stack

Build the binaries and start a fresh `single-farm-3` lab as shown above. Obtain the [etcd v3.6.17 Linux AMD64 archive](https://github.com/etcd-io/etcd/releases/tag/v3.6.17). The deploy script checks its SHA-256 before installing the binaries. Run the deploy and fault checks locally on the Debian host.

```sh
python3 lab/region.py --state "$OCEAN_LAB_STATE" --etcd-archive /path/to/etcd-v3.6.17-linux-amd64.tar.gz
python3 lab/verify_region.py --state "$OCEAN_LAB_STATE"
```

The stack uses three mutually authenticated etcd voters, three HTTPS API replicas, and two gateway nodes. HAProxy checks readiness over TLS and passes the client TLS connection to a healthy replica. Keepalived transfers the management address after a gateway failure. Both gateways serve authoritative names for management and identity. The isolated operator client resolves those names through both DNS servers and verifies the management certificate.

The deploy script installs HAProxy, Keepalived, and dnsmasq inside the gateway guests. The generated lab CA keys stay in the operator's private state directory. Peer, store client, and ingress certificates use separate CAs. Lab client credentials are for the disposable deployment. Use operator-managed certificates and a dedicated production deployment when qualifying physical hosts.

Regional bootstrap creates the region record and its initial cell record in one etcd transaction. Incompatible bootstrap settings prevent a replica from starting. Provider operations use keys under `/ocean/v1/regions/<region>/operations` and cell reservations use keys under `/ocean/v1/regions/<region>/cells/<cell>/reservations`. The local fault check exercises authoritative DNS, gateway and API loss, leader replacement, and the absence of a committed mutation while quorum is unavailable. A timed-out raw etcd request has an unknown outcome after recovery. Providers must reconcile such requests using the existing operation ID. The check restores affected services and removes its own test keys. Run it on a dedicated lab because it stops services and powers off a guest.

## Replicated identity database

Start a dedicated lab with `lab/profiles/identity-ha-3.yaml`, deploy the regional management stack into it, and run the database deployment and fault check locally. This profile gives the two nodes planned for Keycloak 3 GiB of RAM each and the third node 2 GiB, with two vCPUs per server.

```sh
python3 lab/postgres.py --state "$OCEAN_LAB_STATE"
python3 lab/verify_postgres.py --state "$OCEAN_LAB_STATE"
```

The deployment uses Debian PostgreSQL 17 and Patroni. The PostgreSQL replication and application connections require verified TLS and SCRAM authentication. The cluster uses the existing etcd quorum over mTLS, with its own state prefix and client certificate. The etcd TLS listener certificate authenticates the HTTPS gateway's internal connection to etcd.

Patroni requires a watchdog before promoting a writer. The KVM control-plane guests expose an Intel 6300ESB watchdog and QEMU resets the guest on expiry. Strict synchronous replication requires one standby for a commit. The failover check writes a marker, stalls Patroni's main process, and observes the watchdog reset over QMP. It requires promotion within 45 seconds, preservation of the acknowledged marker, and replay of a new commit after the former writer rejoins as a standby. It temporarily disables the stalled service at boot to represent a member that remains down after reset. Use this check on the dedicated lab. The virtual watchdog validates guest-process failure. Production fencing also requires independent host-level controls. [Patroni watchdog behavior](https://patroni.readthedocs.io/en/latest/watchdog.html)

## Samba AD domain join lab

Use a new owner-only state directory. This interoperability fixture installs
Samba AD in a Debian guest and configures another Debian guest to use its
private DNS and time service. A guest on the second farm probes isolation.
The Windows guests use the first farm's same workload switch.

```sh
make build
OCEAN_AD_STATE=$(mktemp -d /tmp/ocean-ad.XXXXXXXX)
python3 lab/verify_domain_join.py --state "$OCEAN_AD_STATE" \
  --debian-image "$HOME/.cache/ocean/images/debian-13-generic-amd64.qcow2"
```

The verifier checks the LDAP SRV record and time source, rejects invalid
credentials on the initial join, and checks machine membership, PAM sign-in,
group resolution and a Kerberos ticket after reboot. The foreign fixture
checks that LDAP, Kerberos and directory DNS are unreachable. The sanitized
result is in `evidence/debian-domain-join.json` under the state directory.
Keep the generated credentials in `identity/domain-join.secret` local to
this disposable lab.

Use official Server 2025 installation media and select Server Core. Use
licensed Windows 11 Pro media or the official Windows 11 Enterprise Evaluation
for the workstation. Keep both media files outside the repository. The launcher
needs OVMF and `genisoimage`. The Windows 11 profile also needs a host `swtpm`
executable. [Server evaluation](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025) · [Workstation evaluation](https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise)

```sh
python3 lab/start_windows_domain_fixture.py --state "$OCEAN_AD_STATE" \
  --iso "$WINDOWS_SERVER_ISO" --profile server-core

python3 lab/start_windows_domain_fixture.py --state "$OCEAN_AD_STATE" \
  --iso "$WINDOWS_11_ISO" --profile windows-11
```

Run each launcher in its own terminal. Connect a VNC viewer to the private
Unix socket `<state>/<profile>/vnc`. The probe script is on the
`OCEAN_PROBE` optical volume. The launcher records the installation
media digest in `<state>/<profile>/media.json`.

An optional private `Autounattend.xml` can be attached with `--answer-file`.
Use a local account name of 20 characters or fewer and set the same name
for autologon when enabled. [Windows account name limit](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netuseradd)

After a fixture has booted from its installed disk, resume a stopped guest
with `--resume`, the same `--state` and `--profile`, and the original `--iso`.
The launcher checks the media digest and retains the disk, firmware state,
probe ISO, and serial log.

In each disposable Windows guest, set the Ethernet interface to
`10.232.1.20/24` (Server Core) or `10.232.1.21/24` (Windows 11), with
DNS at `10.232.1.11` and without a default gateway. Set the correct time
before domain join and use the fixture controller as the time source.
Run the following from the probe volume, selecting `ServerCore` or
`Windows11` as the profile. Use the disposable lab administrator
for the join. Reboot each guest before running the machine check. Sign in
as `OCEANLAB\employee` before running the identity check.

```powershell
.\verify_windows_domain_join.ps1 -Profile ServerCore -Action Join -SendToLab
Restart-Computer
# After reboot, with administrator rights
.\verify_windows_domain_join.ps1 -Profile ServerCore -Action VerifyMachine -SendToLab
# In a domain employee session
.\verify_windows_domain_join.ps1 -Profile ServerCore -Action VerifyIdentity -SendToLab
```

Export the three guest records from the launcher serial capture. Run
`python3 lab/verify_domain_join.py --state "$OCEAN_AD_STATE" --windows-profile server-core`
after the three actions. Use `windows-11` for the second guest. The
export validates the media digest, machine identity, edition, reboot and
user evidence before writing the records in each profile's state
subdirectory. The same verifier accepts the three UTF-8 JSON records
copied from the guest as `join.json`, `machine.json`, and `identity.json`.

Run the local acceptance profile after preparing the guests and collecting
their proof. The harness writes a Markdown report and TSV. Missing Windows
records produce a blocked case. To rerun the live Debian probe alone, add
`OCEAN_E2E_CASES=WORKPLACE-01` to the command.

```sh
OCEAN_E2E_PROFILE=domain-join OCEAN_E2E_DOMAIN_STATE="$OCEAN_AD_STATE" \
  OCEAN_E2E_DEBIAN_IMAGE="$HOME/.cache/ocean/images/debian-13-generic-amd64.qcow2" \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' ./tests/e2e
```

Shut down the Windows guests from the guest console, then run
`bin/ocean-lab shutdown -state "$OCEAN_AD_STATE"` to stop the Debian
guests and their switches.

## Kerberos SMB member

Use a disposable domain-join lab with `dc01.ad.ocean.test`, the joined
Debian client at `10.232.1.12`, and the separate farm's client. Add
`farm-1-node-04` with a private `10.232.1.14` workload address and
`files04.ad.ocean.test` in the lab directory DNS. Install Debian's
Samba member server, Winbind, `libnss-winbind`, Kerberos, ACL utilities,
and cryptsetup in the member guest. Add `winbind` to the `passwd` and
`group` entries in `/etc/nsswitch.conf`. Install `smbclient` and MIT
Kerberos on the joined client.

Install `bin/ocean-smb-member` from `make build` on the member. Write a
root-owned `/etc/ocean-smb/member.json` with `dnsDomain`, `netbiosDomain`,
`domainSid`, `serverName`, `address`, and an empty `shares` array.
Use the native domain SID from the controller and the member name
`FILES04`. Run `ocean-smb-member` as root to prepare `/etc/samba/smb.conf`,
join the member using the lab directory's Kerberos credentials, and
start Winbind. Use the selected writable controller for initial enrollment
so the machine password is visible immediately to the join and trust checks.

Mount a dedicated LUKS2-backed ext4 filesystem at
`/srv/ocean-smb/volumes/<volume-id>` with `rw,nodev,nosuid,noexec` and
a root-owned mount directory. The volume ID begins with `vol-`. Add
`company-files` to `shares` with that `volumeId` and the native domain
group SIDs in `readerSids` and `writerSids`. Add only the disposable
`smbreader` user to `OceanShareReaders` and `smbwriter` to
`OceanShareWriters`. The valid `smbdenied` account has neither grant.
Rerun `ocean-smb-member` and start `smbd`. It must listen only on the
private workload address at TCP 445. The member verifies the mounted
device and Winbind mapping before it publishes the configuration.

Keep the three account passwords in owner-only files named for their users
inside a separate owner-only fixture directory. Run the test on disposable
accounts because it removes and restores `smbwriter` group membership.

```sh
OCEAN_E2E_PROFILE=domain-join OCEAN_E2E_CASES=WORKPLACE-25 \
  OCEAN_E2E_DOMAIN_STATE="$OCEAN_AD_STATE" OCEAN_E2E_SMB_MEMBER_FIXTURE="$OCEAN_SMB_FIXTURE" \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' ./tests/e2e
```

The case writes `kerberos-smb-member.json` with the content checksum,
audited principals, observed group change delay, and its local test bound.
The 20-second bound is measured with a fresh TGT and new SMB connection
against the writable controller. The verifier checks the actual Kerberos
destination so the joined client's SSSD discovery cannot select a replica
that still holds an earlier membership. A deployment-wide revocation
budget must account for replication and already established sessions.

For `WORKPLACE-26`, use a dedicated exclusively mapped RBD image in a
three-replica Ceph pool. Open the volume with LUKS2. Format the newly
allocated filesystem with `mkfs.ext4 -m 0 -O quota,project -E quotatype=prjquota`.
Include `prjquota` among the mount options, set the member share's
`quotaMiB` to 8, and place that volume's ID in the fixture file
`rbd-volume-id`. Install `quota` on the member and `cifs-utils` and
`keyutils` on the client. The test needs the disposable SSH user's
default file credential cache to be empty.
Remount the standalone fixture before rerunning `WORKPLACE-25` or
`WORKPLACE-26` after the hard power-off in `WORKPLACE-29`.

The member assigns project ID 1 to the new share directory and enables
inheritance so every file contributes to the same hard block quota. Keep
the ext4 image intact when restoring a share to preserve existing project
assignments. Select `OCEAN_E2E_CASES=WORKPLACE-26` to run the two-connection
write and lock probe. The evidence records the configured bytes, the
acknowledged writes, the refusal errno and the lock outcomes.

### Tenant-managed SMB shares

The `Ocean.Storage/smbShares` resource uses API version `2026-11-01`.
Provide a managed tenant directory, encrypted regional storage, and an enrolled
Debian compute host dedicated to the tenant's Samba member. Register the
member in `region.smbMembers` on each control-plane replica. Each entry has
`tenantId`, `subscriptionId`, `hostId`, and the `member` object described
above. The member object has an empty `shares` array. The region checks the
binding against the provisioned AD domain's name and SID.

Install the node package and the SMB dependencies from the member
fixture. Join the chosen member and configure its private address and
directory DNS. Set `/etc/ocean-agent/smb-storage.json` to a storage client
configuration with `pool`, `client`, `cephConfig`, `keyring` and
`mountRoot`. Set `mountRoot` to `/srv/ocean-smb/volumes`. Enable the
`ocean-smb-agent.service` unit on this dedicated host. Keep the standalone
Samba startup disabled so the reconciler owns publication when the host
boots. The reconciler starts Winbind after it prepares the member state.

Get the group SID through the managed Graph endpoint with
`az ad group show --group "$OCEAN_GROUP_OBJECT_ID" --query onPremisesSecurityIdentifier -o tsv`.
Use the native tenant group SIDs in the policy document. The share quota
is a whole number from 1 to 16 GiB and is set when the volume is allocated.
Use a combined maximum of 32 distinct groups across the reader and writer
lists. The initial member profile supports up to 16 shares.

```json
{
  "location": "local",
  "properties": {
    "quotaGiB": 1,
    "readerSids": ["S-1-5-21-1122-3344-5566-1101"],
    "writerSids": ["S-1-5-21-1122-3344-5566-1102"]
  }
}
```

```sh
share_id="/subscriptions/$OCEAN_SUBSCRIPTION/resourceGroups/$OCEAN_GROUP/providers/Ocean.Storage/smbShares/company-files"
share_url="${OCEAN_ARM%/}$share_id?api-version=2026-11-01"
az rest --method put --url "$share_url" --body @share.json -o json
az rest --method get --url "$share_url" -o json
az rest --method delete --url "$share_url" -o json
```

Track a 202 response with a GET to its `Azure-AsyncOperation` URL after
the `Retry-After` interval. The worker provisions the encrypted volume
and validates the directory groups before confirming publication.
Repeat PUT with the same quota and revised groups to change permissions
on the existing volume. A configuration change restarts Samba on the
dedicated member and closes its current sessions. An existing file can
also carry its own Windows or POSIX ACL. Delete withdraws the share,
closes its storage mapping, and removes the live RBD image. A group
containing a managed share must release the share before group deletion.
[ARM asynchronous operation contract](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/async-operations)

The managed member refreshes share authorization using sealed Kerberos
LDAP against the region's current directory writer. It resolves each
role to enabled tenant user SIDs, including membership through nested
security groups and primary groups. If effective grants change, the
member closes Samba sessions and publishes the current admission and write
lists. Reconnecting with an older service ticket still uses those lists.
The member continues to refresh during a management API partition when
it can reach the directory writer. It withdraws the listener when a
directory refresh fails. Directory promotion selects the new authority
through regional placement state. Samba enforces individual file ACLs
using its authenticated filesystem security context.

Select `WORKPLACE-27` against the prepared SMB and RBD lab. Install a
current `ocean-agent` package in the member guest before starting the
case. Put its verified member JSON with native reader and writer SIDs
in `member-rbd.json` under the private fixture directory.

```sh
OCEAN_E2E_PROFILE=domain-join OCEAN_E2E_CASES=WORKPLACE-27 \
  OCEAN_E2E_DOMAIN_STATE="$OCEAN_AD_STATE" OCEAN_E2E_SMB_MEMBER_FIXTURE="$OCEAN_SMB_FIXTURE" \
  OCEAN_E2E_SMB_ETCD=http://127.0.0.1:42453 OCEAN_E2E_SMB_AZ="$(command -v az)" \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' ./tests/e2e
```

The harness uses an isolated regional etcd prefix with fixture ARM
principals. The Debian node goes through real mTLS enrollment and applies
the actual RBD and Samba operations. The joined client checks Kerberos data
access and reads an acknowledged file after the ACL update.

Select `WORKPLACE-31` with the same command to verify live share-grant
revocation. This case also needs the second directory controller at
`10.232.1.13`, `cifs-utils` and `keyutils` on the Debian client, and
`nftables` on the member. The probe caches a Kerberos service ticket
from the second controller and keeps an open CIFS descriptor. It removes
the writer's share grant on the directory writer while the member
has lost its management path. The case allows 20 seconds from that
mutation for the old handle and a new connection using only the cached
ticket to lose access. An unaffected reader must still read the
checkpoint and receive a denial on writes.

Select `WORKPLACE-32` to exercise the desktop credential path in the
disposable Samba and SMB lab. The controller creates a temporary service
account with protocol transition and one CIFS delegation target. It obtains
a service-only cache through MIT Kerberos S4U and rejects a request for the
controller's LDAP service. The Debian fixture runs as the mapped AD user,
writes and reads back a file over encrypted SMB, and verifies the personal
identity in Samba's file audit. The probe measures the service ticket lifetime
with a maximum of five minutes. The temporary broker account, keytab and
caches are removed after the run. This is a credential probe for the
desktop workflow. Browser admission, RDP session authentication and active
session revocation are separate acceptance requirements.
[MIT Kerberos kvno](https://web.mit.edu/Kerberos/www/krb5-1.21/doc/user/user_commands/kvno.html)

```sh
OCEAN_E2E_PROFILE=domain-join OCEAN_E2E_CASES=WORKPLACE-32 \
  OCEAN_E2E_DOMAIN_STATE="$OCEAN_AD_STATE" \
  go test -mod=readonly -tags=e2e -count=1 -run '^TestAcceptance$' ./tests/e2e
```

### Windows and Debian SMB access

For `WORKPLACE-28`, start the joined Server Core fixture on the same
private network as `company-files` and Debian. Attach
`lab/verify_windows_smb_member.ps1` to its probe media. Run the following
from the media in a local Windows administrator session. The script opens a
separate domain logon with the fixture credential entered at its prompt.
Use a new GUID for each run and keep the same GUID across the three actions.

```powershell
$run = [Guid]::NewGuid()
.\verify_windows_smb_member.ps1 -RunId $run -Action Write -Account smbwriter -AsFixtureUser
.\verify_windows_smb_member.ps1 -RunId $run -Action ReadOnly -Account smbreader -AsFixtureUser
.\verify_windows_smb_member.ps1 -RunId $run -Action Denied -Account smbdenied -AsFixtureUser
$run
```

Run the harness with `OCEAN_E2E_CASES=WORKPLACE-28` and
`OCEAN_E2E_SMB_WINDOWS_RUN_ID` set to that GUID. The harness reads the
recent guest serial evidence and obtains a separate Kerberos ticket from
Debian for `smbwriter`. It checks the Windows file content and the member
journal for both source addresses. Keep the nonce file until its Debian
and journal checks have completed.

### Fenced SMB failover

Use two dedicated enrolled Debian members in one cell. Both need access to
the same Ceph pool and tenant workload subnet. Add `standbyHostId` and an
absolute owner-only `stateKeyFile` containing a 32-byte key to the SMB
binding on each regional replica. Set `member.serviceInterface` to the
private interface name and `member.stateVolumeId` to the existing
`smb-state-…` image. Set `member.address` to a reserved floating IPv4
address. Point the member's directory DNS record to that address and
keep the original name and CIFS service principal. Configure
`region.storage.fencePublicKeyFile` with the fencing authority's Ed25519
public key. Use the same binding, key contents and authority on every
regional replica.

Initialize the member-state image as exclusively mapped LUKS2 and ext4.
While the existing member's Samba and Winbind services are stopped, stage
its joined `private` and `state` directories under `member/` on the
encrypted filesystem. Keep both hosts' standalone Samba startup disabled.
The member opens that existing identity, its share volumes and the
floating address under one writer generation. It announces the address on
the workload link using gratuitous ARP. A missing previously published
share image leaves recovery pending.
[Ceph RBD exclusive locks](https://docs.ceph.com/en/pacific/rbd/rbd-exclusive-locks/)

Lease expiry leaves storage with its current writer. An independent
fencing authority must confirm the old host is powered off and sign the
UTF-8 JSON bytes with `tenantId`, `subscriptionId`, `hostId`,
`generation`, `observation` set to `PoweredOff`, and `observedAt` in RFC 3339
UTC. Post base64-encoded `attestation` and `signature` fields to
`/ocean/storage/smb-fences`. A valid fresh proof and absence of the old
host lease move the writer generation once. Standby or retired hosts
cannot retrieve volume keys. Each share returns to `Succeeded` when
the new worker confirms its local mount and listener.

After failover, clients can establish a new Kerberos connection and
reopen acknowledged data. Samba durable handles are disabled for this
profile. Applications must be prepared to reopen files and reacquire
byte-range locks. A CIFS client may retry a read transparently. Record the
old descriptor's observed result alongside the verified new open.
[Samba durable handles](https://www.samba.org/samba/docs/current/man-html/smb.conf.5#DURABLEHANDLES)

For `WORKPLACE-29`, use `lab/profiles/smb-ha.yaml` with the directory
guests, Samba primary `farm-1-node-04`, Ceph nodes 05–07, and standby
`farm-1-node-08`. Install the node package, Samba, Winbind, `libnss-winbind`, Kerberos,
ACL, quota, cryptsetup, Ceph, and `iputils-arping` on both members.
Install `nftables` on the primary and the CIFS tools described for
`WORKPLACE-26` on the joined client. After preparing the standalone
member and its RBD configuration, run the fixture preparer. It keeps
the existing member's local identity and copies its quiesced state to the
encrypted image. The test connects to the floating address explicitly
while preserving the fixture's original DNS record and Kerberos name.

```sh
python3 -B lab/prepare_smb_failover.py --state "$OCEAN_AD_STATE" --fixture "$OCEAN_SMB_FIXTURE"
OCEAN_E2E_PROFILE=domain-join OCEAN_E2E_CASES=WORKPLACE-29 \
  OCEAN_E2E_DOMAIN_STATE="$OCEAN_AD_STATE" OCEAN_E2E_SMB_MEMBER_FIXTURE="$OCEAN_SMB_FIXTURE" \
  OCEAN_E2E_SMB_FAILOVER_PROFILE="$PWD/lab/profiles/smb-ha.yaml" \
  OCEAN_E2E_SMB_ETCD=http://127.0.0.1:42453 OCEAN_E2E_SMB_AZ="$(command -v az)" \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' ./tests/e2e
```

The harness records lease expiry, power-off to verified reconnect, old
descriptor behavior, and a renewed lock and flushed write. It cuts only
the old worker's management API path, then uses QMP to verify its power-off
before signing the lab fence. The production fencing authority requires
independent power control and verification on physically separate hosts.

### Restore SMB from independent backups

Keep regional metadata, encrypted RBD exports, and key escrow in
independent storage. Restore the etcd snapshot, the RBD export for the
Samba member state, the exports for each published share, and the
original binding configuration. Protect the regional storage wrapping
key and the member-state key separately from those exports. Back up the
AD domain separately so its SID, SPNs, groups and machine trust are
available after a wider outage.

For a coordinated cold checkpoint, block regional management mutations,
drain pending share operations, and stop the SMB agents on both
members. Confirm SMB and Winbind are stopped and the share and member
state images have no writer mappings before taking the metadata snapshot
and exporting the images. Keep the recovery set with its checksums and
the original pool, image and resource IDs.

The member-state ID is in the registered binding's `member.stateVolumeId`.
The regional etcd record at
`/ocean/v1/regions/<region>/smb/members/<initialHostId>` supplies each
published share's `address` and `volume.id`. Record the IDs before
backup under operator access. Tenant ARM responses omit the internal
image names and key envelopes.

```sh
etcdctl snapshot save "$OCEAN_BACKUP/region.db"
rbd export --export-format 2 "$SOURCE_POOL/$MEMBER_STATE_ID" "$OCEAN_BACKUP/member.rbd"
rbd export --export-format 2 "$SOURCE_POOL/$SHARE_VOLUME_ID" "$OCEAN_BACKUP/share.rbd"
```

Verify the backup checksums before recovery. Keep the source control plane
and writers isolated throughout restoration. Restore the snapshot into a
new authenticated etcd cluster. Use an independent Ceph pool and configure
the approved worker with a Ceph identity scoped to that pool. Import every
image under its original ID. Preserve the region name and binding and
configure the restored regional replicas with the escrowed keys and
their new etcd endpoints. Inspect the original share ID, reconnect with
a fresh Kerberos session, and verify data, individual file ACLs, quotas
and numeric ownership before reopening access to users.
[etcd disaster recovery](https://etcd.io/docs/v3.6/op-guide/recovery/)
[Ceph RBD export and import](https://docs.ceph.com/en/quincy/man/8/rbd/)

```sh
rbd import --export-format 2 "$OCEAN_BACKUP/member.rbd" "$RESTORE_POOL/$MEMBER_STATE_ID"
rbd import --export-format 2 "$OCEAN_BACKUP/share.rbd" "$RESTORE_POOL/$SHARE_VOLUME_ID"
ocean-recover -config "$RESTORED_REGION_CONFIG" -tenant "$OCEAN_TENANT" \
  -subscription "$OCEAN_SUBSCRIPTION" -share "$OCEAN_SMB_SHARE_ID" -output "$PRIVATE_DIR/share.key"
az rest --method get --url "$OCEAN_ARM$OCEAN_SMB_SHARE_ID?api-version=2026-11-01" -o json
```

`ocean-recover` verifies an operator's ability to recover a single
published share key. It uses the restored metadata and creates a new
owner-only file. The enrolled member receives its own authorized key
grant from the restored control plane.

For `WORKPLACE-30`, boot the joined Server Core VM on the workload
network and attach both `lab/verify_windows_smb_member.ps1` and
`lab/verify_windows_smb_restore.ps1` to the same media. Use a new handoff
path in an owner-only directory. Launch the local case with the prepared
SMB fixture and the pinned etcd release archive.

```sh
OCEAN_E2E_PROFILE=domain-join OCEAN_E2E_CASES=WORKPLACE-30 \
  OCEAN_E2E_DOMAIN_STATE="$OCEAN_AD_STATE" OCEAN_E2E_SMB_MEMBER_FIXTURE="$OCEAN_SMB_FIXTURE" \
  OCEAN_E2E_SMB_ETCD_ARCHIVE="$HOME/.cache/ocean/tools/etcd-v3.6.17-linux-amd64.tar.gz" \
  OCEAN_E2E_SMB_AZ="$(command -v az)" OCEAN_E2E_SMB_RESTORE_WINDOWS_READY="$PRIVATE_DIR/ready.json" \
  go test -tags=e2e -count=1 -timeout=15m -run '^TestAcceptance$' ./tests/e2e
```

The case writes the handoff after Debian verifies the restored checkpoint.
Use its `runId`, `share` and `serverIP` in the Server Core administrator
session. The fixture selects the restored address locally while keeping
the original Kerberos name. Enter the three private passwords at the
prompts for `smbwriter`, `smbreader` and `smbdenied`.

```powershell
.\verify_windows_smb_restore.ps1 -RunId $runId -Share $share -FixtureServerIP $serverIP
```

The test verifies the Windows serial records, the original checkpoint and
the matching Samba audit events before releasing the restored fixture.
It records backup and restore times and backup artifact hashes. The lab
uses separate Ceph pools on three virtual storage nodes and an independent
etcd cluster restored from a file.

## KVM tenant guest runtime probe

The Server Core runtime uses Debian 13 QEMU/KVM with the `pc-q35-10.0`
machine, OVMF UEFI, an AHCI boot disk and the `e1000e` Ethernet device.
`Standard_B1ms` requests one vCPU and 2 GiB, and `Standard_B2s` requests
two vCPUs and 4 GiB. Each guest has a persistent firmware UUID, a MAC derived
from that UUID and its own writable firmware variables. The only host control
socket is a local QMP socket in a private directory. The runtime starts QEMU
with niceness 10 and carries an exclusive local writer lock in that process.
[QEMU invocation](https://www.qemu.org/docs/master/system/invocation.html)

The reference guest was installed from Microsoft Windows Server 2025
evaluation media with SHA-256
`7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51`.
The native guest probe reported Server Standard Evaluation, Server Core,
build `26100.32230`, Microsoft Standard SATA AHCI driver `10.0.26100.7309`
and Microsoft Intel 82574L Ethernet driver `12.19.1.32`. The Debian lab used
QEMU package `1:10.0.13+ds-0+deb13u1` and OVMF `2025.02-8+deb13u1`.
Record the raw image and firmware-variable digests for each prepared fixture
because its Windows configuration changes both files.

Use a powered-off Server 2025 Core fixture installed from operator-supplied
media. Supply its disk and OVMF variables as `WINDOWS_PREPARED_QCOW2` and
`WINDOWS_PREPARED_VARS`. This example uses a fixture with static IPv4 address
`10.232.1.20/24`, BusyBox `arping`, `/dev/kvm` and `/dev/net/tun`. The test
touches the disposable copies in its state directory and runs on a private
TAP segment inside a user and network namespace.

```sh
umask 077
OCEAN_KVM_SMOKE_STATE=$(mktemp -d /tmp/ocean-kvm.XXXXXX)
export OCEAN_KVM_SMOKE_STATE
export OCEAN_KVM_SMOKE_PRIVATE_IP=10.232.1.20
qemu-img convert -f qcow2 -O raw "$WINDOWS_PREPARED_QCOW2" "$OCEAN_KVM_SMOKE_STATE/disk.raw"
install -m 0600 "$WINDOWS_PREPARED_VARS" "$OCEAN_KVM_SMOKE_STATE/OVMF_VARS.fd"
go test -mod=readonly -tags=e2e -c -o "$OCEAN_KVM_SMOKE_STATE/runtime.test" ./internal/qemu
unshare --user --map-root-user --net --pid --fork --mount-proc sh -ec '
  ip tuntap add dev oceanvmtest mode tap
  ip addr add 10.232.1.254/24 dev oceanvmtest
  ip link set oceanvmtest up
  exec "$OCEAN_KVM_SMOKE_STATE/runtime.test" -test.v -test.run "^TestKVMGuestPowerLifecycle$"
'
```

The probe checks KVM acceleration, replays the start, rejects a different
generation, and verifies that a missing QMP socket leaves the writer lock in
effect. It times the ACPI shutdown and resolves the private guest address to
the same MAC on both boots. Use a fixture whose guest power-button policy
permits ACPI shutdown. `OCEAN_KVM_SMOKE_STOP_MODE=force` exercises immediate
QEMU exit and restart, and records the selected stop mode. Capture the
installation media and prepared disk chain digests with the result. Regional
ARM operations, tenant isolation and cross-host fencing are separate
acceptance steps. [Tenant VM issue](https://github.com/Weichwolf/ocean/issues/51)

### Replicated VM backing disk

Stage the fully materialized raw OS disk and its 4 MiB OVMF variable store as
private root-owned catalog files. Record the logical disk size and SHA-256 of
both files. The backend imports sparse disks of 32–128 GiB into an exclusively
mapped RBD volume. The LUKS2-encrypted volume contains ext4 with separate OS
and UEFI state files. The worker commits the preparation receipt after both
files are durable. The runtime account can write the two backing files. The
receipt and directory stay under storage service ownership. The preparation
receipt makes exact import retries preserve the guest's subsequent writes.
[Ceph exclusive locks](https://docs.ceph.com/en/reef/rbd/rbd-exclusive-locks/)

With the storage lab running, exercise the backing store on two disposable
Debian workers. The probe uses a sparse synthetic 32 GiB disk and validates
digest and key rejection, import replay, open-file protection on detach,
encrypted snapshot contents, and the disk and UEFI writes on the second
worker after a confirmed detach.

```sh
python3 lab/verify_vm_disk.py --state "$LAB_STATE"
```

The storage probe writes `vm-disk.json` and the worker logs under the lab
state's `evidence` directory. It exercises the backing files directly. The
VM-provider acceptance exercises Windows writes and confirms the fence before
placing a failed worker's VM on another host.

### Debian KVM worker service

Install the agent package on the selected compute hosts and install
`qemu-system-x86`, `qemu-utils`, `ovmf`, `ceph-common`, `cryptsetup-bin`,
`dnsmasq-base`, `iputils-arping` and `e2fsprogs`. Give the host enrollment
account `ocean-agent` and the dedicated hypervisor account `ocean-vm` access
to `/dev/kvm`, then restart the enrollment account's user manager so it receives
its current supplementary groups. Approve each compute host with
`requireKVM: true` and configure it as a regional storage worker.

In addition to the enrollment configuration, set up
`/etc/ocean-agent/storage.json` with the worker's RBD client and mount root,
and `/etc/ocean-agent/workload-network.json` with its private fabric and
protected prefixes. In `/etc/ocean-agent/vm.json`, set `imageDirectory` to the
worker's private root-owned catalog directory. Its raw disk and OVMF variable
files are named by their pinned SHA-256 digests, followed by `.raw` and `.fd`,
respectively. `firmwareCode` defaults to the Debian 4 MiB OVMF image. Optional
`dnsServers` provides IPv4 guest DNS values. Enable `ocean-vm-agent.service`
after configuring these files and enrolling the host.

The worker opens the assigned encrypted disk, installs a leased private
firewall and starts QEMU as `ocean-vm` at niceness 10. One DHCP allocation on
the private TAP matches the assigned guest MAC and IP. The running receipt
requires a QEMU running state and a reply from that private MAC. A power-off
receipt follows QEMU exit and local disk detach. VM deletion checks the
current assignment again before removing the backing image. Missing task
authorization withdraws the local instance and preserves its backing image.
[dnsmasq configuration](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html)

The `vm-ha` lab profile gives each Nested KVM compute host three vCPUs, 6 GiB
of RAM and a 32 GiB root disk to hold a private prepared image. The three
separate Ceph guests use 24 GiB dedicated data disks. Both disk capacities
are sparse allocations on the development host. To conserve memory, start
only the required compute and storage hosts with `ocean-lab up -only`.

For a private-network regression check, compile `./internal/nodeagent` with
`go test -tags=e2e -c`. On a disposable Debian worker with `curl` and the
private `work0` fabric, run `TestVMNetworkOnDebianWorker` under root with
`OCEAN_E2E_VM_TAP=1`. The test verifies routing to the TAP, observes a denied
TCP connection in the ingress drop counter, and releases the fabric MAC on
cleanup.

The packaged lifecycle probe uses a disposable `vm-ha` lab with compute host
`farm-1-node-05`, the replicated Ceph pool, and an isolated loopback etcd
endpoint. Stage the private image files as `root:root` with mode `0600` on
that host. Configure the worker storage and workload fabric before the test.
The test enrolls the real worker and uses its host certificate for assignment
and status traffic. The pinned Azure CLI uses a test bearer identity for the
ARM operations. Use a Server Core fixture configured for `10.232.1.20`.

```sh
OCEAN_E2E_VM_WORKER_STATE="$LAB_STATE" \
  OCEAN_E2E_VM_ETCD="$DISPOSABLE_ETCD_ENDPOINT" \
  OCEAN_E2E_VM_DISK_PIN="$WINDOWS_DISK_SHA256" \
  OCEAN_E2E_VM_VARS_PIN="$WINDOWS_VARS_SHA256" \
  OCEAN_E2E_VM_AZ="$(command -v az)" \
  go test -mod=readonly -tags=e2e -count=1 -timeout=20m -v \
    -run '^TestPackagedVMWorker$' ./internal/controlplane
```

For a native storage checkpoint, run `prepare_windows_vm_checkpoint.ps1`
from an elevated PowerShell session inside a disposable Server Core fixture.
Use a unique test password. The script opens an encrypted SMB share on the
private NIC for the lab client at `10.232.1.21`. The probe account can write
under `data` and read the guest identity record. Windows refreshes that
record on startup with the system UUID, Windows machine GUID, hostname,
build and boot timestamp. Keep the image and test credentials private.
[Windows Server SMB shares](https://learn.microsoft.com/powershell/module/smbshare/new-smbshare?view=windowsserver2025-ps)

For the full `vm-worker` acceptance profile, also prepare `farm-1-node-06`
with the packaged service, storage configuration and `smbclient`. The test
will start this worker after initial provisioning and use it as the private
SMB client and the eligible replacement. Place the SMB username, password
and Windows computer name in the `smbclient` authentication file as
`username`, `password` and `domain`, respectively. Restrict it to mode `0600`.
The lab storage authority must have its existing Ed25519 key pair in
`$LAB_STATE/storage-pki`. Set `OCEAN_E2E_VM_FENCE_PROFILE` to the original
profile used to start the lab so the test can reboot the retired worker.

Use the same image and CLI variables as the single-worker probe, plus the
following inputs. The acceptance harness writes Markdown and TSV reports and
captures the cold boot, restart and fenced recovery durations.

```sh
OCEAN_E2E_PROFILE=vm-worker \
  OCEAN_E2E_VM_SMB_AUTH="$PRIVATE_SMB_AUTH_FILE" \
  OCEAN_E2E_VM_FENCE_PROFILE="$ORIGINAL_LAB_PROFILE" \
  go test -mod=readonly -tags=e2e -count=1 -timeout=30m -v \
    -run '^TestAcceptance$' ./tests/e2e
```

### Personal desktop assignment

Select `WORKPLACE-33` with disposable etcd and locally built Samba and
Debian directory client images. The test seeds prepared VM metadata and
sends stock Azure CLI requests through the regional API. The enrolled
directory worker checks the user and group in the live Samba database. The
test exercises the two assignments, cross-subscription denial, updates, and
VM deletion guards. It checks admission against live AD membership and account
status using the native object ID. The launch probe uses two client certificates
over real mTLS and a fixture browser principal. It rejects a missing, unlisted
or replaced certificate, an ARM bearer, a foreign subscription and an invalid
NIC binding. After revoking the first gateway it verifies that the other can
obtain a credential the guest verifier accepts. It checks that renewal requires
the same enrolled gateway identity and returns the session binding without an
RDP credential. Removing the user from the application's AD group denies
renewal even when the desktop was assigned directly to that user. Use a Samba
worker image with the desktop session and native admission operations. Native
admission tests use two guest certificates, check direct and group access,
and reject missing, unbound and foreign identities. The companion case `VM-03`
boots the small Debian VM and verifies profile persistence.

```sh
OCEAN_E2E_PROFILE=managed-directory OCEAN_E2E_CASES=WORKPLACE-33 \
  OCEAN_E2E_DIRECTORY_ETCD="$DISPOSABLE_ETCD_ENDPOINT" \
  OCEAN_E2E_SAMBA_IMAGE="$LOCAL_SAMBA_IMAGE_ID" OCEAN_E2E_ADCLI_IMAGE="$LOCAL_ADCLI_IMAGE_ID" \
  go test -mod=readonly -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

For the internal launch API, configure `region.desktopLaunch.signingKeyFile`
with a private file containing a 32-byte Ed25519 seed and
`region.desktopLaunch.gateways` with 2 to 16 distinct enrolled gateway host
IDs. Use the same seed and allowlist on every regional API replica. Provision
the corresponding raw Ed25519 public key as standard Base64 in the guest
configuration and bind it to the VM's stable machine ID.

The gateway calls `POST {desktopId}/launch?api-version=2026-11-01` at the
regional HTTPS endpoint with its enrolled client certificate and the workforce
user's dedicated desktop application access token. Send an empty request body.
The no-store response contains the authorized user, a 15-second maximum
single-use RDP credential and the NIC and subnet of the destination. The
gateway must establish the connection in that tenant subnet and keep the
credential within the gateway-to-guest connection.

### HTTPS desktop gateway

Run `ocean-desktop-gateway -config gateway.json` on an enrolled gateway.
Deploy two instances with independent host identities behind the redundant
HTTPS frontend. Configure the same public origin, OIDC client and desktop
routes on both. Each route maps an allowlisted browser slug to one assignment
and to the guest's expected subnet and SHA-256 XRDP certificate fingerprint.
Run Apache Guacamole 1.6.0 `guacd` locally with access to the private subnet
and expose it only on loopback. The reference linux/amd64 image is
`docker.io/guacamole/guacd@sha256:f39258e35244b6bf79bc6ac4e60eee176aea6f6a5adb13e8c3090e48df8ae515`.

Register `https://desktop.example.test/oauth/callback` in the dedicated
desktop application and set that application's object ID as
`desktopApplicationId` in the tenant's regional identity configuration.
Apply the existing web application policy to enable sign-in and the desktop
refresh profile. The gateway uses the application's client ID in its own
settings. Obtain `guacamole-common-js/all.min.js` from the verified
[Apache Guacamole 1.6.0 release WAR](https://guacamole.apache.org/releases/1.6.0/).

```json
{
  "listenAddress": "0.0.0.0:8443",
  "tls": {
    "certificateFile": "/etc/ocean-desktop/tls.pem",
    "keyFile": "/etc/ocean-desktop/tls.key"
  },
  "publicOrigin": "https://desktop.example.test",
  "hostConfigFile": "/etc/ocean-agent/config.json",
  "identity": {
    "issuer": "https://identity.example.test/realms/84b678b0-0a39-47d3-a355-ff4d84de4a83",
    "caFile": "/etc/ocean-desktop/identity-ca.pem",
    "clientId": "49ed3571-cafa-493d-9001-7fb492b8be44"
  },
  "guacamoleScriptFile": "/usr/local/share/ocean-desktop/guacamole.min.js",
  "guacamoleScriptSha256": "cc89f710ecc544477dbe6bfea453fab752dafa1b1ab9770f523676e7b744b44a",
  "maximumConcurrent": 32,
  "desktops": {
    "personal": {
      "desktopId": "/subscriptions/310dee94-5876-489a-a5a9-4e25515f30e6/resourceGroups/workplace/providers/Ocean.Desktop/personalDesktops/personal",
      "subnetId": "/subscriptions/310dee94-5876-489a-a5a9-4e25515f30e6/resourceGroups/workplace/providers/Microsoft.Network/virtualNetworks/office/subnets/desktop",
      "fingerprint": "12:34:56:78:90:12:34:56:78:90:12:34:56:78:90:12:34:56:78:90:12:34:56:78:90:12:34:56:78:90:12:34",
      "guacd": "127.0.0.1:4822"
    }
  }
}
```

Open `https://desktop.example.test/d/personal`. Provision the fingerprint
from the intended guest certificate over an authenticated channel. The
gateway uses TLS on the public listener and for the private XRDP connection.
The browser tunnel closes within the current authorization window of at most
15 seconds. An active tunnel is local to its gateway. After a disconnect,
the viewer reloads once and can also reconnect on request. A replacement
gateway establishes a new tunnel using the user's existing IdP session.

### Personal SMB access from the browser desktop

Add a broker entry to `region.desktopLaunch.smbBrokers` for each enabled
tenant and subscription. The region derives the CIFS service principal from
that tenant's configured SMB member. Provision a dedicated Samba account
for constrained delegation with protocol transition and grant exactly that
CIFS service. Install the account's keytab with mode `0600` and a trusted
Kerberos configuration on each regional replica. The Kerberos configuration
selects the tenant's KDCs. The broker uses MIT `kinit`, `kvno` and `klist`
from Debian's `krb5-user` package.

```json
{
  "tenantId": "84b678b0-0a39-47d3-a355-ff4d84de4a83",
  "subscriptionId": "310dee94-5876-489a-a5a9-4e25515f30e6",
  "account": "desktop-broker",
  "keytabFile": "/etc/ocean-desktop/tenant-broker.keytab",
  "kerberosConfigFile": "/etc/ocean-desktop/tenant-krb5.conf",
  "guests": [
    {
      "machineId": "9feab7c2-1302-4622-a932-729678cd61ee",
      "certificateSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ]
}
```

Provision a separate TLS client certificate for each VM under the regional
listener's client CA. Pin its DER SHA-256 fingerprint in the broker entry.
Place the certificate and private key inside the guest, readable by root.
Add a `kerberos` object to the root-owned `/etc/ocean-desktop/guest.json`.
It contains `region` for the regional ARM HTTPS origin, `caFile` for its
trusted CA, `certificateFile` and `keyFile` for the guest's TLS identity,
and `service` for the expected CIFS SPN including the Kerberos realm.
Install `packaging/debian/60-ocean-desktop-cifs` as
`/etc/X11/Xsession.d/60-ocean-desktop-cifs` in the Debian desktop.

The signed XRDP login fails if a configured broker cannot obtain and verify
the personal cache. The guest places the verified cache in its volatile
runtime directory. A fresh signed login or reconnect obtains a new cache.
Private password-based RDP uses the native admission hook described below.

Select `WORKPLACE-34` with the disposable joined desktop and SMB member
used by `WORKPLACE-32`. The gateway host needs the pinned `guacd` image
available to rootless Podman. The development host needs Chromium and the
Debian Python packages `python3-cryptography` and `python3-websocket`.
The probe uses a test OIDC issuer and launch responder alongside the real
gateway, guest and replicated Kerberos endpoint. It verifies a file
round-trip and its Samba audit with the actual mapped AD user. It also
checks guest certificate binding and replay rejection across replicas.

```sh
OCEAN_E2E_PROFILE=domain-join OCEAN_E2E_CASES=WORKPLACE-32,WORKPLACE-34 \
  OCEAN_E2E_DOMAIN_STATE="$LAB_STATE" OCEAN_E2E_DESKTOP_JS="$GUACAMOLE_JS" \
  OCEAN_E2E_DIRECTORY_ETCD="$DISPOSABLE_LOOPBACK_ETCD" OCEAN_E2E_SAMBA_IMAGE="$LOCAL_SAMBA_IMAGE_ID" \
  go test -mod=readonly -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

Select `WORKPLACE-35` to run the same browser and file-service sequence
through real Keycloak MFA and regional ARM launch and renewal. The case
uses the active LDAPS listeners on the two domain controllers from
`WORKPLACE-23`, the same joined Debian desktop and the SMB writer
fixture. It starts a local SSH bridge to run the production Samba Graph
operation on the current writer and seeds the lab VM metadata. It
creates a disposable Keycloak realm and a separate Samba application
grant. Removing just that group membership must close the active
browser tunnel within 15 seconds. The regional audit records the native
directory object and the desktop resource. The SMB audit records the
personal account and the checkpoint activity.

Use a disposable Keycloak HTTPS listener on loopback with both LDAPS
controller certificates trusted. Provide the Keycloak admin client and
secret through the same environment variables as `WORKPLACE-20`, plus
`SSL_CERT_FILE` with the Keycloak lab TLS certificate,
`OCEAN_E2E_JOINED_WEB_STATE` with `reader` and `sid`, and
`OCEAN_E2E_SMB_MEMBER_FIXTURE` with `smbwriter`. Install `socat` for the
private fixture admin connection. Run the preceding command with
`OCEAN_E2E_CASES=WORKPLACE-35`.

Select `WORKPLACE-36` for desktop gateway failover with the same fixtures.
Prepare `farm-1-node-07` and `farm-1-node-08` with Debian's `keepalived`,
`curl` and rootless Podman, and pull the pinned `guacd` image on both.
The two gateway VMs must share the lab management segment and each reach
the private desktop network. The probe uses unicast VRRP on `mgmt0` and
reserves `10.231.1.210` on that disposable segment. An SSH forward from
`farm-1-node-05` gives the local Chromium a stable HTTPS origin.

The probe kills the active gateway process after opening the personal
desktop and proving the encrypted SMB data path. It measures address
transfer and browser recovery, checks both HTTP 101 upgrades and regional
ARM launches under separate gateway certificates, and confirms the same
window manager stays running across reconnection. The browser uses its
existing Keycloak session. Removing the desktop application grant must
still disconnect the replacement tunnel within 15 seconds. The guest
VM and regional test endpoint remain running during this gateway test.

### Native access on the private RDP network

Use the complete `packaging/debian/ocean-desktop-pam` snippet in
`/etc/pam.d/xrdp-sesman` before `common-auth`. Insert
`packaging/debian/ocean-desktop-pam-session` after `common-session`.
Replace earlier copies of the snippets during upgrade. Keep Debian's
`common-auth`, `common-account` and session stack with `pam_systemd`.
Start fresh sessions after upgrading the PAM configuration. The managed
guest admits signed browser launches by default. Enabling native RDP requires
a `native` object in its root-owned guest configuration with the regional
`region` HTTPS origin, `caFile`, `certificateFile` and `keyFile`. Protect
the certificate's key with mode `0600` and root ownership.

Add a binding like this to `region.desktopLaunch.nativeGuests` on every
regional replica. Use the existing personal desktop and its VM machine ID.
Register the guest certificate's DER SHA-256 fingerprint. A guest can use its
existing SMB broker client certificate for the same machine.

```json
{
  "tenantId": "84b678b0-0a39-47d3-a355-ff4d84de4a83",
  "subscriptionId": "310dee94-5876-489a-a5a9-4e25515f30e6",
  "desktopId": "/subscriptions/310dee94-5876-489a-a5a9-4e25515f30e6/resourceGroups/workplace/providers/Ocean.Desktop/personalDesktops/personal",
  "machineId": "9feab7c2-1302-4622-a932-729678cd61ee",
  "certificateSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

On the private network, connect with the canonical workforce UPN
(`user@example.test`) and the normal AD password. PAM authenticates the
password locally. The account hook then submits only the canonical UPN to
`POST /ocean/desktops/native-admission` with guest mutual TLS. The region
looks up the bound tenant and desktop, verifies the current AD grant and
private VM attachment, and audits successful admission under the native
directory object ID. An unavailable dependency or a revoked grant denies
the login. The public desktop entry point is the HTTPS gateway.

The session hook binds the native display to its logind session scope and
requires a running root-managed monitor before starting the desktop. The
monitor requests a lease of at most 12 seconds from the same mutual TLS
endpoint and renews it every four seconds. Explicit denial or a changed
assignment, workforce object, or placement generation ends the display.
Unavailability can use the remaining lease only. On Debian's unified cgroup
hierarchy the monitor pins the session's kernel kill control. The systemd
watchdog also uses that control if the monitor stalls. The lab bounds both
revocation and a stalled monitor at 15 seconds from the injected event.

Select `WORKPLACE-38` using the live browser fixtures from `WORKPLACE-35`.
Place the disposable `smbreader` password in
`OCEAN_E2E_SMB_MEMBER_FIXTURE/smbreader`. Install `pamtester` inside the
desktop and `freerdp3-x11`, `xvfb`, and `xauth` on `farm-1-node-08`.
The probe proves both passwords are valid when the native feature is enabled,
then verifies the assigned account opens a native X session and the other
account reaches a regional admission denial. The browser and encrypted SMB
check exercise the same guest with the native admission hook installed.

Select `WORKPLACE-39` with the same inputs to hold a native connection
beyond its initial lease, remove the user from the separate desktop
assignment group, and measure the end of the display and client connection.
After restoring the assignment, the probe freezes the next session monitor
and measures watchdog recovery. The browser application grant stays in
place during the native cases.

### Small Debian desktop VM

For `VM-03`, prepare a disposable Debian 13 UEFI cloud image on an 8 GiB
raw disk with its own OVMF variables file. Boot it with a temporary NoCloud
seed that sets the fixture's SSH public key, then run
`lab/prepare_debian_desktop.sh` as root. Power the guest off before hashing
the raw disk and OVMF variables. Stage the two files on the primary compute
worker under their SHA-256 names with mode `0600`. Use the pinned host key
for `10.232.1.20` in the fixture's known-hosts file. Use this snapshot in
the isolated lab with a single provisioned guest.

The worker must run the current Debian package. The isolated Ceph pool must
be available and the private client on `farm-1-node-07` needs SSH TCP
forwarding and `nc`. The case uses stock Azure CLI 2.93.0 and a test ARM
identity to register the Linux image, allocate a private NIC, and create and
operate a `Standard_B1s` VM. It checks that XRDP accepts a private TCP
connection and recovers an acknowledged home directory file after a power
cycle. The case exercises the VM data path and the RDP listener.

```sh
OCEAN_E2E_PROFILE=vm-worker-linux \
  OCEAN_E2E_VM_LINUX_STATE="$LAB_STATE" \
  OCEAN_E2E_VM_LINUX_DISK_PIN="$DEBIAN_DISK_SHA256" \
  OCEAN_E2E_VM_LINUX_VARS_PIN="$DEBIAN_VARS_SHA256" \
  OCEAN_E2E_VM_LINUX_SSH_KEY="$DEBIAN_FIXTURE_SSH_KEY" \
  OCEAN_E2E_VM_LINUX_KNOWN_HOSTS="$DEBIAN_FIXTURE_KNOWN_HOSTS" \
  OCEAN_E2E_VM_ETCD="$DISPOSABLE_ETCD_ENDPOINT" OCEAN_E2E_VM_AZ="$(command -v az)" \
  go test -mod=readonly -tags=e2e -count=1 -timeout=20m -v \
    -run '^TestAcceptance$' ./tests/e2e
```

Run `WORKPLACE-37` with the same disk, firmware and SSH inputs and
`OCEAN_E2E_PROFILE=vm-worker-linux-fence`. Set
`OCEAN_E2E_VM_FENCE_PROFILE` to the original profile used to start the
two-worker lab. Keep both compute workers and all three Ceph guests running.
Install `freerdp3-x11`, `xvfb` and `xauth` on the private observer
`farm-1-node-07`. Install the current Ocean package on both compute workers.

The fixture creates a temporary password for the disposable Debian account
and pins the guest's XRDP certificate using the existing SSH trust. A native
FreeRDP session writes a checkpoint from the user's X session. The probe
partitions the initial compute worker from ARM and checks that an expired
lease cannot transfer the disk. The out-of-band KVM supervisor then confirms
the worker stopped. The fence API rejects a forged proof and accepts the
signed proof and its replay. The new FreeRDP session must report a new boot
and the previous checkpoint. The restarted worker must have neither an
assignment nor a writable map for the desktop disk. The probe writes lease,
boot and reconnect measurements to `desktop-vm-fence.tsv`.

Run `WORKPLACE-40` with the `VM-03` inputs and
`OCEAN_E2E_PROFILE=vm-worker-desktop-pair`. Keep the primary compute worker
and all three Ceph guests running. The private observer `farm-1-node-07`
needs `socat`, `nc`, `freerdp3-x11`, `xvfb`, and `xauth`. On the dedicated
`farm-1-node-01`, install `samba-ad-dc`, `ldb-tools`, `krb5-user`, and
`bind9-dnsutils`. Prepare the isolated Samba domain before running the case.
This setup changes the controller's hostname and network configuration.
Use a disposable guest reserved for this test.

```sh
bin/ocean-lab ssh -state "$LAB_STATE" farm-1-node-01 -- 'sudo sh -s' \
  < lab/prepare_desktop_pair_directory.sh
```

Samba listens on `10.232.1.29` for the desktop subnet `10.232.1.16/28`.
The case seeds regional directory placement and uses a test ARM identity.
It creates the test Samba accounts through Ocean's directory Graph worker.
Stock `az rest` registers the pinned image, allocates two private NICs,
provisions two `Standard_B1s` desktops and assigns a different directory
user to each. The probe verifies the running guests' DMI and boot IDs over
pinned SSH and tests native admission over separate guest mTLS identities.
It joins both desktops to Samba and installs the Ocean XRDP PAM hooks.
FreeRDP pins each server certificate and attempts assigned, crossed, and
unassigned logins. The probe observes the running Openbox sessions and
checks that XRDP denies valid crossed and unassigned credentials at
account admission. The test removes the ARM resources and verifies quota
recovery. It records provisioning and admission timings in
`desktop-pair.tsv` and `desktop-pair-rdp.tsv`.

Run `WORKPLACE-41` with `OCEAN_E2E_PROFILE=vm-worker-desktop-windows` and the
same packaged VM prerequisites. Set `OCEAN_E2E_VM_RDP_WINDOWS_STATE` to the
absolute private state directory of the Windows 11 workstation fixture.
Connect that fixture to the same workload switch, set its IPv4 address to
`10.232.1.28/28` without a default gateway, and leave the desktop unlocked.
The fixture needs its QMP socket, probe drive and serial capture. The host
needs Python 3 and `genisoimage`.
The case checks that the native Windows session responds before provisioning
any virtual machines.
Resolve `desk-one.ad.pair.ocean.test` and `desk-two.ad.pair.ocean.test`
on the Windows client to `10.232.1.20` and `10.232.1.21` respectively, using
the lab's private DNS or the disposable Windows hosts file. The case checks
each name against the address allocated by ARM.

Generate a separate short-lived RSA test root. Keep `rdp-root.key` on the
host with mode `0600`. Copy only `rdp-root.cer` to Windows and import it
into the disposable workstation's local machine root store. Verify the
SHA-256 of the copied file before importing it.

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -noenc -days 2 -outform DER \
  -subj '/CN=Ocean desktop pair lab root' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$OCEAN_E2E_VM_RDP_WINDOWS_STATE/rdp-root.key" \
  -out "$OCEAN_E2E_VM_RDP_WINDOWS_STATE/rdp-root.cer"
sha256sum "$OCEAN_E2E_VM_RDP_WINDOWS_STATE/rdp-root.cer"
```

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\rdp-root.cer
Import-Certificate -FilePath .\rdp-root.cer -CertStoreLocation Cert:\LocalMachine\Root
```

The case gives each XRDP server a separate certificate for its private
DNS name and assigned IPv4 address. The observer serves the signed lab
revocation list at `10.232.1.17:18711`. Windows verifies the chain and
revocation status before the installed Microsoft RDP control authenticates
the server. The probe passes disposable passwords through a temporary private
optical image in the guest and restores the original probe medium.
It verifies the matching PAM log and Openbox process on the actual Linux
host for each attempt. The TSV includes the Windows edition, build and
`mstscax.dll` version. Remove the fixture root from the Windows trust store
before reusing the workstation for other work.
[Microsoft RDP control](https://learn.microsoft.com/en-us/windows/win32/termserv/remote-desktop-activex-control-classes)

For the browser identity path, configure `desktopApplicationId` with the
published Graph application object ID in
`identity.onboarding.webDirectories[tenantId]`. The configured application
uses the tenant's dedicated MFA-protected web flow. The authorization action is
`POST {desktopId}/authorize?api-version=2026-11-01` with the application's
access token and an empty body. The result is a short-lived decision with an
assignment ID and machine ID. `WORKPLACE-20` exercises the native Keycloak
token binding and rejects a token issued to the second web application.

### Regional VM store probe

The optional `region.virtualMachines` configuration registers the catalog
for the regional ARM routes. Each `images` entry specifies `tenantId`,
`subscriptionId`, `blobUri`, `sizeGiB`, `imageSha256` and `firmwareSha256`.
Set `osType` to `Linux` for a qualified Linux image. Existing catalog entries
without `osType` default to Windows. A registered image must use the OS in its
catalog entry. The minimum disk is 8 GiB for Linux and 32 GiB for Windows.
The HTTPS URI identifies an operator-prepared image in that subscription.
Catalog lookups use the URI as an identifier. Workers use the paired digests
to verify the files staged by the operator. The optional `diskQuotaGiB`
sets the OS disk quota for each subscription in the region and defaults to
128 GiB. CPU and RAM count against the subscription's workload placement
policy. A VM retains these reservations while it is stopped.

Creating a private network interface reserves its IPv4 address in an
undelegated subnet. VM creation attaches the interface and reserves the OS
disk, worker and quotas in one transaction. Acknowledged VM deletion frees
the disk reservation and detaches the interface. Delete the interface to
release its private address. The VM, image and NIC belong to the same
resource group and subscription.

The regional controller persists signed power-off evidence for the exact
disk writer, withdraws the old assignment and waits for a ready KVM worker
in an allowed pool if capacity is full. It replaces the writer generation
and worker reservation together, preserving the disk, key, machine ID and
private IPv4 address. Start the worker only after obtaining its current
assignment. Lease expiry updates availability without moving the writer.

Run the transaction probe against an isolated loopback etcd. Set
`OCEAN_E2E_VM_AZ` to run the instance-view request with the pinned unmodified
Azure CLI. The probe uses seeded host availability and reports, and the
optional CLI request uses fixture authentication over TLS.

```sh
OCEAN_E2E_VM_ETCD=http://127.0.0.1:12379 OCEAN_E2E_VM_AZ="$(command -v az)" \
  go test -mod=readonly -race -tags=e2e -count=1 \
  -run '^TestRegionalVirtualMachineStore$' -v ./internal/controlplane
```

## Azure CLI identity compatibility

After starting the regional stack and the replicated database, deploy two Keycloak instances and run the sign-in fault check. The verification uses the isolated operator VM and the unmodified Microsoft Debian AMD64 package for Azure CLI 2.93.0. Use the package argument to install it if it is absent. The deploy and verification scripts check the SHA-256 of the supplied artifacts. [Keycloak 26.8.2](https://github.com/keycloak/keycloak/releases/tag/26.8.2) · [Microsoft Azure CLI packages](https://packages.microsoft.com/repos/azure-cli/pool/main/a/azure-cli/)

```sh
python3 lab/keycloak.py --state "$OCEAN_LAB_STATE" --keycloak-archive /path/to/keycloak-26.8.2.tar.gz
python3 lab/verify_identity.py --state "$OCEAN_LAB_STATE" --azure-cli-package /path/to/azure-cli_2.93.0-1~bookworm_amd64.deb
```

Both Keycloak replicas use verified TLS to PostgreSQL and connect to the current primary. The gateways forward OAuth traffic using TLS on both connections. They allow the browser and OAuth endpoints and keep the Keycloak admin and health paths private. Keycloak uses its database-backed cluster discovery with encrypted peer traffic. [Keycloak proxy configuration](https://www.keycloak.org/server/reverseproxy) · [Keycloak distributed caches](https://www.keycloak.org/server/caching)

The check creates an empty CLI cache for each sign-in, selects the assigned subscription, lists its locations, and checks both token audiences and the rejection of invalid or disabled credentials. It stops one Keycloak instance and then restores it. In a separate fault, it waits for PostgreSQL promotion and signs in before the previous database writer rejoins. The respective lab limits are 75 and 120 seconds for the full sign-in and credential checks. The run saves its observations under `evidence/identity-failover.json` in the lab state. This uses a disposable pre-provisioned tenant and subscription. The operator onboarding, directory operation, and role assignment cases exercise separate API paths.

Configure the control plane with the public ocean authority, the public Keycloak origin, and an optional PEM CA for the Keycloak connection. If cloud endpoint discovery is enabled, configure distinct public ARM and Graph origins.

```json
{
  "identity": {
    "authority": "https://id.farm-1.ocean.test",
    "provider": "https://oauth.farm-1.ocean.test",
    "providerCAFile": "/path/to/provider-ca.pem",
    "exchangeSecretDirectory": "/path/to/private/realm-credentials",
    "cloud": {
      "resourceManager": "https://arm.farm-1.ocean.test",
      "microsoftGraph": "https://graph.farm-1.ocean.test"
    }
  }
}
```

With the lab CA trusted, set `AZURE_CORE_INSTANCE_DISCOVERY=false` in the CLI test environment so MSAL uses the registered ocean authority. Azure CLI 2.93.0 discovers these endpoints through `az cloud register --name ocean --endpoint-resource-manager https://arm.farm-1.ocean.test` and `az cloud set --name ocean`. Configure the realm using its tenant UUID. Use `az login --tenant <tenant-uuid> --use-device-code` for users and `az login --tenant <tenant-uuid> --service-principal` with the application ID and secret for automation.

Keycloak 26.8.2 publishes discovery under `/realms/{tenant}/.well-known/openid-configuration`. The CLI requests `/{tenant}/v2.0/.well-known/openid-configuration` and requires a display message in the Device Authorization response. The control plane supplies these two adaptations. Keycloak handles browser authentication, consent, OAuth grants, and signing.

Configure the public Azure CLI client ID `04b07795-8ddb-461a-bbee-02f9e1bf7b46` with device authorization enabled. Map the realm UUID to the ID token's `tid` claim, the user's login name to `preferred_username`, and the Keycloak subject to `sub` in access tokens. Give users the `offline_access` role, enable the corresponding scope on the public client, and set a maximum offline session lifetime.

Configure the public client's access token mapper to give its native grant the sole audience `ocean-token-exchange`. Create this confidential client in each tenant realm with standard token exchange enabled and a distinct private credential. Give it one optional scope named `<resource-origin>/.default` per resource, each mapping to the corresponding single audience. Grant service principals these same optional resource scopes. Store the exchange credentials as private `<tenant-uuid>.secret` files readable by the control-plane service. The directory and files must deny group and other access.

The CLI device flow starts with the ARM scope. The compatibility endpoint obtains a native Keycloak grant and asks Keycloak to exchange the native access token for the requested resource. On refresh it can request ARM or Graph using the same Keycloak session. The response keeps the user's native session and includes the exchanged access token. The endpoint requires the same issuer and subject and exactly one resource audience. Keycloak handles user consent, token lifetimes, and signing. [Keycloak standard token exchange](https://www.keycloak.org/securing-apps/token-exchange)

ARM subscription discovery uses API version `2022-12-01`. It verifies the access token's signature, tenant issuer, expiry, and ARM audience. It reads the tenant's subscription membership from the regional quorum and returns the assigned region for the locations request. The lab seeds a subscription for the two fixture subjects after authenticating them, so the fault runs exercise the subscription API.

## Tenant onboarding

The lab deployment adds a dedicated operator realm and Automation client. The control plane requires a signed ARM access token from that realm and client for `PUT /ocean/tenants/{tenantId}?api-version=2026-11-01`. Register the cloud and sign in using the operator's application ID and secret. An operator can acquire the token without subscription discovery using `--allow-no-subscriptions --skip-subscription-discovery`.

Put `displayName`, `administratorUserPrincipalName`, and `administratorPassword` in a private JSON request file. Choose a tenant UUID before sending the first request. Retain the same UUID and request for retries.

```sh
az rest --method put \
  --url "https://arm.farm-1.ocean.test/ocean/tenants/$TENANT_ID?api-version=2026-11-01" \
  --body @tenant-request.json
```

The response contains `tenantId`, `subscriptionId`, and `administratorId`. The control plane reserves the allocation in etcd, imports and confirms the Keycloak realm and administrator, and then publishes the subscription. An identical request returns the same IDs. A conflicting request returns HTTP 409. After a transient HTTP 503, repeat the request with the original inputs. The allocation fingerprint is keyed and the password stays out of etcd.

The `identity.onboarding` configuration contains the operator tenant and client IDs, the private Keycloak admin origins, the lab admin client and its credential file, and a regional key file. Each API replica uses the same regional key to derive the exchange credential for a tenant. Keep this key with the region's recoverable credentials and provision the files with owner-only access.

Run `python3 lab/verify_onboarding.py --state "$OCEAN_LAB_STATE"` after the identity deployment and CLI installation. The test discards a successful response body, retries through `az rest`, creates a second tenant, and verifies independent administrator sign-ins and cross-tenant denials. It records the resulting IDs and assertions in `evidence/tenant-onboarding.json` under the disposable lab state.

### Managed directory request

The development profile exposes directory requests when `region.managedDirectories`
sets `cpuMillis` and `memoryMiB` per controller. Enable tenant onboarding and
workload placement in the region. Sign in as the initial tenant administrator.
Submit `dnsName`, `netbiosName`, and `subnetId` in a JSON file. Use a private
subnet in the tenant subscription. DNS names use ASCII labels, and NetBIOS
names use up to 15 ASCII characters.

```sh
directory_url="https://arm.farm-1.ocean.test/ocean/tenants/$TENANT_ID/directory?api-version=2026-11-01"
az rest --method put --url "$directory_url" --body @directory-request.json
az rest --method get --url "$directory_url"
```

HTTP 202 means the region saved the request. The response contains an opaque
`directoryId`, a polling URL in the `Location` header, and the current
provisioning state. Identical requests return the same ID, including after an
interrupted response. A different configuration for the same tenant returns
HTTP 409. Ocean holds the target subnet while the
directory exists. It reserves CPU, memory, and private IPv4 addresses for
both controllers in one transaction, using distinct live compute hosts in
permitted pools. A directory-capable host advertises its locally installed
controller image, private network reconciler, and sufficient rootless UID
and GID mappings. An incomplete
placement stays in `Creating` for a later attempt.

Poll with `az rest --method get`. The response lists allocated controllers
with their tenant-private IPv4 addresses, DNS names, and readiness. The
directory reports `Creating` and `Pending` until both assigned controllers
verify their DNS and Kerberos-authenticated LDAP service and present the same
domain SID. Ocean records the completed provisioning and established domain
SID in regional etcd. Later outages change `availability` to `Degraded` or
`Unavailable` while `provisioningState` stays `Succeeded`. Recovery of both
controllers in the same domain restores `Available`.

Each node agent reports on its current placement over host mTLS. Revocation
or reassignment invalidates its observation. Reports expire after 15
seconds without a fresh observation. This status reflects the checks from
inside the controller and the regional assignment. Client reachability has
its own network and domain sign-in probes.

Build the controller image and install the same image on the selected hosts.
Set `enrollment.directoryImage` in each node agent config to its local
`sha256:<image-id>`. Each assigned host can retrieve its controller's
initial bootstrap credential over host mTLS. The region seals that credential
in etcd with the workload key. The agent passes it to Podman through stdin and
mounts it read-only with mode 0400. Each controller uses its own
generation-specific persistent volume on restart.

Before opening its AD listeners, a controller stages its local domain SID.
The node agent confirms it against the controller's current assignment over
host mTLS. The first primary commits the SID in regional etcd. Each startup
must match that SID. A restarted primary receives its expected SID and uses
its existing volume without the bootstrap password. An empty primary volume
can only provision during initial domain creation.

The primary provisions the domain. The replica uses the bootstrap credential
to join over Kerberos, then seeds SYSVOL with its machine account. It checks
the seeded policy ACLs before listening. A persistent join checkpoint lets the
replica retry the seed if the primary goes away during the initial copy.
The replica uses the writer's private AD DNS during bootstrap. Once
initialized, both controllers use their own resolver. Kerberos calls that
target a specific controller use its assigned address directly.
Each initialization checkpoint flushes the staged database and key files to
the controller volume. The first health check also flushes the TLS material
created by the Samba daemon during startup. The node agent can recreate an
uninspectable stopped container from its volume after an unclean shutdown.
Samba DRS replicates directory records in both directions. Both controllers
retain native change notifications and poll their peers every 15 seconds to
catch up after a late join or a disconnection.

The primary is the write endpoint for Group Policy and NETLOGON files. Every
ten seconds it captures SYSVOL with its security descriptors and exposes the
finished snapshot through an encrypted SMB share. The source permits the
replica's machine account from its assigned private address. The replica
uses its own Kerberos credential and verifies the domain SID and ACLs in a
staged copy. It waits for the corresponding Group Policy directory objects
and versions to arrive through DRS before atomically switching the local
SYSVOL directory. The replica serves SYSVOL and NETLOGON read-only and
continues serving its last verified policy snapshot during a source outage.

```sh
nice -n 10 podman build -t localhost/ocean-directory:lab packaging/samba
image_id=$(podman image inspect --format '{{.Id}}' localhost/ocean-directory:lab)
OCEAN_E2E_PROFILE=managed-directory OCEAN_E2E_SAMBA_IMAGE="sha256:${image_id#sha256:}" \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' ./tests/e2e
```

The probe runs both controllers on one isolated rootless Podman network. It
checks that DNS stays closed until the staged SID is authorized. It verifies
that a fresh primary volume refuses to provision after the SID is established.
It compares employee identity and SYSVOL bytes, checks that the employee cannot
write the policy, and tests each controller with its peer stopped. The client
uses AD DNS for Kerberos and SMB discovery. The probe reopens both volumes
without bootstrap credentials and requires new group memberships to converge
in either direction within 45 seconds. It revokes a membership while the
primary is stopped and requires the restarted primary to observe the change
within 45 seconds. It also updates an existing Group Policy version through
SMB and the directory, checks the new bytes and a customized per-file deny
ACE on the replica within 65 seconds, and repeats the checks after the
primary stops and the replica restarts. The harness stores the Markdown
report, TSV, and client logs under `artifacts/e2e`.

The fixture also permanently removes its stopped replica container, cleans
up its directory and DNS metadata through the surviving controller, and
joins a replacement replica on an empty volume. It checks a fresh controller
account GUID and the original domain and employee identities, membership,
policy version, and ACL. The replacement then serves clients with the primary
stopped. This recovery run uses controlled Podman stops on one host.

To enable fenced controller replacement, configure
`region.directoryFencePublicKeyFile` with the out-of-band fencing authority's
Ed25519 public key in PEM format. Configure the same key on every regional
API replica. The authority signs an attestation after observing the exact
failed host is powered off and preventing it from restarting outside Ocean.
The JSON attestation includes `action: ReplaceDirectoryReplica`,
`tenantId`, `subscriptionId`, `directoryId`, `hostId`, `placementId`,
`generation`, `observation: PoweredOff`, and an RFC 3339 `observedAt`.
Encode the original signed bytes and signature as base64 in the envelope
fields `attestation` and `signature`.

```sh
replace_url="https://arm.farm-1.ocean.test/ocean/tenants/$TENANT_ID/directory/replaceReplica?api-version=2026-11-01"
az rest --method post --url "$replace_url" --body @signed-directory-fence.json -o none
az rest --method get --url "$directory_url"
```

The initial request requires a matching fence no more than two minutes
old and an expired or removed host availability record. HTTP 202 means
Ocean recorded the signed evidence and revoked the failed host's identity.
The primary removes the retired replica's AD and DNS metadata. Its node
agent acknowledges cleanup through the current host assignment. The
regional reconciler then assigns another eligible host, preserving the
replica's private IP and transferring the capacity reservation. The
replacement rejoins the existing domain with its established SID and
the sealed directory join credential. It publishes readiness after the
data-plane probes pass. Replaying an accepted envelope preserves the
original replacement.

To replace the current writer, sign an attestation with
`action: ReplaceDirectoryPrimary` and submit it to the writer replacement
endpoint. The attestation identifies the writer's current host, placement and
generation. The survivor needs a recent health report for the established SID.

```sh
replace_url="$directory_url_base/replacePrimary?api-version=2026-11-01"
az rest --method post --url "$replace_url" --body @signed-primary-fence.json -o none
az rest --method get --url "$directory_url"
```

Ocean revokes the fenced writer and suspends delegated join and Graph tasks
while the survivor takes over. The survivor verifies its local SYSVOL against
the replicated policy versions, takes ownership of all seven FSMO roles, and
removes the failed controller's AD and DNS records before serving writable
SYSVOL. Its mTLS acknowledgement and fresh health report permit writer tasks
and placement of a new replica. DNS names and IP addresses remain tied to
the controller slots. The replacement uses the old writer's slot, a new
generation, and a separate host and volume. Directory status identifies the
controller designated for Ocean-managed writes once it has acknowledged
promotion.

AD replication is asynchronous. A valid fence establishes that the old
writer is off. The surviving domain reflects the changes that reached it.
If the local GPO data and version disagree, Ocean withholds writer promotion.
When the replica is still serving, it remains available with read-only
SYSVOL while the inconsistency is investigated.
Measure the replication gap and recovery time under the intended load before
assigning a service guarantee.

The same profile runs the `az rest` request and status commands with Azure
CLI 2.93.0 against a loopback HTTPS contract fixture and a signed fixture
token. The runtime and CLI probes are independently selectable with
`OCEAN_E2E_CASES=WORKPLACE-04` or `OCEAN_E2E_CASES=WORKPLACE-05`.
Add `WORKPLACE-06` to `OCEAN_E2E_CASES` and set
`OCEAN_E2E_DIRECTORY_ETCD` to an isolated etcd endpoint to exercise regional
fencing, promotion admission and placement with simulated host identities and
power evidence. Select `WORKPLACE-12` to exercise actual Samba and SYSVOL writer
promotion and replacement with controlled Podman stops on one host. A
replacement replica needs a valid directory join credential. The physical
fencing and client sign-in gates are tracked in [issue #50](https://github.com/Weichwolf/ocean/issues/50).

### Regional delegated machine joins

The tenant administrator can issue a join authorization with the stock Azure
CLI. Use a new lowercase UUID for the authorization and a private JSON file
with `machineName`, `expiresAt`, and `password`. Use an uppercase NetBIOS
computer name, a Unix timestamp 15 seconds to 10 minutes in the future, and a
random password of 32 to 128 printable ASCII characters.

```sh
join_url="$directory_url_base/joinAuthorizations/$AUTHORIZATION_ID"
az rest --method put --url "$join_url?api-version=2026-11-01" \
  --body @"$PRIVATE_STAGE_REQUEST" -o json
az rest --method get --url "$join_url?api-version=2026-11-01" -o json
az rest --method post --url "$join_url/close?api-version=2026-11-01" -o json
```

Set `directory_url_base` to the managed directory URL before its query string.
Wait for `Ready`, then use its `userPrincipalName` and the submitted password
to join the named computer. After the guest verifies its secure channel,
submit the close request and read the status until it is `Closed`. A
premature close returns to `Ready` once the writer rejects the operation.
Other outcomes are `Rejected` for a rejected stage and `Expired` at the
authorization deadline. Replay the same UUID, name, and deadline to read the
original authorization. The first accepted password applies for its lifetime.

The region serializes join actions per directory. The password is sealed
while the request waits on a short-lived etcd key. Only the certified writer
and its current assignment generation can read the job. The agent passes the
request to Samba on standard input. The result and audit records contain
authorization metadata. Protect the local request file and avoid debug
logging when transmitting its body.

Run `WORKPLACE-09` with the same images as `WORKPLACE-08`, plus
`OCEAN_E2E_DIRECTORY_ETCD` pointing to a disposable etcd endpoint and pinned
Azure CLI 2.93.0. The case uses a loopback TLS issuer and regional API, a real
mTLS worker, a single local Samba writer, and the Debian client fixture.

### Delegated join on the directory writer

The controller can prestage a computer and issue permissions to a temporary AD
principal for that computer. On the first successful staging operation, Ocean
sets the domain's default workstation quota to zero so a regular principal
cannot provision a different machine through the default quota. The temporary
principal receives only the object-level rights needed for the intended join.

Send `stage-join` a private JSON request on standard input. Include
`requestId` as a lowercase UUID, `machineName` as an uppercase NetBIOS
computer name, `expiresAt` as a Unix timestamp up to ten minutes in the
future, and `password` as a generated random password of 32 through 128
printable ASCII characters. Repeat an in-flight request with the same fields.
The controller prints the UPN and authorization metadata without the password.
Deliver the join password through a private channel.

```sh
nice -n 10 podman exec -i "$CONTROLLER" /usr/bin/python3 \
  /usr/local/lib/ocean-directory/controller.py stage-join <"$PRIVATE_STAGE_REQUEST"
adcli join --domain "$DOMAIN" --domain-controller "$CONTROLLER_DNS" \
  --computer-name "$MACHINE" --host-fqdn "$MACHINE_FQDN" --login-user "$JOIN_USER" \
  --stdin-password <"$PRIVATE_JOIN_PASSWORD"
adcli testjoin --domain "$DOMAIN" --domain-controller "$CONTROLLER_DNS"
nice -n 10 podman exec -i "$CONTROLLER" /usr/bin/python3 \
  /usr/local/lib/ocean-directory/controller.py close-join <"$PRIVATE_CLOSE_REQUEST"
```

Use the UPN's account name as `JOIN_USER`. Keep the temporary files
operator-only and remove them after the procedure. The close request contains
the original request ID, machine name, and expiry. Close after the client
verifies its machine credential. Closing disables the principal and removes
its ACLs. If unused, the authorization expires in AD and the writer removes
its ACLs. The credential is active until close or expiry. This procedure runs
locally on the designated writer. Validation from Windows guests is tracked
in [issue #50](https://github.com/Weichwolf/ocean/issues/50).

Run `WORKPLACE-08` with the controller image and the isolated Debian client
fixture built from `tests/e2e/testdata/workloads/domain-join-client`. Supply both
local image IDs, including their `sha256:` prefix.

```sh
client_id=$(nice -n 10 podman build --quiet \
  tests/e2e/testdata/workloads/domain-join-client)
OCEAN_E2E_PROFILE=managed-directory OCEAN_E2E_CASES=WORKPLACE-08 \
  OCEAN_E2E_SAMBA_IMAGE="sha256:${image_id#sha256:}" \
  OCEAN_E2E_ADCLI_IMAGE="sha256:${client_id#sha256:}" \
  go test -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

### Standalone domain recovery

On the designated SYSVOL writer, run `backup-domain` with a current domain
Administrator password on standard input. Capture standard output as a
private file. Keep the command status and diagnostics separate from the
archive. The archive contains the native Samba database backup and the
verified policy files and ACLs. The command rejects a policy change observed
while the native backup runs.

```sh
umask 077
nice -n 10 podman exec -i "$CONTROLLER" /usr/bin/python3 \
  /usr/local/lib/ocean-directory/controller.py backup-domain \
  <"$ADMINISTRATOR_PASSWORD_FILE" >"$BACKUP_STAGING/directory.tar"
sha256sum "$BACKUP_STAGING/directory.tar"
openssl cms -encrypt -aes-256-gcm -binary -in "$BACKUP_STAGING/directory.tar" \
  -outform DER -out "$BACKUP_STAGING/directory.cms" "$BACKUP_RECIPIENT_CERT"
```

Store the encrypted archive outside both controller hosts. Keep the
decryption key separately and record an authenticated copy of the archive
SHA-256, directory ID, DNS name, NetBIOS domain name and SID. Remove plaintext
staging after encryption. The archive contains password hashes and machine
credentials. Restrict access to the backup and its decryption key.

For a full-domain disaster, permanently isolate all former **controller**
instances and their volumes from the tenant network before making a recovery
controller reachable. Decrypt the archive into private staging. With a
compatible controller image, use a dedicated, empty volume at
`/var/lib/ocean-ad`, start the one-shot container with `--network none`, and
run `restore-domain <recorded-sha256>` with the decrypted archive on standard
input. Set the original `OCEAN_AD_DIRECTORY_ID`, `OCEAN_AD_DNS_NAME`,
`OCEAN_AD_NETBIOS_NAME`, and `OCEAN_AD_EXPECTED_SID`. Set the recovery
controller's private IP in `OCEAN_AD_ADDRESS` and a distinct NetBIOS-safe
hostname in `OCEAN_AD_RECOVERY_NAME`. Use the same UID/GID mappings as the
controller runtime. Recovery removes the old controller accounts and rotates
the Kerberos ticket-granting keys. It also revokes outstanding delegated join
accounts and removes their ACLs. Clients need fresh tickets.

After the isolated restore succeeds, start the recovery controller using the
same volume and settings, with `OCEAN_AD_REQUIRE_AUTHORIZATION=1`. Confirm the
recorded SID before responding to the startup challenge. Check DNS, fresh
Kerberos authentication, the existing member's secure channel, group
membership and SYSVOL access before restoring client routing. This
operator procedure restores a standalone controller. Regional orchestration
can rebuild the pair using the same backup format.

Run the local probe using the built controller image. The probe encrypts a
backup, deletes both original controller volumes, rejects a corrupted archive
and checks continued Samba member trust from its original client state.

```sh
OCEAN_E2E_PROFILE=managed-directory OCEAN_E2E_CASES=WORKPLACE-07 \
  OCEAN_E2E_SAMBA_IMAGE="sha256:${image_id#sha256:}" \
  go test -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

### Coordinated directory recovery

The site fencing authority must verify that both assigned controller hosts
are powered off and keep their old volumes isolated. Sign one attestation
with `action: RecoverDirectory`, the tenant, subscription and directory IDs,
a new lowercase UUID in `recoveryId`, the plaintext backup digest in
`backupSha256`, and `observation: PoweredOff` with an RFC 3339 `observedAt`.
Put both current assignments in `controllers` in slot order with their
`hostId`, `placementId` and `generation`. Encode the signed bytes and
Ed25519 signature in the same base64 envelope as controller replacement.

```sh
recovery_url="https://arm.farm-1.ocean.test/ocean/tenants/$TENANT_ID/directory/recoveries/$RECOVERY_ID?api-version=2026-11-01"
az rest --method put --url "$recovery_url" --body @signed-directory-recovery.json
az rest --method get --url "$recovery_url"
```

`Fenced` means both old host identities were revoked and their active
delegated authorizations were invalidated. The regional reconciler reserves
two distinct eligible hosts and keeps the tenant's IP and quota reservations.
When the operation shows `AwaitingRestore`, deliver the decrypted archive to
its `writerHostId` through the site's private operator channel. On that host,
stage the archive as a regular file owned by the agent with mode 0600 at
`<enrollment.stateDirectory>/directory-recovery/<recoveryId>.tar`. Publish it
with an atomic rename once the copy and checksum verification have completed.
Keep the encrypted original and decryption key independently available.

The agent restores into its new private volume in an offline container.
It checks the signed digest, the component digests and
the directory SID. The restore resets the built-in administrator credential
to a fresh value sealed by the region and removes old delegated grants. The
new writer requests regional startup authorization before listening.
The standby joins the restored domain once the writer reports healthy.
Both controllers get new names and generations. Clients keep their existing
DNS addresses and rediscover the new names through AD DNS.

Ocean resumes Graph and new join authorization work after both controllers
report the original SID. The status becomes `Succeeded` and the operation
can be replayed with the same signed envelope. Remove the site-staged
plaintext after successful recovery. Issue fresh join IDs for machines that
still need to join. Clients and credentials created after the backup can
require reconciliation because the restore returns the directory to the
captured state.

Use `WORKPLACE-13` to recover a new pair from encrypted media and measure
recovery on one lab host. `WORKPLACE-05` exercises the CLI contract and
`WORKPLACE-06` exercises the regional transaction with signed fixture
evidence and disposable etcd. The Windows and independent-host recovery
gates are tracked in [issue #50](https://github.com/Weichwolf/ocean/issues/50).

### Fresh directory with packaged agents

`WORKPLACE-16` provisions a new Samba AD domain through the regional ARM
API. It uses a disposable Debian KVM lab with two controller hosts and a
separate Debian client. Start only the three guests in farm 1. Build the
agent package and export the pinned local Samba image as an OCI archive.

```sh
make deb-agent
bin/ocean-lab up -state "$OCEAN_DIRECTORY_LAB" -profile lab/profiles/domain-join.yaml \
  -image "$DEBIAN_QCOW2" -only farm-1-node-01 -only farm-1-node-02 -only farm-1-node-03
python3 -B lab/prepare_managed_directory.py --state "$OCEAN_DIRECTORY_LAB" \
  --package "$AGENT_DEB" --samba-archive "$SAMBA_OCI_ARCHIVE"
OCEAN_E2E_PROFILE=managed-directory OCEAN_E2E_CASES=WORKPLACE-16 \
  OCEAN_E2E_PACKAGED_DIRECTORY_STATE="$OCEAN_DIRECTORY_LAB" \
  OCEAN_E2E_PACKAGE="$AGENT_DEB" OCEAN_E2E_DIRECTORY_ETCD="$DISPOSABLE_ETCD_URL" \
  OCEAN_E2E_SAMBA_IMAGE="sha256:${image_id#sha256:}" \
  go test -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

The probe supplies a disposable HTTPS enrollment endpoint and test OAuth
issuer. It starts the installed rootless node agent and system network
service on both hosts. The stock CLI submits and replays the request and
checks the scope of access. The Debian client uses the assigned private
addresses to verify AD discovery, acquire a fresh Kerberos ticket from
each controller, and read the original SYSVOL file through SMB. The probe
powers off and restarts each controller separately. The report records the
API degradation interval and confirms the surviving data path and the
original placement on return. All three guests run on one KVM host.

### Regional recovery with existing Windows members

`WORKPLACE-14` combines the regional ARM and enrollment handlers, etcd, two
real Debian node agents, and the existing Windows Server Core and Windows 11
members. Use a disposable `domain-join` lab with only
`farm-1-node-01` and `farm-1-node-02` selected and running. Keep both original
member disks and the independent backup in private storage. Use writable
overlays and the original firmware and TPM state when reusing the members.
Their original `10.232.1.20` and `10.232.1.21` addresses must reach the lab's
isolated workload network.

Install Podman and its rootless UID mapping tools on the Debian fixtures,
load the same pinned Samba image under the `ocean` account on each, and run
`make build` locally. Before the Windows guests boot, attach
`lab/verify_windows_directory_recovery.ps1` on their `OCEAN_PROBE` media.
For resumed overlays, build the probe ISO while the guests are off.

Decrypt the backup into a private file. Put `metadata.json` beside it with
the original `identity` object from the bundle manifest, the plaintext
`archiveSha256`, and `policySha256` for
`ad.ocean.test/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI`
from the archived SYSVOL. The test submits a signed fixture fence for the
archived source slots and uses the guest workload NICs for the two restored
controller addresses. The node agents enroll over the lab-only QEMU host
gateway and use their certificates for assignments and startup authorization.

```sh
OCEAN_E2E_PROFILE=managed-directory OCEAN_E2E_CASES=WORKPLACE-14 \
  OCEAN_E2E_WINDOWS_RECOVERY_STATE="$OCEAN_RECOVERY_LAB" \
  OCEAN_E2E_WINDOWS_RECOVERY_ARCHIVE="$PRIVATE_BACKUP_TAR" \
  OCEAN_E2E_DIRECTORY_ETCD="$DISPOSABLE_ETCD_URL" \
  OCEAN_E2E_SAMBA_IMAGE="sha256:${image_id#sha256:}" \
  go test -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

During the run, read `recovery-phase.json` from the lab state. Sign into
both existing members as the restored fixture administrator and run the
probe in an elevated Windows PowerShell session. The fixture writes its
temporary administrator password to the private
`recovery-fixture-admin.secret` in the lab state. Pass the recovery ID,
stage, controller, and address from the phase file. Run `-Action Machine`
in both stages. After the survivor stage's machine check, sign out and sign
in as the original fixture employee and run `-Action Employee` on both
guests. The test changes the phase after it observes both initial machine
records, powers off the recovered writer VM, and sees `Degraded` through
the regional API. Its runner collects only the records for that recovery
ID and saves the report in the acceptance evidence.

This lab exercises the Windows data path and real regional recovery on
one KVM host. Production fencing and independent physical failure domains
have separate acceptance gates.

### Regional Graph changes on Windows

`WORKPLACE-15` uses the same disposable recovery lab and independent archive.
Start the two Debian nodes and the existing Server Core member. Attach
`lab/verify_windows_directory_graph.ps1` to the member's `OCEAN_PROBE` media
before boot. Run the command above with `OCEAN_E2E_CASES=WORKPLACE-15`.

After recovery, the test signs in with the stock Azure CLI to the isolated
fixture OAuth issuer. It creates a user and security group through the regional
Graph API and checks their GUIDs and SIDs directly on the writer. The group's
test share contains a per-run value. The certified node agent applies the
directory changes.

Sign into the existing Server Core member as the temporary recovery
administrator and open elevated Windows PowerShell. Get its private password
from `recovery-fixture-admin.secret`. When `graph-phase.json` appears, invoke
the probe once for each new stage:

```powershell
$media = Get-Volume -FileSystemLabel OCEAN_PROBE
& ($media.DriveLetter + ':\verify_windows_directory_graph.ps1') `
  -RunId $runId -Stage $stage -Controller $controller -Address $address -GroupSid $groupSid
```

Use the fields from the phase file. Enter the password from
`graph-fixture-initial.secret` or `graph-fixture-rotated.secret` as indicated by
the phase's `credential` field. The probe starts a new Windows logon session,
verifies the actual group SID and requests a fresh CIFS ticket. It checks the
SMB result before membership, with membership, and after revocation. It also
checks sign-in after the CLI rotates the password and disables the user.
The acceptance case verifies the original account's disabled flag directly
in Samba and records the Windows logon error code.
Store the secret files in the private lab directory and keep them out of
test artifacts. The serial records and acceptance evidence contain only the
test identities and results.

## Tenant directory users

The initial tenant administrator uses Microsoft Graph `v1.0` with a Graph
access token. Lists support an exact UPN or a display-name prefix, with server
paging. Object lookup accepts a UUID or a UPN. The administrator can change a
user's display name, mail alias, login status, and password.

For a tenant with a managed domain, `az ad user create`, `list`, `show` and
`update` operate on Samba accounts in `OU=Ocean Workforce Users`. Use the
domain's DNS suffix in the UPN. The account name starts with an ASCII letter
and can contain up to 20 letters, digits, dots, underscores, or hyphens.
Graph uses the AD object GUID as the ID and derives `mailNickname` from the
configured mail alias at the AD domain. Built-in accounts, privileged
system accounts, and delegated join principals are outside the workforce
scope. Disable a managed account with `az ad user update --account-enabled
false`. The managed user profile rejects permanent user deletion.

The certified writer receives a sealed, short-lived operation through
the host's mTLS connection. A successful response requires the native
directory result. Requests wait for that result and return an error if
the writer is unavailable. A concurrent request for the same directory can
receive HTTP 429 and `Retry-After`. The writer's audit records contain
operation metadata. Existing Keycloak users require a separate migration.
Run `WORKPLACE-10` with the prerequisites for `WORKPLACE-09` to check the
managed profile with Azure CLI and fresh Debian Kerberos requests.

For tenants without a managed domain, Keycloak continues to store the
directory user and enforce sign-in. The `az ad user delete` command is
available in that profile. The original tenant administrator can update
their Keycloak profile and password and must remain enabled. Ocean declares
the Graph display name and alias as managed Keycloak attributes writable by
its admin API. Realm-scoped device login uses the bounded offline session
policy configured at registration. [Keycloak user profiles](https://www.keycloak.org/docs/latest/server_admin/index.html#user-profile)

Run `python3 lab/verify_onboarding.py --state "$OCEAN_LAB_STATE" --directory-users` to exercise the user lifecycle with two freshly onboarded tenants. The check verifies that updates preserve the mail alias, regular users are denied directory administration, and deleted users cannot start a new login. Evidence is written to `evidence/graph-users.json`.

## Managed security groups

`az ad group create`, `list`, and `show` manage global security groups in
`OU=Ocean Workforce Groups`. Graph uses the native AD object GUID as the ID
and the AD account name as the mail nickname. The corresponding AD group
SID can be used in ACLs. Managed groups contain direct workforce users from
the same domain.

| CLI operation | Graph v1.0 requests |
| --- | --- |
| `az ad group create` | `GET /groups` with a display-name and mail-nickname equality filter, then `POST /groups` on a miss |
| `az ad group list` | `GET /groups` with optional display-name prefix and pagination |
| `az ad group show --group <id>` | `GET /groups/<id>` |
| `az ad group member add` | `POST /groups/<id>/members/$ref` with a member object reference under the configured Graph origin |
| `az ad group member list` | `GET /groups/<id>/members` with pagination |
| `az ad group member remove` | `DELETE /groups/<id>/members/<member-id>/$ref` |

Repeated membership adds and removals preserve the same AD membership.
Use a fresh authentication session to observe new group permissions. Run
`WORKPLACE-11` to exercise the stock CLI workflow and a real Kerberos SMB
access check against a share restricted to the native group.

## Tenant applications and service principals

Use `az ad app create --display-name <name>` to register a single-tenant application, then `az ad sp create --id <app-id>` to provision its service principal. The application object ID, app ID, and service principal object ID are distinct. The app ID identifies the client during `az login --service-principal`. Access to a subscription requires a separate authorization grant.

Use `az ad app credential reset --id <app-id> --append` to add a password credential. Each password has its own identifier and validity interval. The add operation returns the secret once. Directory reads expose credential metadata. The regional store keeps a keyed verifier for each secret and uses conditional updates for concurrent credential changes. To remove a password, use `az ad app credential delete --id <app-id> --key-id <key-id>`. Removed and expired passwords are denied at the next authentication. The supported validity limit is two years, with at most 64 password credentials per app. [Graph addPassword](https://learn.microsoft.com/en-us/graph/api/application-addpassword?view=graph-rest-1.0)

Run `python3 lab/verify_onboarding.py --state "$OCEAN_LAB_STATE" --directory-users --directory-apps` to exercise these commands. The run verifies separate ARM and Graph tokens from fresh CLI caches, rejects cross-tenant reads, signs in with both secrets after append, and checks that the remaining secret works after revocation. Inspect `evidence/graph-applications.json` for the object IDs and assertions.

For web application registration, use `az ad app create --display-name
<name> --sign-in-audience AzureADMyOrg --web-redirect-uris <https-callback>`.
The register and read contract stores exact HTTPS callback URIs and returns
them under `web.redirectUris`. Replay uses the same callback list and retains
the existing object and client IDs. A replay that changes the callback list
returns a conflict. The Graph probe uses signed fixture identities and a
disposable loopback etcd. Register a separate automation application for
service principals and Graph password credentials.

```sh
OCEAN_E2E_PROFILE=managed-directory OCEAN_E2E_CASES=WORKPLACE-17 \
  OCEAN_E2E_DIRECTORY_ETCD="$DISPOSABLE_ETCD_ENDPOINT" \
  go test -mod=readonly -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

`WORKPLACE-18` exercises preparation of the native OIDC clients on a disposable
Keycloak 26.8.2 instance. Set `OCEAN_E2E_KEYCLOAK_ADMIN_ORIGIN` to its HTTPS
origin, `OCEAN_E2E_KEYCLOAK_ADMIN_CLIENT` to an admin service account client
with the `kc-admin-api` scope, and `OCEAN_E2E_KEYCLOAK_ADMIN_SECRET` to its
private secret file. The Go client must trust the instance's TLS certificate.
The test creates and removes an isolated tenant realm. It confirms that two
web registrations preserve their callbacks and share a dedicated browser
flow with no change to the tenant realm's default flow. The prepared clients
reject authorization before a policy is published.

`WORKPLACE-19` uses the same Keycloak admin access with an isolated pair of
Samba controllers on the test machine. The Keycloak truststore must contain
the CA for the controllers' LDAPS certificates. Publish each controller's
LDAPS port on loopback with a certificate valid for `127.0.0.1`.

Set `OCEAN_E2E_SAMBA_FEDERATION_STATE` to the private state directory for an
`ad.ocean.web.test` fixture. Its `name` file contains the Podman name prefix
`ocean-web-ad-…`, with controllers suffixed `-dc1` and `-dc2`. The `port1`,
`port2`, `sid`, and `directory-id` files contain their published ports and
directory identity. Provision the ordinary `ocean-sso-reader` and `outsider`
accounts outside the managed workforce OU. Provision `employee` through a
managed user task and grant it membership in the managed `WebLab` security
group. The `reader`, `employee`, `outsider`, `employee-guid`, and `group-guid`
files contain the fixture credentials and expected native IDs. All state
files must be private.

The test checks scoped imports, direct group membership and both object
GUIDs. It stops the disposable primary, verifies fresh LDAP authentication
through the surviving controller, and restarts the primary using the fixture
SID authorization. It then checks group removal and disabled credentials
with a test-only Keycloak password client. Samba rejects membership changes
attempted via the LDAP reader. The browser and application access tests have
their own acceptance criteria.

### Publish a managed web application

Configure `identity.onboarding.webDirectories` on each regional API replica.
Each key is a tenant ID. Its entry identifies the managed `directoryId` and
`domainSid`, two ordered private `ldaps://host:port` `connectors`, and a
`readerSecretFile` readable by the API process with owner-only permissions.
The connectors must reach the same Samba domain from every Keycloak replica.
Install the issuers of both endpoint certificates in the Keycloak truststore
and provision `ocean-sso-reader` as an ordinary account outside the workforce
OU. The API checks both reader binds before first enabling LDAP federation.

Register a web application with `az ad app create` and save its application
object ID. Sign in as the tenant administrator to publish a list of up to
32 managed AD security group GUIDs that can access it.

```sh
policy_url="$OCEAN_ARM/ocean/tenants/$TENANT_ID/directory/webApplications/$APPLICATION_OBJECT_ID?api-version=2026-11-01"
az rest --method put --url "$policy_url" --body @web-policy.json -o json
az rest --method get --url "$policy_url" -o json
```

`web-policy.json` contains `{"groupIds":["<managed-ad-group-object-guid>"]}`.
Replaying the same group set preserves the client. A different set returns
`WebApplicationPolicyConflict`. Update native AD membership to grant or
revoke a user's access. If publication reports a temporary provider failure,
replay the original request. A GET reports `Pending` for a reserved policy
until the native client is enabled and confirmed.

Use the returned `issuer`, the Graph `appId`, the exact registered callback,
and OIDC authorization code with S256 PKCE. The browser client requires the
`ocean-web` assurance claim and uses a 120-second access-token lifetime.
The dedicated desktop gateway uses a refresh token held in process memory.
Validate the issuer, client audience, nonce and
expiry when consuming tokens. The LDAP group filter uses native object
GUIDs, so a recreated group with the same name requires its own policy grant.

`WORKPLACE-20` uses the WORKPLACE-19 fixtures, Python 3, stock Azure CLI
2.93.0, Chromium, Node.js, `certutil` and the CA from `SSL_CERT_FILE`. It
starts with an empty CLI cache and completes a device login. It registers
both apps with `az ad app create` and publishes their policies with `az rest`.
A clean Chromium profile without a domain ticket signs in with password and
OTP, then follows the second app's callback from the same browser session.
The verifier checks the signed audiences, exact callbacks, PKCE, denial of
an out-of-scope LDAP user, selective revocation and group-name reuse. The
case uses loopback ingress and disposable application storage. The probe
imports the lab CAs into Chromium's disposable profile. [Chromium Linux certificate management](https://chromium.googlesource.com/chromium/src/%2Bshow/f6f63071cc0aaf9a4865b31d0fccd5bca5e0cb89/docs/linux/cert_management.md)

### Enable web Kerberos for a managed tenant

Set `kerberosKeytab` in the tenant's `identity.onboarding.webDirectories`
entry to the same absolute path on every Keycloak replica. Keycloak needs
read access to that private keytab. Export the current keys for the tenant
domain's `HTTP/<public-oauth-host>@<AD-REALM>` principal. Use the named HTTPS
host of `identity.provider` as `<public-oauth-host>`, without a port. Set the
realm to the Samba DNS domain in uppercase. Use a dedicated Samba service
account with AES tickets. Keep the LDAP reader account separate.

Replay the existing web `az rest` policy after staging the keytab. Ocean
enables Kerberos on the previously configured LDAP provider and confirms
that SPNEGO is disabled on the standard browser binding.
The web client first offers SPNEGO, and its interactive fallback uses the
Samba password with TOTP. Configure browsers to send negotiation credentials
to the public OAuth HTTPS origin. [Keycloak Kerberos configuration](https://www.keycloak.org/docs/26.8.2/server_admin/index.html#_kerberos)

`WORKPLACE-21` uses the WORKPLACE-19 Samba and Keycloak fixture and the
WORKPLACE-20 CLI activation path. Set `OCEAN_E2E_KERBEROS_BROWSER_STATE` to
a private directory with `service.keytab`, `employee.ccache`, `krb5.conf`,
and `tls.pem`. Use a Keycloak HTTPS certificate issued by the CA in
`tls.pem`. The test runs Firefox ESR on Debian with a fresh profile, imports
the fixture CAs through `certutil`, and verifies the signed OIDC response
from a new browser session with a real Samba service ticket. Restrict the
fixture KDC to the isolated lab, and keep the ticket cache and keytab private.
The probe also checks the live UserInfo response for the token issued before
the account is disabled and measures the denial of a new authorization code.

`WORKPLACE-22` exercises stock Azure CLI 2.93.0 against the compatibility
handlers and the same real Keycloak and Samba fixtures. Set `SSL_CERT_FILE`
to the Keycloak lab CA and provide the Kerberos fixture keytab. The probe
creates an existing tenant and a tenant eligible for web federation. It runs
device-code and service-principal sign-in from separate temporary CLI caches
for each tenant. It checks subscription and location discovery, audience and
subject stability, tenant isolation in Graph, and administrator-only access.
The managed tenant publishes its Kerberos policy with an authenticated
`az rest` call, and both tenants repeat the checks with new caches. The
regional reservation and application records are disposable fixture data.

`WORKPLACE-23` uses the running `domain-join` lab and its verified SSH host
keys. In the isolated domain, keep the primary at `farm-1-node-01`, promote
`farm-1-node-03` as a replica, and use the joined Debian client at
`farm-1-node-02` with Firefox ESR, `certutil`, `adcli`, and SSSD's PAM
modules. Create `webemployee@ad.ocean.test` in the workforce user OU and
assign it to `OceanWebJoined`, a security group in the workforce group OU.
Keep both LDAPS connectors authenticated and reachable from Keycloak.
Synchronize SYSVOL, including policy ACLs, before offering the replica to
clients. Verify that both controllers publish only their workload addresses
in AD DNS and that the replica serves both default policy files.

Set `OCEAN_E2E_JOINED_WEB_STATE` to a private fixture directory containing
`directory-id`, `sid`, `reader`, `employee`, `group-guid`, `port1`, `port2`,
`guest-ssh-port`, `tls.pem`, and `service.keytab`. The two connector ports
are loopback forwards to the respective controllers' LDAPS listeners. The
issuer URL uses `oauth.ad.ocean.test`, resolved through the guest's AD DNS.
The exported keytab covers `HTTP/oauth.ad.ocean.test@AD.OCEAN.TEST`. Enable
AES128 and AES256 on the Samba service account before exporting the keytab. Trust
the issuer CA in `SSL_CERT_FILE` and, if the host routes to a local Keycloak
port, use `OCEAN_E2E_KEYCLOAK_LOOPBACK` for that loopback address and port.
The probe checks the machine join and opens a fresh PAM session. Firefox
uses the session's TGT to obtain an AES service ticket without a browser password
prompt. The test validates the code and signed token for the same federated
subject. The callback is HTTPS through an SSH reverse forward to the host.

`WORKPLACE-24` uses the same test directory and an unlocked Windows 11 KVM
guest signed in as `webemployee@ad.ocean.test`. Use a fresh OS sign-in after
boot and leave the desktop available to the QEMU console. Install the lab
CA in the guest's machine root store and apply the Edge `AuthServerAllowlist`
policy to `oauth.ad.ocean.test`. Set `EnableAuthNegotiatePort` to disabled
for the lab's nonstandard HTTPS port. [Edge integrated authentication policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/authserverallowlist) · [SPN port policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/enableauthnegotiateport)

Set `OCEAN_E2E_JOINED_WEB_WINDOWS=1` and include `primary-ssh-port`,
`oauth.pem` and `oauth.key` in the private state directory. Use `socat` on
the primary controller to relay the probe's HTTPS callback from workload
port `18444` to the bounded loopback SSH reverse forward. Keep these ports
free before running the verifier. The launcher reads the native ticket
cache in the desktop user's own session, starts Edge with an empty profile,
and verifies the newly acquired AES service ticket and signed OIDC token.
The probe submits no credentials to Edge and restores the lab CD after the
test.

## ARM resource groups

Run `python3 lab/verify_arm.py --state "$OCEAN_LAB_STATE"` after deploying the control plane and installing the pinned CLI in the operator guest. The verifier runs the [ARM command matrix](../tests/e2e/testdata/arm-contract.tsv) with a fresh CLI cache per tenant. It creates and removes the test groups and records pagination, concurrent writes, tenant isolation, and negative API responses in `evidence/arm-resource-groups.json` under the lab state.

Resource groups use ARM API version `2024-11-01`. The supported create request accepts the regional location and up to 50 string tags. Names are case-insensitive and reads preserve the casing from creation. Tag values are returned as supplied. A create at an existing name updates its tags and preserves the location. List has continuations on the configured ARM origin.

`az provider show --namespace Microsoft.Resources` reports the implemented resource group type, its API version, and the available regional location. Unsupported namespaces return `InvalidResourceNamespace`.

## Scoped ARM roles

The tenant administrator can assign the built-in Reader role at an existing resource group scope. Assignees are tenant users or service principals identified by their directory object IDs. The supported CLI commands and parameters are in the [ARM command matrix](../tests/e2e/testdata/arm-contract.tsv). Azure CLI 2.93.0 uses `2022-04-01` for role assignments and `2022-05-01-preview` for role definitions. Provider discovery for `Microsoft.Authorization` publishes these versions. [Role assignment API](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/create?view=rest-authorization-2022-04-01) · [Reader role](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general#reader)

Readers discover the parent subscription and see groups and assignments within their grants. The API consults the current grant state for each request, including requests carrying tokens issued before revocation. An assignment and its access index commit or delete together. Group deletion removes its scoped grants and assignments in the same transaction. Group mutations, role assignment mutations, and denied privileged actions persist actor, action, target, result, and time in the tenant's audit keyspace. etcd supplies the commit revision.

Run `python3 lab/verify_arm.py --state "$OCEAN_LAB_STATE" --rbac` to exercise grant creation, listing, deletion, and continued use of a token issued before revocation. It verifies cross-tenant and out-of-scope denials, rejects altered and wrong-audience tokens, and checks the audit revisions in etcd. The run writes `evidence/arm-rbac.json` under the lab state.

## Durable ARM operations

Resource group deletion returns HTTP 202 with `Azure-AsyncOperation`, `Location`, and `Retry-After`. The response URLs use the configured ARM origin. The operation status endpoint reports `InProgress`, `Succeeded`, or `Failed`. The independent result endpoint returns HTTP 202 while waiting and HTTP 204 on success. The group reports `Deleting` while its operation is pending, and changes to its configuration return `ResourceGroupBeingDeleted`. [ARM asynchronous operations](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/async-operations)

The group marker, operation record, retry reference, and pending queue entry commit together in the regional quorum. A repeated delete returns the same polling URLs until the group is recreated. A fresh group with the same name has independent state. Completion removes the group and its scoped role grants, records the audit event, and publishes the terminal outcome in one transaction. The initiating subscription administrator can poll the operation.

Every regional API replica reconciles pending operations by default. A replica configured with `region.operationController: false` serves the API while other replicas reconcile operations. Run `python3 lab/verify_operations.py --state "$OCEAN_LAB_STATE"` on the dedicated lab to exercise a controller outage, concurrent retries after a discarded response, an API process crash, and recovery on another controller. Inspect `evidence/arm-operations.json` for the operation ID, etcd revisions, and observed state transitions.

## ARM resource inventory

The subscription and resource-group inventory endpoints use `2024-11-01`. The CLI can combine exact group, type, name, and location filters. The supported expansions are `createdTime`, `changedTime`, and `provisioningState`. Pagination links contain the last visible record and keep the selected filter and expansion. Resource lookup uses the provider's API version and the case-insensitive ARM resource ID. [ARM resource listing](https://learn.microsoft.com/en-us/rest/api/resources/resources/list) · [ARM resource lookup](https://learn.microsoft.com/en-us/rest/api/resources/resources/get-by-id)

Provider implementations publish their public resource projections to the regional store. Inventory reads and the scope grants used to authorize them share an etcd revision. A resource group delete removes its inventory entries and role grants with the terminal operation state. Provider-specific controllers own data-plane cleanup and capacity release.

Run `python3 lab/verify_inventory.py --state "$OCEAN_LAB_STATE"` to exercise the selected CLI inventory commands. The lab publishes tagged test projections through the internal resource store and reads a real role assignment by its ARM ID. It checks paging, nested IDs, unsupported API requests, Reader scope, revocation, and group cleanup. The result is stored in `evidence/arm-inventory.json`. Provider acceptance runs exercise inventory against live workloads and reservations as those providers are enabled.

## ARM virtual networks and subnets

Azure CLI 2.93.0 uses `2025-07-01` for `az network vnet` and `2024-07-01` for `az network vnet subnet`. The selected commands create, show, list, and delete networks and subnets. A subnet can be declared with its virtual network or added by a separate request. The supported subnet update changes its address prefixes. [ARM command matrix](../tests/e2e/testdata/arm-contract.tsv) · [Virtual network REST API](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/virtual-networks/create-or-update) · [Subnet resource schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.network/2024-07-01/virtualnetworks/subnets)

Address spaces use canonical private IPv4 prefixes. A subnet prefix must fit inside the network's address space and contain at least eight addresses. Subnet address ranges within the same virtual network are disjoint. A network and its subnets share one revision so concurrent writes check those constraints against a consistent configuration. The same address range can be used in independent tenant networks.

Run `python3 lab/verify_network.py --state "$OCEAN_LAB_STATE"` from the host after deploying the control plane and the pinned CLI. It checks the ARM lifecycle with fresh tenants, competing subnet reservations, inventory, and resource group cleanup. It writes `evidence/virtual-network-arm.json`. Workload attachment, packet filtering, and egress failover are verified by their own acceptance scenarios.

The verifier also exercises security groups and named rules through `az network nsg` on API version `2022-01-01`. The supported custom rules use inbound or outbound priority, allow or deny, IPv4 or wildcard address selectors, and TCP, UDP, ICMP, or wildcard protocols. Port constraints apply to TCP and UDP. The group returns the six read-only default rules alongside custom rules when requested. [Security rules resource schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.network/networksecuritygroups/securityrules) · [Network security group defaults](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)

Attach or detach a security group with `az network vnet subnet update --network-security-group`. The security group must exist in the VNet's resource group and subscription. Each VNet can reference up to sixteen distinct security groups. The regional store commits the attachment, reverse link, and audit together. A group with a live subnet reference cannot be deleted through the security group endpoint. Resource group cleanup removes both sides of the association.

Add `--firewall-node farm-1-node-05` to the verifier command to run the packet tests in a disposable Debian KVM guest. The host running the verifier uses Python 3 with PyYAML. The guest needs the installed node agent, nftables, curl, Python 3, and access to the pinned BusyBox fixture. The test exports the configured Azure CLI rules from the ARM view, attaches a rootless Podman fixture to an isolated router namespace, and applies the rules through an atomic nftables transaction. It checks that rule priority controls ingress and egress, unassigned addresses and protected management prefixes are blocked, and overlapping tenant networks stay isolated. Find the results in `evidence/routed-podman-firewall.log`. [nftables manual](https://www.netfilter.org/projects/nftables/manpage.html)

## Static IPv4 and NAT gateway

Configure the same `region.publicIPv4Addresses` entries on each regional API replica. Supply up to 256 distinct IPv4 addresses approved for the region. The first startup commits the regional pool. Later startups require the same set so every replica makes decisions against one inventory. Upgrade the API replicas before enabling the pool when rolling forward from a release without public IP support.

Azure CLI 2.93.0 uses API version `2025-09-01` for regional Standard static IPv4 addresses and `2025-07-01` for Standard NAT gateways with one public address. Allocation commits with resource creation, stays fixed across retries, and returns to the pool when the resource or its resource group is deleted. A public address can have one owning association at a time. Subnets attach or detach a same-group gateway through `az network vnet subnet update --nat-gateway` on API version `2024-07-01`. A subnet attachment keeps the NAT gateway in use, and the gateway keeps its public address in use. [Public IP template schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.network/2025-09-01/publicipaddresses) · [NAT gateway template schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.network/2025-07-01/natgateways)

```sh
python3 lab/enrollment.py --state "$OCEAN_LAB_STATE" --node farm-1-node-03 \
  --public-ipv4 198.51.100.20 --public-ipv4 198.51.100.21
python3 lab/verify_egress.py --state "$OCEAN_LAB_STATE" --pool 198.51.100.20 198.51.100.21 \
  --gateway-node farm-1-node-05
```

Use a dedicated lab with an empty two-address pool for this verifier. The optional packet stage needs nftables and Keepalived alongside the node agent, curl, Python, and the pinned BusyBox fixture. It runs two gateway namespaces on one disposable KVM guest, with separate tenant and external links. The external HTTP observer reports the source address of a fresh TCP connection before and after the active gateway loses its uplink. The test gives the standby eight seconds to recover and records the measured time. The verifier writes `evidence/public-ip-nat-arm.json` and `evidence/fixed-egress-packet.log`. Gateway fencing, automatic workload attachment, and the Functions egress case need their deployment-level runs.

The `egress-ha` profile adds a separate external VDE segment. Two gateway guests and the source observer are attached to it. The third node hosts the pinned rootless Podman workload. Prepare both gateway guests with Debian's `nftables` and `keepalived` packages. Install the packaged ocean agent on the worker and use the same pinned fixture and host Python dependencies as the single-guest verifier.

```sh
OCEAN_EGRESS_STATE=$(mktemp -d /tmp/ocean-egress-ha.XXXXXX)
./bin/ocean-lab up -state "$OCEAN_EGRESS_STATE" -profile lab/profiles/egress-ha.yaml -image "$OCEAN_LAB_IMAGE"
# Prepare the gateway and worker packages in the new guests before the test.
python3 lab/verify_egress_hosts.py --state "$OCEAN_EGRESS_STATE" \
  --reservation "$OCEAN_LAB_STATE/evidence/public-ip-nat-arm.json"
```

The verifier installs the compiled `ocean-gateway` role command and a lab Keepalived service. Each gateway begins with a closed nftables forwarding set. The Keepalived owner activates forwarding after the external address is installed. The test checks the standby's NAT counter during a probe routed directly to it, confirms that tenant traffic cannot reach a live management-only fixture, and powers off the active KVM guest. It then checks the source address and counts attempts against the eight-second recovery budget. The original gateway reboots and rejoins as standby. This run covers sudden guest loss on a shared lab virtual switch. Network-partition fencing and Function App egress are separate acceptance scenarios. Evidence is written to `evidence/fixed-egress-hosts.json`. Use `--reset` to restart the test guests before repeating this verifier in the same disposable profile.

## Network placement and host assignment policy

A compute placement can name a subnet in its own subscription. The region reserves a private IPv4 address, tenant and host capacity, and one placement generation in the same transaction. Address selection skips the first four and last address of each IPv4 prefix. A repeated placement request returns its original address and generation. Release requires the current generation and comes after the caller has stopped the workload. Subnet address changes and deletion are blocked while the subnet has placements. Resource group deletion observes the same guard. [Azure IPv4 address allocation](https://learn.microsoft.com/en-us/azure/virtual-network/private-ip-addresses)

The enrolled host reads its network policy over the existing mTLS assignments endpoint. The assignment, owning generation, VNet address space, subnet gateway, current security rules, and optional NAT address share one regional read revision. If an assignment loses ownership of its address, the endpoint returns its assignment with `networkUnavailable` and omits its network policy.

The Debian package provides a system service, `ocean-network-agent.service`, for router-side firewall reconciliation. The operator provides a root-owned `/etc/ocean-agent/network.json` with no group or other write permissions and starts the service. Each endpoint entry names a routing namespace and veth plus the tenant, subscription, placement ID, and placement generation. The routing setup must give each workload a point-to-point link and keep forwarding disabled until the service has installed the link's policy. The service uses the enrolled host certificate to read assignments. Podman continues to run under the unprivileged `ocean-agent` account.

```json
{
  "protectedPrefixes": ["10.231.1.0/24"],
  "endpoints": [
    {
      "namespace": "tenant-router",
      "interface": "work0",
      "tenantId": "<tenant-id>",
      "subscriptionId": "<subscription-id>",
      "id": "<placement-id>",
      "generation": "<placement-generation>"
    }
  ]
}
```

The service applies policy in an atomic nftables transaction and renews an eight-second kernel deadline from valid assignments. A missing or revoked assignment replaces the endpoint's rules with a drop policy. The kernel also blocks forwarded traffic in both directions if the process stalls and the deadline expires. Operators can set `internetPrefixes` for reachable external destinations when a placement has an assigned NAT gateway. Remove an endpoint from the registry and retire its workload link before reusing that endpoint for another placement. [nftables element timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)

Run `python3 lab/verify_network_placement.py --state "$OCEAN_LAB_STATE" --pool 198.51.100.20 198.51.100.21` in the dedicated regional lab with two enrolled compute guests and the test public IP pool. The verifier checks concurrent assignment to a /29, exhaustion without quota loss, protected deletion and prefix changes, certificate scope, network rule refresh, and release with generation checks. It also withholds policy from a fixture assignment whose ownership record has been invalidated. Results appear in `evidence/network-placement.json`.

Add `--packets` after installing the current Debian agent package on the first compute guest. The verifier attaches a pinned BusyBox fixture running in rootless Podman with nice +10. It checks real HTTP ingress after ownership is revoked and restored, after an NSG edit, after the policy process is paused and resumed, and after a replacement generation reuses the private IP address. It records the observed kernel expiry time and removes the disposable links and registry.

## Resource group network deployments

Azure CLI 2.93.0 uses `2025-04-01` for `az deployment group what-if`, `create`, and `show`. The supported template is inline and incremental, with at most eight resources. It accepts virtual networks, child subnets, regional Standard static IPv4 addresses, and Standard NAT gateways at the provider versions listed in the command matrix. Supported expressions are `parameters`, positional `format`, same-group `resourceId`, and `resourceGroup().location`. Parameters and outputs use strings. The API rejects linked templates, unsupported types and expressions, and dependency cycles. [What-if API](https://learn.microsoft.com/en-us/rest/api/resources/deployments/what-if?view=rest-resources-2025-04-01) · [Deployments API](https://learn.microsoft.com/en-us/rest/api/resources/deployments/create-or-update?view=rest-resources-2025-04-01)

Preview and validation read a single regional revision without writing resource or operation records. The resource graph, public IPv4 reservation, deployment record, and audit commit together. An incremental deployment preserves unmanaged resources. A repeated deployment preserves the assigned public address and reconciles supported changes.

Install Bicep CLI 0.49.2 and Debian's `libicu76` in the operator guest. Run `python3 lab/verify_deployment.py --state "$OCEAN_LAB_STATE"` with the empty two-address lab pool configured above. Pass `--bicep` if the compiler is installed outside `/home/ocean/.local/bin`. The verifier runs what-if on a populated group, checks for resource mutations, rejects an invalid deployment, deploys the template, verifies rollback when the pool is exhausted, and reconciles a changed subnet. Find the results in `evidence/network-deployment-arm.json`. [Network fixture](../tests/e2e/testdata/bicep/network.bicep) · [Bicep release](https://github.com/Azure/bicep/releases/tag/v0.49.2)

## Routed IPsec gateway probe

`IPSEC-01` starts two strongSwan IKEv2 peers and two client namespaces inside
one disposable Debian 13 KVM guest. The peer uses a preshared key,
AES-256/SHA-256, MODP 2048 for IKE and CHILD SA rekeying, and a dedicated XFRM interface. The
verifier checks installed CHILD SAs, bidirectional packets between the
approved IPv4 prefixes, blocked traffic with an incorrect key or unauthorized
addresses, forwarding lease expiry and renewal, and repeatable teardown.
The gateway reports connected while the CHILD SA and the active kernel
forwarding lease are both present. The forwarding deadline is eight seconds.
Each peer stages its credential
under an owner-only tmpfs directory and removes the file after submitting
it through the private VICI socket. [strongSwan route-based IPsec](https://docs.strongswan.org/docs/latest/features/routeBasedVpn.html)

Start a dedicated guest from the `single-farm-3` profile. The probe installs
no host packages. Prepare the test guest and allow its confined daemons to
access only the fixture paths below. Leave AppArmor profiles loaded.

```sh
make build
OCEAN_IPSEC_STATE=$(mktemp -d /tmp/ocean-ipsec.XXXXXXXX)
./bin/ocean-lab up -state "$OCEAN_IPSEC_STATE" -profile lab/profiles/single-farm-3.yaml \
  -image "$OCEAN_LAB_IMAGE" -only farm-1-node-01
./bin/ocean-lab ssh -state "$OCEAN_IPSEC_STATE" farm-1-node-01 -- 'cloud-init status --wait'
./bin/ocean-lab ssh -state "$OCEAN_IPSEC_STATE" farm-1-node-01 -- 'sudo -n sh -eu' <<'GUEST'
apt-get update
apt-get install -y apparmor strongswan-charon strongswan-swanctl \
  libstrongswan-standard-plugins nftables iputils-ping
systemctl disable --now strongswan-starter.service
cat > /etc/apparmor.d/local/usr.lib.ipsec.charon <<'CHARON'
  /dev/shm/ocean-ipsec-lab-*/strongswan.conf r,
  /dev/shm/ocean-ipsec-lab-*/vici.sock rw,
CHARON
cat > /etc/apparmor.d/local/usr.sbin.swanctl <<'SWANCTL'
  /dev/shm/ocean-ipsec-lab-*/vici.sock rw,
  /dev/shm/ocean-ipsec-lab-*/swanctl-*/ r,
  /dev/shm/ocean-ipsec-lab-*/swanctl-*/** r,
SWANCTL
apparmor_parser -r /etc/apparmor.d/usr.lib.ipsec.charon
apparmor_parser -r /etc/apparmor.d/usr.sbin.swanctl
GUEST

OCEAN_E2E_PROFILE=ipsec-gateway OCEAN_E2E_IPSEC_LAB_STATE="$OCEAN_IPSEC_STATE" \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' -v ./tests/e2e
```

The runner writes `results.tsv`, `report.md`, and
`evidence/routed-ipsec-gateway.log` to the run directory. The log records
package versions and time to working IKE and CHILD SAs. `PROFILE-01`
exercises the same data path through the stock Azure CLI and installed
gateway agent. See the [IPsec profile acceptance run](#ipsec-profile-acceptance-run).

The [captured Azure CLI 2.93.0 request fixture](../tests/e2e/testdata/ipsec-cli-requests.json)
covers the virtual and local gateway PUTs, the inline incremental connection
deployment, and direct connection show and delete requests. `TestIPsecCLIRequestShape`
checks ARM routing and validation against this fixture. The request-shape
test uses a substituted key and exercises rejection of foreign gateways,
unsupported settings, and attempts to project the key into deployment output.

## Regional IPsec reservations

The IPsec profile is opt-in. Each slot binds one subscription, enrolled
gateway host, reserved public address and attached tenant subnet to a
dedicated routing namespace. The initial profile has one active endpoint
and one routed workload subnet alongside `GatewaySubnet`. The worker
installs the allocated IPv4 address as a /32 on its underlay interface
and removes it before acknowledging gateway deletion. The operator
provides the neighboring WAN route, tenant link and tenant return routing.

Set `region.ipsec` identically across the management replicas. Generate
a random 32-byte envelope key in an owner-only file on each replica.
The regional manifest checks that the key and configured slot set agree.
Include the address in `region.publicIPv4Addresses`. Set the configured
protected prefixes to include the management, storage and other platform
networks that must stay outside the tenant path.

```json
{
  "sharedKeyEnvelopeFile": "/etc/ocean/ipsec-envelope.key",
  "protectedPrefixes": ["10.231.1.0/24"],
  "slots": [{
    "name": "tenant-site",
    "host": "farm-1-node-01",
    "tenantId": "<tenant-id>",
    "subscriptionId": "<subscription-id>",
    "publicIPv4": "198.18.24.1",
    "insideIPv4": "10.91.1.1/24"
  }]
}
```

Install the Debian agent package on the approved gateway host. Prepare
the WAN and tenant interfaces and a confined strongSwan daemon in the
same dedicated namespace. Give the daemon a private VICI socket under
an owner-only tmpfs directory. Put the matching binding in the root-owned
`/etc/ocean-agent/ipsec.json` and start `ocean-ipsec-agent.service`.

```json
{
  "slots": {
    "tenant-site": {
      "namespace": "tenant-ipsec",
      "tunnel": "xfrm42",
      "underlay": "wan0",
      "inside": "lan0",
      "socket": "/run/ocean-ipsec-tenant-site/vici.sock",
      "publicIPv4": "198.18.24.1"
    }
  }
}
```

The control plane seals shared keys in etcd and provides them only to
the active assignment's certified host. The worker reports kernel
forwarding and native SA status over mTLS. The live ARM connection view
requires a matching observation less than four seconds old. Connection
deletion withdraws selectors and the kernel route. Gateway deletion
releases the public address and subnet claims after worker confirmation.

Run `IPSEC-02` against a disposable etcd listener with client certificate
authentication. Use the same PKI filenames as the regional inventory lab
(`storage-ca.pem`, `lab-operator.pem`, and `lab-operator.key`). The
test uses its own regional key prefix and worker fixtures. It inspects
sealed state and tests credential scope, operation replay, stale status,
and teardown. `IPSEC-01` supplies the independent packet evidence.

```sh
OCEAN_E2E_PROFILE=ipsec-control \
  OCEAN_E2E_ETCD_ENDPOINTS=https://127.0.0.1:2379 \
  OCEAN_E2E_ETCD_PKI=/path/to/disposable-etcd-pki \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' -v ./tests/e2e
```

### IPsec profile acceptance run

Prepare the disposable guest from [the routed IPsec probe](#routed-ipsec-gateway-probe)
and install the current `ocean-agent` Debian package in it. Keep
`farm-1-node-01` as the only running guest in the selected state. Use the
dedicated mTLS etcd endpoint from the regional IPsec reservation check and
Azure CLI 2.93.0 without extensions on the local test host.

```sh
OCEAN_E2E_PROFILE=ipsec-profile \
  OCEAN_E2E_IPSEC_LAB_STATE="$OCEAN_IPSEC_STATE" \
  OCEAN_E2E_ETCD_ENDPOINTS=https://127.0.0.1:2379 \
  OCEAN_E2E_ETCD_PKI=/path/to/disposable-etcd-pki \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' -v ./tests/e2e
```

The test starts ocean's ARM and enrollment handlers with signed lab
identity tokens and real etcd, and enrolls the packaged gateway agent with
its own certificate. The pinned CLI runs the VPN commands from the
[command matrix](../tests/e2e/testdata/arm-contract.tsv). A native
strongSwan customer peer checks the wrong-key denial, both traffic
directions, routing limits, worker pause, renewed access and repeatable
withdrawal. The report links the measured connection and expiry times
in Markdown and TSV. Both peers run in independent namespaces in one
KVM guest.

## Routed WireGuard gateway

The `ocean-gateway` command accepts one `wireguard` configuration for a dedicated routing namespace. Attach an underlay link with a route to the peer's IPv4 endpoint and an inside link for its approved local networks. Supply a private /31 for the tunnel, one peer public key, and a root-owned private key file with owner-only permissions. The tunnel addresses and approved local, remote, and protected networks must be disjoint. Each peer needs its own private key. [WireGuard quick start](https://www.wireguard.com/quickstart/)

```json
{
  "namespace": "tenant-vpn",
  "wireguard": {
    "tunnel": "wg0",
    "underlay": "wan0",
    "inside": "lan0",
    "localTunnel": "10.99.1.0/31",
    "peerTunnel": "10.99.1.1",
    "listenPort": 51820,
    "peerEndpoint": "198.18.24.2:51820",
    "peerPublicKey": "<WireGuard public key>",
    "privateKeyFile": "/etc/ocean-gateway/tenant-vpn.key",
    "localPrefixes": ["10.91.1.0/24"],
    "remotePrefixes": ["10.92.1.0/24"],
    "protectedPrefixes": ["10.231.1.0/24"]
  }
}
```

Use `ocean-gateway -config /etc/ocean-gateway/tenant-vpn.json -mode apply` with `iproute2`, `nftables`, and `wireguard-tools` in the gateway guest. The command blocks namespace forwarding while it reconciles the tunnel and routes. It enables only the approved prefix pairs and permits ICMP peer probes on the tunnel addresses. Use `-mode remove` to close forwarding and remove the tunnel and its routes. Keep the management interface in its own network namespace. [WireGuard network namespaces](https://www.wireguard.com/netns/)

An optional `redundancy` object gives the local inside address and the trusted neighbor's `peer` address and `peerMac`. It enables unicast VRRP traffic matching those addresses and TTL 255 on the inside interface. A routing supervisor can call `-mode probe` to check the peer tunnel using an authenticated ICMP exchange. Use a controlled inside segment for VRRP and configure each gateway with its own tunnel and peer. [Keepalived configuration synopsis](https://www.keepalived.org/manpage.html)

Run the packet check on a disposable Debian KVM guest with `wireguard-tools`, `nftables`, and `iputils-ping`. It creates and removes four isolated namespaces and uses disposable peer keys. The test exercises encrypted forwarding in both directions, blocked paths, prefix changes, failed configuration, and teardown.

```sh
vpn_test=$(mktemp /tmp/ocean-wireguard-test.XXXXXXXX)
CGO_ENABLED=0 go test -mod=readonly -tags=e2e -c -o "$vpn_test" ./internal/network
./bin/ocean-lab ssh -state "$OCEAN_LAB_STATE" farm-1-node-05 -- \
  'file=$(mktemp); trap "unlink \"$file\"" EXIT; cat > "$file"; chmod 0700 "$file"; sudo env OCEAN_E2E_WIREGUARD=1 "$file" -test.v -test.run=^TestRoutedWireGuard$' \
  < "$vpn_test"
```

Run `python3 lab/verify_wireguard_hosts.py --state "$OCEAN_LAB_STATE" --profile "$OCEAN_LAB_PROFILE"` against a disposable regional lab with the installed control plane and enrolled `farm-1-node-05` compute guest. Use the exact running profile so the verifier can restart the stopped gateway. The two gateway guests need WireGuard tools, nftables, iputils-ping, and Keepalived. The customer guest needs WireGuard tools, nftables, iputils-ping, and curl. The verifier sets up two separate peer keys and paths, starts the pinned HTTP workload under rootless Podman at nice +10, and measures route recovery after disabling a tunnel's underlay and powering off the active gateway guest. It probes management from the operator network during gateway loss and records successful and unsuccessful attempts. The customer must remain unable to reach the protected management network. Results appear in `evidence/wireguard-hosts.json`. The lab paths use separate network interfaces on a shared virtual underlay.

The `Ocean.Network/siteConnections` API uses `2026-11-01` and supports resource-group PUT, GET, and DELETE through `az rest`. A request names the tenant subnet, customer prefixes, and the two customer peer endpoints and public keys. The region validates prefix boundaries and reserves an operator slot with two enrolled hosts. Each host receives its own peer settings. Its private key stays on the gateway. The WireGuard agent renews the local eight-second forwarding lease and uses the encrypted peer probe when selecting the active tenant-side router. Creation waits for two healthy paths and one route owner. Deletion releases reservations after both hosts withdraw the tunnel.

After preparing the enrolled gateway guests using the HTTPS lab procedure, run `python3 lab/verify_wireguard_api.py --state "$OCEAN_LAB_STATE" --package bin/ocean-agent_0.1.0~dev7_amd64.deb`. The check creates and deletes the site connection through the pinned CLI. It measures recovery when the active gateway agent stops, checks the protected management path, and checks that packets stop reaching the private workload after deletion. Results appear in `evidence/wireguard-api.json`. [ARM command matrix](../tests/e2e/testdata/arm-contract.tsv)

## Public HTTPS ingress

The `ocean-gateway -mode render-https` command renders a dedicated HAProxy configuration from a single `https` role. The bundle must contain a matching private key and a valid certificate for the configured DNS name. Place it in a root-owned, owner-only file. The backend must be a usable address in the declared private subnet.

```json
{
  "https": {
    "publicIPv4": "198.51.100.20",
    "hostname": "ingress.ocean.test",
    "certificateFile": "/etc/ocean-gateway/ingress.pem",
    "backend": "10.89.1.4:8080",
    "backendSubnet": "10.89.1.0/24"
  }
}
```

Validate the rendered configuration with `haproxy -c -f <configuration>`. Run HAProxy in a gateway namespace with a public and private link and let the routing supervisor own the listener address. HAProxy accepts the configured TLS and HTTP host, checks the private backend, and sets forwarding headers from the actual connection. [HAProxy configuration reference](https://docs.haproxy.org/3.0/configuration.html)

Run `TestPrivateHTTPSIngress` from the network test binary in a Debian KVM guest with `OCEAN_E2E_HTTPS_INGRESS=1`, HAProxy, curl, and Python installed. The test verifies certificate identity, the private backend response, replacement of client-supplied forwarding headers, rejection of other hostnames, and blocked direct access from the public client.

Use the `egress-ha` profile for the separate gateway-guest test. The gateway guests require `haproxy`, `keepalived`, `nftables`, and `dnsmasq-base`. The worker uses the Debian node-agent package and the pinned NGINX image. Run `python3 lab/verify_https_hosts.py --state "$OCEAN_EGRESS_STATE"`. The external probe uses the two DNS instances to resolve the test name and verifies TLS against the test certificate. The check powers off the active KVM gateway and measures recovery with fresh DNS and with the previous address. It records the outcome in `evidence/https-gateway-hosts.json`.

Azure CLI 2.93.0 generates a legacy template for `az network application-gateway create`. It sends the deployment to `2024-11-01` and declares the gateway resource at `2022-05-01`. The command matrix records the parameters for one public HTTPS listener and a private HTTP backend on a two-instance Standard_v2 gateway. The template fixture uses disposable certificate fields and feeds the command's actual request shape into the parser test. [ARM command matrix](../tests/e2e/testdata/arm-contract.tsv) · [Captured request shape](../tests/e2e/testdata/application-gateway-deployment.json)

Install OpenSSL on the control-plane guests for the PKCS#12 import. Run `python3 lab/verify_application_gateway_validation.py --state "$OCEAN_LAB_STATE"` with a free public address in the regional pool. It uses the unmodified CLI's `--validate` workflow to confirm the certificate password, an available public address, and a private backend address in the selected subnet. It checks failure responses and verifies that validation makes no changes to the resource group inventory. The certificate must identify one DNS hostname in its Subject Alternative Name. Results appear in `evidence/application-gateway-validation.json`.

The regional `applicationGateways` configuration defines operator slots and two enrolled gateway hosts per slot. Each API replica loads the same private 32-byte certificate encryption key. The region reserves the public address, subnet, and slot together and makes the certificate bundle available only to the assigned, leased host identities over mTLS. The HTTPS agent applies the listener and DNS roles in the operator-provided routing namespace. The local forwarding lease expires after eight seconds without renewal. ARM deployment completes after both gateways report readiness and exactly one owns the public address. Teardown releases reservations after both hosts report removal.

```sh
make deb-agent
python3 lab/prepare_application_gateway.py --state "$OCEAN_LAB_STATE" \
  --package bin/ocean-agent_0.1.0~dev7_amd64.deb
python3 lab/verify_application_gateway_lifecycle.py --state "$OCEAN_LAB_STATE"
```

Use the disposable regional identity lab with a free public address and the enrolled `farm-1-node-05` worker. The preparation command enrolls both gateway guests and attaches the slot's isolated public and backend links. The lifecycle check uses the selected Azure CLI create, show, and delete commands, verifies the certificate from the outside probe, stops the active HTTPS agent to measure failover, and checks withdrawal using the previous public address. It saves `evidence/application-gateway-lifecycle.json`.

## Debian node-agent package

Run `make deb-agent` to build the package in `bin/`. Pass `DEB_VERSION` to build a different Debian package version. Install the resulting `.deb` with `apt` inside the Debian guest so its Podman and systemd dependencies are resolved.

The package creates the `ocean-agent` system account with subordinate UID and GID ranges. It enables the unit in that account's systemd user manager on a running systemd installation. The agent checks Podman rootless mode before serving readiness at `http://127.0.0.1:8081/readyz`. The configuration file is `/etc/ocean-agent/config.json`. [Debian subordinate IDs for system accounts](https://manpages.debian.org/trixie/passwd/useradd.8.en.html)

Run `python3 lab/verify_agent_package.py --state "$OCEAN_LAB_STATE" --node farm-1-node-03 --package bin/ocean-agent_0.1.0~dev7_amd64.deb` to install the package on a disposable lab node and check the service, rootless Podman cgroups, and readiness. The Podman runtime is initialized in a separate user scope so its user namespace can outlive an agent restart. The result is written to `evidence/agent-package.json`.

## Host identity enrollment

An approved inventory entry identifies a host, its management MAC and IPv4 reservation, its cell, operator pool, profile, and allowed roles. It also sets minimum CPU and memory, an optional KVM requirement, and an expiry and SHA-256 digest for the host's bootstrap credential. Entries and their MAC, address, and credential indexes are stored in the regional quorum. Control-plane voter membership follows the regional configuration.

The node agent reads the enrollment origin and management interface from its local configuration and the credential from an owner-only file supplied during provisioning. It generates an Ed25519 private key and stores it before making the first enrollment request. The server checks the credential, the signed certificate request, the approved network identity, and the host's reported Debian and runtime capabilities. The host record and the redemption marker commit together. A retry with the same private key returns the first issued certificate, including after a discarded response. The node confirms that certificate with a mutual TLS request before reporting readiness. Host requests consult the current regional identity record, so revocation also applies to an existing client connection.

After building the control plane and installing the enrollment-enabled agent package on a disposable lab guest, run the following local checks on an unused host enrollment fixture.

```sh
python3 lab/enrollment.py --state "$OCEAN_LAB_STATE" --node farm-1-node-03
python3 lab/verify_enrollment.py --state "$OCEAN_LAB_STATE" --node farm-1-node-03
```

The check verifies capability rejection, a discarded enrollment response, reuse of the committed certificate by the packaged service, rejection of a different key with the redeemed credential, and rejection after revocation. It writes `evidence/host-enrollment.json`. The test leaves the disposable identity revoked.

## First-boot host provisioning

Start with the `identity-ha-3` lab and build the enrollment-enabled agent with `make deb-agent`. The following command admits the additional compute guest using its planned management MAC and address, then boots it with a private NoCloud seed. The new guest uses 1 GiB of RAM and one vCPU. Existing voter membership comes from the regional profile.

```sh
python3 lab/bootstrap_host.py --state "$OCEAN_LAB_STATE" --check-restarts \
  --profile lab/profiles/identity-ha-4.yaml --node farm-1-node-04 \
  --package bin/ocean-agent_0.1.0~dev7_amd64.deb
```

The installer uses the Debian repositories for package dependencies. The seed carries the local agent package, its configuration, the management CA, and the host's short-lived credential. Cloud-init installs the package, writes the protected credential, and starts the service with its enrollment configuration. The verifier observes the regional registration before connecting to the guest to check cloud-init and mTLS readiness. It records `evidence/host-first-boot-<host-id>.json`.

`--check-restarts` also restarts the agent and the guest. Both checks require the same committed host identity and a ready service after recovery.

`ocean-lab up -enrollment-file` accepts a JSON manifest with `hostId`, `origin`, `caFile`, `tokenFile`, and `packageFile`. Build the approval from the same guest inventory before booting. The lab stores the seed with owner-only permissions and reuses the existing seed and disk on a restart. An existing guest rejects a different seed. [NoCloud datasource](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html)

### Rack inventory preflight

Run `make build` on the commissioning host and connect it to the site's
management network. The asset authority signs the exact bytes of an inventory
file with Ed25519. Supply its detached base64 signature and a separately
provisioned PEM public key in SubjectPublicKeyInfo format. The signed revision
must be positive and the current time must be within the signed UTC interval.
Each entry binds the Ocean host and rack to one Ironic node and Redfish system.

```json
{
  "revision": 7,
  "notBefore": "2026-11-26T10:00:00Z",
  "expiresAt": "2026-11-26T12:00:00Z",
  "assets": [{
    "hostId": "rack-a-host-01",
    "rack": "rack-a",
    "ironicNodeId": "5d5814ba-a5b7-4e19-82b0-947312ae49f7",
    "bmcOrigin": "https://bmc-01.example.net",
    "redfishSystem": "/redfish/v1/Systems/1",
    "serial": "OCEAN-ASSET-0001",
    "systemUuid": "0a9b8c7d-6e5f-4a3b-9210-123456789abc",
    "bootMac": "02:00:00:10:00:01"
  }]
}
```

Create an owner-only credential file with the BMC reader's `username` and
`password` JSON fields. The BMC certificate must validate against the site's
BMC CA and match the signed origin. The preflight reads the Redfish
ComputerSystem serial and UUID and verifies the selected NIC through that
system's EthernetInterfaces collection. It checks both the current and
permanent MAC when the firmware reports both.

Pass the Ironic HTTPS origin, CA bundle, and an owner-only file containing a
Keystone token that can read the node's driver configuration and ports.
Ironic must support API version 1.56. The node must use the `redfish` driver
with explicit HTTPS origin and system path, enabled BMC certificate checks,
`pxe` or `ipxe` boot, and the `direct` deploy interface. The port inventory
must expose exactly one PXE-enabled port with the approved MAC. Successful
output identifies the host, rack, Ironic node, and inventory revision.

```sh
bin/ocean-rack -inventory /etc/ocean/rack-assets.json \
  -signature /etc/ocean/rack-assets.sig -public-key /etc/ocean/assets-public.pem \
  -host rack-a-host-01 -bmc-ca /etc/ocean/bmc-ca.pem \
  -bmc-credential /run/credentials/ocean-rack/bmc.json \
  -ironic-origin https://ironic.example.net -ironic-ca /etc/ocean/ironic-ca.pem \
  -ironic-token /run/credentials/ocean-rack/ironic-token
```

Run the preflight integration tests with `go test -race ./cmd/ocean-rack`.
[DMTF Redfish specification](https://redfish.dmtf.org/schemas/v1/DSP0268_2025.2.pdf) · [Ironic Redfish driver](https://docs.openstack.org/ironic/latest/admin/drivers/redfish.html)

### Regional rack inventory and DNS

Enable `region.rackProvisioning` on controller replicas with host enrollment.
The controllers poll the signed inventory and keep its highest accepted
revision and digest in regional etcd. The same revision must carry identical
signed bytes. Removing an entry stops automatic processing for it. An
existing reservation remains allocated for operator review.

```json
{
  "inventoryFile": "/etc/ocean/rack-assets.json",
  "signatureFile": "/etc/ocean/rack-assets.sig",
  "publicKeyFile": "/etc/ocean/assets-public.pem",
  "bmcCAFile": "/etc/ocean/bmc-ca.pem",
  "ironicOrigin": "https://ironic.example.net",
  "ironicCAFile": "/etc/ocean/ironic-ca.pem",
  "ironicTokenFile": "/run/credentials/ocean/ironic-token",
  "dns": {
    "server": "10.74.16.53:53",
    "keyFile": "/run/credentials/ocean/rack-a-dns.key"
  },
  "installation": {
    "enrollmentOrigin": "https://management.ocean.example.net",
    "enrollmentCAFile": "/etc/ocean/management-ca.pem",
    "credentialKeyFile": "/run/credentials/ocean/rack-enrollment.key",
    "debianImageURL": "https://artifacts.example.net/debian-13-ocean.qcow2",
    "debianImageSHA256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "agentPackageURL": "https://artifacts.example.net/ocean-agent.deb",
    "agentPackageSHA256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "ironicResourceClass": "ocean-debian",
    "minimumDiskGiB": 16,
    "cpuArchitecture": "x86_64"
  },
  "racks": {
    "rack-a": {
      "bmcCredentialFile": "/run/credentials/ocean/rack-a-bmc.json",
      "network": "10.74.16.0/24",
      "firstAddress": "10.74.16.100",
      "lastAddress": "10.74.16.199",
      "gateway": "10.74.16.1",
      "resolvers": ["10.74.16.53", "10.74.16.54"],
      "dnsZone": "rack-a.ocean.example.net",
      "profile": "debian-rack",
      "cell": "cell-1",
      "pool": "owned",
      "roles": ["compute"],
      "minimumCPU": 2,
      "minimumMemoryMiB": 1024,
      "requireKVM": true
    }
  }
}
```

Keep the rack address range exclusive to Ocean and outside other address
assignment pools. After Redfish and Ironic verification, the controllers
reserve the host, Ironic node, system UUID, MAC, IPv4 address, and DNS name
in one quorum transaction. Static host inventory shares the IPv4, MAC, and
host ID constraints. Use equivalent rack policies on all controllers.
Address range expansion preserves existing reservations.

Install `bind9-dnsutils` on the controllers. Give their service account an
owner-only TSIG key file authorized to add A records under the management
zone. The controllers use `nsupdate` with RFC 2136 prerequisites and
confirm the A record before recording successful publication. An occupied
name with different data leaves the host pending. The Ironic token file can
be replaced independently of the controller process.

### Debian rack installation

The site's asset import prepares matching Ironic nodes and boot ports before
the servers are installed in the rack. Use a dedicated Ironic resource class
for Ocean and grant the controller's credentials access to inspect, provide,
allocate and deploy those nodes. Configure Redfish management and power,
`redfish` or `agent` inspection, `pxe` or `ipxe` boot, `noop` storage for
the local disk, and `direct` deployment
with a verified Ironic Python Agent kernel and ramdisk on the site's
provisioning network. Leave `force_persistent_boot_device` unset or set it to
`Default`. Ironic uses temporary network boots for commissioning and
deployment and sets disk boot at the end of deployment.
[Ironic boot interfaces](https://docs.openstack.org/ironic/2025.1/admin/interfaces/boot.html) · [Ironic deployment guide](https://docs.openstack.org/ironic/latest/install/standalone/deploy.html)

Replace the sample digests with those of a vetted Debian 13 whole-disk
cloud image and the Ocean package. The Debian image needs cloud-init
ConfigDrive support, curl, CA certificates and access to Debian package
repositories. If the package server uses a private CA, add
`installation.packageCAFile`. Give all controller replicas equivalent
installation configurations and the same private `credentialKeyFile`
containing 32 random bytes in unpadded base64url format.

Ocean commissions the inspected node, submits a single-candidate Ironic
allocation and pins the Debian image by SHA-256. Ironic receives an
authenticated ConfigDrive request with the reserved IPv4, gateway and
resolvers, hostname, agent configuration, and per-installation credential.
The Ironic Python Agent downloads the exact pinned image over HTTPS.
The agent bootstrap verifies the package's SHA-256 before installing it.
Keep the ConfigDrive and deployment channel private through installation.
The regional store keeps the credential digest. Enrollment becomes
available when Ironic reports the matching installation active and the
credential remains within its one-hour validity interval.

The existing enrollment authority checks the agent's local key, address,
MAC and Debian/runtime report before granting an individual certificate.
Workloads become eligible after the agent presents that certificate over
mTLS and publishes qualified capacity. Failed, expired or externally
reallocated deployments require site intervention. Keep the committed
deployment record during recovery. Already admitted hosts require an
explicit reinstallation and identity recovery procedure.

`RACK-01` exercises inventory and DNS. `RACK-02` tests commissioning
requests against a TLS fixture and boots an actual Debian KVM guest with
the submitted ConfigDrive. The `rack-install` profile combines these probes
for `PROD-03` on the development platform. The `rack-site` profile can check
the same scenario against actual rack hardware and site provisioning services.
[Rack inventory acceptance protocol](../tests/e2e/protocol.md#rack-inventory-and-dns) · [Debian nsupdate](https://manpages.debian.org/trixie/bind9-dnsutils/nsupdate.1.en.html) · [Acceptance matrix](../acceptance.tsv)

## Leased host capacity and reservations

An enrolled agent reports its current host capabilities every four seconds over mTLS. The coordinator checks the report against the approved inventory and publishes available capacity with a 15-second regional lease. Each host can declare its own `reserved` CPU and memory in the approval. The default reserves 100 millicores and 128 MiB. Revocation removes the availability key in the same transaction as the identity update.

Workload providers reserve CPU and memory against a subscription policy containing the allowed operator pools and quota. Reservations account for cell, host, and tenant capacity in one quorum transaction. The retry ID is unique within the subscription. A stale cleanup cannot release a newer allocation with a different generation. Hosts receive only their leased, certificate-authorized assignment list at `GET /ocean/hosts/{host-id}/placements`. Draining blocks new placements and keeps existing reservations available for orderly teardown. Lease expiry removes the host from new placement decisions. Workload controllers release old reservations as part of their fenced cleanup.

Run `python3 lab/verify_placement.py --state "$OCEAN_LAB_STATE" --small farm-1-node-05 --large farm-1-node-06` in the dedicated regional lab with two enrolled hosts and the test subscription from the identity profile. The check exercises capacity, pool policy, concurrent quotas, retry identity, drain, and expiry of a stopped agent's lease. Evidence is written to `evidence/host-placement.json`.

### Linux container groups

Enable the regional `workloads` section with an owner-only 32-byte `secretsKeyFile` and an explicit `defaultPlacement` policy. The operator supplies the same key and policy to all API replicas. A subscription-specific placement policy overrides the default. The compute worker publishes its container network readiness with its host lease. Placement reserves CPU, RAM, and an endpoint together with the resource and operation records.

Azure CLI 2.93.0 uses `Microsoft.ContainerInstance/containerGroups` API version `2024-05-01-preview`. Private create uses API version `2022-01-01` to inspect the existing subnet and apply the Container Instance delegation. The pinned commands in `tests/e2e/testdata/arm-contract.tsv` exercise a single Linux container, a TCP endpoint, public OCI images pinned by SHA-256 digest, environment variables, resource requests, and `Always`, `Never`, or `OnFailure` restart policies. CPU requests use whole millicores. Memory is rounded up to a mebibyte for cgroups and reservations. The API returns ordinary environment values and the names of secure variables. Secure values are sealed in etcd and delivered over mTLS to the assigned host. Bounded API log tails remove literal occurrences of secure values. The local Podman log file belongs to the dedicated runtime account.

The rootless Debian user service runs at nice +10. A separate system service adds per-container routing on the operator-provided public and private fabrics. Its kernel leases bound stale forwarding when the supervisor or regional API becomes unavailable. Public endpoints accept the configured TCP port. Private endpoints use the scope's subnet security policy. Active private VNet prefixes are exclusive on the shared regional fabric. Delete the container group to release capacity and its address after the worker has removed the process and network link.

After deploying an enrolled region, enable the workload provider on its healthy compute guests and run the end-to-end contract locally.

```sh
make deb-agent
python3 lab/prepare_container_groups.py --state "$LAB_STATE" \
  --package bin/ocean-agent_0.1.0~dev8_amd64.deb
python3 lab/verify_container_groups.py --state "$LAB_STATE" --observer farm-1-node-06
```

The observer uses an isolated network namespace in a separate KVM guest. The test checks HTTP and socket closure, rootless Podman, the guest process priority and cgroup limits, endpoint reuse, quota release, and redacted inventory, logs, and audit data. Its evidence is written to `evidence/container-groups.json` in the lab state directory.

### Replicated Azure Files mounts

Use `storage-ha` for the storage tests. It extends the six-node development farm with three Debian guests that each have 4 GiB of RAM, two vCPUs, and an 8 GiB data disk. The storage script selects only the dedicated `virtio-ocean-storage` devices. Ceph Reef runs one monitor and one OSD per storage guest. The `ocean` pool uses three copies, a minimum of two for I/O, and the host-level CRUSH rule.

The pinned Azure CLI account and file share commands are listed in the ARM contract matrix. A file share becomes available after the worker creates its RBD image, initializes the LUKS2 encryption header, and formats ext4. A single Azure Files volume can be mounted at `/data` in a Linux container group. The account credential authorizes the mount request within the subscription. The regional key envelope protects the separate per-volume encryption key, which is delivered over mTLS to the assigned storage worker. Podman receives the mounted directory and runs at nice +10.

The region records one durable writer generation per volume. The worker confirms an unmounted generation before ordinary deletion releases its capacity. During a management partition the current writer can continue using Ceph. A replacement receives authorization after the configured fencing authority signs an attestation for the original host, volume, and generation and the region confirms that its heartbeat lease expired. The lab fencer waits for the exact QEMU process to exit before signing. Recovery deploys a replacement container on the surviving worker. Keep the fencing private key in the environment that controls guest power.

```sh
make deb-agent
bin/ocean-lab up -state "$LAB_STATE" -profile lab/profiles/storage-ha.yaml
python3 lab/storage.py --state "$LAB_STATE"
python3 lab/verify_storage_backend.py --state "$LAB_STATE"
python3 lab/prepare_storage_provider.py --state "$LAB_STATE" \
  --package bin/ocean-agent_0.1.0~dev9_amd64.deb
python3 lab/verify_storage_mounts.py --state "$LAB_STATE"
python3 lab/verify_storage_mounts.py --state "$LAB_STATE" --fence
python3 lab/verify_storage_mounts.py --state "$LAB_STATE" --observer farm-1-node-03 \
  --restore-from-backups /path/to/etcd-v3.6.17-linux-amd64.tar.gz
```

The recovery profile quiesces the writer and releases its RBD map. It saves metadata with `etcdctl snapshot save` and exports the encrypted RBD checkpoint to a separate backup file. It starts a fresh etcd instance and ARM API in a dedicated test guest. The unchanged CLI verifies the share ID, quota, tenant scope, and account credential against the recovered metadata. With the separately held regional wrapping key, `ocean-recover` writes the authorized volume key to a new owner-only file. The recovery guest imports the encrypted image and verifies the workload's checksum. The evidence records artifact hashes and rejects recovery with a different wrapping key or a different tenant identity.

### Linux HTTP Functions

The Functions contract uses the pinned Azure CLI and one Linux B1 plan with one
worker. The supported deployment is a digest-pinned OCI image with an HTTP
trigger and Functions runtime v4. Java 21 is the acceptance fixture. Node.js,
.NET isolated and Go custom handler fixtures have independent source and pinned
base images under `tests/e2e/testdata/workloads`.

Use an enrolled regional lab with the replicated storage pool, two storage
workers, the workload network agent and the HTTPS gateway roles. Build the Debian
agent locally with `make deb-agent`. Run `python3 lab/prepare_functions.py --state DIR
--package PACKAGE` to build and stage both Java revisions through the lab's
loopback TLS registry. The setup gives each enrolled storage worker an 8 GiB
boot disk for the native Functions images. The worker preloads the pinned
storage companion image before the CLI test runs. Run `python3 lab/verify_functions.py
--state DIR` to verify the private subnet, public HTTPS, native Function keys,
image and settings changes, lifecycle operations and fixed egress through one
gateway failure. Evidence is written to `DIR/evidence/http-functions.json`.

The Functions host runs the selected OCI image in rootless Podman. A loopback
storage companion provides the blob, queue and table operations required by the
supported HTTP host. Both host storage and the native key directory live on a
dedicated encrypted Ceph-backed share. The share is retained when the app is
deleted and remains under the tenant's storage account until the tenant removes
it. The ARM compatibility profile manages this host storage through the Function
workflow. The account-level Azure Blob, Queue and Table data APIs remain outside
the profile.

Ingress opens through the selected Application Gateway and its certificate.
Provision the app, integrate the private subnet and attach the HTTPS gateway.
The Function hostname uses the operator-configured Functions domain. Use the
gateway's DNS path in the lab, or publish the gateway's address in the
operator's DNS. The initial app placement does not accept direct public HTTP.
The Functions Worker config, native master key and storage credentials are
controlled by the platform. Tenant users with resource write access can manage
app settings and Function keys. A Reader can see the app and discover functions.

Run `python3 lab/verify_function_fixtures.py --output FILE` for a local Podman check of
both Java revisions and the Node.js, .NET and Go fixtures. This check verifies
each native trigger and the valid, missing and invalid key paths. The regional
acceptance run uses the Java fixture for gateway, network and lifecycle checks.

#### Prebuilt Functions ZIP verification

The ZIP verification profile exercises two prebuilt Node.js packages and
the regional package store. Each package places `host.json` at its root.
The parser verifies the path layout, member types, checksums and expansion
limits before publication. It admits archives up to 4 MiB compressed and
32 MiB expanded, with at most 2,048 entries and 8 MiB per entry.
The runtime extracts into a private tree and mounts the code read-only.
The archive layout follows the native Functions packaging contract.
[Microsoft Functions ZIP deployment](https://learn.microsoft.com/en-us/azure/azure-functions/deployment-zip-push)

The package store seals chunks into the subscription's etcd namespace and
publishes an immutable SHA-256 reference after the final chunk. A current
worker identity and matching placement revision are needed to retrieve
the archive. This probe exercises concurrent publication, misplaced
ciphertext, cross-subscription reads, and removal of expired staging data.
It also exercises deployment replay and restoration of the previous
configuration on a worker-reported activation failure.

To expose the opt-in SCM handler, set `region.functionScmDomain` on the
regional replicas. Provide DNS and a trusted TLS certificate for each
`<app>.<functionScmDomain>` host and route those hosts to the regional
API. The Functions workload domain continues to route to its own
ingress. Upload and status polling use bearer authentication. Register
the cloud with `az cloud register --name ocean --endpoint-resource-manager
"$ARM_ORIGIN"`. ARM discovery advertises its own origin as the App Service
token audience when SCM is enabled. The handler treats an indexed native
Functions host as the activation acknowledgement.

Set `region.functionSlots` to `true` on each regional replica to enable
named slots through the same SCM and ARM endpoints. Each slot gets its
own `<app>-<slot>.<functionDomain>` workload hostname and
`<app>-<slot>.<functionScmDomain>` SCM hostname. Provide DNS and trusted
TLS for the SCM hostname. Route workload traffic through the operator's
HTTPS ingress. The slot uses the parent's plan, pinned runtime and
private subnet. Its host storage, native keys and package lifecycle are
independent. A new slot is empty until it receives a ZIP package.

Swap supports a named source slot and the `production` target with both
packages indexed on the same runtime image. Packages and ordinary app
settings move together. App settings named in the production app's
`config/slotConfigNames` stay with their original site. Hostnames, network
placement, shares and platform-managed credentials stay with their
original site. Both runtimes restart. The operation completes after both
workers confirm that their new releases indexed. A worker-reported
activation failure fails the swap and schedules the previous releases
on both workers. Repeating the accepted ARM request ID returns the same
operation. Delete named slots before deleting their parent app.

Run the tests on a host with rootless Podman and the pinned Functions and
Azurite images. Supply a disposable etcd endpoint with mTLS and the PKI
files `storage-ca.pem`, `lab-operator.pem` and `lab-operator.key`.

```sh
OCEAN_E2E_PROFILE=functions-zip-foundation \
  OCEAN_E2E_ETCD_ENDPOINTS=https://127.0.0.1:2379 \
  OCEAN_E2E_ETCD_PKI=/path/to/disposable-etcd-pki \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' -v ./tests/e2e
```

The [captured CLI request fixture](../tests/e2e/testdata/functions-zip-cli-requests.json)
records production and slot uploads, configuration of sticky settings,
asynchronous ARM slot operations and SCM polling from Azure CLI 2.93.0
against a loopback protocol fixture. End-to-end CLI uploads and slot
promotion have their own acceptance case, `PROFILE-02`.

#### Regional ZIP and slot acceptance

Use the running identity and storage lab with both enrolled storage workers,
a healthy Ceph pool and Azure CLI 2.93.0 on the operator guest. Set up the
private workload network and the regional public address pool as for the
OCI Functions contract. The ZIP setup preloads the Node.js 22 runtime by
digest and adds the SCM hostname pattern to the regional TLS certificates.
The verifier installs DNS records and quota for its disposable tenant and
removes them during cleanup.

```sh
make deb-agent
python3 lab/prepare_functions.py --state "$LAB_STATE" \
  --package bin/ocean-agent_0.1.0~dev12_amd64.deb --zip-slots
OCEAN_E2E_STATE="$LAB_STATE" OCEAN_E2E_PROFILE=functions-zip-slots \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' -v ./tests/e2e
```

The operator guest uses the native CLI with a fresh cache and a signed tenant
session. It publishes two packages via trusted SCM HTTPS and checks the
completion statuses. An independent network namespace invokes both private
endpoints with valid, missing and wrong Function keys. After a failed package
activation the previous release must serve again. The slot swap must move
code and ordinary settings, preserve each endpoint's sticky settings and key,
and retain each address. Cleanup deletes the slot, app, plan, and disposable
storage resources. The verifier records command timings, deployment
operation IDs, response bodies without credentials, and the cleanup result in
`evidence/functions-zip-slots.json`. [CLI command matrix](../tests/e2e/testdata/arm-contract.tsv)

Azure CLI 2.93.0 attempts an automatic log configuration write after a
failed ZIP activation. Ocean explicitly rejects the unsupported write
and includes the recorded deployment failure in the response.

### Development platform load

Use a new `storage-ha` state to qualify the regional data and control planes
under concurrent load. The preparer installs the pinned Azure CLI on the
operator guest and configures the regional management stack, Keycloak,
PostgreSQL, Ceph, Application Gateway, OCI Function registry, and independent
telemetry store. It uses the existing approval and enrollment flow for
the compute workers and ingress hosts. It expands the management and
recovery boot disks to 8 GiB before installing the lab services. Assign
a local registry port with `--registry-port`.

```sh
make build deb-agent
bin/ocean-lab up -state "$OCEAN_LAB_STATE" -profile lab/profiles/storage-ha.yaml -image "$OCEAN_LAB_IMAGE"
python3 -B lab/prepare_qualification.py --state "$OCEAN_LAB_STATE" \
  --etcd "$OCEAN_ETCD_ARCHIVE" --keycloak "$OCEAN_KEYCLOAK_ARCHIVE" \
  --azure-cli "$OCEAN_AZURE_CLI_DEB" --package "$OCEAN_AGENT_DEB"
OCEAN_E2E_PROFILE=development-load OCEAN_E2E_STATE="$OCEAN_LAB_STATE" \
  go test -tags=e2e -count=1 -v -timeout=15m ./tests/e2e -run '^TestAcceptance$'
```

The profile runs on the development host using separate KVM guests and
native services. Use the [development load acceptance protocol](../tests/e2e/protocol.md#development-platform-load)
for the declared workload mix and limits.

### Development platform resilience

Use the same prepared `storage-ha` deployment and the rack development
acceptance report. Both enrolled storage workers need two vCPUs. The
smaller worker keeps its 1 GiB RAM profile and has enough placement
capacity for a replacement writer if all three ACI instances and the
Function are active on it. Use a freshly prepared state if the existing
lab used a single vCPU for that worker. When reusing a state from a
compatible checkout, stage the
current Node.js fixture with `lab/prepare_functions.py --node-only` and
the configured registry port. Use the baseline agent package when
preparing the workload workers. Build the next agent package at a newer
Debian package version. The probe installs it on one gateway at a time
and waits for the full voter quorum before moving on.

```sh
make deb-agent DEB_VERSION="$NEXT_DEB_VERSION"
OCEAN_E2E_PROFILE=development-resilience OCEAN_E2E_STATE="$OCEAN_LAB_STATE" \
  OCEAN_E2E_ETCD_ARCHIVE="$OCEAN_ETCD_ARCHIVE" OCEAN_E2E_PACKAGE="$NEXT_AGENT_DEB" \
  OCEAN_E2E_RACK_QUALIFICATION="$RACK_REPORT_DIRECTORY" \
  go test -tags=e2e -count=1 -v -timeout=35m ./tests/e2e -run '^TestAcceptance$'
```

Use a newer package for each repeat or start from a fresh baseline
state. See the [resilience acceptance protocol](../tests/e2e/protocol.md#development-platform-resilience)
for fault timing and the external load assumptions.

### Regional observability

Use the regional lab with installed compute agents, replicated storage, and the
private, public, and HTTPS workload paths. Prepare the telemetry cluster and
then run the observation probes locally with the pinned Azure CLI on the
operator guest.

```sh
make deb-agent
python3 lab/prepare_telemetry.py --state "$LAB_STATE" \
  --package bin/ocean-agent_0.1.0~dev11_amd64.deb --buffer-bytes 4096
python3 lab/verify_monitor_controlplane.py --state "$LAB_STATE"
python3 lab/prepare_functions.py --state "$LAB_STATE" \
  --package bin/ocean-agent_0.1.0~dev11_amd64.deb
python3 lab/verify_insights.py --state "$LAB_STATE"
python3 lab/verify_telemetry_outage.py --state "$LAB_STATE"
```

The telemetry etcd cluster has three members with its own mTLS credentials,
peer ports, data directory, lease retention and disk budget. The lab retains
measurements for about an hour. The regional store continues to own placement,
quota reservations, audit events, observed health and fencing. Workers measure
real rootless container cgroups and write an atomic bounded queue before
sending observations with their enrolled host certificate. After the byte
budget is reached, the oldest observations are evicted and the gap includes
their count and time range per workload. The agent exposes a separate
local counter if the gap metadata itself exhausts its share of the budget.

A Function can export OTLP/HTTP JSON traces to
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`. Each relay listens on its assigned
Function's loopback interface. It exports only
HTTP status, elapsed time, a bounded route template, a dependency hostname and
exception type. Request URLs, headers, payloads and exception messages are
discarded. The sampled Functions fixture instruments successful and failing
requests, a deliberate exception and a real HTTP request to its blob service.

Container usage supports `CpuUsage` in millicores and `MemoryUsage` in bytes.
Use resource IDs with `az monitor metrics list`. The supported series intervals
are PT1M, PT5M, PT15M, PT30M and PT1H, with Average, Minimum and Maximum.
Unobserved buckets have timestamps and missing values. ACI regional usage
reads committed reservations and the configured tenant ceiling.
[ARM contract matrix](../tests/e2e/testdata/arm-contract.tsv)

Use `az rest` with the ARM audience against `POST /v1/{resource-id}/query`
for the resource-scoped log queries. The contract covers the tested
`AppRequests` projections and summary, `AppDependencies`, `AppExceptions`
and `OceanTelemetryGaps_CL`. Queries take at most a one-hour window and 8,192 observations. The request summary uses nearest-rank
latency percentiles. Both APIs apply the resource group grant within the
subscription and return a service error while telemetry quorum is unavailable.
[Insights CLI fixture](../tests/e2e/insights_cli.py)

The local probes write `evidence/monitor-controlplane.json`,
`evidence/application-insights.json` and `evidence/telemetry-outage.json`.
Run the Insights and fencing probes sequentially so each can use the lab's
public address pool. The outage probe stops all three telemetry members,
provisions a private canary and verifies out-of-band writer fencing and
replacement before restarting the telemetry cluster. It checks a 4 KiB
worker buffer across a process restart and then compares reported gaps with
worker loss and resumed usage series. The acceptance evidence records the
measured delays and the profile's numeric limits.

### Hosted workplace placement and audit retention

When enabling telemetry in the hosted profile, list the separately operated
telemetry etcd origins and their approved pool in `region.hostedWorkplace.telemetry`.
Use the same endpoints and retention in `region.telemetry` with the backend's
client certificate and CA. The regional metadata store persists this approval.
Start all replicas with the same settings. For an existing region, stop the
old API replicas before enabling the policy and restart using the approved
configuration.

```json
{
  "operatorPool": "primary",
  "endpoints": ["https://telemetry-a.ocean.test:2379", "https://telemetry-b.ocean.test:2379", "https://telemetry-c.ocean.test:2379"],
  "retentionSeconds": 3600
}
```

Both the reporting host pool and the telemetry pool must be allowed by the
tenant's placement policy. The control plane discards expired observations
and observations without a current assignment or allowed placement. Reads
require the applicable ARM resource grant, an active tenant and continued
approval of the telemetry pool. Removing the pool stops reads and new
ingestion while stored observations follow their original expiry.

Retention is 300 to 86400 seconds from the observation time. API queries
exclude expired observations immediately. The corresponding etcd lease
ends at the next minute boundary, plus etcd's lease expiry processing time
while the backend is healthy. Configure backend compaction, storage volume
encryption and retention on any external copies independently. Keep the
telemetry endpoints, replica site records and backend storage out of the
regional and deletion-ledger etcd clusters. Telemetry loss leaves regional
workload operations available.

#### Hosted support access

Configure `region.hostedWorkplace.support` with a dedicated client UUID in
the operator realm, an OIDC authentication context, and the disjoint source
prefixes for each approved operator pool. Start the regional API replicas
with the same approval. Each prefix must identify a controlled support
bastion or dedicated support ingress with restricted reachability. Ocean
uses the peer address of the TLS connection. Preserve the actual source
or use an ingress dedicated to the corresponding support pool.

```json
{
  "clientId": "2ddb867a-2b88-47a9-8183-9b9ce410ebd0",
  "authenticationContext": "ocean-support",
  "pools": {"primary": ["192.0.2.50/32"]}
}
```

In Keycloak, give named support users a dedicated interactive client and
map the configured ACR to a level that requires MFA. Set this as the
client's minimum ACR. Configure the browser sign-in flow to enforce the
required second factor, authorization code with PKCE, and the exact ARM
audience in the access token. Keep the Keycloak `basic` and `acr` scopes
or configure the corresponding token mappers. Disable direct password
grants and service accounts for the support client. Configure short-lived
access tokens and make the client available only to the named users. Ocean
requires a signed bearer token with the configured ACR, an `auth_time`
within 15 minutes and the same named subject as the approval. Review the
flow and token claims in the
deployment before enabling the support ingress.
[Keycloak ACR and step-up authentication](https://www.keycloak.org/docs/latest/server_admin/#_step-up-flow)

The tenant's registered administrator chooses a new grant UUID, supplies the
named support subject UUID from the operator realm and authorizes one
existing ARM resource in a currently allowed operator pool. Use an absolute
UTC expiry within one hour. Keep the request body fixed when retrying.
`SUPPORT_GRANT_JSON` names `principalId`, `operatorPool`, `resourceId` and
`expiresAt`. The administrator can get the same approval receipt and revoke
it through the same URL. The support user presents the dedicated client
token from the approved ingress. Keep the token in a protected process
environment and exclude it from command traces and evidence.

```sh
support="$OCEAN_ARM/ocean/tenants/$OCEAN_CUSTOMER_TENANT/supportGrants/$SUPPORT_GRANT_ID"
version="api-version=2026-11-01"
az rest --method put --url "$support?$version" --body @"$SUPPORT_GRANT_JSON"
az rest --method get --url "$support/diagnostic?$version" \
  --skip-authorization-header --headers "Authorization=Bearer $OCEAN_SUPPORT_ACCESS_TOKEN"
az rest --method get --url "$support?$version"
az rest --method delete --url "$support?$version"
```

The diagnostic returns the resource ID, region, provider API version,
provisioning state and change time. It applies to the approved resource
generation and checks the active tenant, current pool policy, socket peer,
identity and approval expiry on every read. The independent ledger retains
approval and revocation until one day after the grant expires. An older
regional snapshot continues to honor a revocation. The tenant's Azure
activity log records the approve, read and revoke operations with the grant
UUID as the correlation ID. Archive the activity records according to the
deployment's retention policy.

Set `region.hostedWorkplace` when creating an EU-hosted region. Use the
physical country of the management services for `country` and the verified
physical country of each approved pool in `operatorPools`. Set the same
values on every replica. Ocean records this policy in the regional metadata
and rejects mismatching replicas. Moving an existing region into the
profile requires a separately verified migration to new regional metadata.
The profile accepts EU member countries. [EU member states](https://eur-lex.europa.eu/EN/legal-content/glossary/member-states.html)

The following is the `hostedWorkplace` value within the region configuration.

```json
{
  "country": "DE",
  "operatorPools": {
    "primary": "DE",
    "partner": "NL"
  }
}
```

Use approved pools in the default workload policy and the host enrollment
inventory. Include the configured storage workers and both SMB members in
that inventory with the compute role. The scoped placement policy can further
restrict a subscription to a subset of those pools. Ocean checks the pool
on new workload reservations and on VM and directory replacement placement.
Azure Files jobs and their volume keys require an eligible registered worker.
An SMB standby can become the writer only if its certified registration and
the subscription policy still permit that placement.

Enable tenant onboarding for the hosted region. Sign in with the configured
operator application's service principal and use its ARM access token to read
and replace a customer's placement policy. `GET` returns the effective policy,
including the regional default before the first successful `PUT`. The request
body contains the allowed `pools` and the CPU and memory `quota` in millicores
and MiB. The API rejects pools outside the regional allowlist and quotas below
committed usage. Finish retiring active guest reservations, Azure Files shares
and SMB shares before removing a pool. Adding a preapproved pool leaves existing
placements eligible. Reads and changes are scoped to the tenant subscription
and recorded in its activity log. Repeating an identical `PUT` preserves the
existing policy and the original write event.

```sh
placement="$OCEAN_ARM/ocean/tenants/$OCEAN_CUSTOMER_TENANT/placementPolicy?api-version=2026-11-01"
az rest --method get --url "$placement"
az rest --method put --url "$placement" \
  --body '{"pools":["primary"],"quota":{"cpuMillis":8000,"memoryMiB":16384}}'
```

Verify the physical sites, network ACLs, Ceph clients, service endpoints,
repositories and administrative access paths as part of the hosted deployment
review. [Hosted workplace deployment review](HOSTED-WORKPLACE.md)

Provision a separate mutual TLS etcd quorum for hosted offboarding decisions.
Pin its lowercase hexadecimal etcd cluster ID, approved operator pool and
endpoint list in `hostedWorkplace.deletionLedger`. Supply its client credentials
and the same endpoints in `region.deletionLedgerEtcd` using the regional etcd
configuration schema. Keep the ledger independent of the regional and telemetry
clusters and retain it across regional restores. The regional API checks its
identity and replays the recorded suspensions with their original actor and time
before opening its listener. Access that depends on the ledger fails closed
while the ledger is unavailable.

```json
{
  "operatorPool": "primary",
  "clusterId": "17e04bf5456f1a6b",
  "endpoints": ["https://ledger1.ocean.test:2379", "https://ledger2.ocean.test:2379", "https://ledger3.ocean.test:2379"]
}
```

Use the configured operator service principal to record a suspension after
the authorized export or retention decision. Submit the exact subscription ID.
A retry preserves the original decision. Suspension denies further access
through regional ARM, the OAuth compatibility endpoints and managed key and
host task grants. Existing workloads, direct application sessions and stored
tenant data require separate teardown and removal before completing offboarding.

```sh
offboarding="$OCEAN_ARM/ocean/tenants/$OCEAN_CUSTOMER_TENANT/offboarding?api-version=2026-11-01"
az rest --method put --url "$offboarding" --body "$OCEAN_OFFBOARDING_REQUEST"
az rest --method get --url "$offboarding"
```

The identity controller checks the suspension against the independent
deletion ledger before it touches Keycloak. It uses the configured private
admin origins and requires the realm's `oceanRegistration` attribute to match
the subscription. It disables the realm, calls Keycloak's realm-wide logout
and verifies the disabled state and zero online client sessions. The response
reports `identityState: Pending` until these checks succeed. It then reports
`Confirmed` and `identityConfirmedAt`. The activity log records
`Ocean.Hosted/offboarding/suspendIdentity` once for the decision.
The controller retries failed checks and rechecks confirmations older than 30
seconds as it sweeps the suspended tenants. A failed recheck returns the
status to `Pending`. Evidence also expires after two minutes. ARM access
remains denied while Keycloak is unavailable. Applications that
validate JWTs locally or maintain their own browser sessions need their own
expiry or revocation controls. During recovery keep public identity ingress
isolated until the restored controller verifies the realm again.
[Keycloak Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html)

After suspension, a connected container worker receives a suspension task
bound to the current placement generation. It stops the Podman workload and
any Function storage or telemetry companions. The network worker drops the
assignment and the volume worker receives an unmount request without a key.
The container worker reports completion after stopping the processes and
observing that the local network and mount markers are gone. When the
workload has a volume, the control plane also requires the certified storage
worker's unmount receipt for the same volume, placement generation and
revision. That receipt follows filesystem unmount, closure of the LUKS
mapping and detachment of the RBD device. The activity log records
`Ocean.Hosted/offboarding/unmountVolume` and
`Ocean.Hosted/offboarding/stopContainer`. The API's `Suspended` decision
precedes host acknowledgements.
Check those acknowledgements or arrange independent fencing for unreachable
workers before relying on runtime shutdown. Suspension preserves container
layers, encrypted volumes and their regional writer grants for the tenant's
retention or deletion procedure. Deploy the compatible control plane and
workload and storage workers together.

An enrolled VM worker receives a keyless suspension task for its current
assignment. It requests guest shutdown, forces QEMU to stop if the grace
period expires, removes the private VM network, and detaches the LUKS and RBD
mappings. It then reports a receipt for the same assignment generation and
operation revision. The control plane records `Ocean.Hosted/offboarding/stopVM`
once per assignment revision. The encrypted disk and quota reservation remain
available for the authorized retention or deletion workflow. A legacy VM worker
sees the assignment withdrawn and can stop the VM, but only a worker with the
suspension protocol can produce this receipt.

For a managed Samba directory, network and legacy agents see both controller
assignments withdrawn. An updated directory agent also receives a cleanup task
containing the current assignment identity. Each host stops its Samba
controller, removes the ephemeral runtime and bootstrap secret, and confirms
withdrawal after the local private network attachment is gone. Each controller
generation produces one `Ocean.Hosted/offboarding/stopDirectoryController`
audit event. The reserved identities and named directory volumes are retained
for the approved retention or deletion procedure.

After suspension, an authenticated hosted operator can request deletion of a
completed Azure Files or managed SMB share. Record the controller's approval in the
deployment review and pass its opaque UUID as `approvalId`. Use a stable UUID
for the request and retry with the same body. The independent ledger binds
the decision to the subscription, full share resource ID, exact RBD volume,
approved storage worker and pool. A pending decision releases no volume
key. An Azure Files share attached to a workload requires both current
writer receipts before the storage worker receives its deletion job. For a
managed SMB member, suspension withdraws Samba, its encrypted mounts and any
floating member address. Ocean requires the current SMB owner's withdrawal
receipt before offering a deletion to that member. The member receives no
share or Samba-state keys. An older SMB agent receives revocation and must
be upgraded to acknowledge withdrawal and execute the approved deletion.

If the SMB owner fails after suspension, the fencing authority can submit a
fresh signed power-off observation to `/ocean/storage/smb-fences` after
verifying the fence. The peer receives a new cleanup generation after the
old host's lease expires. The peer confirms keyless withdrawal before it can
execute a pending deletion. The decision retains the initial worker and
operator pool, and completion records the executing member in the audit.

```sh
purge="$OCEAN_ARM/ocean/tenants/$OCEAN_CUSTOMER_TENANT/fileSharePurges/$OCEAN_DECISION_ID?api-version=2026-11-01"
az rest --method put --url "$purge" --body @"$OCEAN_FILE_DELETION_REQUEST" -o json
az rest --method get --url "$purge" -o json
```

The request file contains `subscriptionId`, `shareId` and `approvalId`.
It contains no keys. The decision stays `Pending` while an eligible worker
in the approved pool is unavailable, while receipts are missing, or while Ceph snapshots prevent
removal. The worker uses normal RBD deletion and acknowledges after the image
is absent. Ocean then removes the live sealed key, inventory and applicable
writer grant or SMB share binding and records `Succeeded`. Preserve access-control audit records under their
own retention policy.

Startup replays the deletion decision before the regional listener opens.
An older snapshot repeats the checks for the restored writer. A different
volume at the same share address remains outside the decision. Restore one
authoritative regional writer at a time and use the approved storage identity
and pool. SMB membership state stays detached and retained. Backup retention
and physically retired devices have independent handling and evidence.

Before suspending the tenant, the administrator registered at onboarding can
export a snapshot of the tenant's regional records. Use that administrator's
ARM token. Each successful page records a scoped `Ocean.Hosted/dataExports/read`
activity event.

```sh
az rest --method get \
  --url "$OCEAN_ARM/ocean/tenants/$OCEAN_CUSTOMER_TENANT/dataExport?api-version=2026-11-01" \
  -o json
```

The `ocean-hosted-export-v1` envelope contains tenant and subscription IDs,
`capturedAt`, and up to 64 `records` per page. Records cover subscription
membership, placement policy and reservation counters, managed directory
metadata, resource groups, resource references and lifecycle metadata, role
assignments, application metadata, and activity within its retention window.
Provider payloads, tags, credentials, raw telemetry, business files and
directory entries are outside this export.

Use the same administrator and follow each returned `nextLink` with
`az rest --method get --url "$NEXT_LINK" -o json`. A page can contain no
records and still have a continuation. All pages use the initial etcd
revision. The continuation expires after ten minutes or when that revision
becomes unavailable. On `ExportSnapshotExpired`, start a fresh export and
keep pages from different runs in separate files. Save completed pages on
approved storage with restricted permissions. An authorized backup operator
can then archive them using `ocean-backup create -kind export`.

For an approved file export, obtain a Kerberos ticket for a tenant account
with a read grant on the share. Require SMB encryption when retrieving the
authorized files. In the example, `EXPORT_STAGE` is a private directory on
approved encrypted storage. The example packages one completed regional
page and one authorized file. Include each completed page and the exact
files listed in the approval for the actual request.

```sh
umask 077
cd "$EXPORT_STAGE"
smbclient "//$SMB_HOST/$SMB_SHARE" --use-kerberos=required \
  --client-protection=encrypt -c 'get authorized-file.bin authorized-file.bin'
tar -cf tenant-export.tar regional-page-001.json authorized-file.bin
EXPORT_SHA256="$(sha256sum tenant-export.tar | cut -d ' ' -f 1)"
ocean-backup create -config "$HOSTED_REGION_CONFIG" -target archive-a -kind export \
  -tenant "$OCEAN_CUSTOMER_TENANT" -subscription "$OCEAN_SUBSCRIPTION" \
  -sha256 "$EXPORT_SHA256" < tenant-export.tar
```

Record the scope and checksum alongside the regional read and Samba audit
references and the archive receipt. The archive command trusts the operator's
selection of files, checks current tenant placement and encrypts to the
target's configured recipient. Verify decryption in the approved recovery
environment and remove the working copies under the export's retention rules.

Register independent key recovery sites under `hostedWorkplace.recoveryTargets`
before bootstrapping the hosted region. Each target names an `operatorPool`,
the exact HTTPS `metadataOrigins` of its restored etcd cluster, and an absolute
`keyDirectory` on an approved private volume. Keep the region policy from the
original cluster in the recovery configuration and use the restored cluster's
mutual TLS endpoints. Create the directory with mode `0700` under the local
recovery account. When exporting a key, the restore target must still be allowed
by the tenant policy recorded in the restored metadata. Ocean refuses to open
the key if the target is missing or disallowed, the endpoint set differs, or the
output is outside the target directory. The output must be a new direct child
of that directory. The command also checks the current independent ledger
before releasing a key, including when the snapshot predates a suspension.

```json
{
  "recovery-a": {
    "operatorPool": "primary",
    "metadataOrigins": ["https://restore.ocean.test:2379"],
    "keyDirectory": "/srv/ocean/recovery/keys"
  }
}
```

```sh
ocean-recover -config "$RESTORED_REGION_CONFIG" -tenant "$OCEAN_CUSTOMER_TENANT" \
  -subscription "$OCEAN_SUBSCRIPTION" -share "$OCEAN_SHARE_ID" \
  -target recovery-a -output /srv/ocean/recovery/keys/recovered.key
```

Register `backupStagingDirectory` and `backupTargets` in the same hosted policy
before creating the region. The staging directory stays on the approved source
site. Each target specifies an approved operator pool, a private archive
directory, a public age X25519 recipient and retention in seconds. The regional
configuration contains only the public recipient. Keep its private identity in
recovery custody. Use directories owned by the backup account with mode `0700`.

```json
{
  "backupStagingDirectory": "/srv/ocean/backup-staging",
  "backupTargets": {
    "archive-a": {
      "operatorPool": "primary",
      "archiveDirectory": "/srv/ocean/backup-vault",
      "recipient": "age1…",
      "retentionSeconds": 2592000
    }
  }
}
```

Use a dedicated regional etcd cluster for native snapshots. The selected pool
must be allowed for the regional default and every active subscription. An
ordinary write to etcd can continue during capture. Changes to the set of
subscriptions, their pool policies or the deletion ledger cause capture to abort. Ocean checks
the native snapshot checksum and stages and publishes encrypted bytes only.
The standard age binary can decrypt the archived snapshot in the approved
isolated recovery directory for `etcdutl snapshot restore`.
[age](https://github.com/FiloSottile/age/tree/v1.3.2) · [etcd disaster recovery](https://etcd.io/docs/v3.6/op-guide/recovery/)

For one tenant, feed an already completed directory backup, encrypted RBD
export or authorized data export to `ocean-backup` with its SHA-256 digest.
The command checks the active subscription and its effective policy before
reading the input. The digest prevents a truncated or mismatched input from
being published. A privileged backup operator is responsible for obtaining
the archive from the authorized workload and retaining the completion receipt.

```sh
ocean-backup create -config "$HOSTED_REGION_CONFIG" -target archive-a
ocean-backup create -config "$HOSTED_REGION_CONFIG" -target archive-a -kind directory \
  -tenant "$OCEAN_CUSTOMER_TENANT" -subscription "$OCEAN_SUBSCRIPTION" \
  -sha256 "$BACKUP_SHA256" < "$COMPLETED_DIRECTORY_BACKUP"
ocean-backup prune -config "$HOSTED_REGION_CONFIG" -target archive-a
```

Schedule `prune` for each target using the operator's job scheduler. It uses
the expiry stamped at creation and can run without the source cluster. Record
the last successful prune and configure separate expiry for infrastructure
replicas or copies kept by the target's operator.

Set `region.auditRetentionSeconds` on every replica to the period approved
for regional activity records. For example, `2592000` specifies 30 days.
Omitting the setting leaves audit expiration disabled for regions without
a stored retention policy. On first enablement, configure every replica
before reopening the API. The region records the policy in etcd and rejects
replicas with a missing or different value. Use the same configuration on
restored replicas. [GDPR Article 5](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng#art_5)

The activity API stops returning an event once its timestamp reaches the
retention cutoff. Run at least one regional operation controller to sweep
expired keys. The controller scans bounded pages, including existing audit
records, and leaves unrelated tenant data intact. Monitor the sweep logs
and record a complete sweep under the deployment's representative key count.
Apply the deployment retention schedule separately to etcd MVCC history,
snapshots, operator logs and backups. The audit setting applies to current
regional activity records. Telemetry has its own `retentionSeconds` setting.

Run `WORKPLACE-42` through `WORKPLACE-44` against a disposable loopback etcd
instance with the pinned Azure CLI. The probes use synthetic tenant and host
identities and test the ARM responses, etcd keys, volume key assignment,
SMB writer generation and signed operator authorization. `WORKPLACE-45`
through `WORKPLACE-48` start disposable mutual TLS etcd clusters from the
pinned archive and exercise backup, retention, recovery, offboarding replay
and the tenant export.
`WORKPLACE-49` also uses the production control-plane binary, authenticated
agent reconciliation and rootless Podman. Use a locally available Debian
image containing `/bin/sh` and `sleep`. The lab starts disposable container
processes and representative Function companions. It verifies the encrypted
volume authorization transition through the regional API. `WORKPLACE-50`
also needs the Ceph KVM lab with kernel RBD and cryptsetup on
`farm-1-node-08`, and Ceph admin access from `farm-1-node-05`. Use a
disposable lab state configured with the `ocean` pool and the Ceph
configuration at `/etc/ocean-smb/rbd/ceph.conf` on the worker. The test creates
an isolated worker identity and one volume in the lab pool. It checks the
detached mapping and reads a flushed checkpoint from the image in read-only
mode using the fixture key held before suspension. The harness writes
Markdown and TSV reports and logs.

`WORKPLACE-51` uses the same mounted-volume fixture to prove that a retained
Ceph snapshot blocks physical deletion until it is released. It inspects
the native image inventory and the regional key record. `WORKPLACE-52`
uses the older regional backup fixture to verify startup replay, the writer
receipt gates and exact-volume binding through the storage protocol.

`WORKPLACE-53` and `WORKPLACE-54` also need the enrolled standalone Samba
member on `farm-1-node-04`, its live test domain and the owner-only
`OCEAN_E2E_SMB_MEMBER_FIXTURE` directory. The native Debian client writes two
shares. The test withdraws both and deletes the approved image, then reads
the preserved checkpoint in read-only mode. Startup against an older
regional snapshot reapplies the same decision with a fresh receipt gate.

`WORKPLACE-55` uses the same domain lab with the prepared standby on
`farm-1-node-08` and the SMB HA profile. Use disposable guests. The test
copies the encrypted Samba membership image and powers off
`farm-1-node-04` before publishing a signed fence. It verifies Kerberos
reconnect on the standby, reboots the former writer, and exercises
suspension with the new owner. `WORKPLACE-56` then powers off that owner
before it can acknowledge withdrawal. A second signed fence assigns a fresh
cleanup generation to the enrolled peer. The agent receives only a keyless
withdrawal plan and must acknowledge it before receiving a deletion job.
The approval keeps its original worker and pool. The peer can execute it in
that same pool, and the audit attributes completion to the actual worker.
The test removes its images and restores the original guests, standalone SMB
share and configurations.

`WORKPLACE-57` uses the prepared Debian nested KVM and Ceph fixture from
`VM-03` with an idle VM worker on `farm-1-node-05`. The test stages the current
agent binary and a disposable identity under a transient service. It flushes a
checkpoint in the Debian guest, suspends the tenant with stock Azure CLI, and
checks the authenticated receipt, QEMU, the network namespace, LUKS and RBD.
It then reads the checkpoint from a read-only mapping of the retained disk.

`WORKPLACE-58` uses the three Debian guests prepared for packaged directory
provisioning. Preload the pinned Samba OCI image under `ocean-agent` on both
controller hosts. The probe stages the current binaries as transient services
and checks the withdrawal receipts against both native controllers. The
Debian client verifies DNS, fresh Kerberos and SYSVOL before suspension and
checks direct DNS, Kerberos, LDAP and SMB denial afterward.

`WORKPLACE-59` uses a disposable Keycloak 26.8.2 instance over HTTPS. Supply
an owner-readable Keycloak admin secret file and a service account that can
create and remove the two test realms and inspect their sessions. The test
uses native authorization code with PKCE and exercises the production
controller while the private admin path is temporarily unavailable. It
verifies that realm suspension blocks established sessions and refresh grants,
leaves the neighboring realm available, and is reapplied after restoring an
earlier regional snapshot and deliberately re-enabling the target realm. A
second admin outage verifies that confirmation expires without duplicating the
audit entry when connectivity returns.

`WORKPLACE-60` runs in the same Samba and Ceph fixture as `WORKPLACE-53` and
`WORKPLACE-54`. A Debian domain member retrieves a real checkpoint using
an encrypted Kerberos SMB session as the granted reader. The probe checks the
Samba audit entry, fetches regional metadata with the original tenant
administrator and tests access denial for an ungrouped domain user and a
foreign ARM tenant. It sends both records to `ocean-backup`, exercises pool
and subscription checks, verifies recipient-only recovery and prunes the
approved archive at its configured expiry. A prune before expiry preserves it.

`WORKPLACE-61` uses disposable regional, ledger and telemetry etcd clusters.
An enrolled mTLS reporter submits fresh, delayed and already-expired
measurements for two tenants. Azure CLI checks scoped reads and revocation.
The probe verifies pool and endpoint approval, denies a stale replica
configuration, measures API and etcd expiry, and stops telemetry while
the regional API continues to serve the workload. With Cost Management
enabled, the same probe checks that the billing ledger accepts only eligible
intervals and that removing the approved pool also closes billing reads.

`WORKPLACE-62` uses stock Azure CLI to provision the real ARM resource and
exercise tenant approval, operator admission, narrow diagnostic output,
activity correlation, expiry and revocation. Its disposable signed issuer
exercises the Ocean ACR, audience and sign-in-time checks. The probe tests
the actual TLS socket source, a forged forwarding header, pool policy
removal and regional restore with the original independent ledger.

`WORKPLACE-63` uses the same disposable Keycloak inputs as `WORKPLACE-59`.
The probe creates temporary tenant and operator realms and provisions a
dedicated support client with an MFA browser flow, minimum ACR and ARM
audience. The tenant approval and the operator diagnostic both use access
tokens obtained through Keycloak's browser authorization-code flow with
PKCE. The probe exercises a lower requested ACR, a rejected OTP, a denied
direct password grant and the audited cutoff after tenant revocation. Enable
the same Keycloak authentication requirements on the production support
client and verify the deployed support ingress separately.

```sh
OCEAN_E2E_PROFILE=hosted-workplace \
OCEAN_E2E_HOSTED_ETCD="$DISPOSABLE_LOOPBACK_ETCD" \
OCEAN_E2E_HOSTED_AZ="$(command -v az)" \
OCEAN_E2E_HOSTED_ETCD_ARCHIVE="$HOME/.cache/ocean/tools/etcd-v3.6.17-linux-amd64.tar.gz" \
OCEAN_E2E_HOSTED_PODMAN_IMAGE="$(podman image inspect --format '{{.ID}}' docker.io/library/debian:trixie-slim)" \
OCEAN_E2E_HOSTED_CEPH_STATE="$DISPOSABLE_CEPH_LAB_STATE" \
OCEAN_E2E_SMB_MEMBER_FIXTURE="$DISPOSABLE_SMB_MEMBER_FIXTURE" \
OCEAN_E2E_SMB_FAILOVER_PROFILE="$PWD/lab/profiles/smb-ha.yaml" \
OCEAN_E2E_VM_LINUX_STATE="$DISPOSABLE_VM_LAB_STATE" \
OCEAN_E2E_VM_LINUX_DISK_PIN="$DEBIAN_DISK_SHA256" \
OCEAN_E2E_VM_LINUX_VARS_PIN="$DEBIAN_VARS_SHA256" \
OCEAN_E2E_VM_LINUX_SSH_KEY="$DEBIAN_FIXTURE_SSH_KEY" \
OCEAN_E2E_VM_LINUX_KNOWN_HOSTS="$DEBIAN_FIXTURE_KNOWN_HOSTS" \
OCEAN_E2E_PACKAGED_DIRECTORY_STATE="$DISPOSABLE_DIRECTORY_LAB_STATE" \
OCEAN_E2E_SAMBA_IMAGE="$PINNED_SAMBA_IMAGE_ID" \
OCEAN_E2E_HOSTED_KEYCLOAK="$DISPOSABLE_KEYCLOAK_HTTPS_ORIGIN" \
OCEAN_E2E_HOSTED_KEYCLOAK_CA="$DISPOSABLE_KEYCLOAK_CA_FILE" \
OCEAN_E2E_KEYCLOAK_ADMIN_CLIENT="$DISPOSABLE_KEYCLOAK_ADMIN_CLIENT" \
OCEAN_E2E_KEYCLOAK_ADMIN_SECRET="$DISPOSABLE_KEYCLOAK_ADMIN_SECRET_FILE" \
go test -mod=readonly -tags=e2e -count=1 -v -run '^TestAcceptance$' ./tests/e2e
```

### Cost Management

Enable the optional profile on the regional API replicas with the independent
telemetry store and the container workload provider. Set
`region.costManagement` to the same configuration on each replica.

```json
{
  "currency": "CHF",
  "cpuPerVCPUHour": "36.000000",
  "memoryPerGiBHour": "0.360000"
}
```

The example uses the lab tariff so short-lived workloads produce visible
amounts. Currency is CHF, EUR or USD. Rates are decimal strings with at most
six fractional places and are fixed for the life of the ledger. A replica with
different rates cannot write or report priced usage for that ledger.

The `cpu-vcpu-hour` meter uses the measured change in Linux
`cpu.stat` CPU time. The `memory-gib-hour` meter uses the closing
`memory.current` sample multiplied by the measured interval. Each admitted
interval spans 100 ms through 5 seconds. UTC midnight divides the interval
between daily buckets. The CPU split conserves the counter total and assigns
any fractional microsecond remainder to the later day. Queued samples are
applied in order per resource and the committed endpoint prevents duplicate
or overlapping charges. Old samples without the interval fields still
feed monitoring. Only measured intervals accepted by the ledger contribute
to costs. Monitor telemetry gaps for missing measurements.

Daily counters have their own leases in the telemetry store. Azure queries
cover the latest 90 UTC calendar days, including the current day. The
daily charge can continue to change until delayed samples arrive. The
counters remain readable after the raw observations expire and after a
container group or Function is deleted. Upgrade regional API replicas
before enabling the new interval fields on upgraded workers.

Use Azure CLI 2.93.0 with the regional ARM audience and
`Microsoft.CostManagement/query` API version `2025-03-01`. The endpoint
accepts subscription and resource group scopes. Subscription members
can query the whole subscription. A scoped Reader can query an explicitly
granted resource group. Use `Usage` or `ActualCost`, a single
`PreTaxCost` sum, and `None` or `Daily` granularity. Group by
`ResourceId`, `MeterId` or both. `Custom` takes inclusive UTC calendar
dates at midnight and supports up to 31 days. `MonthToDate` and
`TheLastMonth` select UTC month windows. Empty windows return HTTP 204.
The service returns typed columns and numeric amounts, rounding each
aggregate once to six decimal places using half-up rounding. A query
can inspect up to 4,096 source records and return up to 4,096 rows.
[Azure Cost Management Query API](https://learn.microsoft.com/en-us/rest/api/cost-management/query/usage?view=rest-cost-management-2025-03-01)

```sh
cat > cost-query.json <<'JSON'
{
  "type": "Usage",
  "timeframe": "MonthToDate",
  "dataset": {
    "granularity": "None",
    "aggregation": {"totalCost": {"name": "PreTaxCost", "function": "Sum"}},
    "grouping": [
      {"type": "Dimension", "name": "ResourceId"},
      {"type": "Dimension", "name": "MeterId"}
    ]
  }
}
JSON
az rest --method post --body @cost-query.json \
  --url "$OCEAN_ARM_ENDPOINT/subscriptions/$OCEAN_SUBSCRIPTION_ID/providers/Microsoft.CostManagement/query?api-version=2025-03-01"
```

Run acceptance on the regional identity lab with at least one live
enrolled compute worker and the private workload network.

```sh
make deb-agent
python3 lab/prepare_telemetry.py --state "$LAB_STATE" \
  --package bin/ocean-agent_0.1.0~dev12_amd64.deb --cost-management
OCEAN_E2E_PROFILE=cost-management OCEAN_E2E_STATE="$LAB_STATE" \
  go test -tags=e2e -count=1 -run '^TestAcceptance$' -v ./tests/e2e
```

The live run starts two metered private containers. It compares the CLI
queries with reference calculations from the raw cgroup measurements,
checks that a group Reader cannot query wider scopes or retain access
after revocation, and verifies historical results after deletion. The runner
collects `evidence/cost-management.json`. The separate
`cost-management-foundation` profile uses disposable mTLS etcd to
check a known dataset around midnight, concurrent delivery, retained
totals and mismatched tariff protection.
[End-to-end protocol](../tests/e2e/protocol.md#lab-profiles)

### Local placement and autoscaling

The `Ocean.Compute/replicaSets` API version `2026-11-01` manages stateless
private Linux container groups on the same firewall, Podman and placement
paths as individual ACI groups. Use `az rest` with the regional ARM audience.
The subnet uses the `Microsoft.ContainerInstance/containerGroups` delegation.
The tenant reads the assigned slots and their health through the replica set.
The set reconciler owns the lifecycle of its member groups.

Set `availabilityTier` to `NonRedundant` or `LocallyRedundant`. The local
tier requires two live replicas on different hosts and reserves an additional
host's capacity and address for replacement. All slots, including cold
reservations up to the maximum replica count plus the local spare, consume
tenant quota. The workload profile and reserved maximum stay fixed over the
set's lifetime. Update the policy to change the target or enable autoscaling.

The `Fixed` policy keeps its desired replica count. A `Local` policy uses
a window of fresh CPU measurements, distinct increase and decrease
thresholds, and a cooldown. Scaling stays between the configured minimum and
maximum. An unavailable telemetry store preserves the last desired count.
Host replacement uses the same reconciliation path and remains independent of
telemetry.

The Azure Application Gateway workflow accepts a pool of up to four private
IPv4 HTTP backends in one selected subnet. Use the replica set's reserved
addresses to keep the HTTPS endpoint stable as slots start and stop. Both
gateway peers probe the pool and HAProxy distributes traffic among healthy
backends. Delete the application's ingress before releasing the reserved
addresses.

Run `python3 lab/verify_replica_sets.py --state "$LAB_STATE"` against the
enrolled regional lab with four compute hosts, the redundant HTTPS gateway,
telemetry, and the package built from this revision. The probe checks fixed
and local policies, reserved tenant quota, tier validation and scoped access.
It powers off one serving KVM node, observes replacement on a reserved host,
and continues external requests using fresh and cached DNS. It measures
scale-out and scale-in under controlled HTTP load. The probe writes
`evidence/replica-sets.json` with outcomes and individual request attempts.
[CLI command matrix](../tests/e2e/testdata/arm-contract.tsv)
