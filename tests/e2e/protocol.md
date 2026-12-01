# End-to-end test protocol

The suite exercises a running ocean deployment through its external interfaces. Use the pinned, unmodified Azure CLI for supported management commands and a client outside the workload path for reachability and availability checks. Associate every result with its case ID in the [acceptance matrix](../../acceptance.tsv). The [phase-one objective](../../objective.md) defines the release scope.

## Repository layout

```text
lab/
  profiles/
    single-farm-3.yaml
    scale-16.yaml
    geo-4x3.yaml
    geo-4x4.yaml
    geo-recovery-4x4.yaml
tests/e2e/
  protocol.md
  suite_test.go
  provisioning_test.go
  identity_test.go
  workloads_test.go
  network_test.go
  resilience_test.go
  internal/harness/
  testdata/
    images.lock.yaml
    workloads/
      stateful-http/Containerfile
      functions-java/Containerfile
      functions-dotnet/Containerfile
      functions-node/Containerfile
      functions-go/Containerfile
    bicep/network.bicep
artifacts/e2e/<run-id>/
  report.md
  results.tsv
  evidence/
```

Keep workload source and runtime configuration beside each Containerfile. Keep lab topology and node sizing in `lab/profiles`. The Go harness handles CLI calls, probes, fixture deployment, scoped fault injection, and cleanup. Use the `e2e` build tag and execute uncached runs. The runner interface is `OCEAN_E2E_PROFILE=<profile> go test -tags=e2e -count=1 -json ./tests/e2e/...`.

## Lab profiles

| Profile | Purpose |
| --- | --- |
| `single-farm-3` | Smoke tests, automatic enrollment, management quorum, and local service checks |
| `scale-16` | Sixteen small nodes, mixed RAM and CPU profiles, placement, and worker drain |
| `development-load` | Measure the unmodified Azure CLI, concurrent provisioning, external workload traffic, quotas, tenant isolation, and telemetry under a declared regional load |
| `development-resilience` | Qualify regional paths, management, identity, persistent workload recovery, and rolling upgrades during mixed traffic |
| `geo-4x3` | Four independent KVM farms with native WireGuard pairing, routed TLS and origin farm failure |
| `geo-4x4` | Repeat integrated mesh and service failure checks with four additional enrolled nodes |
| `geo-continuity` | Repeat the customer and mesh faults before and after first-boot enrollment on the same four-farm lab |
| `geo-site-recovery` | Recover an encrypted writer during complete farm loss while the surviving HTTPS edges serve both DNS client modes |
| `farm-pairing` | Exercise authenticated farm pairs, allowed routes and path loss over native WireGuard with four local quorums |
| `farm-routing` | Exercise BGP and BFD route failover and application traffic on both native WireGuard paths |
| `geo-ingress` | Exercise both public HTTPS edges with fresh and cached DNS after one origin farm loses both WireGuard paths |
| `geo-kvm-quorums` | Expand four independent three-voter KVM farms by enrolling a fourth worker and verify management gateway recovery |
| `geo-placement` | Verify stateless target admission, cold reservations, activation and partition behavior over the paired KVM mesh |
| `geo-arm` | Provision fixed geo replicas from one home ARM endpoint and confirm deferred retirement and quota release |
| `ipsec-gateway` | Check IKEv2 peer authentication, routed traffic, forwarding expiry, and cleanup in a disposable Debian KVM guest |
| `ipsec-control` | Check regional VPN reservations, assignment authorization, status freshness, and teardown against real etcd |
| `ipsec-profile` | Create and remove VPN resources with stock Azure CLI and verify the installed gateway worker against a native strongSwan peer |
| `functions-zip-foundation` | Invoke versioned packages in the native Functions host and verify sealed storage, assignment authorization, and regional slot activation and rollback |
| `functions-zip-slots` | Use stock Azure CLI and authenticated SCM against regional workers, then verify keyed responses before and after failed activation and slot promotion |
| `cost-management-foundation` | Verify a known usage ledger dataset in live mTLS etcd, including midnight splitting, retries, and retained history |
| `cost-management` | Verify native CLI cost tables and tenant scope against independently calculated totals from two live workloads |
| `domain-join` | Verify Samba AD domain join and sign-in with Debian, Windows Server 2025 Core, and Windows 11 Pro or Enterprise Evaluation |
| `managed-directory` | Exercise startup identity authorization, controller health, bidirectional AD replication, SYSVOL policy and ACL replication, outages, and the pinned Azure CLI management contract |
| `vm-worker` | Exercise stock Azure CLI VM lifecycle, tenant boundaries and quota accounting, then confirm out-of-band fencing and read a persisted Windows checkpoint on the replacement |

### Farm pairing

The `farm-pairing` profile starts two independent test underlays, eight
WireGuard gateways, and four three-voter etcd stores. It runs inside new
Linux user and network namespaces. Install WireGuard tools, dnsmasq, iproute2,
iputils, bind9-dnsutils, OpenSSL, and etcd with etcdctl. Override tool paths using
`OCEAN_E2E_WG_BINARY`, `OCEAN_E2E_DNSMASQ_BINARY`,
`OCEAN_E2E_ETCD_BINARY`, and `OCEAN_E2E_ETCDCTL_BINARY` if needed.

```sh
OCEAN_E2E_PROFILE=farm-pairing go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The measurement artifact records the time to all pairings and the time
to observe path lease withdrawal after loss of a WAN or a farm. The
management probe checks the surviving regional readiness endpoints.
`PROFILE-04` through `PROFILE-06` cover the KVM service and independent-site gates.

### Farm routing

Install BIRD 2 and procps in addition to the pairing tools. Set
`OCEAN_E2E_BIRD_BINARY` when its executable is outside the standard
Debian location and `OCEAN_E2E_BIRDC_BINARY` if birdc is elsewhere.

```sh
OCEAN_E2E_PROFILE=farm-routing go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

`FED-02` runs the generated configuration on each lab gateway and its
local fabric router. The client and HTTP service have a separate
workload network. The probe checks the selected Linux next hop and
the HTTP response before and after gateway process loss, WAN loss and
recovery. It reports elapsed time and failed requests up to the first
successful probe on each expected path. A known peer also advertises an
unapproved prefix, which the receiving gateway filters. Both links of one farm are
then disconnected. Its prefixes become unreachable, and a workload
in another farm still answers.

### Geo HTTPS ingress

Use the routing tools and HAProxy 3.0 on Debian. Set
`OCEAN_E2E_HAPROXY_BINARY` if HAProxy is installed outside `/usr/sbin`.
This profile builds the routing topology in Linux namespaces and uses two
authoritative dnsmasq instances and TLS origin servers with independent keys.

```sh
OCEAN_E2E_PROFILE=geo-ingress go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

`FED-03` first obtains both addresses from each authoritative resolver and
observes each edge serving both origins. The probe cuts both WAN links to
one origin farm, stops its server and one authoritative DNS responder, and
repeats TLS requests to both edges. One client per edge reuses the original
DNS address and another looks up the unchanged record through the remaining
authority. `evidence/geo-ingress.json` records the cache lifetime, first
response from the surviving origin, and failed probes per client. A separate
check presents an origin certificate with the wrong service name and expects
HTTP 503. The geo KVM profiles and independent-site gate cover the full
workload and farm acceptance.

### Four-farm KVM quorums

Prepare the running `geo-4x3` lab and its four regional management stacks.
`FED-04` transitions this disposable state directory to `geo-4x4`. It creates
the private enrollment manifest for each new node, starts the approved
guests together, then waits for local agent readiness and matches each
registration to the atomic credential redemption in the corresponding
quorum. Start from a fresh 4×3 state for a repeat run. The final fault probe
stops each farm's active management gateway and restores it after measuring
HTTPS recovery and checking both surviving voters. The evidence includes
running QEMU topology, trust-root fingerprints, cluster and voter identities,
worker registration and gateway recovery. [Lab preparation](../../lab/README.md#four-farm-management-and-enrollment)

### Integrated KVM farm mesh

`FED-05` uses the regional KVM quorums and their management operators
to inspect the exact durable pair records and current path leases. It
checks 12 routed directions and intercepts rejected pairing offers with
a mismatched origin network or farm identity. The single-gateway fault
powers off the current owner of the customer HTTPS address in farm 3.
Clients with a fresh DNS lookup and the previously recorded address both
have a ten-second recovery budget and must keep receiving responses once
HTTPS returns. The test verifies local management and access from farm 4.
The WAN fault cuts the first gateway's underlay in farm 1 and measures
time to the first TLS response through the surviving BFD-selected route. The complete-farm
fault powers off all guests in farm 1. Two separate customer networks
request the same service from their respective HTTPS edges with fresh
and cached DNS addresses. Probes start before shutdown and log errors
during shutdown. The recovery interval starts when the final guest
stops. Surviving farm management, unreachable route
installation, restored origin health and unchanged pair records have
separate assertions. [Lab preparation](../../lab/README.md#integrated-kvm-mesh-and-origin-failover)

`PROFILE-04` runs these checks on a single lab before and after expansion.
Select `geo-continuity`, supply the running `geo-4x3` state and the agent
package, and set the Go test timeout to at least 25 minutes. The enrollment
stage checks membership, independent trust roots and management recovery
for each farm. The second mesh run uses the existing pairing and gateway
configuration. Both topology snapshots, fault measurements and durable
pairing revisions are recorded in `evidence/geo-continuity.json`.

### Federated target placement

`FED-06` uses the paired `geo-4x4` topology with the enrolled fourth node
in farm 2. Its target grant binds a pinned HTTP image to a fixture tenant,
subscription and delegated private subnet. Run it in a disposable lab.

```sh
OCEAN_E2E_PROFILE=geo-placement OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The two gateway paths race placement against one shared quota slot. The
winning reservation is promoted to a live rootless Podman workload and
probed from another guest. To test the authority check, the probe blocks
the target's outbound federation heartbeats to the home farm while
preserving inbound mTLS and workload traffic. After leases expire, the
authenticated retirement request receives HTTP 503 and the HTTP fixture
continues serving. The probe restores heartbeats, retires the allocation
and exercises the recovered quota. The scaling-policy API and automatic
multi-farm reconciliation are qualified separately by `PROFILE-06`.

### Geo replica sets through ARM

Run `FED-07` on the paired `geo-4x4` KVM lab after preparing PostgreSQL,
Keycloak and the pinned Azure CLI in farm 1. The probe sets up target
grants and real enrolled compute agents in farms 3 and 4. All resource
requests use the `FED-07` rows in the CLI contract matrix.

```sh
OCEAN_E2E_PROFILE=geo-arm OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The probe checks the fixed placement, replay and target rejection from
`az rest`, then reads the two live workloads through their private
endpoints. During an injected loss of target authority it requests
deletion, verifies the absence of new outgoing intents and verifies
that both workloads still serve. Recovery must remove the ARM resource
and release quota in both targets. CPU-driven scaling, public ingress
and stateful recovery retain their separate acceptance cases.

### Geo writer authority

Run `FED-08` on the 4x4 KVM lab. The probe runs a dedicated three-voter
etcd quorum in farms 2, 3 and 4 on a separate TLS-protected coordination
path. It starts independent `ocean-geo-recovery` API replicas. The runner
uses mTLS farm identities and signed checkpoint test fixtures. It observes
the original writer's virtual power-off before issuing the interlock proof.

```sh
OCEAN_E2E_PROFILE=geo-recovery-authority OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The authority refuses a missing fence, an expired recovery point, a
checkpoint without a valid target signature and an unapproved farm. Two
unavailable members leave the writer unchanged. With a surviving quorum,
two eligible farms submit competing transfers and exactly one succeeds.
A replay returns the same epoch and the recovered voter observes the same
writer. `PROFILE-05` covers the recovered encrypted workload and client I/O.

### Encrypted geo checkpoints

Run `FED-09` with three active authority voters on the `geo-4x4` WAN and
two separate, disposable KVM lab states. Prepare each Ceph cluster with
`lab/storage.py`. Use `farm-1-node-05` as the source client and
`farm-1-node-07` as the target client in their respective states. Both
clients need Ceph tools, `cryptsetup-bin`, and `e2fsprogs`. The witness
guests `farm-2-node-01`, `farm-3-node-01`, and `farm-4-node-01` need the
region etcd binaries. Build the Ocean binaries before running the probe.

```sh
OCEAN_E2E_PROFILE=geo-checkpoint OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  OCEAN_E2E_GEO_SOURCE_STORAGE="$SOURCE_STORAGE_STATE" \
  OCEAN_E2E_GEO_TARGET_STORAGE="$TARGET_STORAGE_STATE" \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The probe uses an SSH TCP relay for access from the isolated storage labs
to the mTLS authority. It flushes a random ext4 record, verifies that an
unapproved target and altered ciphertext are rejected, and stages the
native RBD snapshot with the tenant key withheld. A read-only ext4 mount
using the tenant key must recover the record. The witness must still
report the original writer epoch. The JSON evidence records the Ceph
cluster IDs and ciphertext digest. The TSV records size and capture,
transfer, and staging times. The separate `PROFILE-05` scenario covers
writer failover and client I/O.

### Interlocked geo writer recovery

Run `FED-10` with the two storage states and the witness setup for
`FED-09`. Supply the source state profile for the final reboot, with
`lab/profiles/smb-ha.yaml` as the default. Keep `farm-1-node-06` reachable
as the source HTTP client and `farm-1-node-08` reachable in the target
state as the recovery HTTP client. The probe abruptly powers off the
source writer and temporarily degrades source Ceph. Use test-only states.

```sh
OCEAN_E2E_PROFILE=geo-writer-recovery OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  OCEAN_E2E_GEO_SOURCE_STORAGE="$SOURCE_STORAGE_STATE" \
  OCEAN_E2E_GEO_TARGET_STORAGE="$TARGET_STORAGE_STATE" \
  OCEAN_E2E_GEO_SOURCE_PROFILE=lab/profiles/smb-ha.yaml \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The probe verifies a live writable origin, rejects early activation and
unfenced or unauthorized transfer, then powers off the origin with a
persistent interlock. A restart attempt must fail while the guest is
held. The target commits the native checkpoint and serves the previous
record within 30 seconds of initiating the interlock, with a checkpoint
age of at most 90 seconds at the power-off observation. An acknowledged
replacement write must survive unmount and reactivation. Testing includes
the immutable snapshot, rejection of another host's certificate, and a
second authority replica. The separate
`PROFILE-05` case applies geo ingress, WAN partition and entire-site loss.

### Geo site recovery

Run `PROFILE-05` on the disposable `geo-recovery-4x4` topology with
four regional quorums, the paired WireGuard mesh, and independent Ceph
clusters in farms 1 and 2. The probe transfers the ciphertext over the
workload mesh and stages it without the tenant key. A client in farm 4
verifies the original writer over the mesh before fault injection.

```sh
OCEAN_E2E_PROFILE=geo-site-recovery OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  go test -tags=e2e -count=1 -v -timeout=18m ./tests/e2e -run '^TestAcceptance$'
```

The probe opens a WAN partition on both farm 1 gateway uplinks and
verifies that all four regional quorums still serve local management.
The original writer must still serve its local client and the isolated
replacement must be denied activation.
It then interlocks the original writer and powers off the rest of farm
1, including all three regional voters and its entire Ceph cluster. The
independent writer quorum in farms 2, 3, and 4 commits the replacement.
Recovery requires the original record within 30 seconds of initiating
the interlock, a checkpoint no more than 90 seconds old, and a new
client write that survives remounting.

Four external HTTPS probes run throughout both fault phases. One client
per surviving edge refreshes authoritative DNS, and one retains the
previously resolved address. Each logical request, including retries,
has a four-second budget. The probe checks the withdrawn origin routes,
the remaining management quorums, and identical durable pairing records
after restoring the lab. [Lab preparation](../../lab/README.md#integrated-geo-site-recovery)

### Geo autoscaling

Run `PROFILE-06` on the paired `geo-4x4` KVM topology with the home ARM and
identity service prepared as for `FED-07`. Supply the Debian agent package.
The probe enrolls three workers in each target farm and prepares a separate
telemetry quorum there. Run the probe in a disposable lab.

```sh
OCEAN_E2E_PROFILE=geo-autoscale OCEAN_E2E_GEO_STATE="$OCEAN_LAB_STATE" \
  OCEAN_E2E_PACKAGE="$OCEAN_AGENT_DEB" \
  go test -tags=e2e -count=1 -v ./tests/e2e -run '^TestAcceptance$'
```

The probe configures two ready replicas and four standby slots using stock
`az rest`. Customer guests send HTTP requests to the baseline replicas to
drive CPU load. The API must show four ready replicas and two untouched
reserve slots at peak. The probe removes demand, stops one target's telemetry
quorum and checks that placement holds until metrics return. It then drops
both home-to-target authority paths under load, repeats the same ARM PUT
and verifies that no placement changes while partitioned. It measures scale
out and scale in, checks allocation identity and quota throughout, and
records the observations in `evidence/geo-autoscale.json`.

### Other profile probes

Set `OCEAN_E2E_IPSEC_LAB_STATE` to the prepared guest state from the
[IPsec lab guide](../../lab/README.md#routed-ipsec-gateway-probe) to run
`IPSEC-01`. The artifact includes the strongSwan package versions and the
measured time to working IKE and CHILD SAs. The Azure CLI VPN lifecycle
has its own acceptance case, `PROFILE-01`.

Run `IPSEC-02` through the `ipsec-control` profile with the disposable
etcd endpoint and mTLS client files described in the
[regional IPsec lab guide](../../lab/README.md#regional-ipsec-reservations).
Its acknowledged states come from authenticated worker fixtures.

The `ipsec-profile` runner exercises `PROFILE-01` with signed CLI login,
the regional API, an enrolled Debian package, and an independently
configured native customer peer. It records command results, connection
and expiry measurements, rejected paths, and cleanup. Follow the
[IPsec profile lab setup](../../lab/README.md#ipsec-profile-acceptance-run).

The `functions-zip-foundation` runner exercises `ZIP-01` through `ZIP-03`.
It records the native runtime digest, an empty slot's HTTP 404 response,
keyed invocation of two independent packages, scoped retrieval, staging
cleanup, and regional rollback following a reported activation failure.
The regional swap probe uses authenticated worker fixtures to check that
both acknowledgments are required and endpoint bindings and sticky settings
are preserved.
[Prebuilt Functions ZIP lab](../../lab/README.md#prebuilt-functions-zip-verification)

Run `PROFILE-02` through `functions-zip-slots` against a prepared regional
lab. It records both SCM operation outcomes, measured activation and swap
times, and the responses from an independent private workload client. The CLI
command matrix includes named slot operations and the supported ARM requests
for staging function discovery and keys.
[Regional ZIP and slot acceptance](../../lab/README.md#regional-zip-and-slot-acceptance)

Run `COST-01` through `cost-management-foundation` with
`OCEAN_E2E_ETCD_ENDPOINTS` and `OCEAN_E2E_ETCD_PKI` pointing to a
disposable store. Run `PROFILE-03` through `cost-management` against the
prepared regional lab. The latter records the pinned CLI version, measured
source quantities, rate schedule, typed cost results and isolation outcomes.
[Cost Management lab guide](../../lab/README.md#cost-management)

### Development platform load

Run `PROD-02` with `development-load` on the disposable `storage-ha`
deployment. The versioned [development profile](testdata/development-profile.json)
sets the pass limits before execution. The prepared topology has a
three-voter management quorum, an independent telemetry quorum, two
Keycloak replicas with replicated PostgreSQL, two ingress roles, two
enrolled compute and storage workers, three Ceph replicas, and external
observer networks. [Lab preparation](../../lab/README.md#development-platform-load)

```sh
OCEAN_E2E_PROFILE=development-load OCEAN_E2E_STATE="$OCEAN_LAB_STATE" \
  go test -tags=e2e -count=1 -v -timeout=15m ./tests/e2e -run '^TestAcceptance$'
```

Azure CLI 2.93.0 creates three distinct ACI groups and a native Node.js
Function in overlapping time windows using pre-staged images. One external client sends HTTP to
a public ACI endpoint and another sends keyed HTTPS to the Function
through the Application Gateway. Each issues four requests per second
for 45 seconds. The pass bounds are 3.7 successful requests per second,
zero errors, at most 1,000 ms p95 and at most 4,000 ms per request, including
dispatch delay. The probe verifies both response payloads. An unkeyed
Function invocation must be denied.

During the shared load window, the CLI creates a fourth ACI group,
reaches the 1,000 millicore subscription ceiling, rejects the next
creation with `QuotaExceeded`, and denies foreign reads of both workload
types. Each provision must finish in at most 120 seconds. The CLI read
p95 includes client startup and may take at most 5,000 ms per workload.
Scoped Azure Monitor CPU and memory samples and the successful Function
request counts must be available within 60 seconds of the end of the
combined load. The probe deletes the fixtures and checks released ACI
quota. The report and TSV record the measured results and pass limits.

### Development platform resilience

Run `PROD-01` with the same regional infrastructure and pinned clients.
Use the `storage-ha` profile with two vCPUs available on each enrolled
storage worker. This permits a 250-millicore replacement writer alongside
the three ACI instances and the 750-millicore Function on the survivor.
Use a new or prepared lab with the previous agent release on the two
gateway guests. Prepare the Node.js Function fixture from this checkout,
provide a newer agent package and the pinned etcd archive, and supply the
completed `PROD-03` report directory from the rack development profile.

```sh
OCEAN_E2E_PROFILE=development-resilience OCEAN_E2E_STATE="$OCEAN_LAB_STATE" \
  OCEAN_E2E_ETCD_ARCHIVE="$OCEAN_ETCD_ARCHIVE" OCEAN_E2E_PACKAGE="$NEXT_AGENT_DEB" \
  OCEAN_E2E_RACK_QUALIFICATION="$RACK_REPORT_DIRECTORY" \
  go test -tags=e2e -count=1 -v -timeout=35m ./tests/e2e -run '^TestAcceptance$'
```

The external clients offer four requests per second each to the ACI
and Functions workloads throughout the fault campaign. Every phase
records attempted and successful requests, p95 and maximum latency, and
the longest consecutive unavailable window at that rate. Successful
responses must meet a one-second p95. The HTTP client allows four
seconds per request starting at its scheduled dispatch time. Responses
that miss that deadline are failed attempts. The
[development profile](testdata/development-profile.json) defines the
separate interruption and recovery limits. Management, identity,
gateway, external path, restore, and maintenance workloads allow a
maximum 12-second unavailable window. Deliberate quorum and single
writer failure phases have separate bounds for the dependent workloads.

The external Function calls an independent source observer through the
reserved NAT IPv4. The probe cuts one uplink, one authoritative DNS
responder, and then power to the active gateway guest in separate
faults. It checks the source address, fresh DNS, and the cached
endpoint. Additional phases verify Azure CLI management while losing a
voter, fresh Keycloak sign-ins and the PostgreSQL watchdog, independent
management and Ceph quorum behavior, and recovery of acknowledged data
after an out-of-band writer fence. The restore phase applies a metadata
snapshot and encrypted volume checkpoint in the dedicated recovery
guest with deliberate wrong-key and foreign-tenant checks.

Before injecting an identity fault, allow up to 45 seconds to establish
the fresh stock CLI user and service principal baseline, including the
subscription and location reads. The identity fault recovery clocks start
when their respective fault is injected.

After management quorum returns, the CLI checks that the rejected
mutation left no resource. It retries the identical resource request
for up to 20 seconds when ARM reports temporary capacity or service
unavailability. The probe requires the canary to run and release its
reservation after deletion within the management quorum phase bounds.

The rolling phase upgrades the Debian agent on each gateway in turn.
If the gateway hosts the PostgreSQL primary, Patroni hands the role to
its synchronous standby. Keycloak and the local database then stop while
etcd and the network are available. The probe verifies the new boot ID,
enrollment health, surviving management,
workload and fixed-egress paths, and a healthy quorum before continuing.
The report also records the `PROD-03` first boot and disk reboot timings
and verifies the rejected unidentified host.

### Rack inventory and DNS

Install BIND 9 and `bind9-dnsutils`, then run the `rack-inventory` profile
with `OCEAN_E2E_ETCD_ENDPOINTS` and `OCEAN_E2E_ETCD_PKI` pointing to a
disposable store. Set `OCEAN_E2E_RACK_BIND_BINARY` if `named` is outside
the command path.

```sh
OCEAN_E2E_PROFILE=rack-inventory go test -tags=e2e -count=1 ./tests/e2e -run '^TestAcceptance$'
```

The probe starts an isolated authoritative primary on an unprivileged local
port. It records the address owners, etcd revisions and reconciliation time
and checks A records with an independent DNS client. The Redfish and Ironic
endpoints are TLS fixtures.

Run `RACK-02` with the same DNS and etcd prerequisites, KVM on an x86-64
host, ssh, genisoimage, a Debian 13 generic cloud QCOW2 image and the built
agent package.

```sh
OCEAN_E2E_RACK_IMAGE="$DEBIAN_IMAGE" OCEAN_E2E_RACK_PACKAGE="$AGENT_DEB" \
  OCEAN_E2E_PROFILE=rack-install go test -tags=e2e -count=1 ./tests/e2e -run '^TestAcceptance$'
```

The `rack-install` profile runs both probes and combines their evidence for
`PROD-03`. The lab captures the ConfigDrive from the approved Ironic request
and uses it to seed the actual Debian guest. The probe records the early
enrollment denial, runtime readiness, image and package digests, first
boot duration, and readiness and certificate recovery after a disk reboot.

Use `rack-site` to observe the same scenario with physical test servers and
an existing region running its real Redfish and Ironic provisioning flow.
Set `OCEAN_E2E_RACK_SITE` to a private JSON file containing `regionConfig`,
`approvedHost`, `rejectedHost`, `sshUser`, `sshKey` and `knownHosts`. Use
absolute file paths. Prepare both IDs in the signed test inventory and give
the rejected entry a different serial or UUID from its BMC. Start observing
before the new server enrolls. The probe checks the BMC, Ironic allocation,
DNS and host placement, then requests a normal reboot over authenticated
SSH. Supply pinned test host keys or a trusted site SSH host CA. The
development acceptance command remains `rack-install`.

### Workplace profile probes

Use the `workplace` profile with a prepared regional KVM lab and its
native Keycloak and pinned Azure CLI installation. Prepare the separate
`lab/profiles/workplace.yaml` topology with `lab/prepare_workplace.py`.
The regional workload quota is established when the disposable region
is first prepared so it can schedule the directory and desktop roles.
The two compute workers are approved with nested KVM and the lab uses
three separate Ceph guests. The management quorum and SQL-backed identity
replicas keep their development failure boundaries.

```sh
make build
bin/ocean-lab up -state "$LAB_STATE" -profile lab/profiles/workplace.yaml -image "$DEBIAN_IMAGE"
nice -n 10 podman build -t localhost/ocean-directory:workplace packaging/samba
python3 -B lab/prepare_workplace.py --state "$LAB_STATE" \
  --etcd "$ETCD_ARCHIVE" --keycloak "$KEYCLOAK_ARCHIVE" --azure-cli "$AZURE_CLI_DEB" \
  --package "$OCEAN_AGENT_DEB" --samba-image localhost/ocean-directory:workplace
python3 -B lab/prepare_workplace_windows_core.py --state "$LAB_STATE" --iso "$SERVER_CORE_EVALUATION_ISO"
python3 -B lab/prepare_workplace_debian_desktop.py --destination "$LAB_STATE/desktop-image" --image "$DEBIAN_IMAGE"
```

Use a fresh private lab state for the complete timed qualification.
Create the official Windows evaluation media fixture within that state.
The source guest powers off after its native installation marker.
Directory replay timings are labeled separately when a prepared
development region is used for diagnostics.

`WORKPLACE-64`
creates two tenant registrations and replays both requests. It signs in
with fresh CLI caches, creates the same resource group name in both
subscriptions, and verifies the tenant-local properties and foreign
read denials. Bootstrap must complete within 120 seconds. The phase
deletes both test groups and produces credential-free result evidence.
The same two tenant identities are used for the remaining cases.
Use disposable region state because onboarding creates live test tenants.

`WORKPLACE-65` creates the working tenant's private subnet and requests
its immutable Samba directory through ARM. Replay must return the same
directory identity. Both native controller addresses must be ready
within 180 seconds. Through the same tenant session, stock Azure CLI
creates two workforce identities, grants each a separate group, and
reads both native Samba group SIDs and membership lists. The probe
retains the private fixture in the isolated operator guest for the
workplace client scenarios.

`WORKPLACE-66` uses that directory and applies a scoped machine join
authorization with stock Azure CLI. The separate Debian client joins with
adcli, closes the authorization through ARM, and reboots. The client
must keep machine trust and obtain fresh Kerberos tickets for both
directory users. SSSD must report only each user's assigned workplace
group. The pass limit for authorization, join, reboot, and role evidence
is 180 seconds.

`WORKPLACE-67` registers the Windows Server 2025 Core evaluation image
and checks that the native Windows identity agrees with the regional VM,
NIC, and disk. ARM provisioning and readback have a 900-second limit.
The native probe must respond within 480 seconds after ARM readiness.
From the private Debian client, the encrypted SMB fixture submits a
scoped machine join and verifies a new Windows boot and a live machine
secure channel after that boot. The join, reboot, and authorization
closure have a combined 240-second limit. After reboot, Windows must
return the two expected native workforce security group grants. The VM
catalog step pins and stages both base images on the enrolled KVM
workers. The report uses the regional creation operation to preserve
the original VM startup timings across CLI replays. Keep the media and
fixture credentials in the private lab state.

`WORKPLACE-68` provisions separate Debian desktop VMs with two group
assignments and verifies the ARM views, replay, and foreign read
denials. From the private observer, pinned SSH compares the actual DMI
UUID and records distinct boot and machine identifiers. Both desktops
join the same managed domain with scoped authorizations and check their
secure channel and independently authenticated workforce roles. Set the
per-VM boot limit to 480 seconds and the per-guest native join limit to
180 seconds.

`WORKPLACE-69` publishes two exact HTTPS callbacks with separate native
Samba group policies and confirms the API replays and tenant denials.
Both Keycloak replicas share the private directory trust and HTTP
Kerberos service identity. Chromium signs into the Staff Portal and
Finance Ledger in one Finance MFA session. Support can enter the
Staff Portal and is denied at the Finance Ledger. The callback client
checks OAuth state, PKCE, and the signed token and ties its subject to
the Samba object. Firefox starts with a new employee Kerberos cache,
acquires the AES service ticket for the HTTPS issuer and completes the
same signed callback within 45 seconds. Publication must complete
within 150 seconds and each MFA browser flow within 55 seconds.

`WORKPLACE-70` joins the private Samba member with a scoped machine
authorization. The file worker enrolls its named computer with adcli,
applies the temporary machine credential with Samba's offline join API,
and verifies the live secure channel before closing the authorization.
The worker publishes two encrypted RBD shares with one existing staff
group each. The Debian observer obtains fresh Kerberos tickets and
probes the actual SMB3 data path. Each share has a 120-second
publication budget. Each personal readback and crossed denial has a
30-second budget. The evidence retains the random checkpoint identity
and checksum.

`WORKPLACE-71` connects from the joined Debian observer using the native
FreeRDP client and a pinned XRDP certificate. Each desktop presents
its own regional admission credential. After a permitted domain login,
the interactive session writes and reads a checkpoint on its assigned
personal file share using its active Kerberos cache. The combined
login and native SMB budget is 18 seconds per allowed session. Crossed
accounts prove successful directory authentication followed by a
denied desktop authorization.

`WORKPLACE-72` holds an existing Finance web session, live native
desktop and kernel SMB file descriptor. It changes the established
group membership through the existing admin CLI cache, measures the
first denial of a code to that cookie, the native RDP closure, and
both the retained SMB descriptor and cached-ticket denial. It restores
the first change and verifies the live web and file grants before
repeating with account disable. Timers start at
the CLI write and include its dispatch. The budgets are 20 seconds for
new web codes, 35 seconds for session closure, and 25 seconds for the
SMB observations. An explicit Graph throttling response can retry the
same stock CLI command within those bounds. The probe confirms repeated
policy requests and restores both directory settings.

`WORKPLACE-73` independently interrupts the replica directory
controller, the active regional OAuth ingress, the native Samba file
listener, and an eligible VM worker. A Support OIDC session and client
SMB reads run throughout. The recovery bound is 25 seconds for directory
sign-in, 20 seconds for the gateway, 40 seconds for the file service,
and 180 seconds for the fenced VM and file reconnection. After the first
three faults, the CLI releases the completed Server Core fixture and
its disk to reserve survivor capacity for both active desktops on the
three-vCPU workers. After the compute partition, the original disk
placement must remain until an
out-of-band QEMU power-off proves the fence. Sign each affected writer,
reject a forged signature, and verify the replacement placement and
acknowledged guest data before admitting RDP again.

`WORKPLACE-74` deletes the desktop assignments, VMs, disks, NICs,
image registrations and personal share resources through the pinned
CLI. The combined terminal absence budget is 150 seconds. Inspect the
multiple workers for released VM mappings and share mounts and clear
the temporary browser sessions. Keep the disposable directory and
identity evidence until the lab has been archived.

The run collects the English Markdown report and the case TSV with
commands, evidence and verdicts. The cleanup step includes a separate
Markdown and TSV export of the native timings and predeclared bounds,
plus a TSV of observed native package and server versions.

```sh
OCEAN_E2E_PROFILE=workplace OCEAN_E2E_STATE="$LAB_STATE" \
  go test -tags=e2e -count=1 -timeout=90m -v ./tests/e2e -run '^TestAcceptance$'
```

Select `WORKPLACE-06` explicitly and set `OCEAN_E2E_DIRECTORY_ETCD` to a
disposable endpoint to verify regional replica and writer fencing,
acknowledgement, and replacement scheduling. This case uses signed fixture
power evidence. The physical-host run observes the actual power state
through the site fencing authority.

Select `WORKPLACE-07` explicitly with `OCEAN_E2E_SAMBA_IMAGE` set to
exercise encrypted backup recovery. The isolated probe deletes both original
controller volumes, brings up a fresh controller, verifies the original domain
and policy, and checks an existing Samba member's machine credentials.

Select `WORKPLACE-08` explicitly with `OCEAN_E2E_SAMBA_IMAGE` and
`OCEAN_E2E_ADCLI_IMAGE` set to exercise a scoped Debian join. The isolated
client verifies access to the named computer, denied joins for other
computers, a fresh machine keytab, and authorization closure and expiry.

Select `WORKPLACE-09` explicitly with the same images, stock Azure CLI
2.93.0, and an isolated `OCEAN_E2E_DIRECTORY_ETCD` endpoint. The test wires
the regional ARM and enrollment handlers to a real etcd store. The certified
node agent runs the staged job on a single Samba lab controller and Debian
compares the actual join result with the CLI's authorization states.

Select `WORKPLACE-10` with the same prerequisites to test the managed Graph
user profile. Azure CLI authenticates against the isolated OAuth issuer and
uses the Graph endpoint. The mTLS worker applies user operations to the Samba
workforce OU. The Debian fixture requests a fresh Kerberos ticket before and
after the user is disabled.

Select `WORKPLACE-11` with the same prerequisites to exercise managed
security groups. The pinned CLI creates and finds the native group, adds and
removes a workforce user, and verifies the actual membership. A Debian SMB
client opens a fresh Kerberos session at each step and checks its access
to a share restricted to the AD group.

Select `WORKPLACE-12` with `OCEAN_E2E_SAMBA_IMAGE` set to verify actual
Samba writer promotion on one host. The probe stops the first controller,
promotes the second, tests Kerberos, existing member trust and writable
policy, then joins a fresh read-only replica in the retired slot and verifies
the updated policy and ACL.

Select `WORKPLACE-13` with the same controller image and OpenSSL to reconstruct
a pair from its independently encrypted backup in rootless Podman. The
writer is restored on a new volume with a rotated bootstrap credential.
The standby rejoins, serves the original member alone, and supplies the
original policy and ACL. `WORKPLACE-05` covers the stock CLI recovery calls
and `WORKPLACE-06` verifies regional two-host placement, fencing and recovery
state against disposable etcd with signed fixture evidence.

Select `WORKPLACE-14` for the regional Windows recovery test. Azure CLI
submits a signed fixture fence to the real ARM handler. Two Debian KVM guests
enroll with the regional authority and their regular node agents complete the
restore from the independent archive over their authenticated assignments.
The probe powers off the recovered writer after both existing Windows guests
report machine trust and policy access. It requires fresh client records
from the surviving controller before recording success. The preparation and
interactive Windows steps are in the [lab guide](../../lab/README.md).

Select `WORKPLACE-15` with the same recovery inputs and the Server Core
member. Stock Azure CLI drives user and group changes through the regional
Graph endpoint using the `WORKPLACE-10` and `WORKPLACE-11` command profiles.
This case also creates a group without a description. Fresh Windows logon
sessions verify the native account and group SIDs, a CIFS ticket and the
contents of a group-restricted file.
Membership revocation denies the file, rotation rejects the old password,
and account disable prevents a new logon. The [Windows Graph lab
guide](../../lab/README.md#regional-graph-changes-on-windows) describes the
guest probe and evidence.

Select `WORKPLACE-16` to provision a fresh domain using the regional ARM
and enrollment handlers. Two Debian KVM hosts start the installed agents,
and the packaged network service attaches the private addresses and
enforces the subnet policy. The pinned CLI checks admission, replay and
availability. A third guest verifies real DNS, Kerberos and SMB service
with either virtual host stopped. The [lab guide](../../lab/README.md#fresh-directory-with-packaged-agents)
describes the package and image inputs.

Record the environment for each run. Use independent virtual failure domains on the development platform for cases involving node, network, storage or farm loss.

Select `WORKPLACE-25` for the native SMB member check. The joined Debian
guest requests personal CIFS tickets and exercises the read-write, read-only,
and denied grants with encryption required by the client. The isolated
foreign guest checks TCP reachability. The verifier checks native user
identities in the audit journal and measures the delay from group removal
to denial with a newly issued TGT from the writable controller. Prepare the
fixture with the [SMB member lab guide](../../lab/README.md#kerberos-smb-member).

Select `WORKPLACE-26` for concurrent writes and byte-range locks over
two fresh encrypted SMB connections. The member serves a LUKS2 volume
mapped from Ceph RBD. The case requires a shared eight-MiB project quota,
checks acknowledged writes across both connections and records the client
error on a write over budget. One connection holds a lock while the other
attempts to acquire the same byte before and after release.

Select `WORKPLACE-27` for the managed SMB lifecycle. The stock CLI uses
the regional handler with isolated ARM fixture principals. The Debian
member enrolls over mTLS, receives a sealed-volume assignment, and confirms
the operation after publication. Native Kerberos sessions verify the
published access and retain an acknowledged file after an ACL update.
The withdrawal check confirms that the resource, SMB listener, filesystem
mount and RBD image have been removed.

Select `WORKPLACE-28` to correlate a fresh Windows Server Core write with
a Debian read using the same Kerberos principal. Windows also verifies
reader-only and denied grants. The runner checks the supplied nonce
against the live share and the Samba audit back to each client address.

## Workload fixtures

Resolve public images as `repository@digest` using [images.lock.yaml](testdata/images.lock.yaml). The stored tags identify the upstream sources for refreshing the lock. Record the digests of the built artifacts and the platform used by the test run.

| Fixture | Test behavior |
| --- | --- |
| BusyBox musl | Run short jobs with controlled exit codes and verify logs and restart policy. |
| nginx Alpine slim | Serve HTTP through the public ingress and supply a stateless fixture for availability probes. |
| curl | Probe DNS, TLS, VPN, firewall rules, and fixed source IP from the relevant network. |
| Valkey Alpine | Run a private TCP service and verify an authorized client can write and read a known value. |
| ACI Hello World | Exercise the public-image smoke path through `az container create`. |
| `stateful-http` | Write and read a checksum on a mounted share. Emit controlled responses and errors for load, autoscaling, and telemetry tests. |
| Functions v4 with Java 21 | Run the reference keyed HTTP trigger and the VNet and fixed-egress tests. |
| Functions v4 with .NET 10 isolated | Exercise both versions of a small HTTP Function and verify image updates and app settings. |
| Functions v4 with Node.js 22 | Emit controlled successful and failing requests for Insights queries. |
| Functions v4 with a Go custom handler | Exercise the custom handler startup and HTTP request path. |

Build each Function fixture on its locked public runtime base. Generate Function Keys at run time and deploy fixtures with those keys. Run Functions runtime cases sequentially in the small profile. Reserve capacity for simultaneous replicas in availability tests.

## Network template fixture

Use Bicep CLI 0.49.2 with Azure CLI 2.93.0 for the network template run. The fixture declares a VNet, an independently managed subnet, a regional Standard static IPv4 address, and a Standard NAT gateway. `namePrefix` gives each run its own resource IDs. The subnet declares the gateway reference and disables implicit outbound access. Record the compiler version and compiled template with the deployment evidence. [Network Bicep fixture](testdata/bicep/network.bicep) · [Bicep CLI release](https://github.com/Azure/bicep/releases/tag/v0.49.2)

## Observability profile

Check CPU and memory against a controlled BusyBox load and independent cgroup
readings, with tolerances of 100 millicores and 4 MiB. Compare the Node.js
Function's Insights records against the trusted external HTTPS probe. Require
matching status codes, request and error counts, dependency outcomes and
exception types. Use a 10 ms tolerance for application duration and
percentiles and a 60-second limit for the first complete CLI result. The fixtures verify that a foreign token cannot query either
resource's telemetry.

For the telemetry outage profile, use a 4 KiB persistent buffer on each test
worker and stop all members of the independent telemetry store. Provision a
private canary and complete real writer fencing and volume recovery before
restoring the store. The recovery limit is 45 seconds and the profile allows at
most 160 evicted observations on the monitored worker. Capture worker buffer
sizes, tenant-visible gaps and measurements both before and after recovery.

## Local availability and scaling profile

Reserve four slots on separate worker hosts for the local replica fixture.
Use two initial live replicas, a maximum of three and one accounted spare.
An HTTPS Application Gateway publishes the reserved backend pool. Verify the
fixed policy with varying HTTP demand, actual KVM host power-off, replacement
on a different reserved host and fresh CLI authentication during the fault.
The external client retries requests at most four times within eight seconds.
Capture duration, individual attempts and the response's replica identity for
both DNS lookups and a previously resolved address.

Exercise local CPU scaling with a 12-second observation window, a 14-second
cooldown and bounds of two and three live replicas. Increase above 45 percent
CPU utilization and decrease below 15 percent. Require each adjustment to
reach its observed replica count within 65 seconds. Confirm that the serving
set keeps the local minimum after scaling in.

## Management availability

Probe the authorized group through the regional DNS name and verified TLS
listener throughout the gateway, API replica and consensus leader faults.
Allow up to 12 seconds per logical HTTPS read, with two-second transport
timeouts and retries. Require the existing Azure CLI cloud profile to read
and mutate state within 60 seconds of each fault. Verify the original
workload and a new write after the election, then check the former leader
has replayed the write. Ensure the signed tenant token leaves time for the
CLI's five-minute refresh window and the faults under test.

## Execution and evidence

1. Record the source revision, platform and CLI versions, API versions, selected cases, image digests, topology, resource budgets, and pass limits before running the suite. Give the run its own Azure CLI configuration directory and its own test resources.
2. Run the selected provisioning, identity, network, workload, and operations cases. Verify the observed behavior in addition to CLI responses and resource status.
3. For continuity cases, probe through the intended endpoint before, during, and after the fault. Exercise fresh and cached DNS answers where required. Record logical request results, per-attempt failures, connection resets, and latency. Capture replication and fencing evidence for single-writer recovery.
4. Collect the evidence and clean up resources owned by the run. Write a Markdown summary and a TSV with `case_id`, `status`, `duration_ms`, `evidence`, and `detail` columns. Keep relevant sanitized CLI and probe output, logs, and measurements in `evidence/`.

Submit three concurrent creates for the same container group and three for
the same Function App through the pinned CLI. Compare the returned IDs,
the ready workload state, the operation record and the reservation charge.
Run the discarded-response and controller-restart checks against the
separate ARM deletion operation.

Report each selected case as `PASS`, `FAIL`, `BLOCKED`, or `SKIP`. Phase-one acceptance requires a `PASS` for every `required` case in the matrix and the applicable cases of each enabled profile. Store run evidence with the recorded development environment, limits and results.

## Run the local suite

Build the agent package and prepare the lab roles with the instructions in
[the lab guide](../../lab/README.md). Run acceptance on the Debian host that
owns the KVM guests. The harness uses the operator guest's isolated Azure CLI
installation and the customer or fault-profile clients for network probes.
It rebuilds the local Go binaries before starting the selected probes.

```sh
OCEAN_E2E_PROFILE=storage-ha \
OCEAN_E2E_STATE="$LAB_STATE" \
OCEAN_E2E_CASES=CONTRACT-01,CONTRACT-02,OBS-01,OBS-03 \
go test -mod=readonly -tags=e2e -count=1 -timeout 30m -json ./tests/e2e/...
```

Use `phase-one` to select every required row. Supply the prepared regional
state in `OCEAN_E2E_STATE`, the three-node enrollment lab in
`OCEAN_E2E_SMALL_STATE` and the prepared three-voter scale base in
`OCEAN_E2E_SCALE_STATE`. Set `OCEAN_E2E_PACKAGE` to the built Debian package
and `OCEAN_E2E_ETCD_ARCHIVE` to the pinned etcd release archive used for clean
recovery. Allow enough test time for all selected probes. The regional,
small and scale profiles can also run individually. The phase-one runner
sequences the selected lab states and restores the guests that were running
when it started. The regional guests start in groups of three so each launch
checks the available host memory. After a cold start, allow up to five minutes
for the lab's readiness endpoints. Keep unrelated guests within the host budget.

Start with a fresh small enrollment state with a valid preapproved join.
The runner exercises this short-lived credential first, and host
qualification revokes its fixture certificate. Prepare the scale base with
`python3 -B lab/prepare_scale16.py --help` and the same locally pinned
Debian, etcd, Keycloak and Azure CLI inputs as the regional lab. The scale
probe boots and enrolls the remaining thirteen guests when it runs.
The scale profile serves a keyed Java Function over HTTPS and releases its
capacity after deletion. The regional workload probe exercises image
updates, lifecycle operations, and fixed egress failover.

The default artifact directory is `artifacts/e2e/<run-id>/`. Set
`OCEAN_E2E_RUN_ID` for a named run or `OCEAN_E2E_ARTIFACTS` for a different
output root. Each CLI or fault test records its command and output. A case
passes after all of its mapped probes succeed and produce their declared
fresh evidence. Missing prerequisites and unmapped profiles produce
`BLOCKED` rows. Selected failures or blocked cases make the Go test fail
and still produce `report.md` and `results.tsv`.
