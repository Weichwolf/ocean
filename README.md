# ocean

ocean is a self-hosted, federated cloud platform for Debian and an open
alternative to Azure. It runs containers, HTTP Functions, and virtual machines,
and gives organizations their own directory, single sign-on, desktops, and
file shares. Tenants manage supported resources with the standard Azure CLI.

## What ocean can do

| Area | Capabilities |
| --- | --- |
| **Compute and Functions** | Run Linux containers from public OCI registries with rootless Podman. Deploy Linux HTTP Functions from OCI images or prebuilt Node.js ZIP packages with a staging slot. Provision private Debian and Windows Server 2025 Core VMs on KVM. |
| **Identity and workplace** | Onboard isolated tenants and subscriptions, manage users, groups and service principals, and assign scoped RBAC roles. Join Windows and Debian clients to a redundant Samba AD domain per tenant. Use Keycloak web SSO with Kerberos and MFA, managed RDP desktops, and personal SMB shares with the same domain identity. |
| **Networking** | Isolate workloads in IPv4 virtual networks with subnets and firewall rules. Publish services over public TCP or HTTPS, assign static IPs and fixed NAT egress, and connect customer networks over redundant WireGuard or the supported site-to-site IPsec profile. |
| **Storage and data controls** | Mount replicated, encrypted Ceph-backed storage through the supported Azure Files workflow. Restore backups and recover supported single-writer volumes after verified fencing. Hosted-workplace controls cover scoped audit, tenant export, and offboarding. |
| **Operations and resilience** | Inspect health, logs, metered usage, quotas, and selected Azure Monitor, Application Insights, and Cost Management data. Redundant gateways serve a regional management address in front of replicated APIs and an etcd quorum. Supported workloads offer single-instance, local or geo redundancy profiles, fixed replica counts, and local or geo autoscaling. |
| **Federation and provisioning** | Pre-authorized Debian farms discover and pair over redundant WireGuard paths. Supported geo profiles place workloads across farms and recover encrypted checkpoints after fencing. Debian hosts enroll with per-host mTLS through automated first boot or the Redfish and Ironic rack provisioning workflow. |

## Azure CLI compatibility

The [command matrix](tests/e2e/testdata/arm-contract.tsv) defines the workflows,
flags and API versions tested with **unmodified Azure CLI 2.93.0**. It covers
selected ARM, directory and monitoring commands, plus ocean-specific operations
through `az rest`.

For a public container demo, start with a configured region and its trusted CA.
Set `OCEAN_ARM_ENDPOINT`, `OCEAN_TENANT_ID`, `OCEAN_SUBSCRIPTION_ID`, and
`OCEAN_LOCATION` to your region and tenant values.

```sh
export AZURE_CONFIG_DIR="$(mktemp -d)" AZURE_CORE_INSTANCE_DISCOVERY=false
az cloud register --name ocean --endpoint-resource-manager "$OCEAN_ARM_ENDPOINT" -o none
az cloud set --name ocean -o none
az login --tenant "$OCEAN_TENANT_ID" --use-device-code -o none
az account set --subscription "$OCEAN_SUBSCRIPTION_ID"
az group create --name demo-ocean --location "$OCEAN_LOCATION" --tags ocean-fixture=readme -o json

IMAGE=docker.io/library/nginx@sha256:836c5af5a07dbff704e8ba7971d20dd55bc96d5748a03129f02bd4ce25836e0d
az container create --resource-group demo-ocean --name sample-web --location "$OCEAN_LOCATION" \
  --image "$IMAGE" --ip-address Public --ports 80 --protocol TCP --os-type Linux \
  --cpu 0.25 --memory 0.0625 --restart-policy Always -o json
az container show --resource-group demo-ocean --name sample-web -o json
```

Open the returned `ipAddress.ip` over HTTP. The region needs an available
public endpoint. See the [lab guide](lab/README.md) for setup and other workflows.

## Development and acceptance

The development acceptance uses Debian KVM labs, including an 11-case
workplace profile, four-farm federation with three and four nodes per farm,
and a simulated rack workflow. The suite checks live client and workload
behavior and records recovery and performance under declared test conditions.

Run `make build` and `make check` locally. See the
[architecture](ARCHITECTURE.md), [acceptance matrix](acceptance.tsv), and
[E2E protocol](tests/e2e/protocol.md) for topology, profile limits, and test commands.

The node agent is licensed under [Apache-2.0](LICENSE). See the
[Debian release guide](debian/README.source) for package build and acceptance.
