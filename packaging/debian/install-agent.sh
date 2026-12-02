#!/bin/sh
set -eu

agent=$1
network_agent=$2
relay=$3
staging=$4
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

install -D -m 0755 "$agent" "$staging/usr/bin/ocean-agent"
install -D -m 0755 "$network_agent" "$staging/usr/bin/ocean-network-agent"
install -D -m 0755 "$relay" "$staging/usr/libexec/ocean/ocean-telemetry-relay"
install -D -m 0755 "$source_dir/https-ready" "$staging/usr/libexec/ocean/https-ready"
install -D -m 0644 "$source_dir/ocean-agent.service" "$staging/usr/lib/systemd/user/ocean-agent.service"
install -D -m 0644 "$source_dir/ocean-network-agent.service" "$staging/usr/lib/systemd/system/ocean-network-agent.service"
install -D -m 0644 "$source_dir/ocean-https-agent.service" "$staging/usr/lib/systemd/system/ocean-https-agent.service"
install -D -m 0644 "$source_dir/ocean-storage-agent.service" "$staging/usr/lib/systemd/system/ocean-storage-agent.service"
install -D -m 0644 "$source_dir/ocean-smb-agent.service" "$staging/usr/lib/systemd/system/ocean-smb-agent.service"
install -D -m 0644 "$source_dir/ocean-vm-agent.service" "$staging/usr/lib/systemd/system/ocean-vm-agent.service"
install -D -m 0644 "$source_dir/ocean-container-network.service" "$staging/usr/lib/systemd/system/ocean-container-network.service"
install -D -m 0644 "$source_dir/ocean-wireguard-agent.service" "$staging/usr/lib/systemd/system/ocean-wireguard-agent.service"
install -D -m 0644 "$source_dir/ocean-ipsec-agent.service" "$staging/usr/lib/systemd/system/ocean-ipsec-agent.service"
install -D -m 0644 "$source_dir/agent.json" "$staging/etc/ocean-agent/config.json"
