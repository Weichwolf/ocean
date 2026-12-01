#!/usr/bin/env python3
"""Check external DNS continuity and a native Function's observed source address."""

from contextlib import contextmanager
import shlex
import time

from prepare_application_gateway import GATEWAYS, NAMESPACE, configure_slot_links
from region import eventually, ssh
from verify_egress_hosts import require
from verify_functions import EGRESS_NS, clean_egress, configure_egress, egress_owns, prepare_source
from verify_https_hosts import public
from verify_region import expect_failure, verify_dns


DNS_FAULT = "ocean_qualification_dns"


def request(fixture, *, fresh=False, source=False):
    guest, namespace, configuration, _ = fixture.requests["function"]
    args = configuration.copy()
    if fresh:
        index = args.index("--resolve")
        del args[index:index + 2]
    if source:
        args[-1] = args[-1].replace("mode=success", "mode=source")
    command = ["sudo", "ip", "netns", "exec", namespace, "curl", "--noproxy", "*", "-fsS",
               "--max-time", "3", *args]
    return ssh(fixture.state, guest, shlex.join(command), timeout=6).decode().strip()


@contextmanager
def configure(fixture):
    fixture.function("configure-egress")
    guest, namespace, args, _ = fixture.requests["function"]
    fixture.requests["function"] = (guest, namespace, args, "node:configured")
    fixed = fixture.function("egress")["fixedIPv4"]
    state = fixture.state
    try:
        clean_egress(state)
        configure_slot_links(state, GATEWAYS[0], 0, backend_octet=3)
        prepare_source(state)
        rejoin(fixture, fixed)
        eventually(lambda: require(request(fixture, source=True) == fixed, "the external observer has not seen the reserved address"), 20)
        yield fixed
    finally:
        try:
            clean_egress(state)
        finally:
            configure_slot_links(state, GATEWAYS[0], 0)


def rejoin(fixture, fixed, nodes=GATEWAYS):
    state = fixture.state
    for node in nodes:
        index = GATEWAYS.index(node)
        if index == 0 and b"10.89.1.1/24" in ssh(state, node, f"sudo ip -n {NAMESPACE} -4 -o addr show dev backend0"):
            ssh(state, node, f"sudo ip -n {NAMESPACE} addr del 10.89.1.1/24 dev backend0 && "
                             f"sudo ip -n {NAMESPACE} addr add 10.89.1.3/24 dev backend0")
        active = ssh(state, node, f"if sudo test -e /run/netns/{EGRESS_NS}; then echo present; fi")
        if active.strip() != b"present":
            configure_egress(state, node, index, fixed)
    eventually(lambda: require(request(fixture, source=True) == fixed, "the restored egress path changed the leased IPv4"), 20)


def fail_uplink(fixture, fixed, deadline_ms):
    state = fixture.state
    owners = [node for node in GATEWAYS if egress_owns(state, node, fixed)]
    require(len(owners) == 1, "expected one fixed-egress owner")
    active = owners[0]
    survivor = next(node for node in GATEWAYS if node != active)
    attempts = []
    start = time.monotonic()
    try:
        ssh(state, active, f"sudo ip -n {EGRESS_NS} link set fxout0 down")
        while (time.monotonic() - start)*1000 < deadline_ms:
            try:
                observed = request(fixture, source=True)
            except RuntimeError:
                observed = ""
            elapsed = round((time.monotonic() - start)*1000)
            attempts.append({"elapsedMilliseconds": elapsed, "observedAddress": observed})
            if observed:
                require(observed == fixed, "the external observer saw a different source address")
                require(egress_owns(state, survivor, fixed) and not egress_owns(state, active, fixed),
                        "the surviving egress path did not have exclusive ownership")
                require(elapsed <= deadline_ms, "fixed egress did not recover within its deadline")
                return {"failedGateway": active, "survivor": survivor, "fixedIPv4": fixed,
                        "recoveryMilliseconds": elapsed, "attempts": attempts}
            time.sleep(0.15)
        raise RuntimeError("the external observation did not recover after the upstream fault")
    finally:
        ssh(state, active, f"sudo ip -n {EGRESS_NS} link set fxout0 up")


def fail_dns(fixture, deadline_ms):
    state = fixture.state
    observer, namespace, _, marker = fixture.requests["function"]
    host = fixture.application["host"]
    address = fixture.ingress["httpsIPv4"]
    primary, secondary = (public(i) for i in range(2))

    def authoritative(server):
        verify_dns(state, server, observer=observer, namespace=namespace, names=(host,), address=address)

    for server in (primary, secondary):
        authoritative(server)
    rules = f"""add table inet {DNS_FAULT}
add chain inet {DNS_FAULT} input {{ type filter hook input priority -1; policy accept; }}
add rule inet {DNS_FAULT} input ip daddr {primary} meta l4proto {{ tcp, udp }} th dport 53 counter drop
"""
    started = time.monotonic()
    try:
        ssh(state, GATEWAYS[0], f"sudo ip netns exec {NAMESPACE} nft -f -", rules.encode())
        authoritative(secondary)
        eventually(lambda: require(request(fixture, fresh=True) == marker, "fresh TLS request failed through surviving authoritative DNS"),
                   deadline_ms/1000)
        elapsed = round((time.monotonic() - started)*1000)
        require(elapsed <= deadline_ms, "independent DNS recovery exceeded its deadline")
        expect_failure(lambda: authoritative(primary), "the cut DNS responder still answered")
        require(request(fixture) == marker, "the previously resolved DNS address stopped serving")
        return {"failedResponder": primary, "survivingResponder": secondary, "resolvedIPv4": address,
                "recoveryMilliseconds": elapsed, "freshResolutionVerified": True, "cachedAddressVerified": True}
    finally:
        ssh(state, GATEWAYS[0], f"sudo ip netns exec {NAMESPACE} nft delete table inet {DNS_FAULT}")
