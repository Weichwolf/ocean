#!/usr/bin/env python3
"""Apply access changes while a real browser session, RDP desktop, and SMB handle are active."""

import argparse
import json
import shlex
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from region import OPERATOR, ROOT, eventually, run, ssh, upload
from verify_onboarding import prepare_operator_client
from verify_workplace_debian import GUEST, GUEST_PROGRAM
from verify_workplace_desktop_placement import pin_desktop_key, private_ssh
from verify_workplace_tenants import POLICY, operator_arguments


@contextmanager
def client_process(state, command, password):
    launch = [ROOT / "bin/ocean-lab", "ssh", "-state", state, GUEST, "--", command]
    with tempfile.TemporaryFile() as log, subprocess.Popen(
            launch, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT) as process:
        try:
            process.stdin.write((password + "\n").encode())
            process.stdin.close()
            yield process, log
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(8)


def web_check(state, tenant, role="finance"):
    extension = ".support.secret" if role == "support" else ".secret"
    call = ["python3", "-B", f"{GUEST_PROGRAM}/workplace_web_client.py", "--reauthorize",
            f"/tmp/ocean-workplace-web-{tenant}{extension}"]
    return json.loads(ssh(state, GUEST, shlex.join(call), timeout=12))


def observe(check, began, limit, name):
    while True:
        value = check()
        elapsed = round((time.time_ns()-began)/1_000_000)
        if elapsed > limit:
            raise RuntimeError(f"{name} did not enforce the live access change within {limit} ms")
        if value:
            return {"milliseconds": max(elapsed, 0), "limitMilliseconds": limit, "observation": value}
        time.sleep(0.25)


def exercise(state, scope, vm, member, account, password, mutation, mode, limits, client):
    principal = account["userPrincipalName"]

    def guest(command):
        return run([*client, command], timeout=8).decode().strip()

    def desktop_open():
        return bool(guest("uid=$(id -u " + shlex.quote(principal) + "); pgrep -u \"$uid\" -x openbox || :"))

    # Discard only the previous session of this disposable account.
    guest(shlex.join(["sudo", "loginctl", "terminate-user", principal]) + " 2>/dev/null || :")
    fingerprint = guest("sudo openssl x509 -in /etc/xrdp/cert.pem -noout -fingerprint -sha256")
    pin = fingerprint.split("=", 1)[1].replace(":", "").lower()
    rdp = shlex.join(["timeout", "-k", "2s", "135s", "xvfb-run", "-a", "xfreerdp3", f"/v:{vm['address']}:3389",
                      "/u:"+principal, "/from-stdin:force", "/sec:tls", "/cert:fingerprint:sha256:"+pin,
                      "/size:800x600", "/log-level:WARN"])
    replica = next(peer for peer in scope["controllers"] if not peer["writer"])
    writer = next(peer for peer in scope["controllers"] if peer["writer"])
    nonce = uuid4().hex
    marker = "/tmp/ocean-smb-revocation-" + nonce
    smb = shlex.join(["bash", f"{GUEST_PROGRAM}/workplace-live-smb.sh", member["privateIPv4"], "finance-personal", nonce, scope["domain"],
                      member["server"], replica["privateIPv4"] if mode == "remove" else writer["privateIPv4"], "finance"])

    def ensure_ready(workloads):
        for name, (process, log) in workloads.items():
            if process.poll() is not None:
                log.seek(0)
                messages = log.read().decode(errors="replace").splitlines()
                detail = [line for line in messages if any(marker in line for marker in
                          ("NT_STATUS_", "kinit:", "kvno:", "mount error", "mount.cifs:", "ERRCONNECT", "Permission denied",
                           "FileExistsError", "Connection timed out", "keyctl:"))]
                raise RuntimeError(f"{name} ended before the {mode} policy change (exit {process.returncode}): "
                                   + " ".join(detail[-3:]))
        if not desktop_open():
            raise RuntimeError("the remote desktop has not opened")
        ssh(state, GUEST, "test -f " + shlex.quote(marker+"/ready"), timeout=7)
        if not web_check(state, scope["tenantId"])["allowed"]:
            raise RuntimeError("the existing browser session could not obtain its authorized Finance code")

    with client_process(state, rdp, password) as desktop_session, client_process(state, smb, password) as share_session:
        rdp_client = desktop_session[0]
        smb_client, smb_log = share_session
        try:
            eventually(lambda: ensure_ready({"RDP": desktop_session, "SMB": share_session}), 35)
            ssh(state, GUEST, "touch " + shlex.quote(marker+"/check"))
            applied = mutation(mode, account)
            if not applied["changed"] or applied["confirmedNs"] <= applied["startedNs"]:
                raise RuntimeError("the live CLI authorization change did not affect the original policy")
            began = applied["startedNs"]

            def app_denied():
                view = web_check(state, scope["tenantId"])
                return view["httpStatus"] if not view["allowed"] else None

            def desktop_denied():
                return "session ended" if rdp_client.poll() is not None and not desktop_open() else None

            def smb_denied():
                if smb_client.poll() is None:
                    return None
                smb_log.seek(0)
                text = smb_log.read().decode(errors="replace")
                if smb_client.returncode or "oldHandle=" not in text or "cachedTicketReconnect=ACCESS_DENIED" not in text:
                    raise RuntimeError("native SMB did not invalidate both the handle and cached Kerberos grant")
                return "old handle and cached Kerberos denied"

            checks = {"web": app_denied, "rdp": desktop_denied, "smb": smb_denied}
            with ThreadPoolExecutor(max_workers=len(checks)) as observers:
                pending = {name: observers.submit(observe, probe, began, limits[name], name) for name, probe in checks.items()}
                outcome = {name: future.result() for name, future in pending.items()}
            repeated = mutation(mode, account)
            if repeated["changed"] or repeated["desiredState"]:
                raise RuntimeError("replaying the same policy changed the resolved access decision")
            return {"action": mode, "activeSessionsBeforeChange": True, "idempotentReplay": True,
                    "policyCommitMilliseconds": round((applied["committedNs"]-began)/1_000_000), "enforcement": outcome}
        finally:
            ssh(state, GUEST, "test ! -d " + shlex.quote(marker) + " || touch " + shlex.quote(marker+"/abort"))


def verify(state):
    evidence = state / "evidence"
    scope = json.loads((evidence / "workplace-directory.json").read_text())["directory"]
    files = json.loads((evidence / "workplace-files.json").read_text())
    desktops = json.loads((evidence / "workplace-desktop-placement.json").read_text())["desktops"]
    account = next(item for item in scope["accounts"] if item["role"] == "finance")
    desktop = next(vm for vm in desktops if vm["role"] == "finance")
    fixture = (state / "workplace-fixture").read_text().strip()
    password = json.loads(ssh(state, OPERATOR, shlex.join(["cat", fixture])))["employees"]["finance"]["password"]
    profile = json.loads(POLICY.read_text())
    limits = profile["liveAccessMilliseconds"]
    cache = "/tmp/ocean-workplace-policy-" + uuid4().hex
    program = "workplace_policy_cli.py"
    prepare_operator_client(state, ("arm_cli.py", "workplace_cli.py", program, "testdata/arm-contract.tsv"))
    operator = operator_arguments(state, program) + ["--cache", cache, "--action"]
    upload(state, GUEST, {"workplace-live-smb.sh": (ROOT / "lab/verify_smb_revocation_client.sh").read_bytes()}, GUEST_PROGRAM)

    def mutation(action, target):
        return json.loads(ssh(state, OPERATOR, shlex.join(operator + [action]), json.dumps(target).encode(), timeout=115))

    def restored():
        writer = next(peer for peer in scope["controllers"] if peer["writer"])
        checkpoint = next(item for item in files["observations"] if item["role"] == account["role"])
        inputs = {"member": files["member"], "controller": writer["privateIPv4"], "domain": scope["domain"],
                  "account": account | {"password": password}, "checkpoint": checkpoint}
        arguments = ["python3", "-B", f"{GUEST_PROGRAM}/workplace_smb_client.py"]
        proof = json.loads(ssh(state, GUEST, shlex.join(arguments), json.dumps(inputs).encode(), timeout=20))
        if not proof["sameCheckpoint"] or not web_check(state, scope["tenantId"])["allowed"]:
            raise RuntimeError("the restored membership has not reached the live file and web paths")

    try:
        mutation("open", {})
        with tempfile.TemporaryDirectory(prefix="ocean-workplace-live-") as name:
            known_hosts = pin_desktop_key(state, Path(name) / "known_hosts")
            client = private_ssh(state, desktop["address"], known_hosts)
            outcome = []
            for mode, restore in (("remove", "restore"), ("disable", "enable")):
                try:
                    result = exercise(state, scope, desktop, files["member"], account, password, mutation, mode, limits, client)
                except Exception as failure:
                    try:
                        mutation(restore, account)
                    except Exception as cleanup:
                        failure.add_note(f"restoring the workforce policy also failed: {cleanup}")
                    raise
                mutation(restore, account)
                if mode == "remove":
                    eventually(restored, profile["smbGrantProbeMilliseconds"]/1000)
                outcome.append(result)
                print(f"{mode} {json.dumps(result)}", flush=True)
    finally:
        ssh(state, OPERATOR, shlex.join(["rm", "-rf", "--", cache]))
    (evidence / "workplace-live-access.json").write_text(json.dumps({"observations": outcome}, indent=2) + "\n")
    print("Both scoped CLI changes revoked the active browser, native RDP and cached SMB grants.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    verify(parser.parse_args().state.resolve(strict=True))


if __name__ == "__main__":
    main()
