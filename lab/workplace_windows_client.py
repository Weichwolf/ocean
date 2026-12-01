#!/usr/bin/env python3
"""Exchange one typed workplace probe over encrypted SMB from the private client."""

import json
import subprocess
import sys
import tempfile
import time
from ipaddress import IPv4Address
from pathlib import Path
from uuid import uuid4


def exchange(config):
    address = IPv4Address(config["address"])
    request = config["request"] | {"requestId": str(uuid4())}
    with tempfile.TemporaryDirectory(prefix="ocean-workplace-core-") as directory:
        root = Path(directory)
        authentication = root / "auth"
        authentication.write_text("username = OceanWorkplaceProbe\ndomain = WORKPLACECORE\n"
                                  f"password = {config['probePassword']}\n")
        authentication.chmod(0o600)
        source, response = root / "request.json", root / "response.json"
        source.write_text(json.dumps(request))
        source.chmod(0o600)
        staging = request["requestId"] + ".staged"

        def smb(command):
            args = ["smbclient", f"//{address}/OceanWorkplaceProbe", "-A", str(authentication),
                    "--client-protection=encrypt", "-m", "SMB3", "-t", "3", "-c", command]
            return subprocess.run(args, capture_output=True, timeout=6).returncode == 0

        if not smb(f"put {source} {staging}; rename {staging} request.json"):
            smb(f"del {staging}")
            raise RuntimeError("the private Server Core SMB exchange could not accept the request")
        deadline = time.monotonic() + config["responseSeconds"]
        while time.monotonic() < deadline:
            if smb(f"get response.json {response}"):
                observed = json.loads(response.read_text())
                if observed["requestId"] == request["requestId"]:
                    if not observed["succeeded"]:
                        raise RuntimeError(f"Server Core rejected {request['action']} with "
                                           f"{observed['errorType']} ({observed['errorCode']})")
                    return observed
            time.sleep(1)
    raise RuntimeError("the Server Core exchange did not return a matching native response")


if __name__ == "__main__":
    print(json.dumps(exchange(json.load(sys.stdin))))
