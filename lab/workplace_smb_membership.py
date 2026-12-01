#!/usr/bin/env python3
"""Compose a native Samba membership token for a successfully joined host."""

import json
import re
import struct
import sys
from ctypes import CDLL, POINTER, byref, c_char_p, c_int, c_uint32, c_void_p, create_string_buffer
from pathlib import Path
from uuid import UUID


def compose(identity, adcli_output):
    # The public Samba API accepts the domain and an already-established
    # machine credential and serializes the native offline join package.
    secret = re.search(r"(?m)^computer-password\s*=\s*(\S+)\s*$", adcli_output)
    if not secret:
        raise RuntimeError("adcli did not return the newly enrolled machine credential")
    version, authority, *subauthorities = map(int, identity["domainSid"].removeprefix("S-").split("-"))
    if version != 1 or authority != 5 or len(subauthorities) != 4 or subauthorities[0] != 21:
        raise RuntimeError("the protected directory did not identify its Windows domain SID")
    padded = subauthorities + [0] * (15 - len(subauthorities))
    sid = create_string_buffer(struct.pack("<BB6s15I", version, len(subauthorities), authority.to_bytes(6, "big"), *padded))
    domain = identity["domain"].encode()
    guid = create_string_buffer(UUID(identity["domainGuid"]).bytes_le)
    library = CDLL("libnetapi.so.1")
    produce = library.NetComposeOfflineDomainJoin
    produce.restype = c_uint32
    produce.argtypes = [c_char_p, c_char_p, c_void_p, c_void_p, c_char_p, c_char_p, c_char_p, c_char_p,
                        c_char_p, c_int, c_void_p, c_void_p, POINTER(c_char_p)]
    text = c_char_p()
    status = produce(domain, identity["netbios"].encode(), sid, guid, domain, identity["machine"].encode(),
                     secret[1].encode(), identity["controller"].encode(), identity["controllerAddress"].encode(),
                     1, None, None, byref(text))
    if status or not text.value:
        raise RuntimeError(f"the Samba API could not compose the private machine membership, status {status}")
    return text.value


if __name__ == "__main__":
    protected = Path(sys.argv[1])
    inputs = json.loads(Path(sys.argv[2]).read_text())
    (protected / "member.odj").write_bytes(compose(inputs, (protected / "member.adcli").read_text()) + b"\n")
