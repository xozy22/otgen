"""Raw Ethernet (AF_PACKET) helper for layer-2 protocols such as PROFINET DCP and IEC 61850 GOOSE.

Linux only. The socket is created inside the endpoint's network namespace (the endpoint thread has already
joined it), on the endpoint's own interface, so frames carry the endpoint's MAC address.
"""

from __future__ import annotations

import asyncio
import socket
import struct
import sys
from typing import Any

SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1


class L2Unavailable(RuntimeError):
    pass


def mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


class RawL2:
    def __init__(self, interface: str | None, ethertype: int) -> None:
        if not sys.platform.startswith("linux"):
            raise L2Unavailable("Layer-2 protocols need the Linux node appliance (raw Ethernet sockets).")
        if not interface:
            raise L2Unavailable("Layer-2 protocols need a dedicated endpoint interface (netns runtime).")
        self.ethertype = ethertype
        af_packet: Any = socket.AF_PACKET  # type: ignore[attr-defined]
        self.sock = socket.socket(af_packet, socket.SOCK_RAW, socket.htons(ethertype))
        self.sock.bind((interface, ethertype))
        ifindex = socket.if_nametoindex(interface)
        mreq = struct.pack("iHH8s", ifindex, PACKET_MR_PROMISC, 0, b"")
        self.sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
        self.sock.setblocking(False)
        self.mac = self.sock.getsockname()[4][:6]

    def frame(self, dst: bytes, payload: bytes) -> bytes:
        frame = dst + self.mac + struct.pack(">H", self.ethertype) + payload
        return frame + bytes(max(0, 60 - len(frame)))  # pad to minimum Ethernet frame size

    async def send(self, dst: bytes, payload: bytes) -> None:
        await asyncio.get_running_loop().sock_sendall(self.sock, self.frame(dst, payload))

    async def recv(self) -> tuple[bytes, bytes, bytes]:
        """Returns (dst, src, payload) of the next frame with our ethertype (VLAN-tagged frames included)."""
        loop = asyncio.get_running_loop()
        while True:
            data = await loop.sock_recv(self.sock, 2048)
            if len(data) < 14:
                continue
            dst, src, etype = data[:6], data[6:12], struct.unpack(">H", data[12:14])[0]
            body = data[14:]
            if etype == 0x8100 and len(data) >= 18:
                etype, body = struct.unpack(">H", data[16:18])[0], data[18:]
            if etype == self.ethertype and src != self.mac:
                return dst, src, body

    def close(self) -> None:
        self.sock.close()
