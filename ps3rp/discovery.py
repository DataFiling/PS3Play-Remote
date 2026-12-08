"""Find a PS3 on the LAN and wake one that is in Remote Play standby."""

from __future__ import annotations

import socket
import time

from ps3rp.errors import PS3RPError
from ps3rp.protocol import (
    DISCOVERY_PORTS,
    DiscoveredConsole,
    build_reply,
    build_search,
    mac_bytes,
    parse_reply,
    wol_magic,
)


def discover(
    timeout: float = 3.0,
    ports: tuple[int, ...] = DISCOVERY_PORTS,
    hosts: list[str] | None = None,
    service_port: int | None = None,
) -> list[DiscoveredConsole]:
    """Send SRCH and collect RESP replies.

    Broadcast both documented discovery ports unless ``hosts`` is set, in
    which case those addresses are queried as well. The TCP service port on
    a console is 9293 even when the UDP reply comes from another source port.
    Tests that bind a mock to an ephemeral port pass ``service_port``.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    found: dict[str, DiscoveredConsole] = {}
    connect_port = service_port if service_port is not None else 9293
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.2)
        sock.bind(("", 0))
        targets = [("<broadcast>", port) for port in ports]
        if hosts:
            targets.extend((host, port) for host in hosts for port in ports)
        deadline = time.monotonic() + timeout
        query = build_search()
        while time.monotonic() < deadline:
            for target in targets:
                try:
                    sock.sendto(query, target)
                except OSError:
                    continue
            try:
                data, addr = sock.recvfrom(2048)
            except TimeoutError:
                continue
            console = parse_reply(data, addr[0], connect_port)
            if console is not None:
                found[console.mac] = console
    finally:
        sock.close()
    return list(found.values())


def wake(mac: str, host: str | None = None, port: int = 9293) -> None:
    packet = wol_magic(mac_bytes(mac))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, ("<broadcast>", port))
        if host:
            sock.sendto(packet, (host, port))
    except OSError as exc:
        raise PS3RPError(f"could not send the wake packet: {exc}") from exc
    finally:
        sock.close()


def reply_for(mac: str, nickname: str, npx: bytes = b"\x00" * 12) -> bytes:
    return build_reply(mac_bytes(mac), nickname, npx)
