"""Minimal HTTP/1.1 reader and writer for PREMO's long-lived connections."""

from __future__ import annotations

import socket
from dataclasses import dataclass, field

from ps3rp.errors import PS3RPError
from ps3rp.protocol import SENSITIVE_HEADERS, USER_AGENT


@dataclass
class HttpMessage:
    method: str
    target: str
    status: int
    reason: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    rest: bytes = b""

    def header(self, name: str, default: str = "") -> str:
        want = name.lower()
        for key, value in self.headers:
            if key.lower() == want:
                return value
        return default

    def header_map(self) -> dict[str, str]:
        return {key.lower(): value for key, value in self.headers}


def format_headers(headers: list[tuple[str, str]]) -> str:
    lines = []
    for key, value in headers:
        shown = "<redacted>" if key.lower() in SENSITIVE_HEADERS else value
        lines.append(f"{key}: {shown}")
    return "\n".join(lines)


def read_http_message(sock: socket.socket, buf: bytes = b"") -> HttpMessage:
    while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
        if len(buf) > 65536:
            raise PS3RPError("HTTP header block is too large")
        try:
            chunk = sock.recv(4096)
        except TimeoutError as exc:
            raise PS3RPError("timed out waiting for the PS3") from exc
        if not chunk:
            break
        buf += chunk
    crlf = buf.find(b"\r\n\r\n")
    lf = buf.find(b"\n\n")
    if crlf == -1 and lf == -1:
        raise PS3RPError("connection closed before the HTTP headers finished")
    if crlf != -1 and (lf == -1 or crlf <= lf):
        head, rest = buf[:crlf], buf[crlf + 4 :]
        lines = head.decode("iso-8859-1", "replace").split("\r\n")
    else:
        head, rest = buf[:lf], buf[lf + 2 :]
        lines = head.decode("iso-8859-1", "replace").split("\n")
    if not lines or not lines[0]:
        raise PS3RPError("empty HTTP message")
    parts = lines[0].split(" ", 2)
    method = ""
    target = ""
    status = 0
    reason = ""
    if parts[0].startswith("HTTP/"):
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        reason = parts[2] if len(parts) > 2 else ""
    else:
        method = parts[0]
        target = parts[1] if len(parts) > 1 else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.append((key.strip(), value.strip()))
    return HttpMessage(method, target.split("?", 1)[0], status, reason, headers, rest)


def send_request(
    sock: socket.socket,
    method: str,
    path: str,
    headers: list[tuple[str, str]],
    body: bytes = b"",
    *,
    host: str,
) -> None:
    fields = [("Host", host), ("User-Agent", USER_AGENT), ("Accept", "*/*;q=0.01")]
    fields.extend(headers)
    if body and not any(key.lower() == "content-length" for key, _value in fields):
        fields.append(("Content-Length", str(len(body))))
    lines = [f"{method} {path} HTTP/1.1"]
    lines.extend(f"{key}: {value}" for key, value in fields)
    packet = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii", "replace") + body
    sock.sendall(packet)


def send_response(
    sock: socket.socket,
    status: int,
    reason: str,
    headers: list[tuple[str, str]],
    body: bytes = b"",
) -> None:
    fields = list(headers)
    if body and not any(key.lower() == "content-length" for key, _value in fields):
        fields.append(("Content-Length", str(len(body))))
    lines = [f"HTTP/1.1 {status} {reason}"]
    lines.extend(f"{key}: {value}" for key, value in fields)
    packet = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii", "replace") + body
    sock.sendall(packet)


def open_tcp(host: str, port: int, timeout: float) -> socket.socket:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise PS3RPError(f"could not connect to {host}:{port}") from exc
    sock.settimeout(timeout)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def read_exact(sock: socket.socket, size: int, buf: bytes = b"") -> tuple[bytes, bytes]:
    while len(buf) < size:
        try:
            chunk = sock.recv(max(4096, size - len(buf)))
        except TimeoutError:
            continue
        if not chunk:
            raise PS3RPError("connection closed")
        buf += chunk
    return buf[:size], buf[size:]
