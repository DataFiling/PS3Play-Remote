"""Wire constants for PS3 PREMO Remote Play.

The layout follows public session captures and the packet framing used by
the GPL Open Remote Play client: a UDP search, HTTP on TCP port 9293, and
32-byte media headers inside fixed-width hex chunks. Cryptographic key
bytes are not stored here. Callers pass them in.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

USER_AGENT = "premo/1.0.0 libhttp/1.0.0"
PREMO_VERSION = "0.3"
DEFAULT_PORT = 9293
ALT_DISCOVERY_PORT = 1119
DISCOVERY_PORTS = (DEFAULT_PORT, ALT_DISCOVERY_PORT)

SEARCH_MAGIC = b"SRCH"
REPLY_MAGIC = b"RESP"
REPLY_LEN = 156

SESSION_PATH = "/sce/premo/session"
CTRL_PATH = "/sce/premo/session/ctrl"
VIDEO_PATH = "/sce/premo/session/video"
AUDIO_PATH = "/sce/premo/session/audio"
PAD_PATH = "/sce/premo/session/pad"
REGIST_PATH = "/sce/premo/regist"

HEADER_LEN = 32
PAD_LEN = 128
PAD_BATCH = 60
CLOCK_HZ = 90000

# Second header byte. The first byte of a media header is 0x80.
MAGIC_PREFIX = 0x80
MAGIC_AAC = 0x80
MAGIC_SHUTDOWN = 0x81
MAGIC_MPEG4 = 0xFB
MAGIC_ATRAC = 0xFC
MAGIC_RESTORE = 0xFD
MAGIC_H264_B = 0xFE
MAGIC_H264 = 0xFF

# unk6 values (little-endian on the wire) that mark an encrypted video frame.
UNK6_MPEG4 = 0x0001
UNK6_KEYFRAME = 0x0401

RESOLUTIONS = ("320x240", "432x240", "480x272", "852x480")
BITRATES = (256_000, 384_000, 512_000, 768_000, 1_024_000, 2_500_000)
# Values the legacy control channel was observed to accept.
CTRL_BITRATES = (256_000, 384_000, 512_000, 768_000, 1_024_000)
FRAMERATES = (7.5, 10.0, 15.0, 30.0)
AUDIO_BITRATES = (72_000, 128_000, 144_000)
PLATFORMS = ("PSP", "Phone", "PC", "VITA")

VIDEO_FFMPEG = {
    "AVC": "h264",
    "AVC/MP": "h264",
    "AVC/CAVLC": "h264",
    "M4V": "mpeg4",
    "M4HD": "mpeg4",
}
AUDIO_FFMPEG = {
    "M4A": "aac",
    "AT3": "atrac3",
    "ATRAC": "atrac3",
}

# Tags mixed into the first four bytes of the stream key when building the
# control-channel auth token. They are ASCII labels, not firmware keys.
BITRATE_TAG = bytes((ord("c"), ord("h"), ord("a"), (ord("n") + 17) & 0xFF))
TERM_TAG = bytes((ord("s"), ord("e"), ord("s"), (ord("s") + 17) & 0xFF))

SENSITIVE_HEADERS = frozenset(
    {
        "premo-auth",
        "premo-pspid",
        "premo-nonce",
        "premo-signin-id",
        "premo-username",
        "premo-key",
    }
)


@dataclass
class DiscoveredConsole:
    host: str
    port: int
    mac: str
    nickname: str
    npx: str


@dataclass
class MediaPacket:
    magic: tuple[int, int]
    clock: int
    frame: int
    unk6: int
    unk8: int
    payload: bytes

    @property
    def kind(self) -> str:
        second = self.magic[1]
        return {
            MAGIC_AAC: "aac",
            MAGIC_SHUTDOWN: "shutdown",
            MAGIC_MPEG4: "mpeg4",
            MAGIC_ATRAC: "atrac",
            MAGIC_RESTORE: "restore",
            MAGIC_H264: "h264",
            MAGIC_H264_B: "h264",
        }.get(second, "unknown")


def mac_bytes(text: str) -> bytes:
    cleaned = text.replace("-", ":").replace(".", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        raise ValueError("MAC address must have six octets")
    raw = bytes(int(part, 16) for part in parts)
    if any(b > 255 for b in raw):
        raise ValueError("MAC octet out of range")
    return raw


def mac_text(raw: bytes) -> str:
    if len(raw) != 6:
        raise ValueError("MAC must be 6 bytes")
    return ":".join(f"{b:02x}" for b in raw)


def parse_resolution(text: str) -> tuple[int, int]:
    width, _, height = text.partition("x")
    return int(width), int(height)


def build_search() -> bytes:
    return SEARCH_MAGIC


def build_reply(mac: bytes, nickname: str, npx: bytes = b"\x00" * 12) -> bytes:
    if len(mac) != 6:
        raise ValueError("MAC must be 6 bytes")
    if len(npx) != 12:
        raise ValueError("NPX id must be 12 bytes")
    nick = nickname.encode("utf-8")[:128]
    buf = bytearray(REPLY_LEN)
    buf[0:4] = REPLY_MAGIC
    buf[10:16] = mac
    buf[16 : 16 + len(nick)] = nick
    buf[144:156] = npx
    return bytes(buf)


def parse_reply(data: bytes, host: str, port: int) -> DiscoveredConsole | None:
    if len(data) < REPLY_LEN or data[:4] != REPLY_MAGIC:
        return None
    mac = mac_text(data[10:16])
    nick = data[16:144].split(b"\x00", 1)[0].decode("utf-8", "replace")
    npx = data[144:156].hex()
    return DiscoveredConsole(host=host, port=port, mac=mac, nickname=nick or mac, npx=npx)


def wol_magic(mac: bytes) -> bytes:
    """Standard Wake-on-LAN magic packet. Remote Play standby listens on UDP 9293."""
    if len(mac) != 6:
        raise ValueError("MAC must be 6 bytes")
    return b"\xff" * 6 + mac * 16


def should_decrypt(magic1: int, unk6: int, unk8: int) -> bool:
    if magic1 in (MAGIC_H264, MAGIC_H264_B) and unk6 == UNK6_KEYFRAME:
        return True
    if magic1 == MAGIC_MPEG4 and unk6 in (UNK6_MPEG4, UNK6_KEYFRAME):
        return True
    if magic1 == MAGIC_AAC and unk8:
        return True
    if magic1 == MAGIC_ATRAC and unk8:
        return True
    return False


def build_media_packet(
    magic1: int,
    payload: bytes,
    *,
    clock: int,
    frame: int = 0,
    unk6: int = 0,
    unk8: int = 0,
) -> bytes:
    header = bytearray(HEADER_LEN)
    header[0] = MAGIC_PREFIX
    header[1] = magic1 & 0xFF
    header[2:4] = struct.pack("<H", frame & 0xFFFF)
    header[4:8] = struct.pack(">I", clock & 0xFFFFFFFF)
    header[16:18] = struct.pack(">H", len(payload) & 0xFFFF)
    header[22:24] = struct.pack("<H", unk6 & 0xFFFF)
    header[26:28] = struct.pack("<H", unk8 & 0xFFFF)
    return bytes(header) + payload


def parse_media_packet(data: bytes) -> MediaPacket:
    if len(data) < HEADER_LEN:
        raise ValueError("media packet is shorter than the 32-byte header")
    if data[0] != MAGIC_PREFIX:
        raise ValueError("media packet is missing the 0x80 prefix")
    _magic0, magic1, frame = struct.unpack_from("<BBH", data, 0)
    clock = struct.unpack_from(">I", data, 4)[0]
    declared = struct.unpack_from(">H", data, 16)[0]
    unk6 = struct.unpack_from("<H", data, 22)[0]
    unk8 = struct.unpack_from("<H", data, 26)[0]
    payload = data[HEADER_LEN:]
    if declared and declared < len(payload):
        payload = payload[:declared]
    return MediaPacket(
        magic=(MAGIC_PREFIX, magic1),
        clock=clock,
        frame=frame,
        unk6=unk6,
        unk8=unk8,
        payload=payload,
    )


def format_chunk(packet: bytes) -> bytes:
    """One PREMO body chunk: six hex digits, CRLF, then that many bytes."""
    return f"{len(packet):06x}".encode("ascii") + b"\r\n" + packet


class ChunkReader:
    """Incrementally pull PREMO chunks out of a TCP byte stream."""

    def __init__(self) -> None:
        self._buf = b""

    def feed(self, data: bytes) -> list[bytes]:
        self._buf += data
        packets: list[bytes] = []
        while True:
            self._buf = self._buf.lstrip(b"\r\n")
            if len(self._buf) < 8:
                return packets
            if self._buf[6:8] != b"\r\n":
                raise ValueError("PREMO chunk length is not six hex digits")
            try:
                size = int(self._buf[:6], 16)
            except ValueError as exc:
                raise ValueError("PREMO chunk length is not hex") from exc
            if size == 0:
                self._buf = self._buf[8:]
                return packets
            if len(self._buf) < 8 + size:
                return packets
            packets.append(self._buf[8 : 8 + size])
            self._buf = self._buf[8 + size :]
