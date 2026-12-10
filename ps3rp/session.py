"""Open a PREMO session and move video, audio, and pad bytes."""

from __future__ import annotations

import logging
import socket
import time
from dataclasses import dataclass, field

from ps3rp.config import Settings
from ps3rp.crypto import auth_token_b64, b64d, b64e, session_key_iv
from ps3rp.crypto import StaticKeys
from ps3rp.errors import PS3RPError
from ps3rp.http import open_tcp, read_http_message, send_request
from ps3rp.pad import PAD_LEN, Controls, build_report
from ps3rp.crypto import CbcChain
from ps3rp.pairing import Profile
from ps3rp.protocol import (
    AUDIO_PATH,
    CLOCK_HZ,
    BITRATE_TAG,
    CTRL_BITRATES,
    CTRL_PATH,
    MAGIC_H264,
    MAGIC_H264_B,
    MAGIC_SHUTDOWN,
    PAD_BATCH,
    PAD_PATH,
    SESSION_PATH,
    TERM_TAG,
    VIDEO_PATH,
    ChunkReader,
    parse_media_packet,
    should_decrypt,
)
from ps3rp.crypto import decrypt_prefixed

log = logging.getLogger("ps3rp")


def _rate(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return str(value)


@dataclass
class SessionInfo:
    session_id: str
    exec_mode: str
    nickname: str
    video_codec: str
    audio_codec: str
    resolution: str
    bitrate: str
    framerate: str
    audio_rate: int
    audio_channels: int
    audio_config: bytes
    clock_hz: int = CLOCK_HZ


@dataclass
class LiveSession:
    host: str
    port: int
    info: SessionInfo
    key: bytes
    iv: bytes
    profile: Profile
    settings: Settings
    sockets: list[socket.socket] = field(default_factory=list)

    def close_all(self) -> None:
        for sock in self.sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self.sockets.clear()


def _host_header(host: str, port: int) -> str:
    return f"{host}:{port}"


def session_headers(profile: Profile, settings: Settings) -> list[tuple[str, str]]:
    owner = profile.owner.encode("utf-8") or b"pc"
    headers = [
        ("PREMO-PSPID", b64e(profile.device_id)),
        ("PREMO-Version", "0.3"),
        ("PREMO-Mode", "PREMO"),
        ("PREMO-Platform-Info", settings.platform or profile.platform),
        ("PREMO-Pad-Info", "PSP-Pad"),
        ("PREMO-UserName", b64e(owner)),
        ("PREMO-Trans", "capable"),
        ("Connection", "Keep-Alive"),
    ]
    if settings.wan and profile.psn_login:
        headers.append(("PREMO-SIGNIN-ID", b64e(profile.psn_login.encode("utf-8"))))
    if not settings.legacy_headers:
        headers.extend(
            [
                ("PREMO-Video-Codec-Ability", "M4V,AVC,AVC/CAVLC"),
                ("PREMO-Video-Resolution", settings.resolution),
                ("PREMO-Video-Bitrate", str(int(settings.bitrate))),
                ("PREMO-Video-Framerate", _rate(settings.framerate)),
                ("PREMO-Audio-Codec-Ability", "M4A,AT3"),
                ("PREMO-Audio-Bitrate", str(int(settings.audio_bitrate))),
            ]
        )
    return headers


def handshake(profile: Profile, settings: Settings, keys: StaticKeys) -> LiveSession:
    keys.require_session()
    if not profile.ready():
        raise PS3RPError("pairing is incomplete. Import a PSP export or a pairing JSON file.")
    if not profile.host:
        raise PS3RPError("the pairing profile has no PS3 address. Discover the console or set host.")
    settings.validate()
    host, port = profile.host, int(profile.port)
    log.info("connecting to %s:%s", host, port)
    sock = open_tcp(host, port, settings.connect_timeout)
    try:
        send_request(
            sock,
            "GET",
            SESSION_PATH,
            session_headers(profile, settings),
            host=_host_header(host, port),
        )
        message = read_http_message(sock)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    if message.status != 200:
        reason = message.header("PREMO-Application-Reason") or message.reason or "refused"
        raise PS3RPError(f"the PS3 refused the session ({message.status}, {reason})")
    nonce = b64d(message.header("PREMO-Nonce"))
    if len(nonce) != 16:
        raise PS3RPError("the session nonce was not 16 bytes")
    session_id = message.header("SessionID")
    if not session_id:
        raise PS3RPError("the PS3 did not return a session id")
    key, iv = session_key_iv(profile.pkey, nonce, keys.skey0, keys.skey2, keys.nonce_xor)
    nickname = ""
    raw_nick = message.header("PREMO-PS3-Nickname")
    if raw_nick:
        try:
            nickname = b64d(raw_nick).decode("utf-8", "replace")
        except PS3RPError:
            nickname = ""
    audio_config = b""
    config_hex = message.header("PREMO-Audio-Config")
    if config_hex:
        try:
            audio_config = bytes.fromhex(config_hex.strip())
        except ValueError:
            audio_config = b""
    info = SessionInfo(
        session_id=session_id,
        exec_mode=message.header("PREMO-Exec-Mode") or "unknown",
        nickname=nickname,
        video_codec=message.header("PREMO-Video-Codec") or "M4V",
        audio_codec=message.header("PREMO-Audio-Codec") or "AT3",
        resolution=message.header("PREMO-Video-Resolution") or settings.resolution,
        bitrate=message.header("PREMO-Video-Bitrate") or str(settings.bitrate),
        framerate=message.header("PREMO-Video-Framerate") or _rate(settings.framerate),
        audio_rate=int(message.header("PREMO-Audio-SamplingRate") or "48000"),
        audio_channels=int(message.header("PREMO-Audio-Channels") or "2"),
        audio_config=audio_config,
    )
    live = LiveSession(host, port, info, key, iv, profile, settings)
    _change_bitrate(live)
    log.info(
        "session open codec=%s %s bitrate=%s mode=%s",
        info.video_codec,
        info.resolution,
        info.bitrate,
        info.exec_mode,
    )
    return live


def _auth(live: LiveSession, tag: bytes | None = None) -> str:
    return auth_token_b64(live.key, live.iv, live.profile.device_mac_bytes(), tag)


def _control(live: LiveSession, headers: list[tuple[str, str]]) -> None:
    sock = open_tcp(live.host, live.port, live.settings.connect_timeout)
    try:
        send_request(sock, "GET", CTRL_PATH, headers, host=_host_header(live.host, live.port))
        message = read_http_message(sock)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    if message.status != 200:
        raise PS3RPError(f"control channel refused the request ({message.status})")


def _change_bitrate(live: LiveSession) -> None:
    bitrate = int(live.settings.bitrate)
    if bitrate not in CTRL_BITRATES:
        log.info("legacy control channel tops out at 1024 kbps; leaving it unchanged")
        return
    _control(
        live,
        [
            ("Mode", "change-bitrate"),
            ("Bitrate", str(bitrate)),
            ("Max-Bitrate", "1024000"),
            ("SessionID", live.info.session_id),
            ("PREMO-Auth", _auth(live, BITRATE_TAG)),
            ("Connection", "Keep-Alive"),
        ],
    )


def terminate(live: LiveSession) -> None:
    _control(
        live,
        [
            ("Mode", "session-term"),
            ("SessionID", live.info.session_id),
            ("PREMO-Auth", _auth(live, TERM_TAG)),
            ("Connection", "close"),
        ],
    )


def open_stream(live: LiveSession, video: bool) -> socket.socket:
    path = VIDEO_PATH if video else AUDIO_PATH
    if video:
        extra = [
            ("PREMO-Video-Codec", live.info.video_codec),
            ("PREMO-Video-Resolution", live.info.resolution),
        ]
    else:
        extra = [
            ("PREMO-Audio-Codec", live.info.audio_codec),
            ("PREMO-Audio-Bitrate", str(int(live.settings.audio_bitrate))),
        ]
    headers = extra + [
        ("PREMO-Auth", _auth(live)),
        ("SessionID", live.info.session_id),
        ("Connection", "Keep-Alive"),
    ]
    sock = open_tcp(live.host, live.port, live.settings.connect_timeout)
    live.sockets.append(sock)
    send_request(sock, "GET", path, headers, host=_host_header(live.host, live.port))
    message = read_http_message(sock)
    if message.status != 200:
        raise PS3RPError(f"{'video' if video else 'audio'} stream refused ({message.status})")
    # Body bytes may already have arrived with the headers.
    if message.rest:
        wrapped = _PushbackSocket(sock, message.rest)
        for index, existing in enumerate(live.sockets):
            if existing is sock:
                live.sockets[index] = wrapped
                break
        sock = wrapped
    sock.settimeout(0.5)
    return sock


class _PushbackSocket:
    """Socket wrapper that replays bytes already read with the HTTP headers."""

    def __init__(self, sock: socket.socket, rest: bytes) -> None:
        self._sock = sock
        self._rest = rest

    def recv(self, size: int) -> bytes:
        if self._rest:
            chunk, self._rest = self._rest[:size], self._rest[size:]
            return chunk
        return self._sock.recv(size)

    def sendall(self, data: bytes) -> None:
        self._sock.sendall(data)

    def settimeout(self, value: float | None) -> None:
        self._sock.settimeout(value)

    def shutdown(self, how: int) -> None:
        self._sock.shutdown(how)

    def close(self) -> None:
        self._sock.close()

    def setsockopt(self, *args) -> None:
        self._sock.setsockopt(*args)


def iter_packets(sock: socket.socket, key: bytes, iv: bytes, stop) -> object:
    reader = ChunkReader()
    while not stop.is_set():
        try:
            data = sock.recv(65536)
        except TimeoutError:
            continue
        except OSError:
            return
        if not data:
            return
        try:
            chunks = reader.feed(data)
        except ValueError as exc:
            raise PS3RPError(str(exc)) from exc
        for chunk in chunks:
            packet = parse_media_packet(chunk)
            if packet.magic[1] in (MAGIC_SHUTDOWN,):
                yield packet
                return
            if should_decrypt(packet.magic[1], packet.unk6, packet.unk8):
                packet.payload = decrypt_prefixed(packet.payload, key, iv)
                if packet.magic[1] in (MAGIC_H264, MAGIC_H264_B) and packet.payload[:1] not in (b"", b"\x00"):
                    raise PS3RPError("decrypted video did not start like an H.264 bitstream")
            yield packet


def open_pad(live: LiveSession) -> socket.socket:
    headers = [
        ("PREMO-Pad-Index", "1"),
        ("SessionID", live.info.session_id),
        ("PREMO-Auth", _auth(live)),
        ("Connection", "Keep-Alive"),
        ("Content-Length", str(PAD_BATCH * PAD_LEN)),
    ]
    sock = open_tcp(live.host, live.port, live.settings.connect_timeout)
    live.sockets.append(sock)
    send_request(sock, "POST", PAD_PATH, headers, host=_host_header(live.host, live.port))
    sock.settimeout(0.5)
    return sock


def resend_pad_headers(sock: socket.socket, live: LiveSession) -> None:
    headers = [
        ("PREMO-Pad-Index", "1"),
        ("SessionID", live.info.session_id),
        ("PREMO-Auth", _auth(live)),
        ("Connection", "Keep-Alive"),
        ("Content-Length", str(PAD_BATCH * PAD_LEN)),
    ]
    send_request(sock, "POST", PAD_PATH, headers, host=_host_header(live.host, live.port))


def pad_sender(sock: socket.socket, live: LiveSession, controls_fn, stop) -> None:
    chain = CbcChain(live.key, live.iv) if live.settings.resolved_encrypt_pad() else None
    event_id = 1
    started = time.monotonic()
    batch = 0
    last: Controls | None = None
    hz = live.settings.pad_hz
    while not stop.is_set():
        controls = controls_fn().clamped()
        if hz == 0 and last == controls:
            stop.wait(0.05)
            continue
        last = controls
        timestamp = int((time.monotonic() - started) * 1000 / 16)
        report = build_report(controls, event_id, timestamp)
        blob = chain.encrypt(report) if chain else report
        try:
            sock.sendall(blob)
        except OSError:
            return
        event_id += 1
        batch += 1
        if batch >= PAD_BATCH:
            try:
                _read_ack(sock, 80)
                resend_pad_headers(sock, live)
            except OSError:
                return
            except PS3RPError:
                return
            batch = 0
        stop.wait(1 / hz if hz else 0.05)


def _read_ack(sock: socket.socket, size: int) -> None:
    got = 0
    while got < size:
        chunk = sock.recv(size - got)
        if not chunk:
            raise PS3RPError("pad channel closed")
        got += len(chunk)
