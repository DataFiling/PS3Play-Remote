"""In-process PS3 stand-in for tests and the local demo.

It speaks discovery, the session handshake, encrypted media chunks, pad
reports, and the experimental registration body. It is not a firmware
image and it does not contain Sony keys. The test passes the same
synthetic secrets to the client and to this server.
"""

from __future__ import annotations

import base64
import socket
import threading
import time
from dataclasses import dataclass, field

from ps3rp.crypto import (
    CbcChain,
    RegistrationSecrets,
    StaticKeys,
    aes_decrypt,
    aes_encrypt,
    align16,
    auth_plaintext,
    b64d,
    control_key,
    session_key_iv,
)
from ps3rp.http import read_exact, read_http_message, send_response
from ps3rp.pad import pressed
from ps3rp.protocol import (
    AUDIO_PATH,
    CTRL_PATH,
    MAGIC_AAC,
    MAGIC_MPEG4,
    MAGIC_SHUTDOWN,
    PAD_BATCH,
    PAD_LEN,
    PAD_PATH,
    REGIST_PATH,
    SESSION_PATH,
    VIDEO_PATH,
    BITRATE_TAG,
    TERM_TAG,
    build_media_packet,
    build_reply,
    format_chunk,
)
from ps3rp.pairing import Profile


ACK = (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" + b" " * 80)[:80]


@dataclass
class MockPS3:
    profile: Profile
    keys: StaticKeys
    video_payloads: list[bytes] = field(default_factory=list)
    audio_payloads: list[bytes] = field(default_factory=list)
    audio_config: bytes = b""
    video_codec: str = "M4V"
    audio_codec: str = "M4A"
    encrypt_pad: bool = False
    reg_secrets: dict[str, RegistrationSecrets] = field(default_factory=dict)
    reg_context: bytes = b""
    reg_pin: int = 0
    reg_accept: str = ""
    reg_device_id: bytes = b""
    reg_device_mac: bytes = b""
    issued_pkey: bytes = b"\x11" * 16
    frame_interval: float = 0.02

    def __post_init__(self) -> None:
        self.port = 0
        self.pad_reports: list[bytes] = []
        self.ctrl: list[tuple[str, str]] = []
        self.saw_term = False
        self.sessions: dict[str, dict] = {}
        self.requests: list[str] = []
        self._stop = threading.Event()
        self._streams = threading.Event()
        self._threads: list[threading.Thread] = []
        self._tcp: socket.socket | None = None
        self._udp: socket.socket | None = None
        self._lock = threading.Lock()
        self._counter = 0
        self.reg_failures = 0
        self.reg_locked = False

    def reset_registration(self) -> None:
        """Simulate leaving and re-entering Register Device. The 3-failure lock resets."""
        self.reg_failures = 0
        self.reg_locked = False

    def start(self) -> int:
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(16)
        tcp.settimeout(0.2)
        self.port = tcp.getsockname()[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.bind(("127.0.0.1", self.port))
        udp.settimeout(0.2)
        self._tcp = tcp
        self._udp = udp
        self._threads = [
            threading.Thread(target=self._tcp_loop, name="mock-tcp", daemon=True),
            threading.Thread(target=self._udp_loop, name="mock-udp", daemon=True),
        ]
        for thread in self._threads:
            thread.start()
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            try:
                probe = socket.create_connection(("127.0.0.1", self.port), 0.2)
                probe.close()
                break
            except OSError:
                time.sleep(0.01)
        return self.port

    def stop(self) -> None:
        self._stop.set()
        self._streams.set()
        for sock in (self._tcp, self._udp):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        for thread in self._threads:
            thread.join(timeout=2)

    def saw_button(self, name: str) -> bool:
        with self._lock:
            return any(pressed(report, name) for report in self.pad_reports)

    def _udp_loop(self) -> None:
        assert self._udp is not None
        mac = self.profile.ps3_mac_bytes() or b"\xaa\xbb\xcc\xdd\xee\xff"
        nick = self.profile.ps3_nickname or "Mock PS3"
        packet = build_reply(mac, nick, b"mock-npx-id!")
        while not self._stop.is_set():
            try:
                data, addr = self._udp.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                return
            if data.startswith(b"SRCH"):
                try:
                    self._udp.sendto(packet, addr)
                except OSError:
                    return

    def _tcp_loop(self) -> None:
        assert self._tcp is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(0.3)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            message = read_http_message(conn)
            with self._lock:
                self.requests.append(f"{message.method} {message.target}")
            path = message.target
            if path == SESSION_PATH and message.method == "GET":
                self._session(conn, message)
            elif path == CTRL_PATH:
                self._ctrl(conn, message)
            elif path == VIDEO_PATH:
                self._media(conn, message, video=True)
            elif path == AUDIO_PATH:
                self._media(conn, message, video=False)
            elif path == PAD_PATH:
                self._pad(conn, message)
            elif path == REGIST_PATH:
                self._regist(conn, message)
            else:
                send_response(conn, 404, "Not Found", [("Connection", "close")], b"")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _refuse(self, conn: socket.socket, status: int = 403) -> None:
        send_response(
            conn,
            status,
            "Forbidden",
            [
                ("Connection", "close"),
                ("Content-Length", "0"),
                ("PREMO-Application-Reason", "80029820"),
            ],
        )

    def _identity_ok(self, message) -> bool:
        try:
            pspid = b64d(message.header("PREMO-PSPID"))
        except Exception:
            return False
        return pspid == self.profile.device_id

    def _open_session(self) -> tuple[str, dict]:
        self._counter += 1
        sid = f"{self._counter:016x}"
        nonce = bytes((self._counter * 17 + index) & 0xFF for index in range(16))
        key, iv = session_key_iv(
            self.profile.pkey,
            nonce,
            self.keys.skey0,
            self.keys.skey2,
            self.keys.nonce_xor,
        )
        record = {"nonce": nonce, "key": key, "iv": iv, "id": sid}
        self.sessions[sid] = record
        self._streams.clear()
        return sid, record

    def _auth_kind(self, token: str, record: dict) -> str:
        if not token:
            return ""
        try:
            raw = b64d(token)
        except Exception:
            return ""
        mac = self.profile.device_mac_bytes()
        expect = auth_plaintext(mac)
        for tag, name in ((None, "stream"), (BITRATE_TAG, "bitrate"), (TERM_TAG, "terminate")):
            key = control_key(record["key"], tag) if tag else record["key"]
            try:
                plain = aes_decrypt(raw, key, record["iv"])
            except Exception:
                continue
            if plain == expect:
                return name
        return ""

    def _require_stream(self, message, *, auth: bool) -> dict | None:
        sid = message.header("SessionID")
        record = self.sessions.get(sid)
        if record is None:
            return None
        if auth and self._auth_kind(message.header("PREMO-Auth"), record) == "":
            return None
        return record

    def _session(self, conn: socket.socket, message) -> None:
        if not self._identity_ok(message):
            self._refuse(conn)
            return
        sid, record = self._open_session()
        resolution = message.header("PREMO-Video-Resolution") or "480x272"
        bitrate = message.header("PREMO-Video-Bitrate") or "512000"
        framerate = message.header("PREMO-Video-Framerate") or "30"
        allowed_res = {"320x240", "432x240", "480x272", "852x480"}
        if resolution not in allowed_res:
            resolution = "480x272"
        headers = [
            ("SessionID", sid),
            ("Connection", "close"),
            ("Content-Length", "0"),
            ("PREMO-Version", "0.3"),
            ("PREMO-PS3-Nickname", base64.b64encode((self.profile.ps3_nickname or "Mock PS3").encode()).decode()),
            ("PREMO-Video-Codec", self.video_codec),
            ("PREMO-Video-Resolution", resolution),
            ("PREMO-Video-Bitrate", bitrate),
            ("PREMO-Video-Framerate", framerate),
            ("PREMO-Video-ClockFrequency", "90000"),
            ("PREMO-Exec-Mode", "VSH"),
            ("PREMO-Audio-Codec", self.audio_codec),
            ("PREMO-Audio-SamplingRate", "48000"),
            ("PREMO-Audio-Channels", "2"),
            ("PREMO-Audio-Bitrate", "128000"),
            ("PREMO-Audio-ClockFrequency", "90000"),
            ("PREMO-Pad-Complete", "on"),
            ("PREMO-Trans-Mode", "peer"),
            ("PREMO-Nonce", base64.b64encode(record["nonce"]).decode()),
        ]
        if self.audio_config:
            headers.append(("PREMO-Audio-Config", self.audio_config.hex()))
        send_response(conn, 200, "OK", headers)

    def _ctrl(self, conn: socket.socket, message) -> None:
        record = self._require_stream(message, auth=True)
        if record is None:
            self._refuse(conn)
            return
        mode = message.header("Mode")
        bitrate = message.header("Bitrate")
        kind = self._auth_kind(message.header("PREMO-Auth"), record)
        with self._lock:
            self.ctrl.append((mode, bitrate or kind))
        if mode == "session-term":
            self.saw_term = True
            self._streams.set()
        send_response(conn, 200, "OK", [("Connection", "close"), ("Content-Length", "0"), ("SessionID", record["id"])])

    def _media(self, conn: socket.socket, message, *, video: bool) -> None:
        record = self._require_stream(message, auth=True)
        if record is None:
            self._refuse(conn)
            return
        send_response(
            conn,
            200,
            "OK",
            [("SessionID", record["id"]), ("Connection", "close")],
        )
        payloads = self.video_payloads if video else self.audio_payloads
        magic = MAGIC_MPEG4 if video else MAGIC_AAC
        unk6 = 0x0001 if video else 0
        unk8 = 0 if video else 1
        if not payloads:
            payloads = [b"\x00" * 32]
        index = 0
        clock = 0
        while not self._stop.is_set() and not self._streams.is_set():
            plain = align16(payloads[index % len(payloads)])
            encrypted = aes_encrypt(plain, record["key"], record["iv"])
            packet = build_media_packet(magic, encrypted, clock=clock, frame=index, unk6=unk6, unk8=unk8)
            try:
                conn.sendall(format_chunk(packet))
            except OSError:
                return
            index += 1
            clock += 3000
            if self.frame_interval:
                time.sleep(self.frame_interval)
        packet = build_media_packet(MAGIC_SHUTDOWN, b"", clock=clock, frame=index)
        try:
            conn.sendall(format_chunk(packet))
        except OSError:
            pass

    def _pad(self, conn: socket.socket, message) -> None:
        record = self._require_stream(message, auth=False)
        if record is None:
            self._refuse(conn)
            return
        rest = message.rest
        chain = CbcChain(record["key"], record["iv"]) if self.encrypt_pad else None
        while not self._stop.is_set():
            for _ in range(PAD_BATCH):
                block, rest = self._take(conn, PAD_LEN, rest)
                if block is None:
                    return
                report = chain.decrypt(block) if chain else block
                with self._lock:
                    self.pad_reports.append(report)
            try:
                conn.sendall(ACK)
            except OSError:
                return
            try:
                message = read_http_message(conn, rest)
            except Exception:
                return
            rest = message.rest
            if self._require_stream(message, auth=False) is None:
                return

    def _take(self, conn: socket.socket, size: int, rest: bytes) -> tuple[bytes | None, bytes]:
        while len(rest) < size and not self._stop.is_set():
            try:
                chunk = conn.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                return None, rest
            if not chunk:
                return None, rest
            rest += chunk
        if len(rest) < size:
            return None, rest
        return rest[:size], rest[size:]

    def _regist(self, conn: socket.socket, message) -> None:
        from ps3rp.register import open_pc_request, response_ciphertext

        if self.reg_locked or not self.reg_accept or "PC" not in self.reg_secrets:
            self._reg_error(conn, "80029820")
            return
        length = int((message.header("Content-Length") or "0").strip() or "0")
        try:
            body, _rest = read_exact(conn, length, message.rest)
        except Exception:
            self._reg_error(conn, "80029821")
            return
        try:
            fields, _key, final_iv = open_pc_request(
                body,
                self.reg_secrets["PC"],
                self.reg_pin,
                self.reg_device_mac,
                self.reg_accept,
            )
            device_id = bytes.fromhex(fields.get("Client-Id", ""))
            mac = bytes.fromhex(fields.get("Client-Mac", ""))
        except Exception:
            self._fail_reg(conn)
            return
        if (
            fields.get("Client-Type") != "VITA"
            or device_id != self.reg_device_id
            or mac != self.reg_device_mac
        ):
            self._fail_reg(conn)
            return
        nickname = fields.get("Client-Nickname") or "Mock PS3"
        sealed = response_ciphertext(
            self.issued_pkey,
            self.profile.ps3_mac_bytes() or b"\xaa" * 6,
            nickname,
            self.reg_secrets["PC"],
            self.reg_pin,
            self.reg_device_mac,
            self.reg_accept,
            final_iv,
        )
        send_response(
            conn,
            200,
            "OK",
            [
                ("Connection", "close"),
                ("Content-Length", f"{len(sealed):10d}"),
                ("PREMO-Version", "0.3"),
            ],
            sealed,
        )

    def _fail_reg(self, conn: socket.socket) -> None:
        self.reg_failures += 1
        if self.reg_failures >= 3:
            self.reg_locked = True
        self._reg_error(conn, "80029820")

    def _reg_error(self, conn: socket.socket, code: str) -> None:
        send_response(
            conn,
            403,
            "Forbidden",
            [
                ("Connection", "close"),
                ("Pragma", "no-cache"),
                ("Content-Length", "0"),
                ("PREMO-Version", "0.3"),
                ("PREMO-Application-Reason", code),
            ],
        )
