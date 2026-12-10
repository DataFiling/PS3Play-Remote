"""PC registration while a PS3 is showing a Register Device PIN.

The decompiled handler in sysconf_plugin (PsOldRemotePlay Ghidra notes, March
2026) parses text fields. For the PC menu entry it decrypts only from byte
0x1E0, the same 480-byte prefix PS4 Remote Play uses, and it expects
Client-Type VITA. The response is encrypted with the IV left after that
decrypt. The 8-byte value mixed into the IV is still unconfirmed on a
console. Earlier PIN trials returned 80029820, and they did not use this
body. This module tries a short PIN-derived list, three attempts at a time,
because the console ends registration after three failures.

Static XOR keys and IV bases come from the user's keys file. They are not
stored here.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone

from ps3rp.crypto import RegistrationSecrets, aes_decrypt, aes_encrypt, align16, registration_schedule
from ps3rp.errors import PS3RPError
from ps3rp.protocol import REGIST_PATH

PC_PREFIX = 0x1E0
ATTEMPTS_PER_RUN = 3
CLIENT_TYPE_FOR_PC_MENU = "VITA"


@dataclass(frozen=True)
class Attempt:
    name: str
    km: str
    iv: str
    newline: str
    why: str


# Best-supported reading of the firmware first. Nine entries, three per
# registration session.
ATTEMPTS: tuple[Attempt, ...] = (
    Attempt(
        "pc-km-u32be-iv-u64be",
        "pin-u32-be",
        "pin-u64-be",
        "\r\n",
        "PS4 uses the PIN as a 4-byte big-endian key prefix. The PS3 decompile loads an 8-byte big-endian PIN into the IV.",
    ),
    Attempt(
        "pc-km-ascii-iv-u64be",
        "pin-ascii",
        "pin-u64-be",
        "\r\n",
        "The PIN is eight decimal digits. Those digits, zero-padded to 16 bytes, are the other obvious key.",
    ),
    Attempt(
        "pc-km-u32be-iv-u32high",
        "pin-u32-be",
        "pin-u32-be-high",
        "\r\n",
        "Same PS4-shaped key, with the PIN in the first four bytes of the 8-byte IV mask.",
    ),
    Attempt(
        "pc-km-u32be-iv-ascii",
        "pin-u32-be",
        "pin-ascii",
        "\r\n",
        "IV mask is the eight ASCII digits on the TV.",
    ),
    Attempt(
        "pc-km-halves-iv-halves",
        "pin-halves",
        "pin-halves-u64",
        "\r\n",
        "The ad-hoc passphrase swaps the PIN halves. The same swap may feed the cipher.",
    ),
    Attempt(
        "pc-km-u32be-iv-zero",
        "pin-u32-be",
        "zeros",
        "\r\n",
        "Wired registration may leave the IV mask empty.",
    ),
    Attempt(
        "pc-km-u32be-iv-mac",
        "pin-u32-be",
        "client-mac",
        "\r\n",
        "A VAIO note points at a hardware id. The MAC is the id this PC actually has.",
    ),
    Attempt(
        "pc-km-u64be-iv-u64le",
        "pin-u64-be",
        "pin-u64-le",
        "\r\n",
        "Same numbers with the opposite endian, in case the decompiler swapped the load.",
    ),
    Attempt(
        "pc-lf-km-u32be-iv-u64be",
        "pin-u32-be",
        "pin-u64-be",
        "\n",
        "The decompiled request check includes a bare line feed. Same crypto as the first candidate.",
    ),
)


def explain_path() -> str:
    return (
        f"POST {REGIST_PATH} for a PC uses the published PC key schedule, "
        "a 480-byte prefix, and Client-Type, Client-Id, Client-Mac, and "
        f"Client-Nickname. The PC menu entry expects Client-Type {CLIENT_TYPE_FOR_PC_MENU}. "
        "`ps3rp register guide` tries nine PIN-derived candidates, three per "
        "registration session. The console stops after three failures (80029820). "
        "Static registration keys still come from keys.json."
    )


def _pin(pin: int) -> int:
    value = int(pin)
    if not 0 <= value <= 99_999_999:
        raise PS3RPError("PIN must be the number on the PS3 screen, up to 8 digits")
    return value


def _swapped(pin: int) -> int:
    text = f"{_pin(pin):08d}"
    return int(text[4:] + text[:4])


def key_material(kind: str, pin: int, mac: bytes) -> bytes:
    pin = _pin(pin)
    if kind == "pin-u32-be":
        return pin.to_bytes(4, "big") + bytes(12)
    if kind == "pin-ascii":
        return f"{pin:08d}".encode("ascii") + bytes(8)
    if kind == "pin-u64-be":
        return pin.to_bytes(8, "big") + bytes(8)
    if kind == "pin-halves":
        return _swapped(pin).to_bytes(4, "big") + bytes(12)
    raise PS3RPError(f"unknown key-material candidate {kind}")


def iv_context(kind: str, pin: int, mac: bytes) -> bytes:
    pin = _pin(pin)
    if kind == "pin-u64-be":
        return pin.to_bytes(8, "big")
    if kind == "pin-u64-le":
        return pin.to_bytes(8, "little")
    if kind == "pin-u32-be-high":
        return pin.to_bytes(4, "big") + bytes(4)
    if kind == "pin-ascii":
        return f"{pin:08d}".encode("ascii")
    if kind == "pin-halves-u64":
        return _swapped(pin).to_bytes(8, "big")
    if kind == "zeros":
        return bytes(8)
    if kind == "client-mac":
        if len(mac) != 6:
            raise PS3RPError("device MAC must be 6 bytes")
        return mac + bytes(2)
    raise PS3RPError(f"unknown IV candidate {kind}")


def registration_plaintext(device_id: bytes, mac: bytes, nickname: str) -> bytes:
    if len(device_id) != 16 or len(mac) != 6:
        raise PS3RPError("registration needs a 16-byte device id and a 6-byte MAC")
    nick = nickname.replace("\r", " ").replace("\n", " ")[:32] or "PC"
    text = (
        f"Client-Type: {CLIENT_TYPE_FOR_PC_MENU}\r\n"
        f"Client-Id: {device_id.hex()}\r\n"
        f"Client-Mac: {mac.hex()}\r\n"
        f"Client-Nickname: {nick}\r\n"
    )
    return text.encode("ascii")


def response_plaintext(pkey: bytes, ps3_mac: bytes, nickname: str) -> bytes:
    nick = nickname.replace("\r", " ").replace("\n", " ")[:32] or "PS3"
    text = (
        "AP-Name: PLAYSTATION(R)3\r\n"
        f"PS3-Mac: {ps3_mac.hex()}\r\n"
        f"PS3-Nickname: {nick}\r\n"
        "PREMO-KeyType: 0\r\n"
        f"PREMO-Key: {pkey.hex()}\r\n"
    )
    return text.encode("ascii")


def parse_fields(blob: bytes) -> dict[str, str]:
    text = blob.split(b"\x00", 1)[0].decode("utf-8", "replace")
    fields: dict[str, str] = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields[key.strip()] = value.strip()
    return fields


def build_pc_body(plaintext: bytes, key: bytes, iv: bytes) -> tuple[bytes, bytes]:
    ciphertext = aes_encrypt(align16(plaintext), key, iv)
    return (b"A" * PC_PREFIX) + ciphertext, ciphertext[-16:]


def derive(attempt: Attempt, pin: int, mac: bytes, secrets: RegistrationSecrets) -> tuple[bytes, bytes]:
    return registration_schedule(
        "PC",
        key_material(attempt.km, pin, mac),
        secrets,
        iv_context(attempt.iv, pin, mac),
    )


def open_pc_request(
    body: bytes,
    secrets: RegistrationSecrets,
    pin: int,
    mac: bytes,
    attempt_name: str,
) -> tuple[dict[str, str], bytes, bytes]:
    attempt = next((item for item in ATTEMPTS if item.name == attempt_name), None)
    if attempt is None:
        raise PS3RPError("unknown registration candidate")
    if len(body) < PC_PREFIX + 16:
        raise PS3RPError("registration body is shorter than the PC prefix")
    ciphertext = body[PC_PREFIX:]
    if len(ciphertext) % 16:
        raise PS3RPError("registration ciphertext is not block aligned")
    key, iv = derive(attempt, pin, mac, secrets)
    plain = aes_decrypt(ciphertext, key, iv)
    return parse_fields(plain), key, ciphertext[-16:]


def response_ciphertext(
    pkey: bytes,
    ps3_mac: bytes,
    nickname: str,
    secrets: RegistrationSecrets,
    pin: int,
    mac: bytes,
    attempt_name: str,
    iv_after_request: bytes,
) -> bytes:
    attempt = next(item for item in ATTEMPTS if item.name == attempt_name)
    key, _iv = derive(attempt, pin, mac, secrets)
    return aes_encrypt(align16(response_plaintext(pkey, ps3_mac, nickname)), key, iv_after_request)


def encode_request(body: bytes, host: str, newline: str) -> bytes:
    lines = [
        "POST /sce/premo/regist HTTP/1.1",
        f"Host: {host}",
        "User-Agent: premo/1.0.0 libhttp/1.0.0",
        "Accept: */*;q=0.01",
        "PREMO-Version: 0.3",
        "PREMO-Platform-Info: PC",
        "Connection: close",
        f"Content-Length: {len(body)}",
        "",
        "",
    ]
    return newline.join(lines).encode("ascii") + body


def error_code(headers: list[tuple[str, str]]) -> str:
    for _key, value in headers:
        cleaned = value.strip().lower()
        if len(cleaned) == 8 and all(char in "0123456789abcdef" for char in cleaned):
            return cleaned
    return ""


@dataclass
class GuideResult:
    saved: bool
    tried: list[str]
    next_index: int
    message: str
    log_path: str


def _paths():
    from ps3rp.config import config_dir

    root = config_dir()
    return root / "register-progress.json", root / "register-attempts.log"


def _load_state(path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _write_secret(path, text: str) -> None:
    path.write_text(text)
    os.chmod(path, 0o600)


def _append_log(path, line: str) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line.rstrip() + "\n")
    os.chmod(path, 0o600)


def _log_line(index: int, name: str, http: int | str, code: str, note: str = "") -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{stamp}\tindex={index}\tname={name}\thttp={http}\terror={code or '-'}\t{note}".rstrip()


def _remember(path, index: int, device_id: bytes, device_mac: bytes) -> None:
    _write_secret(
        path,
        json.dumps(
            {"next": index, "device_id": device_id.hex(), "device_mac": device_mac.hex()},
            indent=2,
        )
        + "\n",
    )


def run_guide(
    host: str,
    port: int,
    pin: int,
    secrets: RegistrationSecrets,
    *,
    nickname: str = "PC",
    device_mac: bytes | None = None,
    device_id: bytes | None = None,
    delay: float = 2.5,
    reset: bool = False,
    timeout: float = 5.0,
) -> GuideResult:
    """Try the next three candidates. A TCP failure does not advance the list."""
    state_path, log_path = _paths()
    state = {} if reset else _load_state(state_path)
    index = 0 if reset else int(state.get("next", 0))
    if device_id is None:
        raw = str(state.get("device_id", ""))
        device_id = bytes.fromhex(raw) if len(raw) == 32 else os.urandom(16)
    if device_mac is None:
        raw_mac = str(state.get("device_mac", ""))
        device_mac = bytes.fromhex(raw_mac) if len(raw_mac) == 12 else bytes([0x02]) + os.urandom(5)
    if len(device_id) != 16 or len(device_mac) != 6:
        raise PS3RPError("device id must be 16 bytes and device MAC 6 bytes")
    _remember(state_path, index, device_id, device_mac)
    if index >= len(ATTEMPTS):
        return GuideResult(
            False,
            [],
            index,
            "Every candidate has been tried. Run with --reset after a new PIN to start over.",
            str(log_path),
        )

    tried: list[str] = []
    message = ""
    saved = False
    while index < len(ATTEMPTS) and len(tried) < ATTEMPTS_PER_RUN:
        attempt = ATTEMPTS[index]
        try:
            parsed, http_status, code = _post_attempt(
                host, port, pin, secrets, attempt, device_id, device_mac, nickname, timeout
            )
        except PS3RPError as exc:
            _append_log(log_path, _log_line(index, attempt.name, "none", "", "connection-failed"))
            message = (
                f"Stopped on {attempt.name} before the PS3 answered ({exc}). "
                "That attempt was not counted. Fix the address and run the command again."
            )
            break
        tried.append(attempt.name)
        if parsed is not None:
            _save_success(parsed, device_id, device_mac, nickname, host, port)
            _append_log(log_path, _log_line(index, attempt.name, http_status, "", "saved"))
            saved = True
            index += 1
            message = (
                f"Registration succeeded on {attempt.name}. "
                "The pairing file now has the shared key. It was not printed."
            )
            break
        _append_log(log_path, _log_line(index, attempt.name, http_status, code or "80029820"))
        index += 1
        if len(tried) < ATTEMPTS_PER_RUN and index < len(ATTEMPTS):
            time.sleep(max(0.0, delay))
    if not message:
        message = (
            f"Tried {len(tried)} candidate(s). The PS3 allows 3 failures, then registration ends. "
            "Leave Register Device, open it again, note the new PIN, and run the same command "
            f"with that PIN. Next candidate index is {index} of {len(ATTEMPTS)}. "
            f"Send {log_path} back with the results."
        )
    _remember(state_path, index, device_id, device_mac)
    return GuideResult(saved, tried, index, message, str(log_path))


def _post_attempt(
    host: str,
    port: int,
    pin: int,
    secrets: RegistrationSecrets,
    attempt: Attempt,
    device_id: bytes,
    device_mac: bytes,
    nickname: str,
    timeout: float,
) -> tuple[dict[str, str] | None, int, str]:
    from ps3rp.http import open_tcp, read_http_message

    key, iv = derive(attempt, pin, device_mac, secrets)
    body, final_iv = build_pc_body(registration_plaintext(device_id, device_mac, nickname), key, iv)
    sock = open_tcp(host, port, timeout)
    try:
        sock.sendall(encode_request(body, f"{host}:{port}", attempt.newline))
        message = read_http_message(sock)
        if message.status != 200:
            return None, message.status, error_code(message.headers)
        length = int((message.header("Content-Length") or "0").strip() or "0")
        data = message.rest
        while len(data) < length:
            chunk = sock.recv(max(1, length - len(data)))
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    usable = len(data) - (len(data) % 16)
    if usable < 16:
        raise PS3RPError("registration response was not a full AES block")
    plain = aes_decrypt(data[:usable], key, final_iv)
    return parse_fields(plain), message.status, ""


def _save_success(
    fields: dict[str, str],
    device_id: bytes,
    device_mac: bytes,
    nickname: str,
    host: str,
    port: int,
) -> None:
    from ps3rp.pairing import Profile, upsert_profile
    from ps3rp.protocol import mac_text

    try:
        pkey = bytes.fromhex(fields.get("PREMO-Key", ""))
        ps3_mac = bytes.fromhex(fields.get("PS3-Mac", ""))
    except ValueError as exc:
        raise PS3RPError("the console accepted the body but the key fields were unreadable") from exc
    if len(pkey) != 16 or len(ps3_mac) != 6:
        raise PS3RPError("the console accepted the body but the key fields were unreadable")
    upsert_profile(
        Profile(
            name="registered-pc",
            host=host,
            port=port,
            platform="PC",
            owner=nickname,
            ps3_mac=mac_text(ps3_mac),
            ps3_nickname=fields.get("PS3-Nickname") or "PS3",
            device_mac=mac_text(device_mac),
            device_id=device_id,
            pkey=pkey,
        )
    )
