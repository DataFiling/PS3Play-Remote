"""Registration request body.

Public research (through early 2026) can derive the AES key once four
inputs are known, and still does not know where the 8-byte IV context
comes from on a real console. This module implements that published
schedule and a documented plaintext so the round-trip can be tested.
It does not claim a retail PS3 will accept the body.
"""

from __future__ import annotations

from ps3rp.crypto import (
    RegistrationSecrets,
    aes_decrypt,
    aes_encrypt,
    align16,
    b64e,
    registration_schedule,
)
from ps3rp.errors import PS3RPError
from ps3rp.protocol import REGIST_PATH

KIND_BYTE = {"PSP": 0, "Phone": 1, "PC": 2}


def pack_request(kind: str, device_id: bytes, mac: bytes, nickname: str) -> bytes:
    if kind not in KIND_BYTE:
        raise PS3RPError("registration type must be PSP, Phone, or PC")
    if len(device_id) != 16 or len(mac) != 6:
        raise PS3RPError("registration needs a 16-byte device id and a 6-byte MAC")
    nick = nickname.encode("utf-8")[:48]
    return bytes((KIND_BYTE[kind], len(nick))) + nick + device_id + mac


def unpack_request(data: bytes) -> tuple[str, bytes, bytes, str]:
    if len(data) < 2:
        raise PS3RPError("registration body is empty")
    kind_byte, nick_len = data[0], data[1]
    kind = next((name for name, value in KIND_BYTE.items() if value == kind_byte), "")
    if not kind:
        raise PS3RPError("registration body has an unknown device type")
    if len(data) < 2 + nick_len + 22:
        raise PS3RPError("registration body was truncated")
    nick = data[2 : 2 + nick_len].decode("utf-8", "replace")
    rest = data[2 + nick_len :]
    device_id, mac = rest[:16], rest[16:22]
    return kind, device_id, mac, nick


def pack_response(pkey: bytes, ps3_mac: bytes, nickname: str) -> bytes:
    nick = nickname.encode("utf-8")[:48]
    return bytes((len(nick),)) + nick + pkey + ps3_mac


def unpack_response(data: bytes) -> tuple[bytes, bytes, str]:
    if not data:
        raise PS3RPError("empty registration response")
    nick_len = data[0]
    if len(data) < 1 + nick_len + 22:
        raise PS3RPError("registration response was truncated")
    nick = data[1 : 1 + nick_len].decode("utf-8", "replace")
    rest = data[1 + nick_len :]
    return rest[:16], rest[16:22], nick


def seal(plaintext: bytes, key: bytes, iv: bytes, key_material: bytes) -> bytes:
    """Encrypt, then append the 16-byte key material in the clear.

    Phone registration is described as doing this. PSP and PC may not.
    The trailing material is how this client and the mock agree on the
    key. A real console may expect a different arrangement.
    """
    return aes_encrypt(align16(plaintext), key, iv) + key_material


def open_sealed(body: bytes, secrets: RegistrationSecrets, context: bytes, kind: str) -> tuple[bytes, bytes]:
    if len(body) < 32:
        raise PS3RPError("registration response is too short")
    key_material, ciphertext = body[-16:], body[:-16]
    if len(ciphertext) % 16:
        raise PS3RPError("registration ciphertext is not block aligned")
    key, iv = registration_schedule(kind, key_material, secrets, context)
    plain = aes_decrypt(ciphertext, key, iv)
    return plain, key_material


def request_headers(kind: str) -> list[tuple[str, str]]:
    return [
        ("PREMO-Version", "0.3"),
        ("PREMO-Platform-Info", kind),
        ("Connection", "close"),
    ]


def explain_path() -> str:
    return (
        f"POST {REGIST_PATH} uses the published PSP/Phone/PC key schedule. "
        "You must supply the 16-byte key material and the 8-byte IV context. "
        "Those values are not in this program. As of the March 2026 public "
        "write-ups, the context byte string is still unidentified, and consoles "
        "answer with 80029820. Import a PSP export if you need a session that "
        "the historical client could actually open."
    )


def response_pkey_b64(pkey: bytes) -> str:
    return b64e(pkey)


def perform_registration(
    host: str,
    port: int,
    kind: str,
    device_id: bytes,
    mac: bytes,
    nickname: str,
    secrets: RegistrationSecrets,
    key_material: bytes,
    context: bytes,
    timeout: float = 5.0,
) -> tuple[bytes, bytes, str]:
    """POST a registration and return (pkey, ps3_mac, nickname).

    Success here means the peer decrypted our body. A retail PS3 will still
    reject the request until the real 8-byte context is known.
    """
    from ps3rp.http import open_tcp, read_http_message

    plain = pack_request(kind, device_id, mac, nickname)
    key, iv = registration_schedule(kind, key_material, secrets, context)
    body = seal(plain, key, iv, key_material)
    sock = open_tcp(host, port, timeout)
    try:
        from ps3rp.http import send_request

        send_request(
            sock,
            "POST",
            REGIST_PATH,
            request_headers(kind) + [("Content-Length", str(len(body)))],
            body,
            host=f"{host}:{port}",
        )
        message = read_http_message(sock)
        if message.status != 200:
            reason = message.header("PREMO-Application-Reason") or str(message.status)
            raise PS3RPError(f"registration was refused ({reason})")
        length = int(message.header("Content-Length") or "0")
        data = message.rest
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    if len(data) < length:
        raise PS3RPError("registration response was truncated")
    opened, _material = open_sealed(data[:length], secrets, context, kind)
    pkey, ps3_mac, nick = unpack_response(opened)
    return pkey, ps3_mac, nick
