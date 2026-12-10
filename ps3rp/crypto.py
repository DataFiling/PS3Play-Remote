"""Session crypto for PREMO.

Static keys and per-console secrets are arguments. This module does not
embed firmware constants. AES-128-CBC matches the historical client: one
block is encrypted for the auth token, media frames reset the IV every
packet, and the pad channel keeps a running IV.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ps3rp.errors import PS3RPError
from ps3rp.protocol import BITRATE_TAG, TERM_TAG


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise PS3RPError("cannot mix values of different lengths")
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def _cipher(key: bytes, iv: bytes, encrypt: bool) -> bytes:
    if len(key) != 16 or len(iv) != 16:
        raise PS3RPError("AES-128 needs a 16-byte key and IV")
    if encrypt:
        transform = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    else:
        transform = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return transform


def aes_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    if not data or len(data) % 16:
        raise PS3RPError("plaintext must be a positive multiple of 16 bytes")
    transform = _cipher(key, iv, True)
    return transform.update(data) + transform.finalize()


def aes_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    if not data or len(data) % 16:
        raise PS3RPError("ciphertext must be a positive multiple of 16 bytes")
    transform = _cipher(key, iv, False)
    return transform.update(data) + transform.finalize()


def align16(data: bytes) -> bytes:
    extra = (-len(data)) % 16
    if not extra:
        return data
    return data + bytes(extra)


def decrypt_prefixed(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt the leading whole blocks and leave a short tail unchanged."""
    usable = len(data) - (len(data) % 16)
    if usable == 0:
        return data
    return aes_decrypt(data[:usable], key, iv) + data[usable:]


def session_key_iv(pkey: bytes, nonce: bytes, skey0: bytes, skey2: bytes, nonce_xor: bytes | None = None) -> tuple[bytes, bytes]:
    if len(pkey) != 16 or len(nonce) != 16 or len(skey0) != 16 or len(skey2) != 16:
        raise PS3RPError("session secrets must be 16 bytes each")
    mask = skey2 if nonce_xor is None else nonce_xor
    if len(mask) != 16:
        raise PS3RPError("nonce mask must be 16 bytes")
    return xor_bytes(pkey, skey0), xor_bytes(nonce, mask)


def control_key(stream_key: bytes, tag: bytes) -> bytes:
    mixed = bytearray(stream_key)
    for index, value in enumerate(tag[:4]):
        mixed[index] ^= value
    return bytes(mixed)


def auth_plaintext(mac: bytes) -> bytes:
    if len(mac) != 6:
        raise PS3RPError("device MAC must be 6 bytes")
    return mac + bytes(10)


def auth_token(stream_key: bytes, iv: bytes, mac: bytes, tag: bytes | None = None) -> bytes:
    key = control_key(stream_key, tag) if tag else stream_key
    return aes_encrypt(auth_plaintext(mac), key, iv)


def auth_token_b64(stream_key: bytes, iv: bytes, mac: bytes, tag: bytes | None = None) -> str:
    return base64.b64encode(auth_token(stream_key, iv, mac, tag)).decode("ascii")


def describe_auth_tag(tag: bytes | None) -> str:
    if tag is None:
        return "stream"
    if tag == BITRATE_TAG:
        return "bitrate"
    if tag == TERM_TAG:
        return "terminate"
    return "control"


class CbcChain:
    """AES-CBC whose IV carries from one block group to the next."""

    def __init__(self, key: bytes, iv: bytes) -> None:
        self.key = key
        self.iv = iv

    def encrypt(self, data: bytes) -> bytes:
        out = aes_encrypt(data, self.key, self.iv)
        self.iv = out[-16:]
        return out

    def decrypt(self, data: bytes) -> bytes:
        out = aes_decrypt(data, self.key, self.iv)
        self.iv = data[-16:]
        return out


@dataclass
class RegistrationSecrets:
    xor_key: bytes
    iv_base: bytes


@dataclass
class StaticKeys:
    """User-supplied key file. Fields stay out of logs via redacted_repr."""

    skey0: bytes
    skey1: bytes
    skey2: bytes
    nonce_xor: bytes | None = None
    registration: dict[str, RegistrationSecrets] = field(default_factory=dict)

    def session_ready(self) -> bool:
        return len(self.skey0) == 16 and len(self.skey2) == 16

    def require_session(self) -> None:
        if not self.session_ready():
            raise PS3RPError(
                "Static session keys are missing. Import keys.orp or fill "
                "~/.config/ps3-remote-play/keys.json. See the README. "
                "The key values are not included with this program."
            )

    def __repr__(self) -> str:
        return (
            "StaticKeys("
            f"skey0={'set' if self.skey0 else 'missing'}, "
            f"skey1={'set' if self.skey1 else 'missing'}, "
            f"skey2={'set' if self.skey2 else 'missing'}, "
            f"registration={sorted(self.registration)})"
        )


def registration_schedule(
    kind: str,
    key_material: bytes,
    secrets: RegistrationSecrets,
    context: bytes,
) -> tuple[bytes, bytes]:
    """Derive the registration AES key and IV.

    The formulas are the ones published from firmware disassembly. The XOR
    key, IV base, key material, and 8-byte context all come from the user.
    PSP, Phone, and PC are the three schedules that research described.
    """
    if kind not in {"PSP", "Phone", "PC"}:
        raise PS3RPError("registration is implemented for PSP, Phone, and PC types")
    if len(key_material) != 16 or len(secrets.xor_key) != 16 or len(secrets.iv_base) != 16:
        raise PS3RPError("registration key material must be 16 bytes")
    if len(context) != 8:
        raise PS3RPError("registration IV context must be 8 bytes")
    key = bytearray(16)
    iv = bytearray(secrets.iv_base)
    if kind == "Phone":
        for index in range(16):
            key[index] = ((key_material[index] - index - 0x28) & 0xFF) ^ secrets.xor_key[index]
        for index in range(8):
            iv[8 + index] ^= context[index]
    else:
        subtract = 0x25 if kind == "PSP" else 0x2B
        for index in range(16):
            key[index] = ((key_material[index] ^ secrets.xor_key[index]) - index - subtract) & 0xFF
        for index in range(8):
            iv[index] ^= context[index]
    return bytes(key), bytes(iv)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    raw = "".join(text.split())
    raw += "=" * ((4 - len(raw) % 4) % 4)
    try:
        return base64.b64decode(raw, validate=False)
    except Exception as exc:
        raise PS3RPError("a PREMO field was not valid base64") from exc
