"""Pairing profiles and Open Remote Play export files.

An export.orp file is the config container written by Open Remote Play's
PSP homebrew. The header can also carry the three static session keys
(keys.orp). Imported secrets are stored under the config directory and
are not printed.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from pathlib import Path

from ps3rp.config import _read_json, _secret_path, _write_secret, parse_hex
from ps3rp.crypto import StaticKeys
from ps3rp.errors import PS3RPError
from ps3rp.protocol import DEFAULT_PORT, PLATFORMS, mac_bytes, mac_text

ORP_MAGIC = b"ORP"
HEADER_LEN = 64
DELETED = 0x10000000


@dataclass
class Profile:
    name: str
    host: str = ""
    port: int = DEFAULT_PORT
    platform: str = "PSP"
    owner: str = ""
    psn_login: str = ""
    ps3_mac: str = ""
    ps3_nickname: str = ""
    device_mac: str = ""
    device_id: bytes = b""
    pkey: bytes = b""

    def ready(self) -> bool:
        return (
            len(self.device_id) == 16
            and len(self.pkey) == 16
            and len(self.device_mac_bytes()) == 6
        )

    def device_mac_bytes(self) -> bytes:
        if not self.device_mac:
            return b""
        return mac_bytes(self.device_mac)

    def ps3_mac_bytes(self) -> bytes:
        if not self.ps3_mac:
            return b""
        return mac_bytes(self.ps3_mac)

    def public_dict(self) -> dict:
        ident = self.device_id.hex()
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "platform": self.platform,
            "owner": self.owner,
            "ps3_nickname": self.ps3_nickname,
            "ps3_mac": self.ps3_mac,
            "device_mac": self.device_mac,
            "device_id_tail": ident[-4:] if ident else "",
            "paired": self.ready(),
        }

    def __repr__(self) -> str:
        return f"Profile(name={self.name!r}, host={self.host!r}, paired={self.ready()})"


def _c_string(buf: bytes) -> str:
    return buf.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _fixed(text: str, size: int) -> bytes:
    raw = text.encode("utf-8")[: size - 1]
    return raw + bytes(size - len(raw))


def pack_orp(
    profiles: list[Profile],
    keys: StaticKeys | None = None,
    *,
    version: int = 2,
) -> bytes:
    """Build an ORP container the way a little-endian C compiler would."""
    header = bytearray(HEADER_LEN)
    header[0:3] = ORP_MAGIC
    header[3] = version
    if keys and keys.skey0:
        header[16:32] = keys.skey0
        header[32:48] = keys.skey1 or bytes(16)
        header[48:64] = keys.skey2
    body = bytearray()
    stride = 564 if version >= 2 else 436
    for profile in profiles:
        rec = bytearray(stride)
        struct.pack_into("<IH", rec, 0, 0, profile.port & 0xFFFF)
        rec[6:134] = _fixed(profile.host, 128)
        rec[134:262] = _fixed(profile.ps3_nickname, 128)
        if profile.ps3_mac:
            rec[262:268] = profile.ps3_mac_bytes()
        if profile.device_mac:
            rec[268:274] = profile.device_mac_bytes()
        if profile.device_id:
            rec[274:290] = profile.device_id[:16]
        rec[290:418] = _fixed(profile.owner, 128)
        if profile.pkey:
            rec[418:434] = profile.pkey[:16]
        if version >= 2:
            rec[434:562] = _fixed(profile.psn_login, 128)
        body += rec
    return bytes(header) + bytes(body)


def _stride(version: int, payload_len: int) -> int:
    candidates = (564, 562) if version >= 2 else (436, 434)
    for size in candidates:
        if payload_len % size == 0:
            return size
    raise PS3RPError("ORP file record size is not a known layout")


def parse_orp(blob: bytes) -> tuple[StaticKeys | None, list[Profile]]:
    if len(blob) < HEADER_LEN or blob[0:3] != ORP_MAGIC:
        raise PS3RPError("not an Open Remote Play file (missing ORP header)")
    version = blob[3]
    if version not in (1, 2):
        raise PS3RPError(f"unsupported ORP config version {version}")
    skey0, skey1, skey2 = blob[16:32], blob[32:48], blob[48:64]
    keys = None
    if any(skey0) or any(skey2):
        keys = StaticKeys(skey0=skey0, skey1=skey1, skey2=skey2)
    payload = blob[HEADER_LEN:]
    if not payload:
        return keys, []
    stride = _stride(version, len(payload))
    profiles: list[Profile] = []
    for offset in range(0, len(payload), stride):
        rec = payload[offset : offset + stride]
        flags, port = struct.unpack_from("<IH", rec, 0)
        if flags & DELETED:
            continue
        host = _c_string(rec[6:134])
        nickname = _c_string(rec[134:262])
        ps3_mac = rec[262:268]
        device_mac = rec[268:274]
        device_id = rec[274:290]
        owner = _c_string(rec[290:418])
        pkey = rec[418:434]
        psn = _c_string(rec[434:562]) if version >= 2 and len(rec) >= 562 else ""
        name = nickname or host or "ps3"
        profiles.append(
            Profile(
                name=name,
                host="" if not host or host == "0.0.0.0" else host,
                port=port or DEFAULT_PORT,
                owner=owner,
                psn_login=psn,
                ps3_mac=mac_text(ps3_mac) if any(ps3_mac) else "",
                ps3_nickname=nickname,
                device_mac=mac_text(device_mac) if any(device_mac) else "",
                device_id=bytes(device_id),
                pkey=bytes(pkey),
            )
        )
    return keys, profiles


def load_profiles() -> tuple[str, list[Profile]]:
    data = _read_json(_secret_path("pairing.json"))
    active = str(data.get("active", ""))
    profiles = [_profile_from_json(item) for item in data.get("profiles", [])]
    return active, profiles


def save_profiles(profiles: list[Profile], active: str | None = None) -> None:
    if active is None:
        active, _existing = load_profiles()
    if active and all(item.name != active for item in profiles) and profiles:
        active = profiles[0].name
    payload = {
        "active": active,
        "profiles": [_profile_to_json(item) for item in profiles],
    }
    _write_secret(_secret_path("pairing.json"), json.dumps(payload, indent=2) + "\n")


def upsert_profile(profile: Profile, *, make_active: bool = True) -> None:
    _active, profiles = load_profiles()
    profiles = [item for item in profiles if item.name != profile.name]
    profiles.append(profile)
    save_profiles(profiles, profile.name if make_active else _active)


def active_profile() -> Profile | None:
    active, profiles = load_profiles()
    for item in profiles:
        if item.name == active:
            return item
    return profiles[0] if profiles else None


def import_orp(path: Path, *, import_keys: bool = True) -> tuple[int, bool]:
    keys, profiles = parse_orp(path.read_bytes())
    if not profiles and keys is None:
        raise PS3RPError("ORP file had no pairing records and no static keys")
    for profile in profiles:
        if not profile.name:
            profile.name = "ps3"
        upsert_profile(profile)
    wrote_keys = False
    if import_keys and keys and keys.session_ready():
        current = _current_keys()
        current.skey0 = keys.skey0
        current.skey1 = keys.skey1
        current.skey2 = keys.skey2
        from ps3rp.config import save_keys

        save_keys(current)
        wrote_keys = True
    return len(profiles), wrote_keys


def _current_keys() -> StaticKeys:
    from ps3rp.config import load_keys

    return load_keys()


def import_pairing_json(path: Path) -> Profile:
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise PS3RPError("pairing file is not valid JSON") from exc
    if isinstance(data, dict) and "profiles" in data:
        raise PS3RPError("pass a single profile object, not the whole pairing store")
    profile = _profile_from_json(data)
    if not profile.ready():
        raise PS3RPError("pairing JSON needs device_id, device_mac, and pkey")
    upsert_profile(profile)
    return profile


def _profile_to_json(profile: Profile) -> dict:
    return {
        "name": profile.name,
        "host": profile.host,
        "port": profile.port,
        "platform": profile.platform,
        "owner": profile.owner,
        "psn_login": profile.psn_login,
        "ps3_mac": profile.ps3_mac,
        "ps3_nickname": profile.ps3_nickname,
        "device_mac": profile.device_mac,
        "device_id": profile.device_id.hex(),
        "pkey": profile.pkey.hex(),
    }


def _profile_from_json(data: dict) -> Profile:
    if not isinstance(data, dict):
        raise PS3RPError("pairing entry must be an object")
    platform = str(data.get("platform", "PSP") or "PSP")
    if platform not in PLATFORMS:
        raise PS3RPError("platform must be PSP, Phone, PC, or VITA")
    return Profile(
        name=str(data.get("name") or data.get("ps3_nickname") or "ps3"),
        host=str(data.get("host", "")),
        port=int(data.get("port", DEFAULT_PORT) or DEFAULT_PORT),
        platform=platform,
        owner=str(data.get("owner", "")),
        psn_login=str(data.get("psn_login", "")),
        ps3_mac=str(data.get("ps3_mac", "")),
        ps3_nickname=str(data.get("ps3_nickname", "")),
        device_mac=str(data.get("device_mac", "")),
        device_id=parse_hex(str(data.get("device_id", "")), 16, "device_id"),
        pkey=parse_hex(str(data.get("pkey", "")), 16, "pkey"),
    )
