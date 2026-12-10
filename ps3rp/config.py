"""Preferences and secret files under ~/.config/ps3-remote-play.

Secret files are mode 0600. Nothing in here prints key bytes.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

from ps3rp.crypto import RegistrationSecrets, StaticKeys
from ps3rp.errors import PS3RPError
from ps3rp.protocol import (
    AUDIO_BITRATES,
    BITRATES,
    FRAMERATES,
    PLATFORMS,
    RESOLUTIONS,
)

APP_DIR_NAME = "ps3-remote-play"


def config_dir() -> Path:
    override = os.environ.get("PS3RP_CONFIG_DIR")
    if override:
        path = Path(override)
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        base = Path(xdg) if xdg else Path.home() / ".config"
        path = base / APP_DIR_NAME
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def _secret_path(name: str) -> Path:
    return config_dir() / name


def _write_secret(path: Path, payload: str) -> None:
    path.write_text(payload)
    os.chmod(path, 0o600)


def _read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise PS3RPError(f"{path.name} is not valid JSON") from exc
    if not isinstance(data, dict):
        raise PS3RPError(f"{path.name} must be a JSON object")
    return data


def parse_hex(text: str, nbytes: int, label: str) -> bytes:
    cleaned = text.strip().lower().removeprefix("0x").replace(" ", "").replace(":", "")
    if cleaned == "":
        return b""
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise PS3RPError(f"{label} must be hex") from exc
    if len(raw) != nbytes:
        raise PS3RPError(f"{label} must be {nbytes} bytes ({nbytes * 2} hex digits)")
    return raw


@dataclass
class Settings:
    resolution: str = "480x272"
    bitrate: int = 512_000
    framerate: float = 30.0
    audio_bitrate: int = 128_000
    platform: str = "PSP"
    wan: bool = False
    encrypt_pad: bool | None = None
    scale: int = 2
    fullscreen: bool = False
    pad_hz: int = 30
    legacy_headers: bool = False
    connect_timeout: float = 5.0

    def resolved_encrypt_pad(self) -> bool:
        if self.encrypt_pad is None:
            return self.wan
        return bool(self.encrypt_pad)

    def validate(self) -> None:
        if self.resolution not in RESOLUTIONS:
            raise PS3RPError(
                "resolution must be one of " + ", ".join(RESOLUTIONS)
            )
        if int(self.bitrate) not in BITRATES:
            raise PS3RPError(
                "bitrate must be one of " + ", ".join(str(item) for item in BITRATES)
            )
        if float(self.framerate) not in FRAMERATES:
            raise PS3RPError(
                "framerate must be one of " + ", ".join(str(item) for item in FRAMERATES)
            )
        if int(self.audio_bitrate) not in AUDIO_BITRATES:
            raise PS3RPError("audio bitrate must be 72000, 128000, or 144000")
        if self.platform not in PLATFORMS:
            raise PS3RPError("platform must be one of " + ", ".join(PLATFORMS))
        if self.pad_hz < 0 or self.pad_hz > 60:
            raise PS3RPError("pad rate must be between 0 and 60")
        if self.scale < 1 or self.scale > 4:
            raise PS3RPError("scale must be 1, 2, 3, or 4")

    def to_json(self) -> dict:
        return asdict(self)

    @classmethod
    def from_json(cls, data: dict) -> Settings:
        known = {field for field in cls.__dataclass_fields__}
        settings = cls(**{key: value for key, value in data.items() if key in known})
        settings.bitrate = int(settings.bitrate)
        settings.framerate = float(settings.framerate)
        settings.audio_bitrate = int(settings.audio_bitrate)
        settings.pad_hz = int(settings.pad_hz)
        settings.scale = int(settings.scale)
        settings.connect_timeout = float(settings.connect_timeout)
        settings.validate()
        return settings


def load_settings() -> Settings:
    data = _read_json(config_dir() / "config.json")
    if not data:
        return Settings()
    return Settings.from_json(data)


def save_settings(settings: Settings) -> Path:
    settings.validate()
    path = config_dir() / "config.json"
    path.write_text(json.dumps(settings.to_json(), indent=2) + "\n")
    return path


def load_keys() -> StaticKeys:
    data = _read_json(_secret_path("keys.json"))
    if not data:
        return StaticKeys(b"", b"", b"")
    registration: dict[str, RegistrationSecrets] = {}
    raw_reg = data.get("registration") or {}
    if isinstance(raw_reg, dict):
        for kind, item in raw_reg.items():
            if not isinstance(item, dict):
                continue
            xor_key = parse_hex(str(item.get("xor_key", "")), 16, f"{kind} xor_key")
            iv_base = parse_hex(str(item.get("iv_base", "")), 16, f"{kind} iv_base")
            if xor_key and iv_base:
                registration[str(kind)] = RegistrationSecrets(xor_key, iv_base)
    nonce = str(data.get("nonce_xor", "") or "")
    return StaticKeys(
        skey0=parse_hex(str(data.get("skey0", "")), 16, "skey0"),
        skey1=parse_hex(str(data.get("skey1", "")), 16, "skey1"),
        skey2=parse_hex(str(data.get("skey2", "")), 16, "skey2"),
        nonce_xor=parse_hex(nonce, 16, "nonce_xor") or None,
        registration=registration,
    )


def save_keys(keys: StaticKeys) -> Path:
    def hx(raw: bytes) -> str:
        return raw.hex() if raw else ""

    payload = {
        "skey0": hx(keys.skey0),
        "skey1": hx(keys.skey1),
        "skey2": hx(keys.skey2),
        "nonce_xor": hx(keys.nonce_xor or b""),
        "registration": {
            kind: {"xor_key": hx(item.xor_key), "iv_base": hx(item.iv_base)}
            for kind, item in keys.registration.items()
        },
    }
    path = _secret_path("keys.json")
    _write_secret(path, json.dumps(payload, indent=2) + "\n")
    return path


def write_keys_template() -> Path:
    path = _secret_path("keys.json")
    if path.exists():
        return path
    save_keys(StaticKeys(b"", b"", b""))
    return path


def secret_mode_ok(path: Path) -> bool:
    if not path.exists():
        return False
    mode = stat.S_IMODE(path.stat().st_mode)
    return mode & 0o077 == 0
