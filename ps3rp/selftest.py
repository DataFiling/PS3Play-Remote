"""One local mock session. This is what CI runs end to end."""

from __future__ import annotations

import logging
import threading
import time

from ps3rp.config import Settings
from ps3rp.crypto import StaticKeys
from ps3rp.discovery import discover
from ps3rp.errors import PS3RPError
from ps3rp.mock import MockPS3
from ps3rp.pad import Controls
from ps3rp.pairing import Profile
from ps3rp.patterns import encode_solid, encode_tone
from ps3rp.player import Client
from ps3rp.protocol import mac_text


def run_self_test() -> str:
    """Discover a mock PS3, decode a frame, deliver Cross, and disconnect.

    The secrets below are synthetic. They are not firmware keys.
    """
    device_id = bytes(range(16))
    pkey = bytes(range(16, 32))
    keys = StaticKeys(
        skey0=bytes(range(32, 48)),
        skey1=bytes(range(48, 64)),
        skey2=bytes(range(64, 80)),
    )
    device_mac = bytes.fromhex("001122334455")
    ps3_mac = bytes.fromhex("aabbccddeeff")
    profile = Profile(
        name="mock",
        host="127.0.0.1",
        platform="PSP",
        owner="selftest",
        ps3_mac=mac_text(ps3_mac),
        ps3_nickname="Mock PS3",
        device_mac=mac_text(device_mac),
        device_id=device_id,
        pkey=pkey,
    )
    video = encode_solid((220, 30, 30))
    audio_payloads: list[bytes] = []
    audio_config = b""
    try:
        tone, audio_config = encode_tone()
        audio_payloads = [tone]
    except PS3RPError:
        audio_payloads = []
    mock = MockPS3(
        profile=profile,
        keys=keys,
        video_payloads=[video],
        audio_payloads=audio_payloads,
        audio_config=audio_config,
        encrypt_pad=True,
        frame_interval=0.01,
    )
    log_buffer = _capture_logs()
    port = mock.start()
    try:
        profile.port = port
        found = discover(
            timeout=1.2,
            ports=(port,),
            hosts=["127.0.0.1"],
            service_port=port,
        )
        if not any(item.nickname == "Mock PS3" for item in found):
            raise PS3RPError("mock console did not answer discovery")
        settings = Settings(bitrate=512_000, encrypt_pad=True, pad_hz=40, connect_timeout=3)
        client = Client(profile, settings, keys)
        thread = threading.Thread(target=client.run, daemon=True)
        thread.start()
        frame = _wait_frame(client, 12)
        rgb, width, height = frame
        _assert_red(rgb, width, height)
        client.set_controls(Controls(buttons={"cross"}))
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not mock.saw_button("cross"):
            time.sleep(0.02)
        if not mock.saw_button("cross"):
            raise PS3RPError("mock did not observe the Cross button")
        if audio_payloads and client.stats.audio_packets < 1:
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and client.stats.audio_packets < 1:
                time.sleep(0.02)
        client.request_stop()
        thread.join(timeout=5)
        if thread.is_alive():
            raise PS3RPError("client did not disconnect")
        if not mock.saw_term:
            raise PS3RPError("mock did not receive session-term")
        if not any(mode == "change-bitrate" for mode, _value in mock.ctrl):
            raise PS3RPError("mock did not receive a bitrate request")
        text = log_buffer.getvalue()
        for secret in (pkey, keys.skey0, keys.skey2, device_id):
            if secret.hex() in text:
                raise PS3RPError("a secret was written to the log")
        audio_note = "audio packets received" if client.stats.audio_packets else "no audio packets"
        return f"mock session ok ({width}x{height}, {audio_note})"
    finally:
        mock.stop()
        _release_logs(log_buffer)


def _wait_frame(client: Client, seconds: float):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if client.error:
            raise client.error
        frame = client.latest_frame()
        if frame:
            return frame
        time.sleep(0.02)
    raise PS3RPError("no video frame was decoded")


def _assert_red(rgb: bytes, width: int, height: int) -> None:
    index = ((height // 2) * width + (width // 2)) * 3
    red, green, blue = rgb[index], rgb[index + 1], rgb[index + 2]
    if red < 140 or red < green + 30 or red < blue + 30:
        raise PS3RPError(f"decoded frame was not the red test pattern ({red},{green},{blue})")


def _capture_logs():
    import io

    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setLevel(logging.DEBUG)
    logger = logging.getLogger("ps3rp")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    buffer.handler = handler  # type: ignore[attr-defined]
    return buffer


def _release_logs(buffer) -> None:
    logger = logging.getLogger("ps3rp")
    logger.removeHandler(buffer.handler)


