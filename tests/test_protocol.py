import pytest

from ps3rp.crypto import (
    RegistrationSecrets,
    StaticKeys,
    aes_decrypt,
    aes_encrypt,
    auth_token,
    registration_schedule,
    session_key_iv,
)
from ps3rp.errors import PS3RPError
from ps3rp.http import format_headers
from ps3rp.pad import axis_value, build_report, event_fields, pressed
from ps3rp.pad import Controls
from ps3rp.protocol import (
    MAGIC_AAC,
    MAGIC_H264,
    MAGIC_MPEG4,
    ChunkReader,
    build_media_packet,
    build_reply,
    format_chunk,
    parse_media_packet,
    parse_reply,
    should_decrypt,
    wol_magic,
)
from ps3rp.config import Settings
from ps3rp.crypto import CbcChain, decrypt_prefixed


def test_session_key_and_auth_roundtrip():
    pkey = bytes(range(16))
    nonce = bytes(range(16, 32))
    skey0 = bytes(range(32, 48))
    skey2 = bytes(range(64, 80))
    mac = bytes.fromhex("001122334455")
    key, iv = session_key_iv(pkey, nonce, skey0, skey2)
    token = auth_token(key, iv, mac)
    assert aes_decrypt(token, key, iv) == mac + bytes(10)
    assert "StaticKeys" in repr(StaticKeys(skey0, b"", skey2))
    assert skey0.hex() not in repr(StaticKeys(skey0, b"", skey2))


def test_media_chunk_survives_odd_slices():
    payload = bytes(range(40))
    packet = build_media_packet(MAGIC_MPEG4, payload, clock=90000, frame=3, unk6=1, unk8=0)
    blob = format_chunk(packet) + format_chunk(packet)
    reader = ChunkReader()
    found = []
    for size in (1, 3, 7, 8, 9, 5, 1000):
        while blob:
            piece, blob = blob[:size], blob[size:]
            found.extend(reader.feed(piece))
            if not blob:
                break
    assert found == [packet, packet]
    parsed = parse_media_packet(found[0])
    assert parsed.clock == 90000
    assert parsed.payload == payload
    assert should_decrypt(parsed.magic[1], parsed.unk6, parsed.unk8)


def test_h264_flag_and_aac_flag():
    assert should_decrypt(MAGIC_H264, 0x0401, 0)
    assert not should_decrypt(MAGIC_H264, 1, 0)
    assert should_decrypt(MAGIC_AAC, 0, 1)
    assert not should_decrypt(MAGIC_AAC, 0, 0)


def test_decrypt_resets_iv_per_packet():
    key = bytes(range(16))
    iv = bytes(range(16, 32))
    plain = b"\x00" + b"frame-bytes!!!!"  # 16 bytes, starts with 0x00
    encrypted = aes_encrypt(plain, key, iv)
    packet = build_media_packet(MAGIC_H264, encrypted, clock=1, unk6=0x0401)
    parsed = parse_media_packet(packet)
    assert decrypt_prefixed(parsed.payload, key, iv) == plain
    assert decrypt_prefixed(parsed.payload, key, iv) == plain


def test_pad_bits_axes_and_chain():
    report = build_report(Controls(buttons={"cross", "up"}, lx=0, ly=255), 7, 99)
    assert pressed(report, "cross")
    assert pressed(report, "up")
    assert not pressed(report, "circle")
    assert axis_value(report, "lx") == 0
    assert axis_value(report, "ly") == 255
    assert event_fields(report) == (7, 99)
    key = b"k" * 16
    iv = b"i" * 16
    sender = CbcChain(key, iv)
    receiver = CbcChain(key, iv)
    first = sender.encrypt(report)
    second = sender.encrypt(build_report(Controls(buttons={"circle"}), 8, 100))
    assert pressed(receiver.decrypt(first), "cross")
    assert pressed(receiver.decrypt(second), "circle")


def test_discovery_reply_and_wol():
    mac = bytes.fromhex("aabbccddeeff")
    packet = build_reply(mac, "Living Room", b"0123456789ab")
    console = parse_reply(packet, "192.168.1.20", 9293)
    assert console is not None
    assert console.mac == "aa:bb:cc:dd:ee:ff"
    assert console.nickname == "Living Room"
    assert console.npx == b"0123456789ab".hex()
    assert parse_reply(b"NOPE", "127.0.0.1", 1) is None
    assert len(wol_magic(mac)) == 102
    assert wol_magic(mac).startswith(b"\xff" * 6)


def test_settings_reject_unknown_resolution():
    with pytest.raises(PS3RPError):
        Settings(resolution="1920x1080").validate()


def test_registration_schedule_changes_with_context():
    secrets = RegistrationSecrets(xor_key=bytes(range(16)), iv_base=bytes(range(16, 32)))
    material = bytes(range(32, 48))
    key_a, iv_a = registration_schedule("PC", material, secrets, b"context!")
    key_b, iv_b = registration_schedule("PC", material, secrets, b"context?")
    assert key_a == key_b
    assert iv_a != iv_b
    phone_key, phone_iv = registration_schedule("Phone", material, secrets, b"context!")
    assert phone_key != key_a
    assert phone_iv[8:] != secrets.iv_base[8:]


def test_header_redaction():
    text = format_headers([("PREMO-Auth", "secret-token"), ("SessionID", "abc")])
    assert "secret-token" not in text
    assert "abc" in text
    assert "<redacted>" in text
