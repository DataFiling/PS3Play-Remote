import os
import stat

from ps3rp.config import Settings, save_keys
from ps3rp.crypto import RegistrationSecrets, StaticKeys
from ps3rp.mock import MockPS3
from ps3rp.pairing import Profile, active_profile
from ps3rp.protocol import mac_text
from ps3rp.register import ATTEMPTS, encode_request, iv_context, key_material, run_guide


PIN = 12345678
MAC = bytes.fromhex("102030405060")
DEVICE_ID = bytes(range(16))


def _secrets() -> RegistrationSecrets:
    return RegistrationSecrets(xor_key=bytes(range(16)), iv_base=bytes(range(16, 32)))


def _mock(tmp_path, monkeypatch, accept: str) -> MockPS3:
    monkeypatch.setenv("PS3RP_CONFIG_DIR", str(tmp_path))
    save_keys(StaticKeys(b"\x01" * 16, b"\x02" * 16, b"\x03" * 16, registration={"PC": _secrets()}))
    ps3 = bytes.fromhex("aabbccddeeff")
    profile = Profile(
        name="reg",
        ps3_mac=mac_text(ps3),
        ps3_nickname="Mock PS3",
        device_mac=mac_text(MAC),
        device_id=DEVICE_ID,
        pkey=b"\x00" * 16,
    )
    mock = MockPS3(
        profile=profile,
        keys=StaticKeys(os.urandom(16), os.urandom(16), os.urandom(16)),
        reg_secrets={"PC": _secrets()},
        reg_pin=PIN,
        reg_accept=accept,
        reg_device_id=DEVICE_ID,
        reg_device_mac=MAC,
        issued_pkey=bytes(range(32, 48)),
    )
    mock.start()
    return mock


def test_candidates_are_stable_and_distinct():
    assert len(ATTEMPTS) == 9
    assert ATTEMPTS[0].name == "pc-km-u32be-iv-u64be"
    assert key_material("pin-u32-be", PIN, MAC) == PIN.to_bytes(4, "big") + bytes(12)
    assert iv_context("pin-u64-be", PIN, MAC) == PIN.to_bytes(8, "big")
    pairs = {(item.km, item.iv, item.newline) for item in ATTEMPTS}
    assert len(pairs) == 9
    raw = encode_request(b"body", "127.0.0.1:9293", "\n")
    head = raw.split(b"\n\n", 1)[0]
    assert b"\r" not in head
    assert head.startswith(b"POST /sce/premo/regist HTTP/1.1\n")


def test_guide_saves_pairing_when_the_first_candidate_matches(tmp_path, monkeypatch):
    mock = _mock(tmp_path, monkeypatch, ATTEMPTS[0].name)
    try:
        result = run_guide(
            "127.0.0.1",
            mock.port,
            PIN,
            _secrets(),
            device_id=DEVICE_ID,
            device_mac=MAC,
            delay=0,
            nickname="desk",
        )
    finally:
        mock.stop()
    assert result.saved
    assert result.tried == [ATTEMPTS[0].name]
    saved = active_profile()
    assert saved is not None
    assert saved.pkey == bytes(range(32, 48))
    assert saved.ps3_nickname == "desk"
    log = (tmp_path / "register-attempts.log").read_text()
    assert "http=200" in log
    assert f"{PIN:08d}" not in log
    assert _secrets().xor_key.hex() not in log
    assert saved.pkey.hex() not in log
    mode = stat.S_IMODE((tmp_path / "register-attempts.log").stat().st_mode)
    assert mode == 0o600
    assert Settings().resolved_encrypt_pad() is False


def test_guide_stops_after_three_failures_and_resumes(tmp_path, monkeypatch):
    accept = ATTEMPTS[3].name
    mock = _mock(tmp_path, monkeypatch, accept)
    try:
        first = run_guide(
            "127.0.0.1",
            mock.port,
            PIN,
            _secrets(),
            device_id=DEVICE_ID,
            device_mac=MAC,
            delay=0,
        )
        assert not first.saved
        assert first.tried == [item.name for item in ATTEMPTS[:3]]
        assert first.next_index == 3
        assert mock.reg_locked
        log = (tmp_path / "register-attempts.log").read_text()
        assert log.count("error=80029820") == 3
        assert f"{PIN:08d}" not in log

        mock.reset_registration()
        second = run_guide(
            "127.0.0.1",
            mock.port,
            PIN,
            _secrets(),
            device_id=DEVICE_ID,
            device_mac=MAC,
            delay=0,
        )
    finally:
        mock.stop()
    assert second.saved
    assert second.tried == [accept]
    assert active_profile() is not None
    assert active_profile().pkey == bytes(range(32, 48))
