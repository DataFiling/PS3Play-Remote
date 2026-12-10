import stat

from ps3rp.config import load_keys, save_keys, secret_mode_ok, write_keys_template
from ps3rp.crypto import StaticKeys
from ps3rp.pairing import import_orp, load_profiles, pack_orp, parse_orp
from ps3rp.pairing import Profile


def test_orp_roundtrip_and_permissions(tmp_path, monkeypatch):
    monkeypatch.setenv("PS3RP_CONFIG_DIR", str(tmp_path))
    keys = StaticKeys(b"\x10" * 16, b"\x11" * 16, b"\x12" * 16)
    profile = Profile(
        name="Living Room",
        host="192.168.1.20",
        port=9293,
        owner="ada",
        psn_login="ada@example.com",
        ps3_mac="aa:bb:cc:dd:ee:ff",
        ps3_nickname="Living Room",
        device_mac="11:22:33:44:55:66",
        device_id=b"\x22" * 16,
        pkey=b"\x33" * 16,
    )
    blob = pack_orp([profile], keys)
    parsed_keys, parsed = parse_orp(blob)
    assert parsed_keys is not None and parsed_keys.skey0 == keys.skey0
    assert parsed[0].pkey == profile.pkey
    assert parsed[0].host == "192.168.1.20"
    assert parsed[0].psn_login == "ada@example.com"
    path = tmp_path / "export.orp"
    path.write_bytes(blob)
    count, wrote = import_orp(path)
    assert count == 1 and wrote
    _active, profiles = load_profiles()
    assert profiles[0].ready()
    assert profiles[0].pkey == profile.pkey
    stored = load_keys()
    assert stored.skey2 == keys.skey2
    assert secret_mode_ok(tmp_path / "keys.json")
    assert secret_mode_ok(tmp_path / "pairing.json")
    mode = stat.S_IMODE((tmp_path / "keys.json").stat().st_mode)
    assert mode == 0o600
    text = (tmp_path / "pairing.json").read_text()
    assert profile.pkey.hex() in text  # the file holds it; logs must not


def test_deleted_orp_record_is_skipped():
    profile = Profile(name="gone", host="10.0.0.2", device_id=b"\x01" * 16, pkey=b"\x02" * 16, device_mac="01:02:03:04:05:06", ps3_mac="0a:0b:0c:0d:0e:0f")
    blob = bytearray(pack_orp([profile]))
    # flags at start of the first record
    blob[64:68] = (0x10000000).to_bytes(4, "little")
    _keys, profiles = parse_orp(bytes(blob))
    assert profiles == []


def test_keys_template_is_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("PS3RP_CONFIG_DIR", str(tmp_path))
    write_keys_template()
    keys = load_keys()
    assert not keys.session_ready()
    save_keys(StaticKeys(b"\x01" * 16, b"", b"\x02" * 16))
    assert load_keys().session_ready()
