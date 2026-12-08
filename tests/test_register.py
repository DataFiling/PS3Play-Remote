import os

from ps3rp.config import Settings
from ps3rp.crypto import RegistrationSecrets, StaticKeys
from ps3rp.mock import MockPS3
from ps3rp.pairing import Profile
from ps3rp.protocol import mac_text
from ps3rp.register import perform_registration


def test_registration_roundtrip_against_mock():
    secrets = RegistrationSecrets(xor_key=os.urandom(16), iv_base=os.urandom(16))
    context = os.urandom(8)
    device_id = os.urandom(16)
    mac = bytes.fromhex("102030405060")
    ps3 = bytes.fromhex("aabbccddeeff")
    profile = Profile(
        name="reg",
        ps3_mac=mac_text(ps3),
        ps3_nickname="Mock PS3",
        device_mac=mac_text(mac),
        device_id=device_id,
        pkey=b"\x00" * 16,
    )
    issued = os.urandom(16)
    mock = MockPS3(
        profile=profile,
        keys=StaticKeys(os.urandom(16), os.urandom(16), os.urandom(16)),
        reg_secrets={"PC": secrets},
        reg_context=context,
        issued_pkey=issued,
    )
    port = mock.start()
    try:
        pkey, ps3_mac, nickname = perform_registration(
            "127.0.0.1",
            port,
            "PC",
            device_id,
            mac,
            "desk",
            secrets,
            os.urandom(16),
            context,
        )
    finally:
        mock.stop()
    assert pkey == issued
    assert ps3_mac == ps3
    assert nickname == "desk"
    assert Settings().resolved_encrypt_pad() is False
    assert Settings(wan=True).resolved_encrypt_pad() is True
