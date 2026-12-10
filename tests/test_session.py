from ps3rp.selftest import run_self_test


def test_mock_session():
    message = run_self_test()
    assert message.startswith("mock session ok")
