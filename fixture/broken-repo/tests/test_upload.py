from tests.fixtures.fake_key import FAKE_ACCESS_KEY_ID


def test_key_format():
    assert FAKE_ACCESS_KEY_ID.startswith("AKIA") and len(FAKE_ACCESS_KEY_ID) == 20
