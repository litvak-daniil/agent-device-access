"""The owner's TOTP code for login --password. Runs by default, without a hub."""

from tests.flow.hub_flow import totp_code

# RFC 6238, appendix B: the ASCII secret "12345678901234567890" in base32; its codes are 8 digits, these are the last 6.
RFC_6238_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_totp_code_matches_rfc_6238() -> None:
    assert totp_code(RFC_6238_BASE32, 59) == "287082"
    assert totp_code(RFC_6238_BASE32, 1111111109) == "081804"
    assert totp_code(RFC_6238_BASE32, 2000000000) == "279037"
