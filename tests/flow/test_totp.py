"""The TOTP code the issuer test types into `mfa enroll` and `login` (tests/flow/test_issuer.py totp), against the
SHA-1 test vectors of RFC 6238 Appendix B. Runs by default, no VM."""

import pytest

from tests.flow.test_issuer import totp

# RFC 6238 Appendix B: 'The test token shared secret uses the ASCII string value "12345678901234567890".'
RFC_6238_SHA1_KEY = b"12345678901234567890"


@pytest.mark.parametrize(
    ("unix_time", "code"),
    [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ],
)
def test_the_code_is_the_sha1_vector_of_rfc_6238(unix_time: int, code: str) -> None:
    assert totp(RFC_6238_SHA1_KEY, unix_time, digits=8) == code


def test_a_six_digit_code_is_the_last_six_digits_of_the_eight_digit_one() -> None:
    assert totp(RFC_6238_SHA1_KEY, 59) == "287082"
