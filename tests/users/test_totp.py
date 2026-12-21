"""WEB-01: the codes of an authenticator app."""

import base64

import pytest

from agent.users import Totp

# RFC 6238, appendix B: the SHA-1 secret and the 8-digit codes at each time.
RFC_SECRET = b"12345678901234567890"
RFC_CODES = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]


@pytest.mark.parametrize(("at", "code"), RFC_CODES)
def test_codes_are_those_of_the_rfc(at, code):
    totp = Totp(RFC_SECRET, digits=8)
    assert totp.code(totp.step(at)) == code
    assert totp.matching_step(code, at) == totp.step(at)


def test_a_code_of_the_step_before_or_after_is_taken_and_no_further():
    totp = Totp.generate()
    at = 1_800_000_015.0
    now = totp.step(at)
    for step in (now - 1, now, now + 1):
        assert totp.matching_step(totp.code(step), at) == step
    for step in (now - 2, now + 2):
        assert totp.matching_step(totp.code(step), at) is None


@pytest.mark.parametrize(
    "code", ["", "12345", "1234567", "abcdef", "12345a", "\u0661" * 6, "\u00b2" * 6]
)
def test_a_code_must_be_six_digits(code):
    assert Totp.generate().matching_step(code) is None


def test_spaces_in_a_code_are_ignored():
    totp = Totp.generate()
    code = totp.code(totp.step())
    assert totp.matching_step(f"{code[:3]} {code[3:]}") == totp.step()


def test_the_qr_code_names_the_agent_and_the_login():
    totp = Totp.generate()
    assert len(totp.secret) == 20
    assert base64.b32decode(totp.base32) == totp.secret
    assert totp.uri("kim") == (
        f"otpauth://totp/vuln-agent%3Akim?secret={totp.base32}&issuer=vuln-agent&digits=6"
    )
