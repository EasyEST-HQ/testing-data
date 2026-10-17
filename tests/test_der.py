"""Checks for the DER writer of the fixture generator (scripts/fixture_gen/der.py)."""

import pytest
from fixture_gen import der


@pytest.mark.parametrize(
    ("dotted", "hex_bytes"),
    [
        ("2.5.4.3", "0603550403"),
        ("1.2.840.113549.1.1.1", "06 09 2a 86 48 86 f7 0d 01 01 01"),
        ("1.3.6.1.4.1.999979.1.1", "06 0a 2b 06 01 04 01 bd 84 2b 01 01"),
    ],
)
def test_oid(dotted, hex_bytes):
    assert der.oid(dotted) == bytes.fromhex(hex_bytes)


@pytest.mark.parametrize(
    ("value", "hex_bytes"),
    [(0, "020100"), (127, "02017f"), (128, "02020080"), (255, "020200ff"), (256, "02020100")],
)
def test_integer_is_minimal_and_positive(value, hex_bytes):
    assert der.integer(value) == bytes.fromhex(hex_bytes)


def test_length_uses_the_short_form_up_to_127_and_the_long_form_above():
    assert der.octet_string(b"a" * 127)[:2] == bytes.fromhex("047f")
    assert der.octet_string(b"a" * 200)[:3] == bytes.fromhex("0481c8")
    assert der.octet_string(b"a" * 300)[:4] == bytes.fromhex("0482012c")


def test_simple_types():
    assert der.boolean(True) == bytes.fromhex("0101ff")
    assert der.null() == bytes.fromhex("0500")
    assert der.bit_string(b"\x01\x02") == bytes.fromhex("0303000102")
    assert der.utf8("é") == bytes.fromhex("0c02c3a9")
    assert der.printable("IE") == bytes.fromhex("13024945")
    assert der.ia5("a.b") == bytes.fromhex("1603612e62")


def test_context_tags():
    assert der.context(0, b"") == bytes.fromhex("a000")
    assert der.implicit(2, b"ab") == bytes.fromhex("82026162")


def test_set_of_sorts_its_elements_by_encoding():
    a, b = der.integer(1), der.integer(2)
    assert der.set_of(b, a) == der.set_of(a, b) == bytes.fromhex("3106") + a + b


@pytest.mark.parametrize(
    ("instant", "tag", "text"),
    [
        ("1949-12-31T23:59:59Z", 0x18, b"19491231235959Z"),
        ("1950-01-01T00:00:00Z", 0x17, b"500101000000Z"),
        ("2049-12-31T23:59:59Z", 0x17, b"491231235959Z"),
        ("2050-01-01T00:00:00Z", 0x18, b"20500101000000Z"),
    ],
)
def test_time_is_utc_time_from_1950_to_2049_and_generalized_time_outside(instant, tag, text):
    encoded = der.time(instant)
    assert encoded[0] == tag
    assert encoded[2:] == text
