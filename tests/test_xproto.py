import pytest

from xproto import _decode_fields, _normalize_phone, pb_field


def test_pb_field_round_trip_for_length_delimited_value():
    value = b"hello"
    assert _decode_fields(pb_field(1, value)) == {1: [value]}


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("+53 51234567", "5351234567"),
        ("0053 51234567", "5351234567"),
        ("51234567", "5351234567"),
        ("1 202 555 0199", "12025550199"),
    ],
)
def test_normalize_phone(source, expected):
    assert _normalize_phone(source) == expected
