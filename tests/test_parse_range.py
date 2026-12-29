"""--range is documented as start included, end excluded."""

import pytest

from crypt4gh.cli import parse_range


def test_end_is_excluded():
    assert parse_range({"--range": "0-10"}) == (0, 10)


def test_one_byte_range():
    assert parse_range({"--range": "0-1"}) == (0, 1)


def test_start_only_reads_to_eof():
    assert parse_range({"--range": "10"}) == (10, None)


def test_start_with_trailing_dash_reads_to_eof():
    assert parse_range({"--range": "10-"}) == (10, None)


def test_missing_range_reads_whole_file():
    assert parse_range({"--range": None}) == (0, None)


@pytest.mark.parametrize("value", ["5-5", "5-3", "abc", "1-2-3", "-5"])
def test_invalid_ranges_are_rejected(value):
    with pytest.raises(ValueError):
        parse_range({"--range": value})
