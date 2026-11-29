"""Public contract tests for scrypt parameter governance."""

from __future__ import annotations

import pytest

from scryptp import check_params, scrypt

SALT = b"saltsalt"


def test_public_known_answer_vector() -> None:
    assert scrypt(b"password", SALT, 16, 1, 1, 64).hex() == (
        "d1adc63e89b7675ba70a871bc582b8d141f21a3e612deec9e817c81043e32939"
        "5759b30967738206ad2462f76f6eabdbb175c4ca08d8a220a629103edf6acbae"
    )


def test_public_block_count_must_be_a_power_of_two() -> None:
    with pytest.raises(ValueError):
        scrypt(b"password", SALT, 12, 1, 1, 32)
    with pytest.raises(ValueError):
        scrypt(b"password", SALT, 24, 1, 1, 32)


def test_public_output_length_is_capped() -> None:
    with pytest.raises(ValueError):
        scrypt(b"password", SALT, 16, 1, 1, 1025)
    assert len(scrypt(b"password", SALT, 16, 1, 1, 1024)) == 1024


def test_public_short_salt_is_rejected() -> None:
    with pytest.raises(ValueError):
        scrypt(b"password", b"abcd", 16, 1, 1, 32)
    with pytest.raises(ValueError):
        scrypt(b"password", b"", 16, 1, 1, 32)


def test_public_memory_ceiling_is_enforced() -> None:
    with pytest.raises(ValueError):
        scrypt(b"password", SALT, 256, 8, 1, 32, maxmem=128 * 8 * 256 - 1)
    assert len(scrypt(b"password", SALT, 256, 8, 1, 32, maxmem=128 * 8 * 256)) == 32
