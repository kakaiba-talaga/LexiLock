"""Tests for the LexiLock file container: framing, size cap, and strict header validation."""

import base64
import json
import struct
from typing import Any

import pytest

from lexilock import _container
from lexilock.errors import FormatError, LegacyFormatError, UnsupportedVersionError

MAGIC = b"\x89LXL\r\n\x1a\n"
PREFIX_FIXED_LENGTH = 14
MAX_HEADER = 65536
NONCE_B64 = base64.b64encode(bytes(12)).decode("ascii")
KDF: dict[str, Any] = {"name": "scrypt", "n": 16384, "r": 8, "p": 1, "salt": "c2FsdHNhbHRzYWx0c2FsdA=="}
AES_HEADER: dict[str, Any] = {"cipher": "aes-256-gcm", "kdf": KDF, "nonce": NONCE_B64}
NONE_HEADER: dict[str, Any] = {"cipher": "none"}


def frame(header_bytes: bytes, payload: bytes = b"", version: int = 2, length: int | None = None) -> bytes:
    """Assemble a raw container around arbitrary header bytes, optionally lying about the declared length."""
    declared = len(header_bytes) if length is None else length

    return MAGIC + struct.pack(">HI", version, declared) + header_bytes + payload


def frame_json(header: Any, payload: bytes = b"") -> bytes:
    """Assemble a container whose header is the compact JSON form of ``header``."""
    return frame(json.dumps(header, separators=(",", ":")).encode("utf-8"), payload)


# ---------------------------------------------------------------------------------------------------------------------
# Framing
# ---------------------------------------------------------------------------------------------------------------------


def test_framing_layout_matches_the_documented_byte_positions() -> None:
    prefix = _container.encode_prefix(AES_HEADER)
    header_length = len(prefix) - PREFIX_FIXED_LENGTH

    assert prefix[:8] == MAGIC
    assert prefix[8:10] == b"\x00\x02"
    assert prefix[10:14] == header_length.to_bytes(4, "big")
    assert json.loads(prefix[14:]) == AES_HEADER


def test_framing_decode_returns_exact_prefix_header_and_payload() -> None:
    prefix = _container.encode_prefix(AES_HEADER)
    data = prefix + b"payload-bytes"

    parsed = _container.decode(data)

    assert parsed.prefix == data[: len(prefix)]
    assert parsed.header == AES_HEADER
    assert parsed.payload == b"payload-bytes"


def test_framing_decode_accepts_an_empty_payload() -> None:
    parsed = _container.decode(_container.encode_prefix(NONE_HEADER))

    assert parsed.payload == b""
    assert parsed.header == NONE_HEADER


def test_framing_magic_constant_is_the_lexilock_signature() -> None:
    assert _container._MAGIC == MAGIC
    assert _container._MAX_HEADER == MAX_HEADER


def test_framing_rejects_an_empty_file_and_mentions_an_emptied_1x_store() -> None:
    with pytest.raises(FormatError, match=r"1\.x"):
        _container.decode(b"")


@pytest.mark.parametrize("size", [1, 8, 13])
def test_framing_rejects_files_shorter_than_the_fixed_prefix(size: int) -> None:
    with pytest.raises(FormatError):
        _container.decode(_container.encode_prefix(NONE_HEADER)[:size])


def test_framing_rejects_a_header_length_past_the_end_of_the_file() -> None:
    data = frame(b'{"cipher":"none"}', length=500)

    with pytest.raises(FormatError):
        _container.decode(data)


def test_framing_rejects_a_truncated_header() -> None:
    data = _container.encode_prefix(NONE_HEADER)[:-3]

    with pytest.raises(FormatError):
        _container.decode(data)


def test_framing_rejects_a_header_length_over_the_cap() -> None:
    data = frame(b"{}", length=MAX_HEADER + 1)

    with pytest.raises(FormatError):
        _container.decode(data)


def test_framing_accepts_a_header_exactly_at_the_cap() -> None:
    # Trailing whitespace is valid JSON, so this is a valid header of exactly the cap size.
    raw = b'{"cipher":"none"}'
    raw += b" " * (MAX_HEADER - len(raw))
    data = frame(raw, payload=b"p")

    parsed = _container.decode(data)

    assert len(raw) == MAX_HEADER
    assert parsed.header == NONE_HEADER
    assert parsed.payload == b"p"


def test_framing_rejects_newline_damage_in_the_magic() -> None:
    damaged = _container.encode_prefix(NONE_HEADER).replace(b"\r\n", b"\n", 1)

    with pytest.raises(FormatError, match="not a LexiLock store"):
        _container.decode(damaged + b"\x00" * 8)


def test_framing_wrong_magic_says_not_a_lexilock_store() -> None:
    data = b"PK\x03\x04" + b"\x00" * 40

    with pytest.raises(FormatError, match="not a LexiLock store"):
        _container.decode(data)


def test_framing_legacy_pickle_raises_legacy_error_naming_the_migration_helper() -> None:
    data = b"\x80\x04\x95" + b"\x00" * 40

    with pytest.raises(LegacyFormatError, match=r"lexilock\.migrate\.migrate_v1") as excinfo:
        _container.decode(data)

    assert "trust" in str(excinfo.value)


def test_framing_legacy_marker_is_detected_even_in_a_tiny_file() -> None:
    with pytest.raises(LegacyFormatError):
        _container.decode(b"\x80")


def test_framing_version_3_raises_unsupported_version_error() -> None:
    data = frame(b'{"cipher":"none"}', version=3)

    with pytest.raises(UnsupportedVersionError):
        _container.decode(data)


@pytest.mark.parametrize("version", [0, 1])
def test_framing_old_versions_raise_plain_format_error(version: int) -> None:
    data = frame(b'{"cipher":"none"}', version=version)

    with pytest.raises(FormatError) as excinfo:
        _container.decode(data)

    assert not isinstance(excinfo.value, UnsupportedVersionError)


def test_framing_errors_never_echo_header_or_payload_content() -> None:
    marker = "needle-9f3a"
    data = frame(json.dumps({"cipher": "none", marker: 1}).encode("utf-8"), payload=marker.encode("ascii"))

    with pytest.raises(FormatError) as excinfo:
        _container.decode(data)

    assert marker not in str(excinfo.value)


# ---------------------------------------------------------------------------------------------------------------------
# Header validation
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("header", [NONE_HEADER, AES_HEADER])
def test_header_accepts_both_valid_shapes(header: dict[str, Any]) -> None:
    assert _container.decode(frame_json(header)).header == header


def test_header_encode_prefix_is_compact_and_sorted() -> None:
    prefix = _container.encode_prefix({"nonce": NONCE_B64, "kdf": {"salt": "s", "p": 1}, "cipher": "aes-256-gcm"})

    assert prefix[14:] == (
        b'{"cipher":"aes-256-gcm","kdf":{"p":1,"salt":"s"},"nonce":"' + NONCE_B64.encode("ascii") + b'"}'
    )


@pytest.mark.parametrize("raw", [b"not json", b"", b"\xff\xfe", b"[1, 2]", b'"cipher"', b"null", b"42"])
def test_header_rejects_non_json_and_non_object(raw: bytes) -> None:
    with pytest.raises(FormatError):
        _container.decode(frame(raw))


def test_header_rejects_an_unknown_top_level_key() -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({**NONE_HEADER, "extra": 1}))


@pytest.mark.parametrize("cipher", ["rot13", "AES-256-GCM", "", 7, None, ["none"], {"a": 1}])
def test_header_rejects_an_unknown_or_mistyped_cipher(cipher: Any) -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({"cipher": cipher}))


def test_header_rejects_a_missing_cipher() -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({"nonce": NONCE_B64}))


@pytest.mark.parametrize("missing", ["nonce", "kdf"])
def test_header_rejects_aes_with_a_missing_key(missing: str) -> None:
    header = {key: value for key, value in AES_HEADER.items() if key != missing}

    with pytest.raises(FormatError):
        _container.decode(frame_json(header))


@pytest.mark.parametrize(
    "extra",
    [{"nonce": NONCE_B64}, {"kdf": KDF}, {"nonce": NONCE_B64, "kdf": KDF}],
    ids=["nonce", "kdf", "both"],
)
def test_header_rejects_an_unencrypted_header_with_extra_keys(extra: dict[str, Any]) -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({"cipher": "none", **extra}))


@pytest.mark.parametrize("drop", ["name", "n", "r", "p", "salt"])
def test_header_rejects_a_kdf_missing_a_key(drop: str) -> None:
    kdf = {key: value for key, value in KDF.items() if key != drop}

    with pytest.raises(FormatError):
        _container.decode(frame_json({**AES_HEADER, "kdf": kdf}))


def test_header_rejects_a_kdf_with_an_extra_key() -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({**AES_HEADER, "kdf": {**KDF, "dklen": 32}}))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("name", 1),
        ("name", None),
        ("n", "16384"),
        ("n", 1.5),
        ("n", True),
        ("r", False),
        ("r", None),
        ("p", True),
        ("p", [1]),
        ("salt", 5),
        ("salt", None),
    ],
)
def test_header_rejects_wrong_kdf_value_types(key: str, value: Any) -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({**AES_HEADER, "kdf": {**KDF, key: value}}))


@pytest.mark.parametrize("kdf", [None, [], "scrypt", 5])
def test_header_rejects_a_kdf_that_is_not_an_object(kdf: Any) -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({**AES_HEADER, "kdf": kdf}))


@pytest.mark.parametrize("nonce", [None, 12, ["AAAA"]])
def test_header_rejects_a_nonce_that_is_not_a_string(nonce: Any) -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({**AES_HEADER, "nonce": nonce}))


@pytest.mark.parametrize(
    "raw",
    [
        b' {"cipher" : "none"}',
        b'{"\\u0063ipher":"none"}',
        b'{"nonce":"' + NONCE_B64.encode("ascii") + b'",'
        b'"kdf":{"salt":"c2FsdA==","r":8,"p":1,"n":16384,"name":"scrypt"},"cipher":"aes-256-gcm"}',
    ],
    ids=["whitespace", "escaped-key", "unsorted-keys"],
)
def test_header_prefix_is_the_raw_input_for_a_non_canonical_header(raw: bytes) -> None:
    data = frame(raw, payload=b"tail")

    parsed = _container.decode(data)

    assert parsed.prefix == data[: PREFIX_FIXED_LENGTH + len(raw)]
    assert parsed.prefix != _container.encode_prefix(parsed.header)
    assert parsed.payload == b"tail"


@pytest.mark.parametrize(
    "raw",
    [
        '{"cipher":"none"}'.encode("utf-16"),
        '{"cipher":"none"}'.encode("utf-16-le"),
        '{"cipher":"none"}'.encode("utf-16-be"),
        '{"cipher":"none"}'.encode("utf-32"),
        '{"cipher":"none"}'.encode("utf-32-le"),
        b"\xef\xbb\xbf" + b'{"cipher":"none"}',
    ],
    ids=["utf16-bom", "utf16-le", "utf16-be", "utf32-bom", "utf32-le", "utf8-bom"],
)
def test_header_rejects_non_utf8_encodings_and_a_utf8_bom(raw: bytes) -> None:
    with pytest.raises(FormatError) as excinfo:
        _container.decode(frame(raw))

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__suppress_context__


@pytest.mark.parametrize("nonce", ["AAAA!AAAAAAAAAAA", "AAAAAAAAAAAAAAA"])
def test_header_nonce_error_does_not_chain_the_base64_error(nonce: str) -> None:
    with pytest.raises(FormatError) as excinfo:
        _container.decode(frame_json({**AES_HEADER, "nonce": nonce}))

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    assert excinfo.value.__suppress_context__


def test_header_encode_prefix_rejects_nan_and_infinity() -> None:
    with pytest.raises(ValueError):
        _container.encode_prefix({"cipher": "none", "x": float("nan")})

    with pytest.raises(ValueError):
        _container.encode_prefix({"cipher": "none", "x": float("inf")})


def test_header_encode_prefix_enforces_the_size_cap() -> None:
    base = len(_container.encode_prefix({"cipher": "none", "x": ""})) - PREFIX_FIXED_LENGTH
    at_cap = {"cipher": "none", "x": "a" * (MAX_HEADER - base)}
    over_cap = {"cipher": "none", "x": "a" * (MAX_HEADER - base + 1)}

    assert len(_container.encode_prefix(at_cap)) - PREFIX_FIXED_LENGTH == MAX_HEADER

    with pytest.raises(ValueError):
        _container.encode_prefix(over_cap)


@pytest.mark.parametrize("key", ["name", "salt"])
def test_header_passes_a_lone_surrogate_kdf_string_through(key: str) -> None:
    # Whether such a string can be encoded or used is the crypto layer's concern, not this module's.
    kdf_json = json.dumps(KDF, separators=(",", ":")).replace(json.dumps(KDF[key]), '"\\ud800"')
    nonce_json = NONCE_B64.encode("ascii")
    raw = b'{"cipher":"aes-256-gcm","kdf":' + kdf_json.encode("ascii") + b',"nonce":"' + nonce_json + b'"}'

    parsed = _container.decode(frame(raw))

    assert parsed.header["kdf"][key] == "\ud800"


def test_header_passes_a_negative_zero_kdf_number_through() -> None:
    raw = (
        b'{"cipher":"aes-256-gcm","kdf":{"name":"scrypt","n":-0,"r":8,"p":1,"salt":"c2FsdA=="},"nonce":"'
        + NONCE_B64.encode("ascii")
        + b'"}'
    )

    parsed = _container.decode(frame(raw))

    assert parsed.header["kdf"]["n"] == 0
    assert type(parsed.header["kdf"]["n"]) is int


def test_header_does_not_bound_kdf_values() -> None:
    kdf = {**KDF, "n": 3, "r": 0, "p": -5}

    assert _container.decode(frame_json({**AES_HEADER, "kdf": kdf})).header["kdf"] == kdf


def test_header_rejects_a_duplicate_top_level_key() -> None:
    raw = b'{"cipher":"none","cipher":"none"}'

    with pytest.raises(FormatError):
        _container.decode(frame(raw))


def test_header_rejects_a_duplicate_key_nested_in_the_kdf() -> None:
    raw = (
        b'{"cipher":"aes-256-gcm","kdf":{"name":"scrypt","n":16384,"n":16384,"r":8,"p":1,"salt":"c2FsdA=="},'
        b'"nonce":"' + NONCE_B64.encode("ascii") + b'"}'
    )

    with pytest.raises(FormatError):
        _container.decode(frame(raw))


@pytest.mark.parametrize(
    "nonce",
    [
        "AAAAAAAA!AAAAAAA",
        "AAAAAAAA-AAAAAAA",
        "AAAAAAAA AAAAAAA",
        "AAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAA=\n",
        "\u00e9AAAAAAAAAAAAAAA",
    ],
    ids=["bang", "urlsafe", "space", "bad-padding", "too-long-unpadded", "trailing-newline", "non-ascii"],
)
def test_header_rejects_a_nonce_that_is_not_strict_base64(nonce: str) -> None:
    with pytest.raises(FormatError):
        _container.decode(frame_json({**AES_HEADER, "nonce": nonce}))


@pytest.mark.parametrize("size", [0, 11, 13, 16])
def test_header_rejects_a_nonce_that_is_not_exactly_12_bytes(size: int) -> None:
    nonce = base64.b64encode(bytes(size)).decode("ascii")

    with pytest.raises(FormatError):
        _container.decode(frame_json({**AES_HEADER, "nonce": nonce}))


def test_header_rejects_an_oversized_integer_without_leaking_the_raw_error() -> None:
    raw = b'{"cipher":"aes-256-gcm","kdf":{"name":"scrypt","n":' + b"9" * 5000 + b',"r":8,"p":1,"salt":"c2FsdA=="},'
    raw += b'"nonce":"' + NONCE_B64.encode("ascii") + b'"}'

    with pytest.raises(FormatError) as excinfo:
        _container.decode(frame(raw))

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__suppress_context__
    assert "9999" not in str(excinfo.value)


def test_header_rejects_deeply_nested_json_just_under_the_cap() -> None:
    raw = b"[" * (MAX_HEADER - 1)

    with pytest.raises(FormatError) as excinfo:
        _container.decode(frame(raw))

    assert not isinstance(excinfo.value.__cause__, RecursionError)
    assert excinfo.value.__suppress_context__


def test_header_rejects_deeply_nested_json_over_the_cap() -> None:
    with pytest.raises(FormatError):
        _container.decode(frame(b"[" * 100_000))


def test_header_rejects_deeply_nested_objects_under_a_valid_cipher_key() -> None:
    raw = b'{"cipher":"none","x":' + b'{"a":' * 10_000 + b"1" + b"}" * 10_000 + b"}"

    with pytest.raises(FormatError):
        _container.decode(frame(raw))
