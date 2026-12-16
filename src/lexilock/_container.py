"""The LexiLock file container: framing around a header and a payload, with strict header validation.

A file is laid out as follows, all integers big-endian:

* 8 bytes of magic (``_MAGIC``),
* a ``uint16`` format version (always 2),
* a ``uint32`` header length ``N``,
* ``N`` bytes of compact, sorted-key JSON (the header),
* the payload, which runs to the end of the file.

The *prefix* is everything up to and including the header (``data[:14 + N]``). Later layers feed it to AES-GCM as
associated data, so :func:`decode` hands it back byte-for-byte instead of re-serialising the parsed header.

This module checks only the structure and types of the header. Whether the key-derivation numbers are sensible is
decided elsewhere.
"""

import base64
import binascii
import json
import struct
from typing import Any, NamedTuple, NoReturn

from lexilock.errors import FormatError, LegacyFormatError, UnsupportedVersionError

__all__ = ["Parsed", "decode", "encode_prefix"]

_MAGIC = b"\x89LXL\r\n\x1a\n"
_VERSION = 2
_MAX_HEADER = 65536
_FIXED_PREFIX = struct.Struct(">HI")
_FIXED_PREFIX_LENGTH = len(_MAGIC) + _FIXED_PREFIX.size
_LEGACY_FIRST_BYTE = 0x80
_NONCE_LENGTH = 12

_CIPHER_NONE = "none"
_CIPHER_AES = "aes-256-gcm"
_KEYS_NONE = frozenset({"cipher"})
_KEYS_AES = frozenset({"cipher", "kdf", "nonce"})
_KDF_KEYS = frozenset({"name", "n", "r", "p", "salt"})
_KDF_INT_KEYS = ("n", "r", "p")
_KDF_STR_KEYS = ("name", "salt")


class Parsed(NamedTuple):
    """The three pieces of a decoded container.

    Attributes:
        prefix: The raw bytes from the start of the file through the end of the header, exactly as stored.
        header: The validated header object.
        payload: Everything after the header.
    """

    prefix: bytes
    header: dict[str, Any]
    payload: bytes


def encode_prefix(header: dict[str, Any]) -> bytes:
    """Build the prefix (magic, version, header length and header) for a header.

    The header is written as compact JSON with sorted keys, so the same header always produces the same bytes.

    Args:
        header: The header object to serialise.

    Returns:
        The prefix bytes, ready to have a payload appended.

    Raises:
        ValueError: If the header contains NaN or infinity, or encodes to more than the allowed header size, which
            :func:`decode` would refuse to read back.
    """
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")

    if len(header_bytes) > _MAX_HEADER:
        raise ValueError("The encoded header is larger than the allowed maximum.")

    return _MAGIC + _FIXED_PREFIX.pack(_VERSION, len(header_bytes)) + header_bytes


def decode(data: bytes) -> Parsed:
    """Split a LexiLock file into its prefix, validated header and payload.

    Args:
        data: The complete contents of a file.

    Returns:
        A :class:`Parsed` holding the byte-exact prefix, the header and the payload.

    Raises:
        LegacyFormatError: If the file starts like a pyDataStore 1.x pickle.
        UnsupportedVersionError: If the file declares a newer format version than this release reads.
        FormatError: If the file is truncated, damaged, not a LexiLock store, or has an invalid header.
    """
    if not data:
        raise FormatError(
            "The file is empty. A 1.x store that was emptied (for example by a failed save) cannot be read."
        )

    if data[0] == _LEGACY_FIRST_BYTE:
        raise LegacyFormatError(
            "This file was written by pyDataStore 1.x. Convert it with lexilock.migrate.migrate_v1, and only do so "
            "for a file you trust, because 1.x files are pickles and opening an untrusted one can run code."
        )

    if len(data) < _FIXED_PREFIX_LENGTH:
        raise FormatError("The file is too short to be a LexiLock store.")

    if data[: len(_MAGIC)] != _MAGIC:
        raise FormatError(
            "The file is not a LexiLock store (its signature is wrong or was damaged by newline changes)."
        )

    version, header_length = _FIXED_PREFIX.unpack_from(data, len(_MAGIC))

    if version > _VERSION:
        raise UnsupportedVersionError("The file was written by a newer version of LexiLock than this one can read.")

    if version != _VERSION:
        raise FormatError("The file declares an invalid LexiLock format version.")

    if header_length > _MAX_HEADER:
        raise FormatError("The LexiLock header is larger than the allowed maximum.")

    prefix_end = _FIXED_PREFIX_LENGTH + header_length

    if prefix_end > len(data):
        raise FormatError("The file is truncated: its header extends past the end of the file.")

    header = _parse_header(data[_FIXED_PREFIX_LENGTH:prefix_end])

    return Parsed(prefix=data[:prefix_end], header=header, payload=data[prefix_end:])


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a dict from JSON key/value pairs, refusing a key that appears twice in the same object.

    Args:
        pairs: The key/value pairs of one JSON object, in file order.

    Returns:
        The pairs as a dict.

    Raises:
        FormatError: If any key occurs more than once.
    """
    result: dict[str, Any] = dict(pairs)

    if len(result) != len(pairs):
        raise FormatError("The LexiLock header contains a duplicate key.")

    return result


def _bad_header(reason: str) -> NoReturn:
    """Raise the :class:`FormatError` used for every header problem, with a message that never quotes the header.

    Args:
        reason: A short fixed description of what is wrong.

    Raises:
        FormatError: Always.
    """
    raise FormatError(f"The LexiLock header is invalid: {reason}.") from None


def _parse_header(raw: bytes) -> dict[str, Any]:
    """Parse and validate the header bytes.

    The original parser errors are deliberately dropped: their text can quote part of the header, and none of it is
    useful to the caller.

    Args:
        raw: The header bytes, without the fixed prefix.

    Returns:
        The validated header object.

    Raises:
        FormatError: If the bytes are not a well-formed header.
    """
    try:
        # Decoding as UTF-8 up front stops json.loads from sniffing UTF-16 or UTF-32 in a bytes input. A leading
        # byte order mark survives as U+FEFF, which json.loads rejects with a ValueError.
        header = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (ValueError, RecursionError):
        raise FormatError("The LexiLock header is not valid JSON.") from None

    if not isinstance(header, dict):
        _bad_header("it is not a JSON object")

    cipher = header.get("cipher")

    # Only a JSON string can equal these names, so no separate type check is needed.
    if cipher == _CIPHER_NONE:
        if header.keys() != _KEYS_NONE:
            _bad_header("an unencrypted header must contain only the cipher key")
    elif cipher == _CIPHER_AES:
        if header.keys() != _KEYS_AES:
            _bad_header("an encrypted header must contain exactly the cipher, kdf and nonce keys")

        _check_kdf(header["kdf"])
        _check_nonce(header["nonce"])
    else:
        _bad_header("the cipher is missing or unknown")

    return header


def _check_kdf(kdf: Any) -> None:
    """Check that the key-derivation block has exactly the expected keys and value types.

    The numeric values themselves are not range-checked here.

    Args:
        kdf: The parsed ``kdf`` value from the header.

    Raises:
        FormatError: If it is not an object with the exact key set and correct types.
    """
    if not isinstance(kdf, dict) or kdf.keys() != _KDF_KEYS:
        _bad_header("the kdf block must be an object with exactly the name, n, r, p and salt keys")

    for key in _KDF_INT_KEYS:
        # bool is a subclass of int, so it has to be excluded explicitly.
        if type(kdf[key]) is not int:
            _bad_header(f"the kdf value {key} must be an integer")

    for key in _KDF_STR_KEYS:
        if not isinstance(kdf[key], str):
            _bad_header(f"the kdf value {key} must be a string")


def _check_nonce(nonce: Any) -> None:
    """Check that the nonce is strict standard Base64 that decodes to exactly 12 bytes.

    Args:
        nonce: The parsed ``nonce`` value from the header.

    Raises:
        FormatError: If it is not a string, is not strict Base64, or decodes to the wrong length.
    """
    if not isinstance(nonce, str):
        _bad_header("the nonce must be a string")

    decoded: bytes | None
    try:
        decoded = base64.b64decode(nonce, validate=True)
    except (binascii.Error, ValueError):
        decoded = None

    # Raised outside the except block so the Base64 error is not attached as context.
    if decoded is None:
        _bad_header("the nonce is not valid Base64")

    if len(decoded) != _NONCE_LENGTH:
        _bad_header(f"the nonce must decode to exactly {_NONCE_LENGTH} bytes")
