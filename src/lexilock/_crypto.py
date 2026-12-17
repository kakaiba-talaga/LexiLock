"""Passphrase handling, key derivation and authenticated encryption for LexiLock.

This module and the 1.x migration module are the only places allowed to import ``cryptography``. It is also the only
place that generates nonces, so no other module can accidentally reuse one.
"""

import base64
import binascii
import os
import unicodedata
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from lexilock.errors import DecryptionError, FormatError, PassphraseError

_SCRYPT_N: int = 2**17
_SCRYPT_R: int = 8
_SCRYPT_P: int = 1
_SALT_BYTES: int = 16
_NONCE_BYTES: int = 12
_KEY_BYTES: int = 32

_MAX_N: int = 2**20
_MAX_R: int = 16
_MAX_P: int = 4
_MAX_MEMORY: int = 256 * 1024 * 1024
_MIN_SALT: int = 16
_MAX_SALT: int = 64

_MIN_N: int = 2
_MIN_R: int = 1
_MIN_P: int = 1

_KDF_NAME: str = "scrypt"
_SCRYPT_BLOCK_BYTES: int = 128
_DECRYPT_FAILURE: str = "could not decrypt the data: wrong passphrase or the file was modified"


def normalize_passphrase(passphrase: object) -> bytes:
    """Turn a user-supplied passphrase into the bytes that feed key derivation.

    Text is normalized to Unicode NFC and encoded as UTF-8, so the same visible passphrase typed on different systems
    derives the same key. Bytes are used as given. Nothing is stripped, because whitespace may be part of a passphrase.

    Args:
        passphrase: A non-empty ``str`` or ``bytes`` passphrase.

    Returns:
        The passphrase as bytes.

    Raises:
        PassphraseError: If the passphrase is empty or is not a ``str`` or ``bytes`` (``bytearray`` is rejected too).
    """
    if isinstance(passphrase, str):
        try:
            data = unicodedata.normalize("NFC", passphrase).encode("utf-8")
        except UnicodeEncodeError:
            # The default message would name the offending character, which is part of the secret, so it is dropped.
            raise PassphraseError("the passphrase contains characters that cannot be encoded as UTF-8") from None
    elif isinstance(passphrase, bytes):
        data = passphrase
    else:
        raise PassphraseError(f"the passphrase must be str or bytes, not {type(passphrase).__name__}")

    if not data:
        raise PassphraseError("the passphrase must not be empty")

    return data


def _int_in_range(kdf: Mapping[str, Any], field: str, minimum: int, maximum: int) -> int:
    """Read an integer KDF field and check it lies within ``minimum`` and ``maximum``.

    Args:
        kdf: The KDF header mapping.
        field: The field to read.
        minimum: The smallest accepted value.
        maximum: The largest accepted value.

    Returns:
        The validated value.

    Raises:
        FormatError: If the field is missing, is not an integer, or is out of range.
    """
    value = kdf.get(field)

    if isinstance(value, bool) or not isinstance(value, int):
        raise FormatError(f"the KDF field '{field}' must be an integer")

    if not minimum <= value <= maximum:
        raise FormatError(f"the KDF field '{field}' must be between {minimum} and {maximum}")

    return value


def check_kdf_params(kdf: Mapping[str, Any]) -> bytes:
    """Validate the KDF settings read from a file, before any key derivation happens.

    The bounds stop a crafted file from forcing an enormous memory or CPU cost on whoever opens it.

    Args:
        kdf: The ``kdf`` header mapping with the fields ``name``, ``n``, ``r``, ``p`` and ``salt``.

    Returns:
        The decoded salt bytes.

    Raises:
        FormatError: If any field is missing, has the wrong type, or lies outside the accepted bounds.
    """
    if kdf.get("name") != _KDF_NAME:
        raise FormatError(f"the KDF name must be '{_KDF_NAME}'")

    n = _int_in_range(kdf, "n", _MIN_N, _MAX_N)
    r = _int_in_range(kdf, "r", _MIN_R, _MAX_R)
    _int_in_range(kdf, "p", _MIN_P, _MAX_P)

    if n & (n - 1):
        raise FormatError("the KDF field 'n' must be a power of two")

    # Memory depends on n and r only: ``p`` multiplies CPU time but not memory. With these bounds a file can ask for
    # at most about 8x the default CPU cost (p=4 and the largest r that fits the cap), which stays tolerable.
    if _SCRYPT_BLOCK_BYTES * r * n > _MAX_MEMORY:
        raise FormatError("the KDF settings need more memory than LexiLock allows")

    salt_text = kdf.get("salt")

    if not isinstance(salt_text, str):
        raise FormatError("the KDF field 'salt' must be text")

    try:
        salt = base64.b64decode(salt_text, validate=True)
    except (binascii.Error, ValueError) as error:
        raise FormatError("the KDF field 'salt' is not valid Base64") from error

    if not _MIN_SALT <= len(salt) <= _MAX_SALT:
        raise FormatError(f"the KDF salt must be between {_MIN_SALT} and {_MAX_SALT} bytes")

    return salt


def new_salt() -> bytes:
    """Generate a fresh random salt for key derivation.

    Returns:
        ``_SALT_BYTES`` random bytes from the operating system.
    """
    return os.urandom(_SALT_BYTES)


def new_nonce() -> bytes:
    """Generate a fresh random nonce for one encryption.

    This module is the only place that creates nonces, so a nonce is never chosen or reused by the caller.

    Returns:
        ``_NONCE_BYTES`` random bytes from the operating system.
    """
    return os.urandom(_NONCE_BYTES)


def default_kdf_header(salt: bytes) -> dict[str, Any]:
    """Build the ``kdf`` header mapping for a new file, using the current default scrypt cost.

    The cost is read when the function is called, not when the module is imported, so tests can lower it.

    Args:
        salt: The random salt that will be stored with the file.

    Returns:
        A mapping with the fields ``name``, ``n``, ``r``, ``p`` and ``salt`` (Base64 text).
    """
    return {
        "name": _KDF_NAME,
        "n": _SCRYPT_N,
        "r": _SCRYPT_R,
        "p": _SCRYPT_P,
        "salt": base64.b64encode(salt).decode("ascii"),
    }


def derive_key(passphrase: object, kdf: Mapping[str, Any]) -> bytes:
    """Derive the 256-bit encryption key from a passphrase and a KDF header.

    The header is validated first, so a hostile file cannot make scrypt allocate unreasonable memory.

    Args:
        passphrase: The user's ``str`` or ``bytes`` passphrase; text is normalized to NFC first.
        kdf: The ``kdf`` header mapping, either freshly built or read from a file.

    Returns:
        The derived key as ``_KEY_BYTES`` bytes.

    Raises:
        PassphraseError: If the passphrase is empty or of an unsupported type.
        FormatError: If the KDF settings are outside the accepted bounds.
    """
    secret = normalize_passphrase(passphrase)
    salt = check_kdf_params(kdf)
    scrypt = Scrypt(salt=salt, length=_KEY_BYTES, n=kdf["n"], r=kdf["r"], p=kdf["p"])

    return scrypt.derive(secret)


def _check_key_and_nonce(key: bytes, nonce: bytes) -> None:
    """Reject a key or nonce of the wrong size, so AES-128 or AES-192 can never be selected by accident.

    Args:
        key: The key to check; it must be ``_KEY_BYTES`` long.
        nonce: The nonce to check; it must be ``_NONCE_BYTES`` long.

    Raises:
        ValueError: If either value has the wrong length.
    """
    if len(key) != _KEY_BYTES:
        raise ValueError(f"the key must be {_KEY_BYTES} bytes long")

    if len(nonce) != _NONCE_BYTES:
        raise ValueError(f"the nonce must be {_NONCE_BYTES} bytes long")


def encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """Encrypt and authenticate data with AES-256-GCM.

    Args:
        key: The 32-byte key from :func:`derive_key`.
        nonce: A 12-byte nonce from :func:`new_nonce`; it must never repeat under the same key.
        aad: Extra bytes to authenticate but not encrypt, such as the file header.
        plaintext: The data to encrypt.

    Returns:
        The ciphertext followed by the 16-byte authentication tag.

    Raises:
        ValueError: If the key is not 32 bytes or the nonce is not 12 bytes long. That is a programming error, not a
            problem with a file.
    """
    _check_key_and_nonce(key, nonce)

    return AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, aad: bytes, blob: bytes) -> bytes:
    """Verify and decrypt data produced by :func:`encrypt`.

    Args:
        key: The 32-byte key.
        nonce: The 12-byte nonce stored with the file.
        aad: The same additional authenticated bytes that were given to :func:`encrypt`.
        blob: The ciphertext followed by the 16-byte tag.

    Returns:
        The original plaintext.

    Raises:
        ValueError: If the key is not 32 bytes or the nonce is not 12 bytes long. That is a programming error, not a
            problem with a file.
        DecryptionError: If the key, nonce, additional data or blob do not match. A wrong passphrase and a modified
            file are indistinguishable by design, so the message names both.
    """
    _check_key_and_nonce(key, nonce)

    try:
        return AESGCM(key).decrypt(nonce, blob, aad)
    except InvalidTag:
        raise DecryptionError(_DECRYPT_FAILURE) from None
