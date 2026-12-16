"""Tests for the LexiLock exception hierarchy."""

import pytest

from lexilock import errors

HIERARCHY: list[tuple[type[BaseException], type[BaseException]]] = [
    (errors.DataStoreError, Exception),
    (errors.PassphraseError, errors.DataStoreError),
    (errors.PassphraseError, ValueError),
    (errors.DecryptionError, errors.DataStoreError),
    (errors.EncryptionMismatchError, errors.DataStoreError),
    (errors.FormatError, errors.DataStoreError),
    (errors.UnsupportedVersionError, errors.FormatError),
    (errors.LegacyFormatError, errors.FormatError),
    (errors.UnsupportedValueError, errors.DataStoreError),
    (errors.UnsupportedValueError, TypeError),
    (errors.ConflictError, errors.DataStoreError),
    (errors.ReadOnlyError, errors.DataStoreError),
    (errors.MigrationError, errors.DataStoreError),
]


@pytest.mark.parametrize(("error_class", "base"), HIERARCHY, ids=[f"{c.__name__}-{b.__name__}" for c, b in HIERARCHY])
def test_error_derives_from_base(error_class: type[BaseException], base: type[BaseException]) -> None:
    """Each LexiLock exception must derive from the base the public contract promises."""
    assert issubclass(error_class, base)
