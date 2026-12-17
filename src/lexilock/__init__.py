"""LexiLock: an encrypted, dict-like record store in a single file."""

import importlib.metadata

from lexilock._store import DataStore
from lexilock.errors import (
    ConflictError,
    DataStoreError,
    DecryptionError,
    EncryptionMismatchError,
    FormatError,
    LegacyFormatError,
    MigrationError,
    PassphraseError,
    ReadOnlyError,
    UnsupportedValueError,
    UnsupportedVersionError,
)

__version__ = importlib.metadata.version("LexiLock")

__all__ = [
    "ConflictError",
    "DataStore",
    "DataStoreError",
    "DecryptionError",
    "EncryptionMismatchError",
    "FormatError",
    "LegacyFormatError",
    "MigrationError",
    "PassphraseError",
    "ReadOnlyError",
    "UnsupportedValueError",
    "UnsupportedVersionError",
    "__version__",
]
