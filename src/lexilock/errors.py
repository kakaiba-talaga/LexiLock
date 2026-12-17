"""Exception hierarchy for LexiLock.

Every error LexiLock raises on purpose derives from :class:`DataStoreError`, so callers can catch the whole family
with a single ``except`` clause. Two classes also inherit from a built-in (``ValueError`` and ``TypeError``) so that
code written against ordinary Python conventions keeps working.
"""

__all__ = [
    "ConflictError",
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
]


class DataStoreError(Exception):
    """Base class for every error that LexiLock raises deliberately.

    It is also raised directly when a closed store is used. Catch it to handle any LexiLock failure in one place.
    """


class PassphraseError(DataStoreError, ValueError):
    """Raised when LexiLock rejects a passphrase before using it, for example when it is empty or not text."""


class DecryptionError(DataStoreError):
    """Raised when LexiLock cannot decrypt a file, because the passphrase is wrong or the file was tampered with."""


class EncryptionMismatchError(DataStoreError):
    """Raised when a store's encryption setting does not fit what was asked of it.

    This happens when a file's encryption does not match how the store was opened, and when a passphrase change is
    requested on an unencrypted store, which has no passphrase to change.
    """


class FormatError(DataStoreError):
    """Raised when a file is not a valid LexiLock file, for example when it is truncated or its header is malformed."""


class UnsupportedVersionError(FormatError):
    """Raised when a file is a LexiLock file written in a format version this release does not understand."""


class LegacyFormatError(FormatError):
    """Raised when a file was written by pyDataStore 1.x and must be converted before LexiLock can open it."""


class UnsupportedValueError(DataStoreError, TypeError):
    """Raised when a name or value cannot be stored, because its type or content is outside what LexiLock supports."""


class ConflictError(DataStoreError):
    """Raised when saving would overwrite changes made to the file by someone else since LexiLock last read it."""


class ReadOnlyError(DataStoreError):
    """Raised when code tries to change, save or re-key (change the passphrase of) a store opened read-only."""


class MigrationError(DataStoreError):
    """Raised when converting a pyDataStore 1.x file to the LexiLock format fails."""
