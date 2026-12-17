"""The ``DataStore`` class: a dict-like set of named records kept in one file, saved only when asked.

The file is read, decrypted and parsed once, when the store is constructed. Everything after that happens in memory
until :meth:`DataStore.save` (or :meth:`DataStore.close`, or a clean exit from a ``with`` block) writes the whole file
again in one atomic step.
"""

import base64
import os
from collections.abc import Iterator, MutableMapping
from pathlib import Path
from types import TracebackType
from typing import Any, NamedTuple, Self

from lexilock import _container, _crypto, _fileio, _values
from lexilock._container import _CIPHER_AES, _CIPHER_NONE
from lexilock.errors import (
    ConflictError,
    DataStoreError,
    DecryptionError,
    EncryptionMismatchError,
    PassphraseError,
    ReadOnlyError,
)

__all__ = ["DataStore"]

_CLOSED_MESSAGE: str = "the store is closed"
_READ_ONLY_MESSAGE: str = "the store was opened read-only"
_REKEYED_MESSAGE: str = (
    "the file was re-keyed since this store was opened, so it cannot be reloaded here; reopen it with its passphrase"
)


class _KeyMaterial(NamedTuple):
    """A derived key together with the KDF header (parameters and salt) it was derived under.

    Attributes:
        key: The 32-byte encryption key.
        kdf: The ``kdf`` header mapping that, with the passphrase, reproduces the key.
    """

    key: bytes
    kdf: dict[str, Any]


class DataStore(MutableMapping[str, Any]):
    """A dict-like store of named JSON-native records kept in a single, optionally encrypted file.

    Reads return copies and assignments store copies, so ``store["a"]["x"] = 1`` changes nothing: assign the whole
    record again instead. Nothing touches the disk after construction until :meth:`save`. An instance belongs to one
    thread; it is not safe to share between threads. A bulk :meth:`update` is not all-or-nothing: if one item is
    invalid, the items before it stay applied in memory.

    The derived encryption key stays in memory for the life of the instance and Python cannot reliably wipe it. The
    passphrase itself is used while opening (and while changing it) and is never kept.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        passphrase: str | bytes | None = None,
        unencrypted: bool = False,
        create: bool = True,
        read_only: bool = False,
    ) -> None:
        """Open a store, reading, decrypting and parsing the file straight away.

        Exactly one of ``passphrase`` and ``unencrypted=True`` must be given, and the file has to match that choice:
        the decision is taken from these arguments, never from the file's own (unauthenticated) header.

        Args:
            path: The store file.
            passphrase: The passphrase of an encrypted store. It is not kept after the key is derived.
            unencrypted: ``True`` to open a plain, readable store instead of an encrypted one.
            create: Whether a missing file is acceptable. When ``True`` the store starts empty and the file appears
                on the first :meth:`save`.
            read_only: ``True`` to refuse every change and every save.

        Raises:
            PassphraseError: If the passphrase and mode arguments are missing, conflicting, empty or of the wrong
                type.
            FileNotFoundError: If the file is missing and ``create`` is ``False``. OS errors are never wrapped.
            EncryptionMismatchError: If the file is encrypted but ``unencrypted=True`` was given, or the reverse.
            DecryptionError: If the passphrase is wrong or the file was modified.
            FormatError: If the file is damaged, not a LexiLock store, or its key-derivation settings exceed the
                safety caps. This includes its subclasses for a 1.x file and for a newer format.
        """
        if unencrypted and passphrase is not None:
            raise PassphraseError("give either a passphrase or unencrypted=True, not both")

        if not unencrypted and passphrase is None:
            raise PassphraseError("a passphrase is required unless the store is opened with unencrypted=True")

        if passphrase is not None:
            # Fails early, before any file access, for an empty or wrongly typed passphrase.
            _crypto.normalize_passphrase(passphrase)

        self._path: Path = Path(path)
        self._encrypted: bool = not unencrypted
        self._read_only: bool = read_only
        self._closed: bool = False
        self._dirty: bool = False
        self._records: dict[str, Any] = {}
        # The key material of the file as last read or written, and a new set that only change_passphrase creates.
        self._file_side: _KeyMaterial | None = None
        self._pending: _KeyMaterial | None = None
        self._fingerprint: str | None = None

        try:
            data: bytes | None = _fileio.read_all(self._path)
        except FileNotFoundError:
            if not create:
                raise

            data = None

        if data is None:
            if self._encrypted:
                self._file_side = self._new_key_material(passphrase)

            return

        self._records, self._file_side = self._load(data, passphrase)
        self._fingerprint = _fileio.fingerprint(data)

    @property
    def path(self) -> Path:
        """The location of the store file."""
        return self._path

    @property
    def encrypted(self) -> bool:
        """Whether the store is encrypted."""
        return self._encrypted

    @property
    def dirty(self) -> bool:
        """Whether there are unsaved changes, including a pending passphrase change."""
        return self._dirty

    def __repr__(self) -> str:
        """Describe the store by path and mode only, never by its values or key material.

        Returns:
            A short text such as ``<DataStore /tmp/x.store (encrypted)>``.
        """
        mode = "encrypted" if self._encrypted else "unencrypted"

        return f"<DataStore {self._path} ({mode})>"

    def __getitem__(self, name: str) -> Any:
        """Return a copy of a record.

        Args:
            name: The record name.

        Returns:
            An independent copy of the stored value.

        Raises:
            KeyError: If there is no such record.
            DataStoreError: If the store is closed.
        """
        self._check_open()

        return _values.deep_copy(self._records[name])

    def __setitem__(self, name: str, value: Any) -> None:
        """Validate and store a copy of a value under a name, in memory only.

        Args:
            name: The record name.
            value: A JSON-native value.

        Raises:
            UnsupportedValueError: If the name or the value cannot be stored.
            ReadOnlyError: If the store is read-only.
            DataStoreError: If the store is closed.
        """
        self._check_writable()
        _values.validate_name(name)
        _values.validate_value(value)

        self._records[name] = _values.deep_copy(value)
        self._dirty = True

    def __delitem__(self, name: str) -> None:
        """Remove a record, in memory only.

        Args:
            name: The record name.

        Raises:
            KeyError: If there is no such record.
            ReadOnlyError: If the store is read-only.
            DataStoreError: If the store is closed.
        """
        self._check_writable()

        del self._records[name]
        self._dirty = True

    def __iter__(self) -> Iterator[str]:
        """Iterate over a snapshot of the record names.

        Returns:
            An iterator that stays valid even if records change while it is used.

        Raises:
            DataStoreError: If the store is closed.
        """
        self._check_open()

        return iter(list(self._records))

    def __len__(self) -> int:
        """Count the records.

        Returns:
            The number of records.

        Raises:
            DataStoreError: If the store is closed.
        """
        self._check_open()

        return len(self._records)

    def __contains__(self, name: object) -> bool:
        """Tell whether a record exists, without copying its value.

        Args:
            name: The record name to look for.

        Returns:
            ``True`` if the record exists.

        Raises:
            DataStoreError: If the store is closed.
        """
        self._check_open()

        return name in self._records

    def clear(self) -> None:
        """Remove every record, in memory only.

        This is overridden so that a read-only store refuses even when it is already empty.

        Raises:
            ReadOnlyError: If the store is read-only.
            DataStoreError: If the store is closed.
        """
        self._check_writable()

        if self._records:
            self._records.clear()
            self._dirty = True

    def change_passphrase(self, new_passphrase: str | bytes) -> None:
        """Prepare a new passphrase, to be applied by the next :meth:`save`.

        A fresh salt is generated and the key is derived now, with the current default cost. Nothing is written yet,
        and the file-side key material stays as it is until a save succeeds. The new passphrase is not kept.

        Args:
            new_passphrase: The new, non-empty passphrase.

        Raises:
            ReadOnlyError: If the store is read-only.
            EncryptionMismatchError: If the store is unencrypted.
            PassphraseError: If the new passphrase is empty or of the wrong type.
            DataStoreError: If the store is closed.
        """
        self._check_writable()

        if not self._encrypted:
            raise EncryptionMismatchError("an unencrypted store has no passphrase to change")

        self._pending = self._new_key_material(new_passphrase)
        self._dirty = True

    def save(self, *, force: bool = False) -> None:
        """Write the whole store to its file in one atomic step.

        Nothing happens when there are no changes and the file already exists. Otherwise the file is written with
        the pending key material when a passphrase change is waiting, and with the file-side material when not. Only
        after the write succeeds does the pending material become the file-side material. A failed save leaves
        every in-memory state as it was.

        Before anything is written, the file on disk is compared with the one this store last loaded or wrote, so
        another writer's changes are never overwritten by accident. The no-op for a clean store comes first, so a
        clean store never reports a conflict. The check narrows but does not close the window between comparing and
        replacing the file, so writers in separate processes still need external locking.

        Args:
            force: Skip the conflict check and overwrite whatever is on disk.

        Raises:
            ReadOnlyError: If the store is read-only.
            DataStoreError: If the store is closed.
            ConflictError: If the file changed, appeared or disappeared since it was loaded or last saved, and
                ``force`` is not set. Nothing is written and the store is left as it was.
            OSError: If writing fails (for example ``FileNotFoundError`` for a missing directory).
        """
        self._check_writable()

        # A store that was never written has no fingerprint, and still has to produce its file when saved empty.
        if not self._dirty and self._fingerprint is not None:
            return

        if not force and self._current_fingerprint() != self._fingerprint:
            raise ConflictError(
                "the file changed on disk since it was loaded or last saved; call reload() to discard "
                "your changes and read it again, or save(force=True) to overwrite it"
            )

        material = self._pending or self._file_side

        if self._encrypted:
            # The constructor sets key material for every encrypted store, so this only guards against internal misuse.
            if material is None:
                raise DataStoreError("the store has no key material to encrypt with")

            nonce = _crypto.new_nonce()
            header = {
                "cipher": _CIPHER_AES,
                "kdf": material.kdf,
                "nonce": base64.b64encode(nonce).decode("ascii"),
            }
            prefix = _container.encode_prefix(header)
            # The exact prefix bytes that go to disk are authenticated, so a reader can use them as they are.
            blob = _crypto.encrypt(material.key, nonce, prefix, _values.serialize_payload(self._records, pretty=False))
            contents = prefix + blob
        else:
            contents = _container.encode_prefix({"cipher": _CIPHER_NONE}) + _values.serialize_payload(
                self._records, pretty=True
            )

        _fileio.atomic_write(self._path, contents)

        # The recorded fingerprint must stay the hash of exactly the bytes written, so the next comparison matches.
        self._fingerprint = _fileio.fingerprint(contents)
        self._file_side = material
        self._pending = None
        self._dirty = False

    def reload(self) -> None:
        """Discard every unsaved change, including a pending passphrase change, and read the file again.

        The key is not re-derived, because the passphrase was not kept. An encrypted file whose salt or key-derivation
        settings no longer match the ones this store read is refused instead, since its key would be a different one.
        On any error the in-memory state is left as it was.

        Raises:
            DecryptionError: If the file was re-keyed elsewhere, or no longer authenticates under the held key.
            EncryptionMismatchError: If the file's encryption no longer matches how the store was opened.
            FormatError: If the file is damaged.
            FileNotFoundError: If the file existed before and is gone now.
            DataStoreError: If the store is closed.
        """
        self._check_open()

        try:
            data = _fileio.read_all(self._path)
        except FileNotFoundError:
            if self._fingerprint is not None:
                raise

            # A store that was never saved has nothing on disk to return to except being empty.
            self._records = {}
            self._pending = None
            self._dirty = False

            return

        records, _ = self._load(data, None)

        self._records = records
        self._fingerprint = _fileio.fingerprint(data)
        self._pending = None
        self._dirty = False

    def close(self) -> None:
        """Save any unsaved changes and release the store. Closing twice is harmless.

        If the save fails the error propagates and the store stays open, so the caller can retry or discard.

        Raises:
            OSError: If the final save fails.
        """
        if self._closed:
            return

        if self._dirty and not self._read_only:
            self.save()

        self._release()

    def __enter__(self) -> Self:
        """Enter a ``with`` block.

        Returns:
            The store itself.
        """
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Leave a ``with`` block: save and close on success, discard and close when an exception is passing.

        Args:
            exc_type: The exception type, or ``None`` on a clean exit.
            exc: The exception, or ``None`` on a clean exit.
            traceback: The traceback, or ``None`` on a clean exit.
        """
        if exc_type is None:
            self.close()
        else:
            self._release()

    def _current_fingerprint(self) -> str | None:
        """Fingerprint the file as it is on disk right now.

        Returns:
            The fingerprint of the file's bytes, or ``None`` if the file does not exist.
        """
        try:
            return _fileio.fingerprint(_fileio.read_all(self._path))
        except FileNotFoundError:
            return None

    def _check_open(self) -> None:
        """Refuse any use of a closed store.

        Raises:
            DataStoreError: If the store is closed.
        """
        if self._closed:
            raise DataStoreError(_CLOSED_MESSAGE)

    def _check_writable(self) -> None:
        """Refuse a change or a save on a closed or read-only store.

        Raises:
            DataStoreError: If the store is closed.
            ReadOnlyError: If the store is read-only.
        """
        self._check_open()

        if self._read_only:
            raise ReadOnlyError(_READ_ONLY_MESSAGE)

    def _release(self) -> None:
        """Mark the store closed and drop the records and key material from the instance."""
        self._closed = True
        self._records = {}
        self._file_side = None
        self._pending = None
        self._dirty = False

    @staticmethod
    def _new_key_material(passphrase: str | bytes | None) -> _KeyMaterial:
        """Generate a fresh salt and derive a key from it with the current default cost.

        Args:
            passphrase: The passphrase to derive from.

        Returns:
            The new key and its KDF header.

        Raises:
            PassphraseError: If the passphrase is empty or of the wrong type.
        """
        kdf = _crypto.default_kdf_header(_crypto.new_salt())

        return _KeyMaterial(key=_crypto.derive_key(passphrase, kdf), kdf=kdf)

    def _load(self, data: bytes, passphrase: str | bytes | None) -> tuple[dict[str, Any], _KeyMaterial | None]:
        """Decode, authenticate and parse the bytes of a store file.

        With a passphrase the key is derived from the file's own settings, after they pass the safety caps. Without
        one (a reload) the held file-side key is used, provided the file's salt and settings are still the same.

        Args:
            data: The complete file contents.
            passphrase: The passphrase for a first load, or ``None`` to reuse the file-side key.

        Returns:
            The parsed records and the key material of the file that was read (``None`` for a plain store).

        Raises:
            EncryptionMismatchError: If the file's cipher does not match the mode the store was opened in.
            DecryptionError: If the file was re-keyed, or authentication fails.
            FormatError: If the file or its settings are invalid.
        """
        parsed = _container.decode(data)
        is_encrypted_file = parsed.header["cipher"] == _CIPHER_AES

        # The unencrypted header is not authenticated, so the mode comes from the caller and the file must agree.
        if is_encrypted_file != self._encrypted:
            if self._encrypted:
                raise EncryptionMismatchError("the file is not encrypted, but a passphrase was given")

            raise EncryptionMismatchError("the file is encrypted, but unencrypted=True was given")

        if not self._encrypted:
            return _values.parse_payload(parsed.payload), None

        kdf: dict[str, Any] = parsed.header["kdf"]

        if passphrase is None:
            if self._file_side is None or kdf != self._file_side.kdf:
                raise DecryptionError(_REKEYED_MESSAGE)

            material = self._file_side
        else:
            _crypto.check_kdf_params(kdf)
            material = _KeyMaterial(key=_crypto.derive_key(passphrase, kdf), kdf=kdf)

        nonce = base64.b64decode(parsed.header["nonce"], validate=True)
        # The raw prefix as read from disk is the associated data; it is never rebuilt from the parsed header.
        plaintext = _crypto.decrypt(material.key, nonce, parsed.prefix, parsed.payload)

        return _values.parse_payload(plaintext), material
