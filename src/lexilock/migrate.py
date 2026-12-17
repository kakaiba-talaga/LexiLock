"""One-way migration of pyDataStore 1.x files into LexiLock 2.0 stores.

Import this module explicitly (``from lexilock.migrate import migrate_v1``). The ``lexilock`` package never imports it,
so opening and saving a store never loads the pickle-reading and CFB8 code that lives here.

**Trust warning.** 1.x files are Python pickles, read here by a small reader of this module's own instead of Python's
unpickler. Only migrate a file you created yourself and that nobody else could have modified. Even with this library's
restrictions, a hostile pickle can exhaust memory. This is why ``migrate_v1`` refuses to run unless
``trust_source=True`` is passed.

Key handling. The 1.x key is hashed exactly as every published 1.x release did it: ``sha256(v1_key.encode("utf-8"))``
with no whitespace stripping. If you wrote 1.x files with an unreleased build that stripped the key before hashing, pass
the stripped key yourself.

Wrong keys. 1.x encryption had no integrity check, so a wrong ``v1_key`` is caught only when a decrypted value fails
strict Base64 or UTF-8 decoding. A record whose values are all empty decrypts to empty strings under any key, so a
wrong key cannot be detected for it.

Nothing is printed, and no record value ever appears in an error message or in the report.
"""

import base64
import binascii
import hashlib
import io
import os
import pickletools
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from cryptography.hazmat.decrepit.ciphers.modes import CFB8
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES

from lexilock._store import DataStore
from lexilock.errors import MigrationError

__all__ = ["MigrationReport", "migrate_v1"]

_IV_LENGTH: int = 16
_MAX_PAD: int = 15
_ENCODING_BASE64: str = "base64"
_ENCODING_AES: str = "aes"
_RECORD_NAME_KEY: str = "object"
_RECORD_DATA_KEY: str = "data"
_KNOWN_RECORD_KEYS: frozenset[str] = frozenset({_RECORD_NAME_KEY, _RECORD_DATA_KEY})
# Mirrors the container module's magic and must change together with it.
_LEXILOCK_MAGIC: bytes = b"\x89LXL\r\n\x1a\n"
# Real 1.x records hold two dicts (the record dict and its flat ``data`` dict). The cap on the number of dicts in one
# record sits far above that and far below the depth at which the standard unpickler can crash the interpreter while
# hashing a nested key.
_MAX_NESTING: int = 32
_NESTING_TOO_DEEP: str = "is nested more deeply than a 1.x store allows"
_SHARED_CONTAINER: str = "reuses one container in several places, which a 1.x store never does"
_FOREIGN_INSTRUCTION: str = "uses a pickle instruction a 1.x store never contains"
_UNUSED_MEMO_SLOT: str = "uses a memo slot a 1.x store never uses"
_BAD_PROTOCOL: str = "does not start with a single pickle protocol 3, 4 or 5 header, as every 1.x record does"
_MALFORMED: str = "cannot be read as a 1.x record (malformed instruction stream)"
_LONE_SURROGATE: str = "that contains a lone surrogate, which a 2.0 store cannot hold"
# Pickle protocols the 1.x pickler can write: 3 is the default of Python 3.0 to 3.7, 4 of 3.8 and later.
_PROTOCOLS: frozenset[int] = frozenset({3, 4, 5})
# SETITEM needs the target dict, a key and a value.
_SETITEM_OPERANDS: int = 3
# Scalars that cannot hold another object: text, bytes, numbers and constants. Later checks still judge their values.
# The 8-byte-length and 4-byte-length forms are kept because the pickler emits them for very large values.
_SCALAR_PUSHES: frozenset[str] = frozenset(
    {
        "SHORT_BINUNICODE",
        "BINUNICODE",
        "BINUNICODE8",
        "SHORT_BINBYTES",
        "BINBYTES",
        "BINBYTES8",
        "BININT",
        "BININT1",
        "BININT2",
        "LONG1",
        "LONG4",
        "BINFLOAT",
        "NONE",
        "NEWTRUE",
        "NEWFALSE",
    }
)
# The instructions whose decoded argument is ``None``, because the value is implied by the opcode itself.
_SCALAR_CONSTANTS: dict[str, bool | None] = {"NONE": None, "NEWTRUE": True, "NEWFALSE": False}
_MEMO_STORES: frozenset[str] = frozenset({"BINPUT", "LONG_BINPUT"})
_MEMO_LOADS: frozenset[str] = frozenset({"BINGET", "LONG_BINGET"})
_STRUCTURAL: frozenset[str] = frozenset({"PROTO", "FRAME", "STOP", "EMPTY_DICT", "MARK", "SETITEM", "SETITEMS"})
# The only instructions a pickle protocol 3, 4 or 5 record of dicts, text and bytes is ever written with. Everything
# else, such as tuples, lists, sets, globals, ``REDUCE``, ``BUILD``, ``POP``, ``DUP`` and the text-based protocol 0 and
# 1 forms, is refused by the reader. In this set only ``EMPTY_DICT`` creates a dict.
_ALLOWED_OPCODES: frozenset[str] = _SCALAR_PUSHES | _MEMO_STORES | _MEMO_LOADS | _STRUCTURAL | {"MEMOIZE"}
_DECODE_FAILURE: str = "cannot decode; wrong v1_key or wrong v1_encoding"
_WHITESPACE_WARNING: str = (
    "whitespace that 1.x discarded when it wrote a value cannot be recovered, so values may differ from what the "
    "1.x caller originally passed"
)


@dataclass(frozen=True)
class MigrationReport:
    """What a migration did, described by record names only and never by values.

    Attributes:
        records: The names of the records that were migrated, in source order.
        skipped_duplicates: The names of records skipped because an earlier record had the same name.
        dropped_keys: For each record name, the extra top-level keys that 1.x allowed and 2.0 does not keep.
        warnings: Human-readable notes about the migration.
    """

    records: tuple[str, ...]
    skipped_duplicates: tuple[str, ...]
    dropped_keys: Mapping[str, tuple[str, ...]]
    warnings: tuple[str, ...]


class _RecordRefusalError(Exception):
    """Raised inside the reader when a record must be refused, carrying the phrase that follows ``record <index> ``."""


def _execute_record(stream: io.BytesIO) -> Any:
    """Build one 1.x record straight from its pickle instructions, without ever calling the pickle machinery.

    ``pickletools.genops`` decodes the instructions one at a time in a flat loop, and this function carries out the
    few that a 1.x record is written with on its own list stack. Nothing else reads the bytes, so no second reader can
    disagree about where an instruction starts or ends, and there is no recursion anywhere: a deeply nested file cannot
    exhaust the interpreter's stack, because the nesting cap below is enforced while the objects are built.

    Every instruction outside ``_ALLOWED_OPCODES`` is refused. In what remains only ``EMPTY_DICT`` creates a container,
    and nothing can put a dict inside anything but another dict, so the nesting depth can never exceed the number of
    dicts the record creates. A record with more than ``_MAX_NESTING`` dicts is refused.

    A memo get of a dict is refused. It would put the same object in two places, so a count of creations would no
    longer bound the depth. 1.x never shares a dict.

    The real pickler numbers memo slots one after another from 0. A store may name any slot up to the number of stores
    seen so far, which is either the next new slot or an overwrite of an earlier one, and the memo stays bounded by the
    length of the stream. A store naming a slot above that number, or a get of a slot never stored, is refused.

    A record starts with exactly one ``PROTO`` of 3, 4 or 5, which is how every protocol 3 to 5 pickle begins, and
    ``PROTO`` is refused anywhere else. ``FRAME`` is a size hint for a reader that buffers ahead, and this reader does
    not, so it changes nothing.

    Args:
        stream: A stream positioned at the first instruction of the record. It is left just after the ``STOP``
            instruction when the record is accepted.

    Returns:
        The record object. At ``STOP`` the stack must hold exactly that one object and no mark may be open.

    Raises:
        _RecordRefusalError: For an instruction a 1.x store never contains, a nesting that is too deep, a shared
            container, an unused memo slot or a structure that does not add up, such as a stack underflow.
        Exception: Whatever ``pickletools.genops`` raises for bytes that are not instructions, such as a truncated
            record or an unknown opcode byte.
    """
    stack: list[Any] = []
    marks: list[int] = []
    memo: dict[int, Any] = {}
    seen = 0
    dict_count = 0
    stores = 0

    for opcode, arg, _position in pickletools.genops(stream):
        name = opcode.name
        # ``genops`` types every argument loosely: the decoded value for scalars, the slot number for memo opcodes.
        argument: Any = arg
        # Items below the innermost open mark belong to the dict that mark extends and are not touched until it closes.
        floor = marks[-1] if marks else 0

        if name not in _ALLOWED_OPCODES:
            raise _RecordRefusalError(f"{_FOREIGN_INSTRUCTION} ({name})")

        if name == "PROTO":
            if seen > 0 or argument not in _PROTOCOLS:
                raise _RecordRefusalError(_BAD_PROTOCOL)
        elif seen == 0:
            raise _RecordRefusalError(_BAD_PROTOCOL)

        seen += 1

        if name == "STOP":
            if marks or len(stack) != 1:
                raise _RecordRefusalError(_MALFORMED)

            return stack[0]

        if name in _SCALAR_PUSHES:
            stack.append(_SCALAR_CONSTANTS[name] if name in _SCALAR_CONSTANTS else argument)
        elif name == "EMPTY_DICT":
            dict_count += 1

            if dict_count > _MAX_NESTING:
                raise _RecordRefusalError(_NESTING_TOO_DEEP)

            stack.append({})
        elif name == "MARK":
            marks.append(len(stack))
        elif name == "SETITEM":
            # The target dict, a key and a value must all sit above the innermost open mark.
            if len(stack) - floor < _SETITEM_OPERANDS:
                raise _RecordRefusalError(_MALFORMED)

            value = stack.pop()
            key = stack.pop()
            target = stack[-1]

            # A dict is the only unhashable object a record can hold, so it is the only thing that cannot be a key.
            if not isinstance(target, dict) or isinstance(key, dict):
                raise _RecordRefusalError(_MALFORMED)

            target[key] = value
        elif name == "SETITEMS":
            if not marks:
                raise _RecordRefusalError(_MALFORMED)

            start = marks.pop()
            outer_floor = marks[-1] if marks else 0

            if start - outer_floor < 1 or (len(stack) - start) % 2 != 0 or not isinstance(stack[start - 1], dict):
                raise _RecordRefusalError(_MALFORMED)

            target = stack[start - 1]
            items = stack[start:]

            for position in range(0, len(items), 2):
                if isinstance(items[position], dict):
                    raise _RecordRefusalError(_MALFORMED)

                target[items[position]] = items[position + 1]

            del stack[start:]
        elif name in _MEMO_STORES or name == "MEMOIZE":
            if len(stack) <= floor:
                raise _RecordRefusalError(_MALFORMED)

            if name == "MEMOIZE":
                memo[len(memo)] = stack[-1]
            elif argument > stores:
                raise _RecordRefusalError(_UNUSED_MEMO_SLOT)
            else:
                memo[argument] = stack[-1]

            stores += 1
        elif name in _MEMO_LOADS:
            if argument not in memo:
                raise _RecordRefusalError(_UNUSED_MEMO_SLOT)

            if isinstance(memo[argument], dict):
                raise _RecordRefusalError(_SHARED_CONTAINER)

            stack.append(memo[argument])

    # ``genops`` raises on its own when the bytes end before ``STOP``, so reaching here is not expected.
    raise _RecordRefusalError(_MALFORMED)


def _read_record(stream: io.BytesIO, index: int) -> Any:
    """Read one 1.x record from a stream, refusing it with a ``MigrationError`` that names its index.

    Args:
        stream: A stream positioned at the first instruction of the record. It is left just after the record's
            ``STOP`` instruction when the record is accepted.
        index: The position of the record in the file, for error messages.

    Returns:
        The record object, which is not yet checked to be a dict with the right keys.

    Raises:
        MigrationError: If the record cannot be read, naming the record index and never a value.
    """
    problem: str | None = None
    record: Any = None

    try:
        record = _execute_record(stream)
    except _RecordRefusalError as refusal:
        problem = str(refusal)
    except Exception as error:
        # A bad opcode, a truncated record, bytes that are not UTF-8 or a warning turned into an error: all mean the
        # record cannot be read. Only the exception type is kept, because its message can hold file content.
        problem = f"cannot be read as a 1.x record ({type(error).__name__})"

    # Raised outside the handler so the original error, which can hold file content, is not left in ``__context__``.
    if problem is not None:
        raise MigrationError(f"record {index} {problem}")

    return record


def _has_lone_surrogate(text: str) -> bool:
    """Tell whether a text holds a lone surrogate, which has no UTF-8 form.

    Args:
        text: The text to check.

    Returns:
        ``True`` when the text cannot be encoded as UTF-8.
    """
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True

    return False


def _read_v1_records(data: bytes) -> Iterator[dict[str, Any]]:
    """Read every record of a 1.x file without running any code from it.

    Args:
        data: The whole contents of the 1.x file.

    Returns:
        An iterator over the records, each a ``dict`` with a non-empty ``str`` under ``"object"`` and a ``dict`` under
        ``"data"``.

    Raises:
        MigrationError: If the bytes are not a sequence of well-formed 1.x records, naming the record index.
    """
    stream = io.BytesIO(data)
    index = 0

    # Stopping on the byte count rather than on a read error keeps a file cut off in the middle of a record from
    # looking like a clean end of file. Every record is read with fresh state, because 1.x wrote each record with a
    # fresh pickler whose memo started empty.
    while stream.tell() < len(data):
        record = _read_record(stream, index)
        name = record.get(_RECORD_NAME_KEY) if isinstance(record, dict) else None
        stored = record.get(_RECORD_DATA_KEY) if isinstance(record, dict) else None

        if not isinstance(name, str) or not name or not isinstance(stored, dict):
            raise MigrationError(f"record {index} is not a 1.x record (needs a text 'object' and a dict 'data')")

        # A 2.0 store cannot hold a lone surrogate, which the instruction decoder lets through. Naming the record by
        # its index keeps the offending name itself out of the message.
        if _has_lone_surrogate(name):
            raise MigrationError(f"record {index} has a record name {_LONE_SURROGATE}")

        if any(isinstance(field, str) and _has_lone_surrogate(field) for field in stored):
            raise MigrationError(f"record {index} has a field name {_LONE_SURROGATE}")

        yield record
        index += 1


def _decode_base64_value(stored: bytes, record_name: str, field_name: str) -> str:
    """Decode a value stored by 1.x in its Base64 mode.

    Args:
        stored: The stored Base64 bytes.
        record_name: The record the value belongs to, for error messages.
        field_name: The field the value belongs to, for error messages.

    Returns:
        The decoded text.

    Raises:
        MigrationError: If the value is not strict Base64 or not UTF-8, naming the record and field.
    """
    text: str | None = None

    try:
        text = base64.b64decode(stored, validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        pass

    # Raising here, outside the handler, keeps the original error out of ``__context__``: a UnicodeDecodeError holds the
    # whole decoded value in ``object`` and ``args``, and ``from None`` only hides the chain from tracebacks.
    if text is None:
        raise MigrationError(f"record {record_name!r}, field {field_name!r}: {_DECODE_FAILURE}")

    return text


def _decode_aes_value(stored: bytes, key_digest: bytes, record_name: str, field_name: str) -> str:
    """Decode a value stored by 1.x in its AES-CFB8 mode.

    The stored bytes are Base64 of the 16-byte IV followed by the ciphertext, and the ciphertext decrypts to Base64 of
    the padded UTF-8 text.

    Args:
        stored: The stored Base64 bytes.
        key_digest: The 32-byte SHA-256 of the 1.x key.
        record_name: The record the value belongs to, for error messages.
        field_name: The field the value belongs to, for error messages.

    Returns:
        The decoded and unpadded text.

    Raises:
        MigrationError: If the value is too short to hold an IV, is not strict Base64 at either layer, or is not
            UTF-8, naming the record and field.
    """
    where = f"record {record_name!r}, field {field_name!r}"

    raw: bytes | None = None

    try:
        raw = base64.b64decode(stored, validate=True)
    except (binascii.Error, ValueError):
        pass

    # Every failure below is raised outside its handler so no original error stays in ``__context__``.
    if raw is None:
        raise MigrationError(f"{where}: {_DECODE_FAILURE}")

    if len(raw) < _IV_LENGTH:
        raise MigrationError(f"{where}: {_DECODE_FAILURE} (the value is shorter than the {_IV_LENGTH}-byte IV)")

    decryptor = Cipher(AES(key_digest), CFB8(raw[:_IV_LENGTH])).decryptor()
    plaintext = decryptor.update(raw[_IV_LENGTH:]) + decryptor.finalize()

    text: str | None = None

    try:
        text = base64.b64decode(plaintext, validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        pass

    if text is None:
        raise MigrationError(f"{where}: {_DECODE_FAILURE}")

    return _robust_unpad(text)


def _robust_unpad(text: str) -> str:
    """Remove 1.x padding only when it is unmistakably padding.

    The padding is a run of ``p`` copies of ``chr(p)`` with ``1 <= p <= 15``. The 1.x unpadder removed characters on
    the last character alone and so truncated some real values; this one removes nothing unless the whole run is
    intact.

    Args:
        text: The decrypted text.

    Returns:
        The text without its padding run, or the text unchanged when there is no intact run.
    """
    if not text:
        return text

    pad = ord(text[-1])

    if 1 <= pad <= _MAX_PAD and len(text) >= pad and text.endswith(chr(pad) * pad):
        return text[:-pad]

    return text


def _field_path(path: tuple[Any, ...]) -> str:
    """Render a path of dict keys for an error message, for example ``a[<int key>]`` or ``[<bytes key>]``.

    A key that is not text is named by its type, never by its ``repr``: that would put attacker-controlled content in
    the message, and for an int of more than 4300 digits it raises ``ValueError``. A text key holding a lone surrogate
    is named ``<str key>``, because a strict UTF-8 logger cannot encode it.

    Args:
        path: The keys from the record's ``data`` dict down to the offending key.

    Returns:
        The path as text.
    """
    parts: list[str] = []

    for position, key in enumerate(path):
        if isinstance(key, str) and not _has_lone_surrogate(key):
            parts.append(key if position == 0 else f".{key}")
        elif isinstance(key, str):
            parts.append("<str key>" if position == 0 else ".<str key>")
        else:
            parts.append(f"[<{type(key).__name__} key>]")

    return "".join(parts)


def _flatten_link(link: Any) -> list[Any]:
    """Turn a linked ``(parent_link, key)`` chain into the list of keys, outermost first.

    Args:
        link: The innermost link, or ``None`` for the top of the walk.

    Returns:
        The keys from the top of the walk down to the innermost link.
    """
    keys: list[Any] = []

    while link is not None:
        link, key = link
        keys.append(key)

    keys.reverse()

    return keys


def _check_keys_are_text(value: dict[Any, Any], record_name: str, path: tuple[Any, ...] = ()) -> None:
    """Check that every key of a dict, at every depth, is ``str``.

    Args:
        value: The dict to check.
        record_name: The record it belongs to, for error messages.
        path: The keys leading to ``value``, for error messages.

    Raises:
        MigrationError: If a key is not ``str``, naming the record and the field path and never a value.
    """
    # An explicit stack instead of recursion: the unpickler can build a dict nested far deeper than the interpreter's
    # recursion limit without recursing itself, so a recursive walk would raise ``RecursionError``.
    # Each path is kept as a linked ``(parent_link, key)`` pair rather than a flat tuple, because copying a growing
    # tuple at every level would cost quadratic memory on a deeply nested dict. It is flattened only for an error.
    pending: list[tuple[dict[Any, Any], Any]] = [(value, None)]

    while pending:
        current, link = pending.pop()

        for key, inner in current.items():
            if not isinstance(key, str):
                where = _field_path((*path, *_flatten_link(link), key))

                raise MigrationError(f"record {record_name!r}, field {where}: keys must be text")

            if isinstance(inner, dict):
                pending.append((inner, (link, key)))


def _stored_bytes(stored: Any, record_name: str, field_name: str) -> bytes:
    """Turn a stored 1.x value into bytes, accepting the ``bytes`` 1.x wrote and plain ASCII text.

    Args:
        stored: The value found in the pickle.
        record_name: The record the value belongs to, for error messages.
        field_name: The field the value belongs to, for error messages.

    Returns:
        The value as bytes.

    Raises:
        MigrationError: If the value is neither bytes nor ASCII text.
    """
    if isinstance(stored, bytes):
        return stored

    if isinstance(stored, str):
        encoded: bytes | None = None

        try:
            encoded = stored.encode("ascii")
        except UnicodeEncodeError:
            pass

        # Raised outside the handler so the UnicodeEncodeError, which holds the whole text, stays out of the chain.
        if encoded is None:
            raise MigrationError(f"record {record_name!r}, field {field_name!r}: {_DECODE_FAILURE}")

        return encoded

    raise MigrationError(f"record {record_name!r}, field {field_name!r}: unsupported stored value type")


def migrate_v1(
    source: str | os.PathLike[str],
    destination: str | os.PathLike[str],
    *,
    v1_encoding: Literal["base64", "aes"],
    v1_key: str | None = None,
    passphrase: str | bytes | None = None,
    unencrypted: bool = False,
    trust_source: bool = False,
) -> MigrationReport:
    """Convert a pyDataStore 1.x file into a new LexiLock 2.0 store.

    **Trust warning.** 1.x files are Python pickles. Only migrate a file you created yourself and that nobody else
    could have modified. Even with this library's restrictions, a hostile pickle can exhaust memory.

    The source is opened read-only and never changed. The destination must not exist. When two records share a name,
    the first one wins, as it did in 1.x.

    Args:
        source: The 1.x file.
        destination: The 2.0 store to create. It must not exist.
        v1_encoding: ``"base64"`` or ``"aes"``, how the 1.x file stored its values.
        v1_key: The 1.x key. Required for ``"aes"`` and refused for ``"base64"``. Pass it exactly as 1.x received it.
        passphrase: The passphrase of the new store. Give exactly one of this and ``unencrypted=True``.
        unencrypted: ``True`` to create a plain, unencrypted store.
        trust_source: Must be literally ``True``; it confirms the source is a file you can trust.

    Returns:
        A report of record names, skipped duplicates, dropped keys and warnings. It never holds values.

    Raises:
        MigrationError: For a missing trust flag, a bad encoding or key argument, a hostile or malformed source, a
            2.0 store given as the source, or a value that cannot be decoded. Operating system errors from reading
            the source, such as a missing file, propagate unchanged and are not wrapped.
        FileExistsError: If the destination already exists.
        PassphraseError: If the passphrase and ``unencrypted`` arguments are missing, conflicting or invalid.
    """
    if trust_source is not True:
        raise MigrationError("trust_source=True is required: 1.x files are pickles and must come from a trusted source")

    if v1_encoding not in (_ENCODING_BASE64, _ENCODING_AES):
        raise MigrationError(f"v1_encoding must be {_ENCODING_BASE64!r} or {_ENCODING_AES!r}")

    if v1_encoding == _ENCODING_AES and v1_key is None:
        raise MigrationError("v1_key is required when v1_encoding is 'aes'")

    if v1_encoding == _ENCODING_BASE64 and v1_key is not None:
        raise MigrationError("v1_key must not be given when v1_encoding is 'base64'")

    if os.path.lexists(destination):
        raise FileExistsError(f"the destination already exists: {os.fspath(destination)}")

    store = DataStore(destination, passphrase=passphrase, unencrypted=unencrypted, create=True)
    data = Path(source).read_bytes()

    if data.startswith(_LEXILOCK_MAGIC):
        raise MigrationError("the source is already a LexiLock 2.0 store, not a pyDataStore 1.x file")

    key_digest = hashlib.sha256(v1_key.encode("utf-8")).digest() if v1_key is not None else b""
    migrated: list[str] = []
    skipped: list[str] = []
    dropped: dict[str, tuple[str, ...]] = {}
    seen: set[str] = set()

    for record in _read_v1_records(data):
        name: str = record[_RECORD_NAME_KEY]

        if name in seen:
            skipped.append(name)

            continue

        seen.add(name)

        # A non-text key, or a text key with a lone surrogate that a strict UTF-8 logger could not encode, is named by
        # its type: building its ``str`` would render attacker-controlled data.
        extra = tuple(
            sorted(
                key if isinstance(key, str) and not _has_lone_surrogate(key) else f"<{type(key).__name__} key>"
                for key in record
                if key not in _KNOWN_RECORD_KEYS
            )
        )

        if extra:
            dropped[name] = extra

        stored_fields: dict[Any, Any] = record[_RECORD_DATA_KEY]

        _check_keys_are_text(stored_fields, name)

        decoded: dict[str, str] = {}

        for field, stored in stored_fields.items():
            raw = _stored_bytes(stored, name, field)

            if v1_encoding == _ENCODING_AES:
                decoded[field] = _decode_aes_value(raw, key_digest, name, field)
            else:
                decoded[field] = _decode_base64_value(raw, name, field)

        store[name] = decoded
        migrated.append(name)

    store.save()

    return MigrationReport(
        records=tuple(migrated),
        skipped_duplicates=tuple(skipped),
        dropped_keys=MappingProxyType(dropped),
        warnings=(_WHITESPACE_WARNING,),
    )
