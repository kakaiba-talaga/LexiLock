"""Tests for the safety of the 1.x migration: no pickle code runs, sources stay untouched, reports stay clean."""

import hashlib
import importlib
import io
import json
import math
import pickletools
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from lexilock import DataStore
from lexilock.errors import MigrationError

FIXTURES: Path = Path(__file__).parent / "fixtures" / "v1"
EXPECTED: dict[str, Any] = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
DESTINATION_PHRASE: str = "destination passphrase"
MIN_SECRET_LENGTH: int = 4
SUCCEEDING: list[str] = [
    "aes_p5",
    "aes_p4",
    "base64_p5",
    "base64_p4",
    "aes_short",
    "duplicate_names",
    "extra_keys",
    "empty",
]
FAILING: list[str] = ["hostile", "non_str_key", "base64_non_utf8"]
NOT_A_STORE: bytes = bytes(range(64))
DEEP_LEVELS: int = 20_000
FOREIGN_INSTRUCTION: str = r"uses a pickle instruction a 1\.x store never contains"
DIFFERENTIAL_SEED: int = 20_240_601
DIFFERENTIAL_STREAMS: int = 1_500
DIFFERENTIAL_MAX_OPS: int = 120
SMALL_CAP: int = 12
PROTOCOL_3: int = 3
PROTOCOL_4: int = 4
RECORDS_PER_DUMP: int = 3
BAD_HEADER: str = r"record 0 does not start with a single pickle protocol 3, 4 or 5 header"
PAYLOAD_BASE64: bytes = b"aGVsbG8="
PAYLOAD_TEXT: str = "hello"


def migrate_v1(*args: Any, **kwargs: Any) -> Any:
    """Import the migrator at call time and run it.

    Importing inside the helper keeps collection working while the module is missing, so each test reports on its own.

    Args:
        *args: Positional arguments for ``migrate_v1``.
        **kwargs: Keyword arguments for ``migrate_v1``.

    Returns:
        Whatever ``lexilock.migrate.migrate_v1`` returns.
    """
    module = importlib.import_module("lexilock.migrate")

    return module.migrate_v1(*args, **kwargs)


def sha256_of(path: Path) -> str:
    """Hash a file.

    Args:
        path: The file to hash.

    Returns:
        The hex SHA-256 digest of its bytes.
    """
    return hashlib.sha256(path.read_bytes()).hexdigest()


def migration_kwargs(name: str) -> dict[str, Any]:
    """Build the keyword arguments that migrate one fixture with its own mode and key.

    Args:
        name: The fixture name used in ``expected.json``.

    Returns:
        Keyword arguments for ``migrate_v1``, with an encrypted destination.
    """
    fixture = EXPECTED["fixtures"][name]
    kwargs: dict[str, Any] = {
        "v1_encoding": fixture["mode"] or "base64",
        "passphrase": DESTINATION_PHRASE,
        "trust_source": True,
    }

    if fixture["key"] is not None:
        kwargs["v1_key"] = fixture["key"]

    return kwargs


def copy_fixture(name: str, tmp_path: Path) -> Path:
    """Copy a fixture store into the temporary directory so the source stays untouched.

    Args:
        name: The fixture name used in ``expected.json``.
        tmp_path: The pytest temporary directory for this test.

    Returns:
        The path of the copy.
    """
    copy: Path = tmp_path / EXPECTED["fixtures"][name]["file"]
    shutil.copyfile(FIXTURES / copy.name, copy)

    return copy


def secret_values() -> list[str]:
    """Collect every input and recoverable value long enough to be a meaningful leak check.

    Returns:
        The distinct values of at least ``MIN_SECRET_LENGTH`` characters.
    """
    values: set[str] = set()

    for fixture in EXPECTED["fixtures"].values():
        for record in fixture["records"]:
            for field in record["fields"].values():
                values.update(
                    value
                    for value in (field["input"], field["recoverable"])
                    if isinstance(value, str) and len(value) >= MIN_SECRET_LENGTH
                )

    return sorted(values)


def test_hostile_pickle_is_refused_by_the_allowlist(tmp_path: Path) -> None:
    """A pickle that asks for a global is refused by opcode name, naming no global or value."""
    source = copy_fixture("hostile", tmp_path)
    destination = tmp_path / "migrated.store"

    with pytest.raises(MigrationError, match=rf"record 0 {FOREIGN_INSTRUCTION} \(GLOBAL\)") as excinfo:
        migrate_v1(source, destination, **migration_kwargs("hostile"))

    assert "ValueError" not in str(excinfo.value)
    assert "lexilock-canary" not in str(excinfo.value)
    assert not destination.exists()


def short_unicode(text: str) -> bytes:
    """Encode a short text as a protocol 4 ``SHORT_BINUNICODE`` opcode.

    Args:
        text: A text whose UTF-8 form is under 256 bytes.

    Returns:
        The opcode bytes.
    """
    encoded = text.encode("utf-8")

    return b"\x8c" + bytes([len(encoded)]) + encoded


def test_global_with_control_characters_is_refused_without_echoing_it(tmp_path: Path) -> None:
    """A STACK_GLOBAL with a newline in its module name is refused by opcode name, and the name is never echoed."""
    source = tmp_path / "newline.store"
    destination = tmp_path / "migrated.store"

    # Protocol 4: push module and name as strings, then STACK_GLOBAL asks for that global.
    source.write_bytes(b"\x80\x04" + short_unicode("evil\nmodule") + short_unicode("name") + b"\x93.")

    with pytest.raises(MigrationError, match=rf"record 0 {FOREIGN_INSTRUCTION} \(STACK_GLOBAL\)") as excinfo:
        migrate_v1(source, destination, v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True)

    message = str(excinfo.value)

    assert "\n" not in message
    assert "evil" not in message
    assert not destination.exists()


def test_deeply_nested_data_is_refused_without_recursion_error(tmp_path: Path) -> None:
    """A data dict nested far past the recursion limit ends as MigrationError, leaves no destination, leaks no value."""
    hidden = "deep-hidden-value"
    source = tmp_path / "deep.store"
    destination = tmp_path / "migrated.store"
    key = short_unicode("k")

    # Protocol 4 opcodes, built with no recursion: {'object': 'rec', 'data': {'k': {'k': ... 'k': <secret>}}}.
    # EMPTY_DICT is ``}``, SETITEM is ``s``, and one SETITEM per level folds the stack back into its parent.
    opcodes = b"\x80\x04}" + short_unicode("object") + short_unicode("rec") + b"s" + short_unicode("data")
    opcodes += b"}" + (key + b"}") * (DEEP_LEVELS - 1) + key + short_unicode(hidden)
    opcodes += b"s" * DEEP_LEVELS + b"s."
    source.write_bytes(opcodes)

    with pytest.raises(MigrationError) as excinfo:
        migrate_v1(source, destination, v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True)

    assert not destination.exists()

    for linked in (excinfo.value, excinfo.value.__cause__, excinfo.value.__context__):
        assert linked is None or hidden not in str(linked)


def test_deeply_nested_non_text_key_is_named_by_its_path(tmp_path: Path) -> None:
    """A non-text key at the bottom of a deep chain is reported with the full path and no value."""
    source = tmp_path / "deep_key.store"
    key = short_unicode("k")
    levels = 3

    # {'object': 'rec', 'data': {'k': {'k': {7: 'hidden'}}}} with the int key pushed as BININT1.
    opcodes = b"\x80\x04}" + short_unicode("object") + short_unicode("rec") + b"s" + short_unicode("data")
    opcodes += b"}" + (key + b"}") * (levels - 1) + b"K\x07" + short_unicode("hidden")
    opcodes += b"s" * levels + b"s."
    source.write_bytes(opcodes)

    with pytest.raises(MigrationError, match=r"record 'rec', field k\.k\[<int key>\]: keys must be text") as excinfo:
        migrate_v1(
            source, tmp_path / "migrated.store", v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True
        )

    assert "hidden" not in str(excinfo.value)


def record_with_data_key(key: bytes) -> bytes:
    """Build a protocol 4 record ``{'object': 'rec', 'data': {<key>: 'x'}}`` from raw opcodes.

    Args:
        key: Opcodes that push the one key of the ``data`` dict.

    Returns:
        The pickle bytes.
    """
    opcodes = b"\x80\x04}" + short_unicode("object") + short_unicode("rec") + b"s" + short_unicode("data")

    return opcodes + b"}" + key + short_unicode("x") + b"ss."


def test_non_text_key_is_named_by_type_and_never_by_content(tmp_path: Path) -> None:
    """A bytes key in the data dict is reported as ``<bytes key>``, so its content is in neither message nor chain."""
    leaked = "SECRET-KEY"

    with pytest.raises(MigrationError, match=r"record 'rec', field \[<bytes key>\]: keys must be text") as excinfo:
        migrate_bytes(tmp_path, record_with_data_key(b"C" + bytes([len(leaked)]) + leaked.encode()))

    for linked in (excinfo.value, excinfo.value.__cause__, excinfo.value.__context__):
        assert linked is None or leaked not in repr(linked)

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    assert not (tmp_path / "migrated.store").exists()


def test_huge_int_key_is_a_migration_error_naming_the_record(tmp_path: Path) -> None:
    """An int key over 4300 digits, which ``repr`` refuses to render, is still reported as a clean MigrationError."""
    length = 1_800
    # A LONG4 of ``length`` bytes holding 2**(8 * (length - 1)), which has about 4,330 decimal digits.
    huge = b"\x8b" + struct.pack("<i", length) + b"\x00" * (length - 1) + b"\x01"

    with pytest.raises(MigrationError, match=r"record 'rec', field \[<int key>\]: keys must be text") as excinfo:
        migrate_bytes(tmp_path, record_with_data_key(huge))

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    assert not (tmp_path / "migrated.store").exists()


def test_surrogate_text_key_in_an_error_path_is_named_by_type(tmp_path: Path) -> None:
    """A text key with a lone surrogate in the error path is shown as ``<str key>``, so the message encodes as UTF-8."""
    # {'object': 'rec', 'data': {'f': {'k\ud800': {1: None}}}} with the int key pushed as BININT1.
    opcodes = b"\x80\x04}" + short_unicode("object") + short_unicode("rec") + b"s" + short_unicode("data")
    opcodes += b"}" + short_unicode("f") + b"}" + surrogate_unicode("k") + b"}K\x01N" + b"s" * 4 + b"."

    with pytest.raises(
        MigrationError, match=r"record 'rec', field f\.<str key>\[<int key>\]: keys must be text"
    ) as excinfo:
        migrate_bytes(tmp_path, opcodes)

    message = str(excinfo.value)

    assert "\ud800" not in message
    assert message.encode("utf-8")
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    assert not (tmp_path / "migrated.store").exists()


def test_surrogate_text_extra_key_is_named_by_type_in_dropped_keys(tmp_path: Path) -> None:
    """An extra top-level key with a lone surrogate is listed in dropped_keys as ``<str key>``; the record migrates."""
    report = migrate_bytes(tmp_path, record_with_extra_key(surrogate_unicode("x"), short_unicode("v")))

    assert report.dropped_keys == {"rec": ("<str key>",)}
    assert report.records == ("rec",)
    assert (tmp_path / "migrated.store").exists()


def surrogate_unicode(prefix: str) -> bytes:
    """Encode a short text ending in a lone surrogate as a ``SHORT_BINUNICODE`` opcode.

    The instruction decoder reads text with ``surrogatepass``, so such a name reaches the reader intact.

    Args:
        prefix: The text before the surrogate, whose UTF-8 form is under 250 bytes.

    Returns:
        The opcode bytes, for the text ``prefix + "\\ud800"``.
    """
    encoded = prefix.encode("utf-8") + "\ud800".encode("utf-8", "surrogatepass")

    return b"\x8c" + bytes([len(encoded)]) + encoded


@pytest.mark.parametrize(
    ("position", "record"),
    [
        (
            "record name",
            b"\x80\x04}" + short_unicode("object") + surrogate_unicode("a") + b"s" + short_unicode("data") + b"}s.",
        ),
        (
            "field name",
            b"\x80\x04}"
            + short_unicode("object")
            + short_unicode("rec")
            + b"s"
            + short_unicode("data")
            + b"}"
            + surrogate_unicode("f")
            + short_unicode("aGk=")
            + b"ss.",
        ),
    ],
)
def test_lone_surrogate_name_is_refused_by_record_index(position: str, record: bytes, tmp_path: Path) -> None:
    """A record or field name with a lone surrogate is refused naming the record index, never the name."""
    with pytest.raises(MigrationError, match=rf"record 1 has a {position} that contains a lone surrogate") as excinfo:
        migrate_bytes(tmp_path, v1_record(4) + record)

    message = str(excinfo.value)

    assert "\ud800" not in message
    assert "ud800" not in message
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    assert not (tmp_path / "migrated.store").exists()


@pytest.mark.parametrize("name", SUCCEEDING)
def test_source_is_untouched_after_success(name: str, tmp_path: Path) -> None:
    """The source file hashes the same after a successful migration."""
    source = copy_fixture(name, tmp_path)
    before = sha256_of(source)

    migrate_v1(source, tmp_path / "migrated.store", **migration_kwargs(name))

    assert sha256_of(source) == before


@pytest.mark.parametrize("name", FAILING)
def test_source_is_untouched_after_failure(name: str, tmp_path: Path) -> None:
    """The source file hashes the same after a migration that raises."""
    source = copy_fixture(name, tmp_path)
    before = sha256_of(source)

    with pytest.raises(MigrationError):
        migrate_v1(source, tmp_path / "migrated.store", **migration_kwargs(name))

    assert sha256_of(source) == before


@pytest.mark.parametrize("name", ["aes_p5", "base64_p5"], ids=["aes", "base64"])
def test_report_text_holds_no_values(name: str, tmp_path: Path) -> None:
    """Neither repr nor str of the report contains any value from expected.json, and both name the migrated record."""
    source = copy_fixture(name, tmp_path)
    report = migrate_v1(source, tmp_path / "migrated.store", **migration_kwargs(name))
    record_name = EXPECTED["fixtures"][name]["records"][0]["object"]

    for text in (repr(report), str(report)):
        assert record_name in text
        assert [value for value in secret_values() if value in text] == []


@pytest.mark.parametrize("unencrypted", [False, True], ids=["encrypted", "unencrypted"])
def test_lexilock_2_store_is_refused_as_source(tmp_path: Path, unencrypted: bool) -> None:
    """A 2.0 store passed as the source raises MigrationError saying so, leaving the source and destination alone."""
    source = tmp_path / "current.store"
    destination = tmp_path / "migrated.store"
    store = DataStore(source, unencrypted=True) if unencrypted else DataStore(source, passphrase=DESTINATION_PHRASE)
    store["record"] = {"field": "value"}
    store.save()

    before = sha256_of(source)

    with pytest.raises(MigrationError, match=r"already a LexiLock 2\.0 store"):
        migrate_v1(source, destination, v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True)

    assert sha256_of(source) == before
    assert not destination.exists()


def test_invalid_text_in_a_record_becomes_migration_error(tmp_path: Path) -> None:
    """A BINUNICODE whose bytes are not UTF-8 is refused as unreadable and leaves no chained error."""
    source = tmp_path / "bad_text.store"
    destination = tmp_path / "migrated.store"
    # Protocol 4 ``}`` then SHORT_BINUNICODE with a lone continuation byte, which cannot be decoded as text.
    source.write_bytes(b"\x80\x04}\x8c\x02\xc3\x28s.")

    with pytest.raises(
        MigrationError, match=r"record 0 cannot be read as a 1\.x record \(UnicodeDecodeError\)"
    ) as excinfo:
        migrate_v1(source, destination, v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True)

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    assert not destination.exists()


@pytest.mark.parametrize(
    ("label", "stream"),
    [
        ("open_mark_at_stop", b"\x80\x04}(N."),
        ("odd_items_for_setitems", b"\x80\x04}(NNNu."),
        ("setitem_on_a_scalar", b"\x80\x04NNNs."),
        ("setitems_on_a_scalar", b"\x80\x04N(NNu."),
        ("store_below_a_mark", b"\x80\x04}(\x94N."),
        ("stack_underflow", b"\x80\x04s."),
        ("empty_stack_at_stop", b"\x80\x04."),
        ("dict_as_a_key_for_setitem", b"\x80\x04}}Ns."),
        ("dict_as_a_key_for_setitems", b"\x80\x04}(}Nu."),
        ("leftover_item_at_stop", b"\x80\x04}N."),
        ("setitems_without_a_mark", b"\x80\x04}u."),
    ],
)
def test_structurally_malformed_stream_ends_as_migration_error(label: str, stream: bytes, tmp_path: Path) -> None:
    """Streams whose stack, mark or key use does not add up are refused by the reader, never as another error."""
    with pytest.raises(MigrationError, match="record 0 ") as excinfo:
        migrate_bytes(tmp_path, stream)

    assert excinfo.value.__cause__ is None, label
    assert excinfo.value.__context__ is None, label
    assert not (tmp_path / "migrated.store").exists()


def nesting_cap() -> int:
    """Read the migrator's nesting cap at call time, so the tests follow the constant instead of repeating it.

    Returns:
        The deepest object nesting the migrator accepts.
    """
    module = importlib.import_module("lexilock.migrate")

    return int(module._MAX_NESTING)


def record_with_extra_key(key: bytes, value: bytes = b"N") -> bytes:
    """Build a protocol 4 record ``{'object': 'rec', 'data': {}, <key>: <value>}`` from raw opcodes.

    Args:
        key: Opcodes that push the extra key.
        value: Opcodes that push the extra value, ``None`` by default.

    Returns:
        The pickle bytes, built without recursion so a very deep key is cheap to make.
    """
    opcodes = b"\x80\x04}" + short_unicode("object") + short_unicode("rec") + b"s" + short_unicode("data") + b"}s"

    return opcodes + key + value + b"s."


def tuple_chain(levels: int) -> bytes:
    """Build opcodes for ``None`` wrapped in ``levels`` one-item tuples, with no MARK involved.

    Args:
        levels: How many ``TUPLE1`` opcodes to apply.

    Returns:
        The opcodes, whose result is nested ``levels`` deep.
    """
    return b"N" + b"\x85" * levels


def dict_chain(levels: int) -> bytes:
    """Build opcodes for one dict nested ``levels`` deep, using only EMPTY_DICT and SETITEM.

    Args:
        levels: How many dicts the chain holds, so the result's depth is ``levels``.

    Returns:
        The opcodes: every level pushes an empty dict and a key, and one SETITEM per level folds it into its parent.
    """
    key = short_unicode("k")

    return b"}" + (key + b"}") * (levels - 1) + b"s" * (levels - 1)


def migrate_bytes(tmp_path: Path, content: bytes) -> Any:
    """Write a source file and migrate it to a fresh destination with the standard test arguments.

    Args:
        tmp_path: The pytest temporary directory for this test.
        content: The bytes of the 1.x source.

    Returns:
        The report ``migrate_v1`` returns.
    """
    source = tmp_path / "source.store"
    source.write_bytes(content)

    return migrate_v1(
        source, tmp_path / "migrated.store", v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True
    )


CHILD_SCRIPT: str = (
    "import sys\n"
    "from lexilock.errors import MigrationError\n"
    "from lexilock.migrate import migrate_v1\n"
    "try:\n"
    "    migrate_v1(sys.argv[1], sys.argv[2], v1_encoding='base64', passphrase=sys.argv[3], trust_source=True)\n"
    "except MigrationError as error:\n"
    "    print('refused', error.__cause__ is None, error.__context__ is None)\n"
)


def mark_chain(levels: int) -> bytes:
    """Build opcodes for one dict nested ``levels`` deep, using MARK and SETITEMS.

    Args:
        levels: How many dicts the chain holds, so the result's depth is ``levels``.

    Returns:
        The opcodes: every level but the last pushes an empty dict, and every level opens a mark and pushes a key. One
        SETITEMS per level then closes its mark around its child.
    """
    key = short_unicode("k")

    return b"}" + (b"(" + key + b"}") * (levels - 1) + b"(" + key + b"N" + b"u" * levels


DEEP_PAYLOADS: dict[str, bytes] = {
    "setitem_chain": record_with_extra_key(short_unicode("x"), dict_chain(DEEP_LEVELS)),
    "mark_chain": record_with_extra_key(short_unicode("x"), mark_chain(DEEP_LEVELS)),
}


@pytest.mark.parametrize("payload", sorted(DEEP_PAYLOADS))
def test_structure_nested_past_the_interpreter_limit_is_refused_without_a_crash(payload: str, tmp_path: Path) -> None:
    """A 20,000-deep structure that could kill the stdlib unpickler is refused with no crash, checked in a child."""
    source = tmp_path / "crash.store"
    destination = tmp_path / "migrated.store"
    source.write_bytes(DEEP_PAYLOADS[payload])

    # A regression would crash the interpreter, so it runs in a child that takes the crash instead of pytest.
    completed = subprocess.run(
        [sys.executable, "-I", "-c", CHILD_SCRIPT, str(source), str(destination), DESTINATION_PHRASE],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr[-500:]
    assert completed.stdout == "refused True True\n"
    assert not destination.exists()


def test_tuple_key_at_the_recursion_limit_is_refused_by_the_allowlist(tmp_path: Path) -> None:
    """A 5,000-deep tuple key used to escape as RecursionError; the tuple opcode is now refused outright."""
    with pytest.raises(MigrationError, match=rf"record 0 {FOREIGN_INSTRUCTION} \(TUPLE1\)"):
        migrate_bytes(tmp_path, record_with_extra_key(tuple_chain(5_000)))

    assert not (tmp_path / "migrated.store").exists()


def test_pop_right_after_mark_cannot_hide_nesting(tmp_path: Path) -> None:
    """Regression note: 100 rounds of POP right after MARK, against a cap of 32, are refused as a foreign opcode.

    Such a stream once hid its nesting from a count made apart from the loader. POP is not allowed at all now, so the
    first one ends the record.
    """
    rounds = 100
    opcodes = b"\x80\x04}" + b"(" + b"N" * (rounds + 1) + b"\x85(0" * rounds + b"NNNu."

    assert rounds > nesting_cap()

    with pytest.raises(MigrationError, match=FOREIGN_INSTRUCTION):
        migrate_bytes(tmp_path, opcodes)

    assert not (tmp_path / "migrated.store").exists()


# One opcode of each family a 1.x store never needs, with the argument bytes the opcode reads.
REFUSED_OPCODES: dict[str, bytes] = {
    "TUPLE1": b"N\x85",
    "EMPTY_LIST": b"]",
    "EMPTY_SET": b"\x8f",
    "POP": b"0",
    "POP_MARK": b"(N1",
    "DUP": b"N2",
    "REDUCE": b"NNR",
    "GLOBAL": b"cos\nsystem\n",
    "BUILD": b"}Nb",
}


@pytest.mark.parametrize("name", sorted(REFUSED_OPCODES))
def test_instruction_outside_the_allowlist_is_refused_by_name(name: str, tmp_path: Path) -> None:
    """Each family of instruction a 1.x store never contains is refused, naming the opcode and no value."""
    with pytest.raises(MigrationError, match=rf"record 0 {FOREIGN_INSTRUCTION} \({name}\)") as excinfo:
        migrate_bytes(tmp_path, b"\x80\x04}" + REFUSED_OPCODES[name] + b".")

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_deep_dict_built_with_marks_is_refused(tmp_path: Path) -> None:
    """A dict nested past the cap, built with MARK and SETITEMS, is refused."""
    value = mark_chain(nesting_cap() + 10)

    with pytest.raises(MigrationError, match="record 0 is nested more deeply"):
        migrate_bytes(tmp_path, record_with_extra_key(short_unicode("x"), value))


def test_deep_dict_built_with_setitem_is_refused(tmp_path: Path) -> None:
    """A dict nested past the cap, built with EMPTY_DICT and SETITEM, is refused."""
    value = dict_chain(nesting_cap() + 10)

    with pytest.raises(MigrationError, match="record 0 is nested more deeply"):
        migrate_bytes(tmp_path, record_with_extra_key(short_unicode("x"), value))


def test_memo_get_of_a_dict_is_refused_as_shared(tmp_path: Path) -> None:
    """A dict pushed again through the memo is refused, so a stale remembered depth can never hide nesting."""
    value = b"}q\x00h\x00"

    with pytest.raises(MigrationError, match="record 0 reuses one container"):
        migrate_bytes(tmp_path, record_with_extra_key(short_unicode("x"), value))


def test_memo_get_of_a_scalar_is_allowed(tmp_path: Path) -> None:
    """Text reused through the memo, which the 1.x pickler does for repeated strings, is still migrated."""
    # The extra key is stored in memo slot 0 with BINPUT, and the extra value fetches it back with BINGET.
    report = migrate_bytes(tmp_path, record_with_extra_key(short_unicode("x") + b"q\x00", b"h\x00"))

    assert report.dropped_keys == {"rec": ("x",)}


HUGE_MEMO_SLOT: int = 2**28
UNUSED_SLOT: str = r"record 0 uses a memo slot a 1\.x store never uses"


@pytest.mark.parametrize(
    "stream",
    [
        # LONG_BINPUT naming slot 2**28 on an empty memo: 9 bytes that make the C unpickler allocate about 4 GB.
        b"\x80\x04}r" + struct.pack("<I", HUGE_MEMO_SLOT) + b".",
        b"\x80\x04}q\x01.",
        b"\x80\x04}q\x00q\x02.",
        b"\x80\x04Nh\x00.",
        b"\x80\x04N\x94j" + struct.pack("<I", 1) + b".",
    ],
    ids=[
        "huge_long_binput",
        "binput_past_the_stores_so_far",
        "binput_skips_a_slot",
        "get_never_stored",
        "long_binget_unstored",
    ],
)
def test_memo_slot_the_pickler_never_uses_is_refused(stream: bytes, tmp_path: Path) -> None:
    """A store naming a slot above the number of stores so far, or a get of a slot never stored, is refused."""
    with pytest.raises(MigrationError, match=UNUSED_SLOT) as excinfo:
        migrate_bytes(tmp_path, stream)

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    assert not (tmp_path / "migrated.store").exists()


def test_nesting_at_the_cap_is_accepted(tmp_path: Path) -> None:
    """A record holding exactly the capped number of dicts is migrated, and one dict more is refused."""
    cap = nesting_cap()
    # The record dict and its ``data`` dict are two, so a chain of ``cap - 2`` more dicts puts the record at the cap.
    report = migrate_bytes(tmp_path, record_with_extra_key(short_unicode("x"), dict_chain(cap - 2)))

    assert report.dropped_keys == {"rec": ("x",)}
    assert (tmp_path / "migrated.store").exists()

    other = tmp_path / "other"
    other.mkdir()

    with pytest.raises(MigrationError, match="record 0 is nested more deeply"):
        migrate_bytes(other, record_with_extra_key(short_unicode("x"), dict_chain(cap - 1)))


def test_nesting_message_names_the_record_and_holds_no_value(tmp_path: Path) -> None:
    """The depth error names the record index of the second record and leaks nothing from the first or the second."""
    good = record_with_extra_key(short_unicode("x"), short_unicode("first-hidden-value"))
    bad = record_with_extra_key(short_unicode("x"), dict_chain(nesting_cap() + 5) + short_unicode("second-hidden"))

    with pytest.raises(MigrationError, match=r"record 1 is nested more deeply than a 1\.x store allows") as excinfo:
        migrate_bytes(tmp_path, good + bad)

    assert "hidden" not in str(excinfo.value)
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_truncated_record_is_still_a_migration_error(tmp_path: Path) -> None:
    """A record cut off before its STOP opcode is reported as an unreadable record, naming its index."""
    complete = record_with_extra_key(short_unicode("x"))

    with pytest.raises(MigrationError, match="record 1 cannot be read") as excinfo:
        migrate_bytes(tmp_path, complete + complete[:-3])

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_non_text_extra_key_is_named_by_type_only(tmp_path: Path) -> None:
    """An extra top-level key that is not text appears in dropped_keys as its type, never as its repr."""
    report = migrate_bytes(tmp_path, record_with_extra_key(b"K\x07", short_unicode("v")))

    assert report.dropped_keys == {"rec": ("<int key>",)}


def v1_record(protocol: int) -> bytes:
    """Hand-assemble the record ``{'object': 'rec', 'data': {'field': b'aGVsbG8='}}`` as 1.x wrote it for a protocol.

    The bytes match what ``pickle.dumps`` produces for the same record on CPython 3.12, which was checked once outside
    the test suite because the ``pickle`` module is banned in the tests.

    Args:
        protocol: 3, 4 or 5.

    Returns:
        The pickle bytes of one record.
    """
    if protocol == PROTOCOL_3:
        # Protocol 3 has no framing or MEMOIZE: text is BINUNICODE and every memoized item is stored with BINPUT.
        def text(index: int, value: str) -> bytes:
            return b"X" + len(value).to_bytes(4, "little") + value.encode() + b"q" + bytes([index])

        body = b"}q\x00(" + text(1, "object") + text(2, "rec") + text(3, "data") + b"}q\x04"
        body += text(5, "field") + b"C" + bytes([len(PAYLOAD_BASE64)]) + PAYLOAD_BASE64 + b"q\x06s" + b"u."

        return b"\x80\x03" + body

    # Protocols 4 and 5 frame the body and memoize with MEMOIZE, which takes no argument.
    def short_text(value: str) -> bytes:
        return short_unicode(value) + b"\x94"

    body = b"}\x94(" + short_text("object") + short_text("rec") + short_text("data") + b"}\x94"
    body += short_text("field") + b"C" + bytes([len(PAYLOAD_BASE64)]) + PAYLOAD_BASE64 + b"\x94su."

    return b"\x80" + bytes([protocol]) + b"\x95" + len(body).to_bytes(8, "little") + body


@pytest.mark.parametrize("protocol", [3, 4, 5])
def test_record_of_every_default_protocol_migrates(protocol: int, tmp_path: Path) -> None:
    """A realistic 1.x record migrates under protocol 3 (Python up to 3.7), 4 (3.8 and later) and 5."""
    report = migrate_bytes(tmp_path, v1_record(protocol))

    assert report.records == ("rec",)
    assert DataStore(tmp_path / "migrated.store", passphrase=DESTINATION_PHRASE, create=False)["rec"] == {
        "field": PAYLOAD_TEXT
    }


def test_each_record_has_its_own_memo(tmp_path: Path) -> None:
    """A memo get in a later record reads that record's own slot, as the 1.x pickler wrote it with a fresh memo."""
    first = v1_record(4)
    # Protocol 4, no frame. Memo slots: 0 dict, 1 'object', 2 'same', 3 'data', 4 inner dict. ``h\x02`` re-reads 'same'.
    second = b"\x80\x04}\x94(" + short_unicode("object") + b"\x94" + short_unicode("same") + b"\x94"
    second += short_unicode("data") + b"\x94}\x94h\x02C" + bytes([len(PAYLOAD_BASE64)]) + PAYLOAD_BASE64 + b"\x94su."

    migrate_bytes(tmp_path, first + second)

    assert DataStore(tmp_path / "migrated.store", passphrase=DESTINATION_PHRASE, create=False)["same"] == {
        "same": PAYLOAD_TEXT
    }


# Every scalar family the reader accepts. The pairs that compare equal in Python but read differently (``True``, 1
# and 1.0, ``-0.0`` and 0.0) are all present, and the comparison by ``repr`` tells each of them apart.
SCALAR_PUSHES: list[bytes] = [
    b"N",
    b"K\x01",
    short_unicode("a"),
    b"C\x01b",
    b"\x88",
    b"\x89",
    b"G" + struct.pack(">d", 2.5),
    b"G" + struct.pack(">d", 0.0),
    b"G" + struct.pack(">d", 1.0),
    b"G" + struct.pack(">d", -0.0),
    b"\x8a\x01\xff",
    b"J" + struct.pack("<i", -70000),
]
# A NaN is never equal to itself, so it only appears as a value, never as a key.
VALUE_ONLY_PUSHES: list[bytes] = [b"G" + struct.pack(">d", math.nan)]
NOISE_OPCODES: list[bytes] = [b"]", b"\x85", b"0", b"2", b"1", b"a", b"R", b"b", b"\x94", b"h\x07", b"q\x09", b"t"]
MAX_OPEN_MARKS: int = 6
MEMO_SLOTS: int = 4
NOISY_STREAM_SHARE: float = 0.2
SHARED_DICT_SHARE: float = 0.05
MIN_CHECKED_STREAMS: int = 150


STRUCTURED_SHARE: float = 0.5
MAX_STRUCTURED_DEPTH: int = 9
NEST_SHARE: float = 0.4
MAX_ITEMS: int = 4
BATCH_SHARE: float = 0.6
MEMOIZE_SHARE: float = 0.3


def structured_dict(rng: random.Random, depth: int, memo: list[int]) -> bytes:
    """Build the opcodes of one well-formed dict, which may hold other dicts and memo gets of scalar keys.

    Args:
        rng: The seeded random source.
        depth: How many dicts enclose this one, so the nesting stops at ``MAX_STRUCTURED_DEPTH``.
        memo: The memo slots stored so far, shared by the whole stream and extended in place.

    Returns:
        The opcodes that leave exactly this dict on the stack. Items are added one SETITEM at a time or as one
        MARK and SETITEMS batch, as the pickler does.
    """
    count = rng.randint(0, MAX_ITEMS)
    batch = count > 1 and rng.random() < BATCH_SHARE
    body = b""

    for _ in range(count):
        key = rng.choice(SCALAR_PUSHES)

        if rng.random() < MEMOIZE_SHARE:
            key += b"\x94"
            memo.append(len(memo))

        if depth < MAX_STRUCTURED_DEPTH and rng.random() < NEST_SHARE:
            value = structured_dict(rng, depth + 1, memo)
        elif memo and rng.random() < MEMOIZE_SHARE:
            value = b"h" + bytes([rng.choice(memo)])
        else:
            value = rng.choice(SCALAR_PUSHES + VALUE_ONLY_PUSHES)

        body += key + value + (b"" if batch else b"s")

    return b"}" + (b"(" + body + b"u" if batch else body)


def random_stream(rng: random.Random) -> bytes:
    """Build a random opcode stream over the allowed alphabet, leaning toward streams that really unpickle.

    The generator keeps a model of what the stack holds (a dict or a scalar), so most operations are applicable, and now
    and then drops in an opcode at random, so refusals, underflows and failed loads are exercised too.

    Args:
        rng: The seeded random source.

    Returns:
        A protocol 4 stream ending in STOP.
    """
    # Half the streams are well formed, because a random walk rarely ends with exactly one object on the stack.
    if rng.random() < STRUCTURED_SHARE:
        return b"\x80\x04" + structured_dict(rng, 1, []) + b"."

    parts: list[bytes] = [b"\x80\x04"]
    is_dict: list[bool] = []
    marks: list[int] = []
    slots: dict[int, bool] = {}
    use_memoize = rng.random() < 0.5
    stored = 0

    op_count = rng.randint(1, DIFFERENTIAL_MAX_OPS)
    noise_at = rng.randrange(op_count) if rng.random() < NOISY_STREAM_SHARE else -1

    for position in range(op_count):
        floor = marks[-1] if marks else 0
        above = is_dict[floor:]
        paired = len(above) % 2 == 0 and not any(above[0::2])
        # Inside a mark the items alternate key, value, and a dict can never be a key.
        key_position = bool(marks) and len(above) % 2 == 0
        choices: list[tuple[bytes, str]] = [(rng.choice(SCALAR_PUSHES), "scalar")]

        if not key_position:
            choices += [(b"}", "dict"), (b"}", "dict")]

            # A mark is only opened above a dict, which is what the SETITEMS that closes it extends.
            if len(marks) < MAX_OPEN_MARKS and above and is_dict[-1]:
                choices.append((b"(", "mark"))

        if len(above) >= 3 and is_dict[-3] and not is_dict[-2]:
            choices += [(b"s", "setitem")] * 4

        if marks and paired:
            choices.append((b"u", "extend"))

        if above and (not is_dict[-1] or rng.random() < SHARED_DICT_SHARE):
            slot = stored if use_memoize else stored % MEMO_SLOTS
            choices.append((b"\x94" if use_memoize else b"q" + bytes([slot]), "memo"))

        readable = [
            number
            for number, holds_dict in sorted(slots.items())
            if not holds_dict or (not key_position and rng.random() < SHARED_DICT_SHARE)
        ]

        if readable:
            choices.append((b"h" + bytes([rng.choice(readable)]), "get"))

        opcodes, action = rng.choice(choices)

        if position == noise_at:
            opcodes, action = rng.choice(NOISE_OPCODES), "noise"

        parts.append(opcodes)

        if action in ("scalar", "dict"):
            is_dict.append(action == "dict")
        elif action == "mark":
            marks.append(len(is_dict))
        elif action == "setitem":
            del is_dict[-2:]
        elif action == "extend":
            del is_dict[marks.pop() :]
        elif action == "memo":
            slots[slot] = is_dict[-1]
            stored += 1
        elif action == "get":
            is_dict.append(slots[opcodes[1]])

    # Close every open mark, so most streams end the way a record would instead of failing at STOP.
    while marks:
        if len(is_dict) % 2 != marks[-1] % 2:
            parts.append(b"N")
            is_dict.append(False)

        parts.append(b"u")
        del is_dict[marks.pop() :]

    parts.append(b".")

    return b"".join(parts)


# Plain ``pickle`` is banned in this project's test source, so the reference results come from an isolated child. The
# child only loads streams the reader already accepted, which hold no global lookup and are at most a few dozen levels
# deep, so loading them cannot run code or exhaust the stack. It prints the repr of each result, or null on an error.
PICKLE_LOADS_SCRIPT: str = (
    "import json, pickle, sys\n"
    "results = []\n"
    "for hexed in json.load(sys.stdin):\n"
    "    try:\n"
    "        results.append(repr(pickle.loads(bytes.fromhex(hexed))))\n"
    "    except Exception:\n"
    "        results.append(None)\n"
    "json.dump(results, sys.stdout)\n"
)


def pickle_loads_in_child(streams: list[bytes]) -> list[str | None]:
    """Load streams with the standard ``pickle.loads`` in an isolated child interpreter.

    Args:
        streams: Pickle streams that are safe to load, each holding one object.

    Returns:
        For each stream, the repr of what ``pickle.loads`` returned, or ``None`` when it raised.
    """
    completed = subprocess.run(
        [sys.executable, "-I", "-c", PICKLE_LOADS_SCRIPT],
        input=json.dumps([stream.hex() for stream in streams]),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr[-500:]

    results: list[str | None] = json.loads(completed.stdout)

    return results


def read_with_reader(module: Any, stream: bytes) -> tuple[str | None, Any]:
    """Read one stream with the migrator's own reader.

    Args:
        module: The imported ``lexilock.migrate`` module.
        stream: The pickle bytes.

    Returns:
        The refusal message and ``None`` when the stream was refused, otherwise ``None`` and the object it holds. An
        accepted stream must be consumed to its last byte.
    """
    source = io.BytesIO(stream)

    try:
        record = module._read_record(source, 0)
    except MigrationError as refusal:
        return str(refusal), None

    assert source.tell() == len(stream), stream.hex()

    return None, record


def real_depth(value: Any) -> int:
    """Measure how deeply dicts nest in an object, without recursion.

    Args:
        value: The unpickled object.

    Returns:
        0 for anything that is not a dict, otherwise the number of dict levels, an empty dict being 1.
    """
    deepest = 0
    pending: list[tuple[Any, int]] = [(value, 1)]

    while pending:
        current, level = pending.pop()

        if isinstance(current, dict):
            deepest = max(deepest, level)
            pending.extend((inner, level + 1) for inner in current.values())

    return deepest


def count_dicts(stream: bytes) -> int:
    """Count the dict-creating opcodes of a stream, reading only as far as the opcodes stay readable.

    Args:
        stream: The pickle bytes.

    Returns:
        The number of ``EMPTY_DICT`` opcodes met before the stream ends or stops being readable.
    """
    count = 0

    try:
        for opcode, _arg, _position in pickletools.genops(stream):
            count += opcode.name == "EMPTY_DICT"
    except Exception:  # noqa: S110 - a stream cut short or malformed simply stops the count
        pass

    return count


@pytest.mark.parametrize("cap", [SMALL_CAP, None], ids=["small_cap", "real_cap"])
def test_reader_agrees_with_pickle_loads_and_never_exceeds_the_cap(
    cap: int | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over random streams, every one the reader accepts is no deeper than the cap and equals ``pickle.loads``.

    A small cap is tried as well as the real one, because random streams rarely hold 32 dicts but often hold 12, so
    the boundary is exercised. A stream refused for depth must really hold more dicts than the cap, and the reader
    must consume an accepted stream to its last byte. The reader may refuse streams ``pickle.loads`` accepts, but it
    must never accept one ``pickle.loads`` rejects or build a different object from it.
    """
    module = importlib.import_module("lexilock.migrate")

    if cap is not None:
        monkeypatch.setattr(module, "_MAX_NESTING", cap)

    limit = int(module._MAX_NESTING)
    rng = random.Random(DIFFERENTIAL_SEED)  # noqa: S311 - a seeded generator for reproducible test streams, not security
    accepted: list[tuple[bytes, Any]] = []
    refused_too_deep = 0

    for _ in range(DIFFERENTIAL_STREAMS):
        stream = random_stream(rng)

        refusal, record = read_with_reader(module, stream)

        if refusal is not None:
            if "nested more deeply" in refusal:
                refused_too_deep += 1

                assert count_dicts(stream) > limit, stream.hex()

            continue

        assert real_depth(record) <= limit, stream.hex()

        accepted.append((stream, record))

    assert len(accepted) >= MIN_CHECKED_STREAMS

    references = pickle_loads_in_child([stream for stream, _record in accepted])

    for (stream, record), reference in zip(accepted, references, strict=True):
        assert reference is not None, stream.hex()
        assert repr(record) == reference, stream.hex()

    if cap is not None:
        assert refused_too_deep > 0


def test_frame_length_that_disagrees_with_the_opcodes_cannot_crash_the_migration(tmp_path: Path) -> None:
    """A FRAME that declares 4 bytes but is followed by a 20,000-deep tuple chain is refused, with no crash.

    The instruction decoder ignores frame lengths. A design that scanned with it and then loaded with the standard
    unpickler saw ``EMPTY_DICT, FRAME, LONG_BINPUT, STOP`` while the unpickler ran the chain and overflowed its stack.
    """
    source = tmp_path / "frame.store"
    destination = tmp_path / "migrated.store"
    head = b"\x80\x04}\x95" + struct.pack("<Q", 4) + b"r\x00\x00\x00" + b"\x00\x2e\x00\x00"
    tail = b"N" + b"\x85" * DEEP_LEVELS + b"N" + b"s."
    source.write_bytes(head + tail)

    completed = subprocess.run(
        [sys.executable, "-I", "-c", CHILD_SCRIPT, str(source), str(destination), DESTINATION_PHRASE],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr[-500:]
    assert completed.stdout == "refused True True\n"
    assert not destination.exists()


@pytest.mark.parametrize(
    "stream",
    [
        b"}.",
        b"\x80\x02}.",
        b"\x80\x06}.",
        b"\x80\x04\x80\x04}.",
        b"\x80\x04}\x80\x04.",
    ],
    ids=["no_header", "protocol_2", "protocol_6", "second_header_at_the_start", "header_in_the_middle"],
)
def test_record_must_start_with_one_protocol_3_to_5_header(stream: bytes, tmp_path: Path) -> None:
    """A record without a single leading PROTO of 3, 4 or 5 is refused, as is a PROTO anywhere else."""
    with pytest.raises(MigrationError, match=BAD_HEADER) as excinfo:
        migrate_bytes(tmp_path, stream)

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


# Built inside a child that has plain ``pickle``, which this project bans in test source. A value over 64 KiB makes the
# pickler flush its frame, and the shared objects make it emit memo gets. The expected text is what ``pickle.loads``
# returns for each record, so the comparison is against the standard unpickler and not against the input.
DUMPS_SCRIPT: str = """
import json
import pickle
import sys

big = bytes(range(256)) * 300
shared = b"c2hhcmVk"
records = [
    {"object": "alpha", "data": {"one": shared, "two": shared, "three": b"aGVsbG8="}},
    {
        "object": "beta",
        "data": {"big": big, "again": big, "text": "plain", "wide": "\\u00fc" * 40000, "mid": b"m" * 300},
        "alias": "alpha",
        7: None,
        70000: True,
        -5: False,
        300: 2.5,
        2.5: b"v",
        None: -(2**70),
        b"k": 2**2100,
        True: 1.5e300,
        False: "\\u00e9",
    },
    {"object": "gamma", "data": {"nested": {"inner": b"eA=="}, "k": "k"}, "k": "k"},
]
result = {}

for protocol in (3, 4, 5):
    chunks = [pickle.dumps(record, protocol=protocol) for record in records]
    result[str(protocol)] = {
        "file": b"".join(chunks).hex(),
        "expected": repr([pickle.loads(chunk) for chunk in chunks]),
    }

json.dump(result, sys.stdout)
"""

REAL_DUMP_OPCODES: frozenset[str] = frozenset(
    {
        "BINUNICODE",
        "SHORT_BINBYTES",
        "BINBYTES",
        "BININT",
        "BININT1",
        "BININT2",
        "LONG1",
        "LONG4",
        "BINFLOAT",
        "NONE",
        "NEWTRUE",
        "NEWFALSE",
        "BINGET",
        "EMPTY_DICT",
        "SETITEM",
        "SETITEMS",
    }
)


def opcode_names(blob: bytes) -> set[str]:
    """Collect the opcode names of every record in a file of back-to-back pickles.

    Args:
        blob: The file bytes.

    Returns:
        The distinct opcode names.
    """
    stream = io.BytesIO(blob)
    names: set[str] = set()

    while stream.tell() < len(blob):
        names.update(opcode.name for opcode, _arg, _position in pickletools.genops(stream))

    return names


@pytest.fixture(scope="module")
def real_dumps() -> dict[str, dict[str, str]]:
    """Have a child with plain ``pickle`` write realistic 1.x files at protocols 3, 4 and 5.

    Returns:
        For each protocol, the file as hex under ``"file"`` and the repr of what ``pickle.loads`` returns for each of
        its records under ``"expected"``.
    """
    completed = subprocess.run(
        [sys.executable, "-I", "-c", DUMPS_SCRIPT],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr[-500:]

    result: dict[str, dict[str, str]] = json.loads(completed.stdout)

    return result


@pytest.mark.parametrize("protocol", [3, 4, 5])
def test_reader_builds_the_same_objects_as_pickle_loads_for_real_dumps(
    protocol: int, real_dumps: dict[str, dict[str, str]]
) -> None:
    """Real pickler output for three records, at each protocol, reads to exactly what ``pickle.loads`` returns.

    The records repeat values (memo gets), hold a value over the frame size, and carry ints, floats, bools, ``None`` and
    bytes as extra keys and values, so the opcode families a real 1.x file uses are all exercised.
    """
    module = importlib.import_module("lexilock.migrate")
    blob = bytes.fromhex(real_dumps[str(protocol)]["file"])
    names = opcode_names(blob)

    assert REAL_DUMP_OPCODES <= names, sorted(REAL_DUMP_OPCODES - names)
    assert ("SHORT_BINUNICODE" in names) == (protocol >= PROTOCOL_4)
    assert ("FRAME" in names) == (protocol >= PROTOCOL_4)
    assert ("MEMOIZE" in names) == (protocol >= PROTOCOL_4)

    records = list(module._read_v1_records(blob))

    assert len(records) == RECORDS_PER_DUMP
    assert repr(records) == real_dumps[str(protocol)]["expected"]


def u8(text: str) -> bytes:
    """Encode a text as a ``BINUNICODE8`` opcode, which the pickler writes only for values over 4 GiB.

    Args:
        text: The text.

    Returns:
        The opcode bytes.
    """
    encoded = text.encode("utf-8")

    return b"\x8d" + struct.pack("<Q", len(encoded)) + encoded


def test_reader_matches_pickle_loads_for_the_instructions_real_dumps_never_reach() -> None:
    """The 8-byte-length text and bytes forms, ``LONG4`` and friends read to what ``pickle.loads`` returns."""
    module = importlib.import_module("lexilock.migrate")
    payload = b"payload"
    opcodes = b"\x80\x04}" + u8("object") + u8("rec") + b"s" + short_unicode("data") + b"}s"
    opcodes += u8("x") + b"\x8e" + struct.pack("<Q", len(payload)) + payload + b"s"
    opcodes += b"K\x07" + b"\x8a\x01\x05s"
    opcodes += b"J" + struct.pack("<i", -70000) + b"\x8b" + struct.pack("<i", 2) + b"\x01\x02s"
    opcodes += b"G" + struct.pack(">d", 2.5) + b"\x88s"
    opcodes += b"\x89Ns"
    opcodes += short_unicode("negative") + b"\x8a\x01\xff" + b"s"
    opcodes += short_unicode("negative_zero") + b"G" + struct.pack(">d", -0.0) + b"s"
    opcodes += short_unicode("not_a_number") + b"G" + struct.pack(">d", math.nan) + b"s."

    names = opcode_names(opcodes)

    assert {"BINUNICODE8", "BINBYTES8", "LONG1", "LONG4", "BININT", "BINFLOAT", "NEWTRUE", "NEWFALSE"} <= names

    refusal, record = read_with_reader(module, opcodes)
    (reference,) = pickle_loads_in_child([opcodes])

    assert refusal is None
    assert repr(record) == reference
    # The repr of a NaN carries no sign, and a negative zero is told from zero by its sign bit, so check both directly.
    assert record["negative"] == -1
    assert type(record["negative"]) is int
    assert record["negative_zero"] == 0.0
    assert math.copysign(1.0, record["negative_zero"]) == -1.0
    assert math.isnan(record["not_a_number"])


def test_random_bytes_are_refused_as_source(tmp_path: Path) -> None:
    """A file that is not a pickle at all raises MigrationError and creates no destination."""
    source = tmp_path / "noise.store"
    destination = tmp_path / "migrated.store"
    source.write_bytes(NOT_A_STORE)

    with pytest.raises(MigrationError):
        migrate_v1(source, destination, v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True)

    assert not destination.exists()
    assert source.read_bytes() == NOT_A_STORE
