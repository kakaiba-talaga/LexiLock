"""Tests for decoding real 1.x stores with the migrator."""

import base64
import hashlib
import importlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.decrepit.ciphers.modes import CFB8
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES

from lexilock import DataStore
from lexilock.errors import MigrationError

FIXTURES: Path = Path(__file__).parent / "fixtures" / "v1"
EXPECTED: dict[str, Any] = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))
DESTINATION_PHRASE: str = "destination passphrase"
WRONG_KEY: str = "lexilock-v1-wrong-key"
MIN_SECRET_LENGTH: int = 4
SPACES_FIELD: str = "spaces"
SPACES_BY_MODE: dict[str, str] = {"aes": "padded  ", "base64": "padded"}
DECODE_FAILURE: str = "wrong v1_key or wrong v1_encoding"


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


def migrate_fixture(name: str, tmp_path: Path, **overrides: Any) -> tuple[Path, Any]:
    """Migrate one fixture into an encrypted destination with the fixture's own mode and key.

    Args:
        name: The fixture name used in ``expected.json``.
        tmp_path: The pytest temporary directory for this test.
        **overrides: Keyword arguments that replace the defaults, for example a wrong ``v1_key``.

    Returns:
        The destination path and the migration report.
    """
    fixture = EXPECTED["fixtures"][name]
    destination = tmp_path / "migrated.store"
    kwargs: dict[str, Any] = {
        "v1_encoding": fixture["mode"],
        "passphrase": DESTINATION_PHRASE,
        "trust_source": True,
    }

    if fixture["key"] is not None:
        kwargs["v1_key"] = fixture["key"]

    kwargs.update(overrides)
    report = migrate_v1(copy_fixture(name, tmp_path), destination, **kwargs)

    return destination, report


def expected_records(name: str) -> dict[str, dict[str, str]]:
    """Build the records a correct migration of a fixture produces, from ``expected.json``.

    Args:
        name: The fixture name used in ``expected.json``.

    Returns:
        A mapping of record name to a mapping of field name to its recoverable value.
    """
    records: dict[str, dict[str, str]] = {}

    for record in EXPECTED["fixtures"][name]["records"]:
        records.setdefault(record["object"], {field: value["recoverable"] for field, value in record["fields"].items()})

    return records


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


@pytest.mark.parametrize(
    "name", ["aes_p5", "aes_p4", "base64_p5", "base64_p4"], ids=["aes_p5", "aes_p4", "base64_p5", "base64_p4"]
)
def test_decode_recovers_every_field(name: str, tmp_path: Path) -> None:
    """Every field comes back as the fixture's recoverable value, including the ones 1.x truncated."""
    destination, report = migrate_fixture(name, tmp_path)
    store = DataStore(destination, passphrase=DESTINATION_PHRASE, create=False)
    expected = expected_records(name)

    assert dict(store) == expected
    assert list(report.records) == list(expected)

    fields = EXPECTED["fixtures"][name]["records"][0]["fields"]

    for field, value in fields.items():
        if field.startswith("len_"):
            assert store["lengths"][field] == value["input"]

    assert store["lengths"]["unicode"] == fields["unicode"]["input"]


@pytest.mark.parametrize(
    "name", ["aes_p5", "aes_p4", "base64_p5", "base64_p4"], ids=["aes_p5", "aes_p4", "base64_p5", "base64_p4"]
)
def test_decode_never_strips_beyond_what_1x_discarded(name: str, tmp_path: Path) -> None:
    """Padded text keeps the trailing spaces in AES mode and loses them in Base64 mode."""
    destination, _ = migrate_fixture(name, tmp_path)
    store = DataStore(destination, passphrase=DESTINATION_PHRASE, create=False)

    assert store["lengths"][SPACES_FIELD] == SPACES_BY_MODE[EXPECTED["fixtures"][name]["mode"]]


def error_texts(error: BaseException) -> list[str]:
    """Collect the text of an error and of the errors chained to it.

    Args:
        error: The raised error.

    Returns:
        The ``str`` of the error, then of its ``__cause__`` and ``__context__`` when they are not ``None``.
    """
    chained = (error, error.__cause__, error.__context__)

    return [str(item) for item in chained if item is not None]


def test_wrong_v1_key_is_refused_without_leaking_values(tmp_path: Path) -> None:
    """A wrong v1_key raises MigrationError whose message and chained errors hold none of the expected values."""
    with pytest.raises(MigrationError, match=DECODE_FAILURE) as excinfo:
        migrate_fixture("aes_p5", tmp_path, v1_key=WRONG_KEY)

    assert not (tmp_path / "migrated.store").exists()

    for text in error_texts(excinfo.value):
        assert text
        assert [value for value in secret_values() if value in text] == []


def test_key_with_added_trailing_space_is_refused(tmp_path: Path) -> None:
    """The migrator does not strip the key, so one extra space is a different key."""
    with pytest.raises(MigrationError, match=DECODE_FAILURE):
        migrate_fixture("aes_p5", tmp_path, v1_key=EXPECTED["fixtures"]["aes_p5"]["key"] + " ")

    assert not (tmp_path / "migrated.store").exists()


def test_aes_store_read_as_base64_is_refused(tmp_path: Path) -> None:
    """Reading an AES store with the base64 encoding raises the decode failure for the first field."""
    with pytest.raises(MigrationError, match=rf"record 'lengths', field 'len_0': .*{DECODE_FAILURE}"):
        migrate_fixture("aes_p5", tmp_path, v1_encoding="base64", v1_key=None)

    assert not (tmp_path / "migrated.store").exists()


def test_base64_store_read_as_aes_is_refused(tmp_path: Path) -> None:
    """Reading a Base64 store with the aes encoding raises the decode failure for the first field."""
    with pytest.raises(MigrationError, match=rf"record 'lengths', field 'len_0': .*{DECODE_FAILURE}"):
        migrate_fixture("base64_p5", tmp_path, v1_encoding="aes", v1_key=EXPECTED["key"])

    assert not (tmp_path / "migrated.store").exists()


def test_short_values_with_wrong_key_are_refused(tmp_path: Path) -> None:
    """Short values still reveal a wrong key."""
    with pytest.raises(MigrationError, match=DECODE_FAILURE):
        migrate_fixture("aes_short", tmp_path, v1_key=WRONG_KEY)

    assert not (tmp_path / "migrated.store").exists()


def test_short_values_with_right_key_come_back_whole(tmp_path: Path) -> None:
    """The right key recovers the one, two and three character values."""
    destination, _ = migrate_fixture("aes_short", tmp_path)
    store = DataStore(destination, passphrase=DESTINATION_PHRASE, create=False)

    assert dict(store) == expected_records("aes_short")
    assert sorted(store["short"].values(), key=len) == ["a", "bc", "def"]


def test_aes_value_shorter_than_iv() -> None:
    """A stored value under the 16-byte IV raises MigrationError, not ValueError or IndexError."""
    module = importlib.import_module("lexilock.migrate")
    key = hashlib.sha256(EXPECTED["key"].encode("utf-8")).digest()

    with pytest.raises(MigrationError):
        module._decode_aes_value(base64.b64encode(b"short"), key, "some-record", "some-field")


def test_non_str_key_is_refused_and_names_record_and_path(tmp_path: Path) -> None:
    """An int key in the 1.x data raises MigrationError naming the record and field path, creating no file."""
    destination = tmp_path / "migrated.store"

    with pytest.raises(MigrationError) as excinfo:
        migrate_fixture("non_str_key", tmp_path)

    message = str(excinfo.value)

    assert "intkey" in message
    assert "[<int key>]" in message
    assert "integer keyed value" not in message
    assert not destination.exists()


def test_non_utf8_value_is_refused_and_names_record_and_field(tmp_path: Path) -> None:
    """Bytes that are not UTF-8 raise MigrationError naming the record and field, never the bytes."""
    with pytest.raises(MigrationError) as excinfo:
        migrate_fixture("base64_non_utf8", tmp_path)

    message = str(excinfo.value)
    leaked = EXPECTED["fixtures"]["base64_non_utf8"]["records"][0]["fields"]["blob"]["input_bytes_hex"]

    assert "binary" in message
    assert "blob" in message
    assert not (tmp_path / "migrated.store").exists()

    for text in error_texts(excinfo.value):
        assert leaked not in text.lower()
        assert "\\xff" not in text
        assert "\xff" not in text


def chained_errors(error: BaseException) -> list[BaseException]:
    """Walk every ``__cause__`` and ``__context__`` reachable from an error, ignoring ``__suppress_context__``.

    Args:
        error: The raised error.

    Returns:
        The chained errors, excluding the error itself, in discovery order without repeats.
    """
    found: list[BaseException] = []
    pending: list[BaseException] = [error]

    while pending:
        current = pending.pop()

        for linked in (current.__cause__, current.__context__):
            if linked is not None and all(linked is not seen for seen in found):
                found.append(linked)
                pending.append(linked)

    return found


def assert_chain_holds_no_value(error: BaseException, value: bytes) -> None:
    """Assert that no error chained to ``error`` is a Unicode error or carries the value in its attributes.

    Crash reporters read ``args`` and ``object`` directly, so hiding the chain from ``str`` is not enough.

    Args:
        error: The raised error.
        value: The secret bytes that must not be reachable; its text form is checked too when it decodes.
    """
    text = value.decode("utf-8", errors="replace")

    for linked in chained_errors(error):
        assert not isinstance(linked, UnicodeError)

        for held in (*linked.args, getattr(linked, "object", None)):
            if isinstance(held, bytes):
                assert value not in held
            elif isinstance(held, str):
                assert text not in held


def test_non_utf8_value_leaves_no_value_in_the_error_chain(tmp_path: Path) -> None:
    """The UnicodeDecodeError that holds the decoded bytes is not reachable from the raised MigrationError."""
    with pytest.raises(MigrationError) as excinfo:
        migrate_fixture("base64_non_utf8", tmp_path)

    leaked = bytes.fromhex(EXPECTED["fixtures"]["base64_non_utf8"]["records"][0]["fields"]["blob"]["input_bytes_hex"])

    assert_chain_holds_no_value(excinfo.value, leaked)


def test_non_ascii_text_value_leaves_no_value_in_the_error_chain(tmp_path: Path) -> None:
    """The UnicodeEncodeError that holds a non-ASCII stored str is not reachable from the raised MigrationError."""
    hidden = "caf\u00e9-s\u00e9cret"
    source = tmp_path / "non_ascii.store"

    def text(value: str) -> bytes:
        encoded = value.encode("utf-8")

        return b"\x8c" + bytes([len(encoded)]) + encoded

    # Hand-written protocol 4 record: a dict of 'object' -> 'rec' and 'data' -> {'field': <non-ASCII str>}.
    source.write_bytes(
        b"\x80\x04}" + text("object") + text("rec") + b"s" + text("data") + b"}" + text("field") + text(hidden) + b"ss."
    )

    with pytest.raises(MigrationError, match="record 'rec', field 'field'") as excinfo:
        migrate_v1(
            source, tmp_path / "migrated.store", v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True
        )

    assert_chain_holds_no_value(excinfo.value, hidden.encode("utf-8"))


def test_aes_non_utf8_value_leaves_no_value_in_the_error_chain(tmp_path: Path) -> None:
    """The AES path also raises with no UnicodeDecodeError reachable from the MigrationError."""
    module = importlib.import_module("lexilock.migrate")
    key = hashlib.sha256(EXPECTED["key"].encode("utf-8")).digest()
    iv = bytes(range(16))
    plaintext = base64.b64encode(b"\xff\xfe\xfd")
    encryptor = Cipher(AES(key), CFB8(iv)).encryptor()
    stored = base64.b64encode(iv + encryptor.update(plaintext) + encryptor.finalize())

    with pytest.raises(MigrationError) as excinfo:
        module._decode_aes_value(stored, key, "some-record", "some-field")

    assert_chain_holds_no_value(excinfo.value, b"\xff\xfe\xfd")


def test_aes_outer_base64_failure_leaves_no_value_in_the_error_chain() -> None:
    """A stored value that fails the outer Base64 decode raises with nothing of it reachable from the error."""
    module = importlib.import_module("lexilock.migrate")
    key = hashlib.sha256(EXPECTED["key"].encode("utf-8")).digest()
    stored = b"outer-secret-value!!"

    with pytest.raises(MigrationError) as excinfo:
        module._decode_aes_value(stored, key, "some-record", "some-field")

    assert b"outer-secret-value" not in str(excinfo.value).encode("utf-8")
    assert_chain_holds_no_value(excinfo.value, stored)


def test_unreadable_source_has_no_cause_or_context(tmp_path: Path) -> None:
    """A source that is not a pickle raises MigrationError with no original error attached to it."""
    source = tmp_path / "noise.store"
    source.write_bytes(bytes(range(64)))

    with pytest.raises(MigrationError, match="cannot be read") as excinfo:
        migrate_v1(
            source, tmp_path / "migrated.store", v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True
        )

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None


def test_dropped_keys_report_is_read_only(tmp_path: Path) -> None:
    """The frozen report's dropped_keys mapping refuses assignment and deletion."""
    _, report = migrate_fixture("extra_keys", tmp_path)

    with pytest.raises(TypeError):
        report.dropped_keys["other"] = ("x",)

    with pytest.raises(TypeError):
        del report.dropped_keys[next(iter(report.dropped_keys))]


def test_duplicate_names_keep_the_first_record(tmp_path: Path) -> None:
    """With two records of the same name the first wins and the report lists the skipped name."""
    destination, report = migrate_fixture("duplicate_names", tmp_path)
    store = DataStore(destination, passphrase=DESTINATION_PHRASE, create=False)

    assert dict(store) == {"dup": {"value": "first record"}}
    assert dict(store) == expected_records("duplicate_names")
    assert list(report.skipped_duplicates) == ["dup"]


def test_extra_top_level_keys_are_dropped_and_reported(tmp_path: Path) -> None:
    """An extra top-level key is left out of the store and listed by name in the report."""
    destination, report = migrate_fixture("extra_keys", tmp_path)
    store = DataStore(destination, passphrase=DESTINATION_PHRASE, create=False)
    name = EXPECTED["fixtures"]["extra_keys"]["records"][0]["object"]

    assert dict(store) == expected_records("extra_keys")
    assert dict(report.dropped_keys) == {name: ("meta",)}


def test_empty_source_gives_an_empty_saved_store(tmp_path: Path) -> None:
    """A zero-byte 1.x file migrates to an empty destination that exists on disk."""
    destination, report = migrate_fixture("empty", tmp_path, v1_encoding="base64", v1_key=None)

    assert destination.exists()
    assert len(DataStore(destination, passphrase=DESTINATION_PHRASE, create=False)) == 0
    assert list(report.records) == []


@pytest.mark.parametrize("name", ["aes_p5", "base64_p5"], ids=["aes", "base64"])
def test_unencrypted_destination_works(name: str, tmp_path: Path) -> None:
    """With unencrypted=True the destination is a plain store holding the same records."""
    destination, _ = migrate_fixture(name, tmp_path, passphrase=None, unencrypted=True)
    store = DataStore(destination, unencrypted=True, create=False)

    assert not store.encrypted
    assert dict(store) == expected_records(name)
