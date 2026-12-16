"""Tests for ``DataStore``: construction, mapping behaviour, copies, repr and the save/reload/close lifecycle."""

import base64
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from lexilock import _container, _crypto, _fileio, _values
from lexilock._store import DataStore
from lexilock.errors import (
    ConflictError,
    DataStoreError,
    DecryptionError,
    EncryptionMismatchError,
    FormatError,
    LegacyFormatError,
    PassphraseError,
    ReadOnlyError,
    UnsupportedValueError,
)

# Throwaway strings that only exist for the tests; they protect nothing.
PASSPHRASE: str = "pw"  # noqa: S105
NEW_PASSPHRASE: str = "a-different-pw"  # noqa: S105
CANARY_PASSPHRASE: str = "canary-passphrase-3f9a"  # noqa: S105
CANARY_VALUE: str = "canary-value-7c21"

MAGIC = b"\x89LXL\r\n\x1a\n"
FIXED_PREFIX_LENGTH = 14
HEADER_LENGTH_SLICE = slice(10, 14)
BULK_ITEMS = 50
ACCESS_ROUNDS = 20
CRAFTED_PAYLOAD_BYTES = 32


# ---------------------------------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------------------------------


def make_encrypted(path: Path, records: dict[str, Any] | None = None, passphrase: str = PASSPHRASE) -> None:
    """Write an encrypted store file holding the given records."""
    store = DataStore(path, passphrase=passphrase)

    for name, value in (records or {"a": 1}).items():
        store[name] = value

    store.save()


def make_plain(path: Path, records: dict[str, Any] | None = None) -> None:
    """Write an unencrypted store file holding the given records."""
    store = DataStore(path, unencrypted=True)

    for name, value in (records or {"a": 1}).items():
        store[name] = value

    store.save()


def split_file(data: bytes) -> tuple[dict[str, Any], bytes, bytes]:
    """Split file bytes into the parsed header, the raw header bytes and the payload."""
    header_length = int.from_bytes(data[HEADER_LENGTH_SLICE], "big")
    raw_header = data[FIXED_PREFIX_LENGTH : FIXED_PREFIX_LENGTH + header_length]

    return json.loads(raw_header), raw_header, data[FIXED_PREFIX_LENGTH + header_length :]


def with_header_bytes(data: bytes, new_header: bytes) -> bytes:
    """Rebuild a file around different header bytes, fixing up the declared header length."""
    _, _, payload = split_file(data)

    return data[: HEADER_LENGTH_SLICE.start] + len(new_header).to_bytes(4, "big") + new_header + payload


def read_header(path: Path) -> dict[str, Any]:
    """Return the parsed header of the store file at a path."""
    return split_file(path.read_bytes())[0]


class ScryptSpy:
    """A stand-in for the ``Scrypt`` class that records its use and delegates to the real one."""

    def __init__(self, real: Callable[..., Any], calls: list[str]) -> None:
        self._real = real
        self._calls = calls

    def __call__(self, **kwargs: Any) -> "ScryptSpy":
        """Record a construction and wrap a real instance."""
        self._calls.append("init")
        self._instance = self._real(**kwargs)

        return self

    def derive(self, key_material: bytes) -> bytes:
        """Record a derivation and run it for real."""
        self._calls.append("derive")

        return bytes(self._instance.derive(key_material))


@pytest.fixture
def scrypt_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace the ``Scrypt`` class used by ``_crypto`` with a spy and return its call log."""
    calls: list[str] = []
    monkeypatch.setattr(_crypto, "Scrypt", ScryptSpy(_crypto.Scrypt, calls))

    return calls


# ---------------------------------------------------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------------------------------------------------


def test_construct_neither_mode_raises(store_path: Path) -> None:
    with pytest.raises(PassphraseError):
        DataStore(store_path)


def test_construct_both_modes_raises(store_path: Path) -> None:
    with pytest.raises(PassphraseError):
        DataStore(store_path, passphrase=PASSPHRASE, unencrypted=True)


@pytest.mark.parametrize("passphrase", ["", b"", None])
def test_construct_empty_or_none_passphrase_raises(store_path: Path, passphrase: str | bytes | None) -> None:
    with pytest.raises(PassphraseError):
        DataStore(store_path, passphrase=passphrase)


def test_construct_unencrypted_false_without_passphrase_raises(store_path: Path) -> None:
    with pytest.raises(PassphraseError):
        DataStore(store_path, unencrypted=False)


def test_construct_wrong_passphrase_type_raises(store_path: Path) -> None:
    with pytest.raises(PassphraseError):
        DataStore(store_path, passphrase=1234)  # type: ignore[arg-type]


def test_construct_missing_file_without_create_raises_file_not_found(store_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        DataStore(store_path, passphrase=PASSPHRASE, create=False)


def test_construct_create_true_gives_empty_store_and_no_file(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE, create=True)

    assert len(store) == 0
    assert store.dirty is False
    assert not store_path.exists()


def test_construct_properties(store_path: Path) -> None:
    encrypted = DataStore(store_path, passphrase=PASSPHRASE)
    plain = DataStore(store_path.with_name("plain.store"), unencrypted=True)

    assert encrypted.path == store_path
    assert encrypted.encrypted is True
    assert plain.encrypted is False


def test_construct_accepts_str_path(store_path: Path) -> None:
    store = DataStore(str(store_path), unencrypted=True)

    assert store.path == store_path


def test_construct_wrong_passphrase_raises_decryption_error(store_path: Path) -> None:
    make_encrypted(store_path)

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=NEW_PASSPHRASE)


def test_construct_encrypted_file_opened_unencrypted_raises_mismatch(store_path: Path) -> None:
    make_encrypted(store_path)

    with pytest.raises(EncryptionMismatchError):
        DataStore(store_path, unencrypted=True)


def test_construct_plain_file_opened_with_passphrase_raises_mismatch(store_path: Path, scrypt_calls: list[str]) -> None:
    make_plain(store_path)

    with pytest.raises(EncryptionMismatchError):
        DataStore(store_path, passphrase=PASSPHRASE)

    assert scrypt_calls == []


def test_construct_legacy_pickle_raises_legacy_format_error(store_path: Path) -> None:
    store_path.write_bytes(b"\x80\x04N.")

    with pytest.raises(LegacyFormatError):
        DataStore(store_path, passphrase=PASSPHRASE)


def test_construct_garbage_file_raises_format_error(store_path: Path) -> None:
    store_path.write_bytes(b"this is not a store")

    with pytest.raises(FormatError):
        DataStore(store_path, unencrypted=True)


def test_construct_save_into_missing_directory_raises_file_not_found(tmp_path: Path) -> None:
    store = DataStore(tmp_path / "missing-dir" / "x.store", passphrase=PASSPHRASE)
    store["a"] = 1

    with pytest.raises(FileNotFoundError):
        store.save()


def test_construct_leaves_no_handle_open(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    renamed = store_path.with_name("renamed.store")

    store_path.rename(renamed)

    assert renamed.exists()
    assert store["a"] == 1


def test_construct_does_not_keep_the_passphrase(store_path: Path) -> None:
    make_encrypted(store_path, passphrase=CANARY_PASSPHRASE)
    store = DataStore(store_path, passphrase=CANARY_PASSPHRASE)
    store.change_passphrase(CANARY_PASSPHRASE + "-new")

    held = list(vars(store).values())

    assert CANARY_PASSPHRASE not in held
    assert CANARY_PASSPHRASE.encode() not in held
    assert CANARY_PASSPHRASE not in repr(vars(store))


def crafted_file(n: int, r: int) -> bytes:
    """Build an encrypted-looking file whose KDF header holds the given cost values and nothing real."""
    header = {
        "cipher": "aes-256-gcm",
        "nonce": base64.b64encode(os.urandom(12)).decode("ascii"),
        "kdf": {"name": "scrypt", "n": n, "r": r, "p": 1, "salt": base64.b64encode(os.urandom(16)).decode("ascii")},
    }

    return _container.encode_prefix(header) + os.urandom(CRAFTED_PAYLOAD_BYTES)


@pytest.mark.parametrize(("n", "r"), [(2**30, 8), (2**14, 0)], ids=["huge_n", "zero_r"])
def test_construct_caps_before_derive_rejects_crafted_header(
    store_path: Path, scrypt_calls: list[str], n: int, r: int
) -> None:
    store_path.write_bytes(crafted_file(n, r))

    with pytest.raises(FormatError):
        DataStore(store_path, passphrase=PASSPHRASE)

    assert scrypt_calls == []


def test_construct_tamper_header_key_order(store_path: Path) -> None:
    make_encrypted(store_path)
    data = store_path.read_bytes()
    header, raw_header, _ = split_file(data)
    reordered = json.dumps(dict(reversed(list(header.items()))), separators=(",", ":")).encode("utf-8")

    assert reordered != raw_header

    store_path.write_bytes(with_header_bytes(data, reordered))

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)


def test_construct_tamper_header_whitespace(store_path: Path) -> None:
    make_encrypted(store_path)
    data = store_path.read_bytes()
    header, _, _ = split_file(data)

    store_path.write_bytes(with_header_bytes(data, json.dumps(header, indent=1, sort_keys=True).encode("utf-8")))

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)


def test_construct_tamper_nonce_swap(store_path: Path) -> None:
    make_encrypted(store_path)
    data = store_path.read_bytes()
    header, _, _ = split_file(data)
    header["nonce"] = base64.b64encode(os.urandom(12)).decode("ascii")

    store_path.write_bytes(
        with_header_bytes(data, json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    )

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)


def test_construct_tamper_ciphertext_byte(store_path: Path) -> None:
    make_encrypted(store_path)
    data = bytearray(store_path.read_bytes())
    data[-20] ^= 0x01
    store_path.write_bytes(bytes(data))

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)


def test_construct_tamper_truncated_tag(store_path: Path) -> None:
    make_encrypted(store_path)
    store_path.write_bytes(store_path.read_bytes()[:-4])

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)


def test_construct_header_cipher_none_on_encrypted_file_cannot_decide_the_mode(
    store_path: Path, scrypt_calls: list[str]
) -> None:
    make_encrypted(store_path)
    store_path.write_bytes(with_header_bytes(store_path.read_bytes(), b'{"cipher":"none"}'))
    # Writing the file above derived a key; only the open below is being measured.
    scrypt_calls.clear()

    with pytest.raises(EncryptionMismatchError):
        DataStore(store_path, passphrase=PASSPHRASE)

    assert scrypt_calls == []


def test_construct_header_cipher_aes_on_plain_file_cannot_decide_the_mode(
    store_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    donor_path = tmp_path / "donor.store"
    make_encrypted(donor_path)
    donor_header = read_header(donor_path)
    make_plain(store_path)
    forged = {"cipher": "aes-256-gcm", "kdf": donor_header["kdf"], "nonce": donor_header["nonce"]}
    store_path.write_bytes(
        with_header_bytes(store_path.read_bytes(), json.dumps(forged, separators=(",", ":")).encode("utf-8"))
    )

    with pytest.raises(EncryptionMismatchError):
        DataStore(store_path, unencrypted=True)

    parse_calls: list[bytes] = []
    real_parse = _values.parse_payload

    def spy_parse(payload: bytes) -> Any:
        parse_calls.append(payload)

        return real_parse(payload)

    monkeypatch.setattr(_values, "parse_payload", spy_parse)

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)

    assert parse_calls == []


# ---------------------------------------------------------------------------------------------------------------------
# Mapping behaviour, copies and repr
# ---------------------------------------------------------------------------------------------------------------------


def test_mapping_basic_operations(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["a"] = 1
    store["b"] = {"x": [1, 2]}

    assert store["a"] == 1
    assert store["b"] == {"x": [1, 2]}
    assert "a" in store
    assert "zzz" not in store
    assert len(store) == 2
    assert sorted(store) == ["a", "b"]

    del store["a"]

    assert "a" not in store
    assert len(store) == 1


def test_mapping_missing_key_raises_key_error_and_get_returns_none(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)

    with pytest.raises(KeyError):
        store["missing"]

    with pytest.raises(KeyError):
        del store["missing"]

    assert store.get("missing") is None
    assert store.get("missing", 5) == 5


def test_mapping_items_keys_values_and_pop(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store.update({"a": 1, "b": 2})

    assert dict(store.items()) == {"a": 1, "b": 2}
    assert sorted(store.keys()) == ["a", "b"]
    assert sorted(store.values()) == [1, 2]
    assert store.pop("a") == 1
    assert store.pop("a", None) is None


def test_mapping_clear_empties_the_store(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store.update({"a": 1, "b": 2})
    store.clear()

    assert len(store) == 0
    assert store.dirty is True


def test_mapping_invalid_value_raises_at_assignment(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)

    with pytest.raises(UnsupportedValueError):
        store["a"] = {1, 2}

    with pytest.raises(UnsupportedValueError):
        store["a"] = float("nan")

    assert "a" not in store
    assert store.dirty is False


@pytest.mark.parametrize("name", ["", 5, b"x", None])
def test_mapping_invalid_name_raises_at_assignment(store_path: Path, name: Any) -> None:
    store = DataStore(store_path, unencrypted=True)

    with pytest.raises(UnsupportedValueError):
        store[name] = 1


def test_mapping_dirty_flag(store_path: Path) -> None:
    make_plain(store_path)
    store = DataStore(store_path, unencrypted=True)

    assert store.dirty is False

    store["b"] = 2

    assert store.dirty is True


def test_mapping_bulk_update_does_no_io_until_save(store_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    io_calls: list[str] = []

    for name in ("read_all", "fingerprint", "atomic_write"):
        monkeypatch.setattr(_fileio, name, lambda *args, _name=name, **kwargs: io_calls.append(_name))

    store.update({f"key{i}": {"i": i} for i in range(BULK_ITEMS)})

    assert store.dirty is True
    assert len(store) == BULK_ITEMS
    assert all(store[f"key{i}"] == {"i": i} for i in range(BULK_ITEMS))
    assert io_calls == []


def test_kdf_runs_once_per_open(store_path: Path) -> None:
    make_encrypted(store_path)
    calls: list[str] = []
    real_scrypt = _crypto.Scrypt

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(_crypto, "Scrypt", ScryptSpy(real_scrypt, calls))

        store = DataStore(store_path, passphrase=PASSPHRASE)

        for _ in range(ACCESS_ROUNDS):
            store["a"]

        for index in range(ACCESS_ROUNDS):
            store[f"w{index}"] = index

        store.save()

    assert calls.count("derive") == 1


def test_kdf_runs_once_per_passphrase_change(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    calls: list[str] = []

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(_crypto, "Scrypt", ScryptSpy(_crypto.Scrypt, calls))

        store.change_passphrase(NEW_PASSPHRASE)
        store.save()

    assert calls.count("derive") == 1


def test_copy_reading_returns_an_independent_copy(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["a"] = {"x": [1]}

    store["a"]["x"] = 99
    store["a"]["new"] = True

    assert store["a"] == {"x": [1]}
    assert store.dirty is True


def test_copy_assigning_copies_the_callers_object(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    value: dict[str, Any] = {"x": [1]}
    store["a"] = value

    value["x"].append(2)
    value["y"] = 3

    assert store["a"] == {"x": [1]}


def test_copy_values_from_items_are_copies(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["a"] = [1]

    for _, value in store.items():
        value.append(2)

    assert store["a"] == [1]


def test_repr_plain_store_shows_path_and_mode_only(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["secret"] = CANARY_VALUE
    text = repr(store)

    assert str(store_path) in text
    assert "unencrypted" in text
    assert CANARY_VALUE not in text


def test_repr_encrypted_store_hides_values_and_passphrase(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=CANARY_PASSPHRASE)
    store["secret"] = CANARY_VALUE
    text = repr(store)

    assert str(store_path) in text
    assert "encrypted" in text
    assert "unencrypted" not in text
    assert CANARY_VALUE not in text
    assert CANARY_PASSPHRASE not in text


# ---------------------------------------------------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------------------------------------------------


def test_lifecycle_round_trip_encrypted(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store["a"] = {"x": [1, "two", None, 3.5, True]}
    store.save()

    assert store.dirty is False
    assert DataStore(store_path, passphrase=PASSPHRASE)["a"] == {"x": [1, "two", None, 3.5, True]}


def test_lifecycle_round_trip_plain(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["é"] = "ünïcode"
    store.save()

    assert DataStore(store_path, unencrypted=True)["é"] == "ünïcode"


def test_lifecycle_plain_file_is_readable_sorted_indented_json(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["beta"] = 2
    store["alpha"] = 1
    store.save()
    data = store_path.read_bytes()

    assert data.startswith(MAGIC)
    assert read_header(store_path) == {"cipher": "none"}
    assert b'"records"' in data
    assert b'\n  "records": {\n' in data
    assert data.index(b'"alpha"') < data.index(b'"beta"')


def test_lifecycle_encrypted_file_hides_its_values(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store["secret"] = CANARY_VALUE
    store.save()

    assert CANARY_VALUE.encode() not in store_path.read_bytes()
    assert b'"records"' not in store_path.read_bytes()


def test_lifecycle_nonce_changes_per_save_and_salt_stays(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store["a"] = 1
    store.save()
    first = read_header(store_path)

    store["a"] = 2
    store.save()
    second = read_header(store_path)

    assert first["nonce"] != second["nonce"]
    assert first["kdf"]["salt"] == second["kdf"]["salt"]


def test_lifecycle_save_when_clean_does_not_rewrite(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    before = store_path.read_bytes()

    store.save()

    assert store_path.read_bytes() == before


def test_lifecycle_save_on_new_empty_store_writes_a_file_with_header(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store.save()

    assert store_path.exists()
    assert read_header(store_path) == {"cipher": "none"}
    assert len(DataStore(store_path, unencrypted=True)) == 0


def test_lifecycle_encrypted_new_empty_store_saves_a_file_with_header(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store.save()

    assert store_path.exists()
    assert read_header(store_path)["cipher"] == "aes-256-gcm"
    assert len(DataStore(store_path, passphrase=PASSPHRASE)) == 0


def fail_atomic_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every write of a store file fail with an ``OSError`` until the patch is undone."""

    def failing_write(path: Path, contents: bytes) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(_fileio, "atomic_write", failing_write)


def test_lifecycle_failed_save_keeps_pending_passphrase(store_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_encrypted(store_path)
    old_salt = read_header(store_path)["kdf"]["salt"]
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store.change_passphrase(NEW_PASSPHRASE)

    with monkeypatch.context() as patch:
        fail_atomic_write(patch)

        with pytest.raises(OSError, match="disk full"):
            store.save()

    assert store.dirty is True

    store.save()

    assert store.dirty is False
    assert read_header(store_path)["kdf"]["salt"] != old_salt
    assert DataStore(store_path, passphrase=NEW_PASSPHRASE)["a"] == 1

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)


def test_lifecycle_failed_save_in_close_keeps_store_open(store_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store["a"] = 1

    with monkeypatch.context() as patch:
        fail_atomic_write(patch)

        with pytest.raises(OSError, match="disk full"):
            store.close()

    assert store.dirty is True
    assert store["a"] == 1

    store.close()

    assert DataStore(store_path, passphrase=PASSPHRASE)["a"] == 1

    with pytest.raises(DataStoreError, match="closed"):
        store["a"]


def test_lifecycle_failed_save_in_with_block_keeps_store_open(
    store_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)

    with monkeypatch.context() as patch:
        fail_atomic_write(patch)

        with pytest.raises(OSError, match="disk full"):
            with store:
                store["a"] = 1

    assert store.dirty is True
    assert store["a"] == 1

    store.close()

    assert DataStore(store_path, passphrase=PASSPHRASE)["a"] == 1


def test_lifecycle_closed_beats_read_only(store_path: Path) -> None:
    make_plain(store_path)
    store = DataStore(store_path, unencrypted=True, read_only=True)
    store.close()

    with pytest.raises(DataStoreError, match="closed") as excinfo:
        store["b"] = 2

    assert not isinstance(excinfo.value, ReadOnlyError)

    with pytest.raises(DataStoreError, match="closed") as excinfo:
        store.save()

    assert not isinstance(excinfo.value, ReadOnlyError)


def test_lifecycle_context_manager_saves_on_clean_exit(store_path: Path) -> None:
    with DataStore(store_path, passphrase=PASSPHRASE) as store:
        store["a"] = 1

    assert DataStore(store_path, passphrase=PASSPHRASE)["a"] == 1

    with pytest.raises(DataStoreError, match="closed"):
        store["a"]


def test_lifecycle_context_manager_exception_leaves_file_untouched(store_path: Path) -> None:
    make_encrypted(store_path)
    before = store_path.read_bytes()

    with pytest.raises(RuntimeError, match="boom"):
        with DataStore(store_path, passphrase=PASSPHRASE) as store:
            store["b"] = 2

            raise RuntimeError("boom")

    assert store_path.read_bytes() == before


def test_lifecycle_close_saves_when_dirty_and_is_idempotent(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["a"] = 1
    store.close()
    store.close()

    assert DataStore(store_path, unencrypted=True)["a"] == 1


def test_lifecycle_closed_store_rejects_reads_and_writes(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store.close()

    with pytest.raises(DataStoreError, match="closed"):
        store["a"]

    with pytest.raises(DataStoreError, match="closed"):
        store["a"] = 1

    with pytest.raises(DataStoreError, match="closed"):
        len(store)

    with pytest.raises(DataStoreError, match="closed"):
        list(store)

    with pytest.raises(DataStoreError, match="closed"):
        store.save()

    with pytest.raises(DataStoreError, match="closed"):
        store.reload()


def test_lifecycle_reload_discards_unsaved_changes(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store["b"] = 2
    del store["a"]

    store.reload()

    assert dict(store) == {"a": 1}
    assert store.dirty is False


def test_lifecycle_reload_picks_up_a_plain_file_change(store_path: Path) -> None:
    make_plain(store_path)
    store = DataStore(store_path, unencrypted=True)
    other = DataStore(store_path, unencrypted=True)
    other["z"] = 26
    other.save()

    store.reload()

    assert store["z"] == 26


def test_lifecycle_reload_on_never_saved_store_gives_empty_store(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store["a"] = 1

    store.reload()

    assert len(store) == 0
    assert store.dirty is False


def test_lifecycle_reload_raises_file_not_found_when_a_read_file_vanished(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store_path.unlink()

    with pytest.raises(FileNotFoundError):
        store.reload()


def test_lifecycle_reload_raises_file_not_found_when_a_written_file_vanished(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)
    store["a"] = 1
    store.save()
    store_path.unlink()

    with pytest.raises(FileNotFoundError):
        store.reload()

    assert store["a"] == 1


def test_lifecycle_reload_of_never_saved_store_after_another_created_the_file_raises_rekeyed(
    store_path: Path,
) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)
    other = DataStore(store_path, passphrase=PASSPHRASE)
    other["a"] = 1
    other.save()

    with pytest.raises(DecryptionError, match="reopen"):
        store.reload()


def test_lifecycle_reload_after_rekeying_elsewhere_raises_and_keeps_state(store_path: Path) -> None:
    make_encrypted(store_path)
    first = DataStore(store_path, passphrase=PASSPHRASE)
    first["local"] = 1
    second = DataStore(store_path, passphrase=PASSPHRASE)
    second.change_passphrase(NEW_PASSPHRASE)
    second.save()

    with pytest.raises(DecryptionError, match="re-keyed"):
        first.reload()

    assert dict(first) == {"a": 1, "local": 1}
    assert first.dirty is True


def test_lifecycle_reload_after_kdf_parameters_changed_raises_and_keeps_state(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store["local"] = 1
    data = store_path.read_bytes()
    header, _, _ = split_file(data)
    header["kdf"]["n"] = header["kdf"]["n"] // 2
    store_path.write_bytes(
        with_header_bytes(data, json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    )

    with pytest.raises(DecryptionError, match="re-keyed"):
        store.reload()

    assert dict(store) == {"a": 1, "local": 1}


def test_lifecycle_change_passphrase(store_path: Path) -> None:
    make_encrypted(store_path)
    old_salt = read_header(store_path)["kdf"]["salt"]
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store.change_passphrase(NEW_PASSPHRASE)

    assert store.dirty is True

    store.save()

    assert read_header(store_path)["kdf"]["salt"] != old_salt

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=PASSPHRASE)

    assert DataStore(store_path, passphrase=NEW_PASSPHRASE)["a"] == 1


def test_lifecycle_change_passphrase_keeps_the_store_usable_afterwards(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store.change_passphrase(NEW_PASSPHRASE)
    store.save()

    store["b"] = 2
    store.save()

    assert dict(DataStore(store_path, passphrase=NEW_PASSPHRASE)) == {"a": 1, "b": 2}


def test_lifecycle_change_passphrase_rejects_an_empty_one(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE)

    with pytest.raises(PassphraseError):
        store.change_passphrase("")

    assert store.dirty is False


def test_lifecycle_change_passphrase_on_unencrypted_store_raises(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True)

    with pytest.raises(EncryptionMismatchError):
        store.change_passphrase(NEW_PASSPHRASE)


def test_lifecycle_change_passphrase_then_reload(store_path: Path) -> None:
    make_encrypted(store_path)
    store = DataStore(store_path, passphrase=PASSPHRASE)
    store.change_passphrase(NEW_PASSPHRASE)

    store.reload()

    assert store.dirty is False
    assert DataStore(store_path, passphrase=PASSPHRASE)["a"] == 1

    store["later"] = 5
    store.save()

    assert DataStore(store_path, passphrase=PASSPHRASE)["later"] == 5

    with pytest.raises(DecryptionError):
        DataStore(store_path, passphrase=NEW_PASSPHRASE)


def test_lifecycle_change_passphrase_conflict_reload_save(store_path: Path) -> None:
    make_encrypted(store_path)
    first = DataStore(store_path, passphrase=PASSPHRASE)
    first.change_passphrase(NEW_PASSPHRASE)
    second = DataStore(store_path, passphrase=PASSPHRASE)
    second["from_second"] = 2
    second.save()

    with pytest.raises(ConflictError):
        first.save()

    first.reload()

    assert first.dirty is False

    first["from_first"] = 1
    first.save()

    final = DataStore(store_path, passphrase=PASSPHRASE)

    assert dict(final) == {"a": 1, "from_second": 2, "from_first": 1}


def test_conflict_refused_save_changes_nothing(store_path: Path) -> None:
    make_encrypted(store_path)
    first = DataStore(store_path, passphrase=PASSPHRASE)
    first.change_passphrase(NEW_PASSPHRASE)
    first["mine"] = 1
    second = DataStore(store_path, passphrase=PASSPHRASE)
    second["theirs"] = 2
    second.save()
    bytes_before = store_path.read_bytes()

    with pytest.raises(ConflictError) as raised:
        first.save()

    assert store_path.read_bytes() == bytes_before
    assert first.dirty is True
    assert first["mine"] == 1
    assert "reload()" in str(raised.value)
    assert "force=True" in str(raised.value)
    assert PASSPHRASE not in str(raised.value)

    # The pending key material survived the refusal, so a forced save applies the new passphrase.
    first.save(force=True)

    assert DataStore(store_path, passphrase=NEW_PASSPHRASE)["mine"] == 1


def test_conflict_never_saved_store_saves_while_file_is_absent(store_path: Path) -> None:
    store = DataStore(store_path, passphrase=PASSPHRASE, create=True)
    store["a"] = 1

    store.save()

    assert DataStore(store_path, passphrase=PASSPHRASE)["a"] == 1


def test_conflict_never_saved_store_conflicts_with_file_created_by_another(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True, create=True)
    store["mine"] = 1
    other = DataStore(store_path, unencrypted=True, create=True)
    other["theirs"] = 2
    other.save()

    with pytest.raises(ConflictError):
        store.save()

    assert dict(DataStore(store_path, unencrypted=True)) == {"theirs": 2}


def test_conflict_clean_never_saved_store_conflicts_with_file_created_by_another(store_path: Path) -> None:
    store = DataStore(store_path, unencrypted=True, create=True)
    other = DataStore(store_path, unencrypted=True, create=True)
    other["theirs"] = 2
    other.save()

    with pytest.raises(ConflictError):
        store.save()


def test_conflict_clean_store_save_is_a_no_op_even_if_file_changed(store_path: Path) -> None:
    make_plain(store_path)
    first = DataStore(store_path, unencrypted=True)
    second = DataStore(store_path, unencrypted=True)
    second["theirs"] = 2
    second.save()
    bytes_before = store_path.read_bytes()

    first.save()

    assert store_path.read_bytes() == bytes_before


def test_conflict_raised_through_close_keeps_store_open(store_path: Path) -> None:
    make_plain(store_path)
    first = DataStore(store_path, unencrypted=True)
    first["mine"] = 1
    second = DataStore(store_path, unencrypted=True)
    second["theirs"] = 2
    second.save()

    with pytest.raises(ConflictError):
        first.close()

    assert first.dirty is True
    assert first["mine"] == 1

    first.save(force=True)
    first.close()

    assert dict(DataStore(store_path, unencrypted=True)) == {"a": 1, "mine": 1}


def test_conflict_raised_through_with_block_keeps_store_open(store_path: Path) -> None:
    make_plain(store_path)
    first = DataStore(store_path, unencrypted=True)
    second = DataStore(store_path, unencrypted=True)
    second["theirs"] = 2
    second.save()

    with pytest.raises(ConflictError):
        with first:
            first["mine"] = 1

    assert first.dirty is True
    assert first["mine"] == 1


def test_conflict_successful_save_updates_the_recorded_fingerprint(store_path: Path) -> None:
    make_plain(store_path)
    store = DataStore(store_path, unencrypted=True)
    store["b"] = 2

    store.save()

    store["c"] = 3
    store.save()

    assert dict(DataStore(store_path, unencrypted=True)) == {"a": 1, "b": 2, "c": 3}


def test_conflict_detected_when_size_and_mtime_are_unchanged(store_path: Path) -> None:
    make_plain(store_path)
    store = DataStore(store_path, unencrypted=True)
    original = store_path.read_bytes()
    original_stat = store_path.stat()

    # Same length, different content, and the original timestamps put back: only a content hash can tell.
    replaced = original.replace(b'"a": 1', b'"a": 2')
    assert replaced != original
    assert len(replaced) == len(original)
    store_path.write_bytes(replaced)
    os.utime(store_path, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
    replaced_stat = store_path.stat()
    assert replaced_stat.st_size == original_stat.st_size
    assert replaced_stat.st_mtime_ns == original_stat.st_mtime_ns

    store["b"] = 2

    with pytest.raises(ConflictError):
        store.save()

    assert store_path.read_bytes() == replaced


@pytest.mark.parametrize("encrypted", [True, False], ids=["encrypted", "plain"])
def test_lifecycle_read_only_blocks_every_change(store_path: Path, encrypted: bool) -> None:
    if encrypted:
        make_encrypted(store_path)
        store = DataStore(store_path, passphrase=PASSPHRASE, read_only=True)
    else:
        make_plain(store_path)
        store = DataStore(store_path, unencrypted=True, read_only=True)

    assert store["a"] == 1

    with pytest.raises(ReadOnlyError):
        store["b"] = 2

    with pytest.raises(ReadOnlyError):
        del store["a"]

    with pytest.raises(ReadOnlyError):
        store.save()

    with pytest.raises(ReadOnlyError):
        store.clear()

    with pytest.raises(ReadOnlyError):
        store.change_passphrase(NEW_PASSPHRASE)

    assert store.dirty is False
    assert store["a"] == 1


def test_lifecycle_read_only_clear_on_empty_store_still_raises(store_path: Path) -> None:
    make_plain(store_path, {})
    store = DataStore(store_path, unencrypted=True, read_only=True)

    with pytest.raises(ReadOnlyError):
        store.clear()


def test_lifecycle_read_only_close_does_not_write(store_path: Path) -> None:
    make_plain(store_path)
    before = store_path.read_bytes()
    store = DataStore(store_path, unencrypted=True, read_only=True)

    store.close()

    assert store_path.read_bytes() == before
