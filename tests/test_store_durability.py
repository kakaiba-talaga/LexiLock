"""Durability tests for the store: conflict detection between instances and crashes during a save."""

import os
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from lexilock import _fileio
from lexilock.errors import ConflictError

if TYPE_CHECKING:
    from lexilock._store import DataStore

# A throwaway value that only exists for the tests; it protects nothing.
TEST_PASSPHRASE: str = "durability-test-passphrase"  # noqa: S105
TEMP_SUFFIX: str = ".tmp"

# Both storage modes go through the same durability rules, so each test runs once per mode.
encryption_modes = pytest.mark.parametrize("encrypted", [True, False], ids=["encrypted", "plain"])


def open_store(path: Path, *, encrypted: bool) -> "DataStore":
    """Open a store on a path in the requested mode.

    The import happens here, not at module level, so that every test reports its own failure while the
    store module is missing, instead of one collection error hiding all of them.

    Args:
        path: The store file to open or create.
        encrypted: Whether to open it with the test passphrase or as an unencrypted store.

    Returns:
        A store opened on the path.
    """
    from lexilock._store import DataStore

    if encrypted:
        return DataStore(path, passphrase=TEST_PASSPHRASE)

    return DataStore(path, unencrypted=True)


def make_saved_store(path: Path, *, encrypted: bool) -> None:
    """Write a first version of the store file holding one record, then close the instance.

    Args:
        path: Where the store file is created.
        encrypted: Whether the file is encrypted.
    """
    store = open_store(path, encrypted=encrypted)
    store["base"] = {"value": 0}
    store.save()


def leftover_temp_files(directory: Path) -> list[str]:
    """List the temporary files a failed atomic write could leave behind.

    Args:
        directory: The directory that holds the store file.

    Returns:
        The names of all entries that end in the temporary-file suffix, hidden ones included.
    """
    return [name for name in os.listdir(directory) if name.endswith(TEMP_SUFFIX)]


def fail_replace(source: str, destination: str) -> None:
    """Stand in for ``os.replace`` and fail the way a full disk or a lost volume would.

    Args:
        source: The temporary file that would have been moved.
        destination: The target that would have been replaced.

    Raises:
        OSError: Always.
    """
    raise OSError("simulated failure while replacing the store file")


@encryption_modes
def test_conflict_second_instance_save_raises(store_path: Path, encrypted: bool) -> None:
    """A save from an instance whose file was changed by another instance is refused."""
    make_saved_store(store_path, encrypted=encrypted)
    first = open_store(store_path, encrypted=encrypted)
    second = open_store(store_path, encrypted=encrypted)

    first["from_first"] = 1
    first.save()
    after_first_save = store_path.read_bytes()

    second["from_second"] = 2

    with pytest.raises(ConflictError):
        second.save()

    assert store_path.read_bytes() == after_first_save
    assert second.dirty is True


@encryption_modes
def test_conflict_force_save_overwrites(store_path: Path, encrypted: bool) -> None:
    """``save(force=True)`` writes over the other instance's changes."""
    make_saved_store(store_path, encrypted=encrypted)
    first = open_store(store_path, encrypted=encrypted)
    second = open_store(store_path, encrypted=encrypted)

    first["from_first"] = 1
    first.save()
    second["from_second"] = 2
    second.save(force=True)

    assert second.dirty is False

    reopened = open_store(store_path, encrypted=encrypted)

    assert reopened["from_second"] == 2
    assert "from_first" not in reopened


@encryption_modes
def test_conflict_reload_then_save_succeeds(store_path: Path, encrypted: bool) -> None:
    """After ``reload()`` the instance holds the other instance's changes and can save its own on top."""
    make_saved_store(store_path, encrypted=encrypted)
    first = open_store(store_path, encrypted=encrypted)
    second = open_store(store_path, encrypted=encrypted)

    first["from_first"] = 1
    first.save()
    second.reload()

    assert second["from_first"] == 1

    second["from_second"] = 2
    second.save()

    reopened = open_store(store_path, encrypted=encrypted)

    assert reopened["from_first"] == 1
    assert reopened["from_second"] == 2


@encryption_modes
def test_conflict_file_deleted_externally(store_path: Path, encrypted: bool) -> None:
    """A file that disappears after the store was opened counts as a change on disk."""
    make_saved_store(store_path, encrypted=encrypted)
    store = open_store(store_path, encrypted=encrypted)

    store_path.unlink()
    store["after_delete"] = 1

    with pytest.raises(ConflictError):
        store.save()

    assert not store_path.exists()
    assert store.dirty is True


@encryption_modes
def test_crash_during_save_keeps_original_file(
    store_path: Path, monkeypatch: pytest.MonkeyPatch, encrypted: bool
) -> None:
    """A failing ``os.replace`` leaves the original bytes alone and no temporary file behind."""
    make_saved_store(store_path, encrypted=encrypted)
    original_bytes = store_path.read_bytes()
    store = open_store(store_path, encrypted=encrypted)
    store["new"] = {"value": 1}

    monkeypatch.setattr(_fileio.os, "replace", fail_replace)

    with pytest.raises(OSError, match="simulated failure"):
        store.save()

    assert store_path.read_bytes() == original_bytes
    assert leftover_temp_files(store_path.parent) == []


@encryption_modes
def test_crash_during_save_keeps_store_dirty(
    store_path: Path, monkeypatch: pytest.MonkeyPatch, encrypted: bool
) -> None:
    """After a failed save the unsaved edits are still pending."""
    make_saved_store(store_path, encrypted=encrypted)
    store = open_store(store_path, encrypted=encrypted)
    store["new"] = {"value": 1}

    monkeypatch.setattr(_fileio.os, "replace", fail_replace)

    with pytest.raises(OSError, match="simulated failure"):
        store.save()

    assert store.dirty is True
    assert store["new"] == {"value": 1}


@encryption_modes
def test_crash_during_save_later_save_succeeds(
    store_path: Path, monkeypatch: pytest.MonkeyPatch, encrypted: bool
) -> None:
    """Once the failure is gone, the same store saves its pending edits, with no spurious conflict."""
    make_saved_store(store_path, encrypted=encrypted)
    store = open_store(store_path, encrypted=encrypted)
    store["new"] = {"value": 1}

    with monkeypatch.context() as failing:
        failing.setattr(_fileio.os, "replace", fail_replace)

        with pytest.raises(OSError, match="simulated failure"):
            store.save()

    store.save()

    assert store.dirty is False
    assert leftover_temp_files(store_path.parent) == []

    reopened = open_store(store_path, encrypted=encrypted)

    assert reopened["new"] == {"value": 1}
    assert reopened["base"] == {"value": 0}
