"""Tests for whole-file reading, fingerprinting and atomic writing."""

import hashlib
import os
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from lexilock._fileio import atomic_write, fingerprint, read_all

ORIGINAL_BYTES = b"original contents"
REPLACEMENT_BYTES = b"replacement contents"
EXPECTED_ATTEMPTS = 5
EXPECTED_DELAYS = [0.05, 0.1, 0.2, 0.4]

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="retry is Windows-only")
not_windows = pytest.mark.skipif(sys.platform == "win32", reason="POSIX behaviour only")


def _real_replace() -> Callable[..., None]:
    """Return the genuine ``os.replace`` before any test patches it."""
    return os.replace


def _leftover_temp_files(directory: Path) -> list[str]:
    """List the names of any ``*.tmp`` files left in a directory."""
    return sorted(entry.name for entry in directory.glob("*.tmp"))


def test_read_all_returns_the_bytes(tmp_path: Path) -> None:
    target = tmp_path / "data.bin"
    target.write_bytes(b"\x00\x01 binary \xff")

    assert read_all(target) == b"\x00\x01 binary \xff"


def test_read_all_accepts_a_string_path(tmp_path: Path) -> None:
    target = tmp_path / "data.bin"
    target.write_bytes(ORIGINAL_BYTES)

    assert read_all(str(target)) == ORIGINAL_BYTES


def test_read_all_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read_all(tmp_path / "missing.bin")


def test_fingerprint_is_the_sha256_hex_digest() -> None:
    data = b"fingerprint me"

    assert fingerprint(data) == hashlib.sha256(data).hexdigest()


def test_fingerprint_of_empty_bytes() -> None:
    assert fingerprint(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_atomic_write_creates_a_new_file(tmp_path: Path) -> None:
    target = tmp_path / "new.store"

    atomic_write(target, ORIGINAL_BYTES)

    assert target.read_bytes() == ORIGINAL_BYTES
    assert _leftover_temp_files(tmp_path) == []


def test_atomic_write_replaces_an_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)

    atomic_write(target, REPLACEMENT_BYTES)

    assert target.read_bytes() == REPLACEMENT_BYTES
    assert _leftover_temp_files(tmp_path) == []


def test_atomic_write_failure_keeps_original_and_removes_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)

    def failing_replace(src: object, dst: object) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", failing_replace)

    with pytest.raises(OSError, match="simulated replace failure"):
        atomic_write(target, REPLACEMENT_BYTES)

    assert target.read_bytes() == ORIGINAL_BYTES
    assert _leftover_temp_files(tmp_path) == []
    assert [entry.name for entry in tmp_path.iterdir()] == ["existing.store"]


@windows_only
def test_windows_retry_succeeds_after_two_permission_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)
    real_replace = _real_replace()
    calls: list[int] = []
    delays: list[float] = []

    def flaky_replace(src: str, dst: str) -> None:
        calls.append(1)
        if len(calls) <= 2:
            raise PermissionError("simulated sharing violation")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", flaky_replace)
    monkeypatch.setattr(time, "sleep", delays.append)

    atomic_write(target, REPLACEMENT_BYTES)

    assert target.read_bytes() == REPLACEMENT_BYTES
    assert len(calls) == 3
    assert delays == EXPECTED_DELAYS[:2]
    assert _leftover_temp_files(tmp_path) == []


@windows_only
def test_windows_retry_gives_up_after_the_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)
    calls: list[int] = []
    delays: list[float] = []

    def locked_replace(src: str, dst: str) -> None:
        calls.append(1)
        raise PermissionError("simulated sharing violation")

    monkeypatch.setattr(os, "replace", locked_replace)
    monkeypatch.setattr(time, "sleep", delays.append)

    with pytest.raises(PermissionError):
        atomic_write(target, REPLACEMENT_BYTES)

    assert len(calls) == EXPECTED_ATTEMPTS
    assert delays == EXPECTED_DELAYS
    assert target.read_bytes() == ORIGINAL_BYTES
    assert _leftover_temp_files(tmp_path) == []


@windows_only
def test_windows_does_not_retry_other_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)
    calls: list[int] = []
    delays: list[float] = []

    def broken_replace(src: str, dst: str) -> None:
        calls.append(1)
        raise OSError("simulated disk failure")

    monkeypatch.setattr(os, "replace", broken_replace)
    monkeypatch.setattr(time, "sleep", delays.append)

    with pytest.raises(OSError, match="simulated disk failure"):
        atomic_write(target, REPLACEMENT_BYTES)

    assert len(calls) == 1
    assert delays == []
    assert target.read_bytes() == ORIGINAL_BYTES
    assert _leftover_temp_files(tmp_path) == []


@windows_only
def test_windows_read_only_target_fails_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "readonly.store"
    target.write_bytes(ORIGINAL_BYTES)
    target.chmod(stat.S_IREAD)
    monkeypatch.setattr(time, "sleep", lambda seconds: None)

    try:
        with pytest.raises(PermissionError):
            atomic_write(target, REPLACEMENT_BYTES)

        assert target.read_bytes() == ORIGINAL_BYTES
        assert _leftover_temp_files(tmp_path) == []
        assert [entry.name for entry in tmp_path.iterdir()] == ["readonly.store"]
    finally:
        # A read-only file would otherwise stop tmp_path from being cleaned up.
        target.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_symlink_target_keeps_the_link_and_updates_the_real_file(tmp_path: Path) -> None:
    real_file = tmp_path / "real.store"
    link = tmp_path / "link.store"
    real_file.write_bytes(ORIGINAL_BYTES)

    try:
        os.symlink(real_file, link)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symlinks are unavailable here: {error}")

    atomic_write(link, REPLACEMENT_BYTES)

    assert link.is_symlink()
    assert real_file.read_bytes() == REPLACEMENT_BYTES
    assert link.read_bytes() == REPLACEMENT_BYTES
    assert _leftover_temp_files(tmp_path) == []


def test_missing_parent_directory_raises_and_leaves_nothing(tmp_path: Path) -> None:
    target = tmp_path / "missing_dir" / "data.store"

    with pytest.raises(FileNotFoundError):
        atomic_write(target, ORIGINAL_BYTES)

    assert list(tmp_path.iterdir()) == []


def test_failure_while_writing_keeps_original_and_removes_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)

    def failing_fsync(descriptor: int) -> None:
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(os, "fsync", failing_fsync)

    with pytest.raises(OSError, match="simulated fsync failure"):
        atomic_write(target, REPLACEMENT_BYTES)

    assert target.read_bytes() == ORIGINAL_BYTES
    assert [entry.name for entry in tmp_path.iterdir()] == ["existing.store"]


@not_windows
def test_no_retry_outside_windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)
    calls: list[int] = []

    def denied_replace(src: str, dst: str) -> None:
        calls.append(1)
        raise PermissionError("simulated permission error")

    monkeypatch.setattr(os, "replace", denied_replace)

    with pytest.raises(PermissionError):
        atomic_write(target, REPLACEMENT_BYTES)

    assert len(calls) == 1
    assert target.read_bytes() == ORIGINAL_BYTES
    assert _leftover_temp_files(tmp_path) == []


@not_windows
def test_posix_new_file_has_mode_0o600(tmp_path: Path) -> None:
    target = tmp_path / "new.store"

    atomic_write(target, ORIGINAL_BYTES)

    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@not_windows
def test_posix_existing_file_mode_is_carried_over(tmp_path: Path) -> None:
    target = tmp_path / "existing.store"
    target.write_bytes(ORIGINAL_BYTES)
    target.chmod(0o640)

    atomic_write(target, REPLACEMENT_BYTES)

    assert stat.S_IMODE(target.stat().st_mode) == 0o640
