"""Tests for the argument checks and the trust flag of the 1.x migrator."""

import importlib
import shutil
from pathlib import Path
from typing import Any

import pytest

from lexilock.errors import MigrationError, PassphraseError

FIXTURES: Path = Path(__file__).parent / "fixtures" / "v1"
SOURCE_NAME: str = "base64_p5.store"
DESTINATION_PHRASE: str = "destination passphrase"
V1_KEY: str = "lexilock-v1-fixture-key"
EXISTING_BYTES: bytes = b"bytes that were here first"
OMITTED: object = object()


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


@pytest.fixture
def source(tmp_path: Path) -> Path:
    """Copy a Base64 1.x fixture into the temporary directory.

    Args:
        tmp_path: The pytest temporary directory for this test.

    Returns:
        The path of the copy.
    """
    copy = tmp_path / SOURCE_NAME
    shutil.copyfile(FIXTURES / SOURCE_NAME, copy)

    return copy


@pytest.fixture
def destination(tmp_path: Path) -> Path:
    """Return a destination path that does not exist yet.

    Args:
        tmp_path: The pytest temporary directory for this test.

    Returns:
        A path inside the temporary directory.
    """
    return tmp_path / "migrated.store"


@pytest.mark.parametrize("trust", [OMITTED, False, 1, "True"], ids=["omitted", "false", "one", "string_true"])
def test_trust_flag_must_be_literally_true(tmp_path: Path, trust: object) -> None:
    """Anything but ``True`` raises before the source is touched, so a missing source still gives MigrationError."""
    missing_source = tmp_path / "does-not-exist.store"
    destination = tmp_path / "migrated.store"
    kwargs: dict[str, Any] = {"v1_encoding": "base64", "passphrase": DESTINATION_PHRASE}

    if trust is not OMITTED:
        kwargs["trust_source"] = trust

    with pytest.raises(MigrationError):
        migrate_v1(missing_source, destination, **kwargs)

    assert not destination.exists()


@pytest.mark.parametrize("encoding", ["hex", "AES", ""], ids=["hex", "upper_case", "empty"])
def test_unknown_encoding_is_refused(source: Path, destination: Path, encoding: str) -> None:
    """An encoding outside base64 and aes raises MigrationError."""
    with pytest.raises(MigrationError):
        migrate_v1(source, destination, v1_encoding=encoding, passphrase=DESTINATION_PHRASE, trust_source=True)

    assert not destination.exists()


def test_aes_without_key_is_refused(source: Path, destination: Path) -> None:
    """The aes encoding needs a v1_key."""
    with pytest.raises(MigrationError):
        migrate_v1(source, destination, v1_encoding="aes", passphrase=DESTINATION_PHRASE, trust_source=True)

    assert not destination.exists()


def test_base64_with_key_is_refused(source: Path, destination: Path) -> None:
    """The base64 encoding has no key, so one is a mistake."""
    with pytest.raises(MigrationError):
        migrate_v1(
            source, destination, v1_encoding="base64", v1_key=V1_KEY, passphrase=DESTINATION_PHRASE, trust_source=True
        )

    assert not destination.exists()


def test_passphrase_and_unencrypted_together_are_refused(source: Path, destination: Path) -> None:
    """Giving both a passphrase and unencrypted=True raises PassphraseError."""
    with pytest.raises(PassphraseError):
        migrate_v1(
            source,
            destination,
            v1_encoding="base64",
            passphrase=DESTINATION_PHRASE,
            unencrypted=True,
            trust_source=True,
        )

    assert not destination.exists()


def test_neither_passphrase_nor_unencrypted_is_refused(source: Path, destination: Path) -> None:
    """Giving neither a passphrase nor unencrypted=True raises PassphraseError."""
    with pytest.raises(PassphraseError):
        migrate_v1(source, destination, v1_encoding="base64", trust_source=True)

    assert not destination.exists()


def test_existing_destination_is_never_overwritten(source: Path, destination: Path) -> None:
    """An existing destination raises FileExistsError and keeps its bytes."""
    destination.write_bytes(EXISTING_BYTES)

    with pytest.raises(FileExistsError):
        migrate_v1(source, destination, v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True)

    assert destination.read_bytes() == EXISTING_BYTES


def test_successful_migration_is_silent(source: Path, destination: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A successful migration writes nothing to stdout or stderr."""
    migrate_v1(source, destination, v1_encoding="base64", passphrase=DESTINATION_PHRASE, trust_source=True)

    captured = capsys.readouterr()

    assert destination.exists()
    assert captured.out == ""
    assert captured.err == ""
