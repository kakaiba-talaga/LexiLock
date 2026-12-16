"""Tests for LexiLock's public package surface and its import boundaries."""

import ast
import importlib
import importlib.metadata
import tomllib
from pathlib import Path

import pytest

import lexilock

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
PACKAGE_DIR: Path = REPO_ROOT / "src" / "lexilock"

ERROR_NAMES: list[str] = [
    "DataStoreError",
    "PassphraseError",
    "DecryptionError",
    "EncryptionMismatchError",
    "FormatError",
    "UnsupportedVersionError",
    "LegacyFormatError",
    "UnsupportedValueError",
    "ConflictError",
    "ReadOnlyError",
    "MigrationError",
]

PICKLE_MODULES: set[str] = {"migrate.py"}
CRYPTOGRAPHY_MODULES: set[str] = {"_crypto.py", "migrate.py"}
KNOWN_SOURCE_FILES: set[str] = {"__init__.py", "_crypto.py", "_store.py"}


def _package_sources() -> dict[str, Path]:
    """Find every Python source file in the package, recursively.

    Returns:
        A mapping from each file's path relative to the package folder, as a POSIX string such as
        ``"migrate.py"`` or ``"sub/migrate.py"``, to the file itself.
    """
    return {path.relative_to(PACKAGE_DIR).as_posix(): path for path in sorted(PACKAGE_DIR.rglob("*.py"))}


def _imported_top_level_names(source_file: Path) -> set[str]:
    """Collect the top-level package name of every import statement in a source file.

    Args:
        source_file: The Python file to parse.

    Returns:
        The set of root module names, so ``import os.path`` and ``from os import path`` both yield ``"os"``.
    """
    tree: ast.Module = ast.parse(source_file.read_text(encoding="utf-8"), filename=str(source_file))
    names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None:
            names.add(node.module.split(".")[0])

    return names


def test_version_matches_installed_metadata_and_pyproject() -> None:
    """The package version, the installed metadata and pyproject.toml must all agree."""
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        declared: str = tomllib.load(handle)["project"]["version"]

    assert importlib.metadata.version("LexiLock") == declared
    assert lexilock.__version__ == declared


def test_distribution_name_is_lexilock() -> None:
    """The installed distribution must be named LexiLock, whatever case the lookup uses."""
    assert importlib.metadata.metadata("lexilock")["Name"] == "LexiLock"


def test_all_lists_the_public_surface() -> None:
    """``__all__`` must name the store, the version and every error class."""
    expected: set[str] = {"DataStore", "__version__", *ERROR_NAMES}

    assert sorted(lexilock.__all__) == sorted(expected)


@pytest.mark.parametrize("name", ["DataStore", "__version__", *ERROR_NAMES])
def test_public_name_is_importable_from_package(name: str) -> None:
    """Every public name must be reachable as an attribute of the package."""
    assert hasattr(lexilock, name)


def test_error_names_are_the_same_objects_as_in_errors_module() -> None:
    """The package must re-export the very classes defined in ``lexilock.errors``."""
    errors_module = importlib.import_module("lexilock.errors")

    for name in ERROR_NAMES:
        assert getattr(lexilock, name) is getattr(errors_module, name)


def test_source_scan_finds_the_known_package_files() -> None:
    """The confinement scans must actually see the package, so a wrong folder cannot make them pass vacuously."""
    assert KNOWN_SOURCE_FILES <= set(_package_sources())


def test_pickle_is_imported_only_by_the_migrator() -> None:
    """No module other than the 1.x migrator may import pickle."""
    offenders: list[str] = [
        relative_path
        for relative_path, source_file in _package_sources().items()
        if "pickle" in _imported_top_level_names(source_file) and relative_path not in PICKLE_MODULES
    ]

    assert offenders == []


def test_cryptography_is_imported_only_by_crypto_and_migrator() -> None:
    """Only the crypto layer and the 1.x migrator may import the cryptography package."""
    offenders: list[str] = [
        relative_path
        for relative_path, source_file in _package_sources().items()
        if "cryptography" in _imported_top_level_names(source_file) and relative_path not in CRYPTOGRAPHY_MODULES
    ]

    assert offenders == []
