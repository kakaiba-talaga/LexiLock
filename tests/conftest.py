"""Shared fixtures for the LexiLock test suite."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from lexilock import _crypto

FAST_SCRYPT_N: int = 2**14


@pytest.fixture(autouse=True)
def fast_kdf(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Lower the default scrypt cost so ordinary tests stay fast.

    Tests marked ``real_kdf`` keep the production cost, because they exist to exercise it.

    Args:
        request: The pytest request, used to look for the ``real_kdf`` marker.
        monkeypatch: The pytest monkeypatch fixture that undoes the change after the test.

    Yields:
        Nothing; the patch is active while the test runs.
    """
    if request.node.get_closest_marker("real_kdf") is None:
        monkeypatch.setattr(_crypto, "_SCRYPT_N", FAST_SCRYPT_N)

    yield


@pytest.fixture
def store_path(tmp_path: Path) -> Path:
    """Return a path for a store file inside the test's temporary directory.

    Args:
        tmp_path: The pytest temporary directory for this test.

    Returns:
        ``tmp_path / "test.store"``; the file does not exist yet.
    """
    return tmp_path / "test.store"
