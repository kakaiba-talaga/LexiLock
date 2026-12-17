"""Whole-file reading, content fingerprinting and atomic writing for the store file."""

import contextlib
import hashlib
import os
import stat
import sys
import tempfile
import time
from pathlib import Path

IS_WINDOWS: bool = sys.platform == "win32"

# On Windows, os.replace can fail with a transient PermissionError while an antivirus scanner or an indexer
# briefly holds the target open. Waiting a little and trying again clears it almost every time.
REPLACE_MAX_ATTEMPTS: int = 5
REPLACE_BASE_DELAY_SECONDS: float = 0.05
TEMP_SUFFIX: str = ".tmp"


def read_all(path: str | os.PathLike[str]) -> bytes:
    """Read a whole file into memory and release the handle straight away.

    Args:
        path: The file to read.

    Returns:
        The complete contents of the file as bytes.
    """
    with open(path, "rb") as handle:
        data = handle.read()

    return data


def fingerprint(data: bytes) -> str:
    """Compute the SHA-256 fingerprint of some bytes.

    The fingerprint lets a caller notice that the file changed on disk between a read and a later write.

    Args:
        data: The bytes to fingerprint.

    Returns:
        The SHA-256 digest as a lowercase hexadecimal string.
    """
    return hashlib.sha256(data).hexdigest()


def _replace_with_retry(source: str, destination: str) -> None:
    """Move a finished temporary file over its target, retrying where the platform needs it.

    Only Windows retries. Elsewhere a PermissionError is a real problem (for example a read-only directory)
    and retrying would only delay the error.

    Args:
        source: The temporary file to move.
        destination: The target path to replace.

    Raises:
        PermissionError: If every attempt on Windows was refused, or at once on other platforms.
        OSError: For any other failure of the replace.
    """
    attempts = REPLACE_MAX_ATTEMPTS if IS_WINDOWS else 1
    delay = REPLACE_BASE_DELAY_SECONDS

    for attempt in range(1, attempts + 1):
        try:
            os.replace(source, destination)
        except PermissionError:
            if attempt == attempts:
                raise

            time.sleep(delay)
            delay *= 2
        else:
            return


def _fsync_directory(directory: str) -> None:
    """Flush a directory entry to disk so the rename itself survives a crash.

    Windows cannot open a directory this way, so the call is skipped there.

    Args:
        directory: The directory that holds the replaced file.
    """
    if IS_WINDOWS:
        return

    descriptor = os.open(directory, os.O_RDONLY)

    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path: str | os.PathLike[str], data: bytes) -> None:
    """Write bytes to a file so a reader sees either the old contents or the new, never a mix.

    The data goes to a temporary file in the same directory (so the final rename stays on one filesystem),
    is flushed and fsynced, and is then renamed over the target. Any failure removes the temporary file and
    leaves the original untouched.

    A symbolic link is followed first, so the file it points to is the one replaced and the link itself
    survives. The error from syncing the directory after the rename is not swallowed: it can reach the caller
    even though the new contents are already in place, because the rename cannot be undone and only its
    durability across a crash is in doubt.

    Args:
        path: The target file. It is created when missing and replaced when present.
        data: The complete new contents.

    Raises:
        FileNotFoundError: If the directory that should hold the file does not exist.
        PermissionError: If the replace is refused (after the retry budget on Windows).
        OSError: For any other failure to write, sync or replace, including a failed directory sync after the
            new file is already in place.
    """
    # Resolving the link up front keeps the temp file on the real file's filesystem and stops the replace from
    # swapping the link itself for a regular file.
    target = Path(os.path.realpath(path))
    directory = str(target.parent)
    descriptor, temp_name = tempfile.mkstemp(dir=directory, prefix="." + target.name + ".", suffix=TEMP_SUFFIX)

    try:
        try:
            handle = os.fdopen(descriptor, "wb")
        except BaseException:
            # Without a file object nothing else owns the descriptor, and an open one blocks the unlink on Windows.
            os.close(descriptor)

            raise

        with handle:
            handle.write(data)
            handle.flush()
            # The data must be durable before the rename, or a crash could leave a renamed but empty file.
            os.fsync(handle.fileno())

        with contextlib.suppress(FileNotFoundError):
            # mkstemp makes the file private (0o600); a replaced file keeps the permissions it already had.
            os.chmod(temp_name, stat.S_IMODE(os.stat(target).st_mode))

        _replace_with_retry(temp_name, str(target))
        _fsync_directory(directory)
    except BaseException:
        # The mode copy can leave the temp file read-only, which makes the unlink fail on Windows.
        with contextlib.suppress(OSError):
            os.chmod(temp_name, stat.S_IREAD | stat.S_IWRITE)

        with contextlib.suppress(OSError):
            os.unlink(temp_name)

        raise
