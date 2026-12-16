"""Test that everyday use of LexiLock never loads the 1.x migrator."""

import subprocess
import sys
from pathlib import Path

CHILD_SCRIPT: str = """
import sys
from pathlib import Path

import lexilock

folder = Path(sys.argv[1])

plain = lexilock.DataStore(folder / "plain.store", unencrypted=True)
plain["greeting"] = "hello"
plain.save()
plain.close()

plain = lexilock.DataStore(folder / "plain.store", unencrypted=True)
plain["count"] = 1
plain.save()
plain.close()

secret = lexilock.DataStore(folder / "secret.store", passphrase="test passphrase")
secret["greeting"] = "hello"
secret.save()
secret.close()

secret = lexilock.DataStore(folder / "secret.store", passphrase="test passphrase")
secret["count"] = 1
secret.save()
secret.close()

print("lexilock.migrate" in sys.modules)
print("pickle" in sys.modules)
"""


def test_normal_use_does_not_import_migrate_or_pickle(tmp_path: Path) -> None:
    """Creating, saving, reopening and changing both kinds of store must leave migrate and pickle unimported.

    The child process runs with the real scrypt cost on purpose, so that no patching hides an import, and in
    isolated mode so that environment variables and the working directory cannot change what it imports.
    """
    result: subprocess.CompletedProcess[str] = subprocess.run(
        [sys.executable, "-I", "-c", CHILD_SCRIPT, str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )

    assert result.returncode == 0, result.stderr
    migrate_loaded, pickle_loaded = result.stdout.split()

    assert migrate_loaded == "False", "lexilock.migrate was imported during normal use"
    assert pickle_loaded == "False", "pickle was imported during normal use"
