# LexiLock

An encrypted, dict-like record store in a single file.

A _record_ is a name that holds JSON-native data (dicts, lists, text, numbers, booleans and `None`). Open a file, read and change its records the way you would a `dict`, and call `save()` to write the whole file back in one atomic step.

To secure the _data_, LexiLock encrypts it with _AES-256-GCM_ using a key that `scrypt` derives from your passphrase. Records are stored as JSON, never as pickles, so opening a file does not run anything the file contains. An unencrypted mode exists for data that only needs to be portable, and it is labelled as unencrypted.

- [LexiLock](#lexilock)
    - [Moved from pyDataStore](#moved-from-pydatastore)
    - [Requirements](#requirements)
        - [Python Packages](#python-packages)
    - [Installation](#installation)
    - [Usage](#usage)
        - [Quick Start](#quick-start)
        - [Choosing a Mode](#choosing-a-mode)
        - [Names and Values](#names-and-values)
        - [Reading and Changing Records](#reading-and-changing-records)
        - [Saving](#saving)
        - [Changing the Passphrase](#changing-the-passphrase)
        - [Errors](#errors)
    - [Security Model](#security-model)
    - [Migrating from pyDataStore 1.x](#migrating-from-pydatastore-1x)
    - [1.x to 2.0 at a glance](#1x-to-20-at-a-glance)
    - [History](#history)
    - [Test Scripts](#test-scripts)
    - [Packaging](#packaging)
        - [Build](#build)
            - [Distribution](#distribution)
            - [Wheels](#wheels)
    - [Releasing](#releasing)
        - [Release Flow](#release-flow)
        - [Repository Settings](#repository-settings)
    - [Contribute](#contribute)
    - [License](#license)

## Moved from pyDataStore

LexiLock is the new name of pyDataStore.

- Install it as `LexiLock` from PyPI and import it as `lexilock`.
- The 2.0 API and the file format are new. Code written for 1.x does not run unchanged.
- 1.x files need to be converted with `lexilock.migrate.migrate_v1`. See [Migrating from pyDataStore 1.x](#migrating-from-pydatastore-1x).
- 1.x kept its records in Python pickles, and its AES mode had no integrity check, so a modified file went unnoticed. Do not use it for new work.

## Requirements

This requires **Python** `>=3.12`.

### Python Packages

- [cryptography](https://pypi.org/project/cryptography/) `>= 51.0`

## Installation

- Install the package in _Development_ mode. The `--group` option needs pip 25.1 or later, so run `python -m pip install --upgrade pip` first if your pip is older:

    ```bash
    python -m pip install --group dev -e .
    ```

- Install the package through PyPI:

    ```bash
    pip install LexiLock
    ```

    ```bash
    python3 -m pip install LexiLock
    ```

## Usage

Import the package as `lexilock`.

### Quick Start

- Create an encrypted store, add a record, and let the end of the `with` block save the file:

    ```python
    from lexilock import DataStore

    with DataStore("secrets.store", passphrase="correct horse battery staple") as store:
        store["github"] = {"user": "dummy-user", "password": "example-only"}
    ```

- Open it again with the same passphrase and read the record back:

    ```python
    from lexilock import DataStore

    with DataStore("secrets.store", passphrase="correct horse battery staple") as store:
        print(store["github"])
    ```

    ```text
    {'user': 'dummy-user', 'password': 'example-only'}
    ```

- Use an unencrypted store when the data only needs to be portable:

    ```python
    from lexilock import DataStore

    with DataStore("notes.store", unencrypted=True) as store:
        store["todo"] = ["write the docs", "tag the release"]
        print(len(store), list(store))
    ```

    ```text
    1 ['todo']
    ```

    The file holds a short header followed by readable JSON. Anyone who can write the file can change it, because nothing authenticates it.

### Choosing a Mode

`DataStore(path, *, passphrase=None, unencrypted=False, create=True, read_only=False)` reads, decrypts and parses the file as soon as it is constructed.

- Give **exactly one** of `passphrase` or `unencrypted=True`. Giving both, or neither, raises `PassphraseError`.

    ```python
    from lexilock import DataStore, EncryptionMismatchError, PassphraseError

    try:
        DataStore("secrets.store")
    except PassphraseError as error:
        print(error)

    try:
        DataStore("secrets.store", unencrypted=True)
    except EncryptionMismatchError as error:
        print(error)
    ```

    ```text
    a passphrase is required unless the store is opened with unencrypted=True
    the file is encrypted, but unencrypted=True was given
    ```

- The file has to match the mode you ask for. The choice always comes from your arguments, never from the file's own header, which is not authenticated.
- A passphrase is a non-empty `str` or `bytes`. Text is normalized to Unicode NFC, so the same visible passphrase derives the same key on every system. Nothing is stripped, so spaces count.
- `create=True` (the default) lets a missing file start as an empty store. The file appears on the first `save()`. With `create=False`, a missing file raises `FileNotFoundError`.
- `read_only=True` refuses every change and every save with `ReadOnlyError`.
- A 1.x file raises `LegacyFormatError`, and a file written by a newer format raises `UnsupportedVersionError`.
- Three read-only properties describe a store: `path`, `encrypted` and `dirty` (whether there are unsaved changes, including a pending passphrase change).

### Names and Values

- A name is a non-empty `str`. Whitespace-only and non-ASCII names are fine.
- A value is JSON-native data: `dict` (with `str` keys), `list`, `str`, `int`, `float`, `bool` and `None`. Floats must be finite.
- Types must match **exactly**. A subclass such as `OrderedDict` or an `IntEnum` is refused instead of silently turning into something else, and so are tuples, sets and `bytes`. Convert first:

    ```python
    from collections import OrderedDict

    from lexilock import DataStore, UnsupportedValueError

    store = DataStore("types.store", unencrypted=True)

    try:
        store["ordered"] = OrderedDict(retries=3)
    except UnsupportedValueError as error:
        print(error)

    store["ordered"] = dict(OrderedDict(retries=3))
    print(store["ordered"])
    ```

    ```text
    Unsupported type OrderedDict at the top level.
    {'retries': 3}
    ```

- Other limits: integers up to 4,300 digits, 200 levels of nesting, and 1,000,000 values per record. A value may not contain itself.
- Error messages say where a problem is and what kind it is, and never include the value, because a rejected value may be a secret.
- `update()` works like it does on a `dict`, but it is not all-or-nothing. If one item is invalid, the items before it stay applied in memory.

### Reading and Changing Records

- A store behaves like a `dict`: `in`, `len()`, iteration, `del`, `clear()`, `update()`, `keys()`, `items()` and `get()` all work.
- Reads return **copies** and assignments store **copies**. Changing a value you read does not change the store, so assign the whole record again:

    ```python
    from lexilock import DataStore

    store = DataStore("copies.store", unencrypted=True)
    store["config"] = {"retries": 3}

    store["config"]["retries"] = 5
    print(store["config"])

    config = store["config"]
    config["retries"] = 5
    store["config"] = config
    print(store["config"])
    ```

    ```text
    {'retries': 3}
    {'retries': 5}
    ```

- A missing name raises `KeyError`. Use `get()` when a missing name is normal:

    ```python
    from lexilock import DataStore

    store = DataStore("missing.store", unencrypted=True)

    try:
        store["nope"]
    except KeyError:
        print("KeyError")

    print(store.get("nope"))
    print(store.get("nope", {}))
    ```

    ```text
    KeyError
    None
    {}
    ```

### Saving

Nothing touches the disk after the constructor until you save.

- `save()` writes the whole file in one atomic step: a temporary file is written, flushed, and then renamed over the target. A failed save leaves the old file and the in-memory state as they were. A clean store that already has a file does nothing.
- `close()` saves any unsaved changes and releases the store. Closing twice is harmless. If the final save fails, the error propagates and the store stays open.
- A `with` block calls `close()` on a clean exit. If an exception is passing, it discards the unsaved changes and closes instead.
- `reload()` discards every unsaved change, **including a pending passphrase change**, and reads the file again.
- A closed store raises `DataStoreError` on any read, change or save.
- A read-only store raises `ReadOnlyError` on any change or save, even `clear()` on an empty store.

Before it writes, `save()` compares the file on disk with the one the store last loaded or wrote. If another writer changed it, `save()` raises `ConflictError` and writes nothing. Call `reload()` to discard your changes and read the other writer's, or `save(force=True)` to overwrite the file anyway.

```python
from lexilock import ConflictError, DataStore

first = DataStore("shared.store", unencrypted=True)
first["counter"] = 1
first.save()

second = DataStore("shared.store", unencrypted=True)
first["counter"] = 2
first.save()

second["counter"] = 3

try:
    second.save()
except ConflictError:
    second.reload()
    print(second["counter"])
```

```text
2
```

**NOTE:**

_The check narrows the window between comparing and replacing the file, but it does not close it. Writers in separate processes still need their own locking._

### Changing the Passphrase

`change_passphrase(new)` prepares a new key with a fresh salt. **The change is pending until the next successful `save()`.** Until then, the file on disk still opens with the old passphrase.

- `save()` (or the end of a `with` block) writes the file under the new passphrase.
- `reload()` throws away unsaved edits **and** a pending passphrase change, so the old passphrase still applies afterwards.
- If another process re-keyed the file in the meantime, `reload()` raises `DecryptionError`. The store cannot reload, so reopen the file with its current passphrase.
- An unencrypted store has no passphrase, so `change_passphrase()` raises `EncryptionMismatchError`.

```python
from lexilock import DataStore, DecryptionError

with DataStore("secrets.store", passphrase="correct horse battery staple") as store:
    store.change_passphrase("a longer, newer passphrase")

try:
    DataStore("secrets.store", passphrase="correct horse battery staple")
except DecryptionError as error:
    print(error)

with DataStore("secrets.store", passphrase="a longer, newer passphrase") as store:
    print(store["github"]["user"])
```

```text
could not decrypt the data: wrong passphrase or the file was modified
dummy-user
```

### Errors

Every error LexiLock raises on purpose derives from `DataStoreError`, so one `except DataStoreError` clause catches the whole family. Problems with the file system, such as a missing directory, raise the built-in `OSError` family unchanged.

```python
from lexilock import DataStore, DataStoreError

try:
    DataStore("secrets.store", passphrase="not the passphrase")
except DataStoreError as error:
    print(type(error).__name__)
```

```text
DecryptionError
```

| Exception | Raised when |
| :--- | :--- |
| `DataStoreError` | Base class of everything below. It is also raised when you use a store after closing it. |
| `PassphraseError` | A passphrase is missing, empty, of the wrong type, or given together with `unencrypted=True`. Also a `ValueError`. |
| `DecryptionError` | The passphrase is wrong or the file was modified. The two cannot be told apart, by design. |
| `EncryptionMismatchError` | The file's encryption does not match how the store was opened, or `change_passphrase()` is called on an unencrypted store. |
| `FormatError` | The file is damaged, is not a LexiLock file, or asks for key-derivation settings beyond the safety limits. |
| `UnsupportedVersionError` | A `FormatError` for a LexiLock file in a format version this release does not understand. |
| `LegacyFormatError` | A `FormatError` for a file written by pyDataStore 1.x. Convert it first. |
| `UnsupportedValueError` | A name or value cannot be stored. Also a `TypeError`. |
| `ConflictError` | Saving would overwrite changes another writer made to the file. |
| `ReadOnlyError` | A change, save or passphrase change was attempted on a read-only store. |
| `MigrationError` | Converting a 1.x file failed. Raised by `lexilock.migrate`. |

## Security Model

- **Encryption:** _AES-256-GCM_, which encrypts and authenticates in one step. The key comes from `scrypt` (`n=2**17`, `r=8`, `p=1`) with a random 16-byte salt. Every save uses a fresh random 12-byte nonce.
- **Cost per open, stated plainly:** deriving the key takes about 128 MiB of memory and roughly 0.3 s each time you open an encrypted store on the development machine (expect 0.2 to 0.6 s, longer on slower hardware). You pay it once per open, not per read or write. `change_passphrase()` derives one more key.
- **Tampering is detected.** The header is authenticated together with the data, so changing either one makes opening fail with `DecryptionError`. Settings in a file that would force an enormous memory or CPU cost are refused before any key is derived.
- **What an encrypted file reveals:** the format version, the cipher name, the key-derivation settings, the salt, the nonce and the approximate size. It does not reveal record names, the number of records or any value.
- **Rollback is not detectable.** Someone who can write the file can replace it with an older copy that was valid under the same passphrase, and LexiLock cannot tell the difference.
- **The key stays in memory** for the life of the store, and Python cannot reliably wipe it. The passphrase itself is used while opening (and while changing it) and is never kept.
- **One writer at a time.** Concurrent writers are detected with `ConflictError`, not serialized.
- **Not thread-safe.** An instance belongs to one thread.
- **Choose a strong passphrase.** `scrypt` slows down guessing but cannot rescue a weak passphrase. There is no recovery: if you lose the passphrase, the data is gone.
- **Size:** the whole file is read, decrypted and rewritten, so aim for kilobytes to a few megabytes.
- **Unencrypted mode** is plain, readable JSON with no authentication, and the API names it that way: `unencrypted=True`.

Performance in brief: `update()` grows linearly with the number of items, key derivation runs once per open, `cryptography` is the only runtime dependency, and every save is an atomic whole-file write.

## Migrating from pyDataStore 1.x

`lexilock.migrate` converts a 1.x file into a new LexiLock store. The package never imports it, so opening and saving a store does not load any of its code. Import it explicitly. The module documentation opens with this warning:

> **Trust warning.** 1.x files are Python pickles, read here by a small reader of this module's own instead of Python's unpickler. Only migrate a file you created yourself and that nobody else could have modified. Even with this library's restrictions, a hostile pickle can exhaust memory. This is why `migrate_v1` refuses to run unless `trust_source=True` is passed.

- Convert a file that 1.x encrypted with AES. Pass the key exactly as you gave it to 1.x as `aesKey`:

    ```python
    from lexilock.migrate import migrate_v1

    report = migrate_v1(
        "data.store",
        "migrated.store",
        v1_encoding="aes",
        v1_key="the aesKey you used with 1.x",
        passphrase="a new passphrase",
        trust_source=True,
    )

    print(report.records)
    ```

- Convert a Base64 file (the 1.x default). Leave `v1_key` out, because it is refused for this encoding. Add `unencrypted=True` instead of `passphrase` for a plain 2.0 store:

    ```python
    from lexilock.migrate import migrate_v1

    report = migrate_v1(
        "data.store",
        "migrated.store",
        v1_encoding="base64",
        unencrypted=True,
        trust_source=True,
    )
    ```

What the migration does:

- The source file is only read, never changed. The destination must not exist, or `FileExistsError` is raised.
- Each 1.x record becomes a record named after its `object`, holding its `data` fields as text.
- When two records share a name, the first wins, as it did in 1.x. The skipped names are in `report.skipped_duplicates`.
- Top-level keys other than `object` and `data` are dropped. `report.dropped_keys` lists them by record name.
- `report.warnings` carries notes about the migration. The report holds record names only, never values, and nothing is printed.
- 1.x only wrote pickle protocols 3, 4 and 5. A file with a protocol 0, 1 or 2 record is refused with `MigrationError`.

Limits to know about:

- **Whitespace:** whitespace that 1.x discarded when it wrote a value cannot be recovered, so a migrated value may differ from what the 1.x caller originally passed.
- **Stripped keys:** the 1.x key is hashed exactly as every published 1.x release did it: `sha256(v1_key.encode("utf-8"))`, with no whitespace stripping. If you wrote 1.x files with an unreleased build that stripped the key before hashing, pass the stripped key yourself.
- **Wrong keys:** 1.x encryption had no integrity check. A wrong `v1_key` is caught only when a decrypted value fails strict Base64 or UTF-8 decoding. A record whose values are all empty decrypts to empty strings under any key, so a wrong key cannot be detected for it.

## 1.x to 2.0 at a glance

| 1.x | 2.0 |
| :--- | :--- |
| `from pyDataStore import Cipher, DataStore` | `from lexilock import DataStore` |
| `DataStore(fileDataStore, cipher, aesKey)` | `DataStore(path, passphrase=...)` |
| `Cipher.Base64` (the default) | `unencrypted=True` |
| `Cipher.AES` with `aesKey` | `passphrase=...` (AES-256-GCM with `scrypt`) |
| `dump({"object": name, "data": data})` | `store[name] = data`, then `save()` |
| Values had to be text | Any JSON-native value |
| `load(name)` returns `None` for a missing name | `store[name]` raises `KeyError`, and `store.get(name)` returns `None` |
| `destroy()` | `store.clear()`, then `save()` |
| Every `dump()` wrote the file at once | Nothing is written until `save()`, `close()` or the end of a `with` block |
| `version()` | `lexilock.__version__` |
| An invalid format raised a bare `Exception` | A specific `DataStoreError` subclass |

## History

- Releases 1.0.2, 1.0.4 and 1.0.6 are on PyPI as pyDataStore.
- Versions 1.0.5 and 1.0.7 were never published.
- 2.0.0 is the first LexiLock release.

## Test Scripts

Install the package in _Development_ mode first (see [Installation](#installation)). That installs `pytest`, `ruff`, `mypy`, `build` and `twine`. Then run the test, lint and type checks the CI workflow runs:

```bash
python -m pytest
```

```bash
python -m ruff check .
```

```bash
python -m ruff format --check .
```

```bash
python -m mypy
```

- Most tests lower the `scrypt` cost so the suite stays fast. Tests marked `real_kdf` keep the production cost of about 128 MiB, so they are slow. Skip them with `python -m pytest -m "not real_kdf"`.
- `tests/fixtures/v1/` holds real 1.x store files for the migration tests, plus the script that generates them. The script is not a test, and `pytest` does not collect it.
- Regenerating the fixtures rewrites the AES stores with fresh random IVs, so re-run the generator only when the fixture set changes. It needs a throwaway virtual environment with `pycryptodome` (the library 1.x used) and must be run with `-B`, so that no `__pycache__` folder appears next to the fixtures:

    ```bash
    python -m venv .temp/fixturegen
    ```

    ```bash
    .temp/fixturegen/Scripts/python.exe -m pip install pycryptodome
    ```

    ```bash
    .temp/fixturegen/Scripts/python.exe -B tests/fixtures/v1/generate_v1_fixtures.py
    ```

    On Linux and macOS, the interpreter is `.temp/fixturegen/bin/python`. Delete the throwaway environment afterwards.

See [tests/readme.md](tests/readme.md) for what each test file covers.

---

## Packaging

To be able to make the project installable from a Package Index like _PyPI_, we need to create a Distribution _(AKA "Package")_ for it.

The build backend is _hatchling_, configured in `pyproject.toml`. `python -m build` downloads it into an isolated environment, so you only need the `build` and `twine` packages. The `dev` group already includes both. To install only them:

```bash
pip install build twine
```

```bash
python3 -m pip install build twine
```

### Build

Building this project will produce 2 files. One file for [source distribution](#distribution) and the other is the [wheel package](#wheels) or _built package_. Both can be used by `pip` for the installation.

To build this project into a fresh folder, so that files from earlier builds do not get mixed in (CI builds into `dist/` on a clean checkout):

```bash
python -m build --outdir .temp/dist
```

**NOTE:**

_These files are only created when we execute the command to create the distribution. This means that with **ANY** changes to the source files or to `pyproject.toml`, the distribution files need to be rebuilt before we can distribute the changes._

Check that the _description_ renders and the metadata is valid. Both the _source distribution_ and the _wheel_ must report `PASSED`:

```bash
python -m twine check --strict .temp/dist/*
```

#### Distribution

Minimally, a _source distribution_ should be created.

```bash
python -m build --sdist --outdir .temp/dist
```

A _source distribution_ is unbuilt and requires a build step when installed by `pip`. Even if the distribution is pure Python _(contains no extensions)_, it still involves a build step to build out the installation metadata from `pyproject.toml`.

#### Wheels

We should also create a _wheel_ for the project. A _wheel_ is a built package that can be installed without needing to go through the build process. Installing _wheels_ are substantially faster for the end-user compared to installing from a source distribution.

```bash
python -m build --wheel --outdir .temp/dist
```

The _wheel_ package will detect that the code is pure Python and build a _wheel_ that is named such that it is usable on any Python 3 installation.

## Releasing

Releases go through _GitHub Actions_ with _Trusted Publishing_. PyPI and TestPyPI trust the `Publish` workflow ([publish.yml](.github/workflows/publish.yml)) directly, so nobody uploads from a laptop and no upload credentials are stored anywhere. The version lives in `pyproject.toml` only.

### Release Flow

The flow follows _git-flow_: `develop` carries ongoing work, a `release/X.Y.Z` branch stabilizes a release, and `main` holds tagged releases.

1. Start `release/X.Y.Z` from `develop`. Set the version in `pyproject.toml` to `X.Y.Zrc1` and push the branch.
2. Each push to a `release/**` branch builds the package, runs `twine check --strict`, and, when the version is a release candidate, uploads it to **TestPyPI only**. The upload waits for your approval in the `testpypi` environment. Try the pre-release from TestPyPI.
3. A fix during the release goes on the same branch with the version bumped to `X.Y.Zrc2`, then `rc3`, and so on. TestPyPI refuses a file name it already has, and the workflow does not skip existing files, so pushing again without a bump **fails on purpose** instead of leaving the earlier file in place.
4. The last commit on the release branch sets the version to `X.Y.Z`. A push with a final version uploads nothing.
5. Finish the release the git-flow way: merge into `main`, tag it `vX.Y.Z`, and merge back into `develop`. Then push the tag.
6. The pushed tag runs the `pypi` job, which uploads to **PyPI only**, after approval in the `pypi` environment. The workflow refuses a release candidate, and refuses a tag that does not match the version in `pyproject.toml` (the tag without its leading `v`). Once the upload succeeds, the workflow creates the GitHub release `vX.Y.Z.YYYYMMDD` (the date is UTC), marks it as **Latest**, generates its release notes, and attaches the _wheel_ and the source distribution. You can edit the notes on GitHub afterwards.

**NOTE:**

_Publishing does not wait for the tests. Before you approve an upload, check that the CI workflow passed for that exact commit._

### Repository Settings

These live in GitHub and on the package indexes, not in the repository, so the owner sets them once:

- **Environments** `testpypi` and `pypi` (Settings, then Environments):
    - Required reviewer: the owner.
    - Deployment rules: `testpypi` accepts only `release/**` branches, and `pypi` accepts only `v*` tags.
- **Trusted Publishers**, one on TestPyPI and one on PyPI (the project's _Publishing_ settings; add a _pending publisher_ if the project does not exist there yet):
    - Owner `kakaiba-talaga`, repository `LexiLock`, workflow `publish.yml`.
    - Environment `testpypi` on TestPyPI, and `pypi` on PyPI.

---

## Contribute

Community contributions are encouraged! Feel free to report bugs and feature requests to the [issue tracker](https://github.com/kakaiba-talaga/LexiLock/issues) provided by _GitHub_.

## License

`LexiLock` is an Open-Source Software _(OSS)_ and is available for use under the [GNU GPL v3 or later](https://github.com/kakaiba-talaga/LexiLock/blob/main/LICENSE) license (`GPL-3.0-or-later`).
