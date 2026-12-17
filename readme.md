# LexiLock

An encrypted, dict-like record store in a single file.

A LexiLock store holds named records (any JSON-native value: text, numbers, lists, nested dictionaries) in one file. You protect the file with a passphrase, and you read and change records the way you would use a Python `dict`.

To keep the data safe, an encrypted store uses AES-256-GCM (an authenticated cipher, so a wrong passphrase or a modified file is detected instead of returning garbage) with a key derived from your passphrase by scrypt. The data is saved as JSON, never as a pickle.

The developer version of this ReadMe.md is available [here](https://github.com/kakaiba-talaga/LexiLock/blob/main/readme_github.md).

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
    - [Contribute](#contribute)
    - [License](#license)

## Moved from pyDataStore

This project used to be called pyDataStore. It is now LexiLock.

- Install it as `LexiLock` from PyPI and import it as `lexilock`.
- The 2.0 API and file format are new. They are not compatible with 1.x.
- 1.x files need a one-time conversion with `lexilock.migrate.migrate_v1`. See [Migrating from pyDataStore 1.x](#migrating-from-pydatastore-1x).
- 1.x stored its data as Python pickles and used encryption that did not detect tampering, so it should not be used for new work.

## Requirements

This requires **Python** `>=3.12`.

### Python Packages

- [cryptography](https://pypi.org/project/cryptography/) `>= 51.0`

## Installation

Install the package through PyPI:

```bash
pip install LexiLock
```

```bash
python3 -m pip install LexiLock
```

## Usage

To use LexiLock, import `DataStore` from the `lexilock` package.

```python
from lexilock import DataStore
```

A `DataStore` behaves like a `dict` whose keys are record names. Nothing is written to disk until you save, and a `with` block saves for you when it ends.

### Quick Start

- Create an encrypted store, then open it again and read the record back.

    ```python
    from lexilock import DataStore

    PASSPHRASE = "example passphrase, replace me"

    # The file is created on the first save. Leaving the with block saves and closes the store.
    with DataStore("quickstart.store", passphrase=PASSPHRASE) as store:
        store["github"] = {"user": "dummy-user", "token": "dummy-token"}

    # Open the same file again with the same passphrase.
    with DataStore("quickstart.store", passphrase=PASSPHRASE) as store:
        print(store["github"]["user"])
        print(len(store), "record(s):", list(store))
    ```

    ```text
    dummy-user
    1 record(s): ['github']
    ```

- Create an unencrypted store. The values sit in the file as readable JSON (after a short binary header), so use it for data that is not secret. Nothing authenticates the file either, so anyone who can write to it can change it without being detected.

    ```python
    from pathlib import Path

    from lexilock import DataStore

    with DataStore("settings.store", unencrypted=True) as store:
        store["theme"] = {"color": "dark", "font_size": 14}

    with DataStore("settings.store", unencrypted=True) as store:
        print(store["theme"])

    # The values are readable in the file itself.
    print(b'"color": "dark"' in Path("settings.store").read_bytes())
    ```

    ```text
    {'color': 'dark', 'font_size': 14}
    True
    ```

### Choosing a Mode

Give exactly one of `passphrase` or `unencrypted=True`. LexiLock decides the mode from your arguments, never from what the file claims about itself, so opening an encrypted file as unencrypted (or the reverse) fails instead of guessing.

- A passphrase is a non-empty `str` or `bytes`. Text is normalized to Unicode NFC and nothing is stripped, so spaces count.

    ```python
    from lexilock import DataStore, EncryptionMismatchError, PassphraseError

    # Neither, or both, is refused before any file is touched.
    try:
        DataStore("modes.store")
    except PassphraseError as error:
        print("PassphraseError:", error)

    with DataStore("modes.store", unencrypted=True) as store:
        store["note"] = "plain text"

    # A file's mode must match how you open it.
    try:
        DataStore("modes.store", passphrase="example passphrase, replace me")
    except EncryptionMismatchError as error:
        print("EncryptionMismatchError:", error)
    ```

    ```text
    PassphraseError: a passphrase is required unless the store is opened with unencrypted=True
    EncryptionMismatchError: the file is not encrypted, but a passphrase was given
    ```

The other options of `DataStore(path, ...)`:

| Option | Default | What it does |
| :--- | :--- | :--- |
| `create` | `True` | When `False`, a missing file raises `FileNotFoundError` instead of starting an empty store. |
| `read_only` | `False` | Refuses every change and every save with `ReadOnlyError`. |

### Names and Values

A record name is a non-empty `str`. A value is any JSON-native data: `dict` (with `str` keys), `list`, `str`, `int`, `float` (finite), `bool` and `None`.

LexiLock checks the **exact** type so that what you read back is what you stored. A subclass such as `OrderedDict`, and types JSON has no equivalent for (`tuple`, `set`, `bytes`, `datetime`), raise `UnsupportedValueError`. Convert them first.

- Convert an `OrderedDict` to a plain `dict` before storing it.

    ```python
    from collections import OrderedDict

    from lexilock import DataStore, UnsupportedValueError

    ordered = OrderedDict([("first", 1), ("second", 2)])

    with DataStore("values.store", unencrypted=True) as store:
        try:
            store["ordered"] = ordered
        except UnsupportedValueError as error:
            print("UnsupportedValueError:", error)

        store["ordered"] = dict(ordered)
        print(store["ordered"])
    ```

    ```text
    UnsupportedValueError: Unsupported type OrderedDict at the top level.
    {'first': 1, 'second': 2}
    ```

    `dict(...)` converts only the top level. For a nested value, convert every level, for example `json.loads(json.dumps(value))` when it holds only JSON-compatible data.

Integers with more than 4,300 decimal digits, `NaN`, infinities, text that cannot be encoded as UTF-8, and data nested more than 200 containers deep are refused too.

### Reading and Changing Records

A store is a `MutableMapping`, so the usual `dict` operations work: `store[name]`, `store[name] = value`, `del store[name]`, `name in store`, `len(store)`, iteration, `get()`, `pop()`, `update()` and `clear()`.

- Reads return **copies**, and assignments store copies. Changing a record you read does not change the store, so assign the whole record again.

    ```python
    from lexilock import DataStore

    with DataStore("copies.store", unencrypted=True) as store:
        store["a"] = {"x": 0}

        # This changes a copy and the store never sees it.
        store["a"]["x"] = 1
        print(store["a"])

        # Read the record, change it, then assign it back.
        record = store["a"]
        record["x"] = 1
        store["a"] = record
        print(store["a"])
    ```

    ```text
    {'x': 0}
    {'x': 1}
    ```

- A missing name raises `KeyError`. Use `get()` for a default instead.

    ```python
    from lexilock import DataStore

    with DataStore("missing.store", unencrypted=True) as store:
        print(store.get("nothing"))
        print(store.get("nothing", "fallback"))

        try:
            store["nothing"]
        except KeyError as error:
            print("KeyError:", error)
    ```

    ```text
    None
    fallback
    KeyError: 'nothing'
    ```

`update()` applies its items one at a time. If one item is invalid, the items before it stay applied in memory (nothing reaches the disk until you save).

### Saving

Nothing touches the disk after the store opens until you save. A save writes the whole file in one step: LexiLock writes a temporary file next to it, flushes it to disk and renames it over the original, so a crash never leaves a half-written store.

| Call | What it does |
| :--- | :--- |
| `save()` | Writes the file. It does nothing when there are no changes and the file already exists. |
| `reload()` | Throws away unsaved changes (including a pending passphrase change) and reads the file again. |
| `close()` | Saves any unsaved changes and releases the store. Closing twice is harmless. |
| `with DataStore(...) as store:` | Saves and closes on a clean exit. If an exception leaves the block, nothing is written, so the file keeps its last saved state. |
| `store.dirty` | `True` while there are unsaved changes. |

- Save explicitly, and discard unsaved edits with `reload()`.

    ```python
    from lexilock import DataStore

    store = DataStore("saving.store", unencrypted=True)
    store["a"] = 1
    print("dirty:", store.dirty)

    store.save()
    print("dirty:", store.dirty)

    store["a"] = 2
    store.reload()
    print("after reload:", store["a"])

    store.close()
    ```

    ```text
    dirty: True
    dirty: False
    after reload: 1
    ```

- Open a store with `read_only=True` to look without any risk of changing it.

    ```python
    from lexilock import DataStore, ReadOnlyError

    with DataStore("readonly.store", unencrypted=True) as store:
        store["a"] = 1

    with DataStore("readonly.store", unencrypted=True, read_only=True) as store:
        print(store["a"])

        try:
            store["a"] = 2
        except ReadOnlyError as error:
            print("ReadOnlyError:", error)
    ```

    ```text
    1
    ReadOnlyError: the store was opened read-only
    ```

- If the file changed on disk after you loaded it (another process saved, or the file was deleted), `save()` raises `ConflictError` instead of overwriting that work. Call `reload()` to discard your changes and read the file again, or `save(force=True)` to overwrite it.

    ```python
    from lexilock import ConflictError, DataStore

    with DataStore("conflict.store", unencrypted=True) as store:
        store["seed"] = 0

    mine = DataStore("conflict.store", unencrypted=True)
    theirs = DataStore("conflict.store", unencrypted=True)

    theirs["theirs"] = 1
    theirs.save()

    mine["mine"] = 1

    try:
        mine.save()
    except ConflictError:
        print("conflict: the file changed since it was loaded")

        mine.reload()
        print("after reload:", sorted(mine))

        mine["mine"] = 1
        mine.save()
        print("after save:", sorted(mine))

    mine.close()
    theirs.close()
    ```

    ```text
    conflict: the file changed since it was loaded
    after reload: ['seed', 'theirs']
    after save: ['mine', 'seed', 'theirs']
    ```

The conflict check narrows the window for lost updates. It does not close it: two processes that save at the same moment can still collide, so writers in separate processes need their own locking.

### Changing the Passphrase

`change_passphrase(new)` re-keys an encrypted store. It is **pending until you save**:

- `change_passphrase(new)` only prepares the new key. The file keeps its old passphrase until the next successful `save()` (or `close()`, or the end of a `with` block).
- `reload()` throws away unsaved edits **and** a pending passphrase change, so after a `reload()` the old passphrase still applies.
- If another process re-keyed the file, `reload()` raises `DecryptionError`. Reopen the store with the file's current passphrase.

An unencrypted store has no passphrase, so `change_passphrase()` raises `EncryptionMismatchError` on one.

- Change the passphrase, save, and open the file with the new one.

    ```python
    from lexilock import DataStore, DecryptionError

    OLD = "example passphrase, replace me"
    NEW = "another example passphrase"

    with DataStore("rekey.store", passphrase=OLD) as store:
        store["a"] = 1

    with DataStore("rekey.store", passphrase=OLD) as store:
        store.change_passphrase(NEW)
        print("pending:", store.dirty)

    # The with block saved, so only the new passphrase works now.
    try:
        DataStore("rekey.store", passphrase=OLD)
    except DecryptionError:
        print("old passphrase refused")

    with DataStore("rekey.store", passphrase=NEW) as store:
        print(store["a"])
    ```

    ```text
    pending: True
    old passphrase refused
    1
    ```

### Errors

Every error LexiLock raises on purpose derives from `DataStoreError`, so one `except DataStoreError` catches the whole family. Operating system errors, such as a missing directory, are never wrapped. They reach you as the usual `OSError` subclasses.

| Exception | Also a | Raised when |
| :--- | :--- | :--- |
| `DataStoreError` | `Exception` | Base class for the rest. It is also raised when you use a store after closing it. |
| `PassphraseError` | `ValueError` | A passphrase is missing, empty, not text or bytes, or both a passphrase and `unencrypted=True` were given. |
| `DecryptionError` | | The passphrase is wrong, or the file was modified. LexiLock cannot tell these apart. |
| `EncryptionMismatchError` | | The file's encryption does not match how you opened it, or you changed the passphrase of an unencrypted store. |
| `FormatError` | | The file is damaged, is not a LexiLock store, or asks for key-derivation settings above LexiLock's safety limits. |
| `UnsupportedVersionError` | `FormatError` | The file was written in a newer format version than this release understands. |
| `LegacyFormatError` | `FormatError` | The file was written by a 1.x release and needs [migrating](#migrating-from-pydatastore-1x) first. |
| `UnsupportedValueError` | `TypeError` | A name or value is outside what LexiLock can store. |
| `ConflictError` | | `save()` would overwrite changes someone else made to the file. |
| `ReadOnlyError` | | You tried to change, save or re-key a store opened with `read_only=True`. |
| `MigrationError` | | Converting a 1.x file failed. |

All eleven are importable from `lexilock`.

## Security Model

LexiLock is meant for secrets you want to keep out of plain files: tokens, passwords, settings. It protects the file at rest. It does not protect a running process or a machine that is already compromised.

- **Encryption.** An encrypted store uses AES-256-GCM. The key comes from your passphrase through scrypt (`n=2**17`, `r=8`, `p=1`) and a random salt, and every save uses a fresh random nonce. The file's header is authenticated too, so a changed header is detected.
- **The cost per open.** Each time an encrypted store opens, scrypt runs once and uses about 128 MiB of memory. On the development machine that took roughly 0.3 s, and slower machines take longer (expect somewhere between 0.2 and 0.6 s). You pay this once per open, not per read or write, so open a store once and keep it for the whole job. The same cost applies when you create a store and when you call `change_passphrase()`. The cost is deliberate: it makes guessing a passphrase slow.
- **Choose a strong passphrase.** scrypt slows down guessing but cannot rescue a weak passphrase. There is no recovery: a lost passphrase means the data is gone.
- **What the file reveals.** An encrypted file shows its format version, cipher, key-derivation parameters, salt, nonce and approximate size. It does not show record names, how many records there are, or any value.
- **Rollback is not detected.** Someone who can write the file can replace it with an older copy that was valid under the same passphrase, and LexiLock cannot tell. Encryption stops people from reading or editing your data. It does not stop them from restoring an earlier version of it.
- **The key stays in memory.** The derived key lives as long as the store is open, and Python cannot reliably wipe it. The passphrase itself is used while opening (and when you change it) and is not kept.
- **One writer at a time.** Concurrent writers are detected (see [Saving](#saving)), not serialized.
- **Not thread-safe.** Use a store from one thread, or open one store per thread.
- **Size.** The whole file is read, decrypted and rewritten on every save. Keep a store to kilobytes up to a few megabytes.
- **Unencrypted mode is not encrypted or authenticated.** The file is readable JSON, labelled `none` in its header. Anyone who can write the file can change it without LexiLock noticing. Use it only for data that is not secret and that you do not rely on to be unmodified.

## Migrating from pyDataStore 1.x

1.x files are not readable by LexiLock 2.0 (opening one raises `LegacyFormatError`). Convert them once with `lexilock.migrate.migrate_v1`, which reads the old file and creates a new 2.0 store.

> **Trust warning.** 1.x files are Python pickles, read here by a small reader of this module's own instead of Python's unpickler. Only migrate a file you created yourself and that nobody else could have modified. Even with this library's restrictions, a hostile pickle can exhaust memory. This is why `migrate_v1` refuses to run unless `trust_source=True` is passed.

```python
from lexilock.migrate import migrate_v1

report = migrate_v1(
    "data.store",
    "data-2.0.store",
    v1_encoding="aes",  # or "base64", for a file that used Base64 encoding
    v1_key="THE_KEY_YOU_USED_IN_1.X",
    passphrase="CHOOSE_A_NEW_PASSPHRASE",  # or unencrypted=True
    trust_source=True,
)

print(report.records)
```

The old file is opened read-only and never changed, and the destination must not exist. `v1_key` is required for `"aes"` and refused for `"base64"`. Import `lexilock.migrate` explicitly: the `lexilock` package does not load it, so opening and saving stores never pays for the old-format code.

`migrate_v1` returns a report that lists record names only, never values:

| Field | Meaning |
| :--- | :--- |
| `records` | The records that were migrated, in source order. |
| `skipped_duplicates` | Records skipped because an earlier record had the same name. The first one wins, as in 1.x. |
| `dropped_keys` | For each record, extra top-level keys that 1.x allowed and 2.0 does not keep. |
| `warnings` | Notes about the migration. |

Know these limits before you rely on the result:

- **Whitespace is not recovered.** 1.x discarded whitespace around a value when it wrote it, so a migrated value can differ from what the 1.x caller originally passed. For example, `"  padded  "` may come back as `"padded"` or as `"padded  "`.
- **The key is used exactly as given.** 1.x hashed the key without stripping whitespace, and so does `migrate_v1`. If you wrote files with an unreleased build that stripped the key before hashing, pass the stripped key yourself.
- **A wrong key is not always caught.** 1.x encryption had no integrity check, so a wrong `v1_key` is noticed only when a decrypted value fails strict Base64 or UTF-8 decoding. A record whose values are all empty decrypts to empty strings under any key, so a wrong key cannot be detected for it.
- **Extra record keys are dropped.** 1.x allowed top-level keys beyond `object` and `data`. They are listed in `dropped_keys` and not migrated.

Errors raise `MigrationError`, and a destination that already exists raises `FileExistsError`. A missing source file raises the usual `FileNotFoundError`.

## 1.x to 2.0 at a glance

| 1.x | 2.0 |
| :--- | :--- |
| `DataStore(fileDataStore, cipher, aesKey)` | `DataStore(path, passphrase=...)` |
| `Cipher.Base64` (the default) | `unencrypted=True`. It is not encryption, and the file is readable. |
| `Cipher.AES` with `aesKey` | `passphrase=...` (AES-256-GCM with scrypt) |
| A default file named `data.store` | No default: `path` is required |
| `dump(record)` with a required `{"object": ..., "data": {...}}` format | `store[name] = data`, where `data` is any JSON-native value, then `save()` |
| `dump` encodes the dict you pass in place | Your object is never changed. The store keeps a copy. |
| `load(name)` returns `None` for a missing name | `store[name]` raises `KeyError`, or use `store.get(name)` |
| `destroy()` | `store.clear()` followed by `store.save()` |
| The file is read and written by each call | The file is read once on open and written on `save()` |
| Values in a pickle | Values in JSON |
| Version and author helpers | `lexilock.__version__` |

## History

- Releases 1.0.2, 1.0.4 and 1.0.6 are on PyPI as pyDataStore.
- Versions 1.0.5 and 1.0.7 were never published.
- 2.0.0 is the first release as LexiLock.

## Contribute

Community contributions are encouraged! Feel free to report bugs and feature requests to the [issue tracker](https://github.com/kakaiba-talaga/LexiLock/issues) provided by _GitHub_.

## License

LexiLock is an Open-Source Software _(OSS)_ and is available for use under the [GNU GPL v3 or later](https://github.com/kakaiba-talaga/LexiLock/blob/main/LICENSE) license (GPL-3.0-or-later).
