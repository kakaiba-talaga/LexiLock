# Test Scripts

- [Test Scripts](#test-scripts)
    - [Files](#files)
    - [Usage](#usage)
    - [Slow Tests](#slow-tests)
    - [Fixtures](#fixtures)

## Files

The suite uses _pytest_. Shared setup lives in [conftest.py](conftest.py).

- **FILE CONTAINER** Framing, size cap and strict header validation: [test_container.py](test_container.py)
- **CRYPTO** Passphrase normalization, KDF parameter checks and AES-256-GCM helpers: [test_crypto.py](test_crypto.py)
- **ERRORS** The exception hierarchy: [test_errors.py](test_errors.py)
- **FILE I/O** Whole-file reads, fingerprints and atomic writes: [test_fileio.py](test_fileio.py)
- **ISOLATION** Everyday use never loads the 1.x migrator: [test_isolation.py](test_isolation.py)
- **MIGRATE ARGUMENTS** Argument checks and the trust flag of the 1.x migrator: [test_migrate_args.py](test_migrate_args.py)
- **MIGRATE DECODE** Decoding real 1.x stores: [test_migrate_decode.py](test_migrate_decode.py)
- **MIGRATE SAFETY** No pickle code runs, sources stay untouched, reports hold no values: [test_migrate_safety.py](test_migrate_safety.py)
- **PACKAGE** The public package surface and its import boundaries: [test_package.py](test_package.py)
- **STORE** `DataStore` construction, mapping behavior, copies, repr and the save, reload and close lifecycle: [test_store.py](test_store.py)
- **STORE DURABILITY** Conflict detection between instances and crashes during a save: [test_store_durability.py](test_store_durability.py)
- **VALUES** Which values and names may be stored, and the error messages that never echo a value: [test_values.py](test_values.py)

Some tests run on purpose in a child process: structures nested deep enough to crash an interpreter would take pytest down with them. Three tests in `test_fileio.py` check POSIX file behavior and skip on Windows, and the Windows-only retry tests skip elsewhere.

## Usage

- Run the whole suite from the project root, using the Python of an environment where LexiLock and _pytest_ are installed (for example `pip install -e . pytest`):

    ```bash
    python -m pytest
    ```

- Run one file:

    ```bash
    python -m pytest tests/test_store.py
    ```

- Skip the slow tests (see [Slow Tests](#slow-tests)):

    ```bash
    python -m pytest -m "not real_kdf"
    ```

The configuration in `pyproject.toml` makes unknown markers an error and turns every warning into a failure.

## Slow Tests

An autouse fixture named `fast_kdf` in [conftest.py](conftest.py) lowers the scrypt cost from `n=2**17` to `n=2**14`, so the ordinary tests stay fast. A test marked `real_kdf` keeps the real `n=2**17` parameters because it exists to exercise them. Each one needs about 128 MiB of memory and runs slower. Three tests in `test_crypto.py` carry the marker.

- Run only the `real_kdf` tests:

    ```bash
    python -m pytest -m real_kdf
    ```

## Fixtures

The `fixtures/v1/` folder holds 1.x stores for the migrator tests, plus two JSON files:

- `*.store`: stores written by pyDataStore 1.0.6 (AES and BASE64 modes, pickle protocols 4 and 5), plus edge cases such as duplicate names, extra keys, a non-text key and a hostile pickle.
- [expected.json](fixtures/v1/expected.json): the original input values and the value a correct migrator must recover for each field.
- [v1_load.json](fixtures/v1/v1_load.json): what 1.0.6's own decoder returned (or the exception it raised) for each stored field.
- [pydatastore_v106.py](fixtures/v1/pydatastore_v106.py): a byte-exact copy of the published 1.0.6 module, used only by the generator.
- [generate_v1_fixtures.py](fixtures/v1/generate_v1_fixtures.py): the script that writes all of the above. It is not a test, and pytest never runs it.

Regenerating the fixtures rewrites the AES stores with fresh random IVs, so run the generator only when the fixture set changes. It needs a throwaway virtual environment with `pycryptodome` installed, and it must run with `python -B` so no `__pycache__` folder appears next to the fixtures:

```bash
python -B tests/fixtures/v1/generate_v1_fixtures.py
```
