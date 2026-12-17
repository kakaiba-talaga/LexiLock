"""Generate the 1.x store fixtures used by the 1.x migration tests.

This script only works inside a virtual environment that has ``pycryptodome`` (3.x) installed, and it must be run
with the interpreter flag ``-B`` so that no ``__pycache__`` folder appears next to the fixtures:

    .venv/fixturegen-3.11/Scripts/python.exe -B tests/fixtures/v1/generate_v1_fixtures.py

Every data fixture is written by ``pydatastore_v106.py``, a byte-exact copy of the published 1.0.6 module that lives
in the same folder. The generator calls the real ``DataStore.dump()`` wherever 1.0.6 itself can produce the file. Three
fixtures are the exception: ``duplicate_names.store`` holds two records with the same name, which ``dump()`` would
merge, so it is written as raw pickles of records encoded by 1.0.6's own encoder. ``empty.store`` comes from
``destroy()``. ``hostile.store`` is built byte by byte from pickle opcodes, because no 1.x code would ever write it.

Two JSON files describe the fixtures. ``expected.json`` lists the original input values and the value a correct
migrator must recover for each field. ``v1_load.json`` lists what 1.0.6's own per-field decoder returned (or the name
of the exception it raised) for every stored field, which documents where 1.x truncates or fails.
"""

import base64
import copy
import hashlib
import importlib
import json
import pickle
import sys
from pathlib import Path
from typing import Any

FIXTURE_KEY = "lexilock-v1-fixture-key"
WRONG_KEY = "lexilock-v1-wrong-key"
AES_BLOCK_SIZE = 16
LENGTH_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEF"
LENGTHS = (0, 3, 4, 5, 6, 7, 10, 16, 18, 32)
UNICODE_VALUE = "pässwörd-ключ"
SPACES_VALUE = "  padded  "
MODE_AES = "aes"
MODE_BASE64 = "base64"
WRONG_KEY_ATTEMPTS = 50
HOSTILE_PICKLE = b"cbuiltins\nValueError\n(Vlexilock-canary\ntR."


class NoGlobalsUnpickler(pickle.Unpickler):
    """Unpickler that refuses every global, so reading back a fixture can never execute anything."""

    def find_class(self, module: str, name: str) -> Any:
        """Reject every global lookup.

        Args:
            module: The module name requested by the pickle stream.
            name: The attribute name requested by the pickle stream.

        Returns:
            Never returns; always raises.
        """
        raise pickle.UnpicklingError(f"global {module}.{name} is not allowed")


def read_raw_records(path: Path) -> list[dict[Any, Any]]:
    """Read every pickled record of a store file without resolving any global.

    Args:
        path: The store file to read.

    Returns:
        The records in file order, with their field values still encoded.
    """
    records: list[dict[Any, Any]] = []

    with path.open("rb") as handle:
        while True:
            try:
                records.append(NoGlobalsUnpickler(handle).load())
            except EOFError:
                break

    return records


def recoverable_value(raw: str, mode: str) -> str:
    """Compute what a correct migrator must return for one original value.

    The 1.0.6 writer strips the UTF-8 bytes of the value, which removes ASCII whitespace only. In AES mode the value
    is padded first, so a pad character that is itself ASCII whitespace gets stripped away with it. The final step
    removes the pad run only if it survived intact.

    Args:
        raw: The original value passed to 1.0.6.
        mode: Either ``"aes"`` or ``"base64"``.

    Returns:
        The value as it can be recovered from the stored form.
    """
    if mode == MODE_BASE64:
        return raw.encode("utf-8").strip().decode("utf-8")

    pad_length = (AES_BLOCK_SIZE - len(raw)) % AES_BLOCK_SIZE
    pad = chr(pad_length) * pad_length
    value = (raw + pad).encode("utf-8").strip().decode("utf-8")

    if pad_length and value.endswith(pad):
        value = value[:-pad_length]

    return value


def describe_record(object_name: str, inputs: dict[Any, str | bytes], mode: str) -> dict[str, Any]:
    """Describe one record for ``expected.json``.

    Args:
        object_name: The record's ``object`` name.
        inputs: The original field values handed to 1.0.6.
        mode: Either ``"aes"`` or ``"base64"``.

    Returns:
        A mapping with the record name and, per field, the input and the recoverable value.
    """
    fields: dict[str, Any] = {}

    for key, value in inputs.items():
        entry: dict[str, Any] = {}

        if not isinstance(key, str):
            entry["key_type"] = type(key).__name__

        if isinstance(value, bytes):
            entry["input"] = None
            entry["input_bytes_hex"] = value.hex()
            entry["recoverable"] = None
        else:
            entry["input"] = value
            entry["recoverable"] = recoverable_value(value, mode)

        fields[str(key)] = entry

    return {"object": object_name, "fields": fields}


def make_store(module: Any, path: Path, mode: str) -> Any:
    """Create a 1.0.6 ``DataStore`` for a path and a mode.

    Args:
        module: The imported vendored 1.0.6 module.
        path: The store file the instance will use.
        mode: Either ``"aes"`` or ``"base64"``.

    Returns:
        A ``DataStore`` instance.
    """
    if mode == MODE_AES:
        return module.DataStore(str(path), module.Cipher.AES, FIXTURE_KEY)

    return module.DataStore(str(path), module.Cipher.Base64)


def write_store(module: Any, path: Path, mode: str, protocol: int, records: list[dict[str, Any]]) -> Any:
    """Write records through the real 1.0.6 ``dump()``.

    Args:
        module: The imported vendored 1.0.6 module.
        path: The store file to create; an existing file is replaced.
        mode: Either ``"aes"`` or ``"base64"``.
        protocol: The pickle protocol 1.0.6 should write with.
        records: The records to dump; deep copies are passed because ``dump()`` mutates its argument.

    Returns:
        The ``DataStore`` instance that wrote the file.
    """
    path.unlink(missing_ok=True)
    module.DataStore.protocol = protocol
    store = make_store(module, path, mode)

    for record in records:
        store.dump(copy.deepcopy(record))

    return store


def decode_outcomes(store: Any, path: Path) -> list[dict[str, Any]]:
    """Run 1.0.6's per-field decoder over every stored field of a file.

    1.0.6's ``load()`` aborts the whole record at the first failing field, so the name-mangled per-field decoder is
    called directly to learn what each field would produce on its own.

    Args:
        store: The ``DataStore`` instance whose cipher matches the file.
        path: The store file to inspect.

    Returns:
        One entry per record, listing each field's returned value or exception class name.
    """
    outcomes: list[dict[str, Any]] = []

    for record in read_raw_records(path):
        fields: dict[str, Any] = {}

        for key, stored in record["data"].items():
            try:
                fields[str(key)] = {"value": store._DataStore__decode(stored)}
            except Exception as error:  # The exception class name is the recorded outcome.
                fields[str(key)] = {"exception": type(error).__name__}

        outcomes.append({"object": record["object"], "fields": fields})

    return outcomes


def wrong_key_detected(path: Path) -> bool:
    """Check that at least one field of an AES store fails to decode with the wrong key.

    The check mirrors what the migrator does: CFB8 decrypt, strict Base64 decode, then UTF-8 decode.

    Args:
        path: The AES store file to test.

    Returns:
        True when at least one field raised an error under the wrong key.
    """
    from Crypto.Cipher import AES

    key = hashlib.sha256(WRONG_KEY.encode("utf-8")).digest()

    for record in read_raw_records(path):
        for stored in record["data"].values():
            blob = base64.b64decode(stored)
            cipher = AES.new(key, AES.MODE_CFB, iv=blob[:AES_BLOCK_SIZE], segment_size=8)

            try:
                base64.b64decode(cipher.decrypt(blob[AES_BLOCK_SIZE:]), validate=True).decode("utf-8")
            except ValueError:
                return True

    return False


def main() -> int:
    """Generate all fixtures next to this script.

    Returns:
        The process exit code: 0 on success, non-zero on failure.
    """
    if not sys.flags.dont_write_bytecode:
        sys.stderr.write("run with python -B\n")

        return 1

    module = importlib.import_module("pydatastore_v106")
    out_dir = Path(__file__).resolve().parent

    lengths_inputs: dict[Any, str | bytes] = {f"len_{n}": LENGTH_ALPHABET[:n] for n in LENGTHS}
    lengths_inputs["unicode"] = UNICODE_VALUE
    lengths_inputs["spaces"] = SPACES_VALUE
    lengths_record = {"object": "lengths", "data": lengths_inputs}

    expected: dict[str, Any] = {"key": FIXTURE_KEY, "fixtures": {}}
    loads: dict[str, Any] = {}

    def register(
        name: str, mode: str | None, protocol: int | None, records: list[dict[str, Any]], note: str = ""
    ) -> None:
        """Add one fixture to the expected-values table."""
        described = [describe_record(r["object"], r["data"], mode) for r in records] if mode else []
        entry: dict[str, Any] = {
            "file": f"{name}.store",
            "mode": mode,
            "protocol": protocol,
            "key": FIXTURE_KEY if mode == MODE_AES else None,
            "records": described,
        }

        if note:
            entry["note"] = note

        expected["fixtures"][name] = entry

    def build(name: str, mode: str, protocol: int, records: list[dict[str, Any]], note: str = "") -> Path:
        """Write a fixture through 1.0.6 ``dump()`` and record its expected and decoder outcomes."""
        path = out_dir / f"{name}.store"
        store = write_store(module, path, mode, protocol, records)
        register(name, mode, protocol, records, note)
        loads[name] = decode_outcomes(store, path)

        return path

    for mode in (MODE_AES, MODE_BASE64):
        for protocol in (5, 4):
            build(f"{mode}_p{protocol}", mode, protocol, [lengths_record])

    # Two records with one name cannot come from dump(), which overwrites, so they are encoded by 1.0.6 and pickled raw.
    dup_path = out_dir / "duplicate_names.store"
    dup_store = make_store(module, dup_path, MODE_BASE64)
    dup_records = [
        {"object": "dup", "data": {"value": "first record"}},
        {"object": "dup", "data": {"value": "second record"}},
    ]
    dup_path.unlink(missing_ok=True)

    with dup_path.open("wb") as handle:
        for record in dup_records:
            encoded = {k: dup_store._DataStore__encode(v) for k, v in record["data"].items()}
            pickle.dump({"object": record["object"], "data": encoded}, handle, 5)

    register("duplicate_names", MODE_BASE64, 5, dup_records)
    loads["duplicate_names"] = decode_outcomes(dup_store, dup_path)

    build(
        "extra_keys",
        MODE_BASE64,
        5,
        [{"object": "extra", "data": {"value": "has a meta key"}, "meta": "ignored by 1.x"}],
    )

    empty_path = out_dir / "empty.store"
    empty_store = write_store(module, empty_path, MODE_BASE64, 5, [{"object": "gone", "data": {"value": "x"}}])
    empty_store.destroy()
    register("empty", None, None, [], "zero bytes, written by destroy()")

    build(
        "base64_non_utf8",
        MODE_BASE64,
        5,
        [{"object": "binary", "data": {"blob": b"\xff\xfe"}}],
        "the field was written from bytes that are not valid UTF-8",
    )

    (out_dir / "hostile.store").write_bytes(HOSTILE_PICKLE)
    register("hostile", None, None, [], "hand-built pickle: GLOBAL builtins ValueError, REDUCE with 'lexilock-canary'")

    short_path = out_dir / "aes_short.store"
    short_record = {"object": "short", "data": {"a": "a", "bc": "bc", "def": "def"}}

    for _ in range(WRONG_KEY_ATTEMPTS):
        short_store = write_store(module, short_path, MODE_AES, 5, [short_record])

        if wrong_key_detected(short_path):
            break
    else:
        sys.stderr.write("aes_short.store never failed under the wrong key\n")

        return 1

    register("aes_short", MODE_AES, 5, [short_record])
    loads["aes_short"] = decode_outcomes(short_store, short_path)

    build(
        "non_str_key",
        MODE_BASE64,
        5,
        [{"object": "intkey", "data": {1: "integer keyed value"}}],
        "the data dict has the int key 1",
    )

    for name, content in (("expected", expected), ("v1_load", loads)):
        text = json.dumps(content, ensure_ascii=False, indent=2) + "\n"
        (out_dir / f"{name}.json").write_text(text, encoding="utf-8", newline="\n")

    sys.stdout.write(f"wrote {len(expected['fixtures'])} stores and 2 JSON files to {out_dir}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
