"""Tests for value and name validation.

These tests pin down the rules that decide which Python objects may be stored in a LexiLock record: only the exact
JSON-native types, no cycles, no huge integers, no excessive nesting, and error messages that name where the problem
is without ever echoing the offending value.
"""

import json
import time
from collections import OrderedDict
from enum import IntEnum
from typing import Any

import pytest

from lexilock._values import (
    _MAX_DEPTH,
    _MAX_NODES,
    deep_copy,
    parse_payload,
    serialize_payload,
    validate_name,
    validate_value,
)
from lexilock.errors import DataStoreError, FormatError, UnsupportedValueError

CANARY = "s3cr3t-canary"
MAX_INT_DIGITS = 4300
LONE_SURROGATE = "\ud800"
DEPTH_MESSAGE = f"limit of {_MAX_DEPTH}"
FAST_SECONDS = 1.0


class Colour(IntEnum):
    """An integer enum whose members compare equal to plain ints, which is why the type check must be exact."""

    RED = 1


class LoudStr(str):
    """A str subclass, which must be rejected even though it looks like a plain string."""


class CanaryObject:
    """An arbitrary object whose repr and str both contain the canary text."""

    def __repr__(self) -> str:
        return CANARY

    def __str__(self) -> str:
        return CANARY


def nested_lists(depth: int) -> list[Any]:
    """Build a chain of lists nested exactly ``depth`` containers deep, iteratively to avoid recursion.

    Args:
        depth: The number of containers in the chain, at least 1.

    Returns:
        The outermost list. The innermost list is empty.
    """
    value: list[Any] = []

    for _ in range(depth - 1):
        value = [value]

    return value


def nested_dicts(depth: int) -> dict[str, Any]:
    """Build a chain of dicts nested exactly ``depth`` containers deep, iteratively to avoid recursion.

    Args:
        depth: The number of containers in the chain, at least 1.

    Returns:
        The outermost dict. The innermost dict is empty.
    """
    value: dict[str, Any] = {}

    for _ in range(depth - 1):
        value = {"k": value}

    return value


def rejection_message(value: Any) -> str:
    """Validate a value that must be rejected and return the text of the error it raises.

    Args:
        value: A value that ``validate_value`` is expected to refuse.

    Returns:
        The string form of the raised ``UnsupportedValueError``.
    """
    with pytest.raises(UnsupportedValueError) as excinfo:
        validate_value(value)

    return str(excinfo.value)


# ---------------------------------------------------------------------------------------------------------------------
# Accepted values
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "text",
        "",
        "naïve café ✓",
        0,
        42,
        -7,
        10**100,
        1.5,
        -0.0,
        1e308,
        True,
        False,
        None,
        [],
        {},
        [1, "two", 3.0, None, True, [4, 5], {"six": 6}],
        {"name": "value", "nested": {"deep": {"deeper": [1, 2, {"deepest": None}]}}},
    ],
    ids=[
        "str",
        "empty-str",
        "non-ascii-str",
        "int-zero",
        "int-positive",
        "int-negative",
        "int-large",
        "float",
        "float-negative-zero",
        "float-large",
        "bool-true",
        "bool-false",
        "none",
        "empty-list",
        "empty-dict",
        "mixed-list",
        "nested-dict",
    ],
)
def test_validate_value_accepts_json_native_values(value: Any) -> None:
    """Every exact JSON-native type, alone or nested, is accepted without an error."""
    validate_value(value)


def test_validate_value_accepts_the_same_list_shared_in_two_places() -> None:
    """A list that appears twice without containing itself is not a cycle."""
    shared = [1, 2, 3]

    validate_value({"first": shared, "second": shared, "both": [shared, shared]})


def test_validate_value_accepts_an_int_with_exactly_4300_digits() -> None:
    """The largest int that json.dumps can still turn into text is accepted, in both signs."""
    largest = 10 ** (MAX_INT_DIGITS - 1)

    validate_value(largest)
    validate_value(-largest)
    validate_value({"big": [largest, -largest]})


# ---------------------------------------------------------------------------------------------------------------------
# Rejected values
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        (1, 2),
        {1, 2},
        frozenset({1}),
        b"bytes",
        bytearray(b"bytes"),
        float("nan"),
        float("inf"),
        float("-inf"),
        object(),
        CanaryObject(),
        Colour.RED,
        LoudStr("text"),
        OrderedDict(a=1),
        complex(1, 2),
    ],
    ids=[
        "tuple",
        "set",
        "frozenset",
        "bytes",
        "bytearray",
        "nan",
        "inf",
        "negative-inf",
        "plain-object",
        "custom-object",
        "int-enum-member",
        "str-subclass",
        "ordered-dict",
        "complex",
    ],
)
def test_validate_value_rejects_unsupported_values(value: Any) -> None:
    """Types outside the exact JSON-native set, and non-finite floats, raise UnsupportedValueError."""
    with pytest.raises(UnsupportedValueError):
        validate_value(value)


@pytest.mark.parametrize(
    "value",
    [
        [(1, 2)],
        {"key": {1, 2}},
        {"key": [b"bytes"]},
        {"key": [float("nan")]},
        {"key": {"inner": Colour.RED}},
        [[LoudStr("text")]],
        {"key": OrderedDict(a=1)},
    ],
    ids=["tuple-in-list", "set-in-dict", "bytes-in-nested", "nan-in-nested", "enum-in-nested", "str-subclass", "odict"],
)
def test_validate_value_rejects_unsupported_values_when_nested(value: Any) -> None:
    """An unsupported value is found no matter how deep inside the containers it sits."""
    with pytest.raises(UnsupportedValueError):
        validate_value(value)


@pytest.mark.parametrize(
    "key",
    [1, None, 1.5, True, b"key", (1, 2)],
    ids=["int", "none", "float", "bool", "bytes", "tuple"],
)
def test_validate_value_rejects_a_non_str_dict_key(key: Any) -> None:
    """Dict keys must be str, because JSON would silently turn any other key into text."""
    with pytest.raises(UnsupportedValueError):
        validate_value({key: "value"})


def test_validate_value_rejects_a_non_str_key_in_a_nested_dict() -> None:
    """A bad key is found inside nested containers too."""
    with pytest.raises(UnsupportedValueError):
        validate_value({"outer": [{"inner": {1: "value"}}]})


def test_unsupported_value_error_can_be_caught_as_a_type_error() -> None:
    """UnsupportedValueError doubles as a TypeError so callers can catch either."""
    with pytest.raises(TypeError):
        validate_value({1, 2})


# ---------------------------------------------------------------------------------------------------------------------
# Cycles
# ---------------------------------------------------------------------------------------------------------------------


def test_validate_value_rejects_a_list_that_contains_itself() -> None:
    """A self-referencing list is a cycle and is rejected rather than recursing forever."""
    cycle: list[Any] = [1]
    cycle.append(cycle)

    message = rejection_message(cycle)

    assert "Circular reference" in message
    assert "[1]" in message


def test_validate_value_rejects_a_dict_that_contains_itself() -> None:
    """A self-referencing dict is a cycle and is rejected."""
    cycle: dict[str, Any] = {}
    cycle["self"] = cycle

    message = rejection_message(cycle)

    assert "Circular reference" in message
    assert "['self']" in message


def test_validate_value_rejects_a_cycle_through_two_containers() -> None:
    """A cycle that runs through a list and a dict is found as well."""
    inner: dict[str, Any] = {}
    outer = [inner]
    inner["back"] = outer

    message = rejection_message(outer)

    assert "Circular reference" in message
    assert "[0]['back']" in message


# ---------------------------------------------------------------------------------------------------------------------
# Integer magnitude
# ---------------------------------------------------------------------------------------------------------------------


def test_validate_value_rejects_an_int_with_more_than_4300_digits() -> None:
    """An int of 4,301 digits would make json.dumps fail at save time, so it is rejected up front."""
    too_big = 10**MAX_INT_DIGITS

    with pytest.raises(UnsupportedValueError):
        validate_value(too_big)


def test_validate_value_rejects_a_negative_int_with_more_than_4300_digits() -> None:
    """The magnitude limit applies to negative ints as well."""
    too_big = -(10**MAX_INT_DIGITS)

    with pytest.raises(UnsupportedValueError):
        validate_value(too_big)


def test_validate_value_rejects_a_huge_int_nested_in_a_container() -> None:
    """The magnitude limit is enforced on ints inside lists and dicts."""
    too_big = 10 ** (MAX_INT_DIGITS + 100)

    with pytest.raises(UnsupportedValueError):
        validate_value({"numbers": [1, too_big]})


# ---------------------------------------------------------------------------------------------------------------------
# Nesting depth
# ---------------------------------------------------------------------------------------------------------------------


def test_max_depth_is_200() -> None:
    """The documented nesting limit is 200 containers."""
    assert _MAX_DEPTH == 200


def test_validate_value_accepts_lists_nested_exactly_to_the_depth_limit() -> None:
    """A chain of lists exactly as deep as the limit is accepted."""
    validate_value(nested_lists(_MAX_DEPTH))


def test_validate_value_accepts_dicts_nested_exactly_to_the_depth_limit() -> None:
    """A chain of dicts exactly as deep as the limit is accepted."""
    validate_value(nested_dicts(_MAX_DEPTH))


def test_validate_value_rejects_lists_nested_one_level_past_the_depth_limit() -> None:
    """One list too many raises UnsupportedValueError and the message names the depth."""
    message = rejection_message(nested_lists(_MAX_DEPTH + 1))

    assert "depth" in message.lower()
    assert DEPTH_MESSAGE in message


def test_validate_value_rejects_dicts_nested_one_level_past_the_depth_limit() -> None:
    """One dict too many raises UnsupportedValueError and the message names the depth."""
    message = rejection_message(nested_dicts(_MAX_DEPTH + 1))

    assert "depth" in message.lower()
    assert DEPTH_MESSAGE in message


def test_depth_error_message_does_not_contain_the_deepest_value() -> None:
    """The depth error talks about the depth, never about what sits at the bottom of the nesting."""
    value: Any = [CANARY]

    for _ in range(_MAX_DEPTH + 1):
        value = [value]

    assert CANARY not in rejection_message(value)


# ---------------------------------------------------------------------------------------------------------------------
# Error messages
# ---------------------------------------------------------------------------------------------------------------------


def test_error_message_names_the_path_of_a_bad_list_item() -> None:
    """The message points at the offending item by its path through dicts and lists."""
    value = {"db": {"hosts": ["alpha", "beta", {1, 2}]}}

    assert "['db']['hosts'][2]" in rejection_message(value)


def test_error_message_names_the_path_of_a_bad_dict_value() -> None:
    """The path also works when the offending item is a dict value."""
    value = {"db": {"hosts": ["alpha"], "port": b"5432"}}

    assert "['db']['port']" in rejection_message(value)


def test_error_message_names_the_path_of_a_bad_dict_key() -> None:
    """A bad key is reported at the path of the dict that holds it."""
    value = {"db": [{"ok": 1}, {7: "x"}]}

    assert "['db'][1]" in rejection_message(value)


@pytest.mark.parametrize(
    "bad_value",
    [
        CANARY.encode(),
        (CANARY,),
        {CANARY},
        LoudStr(CANARY),
        CanaryObject(),
        OrderedDict(secret=CANARY),
    ],
    ids=["bytes", "tuple", "set", "str-subclass", "custom-object", "ordered-dict"],
)
def test_error_message_never_contains_the_rejected_value(bad_value: Any) -> None:
    """The offending value is never echoed, so a secret that is rejected cannot leak through the error text."""
    message = rejection_message({"db": {"hosts": ["alpha", bad_value]}})

    assert CANARY not in message
    assert "['db']['hosts'][1]" in message


def test_error_message_never_contains_a_rejected_dict_key() -> None:
    """A non-str key that holds the canary text is not echoed either."""
    message = rejection_message({"db": {CANARY.encode(): "value"}})

    assert CANARY not in message


def test_error_message_never_contains_sibling_values() -> None:
    """Valid values next to the bad one are not echoed."""
    message = rejection_message({"keep": CANARY, "bad": {1, 2}})

    assert CANARY not in message


def test_error_message_names_the_path_of_a_non_finite_float() -> None:
    """A rejected float is located by its path."""
    message = rejection_message({"readings": [1.0, float("nan")]})

    assert "['readings'][1]" in message


# ---------------------------------------------------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------------------------------------------------


def test_validate_name_accepts_a_plain_str() -> None:
    """An ordinary non-empty string is a valid record name."""
    validate_name("a")


@pytest.mark.parametrize(
    "name",
    ["a longer name with spaces", "naïve-café", "key.with.dots", "0", " "],
    ids=["spaces", "non-ascii", "dots", "digit-string", "whitespace-only"],
)
def test_validate_name_accepts_other_non_empty_strings(name: str) -> None:
    """Any non-empty exact str is a valid name."""
    validate_name(name)


@pytest.mark.parametrize(
    "name",
    ["", None, 1, 1.5, True, b"a", ("a",), LoudStr("a")],
    ids=["empty-str", "none", "int", "float", "bool", "bytes", "tuple", "str-subclass"],
)
def test_validate_name_rejects_invalid_names(name: Any) -> None:
    """Empty strings, non-strings and str subclasses are not valid record names."""
    with pytest.raises(UnsupportedValueError):
        validate_name(name)


def test_validate_name_error_message_never_contains_the_name() -> None:
    """A rejected name is not echoed in the error text."""
    with pytest.raises(UnsupportedValueError) as excinfo:
        validate_name(LoudStr(CANARY))

    assert CANARY not in str(excinfo.value)


def test_validate_name_rejects_text_that_cannot_be_encoded_as_utf8() -> None:
    """A name with a lone surrogate would fail at save time, so it is rejected, and the text is not echoed."""
    with pytest.raises(UnsupportedValueError) as excinfo:
        validate_name(f"{CANARY}{LONE_SURROGATE}")

    assert "UTF-8" in str(excinfo.value)
    assert CANARY not in str(excinfo.value)


def test_unsupported_value_error_is_a_data_store_error() -> None:
    """Name and value errors belong to the public hierarchy, so callers can catch DataStoreError."""
    with pytest.raises(DataStoreError):
        validate_name("")


# ---------------------------------------------------------------------------------------------------------------------
# Unencodable text
# ---------------------------------------------------------------------------------------------------------------------


def test_validate_value_rejects_a_str_that_cannot_be_encoded_as_utf8() -> None:
    """A lone surrogate passes json.dumps but fails the UTF-8 encoding at save time, so it is rejected."""
    message = rejection_message({"items": [f"{CANARY}{LONE_SURROGATE}"]})

    assert "UTF-8" in message
    assert "['items'][0]" in message
    assert CANARY not in message


def test_validate_value_rejects_a_top_level_str_that_cannot_be_encoded_as_utf8() -> None:
    """The encoding rule applies to a bare string value as well."""
    assert "UTF-8" in rejection_message(LONE_SURROGATE)


def test_validate_value_rejects_a_dict_key_that_cannot_be_encoded_as_utf8() -> None:
    """A dict key with a lone surrogate is rejected too, and is not echoed."""
    message = rejection_message({"db": {f"{CANARY}{LONE_SURROGATE}": 1}})

    assert "UTF-8" in message
    assert "['db']" in message
    assert CANARY not in message


def test_validate_value_accepts_astral_characters() -> None:
    """Characters outside the basic plane encode fine as UTF-8 and are accepted."""
    validate_value({"emoji \U0001f510": ["\U0001f510"]})


# ---------------------------------------------------------------------------------------------------------------------
# Size limit on shared containers
# ---------------------------------------------------------------------------------------------------------------------


def doubling_structure(levels: int) -> list[Any]:
    """Build a structure of ``2 * levels + 1`` objects that expands to ``2**levels`` visits.

    Args:
        levels: How many times the previous list is placed twice inside a new list.

    Returns:
        The outermost list.
    """
    value: list[Any] = [1]

    for _ in range(levels):
        value = [value, value]

    return value


def test_max_nodes_is_one_million() -> None:
    """The documented limit on visited values is one million."""
    assert _MAX_NODES == 1_000_000


def test_validate_value_rejects_a_doubling_structure_quickly() -> None:
    """Shared containers are counted at each appearance, so a 40-level doubling structure is refused fast."""
    value = doubling_structure(40)
    started = time.perf_counter()
    message = rejection_message(value)
    elapsed = time.perf_counter() - started

    assert f"limit of {_MAX_NODES}" in message
    assert elapsed < FAST_SECONDS


def test_validate_value_checks_the_depth_of_a_shared_container_at_every_place() -> None:
    """A container that fits at a shallow place is still refused where it sits too deep."""
    tall = nested_lists(150)
    wrapped: Any = tall

    for _ in range(60):
        wrapped = [wrapped]

    validate_value([tall])

    assert DEPTH_MESSAGE in rejection_message([tall, wrapped])


def test_validate_value_accepts_a_large_flat_list_quickly() -> None:
    """A valid list of 900,000 ints stays under the cap and validates quickly (best of three, to ride out load)."""
    value = list(range(900_000))
    timings: list[float] = []

    for _ in range(3):
        started = time.perf_counter()
        validate_value(value)
        timings.append(time.perf_counter() - started)

    assert min(timings) < FAST_SECONDS


def test_validate_value_enforces_the_node_limit_exactly(monkeypatch: pytest.MonkeyPatch) -> None:
    """With the cap lowered, a value of exactly that many nodes passes and one more is rejected."""
    monkeypatch.setattr("lexilock._values._MAX_NODES", 5)

    validate_value([1, 2, 3, 4])

    with pytest.raises(UnsupportedValueError, match="limit of 5"):
        validate_value([1, 2, 3, 4, 5])


def test_validate_value_counts_a_shared_container_each_time_it_appears(monkeypatch: pytest.MonkeyPatch) -> None:
    """A list shared twice is walked twice, so it counts twice towards the cap."""
    monkeypatch.setattr("lexilock._values._MAX_NODES", 6)
    shared = [1, 2]

    validate_value([shared])

    with pytest.raises(UnsupportedValueError, match="limit of 6"):
        validate_value([shared, shared])


def test_node_limit_message_does_not_contain_values(monkeypatch: pytest.MonkeyPatch) -> None:
    """The size error never echoes the data."""
    monkeypatch.setattr("lexilock._values._MAX_NODES", 3)

    assert CANARY not in rejection_message([CANARY, CANARY, CANARY, CANARY])


# ---------------------------------------------------------------------------------------------------------------------
# Path formatting
# ---------------------------------------------------------------------------------------------------------------------


def test_error_path_truncates_a_long_key() -> None:
    """A key longer than 40 characters is shortened in the message, so a huge key cannot bloat the error."""
    long_key = "k" * 5000
    message = rejection_message({long_key: {1, 2}})

    assert "['" + "k" * 40 + "...']" in message
    assert "k" * 41 not in message
    assert len(message) < 400


def test_error_path_is_capped_in_length() -> None:
    """A deep path of long keys is cut off so the message stays small."""
    value: Any = {1, 2}

    for _ in range(100):
        value = {"x" * 40: value}

    message = rejection_message(value)

    assert "..." in message
    assert len(message) < 400


def test_error_path_escapes_quotes_in_a_key() -> None:
    """A key holding quotes is shown through repr, so it is escaped and cannot fake the path structure."""
    message = rejection_message({"a'b\"c": {1, 2}})

    assert "['a\\'b\"c']" in message


# ---------------------------------------------------------------------------------------------------------------------
# deep_copy
# ---------------------------------------------------------------------------------------------------------------------


def test_deep_copy_returns_equal_scalars() -> None:
    """Immutable scalars come back as equal values."""
    for scalar in ("text", 7, 1.5, True, None):
        assert deep_copy(scalar) == scalar


def test_deep_copy_nested_containers_are_independent() -> None:
    """Changing the copy never changes the original, at any depth."""
    original = {"list": [1, [2, 3]], "dict": {"inner": [4]}}
    copied = deep_copy(original)

    assert copied == original

    copied["list"][1].append(99)
    copied["dict"]["inner"].append(99)
    copied["new"] = 1

    assert original == {"list": [1, [2, 3]], "dict": {"inner": [4]}}


def test_deep_copy_turns_a_shared_container_into_two_independent_copies() -> None:
    """A list that appears twice in the original is two separate lists in the copy."""
    shared = [1, 2]
    copied = deep_copy({"first": shared, "second": shared})

    assert copied["first"] == copied["second"] == [1, 2]
    assert copied["first"] is not copied["second"]
    assert copied["first"] is not shared

    copied["first"].append(3)

    assert copied["second"] == [1, 2]
    assert shared == [1, 2]


# ---------------------------------------------------------------------------------------------------------------------
# Payload serialization
# ---------------------------------------------------------------------------------------------------------------------

BIG_INT = 10**4299 + 12345
SAMPLE_RECORDS: dict[str, Any] = {
    "plain": 1,
    "unicode": "caf\u00e9 \u65e5\u672c\u8a9e \U0001f600",
    "big": BIG_INT,
    "negative_big": -BIG_INT,
    "nested": {"list": [1, 2.5, None, True, {"k": "v"}], "empty": {}},
    "float": 0.1,
}


@pytest.mark.parametrize("pretty", [True, False])
def test_payload_round_trips_exactly(pretty: bool) -> None:
    """Records, including non-ASCII text and large ints, come back equal and with the same types."""
    parsed = parse_payload(serialize_payload(SAMPLE_RECORDS, pretty=pretty))

    assert parsed == SAMPLE_RECORDS
    assert type(parsed["big"]) is int
    assert type(parsed["float"]) is float
    assert type(parsed["nested"]["list"][3]) is bool


@pytest.mark.parametrize("pretty", [True, False])
def test_payload_round_trips_an_empty_store(pretty: bool) -> None:
    """A store with no records survives a round trip."""
    assert parse_payload(serialize_payload({}, pretty=pretty)) == {}


def test_serialize_payload_pretty_is_utf8_json_with_indent_sorted_keys_and_a_newline() -> None:
    """Pretty output is exactly ``json.dumps`` with indent 2, sorted keys and unescaped non-ASCII, plus a newline."""
    data = serialize_payload({"b": [1, 2], "a": "caf\u00e9"}, pretty=True)
    expected = json.dumps({"records": {"b": [1, 2], "a": "caf\u00e9"}}, indent=2, sort_keys=True, ensure_ascii=False)

    assert isinstance(data, bytes)
    assert data == (expected + "\n").encode("utf-8")
    assert data.endswith(b"\n")
    assert "caf\u00e9".encode("utf-8") in data
    assert data.index(b'"a"') < data.index(b'"b"')


def test_serialize_payload_compact_has_no_whitespace_between_tokens() -> None:
    """Compact output uses the tightest separators and no trailing newline."""
    data = serialize_payload({"a": [1, 2], "b": {"c": None}}, pretty=False)

    assert data == b'{"records":{"a":[1,2],"b":{"c":null}}}'


def test_serialize_payload_compact_keeps_whitespace_inside_strings() -> None:
    """Only the separators are tightened; spaces inside text are data and stay."""
    assert serialize_payload({"a": "x y"}, pretty=False) == b'{"records":{"a":"x y"}}'


# ---------------------------------------------------------------------------------------------------------------------
# Payload parsing: structure
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["[]", '"records"', "1", "null", "true"])
def test_parse_payload_rejects_a_top_level_that_is_not_an_object(text: str) -> None:
    """The payload must be a JSON object."""
    with pytest.raises(FormatError):
        parse_payload(text.encode("utf-8"))


@pytest.mark.parametrize("text", ["{}", '{"other": {}}'])
def test_parse_payload_rejects_a_missing_records_key(text: str) -> None:
    """The ``records`` key is required."""
    with pytest.raises(FormatError):
        parse_payload(text.encode("utf-8"))


def test_parse_payload_rejects_an_unknown_extra_top_level_key() -> None:
    """Only ``records`` is allowed at the top level."""
    with pytest.raises(FormatError):
        parse_payload(b'{"records": {}, "extra": 1}')


@pytest.mark.parametrize("text", ['{"records": []}', '{"records": null}', '{"records": "x"}', '{"records": 1}'])
def test_parse_payload_rejects_records_that_is_not_an_object(text: str) -> None:
    """``records`` must be an object of name to value, not a list or scalar."""
    with pytest.raises(FormatError):
        parse_payload(text.encode("utf-8"))


# ---------------------------------------------------------------------------------------------------------------------
# Payload parsing: hostile text
# ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        '{"records": {}, "records": {}}',
        '{"records": {"a": 1, "a": 2}}',
        '{"records": {"a": {"b": 1, "b": 2}}}',
        '{"records": {"a": [{"b": 1, "b": 1}]}}',
        '{"records": {"a": 1, "\\u0061": 2}}',
    ],
)
def test_parse_payload_rejects_duplicate_keys_anywhere(text: str) -> None:
    """A repeated key is refused at the top level, in ``records`` and when nested, even if spelled with an escape."""
    with pytest.raises(FormatError):
        parse_payload(text.encode("utf-8"))


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_parse_payload_rejects_non_finite_constants(constant: str) -> None:
    """``NaN`` and the infinities are not valid JSON and are refused."""
    with pytest.raises(FormatError):
        parse_payload(f'{{"records": {{"a": {constant}}}}}'.encode())


def test_parse_payload_rejects_a_float_literal_that_overflows_to_infinity() -> None:
    """``1e999`` is valid JSON text but parses to infinity, which the stored-value rules refuse."""
    with pytest.raises(FormatError):
        parse_payload(b'{"records": {"a": 1e999}}')


@pytest.mark.parametrize(
    "data",
    [b'{"records": {"a": "\xff"}}', b'{"records": {"a": "\xc3"}}', b"\xef\xbb\xbf" + b'{"records": {}}'],
)
def test_parse_payload_rejects_invalid_utf8_and_a_byte_order_mark(data: bytes) -> None:
    """Bytes are decoded strictly as UTF-8; a BOM is refused too."""
    with pytest.raises(FormatError):
        parse_payload(data)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-32"])
def test_parse_payload_does_not_auto_detect_utf16_or_utf32(encoding: str) -> None:
    """A payload that is valid JSON only in another encoding is refused rather than silently detected."""
    with pytest.raises(FormatError):
        parse_payload('{"records": {}}'.encode(encoding))


def test_parse_payload_rejects_an_empty_input() -> None:
    """No bytes at all is not a payload."""
    with pytest.raises(FormatError):
        parse_payload(b"")


def test_parse_payload_rejects_an_integer_literal_over_4300_digits() -> None:
    """Python refuses to convert such a literal; that is reported as a format error."""
    literal = "1" * (MAX_INT_DIGITS + 1)

    with pytest.raises(FormatError):
        parse_payload(f'{{"records": {{"a": {literal}}}}}'.encode())


def test_parse_payload_rejects_nesting_that_overflows_the_parser() -> None:
    """Text nested far past the recursion limit becomes a format error, not a crash."""
    depth = 100_000
    text = b'{"records": {"a": ' + b"[" * depth + b"]" * depth + b"}}"

    with pytest.raises(FormatError) as excinfo:
        parse_payload(text)

    assert excinfo.value.__cause__ is None
    assert excinfo.value.__suppress_context__ is True


def test_parse_payload_errors_do_not_echo_file_content() -> None:
    """Messages for malformed or hostile input never contain the text that was parsed."""
    payloads = [
        f'{{"records": {{"{CANARY}": 1, "{CANARY}": 2}}}}'.encode(),
        f'{{"records": {{"{CANARY}": NaN}}}}'.encode(),
        f'{{"records": {{"a": "{CANARY}"'.encode(),
        f'{{"records": {{}}, "{CANARY}": 1}}'.encode(),
        f'{{"records": [], "x": "{CANARY}"}}'.encode(),
        f'{{"records": {{"a": "{CANARY}\\ud800"}}}}'.encode(),
        f'{{"records": {{"a": [{CANARY}]}}}}'.encode(),
        b'{"records": {"a": "' + CANARY.encode("utf-8") + b'\xff"}}',
    ]

    for data in payloads:
        with pytest.raises(FormatError) as excinfo:
            parse_payload(data)

        assert CANARY not in str(excinfo.value)
        assert excinfo.value.__cause__ is None


# ---------------------------------------------------------------------------------------------------------------------
# Payload parsing: loaded data obeys the same rules as stored values
# ---------------------------------------------------------------------------------------------------------------------


def nested_list_text(depth: int) -> str:
    """Build the JSON text of a record whose value is a chain of ``depth`` lists.

    Args:
        depth: The number of nested lists.

    Returns:
        A complete payload with one record named ``a``.
    """
    return '{"records": {"a": ' + "[" * depth + "]" * depth + "}}"


def test_parse_payload_accepts_nesting_exactly_at_the_depth_limit() -> None:
    """A record value with 200 nested containers loads, the same as it would be accepted through the API."""
    parsed = parse_payload(nested_list_text(_MAX_DEPTH).encode("utf-8"))

    assert parsed == {"a": nested_lists(_MAX_DEPTH)}


def test_parse_payload_rejects_nesting_one_past_the_depth_limit_as_a_format_error() -> None:
    """One level too deep is refused with ``FormatError``, not ``UnsupportedValueError``."""
    with pytest.raises(FormatError) as excinfo:
        parse_payload(nested_list_text(_MAX_DEPTH + 1).encode("utf-8"))

    assert not isinstance(excinfo.value, UnsupportedValueError)
    assert excinfo.value.__cause__ is None


def test_parse_payload_rejects_a_value_over_the_node_cap() -> None:
    """A record value with more than the allowed number of values is refused."""
    items = ",".join(["0"] * (_MAX_NODES + 1))

    with pytest.raises(FormatError):
        parse_payload(f'{{"records": {{"a": [{items}]}}}}'.encode())


@pytest.mark.parametrize("text", ['{"records": {"": 1}}', '{"records": {"\\ud800": 1}}'])
def test_parse_payload_rejects_invalid_record_names(text: str) -> None:
    """An empty name or one that cannot be encoded as UTF-8 is refused, as it would be through the API."""
    with pytest.raises(FormatError):
        parse_payload(text.encode("utf-8"))


def test_parse_payload_rejects_a_lone_surrogate_in_a_value() -> None:
    """A ``\\ud800`` escape in a value would fail to encode later, so it is refused at load time."""
    with pytest.raises(FormatError):
        parse_payload(b'{"records": {"a": "\\ud800"}}')


def test_parse_payload_accepts_whitespace_only_and_non_ascii_names() -> None:
    """Names the API allows load fine."""
    assert parse_payload('{"records": {" ": 1, "\u00e9": 2}}'.encode("utf-8")) == {" ": 1, "\u00e9": 2}


def test_format_error_is_a_data_store_error() -> None:
    """Callers can catch ``DataStoreError`` for a bad payload."""
    with pytest.raises(DataStoreError):
        parse_payload(b"not json")
