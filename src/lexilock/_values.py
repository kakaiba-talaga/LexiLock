"""Validation and copying of the values LexiLock is allowed to store.

A LexiLock record holds JSON-native data only: ``dict`` (with ``str`` keys), ``list``, ``str``, ``int``, ``float``,
``bool`` and ``None``. The rules here are deliberately strict so that whatever goes in comes back out unchanged, and so
that anything accepted can always be written to disk and read back later.

Error messages name *where* a problem is (for example ``['db']['hosts'][2]``) and what kind of problem it is, but never
include the offending value itself, because a rejected value may well be a secret. Dict key names *do* appear in those
paths (long ones are shortened, and the whole path is capped in length), so only values are guaranteed to stay out of
the messages, not keys.
"""

import json
import math
from collections.abc import Iterable
from typing import Any

from lexilock.errors import FormatError, UnsupportedValueError

# Integers at or above this magnitude have more than 4,300 decimal digits, which is Python's default limit for
# converting an int to text. Such a value would make ``json.dumps`` fail at save time, so it is refused up front.
_MAX_INT: int = 10**4300

# The deepest container nesting that is accepted. It sits well below the JSON encoder's and decoder's recursion limit
# (Python's default is 1,000), so a value that passes validation can always be serialized and parsed back.
_MAX_DEPTH: int = 200

# The exact types that are stored as-is. Membership is tested with ``type(v) in ...`` rather than ``isinstance`` so
# that subclasses (``IntEnum``, ``OrderedDict``, ``str`` subclasses) are rejected instead of silently changing type.
_SCALAR_TYPES: frozenset[type] = frozenset({str, int, float, bool, type(None)})

# The most values (every container and every scalar) one validation may visit. A container that is shared in several
# places is counted again at each place, because serialization and copying expand it each time. Without this cap a
# small structure such as ``a = [a, a]`` repeated n times (2n + 1 objects) would take 2**n steps to walk.
_MAX_NODES: int = 1_000_000

# Longest dict key shown in an error path before it is shortened, and longest error path shown overall.
_MAX_KEY_CHARS: int = 40
_MAX_PATH_CHARS: int = 200
_ELLIPSIS: str = "..."

# A finished container's size and height are remembered as ``size * _HEIGHT_BASE + height``. The base only has to
# exceed the largest possible height, which is the depth limit.
_HEIGHT_BASE: int = 256

_ROOT_PATH: str = "the top level"

# The one key the payload object may have at its top level; its value maps record names to values.
_RECORDS_KEY: str = "records"
_PRETTY_INDENT: int = 2
_COMPACT_SEPARATORS: tuple[str, str] = (",", ":")


def validate_name(name: Any) -> None:
    """Check that a record name is usable.

    A name must be a non-empty ``str`` of exactly that type that can be encoded as UTF-8 (a lone surrogate such as
    ``"\\ud800"`` cannot). Whitespace-only and non-ASCII names are allowed.

    Args:
        name: The candidate record name.

    Raises:
        UnsupportedValueError: If the name is not an exact ``str``, is empty or cannot be encoded as UTF-8. The
            message never contains the name.
    """
    if type(name) is not str:
        raise UnsupportedValueError(f"A record name must be a str, not {type(name).__name__}.")

    if not name:
        raise UnsupportedValueError("A record name must not be empty.")

    if not _is_encodable(name):
        raise UnsupportedValueError("A record name cannot be encoded as UTF-8.")


def validate_value(value: Any) -> None:
    """Check that a value is made only of storable JSON-native data.

    Accepted are exact ``dict`` (with exact ``str`` keys), ``list``, ``str``, ``int``, ``float``, ``bool`` and
    ``None``. Floats must be finite, ints must have no more than 4,300 decimal digits, text (values and keys) must be
    encodable as UTF-8, containers must not contain themselves, nesting must not exceed 200 containers, and no more
    than 1,000,000 values may be visited (a container shared in several places counts each time it appears).

    Args:
        value: The candidate value, possibly nested.

    Raises:
        UnsupportedValueError: If any part of the value breaks a rule. The message names the path to the problem and
            the kind of problem, never the value itself. Dict key names do appear in the path (keys longer than 40
            characters are shortened and the path is capped at 200 characters); only values are never shown.
    """
    _Walker().visit(value)


def deep_copy(value: Any) -> Any:
    """Return an independent copy of an already validated JSON-native value.

    Dicts and lists are rebuilt recursively; every other accepted type is immutable and is returned as it is. A
    container shared in several places becomes a separate copy at each place. The recursion is safe, and its cost is
    bounded, only because validation caps both the nesting depth and the total number of values visited; this function
    must therefore never be called on a value that has not passed ``validate_value``.

    Args:
        value: A value that has passed ``validate_value``.

    Returns:
        A copy that shares no mutable container with ``value``.
    """
    if type(value) is dict:
        return {key: deep_copy(item) for key, item in value.items()}

    if type(value) is list:
        return [deep_copy(item) for item in value]

    return value


def serialize_payload(records: dict[str, Any], *, pretty: bool) -> bytes:
    """Turn validated records into the bytes that are encrypted (or written as they are when the store is plain).

    The payload is a JSON object with the single key ``records``. Text is written as UTF-8 rather than ``\\u``
    escapes, and ``NaN`` and the infinities are refused outright, although validated records cannot hold them.

    Args:
        records: The record names mapped to values that have already passed ``validate_name`` and ``validate_value``.
        pretty: ``True`` for readable output (two-space indent, sorted keys, trailing newline), ``False`` for the
            smallest output (no whitespace between tokens).

    Returns:
        The UTF-8 encoded payload.
    """
    payload = {_RECORDS_KEY: records}

    if pretty:
        text = json.dumps(payload, indent=_PRETTY_INDENT, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    else:
        text = json.dumps(payload, separators=_COMPACT_SEPARATORS, ensure_ascii=False, allow_nan=False)

    return text.encode("utf-8")


def parse_payload(data: bytes) -> dict[str, Any]:
    """Parse payload bytes read from a file into records, treating every byte as untrusted.

    The bytes are decoded strictly as UTF-8 (a byte order mark is refused and UTF-16/32 is never auto-detected).
    Duplicate keys at any depth, ``NaN`` and the infinities are refused while parsing. Afterwards each record name and
    value must satisfy the same rules as one set through the API (including the nesting depth limit and the node cap),
    so a crafted file cannot hold anything the API would have refused. Text nested deep enough to exhaust the parser's
    recursion limit is refused before the depth check could run on it.

    Args:
        data: The payload bytes: a JSON object whose only key is ``records``, an object of record name to value.

    Returns:
        The records as a fresh ``dict`` of record name to value.

    Raises:
        FormatError: If the bytes are not a valid payload for any of the reasons above. The message never contains any
            of the file's content, and the underlying parser error is not chained.
    """
    try:
        payload = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        # ValueError covers bad JSON, duplicate keys, constants, over-long ints and invalid UTF-8
        # (UnicodeDecodeError is a subclass). The caught error is dropped because its message can quote file text.
        raise FormatError("The payload is not valid or is nested too deeply.") from None

    if type(payload) is not dict or set(payload) != {_RECORDS_KEY}:
        raise FormatError(f"The payload must be an object whose only key is {_RECORDS_KEY!r}.")

    records = payload[_RECORDS_KEY]

    if type(records) is not dict:
        raise FormatError(f"The {_RECORDS_KEY!r} entry of the payload must be an object.")

    for name, value in records.items():
        try:
            validate_name(name)
            validate_value(value)
        except UnsupportedValueError:
            # The same rules as the API, reported as a problem with the file. The rule's own message is dropped
            # because its path can quote a key taken from the file.
            raise FormatError("A record in the payload breaks the rules for stored names or values.") from None

    return records


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object from its key/value pairs, refusing a repeated key.

    Args:
        pairs: The pairs in file order.

    Returns:
        The object as a ``dict``.

    Raises:
        ValueError: If a key appears more than once. The key is not named.
    """
    result = dict(pairs)

    if len(result) != len(pairs):
        raise ValueError("duplicate key")

    return result


def _reject_constant(_: str) -> Any:
    """Refuse ``NaN``, ``Infinity`` and ``-Infinity``, which are not valid JSON.

    Args:
        _: The constant's text, deliberately unused.

    Raises:
        ValueError: Always.
    """
    raise ValueError("non-finite constant")


def _is_encodable(text: str) -> bool:
    """Tell whether a ``str`` can be encoded as UTF-8.

    Args:
        text: An exact ``str``.

    Returns:
        ``False`` for text holding a lone surrogate, which makes the encoder raise; ``True`` otherwise.
    """
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False

    return True


class _Walker:
    """Walks one value once, tracking the path, the active containers and the number of values visited.

    The path is kept as a list of segments and turned into text only when an error is raised, so a valid value pays
    nothing for it.
    """

    def __init__(self) -> None:
        """Start with an empty path, no active containers and no values visited."""
        self._path: list[int | str] = []
        self._active_ids: set[int] = set()
        self._nodes: int = 0
        # Containers that have been checked in full, mapped to their packed size and height. A container met again is
        # not walked again: its stored size is added to the count and its height is checked against the depth limit,
        # which gives the same verdict as walking it but in constant time.
        self._done: dict[int, int] = {}

    def _describe(self) -> str:
        """Format the current path for an error message.

        Returns:
            A phrase for the top level when the path is empty; otherwise a path such as ``['db']['hosts'][2]``, with
            each key shortened to 40 characters and the whole path capped at 200 characters.
        """
        if not self._path:
            return _ROOT_PATH

        parts: list[str] = []

        for segment in self._path:
            if isinstance(segment, int):
                parts.append(f"[{segment}]")
            else:
                shown = segment if len(segment) <= _MAX_KEY_CHARS else segment[:_MAX_KEY_CHARS] + _ELLIPSIS
                parts.append(f"[{shown!r}]")

        text = "".join(parts)

        if len(text) > _MAX_PATH_CHARS:
            return text[:_MAX_PATH_CHARS] + _ELLIPSIS

        return text

    def visit(self, value: Any) -> None:
        """Validate the top-level value and everything inside it.

        Args:
            value: The value to validate.

        Raises:
            UnsupportedValueError: If the value or anything inside it is not storable.
        """
        self._count_nodes(1)

        if type(value) is dict or type(value) is list:
            self._visit_container(value)
        else:
            self._check_scalar(value, None)

    def _count_nodes(self, amount: int) -> None:
        """Add to the number of values visited and refuse the value once the cap is passed.

        Args:
            amount: How many values are about to be visited.

        Raises:
            UnsupportedValueError: If the running total exceeds the cap.
        """
        self._nodes += amount

        if self._nodes > _MAX_NODES:
            raise UnsupportedValueError(
                f"Value exceeds the limit of {_MAX_NODES} nodes (a shared container counts each time it appears)."
            )

    def _check_scalar(self, value: Any, segment: int | str | None) -> None:
        """Check one non-container value.

        Args:
            value: The value to check.
            segment: The list index or dict key that leads to the value, or ``None`` for the top level. It is added to
                the path only so that an error can name it.

        Raises:
            UnsupportedValueError: If the value is of an unsupported type or breaks a rule for its type.
        """
        if segment is not None:
            self._path.append(segment)

        value_type = type(value)

        if value_type not in _SCALAR_TYPES:
            raise UnsupportedValueError(f"Unsupported type {value_type.__name__} at {self._describe()}.")

        if value_type is float and not math.isfinite(value):
            raise UnsupportedValueError(f"Non-finite float at {self._describe()}; NaN and infinity cannot be stored.")

        # Compared as ints on purpose: converting to text, or taking abs() of a huge int, would copy the huge number.
        if value_type is int and (value >= _MAX_INT or value <= -_MAX_INT):
            raise UnsupportedValueError(f"Integer at {self._describe()} has more than 4300 digits.")

        if value_type is str and not _is_encodable(value):
            raise UnsupportedValueError(f"Text at {self._describe()} cannot be encoded as UTF-8.")

        if segment is not None:
            self._path.pop()

    def _visit_container(self, value: Any) -> int:
        """Validate a dict or list and everything inside it.

        Children are counted towards the node cap in one step, and plain ints, bools and ``None`` are accepted inline,
        because a call per element would make a large valid list slow.

        Args:
            value: An exact ``dict`` or ``list``. The caller has already counted it as one node.

        Returns:
            The height of the container: 1 for a container with no containers inside it, plus the height of its
            tallest child container otherwise.

        Raises:
            UnsupportedValueError: On a cycle, excessive nesting, a bad dict key or any unsupported child.
        """
        container_id = id(value)
        packed = self._done.get(container_id)

        if packed is not None:
            size, height = divmod(packed, _HEIGHT_BASE)

            if len(self._active_ids) + height > _MAX_DEPTH:
                raise UnsupportedValueError(f"Nesting depth exceeds the limit of {_MAX_DEPTH} containers.")

            self._count_nodes(size - 1)

            return height

        if container_id in self._active_ids:
            raise UnsupportedValueError(f"Circular reference at {self._describe()}.")

        if len(self._active_ids) + 1 > _MAX_DEPTH:
            raise UnsupportedValueError(f"Nesting depth exceeds the limit of {_MAX_DEPTH} containers.")

        self._active_ids.add(container_id)

        nodes_before = self._nodes

        self._count_nodes(len(value))

        if type(value) is dict:
            # Every key is checked before any child is visited, so a key is never turned into text for the path
            # unless it is an exact str.
            for key in value:
                if type(key) is not str:
                    raise UnsupportedValueError(
                        f"Dict at {self._describe()} has a key of type {type(key).__name__}; keys must be str."
                    )

                if not _is_encodable(key):
                    raise UnsupportedValueError(f"A key of the dict at {self._describe()} cannot be encoded as UTF-8.")

            children: Iterable[tuple[int | str, Any]] = value.items()
        else:
            children = enumerate(value)

        tallest_child = 0

        for segment, item in children:
            item_type = type(item)

            if item_type is dict or item_type is list:
                self._path.append(segment)
                tallest_child = max(tallest_child, self._visit_container(item))
                self._path.pop()
            elif item_type is bool or item is None or (item_type is int and -_MAX_INT < item < _MAX_INT):
                continue
            else:
                self._check_scalar(item, segment)

        self._active_ids.remove(container_id)

        height = tallest_child + 1
        self._done[container_id] = (self._nodes - nodes_before + 1) * _HEIGHT_BASE + height

        return height
