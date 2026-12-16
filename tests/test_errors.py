"""Tests for the LexiLock exception hierarchy."""

import pytest

from lexilock import errors

HIERARCHY: list[tuple[type[BaseException], type[BaseException]]] = [
    (errors.DataStoreError, Exception),
    (errors.PassphraseError, errors.DataStoreError),
    (errors.PassphraseError, ValueError),
    (errors.DecryptionError, errors.DataStoreError),
    (errors.EncryptionMismatchError, errors.DataStoreError),
    (errors.FormatError, errors.DataStoreError),
    (errors.UnsupportedVersionError, errors.FormatError),
    (errors.LegacyFormatError, errors.FormatError),
    (errors.UnsupportedValueError, errors.DataStoreError),
    (errors.UnsupportedValueError, TypeError),
    (errors.ConflictError, errors.DataStoreError),
    (errors.ReadOnlyError, errors.DataStoreError),
    (errors.MigrationError, errors.DataStoreError),
]


@pytest.mark.parametrize(("error_class", "base"), HIERARCHY, ids=[f"{c.__name__}-{b.__name__}" for c, b in HIERARCHY])
def test_error_derives_from_base(error_class: type[BaseException], base: type[BaseException]) -> None:
    """Each LexiLock exception must derive from the base the public contract promises."""
    assert issubclass(error_class, base)


def test_only_two_errors_mix_in_a_builtin_exception() -> None:
    """Only PassphraseError (ValueError) and UnsupportedValueError (TypeError) may derive from a built-in mixin."""
    mixins: dict[str, set[type[BaseException]]] = {}

    for name in errors.__all__:
        error_class: type[BaseException] = getattr(errors, name)
        extra: set[type[BaseException]] = {
            base
            for base in error_class.__mro__
            if base.__module__ == "builtins" and base not in (Exception, BaseException, object)
        }

        if extra:
            mixins[name] = extra

    assert mixins == {"PassphraseError": {ValueError}, "UnsupportedValueError": {TypeError}}


def test_errors_all_lists_every_exception_class_in_the_module() -> None:
    """``errors.__all__`` must name exactly the exception classes the module defines."""
    defined: set[str] = {
        name
        for name, value in vars(errors).items()
        if isinstance(value, type) and issubclass(value, BaseException) and value.__module__ == errors.__name__
    }

    assert set(errors.__all__) == defined
