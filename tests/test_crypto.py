"""Tests for the crypto module: passphrase normalization, KDF parameter validation and AES-256-GCM helpers."""

import base64
import unicodedata
from typing import Any

import pytest

from lexilock import _crypto
from lexilock.errors import DecryptionError, FormatError, PassphraseError

MIB: int = 1024 * 1024
DECRYPT_MESSAGE: str = "wrong passphrase or the file was modified"


def make_kdf(**overrides: Any) -> dict[str, Any]:
    """Build a valid KDF header mapping, replacing any field named in ``overrides``.

    Args:
        **overrides: Fields to replace in the otherwise valid mapping.

    Returns:
        A KDF mapping with small, fast parameters.
    """
    kdf: dict[str, Any] = {
        "name": "scrypt",
        "n": 2,
        "r": 1,
        "p": 1,
        "salt": base64.b64encode(bytes(16)).decode("ascii"),
    }
    kdf.update(overrides)

    return kdf


def salt_of(length: int) -> str:
    """Return the strict Base64 text of ``length`` zero bytes.

    Args:
        length: Number of raw salt bytes to encode.

    Returns:
        The Base64 text.
    """
    return base64.b64encode(bytes(length)).decode("ascii")


class TestNormalizePassphrase:
    """Passphrase handling before key derivation."""

    def test_nfd_and_nfc_give_the_same_bytes(self) -> None:
        nfc = "café"
        nfd = unicodedata.normalize("NFD", nfc)

        assert nfd != nfc
        assert _crypto.normalize_passphrase(nfd) == _crypto.normalize_passphrase(nfc)
        assert _crypto.normalize_passphrase(nfd) == nfc.encode("utf-8")

    def test_bytes_pass_through_unchanged(self) -> None:
        raw = b"\xff\x00raw bytes"

        assert _crypto.normalize_passphrase(raw) == raw

    def test_no_stripping(self) -> None:
        assert _crypto.normalize_passphrase(" pw") != _crypto.normalize_passphrase("pw")
        assert _crypto.normalize_passphrase(" pw") == b" pw"

    @pytest.mark.parametrize("bad", [None, "", b"", 1, bytearray(b"pw")])
    def test_rejects_unusable_passphrases(self, bad: Any) -> None:
        with pytest.raises(PassphraseError):
            _crypto.normalize_passphrase(bad)

    def test_lone_surrogate_raises_passphrase_error_without_echoing_it(self) -> None:
        surrogate = "\udcff"

        with pytest.raises(PassphraseError) as info:
            _crypto.normalize_passphrase("pw" + surrogate + "pw")

        assert surrogate not in str(info.value)
        assert "udcff" not in str(info.value).lower()
        assert info.value.__cause__ is None
        assert info.value.__suppress_context__ is True


class TestCheckKdfParams:
    """Validity bounds for a KDF header read from a file."""

    @pytest.mark.parametrize("field", ["n", "r", "p"])
    @pytest.mark.parametrize("value", [True, False])
    def test_rejects_booleans_for_numeric_fields(self, field: str, value: bool) -> None:
        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(**{field: value}))

    @pytest.mark.parametrize("length", [16, 64])
    def test_rejects_url_safe_alphabet_salt(self, length: int) -> None:
        raw = bytes([0xFB, 0xFF]) * (length // 2)
        standard = base64.b64encode(raw).decode("ascii")
        url_safe = base64.urlsafe_b64encode(raw).decode("ascii")

        assert "-" in url_safe and "_" in url_safe

        _crypto.check_kdf_params(make_kdf(salt=standard))

        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(salt=url_safe))

    @pytest.mark.parametrize("position", ["leading", "trailing", "inner"])
    @pytest.mark.parametrize("space", [" ", "\t", "\n"])
    def test_rejects_salt_with_whitespace(self, position: str, space: str) -> None:
        valid = salt_of(16)
        salts = {"leading": space + valid, "trailing": valid + space, "inner": valid[:8] + space + valid[8:]}

        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(salt=salts[position]))

    def test_valid_header_is_accepted(self) -> None:
        _crypto.check_kdf_params(make_kdf())

    @pytest.mark.parametrize("n", [0, 1, 3, 6, 2**21, 2**20 + 1])
    def test_rejects_bad_n(self, n: int) -> None:
        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(n=n, r=1))

    @pytest.mark.parametrize("n", [2, 2**20])
    def test_accepts_n_bounds(self, n: int) -> None:
        _crypto.check_kdf_params(make_kdf(n=n, r=1))

    @pytest.mark.parametrize("r", [0, -1, 17])
    def test_rejects_bad_r(self, r: int) -> None:
        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(r=r))

    @pytest.mark.parametrize("r", [1, 16])
    def test_accepts_r_bounds(self, r: int) -> None:
        _crypto.check_kdf_params(make_kdf(r=r))

    @pytest.mark.parametrize("p", [0, -1, 5])
    def test_rejects_bad_p(self, p: int) -> None:
        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(p=p))

    @pytest.mark.parametrize("p", [1, 4])
    def test_accepts_p_bounds(self, p: int) -> None:
        _crypto.check_kdf_params(make_kdf(p=p))

    def test_rejects_memory_above_cap(self) -> None:
        # Both combinations need 512 MiB, twice the cap, while each value alone is within its own bound.
        assert 128 * 8 * 2**19 == 512 * MIB
        assert 128 * 16 * 2**18 == 512 * MIB

        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(n=2**19, r=8))

        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(n=2**18, r=16))

    def test_accepts_memory_exactly_at_cap(self) -> None:
        assert 128 * 16 * 2**17 == 256 * MIB

        _crypto.check_kdf_params(make_kdf(n=2**17, r=16))

    @pytest.mark.parametrize("salt", ["not base64!!", "AAAA\nAAAA", 12345, None])
    def test_rejects_malformed_salt(self, salt: Any) -> None:
        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(salt=salt))

    @pytest.mark.parametrize("length", [15, 65])
    def test_rejects_salt_length_outside_bounds(self, length: int) -> None:
        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(salt=salt_of(length)))

    @pytest.mark.parametrize("length", [16, 64])
    def test_accepts_salt_length_bounds(self, length: int) -> None:
        _crypto.check_kdf_params(make_kdf(salt=salt_of(length)))

    @pytest.mark.parametrize("name", ["argon2", "Scrypt", "", None])
    def test_rejects_other_kdf_names(self, name: Any) -> None:
        with pytest.raises(FormatError):
            _crypto.check_kdf_params(make_kdf(name=name))

    def test_error_message_does_not_echo_the_salt(self) -> None:
        bad_salt = "not base64!!"

        with pytest.raises(FormatError) as info:
            _crypto.check_kdf_params(make_kdf(salt=bad_salt))

        assert bad_salt not in str(info.value)


def flip_bit(data: bytes, index: int = 0) -> bytes:
    """Return a copy of ``data`` with the lowest bit of the byte at ``index`` flipped.

    Args:
        data: The bytes to copy.
        index: Position of the byte to change.

    Returns:
        The modified copy.
    """
    changed = bytearray(data)
    changed[index] ^= 1

    return bytes(changed)


@pytest.fixture
def key() -> bytes:
    """Derive a key from a fresh salt using the (fast, patched) default cost."""
    return _crypto.derive_key("correct horse", _crypto.default_kdf_header(_crypto.new_salt()))


class TestKeyDerivation:
    """Key derivation from a passphrase and a KDF header."""

    def test_same_inputs_give_the_same_32_byte_key(self) -> None:
        kdf = _crypto.default_kdf_header(_crypto.new_salt())

        first = _crypto.derive_key("pw", kdf)

        assert len(first) == 32
        assert first == _crypto.derive_key("pw", kdf)

    def test_different_passphrase_or_salt_gives_a_different_key(self) -> None:
        kdf = _crypto.default_kdf_header(_crypto.new_salt())
        other_kdf = _crypto.default_kdf_header(_crypto.new_salt())

        assert _crypto.derive_key("pw", kdf) != _crypto.derive_key("pw2", kdf)
        assert _crypto.derive_key("pw", kdf) != _crypto.derive_key("pw", other_kdf)

    def test_nfd_and_nfc_passphrases_derive_the_same_key(self) -> None:
        kdf = _crypto.default_kdf_header(_crypto.new_salt())
        nfc = "café"

        assert _crypto.derive_key(unicodedata.normalize("NFD", nfc), kdf) == _crypto.derive_key(nfc, kdf)

    def test_rejects_out_of_bounds_parameters(self) -> None:
        with pytest.raises(FormatError):
            _crypto.derive_key("pw", make_kdf(n=2**21))

    def test_rejects_an_empty_passphrase(self) -> None:
        with pytest.raises(PassphraseError):
            _crypto.derive_key("", make_kdf())


class TestEncryption:
    """AES-256-GCM round trips, tamper detection and nonce handling."""

    def test_round_trip(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"header", b"secret data")

        assert b"secret data" not in blob
        assert len(blob) == len(b"secret data") + 16
        assert _crypto.decrypt(key, nonce, b"header", blob) == b"secret data"

    def test_round_trip_of_empty_plaintext(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"", b"")

        assert _crypto.decrypt(key, nonce, b"", blob) == b""

    def test_wrong_key_is_rejected(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"aad", b"data")

        with pytest.raises(DecryptionError, match=DECRYPT_MESSAGE):
            _crypto.decrypt(flip_bit(key), nonce, b"aad", blob)

    def test_different_valid_nonce_is_rejected(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        other = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"aad", b"data")

        assert other != nonce

        with pytest.raises(DecryptionError, match=DECRYPT_MESSAGE):
            _crypto.decrypt(key, other, b"aad", blob)

    def test_flipped_aad_bit_is_rejected(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"aad", b"data")

        with pytest.raises(DecryptionError, match=DECRYPT_MESSAGE):
            _crypto.decrypt(key, nonce, flip_bit(b"aad"), blob)

    def test_flipped_ciphertext_bit_is_rejected(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"aad", b"data")

        with pytest.raises(DecryptionError, match=DECRYPT_MESSAGE):
            _crypto.decrypt(key, nonce, b"aad", flip_bit(blob, 0))

    def test_truncated_tag_is_rejected(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"aad", b"data")

        with pytest.raises(DecryptionError, match=DECRYPT_MESSAGE):
            _crypto.decrypt(key, nonce, b"aad", blob[:-1])

    def test_decryption_error_does_not_leak_secrets(self, key: bytes) -> None:
        nonce = _crypto.new_nonce()
        blob = _crypto.encrypt(key, nonce, b"aad", b"plain secret")

        with pytest.raises(DecryptionError) as info:
            _crypto.decrypt(flip_bit(key), nonce, b"aad", blob)

        assert "plain secret" not in str(info.value)
        assert key.hex() not in str(info.value)
        assert info.value.__cause__ is None
        assert info.value.__suppress_context__ is True

    @pytest.mark.parametrize("length", [0, 16, 24, 31, 33])
    def test_encrypt_and_decrypt_reject_a_key_that_is_not_32_bytes(self, length: int) -> None:
        nonce = _crypto.new_nonce()
        blob = b"x" * 32

        with pytest.raises(ValueError):
            _crypto.encrypt(bytes(length), nonce, b"aad", b"data")

        with pytest.raises(ValueError):
            _crypto.decrypt(bytes(length), nonce, b"aad", blob)

    @pytest.mark.parametrize("length", [0, 11, 13, 16])
    def test_decrypt_rejects_a_nonce_that_is_not_12_bytes(self, key: bytes, length: int) -> None:
        with pytest.raises(ValueError):
            _crypto.decrypt(key, bytes(length), b"aad", b"x" * 32)

    @pytest.mark.parametrize("length", [0, 11, 13, 16])
    def test_encrypt_rejects_a_nonce_that_is_not_12_bytes(self, key: bytes, length: int) -> None:
        with pytest.raises(ValueError):
            _crypto.encrypt(key, bytes(length), b"aad", b"data")


class TestNoncesAndSalts:
    """Random value helpers."""

    def test_nonce_is_12_bytes_and_unique(self) -> None:
        first = _crypto.new_nonce()

        assert len(first) == 12
        assert first != _crypto.new_nonce()

    def test_salt_is_16_bytes_and_unique(self) -> None:
        first = _crypto.new_salt()

        assert len(first) == 16
        assert first != _crypto.new_salt()

    def test_default_header_passes_the_caps_and_round_trips_the_salt(self) -> None:
        salt = _crypto.new_salt()

        assert _crypto.check_kdf_params(_crypto.default_kdf_header(salt)) == salt


class TestRealDefaults:
    """Behaviour with the production scrypt cost, which the shared fixture normally lowers."""

    @pytest.mark.real_kdf
    def test_default_kdf_header_values(self) -> None:
        salt = bytes(16)
        header = _crypto.default_kdf_header(salt)

        assert header["name"] == "scrypt"
        assert header["n"] == 131072
        assert header["r"] == 8
        assert header["p"] == 1
        assert base64.b64decode(header["salt"], validate=True) == salt

    @pytest.mark.real_kdf
    def test_derivation_with_real_parameters_passes_the_caps(self) -> None:
        header = _crypto.default_kdf_header(_crypto.new_salt())

        _crypto.check_kdf_params(header)

        derived = _crypto.derive_key("real passphrase", header)

        assert len(derived) == 32
        assert derived == _crypto.derive_key("real passphrase", header)

    @pytest.mark.real_kdf
    def test_derivation_succeeds_at_the_memory_cap_corner(self) -> None:
        header = make_kdf(n=2**17, r=16, p=1, salt=salt_of(16))

        _crypto.check_kdf_params(header)

        assert len(_crypto.derive_key("corner passphrase", header)) == 32
