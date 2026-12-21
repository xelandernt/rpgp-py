import operator
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, Literal, NamedTuple, cast

import pytest

from openpgp.composed import (
    EncryptionCaps,
    KeyType,
    Message,
    MessageBuilder,
    SecretKeyParamsBuilder,
    SignedPublicKey,
    SignedSecretKey,
    SubkeyParamsBuilder,
)
from openpgp.crypto.aead import AeadAlgorithm
from openpgp.crypto.ecc_curve import ECCCurve
from openpgp.crypto.hash import HashAlgorithm
from openpgp.crypto.public_key import PublicKeyAlgorithm
from openpgp.crypto.sym import SymmetricKeyAlgorithm
from openpgp.errors import Error
from openpgp.packet import Packet, PublicKey, Signature, SignatureType
from openpgp.packet import UserAttribute
from openpgp.types import (
    CompressionAlgorithm,
    EcdhKdfType,
    EcdhPublicParams,
    EcdhPublicParamsCurve,
    EcdsaPublicParams,
    KeyVersion,
    MlDsa65Ed25519PublicParams,
    MlDsa87Ed448PublicParams,
    MlKem768X25519PublicParams,
    MlKem1024X448PublicParams,
    PacketHeaderVersion,
    PublicParams,
    RsaPublicParams,
    S2kParams,
    SlhDsaShake128fPublicParams,
    SlhDsaShake128sPublicParams,
    SlhDsaShake256sPublicParams,
    StringToKey,
    Timestamp,
)


SymmetricPreferenceName = Literal["aes128", "aes192", "aes256"]
HashPreferenceName = Literal[
    "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512"
]
CompressionPreferenceName = Literal["zip", "zlib", "bzip2"]
KeyVersionNumber = Literal[4, 6]

DEFAULT_SYMMETRIC_PREFERENCES: Final[list[SymmetricPreferenceName]] = [
    "aes256",
    "aes192",
    "aes128",
]
DEFAULT_HASH_PREFERENCES: Final[list[HashPreferenceName]] = [
    "sha256",
    "sha384",
    "sha512",
    "sha224",
]
DEFAULT_COMPRESSION_PREFERENCES: Final[list[CompressionPreferenceName]] = [
    "zlib",
    "zip",
]
AES256_ONLY: Final[list[SymmetricPreferenceName]] = ["aes256"]
SHA512_ONLY: Final[list[HashPreferenceName]] = ["sha512"]
ZLIB_ONLY: Final[list[CompressionPreferenceName]] = ["zlib"]
JPEG_USER_ATTRIBUTE_DATA: Final[bytes] = bytes.fromhex("ffd8ffe000104a464946000101")
FIXED_PRIMARY_CREATED_AT: Final[int] = 1_700_000_000
FIXED_SUBKEY_CREATED_AT: Final[int] = FIXED_PRIMARY_CREATED_AT + 123
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _sign_message(
    data: bytes,
    signer: Any,
    password: str | None = None,
    file_name: str = "",
    hash_algorithm: Any = "sha256",
) -> str:
    return (
        MessageBuilder.from_bytes(file_name, data)
        .sign(signer, password, hash_algorithm)
        .to_armored_string()
    )


def _encrypt_message_to_recipient(
    data: bytes,
    recipient: Any,
    file_name: str = "",
) -> str:
    return (
        MessageBuilder.from_bytes(file_name, data)
        .seipd_v2("aes256", "ocb")
        .encrypt_to_key(recipient)
        .to_armored_string()
    )


class PacketHeaderInfo(NamedTuple):
    tag: int
    version: Literal["old", "new"]


SECRET_KEY_TAG: Final[int] = 5
PUBLIC_KEY_TAG: Final[int] = 6
SECRET_SUBKEY_TAG: Final[int] = 7
PUBLIC_SUBKEY_TAG: Final[int] = 14


def parse_packet_headers(data: bytes) -> list[PacketHeaderInfo]:
    """Parse fixed-length RFC 9580 packet headers from serialized key material."""
    headers: list[PacketHeaderInfo] = []
    offset = 0
    while offset < len(data):
        first_octet = data[offset]
        assert first_octet & 0x80 == 0x80

        if first_octet & 0x40:
            tag = first_octet & 0x3F
            length_octet = data[offset + 1]
            if length_octet < 192:
                header_len = 2
                packet_len = length_octet
            elif length_octet < 224:
                header_len = 3
                packet_len = ((length_octet - 192) << 8) + data[offset + 2] + 192
            else:
                assert length_octet == 255
                header_len = 6
                packet_len = int.from_bytes(data[offset + 2 : offset + 6], "big")
            headers.append(PacketHeaderInfo(tag=tag, version="new"))
        else:
            tag = (first_octet >> 2) & 0x0F
            length_type = first_octet & 0x03
            if length_type == 0:
                header_len = 2
                packet_len = data[offset + 1]
            elif length_type == 1:
                header_len = 3
                packet_len = int.from_bytes(data[offset + 1 : offset + 3], "big")
            else:
                assert length_type == 2
                header_len = 5
                packet_len = int.from_bytes(data[offset + 1 : offset + 5], "big")
            headers.append(PacketHeaderInfo(tag=tag, version="old"))

        offset += header_len + packet_len

    assert offset == len(data)
    return headers


def read_fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text()


def build_modern_signing_key(version: KeyVersionNumber) -> SecretKeyParamsBuilder:
    """Adapted from upstream builder.rs `key_gen_25519_rfc9580_short`."""
    return (
        SecretKeyParamsBuilder()
        .version(version)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("Me-X <me-25519-rfc9580@mail.com>")
        .preferred_symmetric_algorithms(DEFAULT_SYMMETRIC_PREFERENCES)
        .preferred_hash_algorithms(DEFAULT_HASH_PREFERENCES)
        .preferred_compression_algorithms(DEFAULT_COMPRESSION_PREFERENCES)
    )


@pytest.mark.parametrize("version", [4, 6])
def test_generate_ed25519_x25519_key_roundtrips(version: KeyVersionNumber) -> None:
    """Adapt upstream short key-generation coverage for RFC 9580 25519 keys."""
    secret_key = (
        build_modern_signing_key(version)
        .subkey(
            SubkeyParamsBuilder()
            .version(version)
            .key_type(KeyType.x25519())
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )

    public_key = secret_key.to_public_key()

    assert secret_key.secret_subkey_count == 1
    assert public_key.public_subkey_count == 1
    assert public_key.user_ids == ["Me-X <me-25519-rfc9580@mail.com>"]
    assert secret_key.details.revocation_signatures == []
    assert public_key.details.revocation_signatures == []

    secret_key.verify_bindings()
    public_key.verify_bindings()

    reparsed_secret, headers = SignedSecretKey.from_armor(secret_key.to_armored())
    assert headers == {}
    reparsed_secret.verify_bindings()
    assert reparsed_secret.fingerprint == secret_key.fingerprint

    reparsed_public, headers = SignedPublicKey.from_armor(public_key.to_armored())
    assert headers == {}
    reparsed_public.verify_bindings()
    assert reparsed_public.fingerprint == public_key.fingerprint

    signed = _sign_message(b"generated payload", reparsed_secret)
    signed_message, _ = Message.from_armor(signed)
    signed_message.verify(reparsed_public)
    assert signed_message.as_data_vec() == b"generated payload"

    encrypted = _encrypt_message_to_recipient(b"hello world", reparsed_public)
    encrypted_message, _ = Message.from_armor(encrypted)
    decrypted = encrypted_message.decrypt(None, reparsed_secret)
    assert decrypted.as_data_vec() == b"hello world"


def test_generate_legacy_curve25519_key_matches_docs_example() -> None:
    """Adapt the docs.rs composed-module example for legacy Curve25519 generation."""
    secret_key = (
        SecretKeyParamsBuilder()
        .key_type(KeyType.ed25519_legacy())
        .can_certify(False)
        .can_sign(True)
        .primary_user_id("Me <me@example.com>")
        .preferred_symmetric_algorithms(["aes128"])
        .preferred_hash_algorithms(["sha256"])
        .preferred_compression_algorithms([])
        .subkey(
            SubkeyParamsBuilder()
            .key_type(KeyType.ecdh("curve25519"))
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )

    public_key = secret_key.to_public_key()

    secret_key.verify_bindings()
    public_key.verify_bindings()
    assert public_key.user_ids == ["Me <me@example.com>"]

    encrypted = _encrypt_message_to_recipient(b"Hello World", public_key)
    encrypted_message, _ = Message.from_armor(encrypted)
    decrypted = encrypted_message.decrypt(None, secret_key)
    assert decrypted.as_data_vec() == b"Hello World"


@pytest.mark.parametrize("version", [4, 6])
def test_generated_key_details_expose_version_algorithm_and_creation_time(
    version: KeyVersionNumber,
) -> None:
    """Adapt rPGP KeyDetails metadata into Python-visible certificate inspection."""

    secret_key = (
        SecretKeyParamsBuilder()
        .version(version)
        .created_at(FIXED_PRIMARY_CREATED_AT)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .subkey(
            SubkeyParamsBuilder()
            .version(version)
            .created_at(FIXED_SUBKEY_CREATED_AT)
            .key_type(KeyType.x25519())
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    assert secret_key.version == KeyVersion(version)
    assert public_key.version == KeyVersion(version)
    assert secret_key.created_at == Timestamp.from_secs(FIXED_PRIMARY_CREATED_AT)
    assert public_key.created_at == Timestamp.from_secs(FIXED_PRIMARY_CREATED_AT)
    assert secret_key.algorithm == PublicKeyAlgorithm.Ed25519
    assert public_key.algorithm == PublicKeyAlgorithm.Ed25519

    secret_binding = secret_key.secret_subkeys[0]
    public_binding = public_key.public_subkeys[0]
    assert secret_binding.key.version == KeyVersion(version)
    assert public_binding.key.version == KeyVersion(version)
    assert secret_binding.key.created_at == Timestamp.from_secs(FIXED_SUBKEY_CREATED_AT)
    assert public_binding.key.created_at == Timestamp.from_secs(FIXED_SUBKEY_CREATED_AT)
    assert secret_binding.key.algorithm == PublicKeyAlgorithm.X25519
    assert public_binding.key.algorithm == PublicKeyAlgorithm.X25519

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())

    assert reparsed_secret.version == KeyVersion(version)
    assert reparsed_public.version == KeyVersion(version)
    assert reparsed_secret.created_at == Timestamp.from_secs(FIXED_PRIMARY_CREATED_AT)
    assert reparsed_public.created_at == Timestamp.from_secs(FIXED_PRIMARY_CREATED_AT)
    assert reparsed_secret.algorithm == PublicKeyAlgorithm.Ed25519
    assert reparsed_public.algorithm == PublicKeyAlgorithm.Ed25519

    reparsed_secret_binding = reparsed_secret.secret_subkeys[0]
    reparsed_public_binding = reparsed_public.public_subkeys[0]
    assert reparsed_secret_binding.key.version == KeyVersion(version)
    assert reparsed_public_binding.key.version == KeyVersion(version)
    assert reparsed_secret_binding.key.created_at == Timestamp.from_secs(
        FIXED_SUBKEY_CREATED_AT
    )
    assert reparsed_public_binding.key.created_at == Timestamp.from_secs(
        FIXED_SUBKEY_CREATED_AT
    )
    assert reparsed_secret_binding.key.algorithm == PublicKeyAlgorithm.X25519
    assert reparsed_public_binding.key.algorithm == PublicKeyAlgorithm.X25519


@pytest.mark.parametrize("version", [4, 6])
def test_generated_ecdsa_and_ecdh_public_params_expose_curve_metadata(
    version: KeyVersionNumber,
) -> None:
    """Expose `KeyDetails.public_params()` metadata for generated P-256 keys."""

    secret_key = (
        SecretKeyParamsBuilder()
        .version(version)
        .created_at(FIXED_PRIMARY_CREATED_AT)
        .key_type(KeyType.ecdsa("p256"))
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .subkey(
            SubkeyParamsBuilder()
            .version(version)
            .created_at(FIXED_SUBKEY_CREATED_AT)
            .key_type(KeyType.ecdh("p256"))
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    for key in (secret_key, public_key):
        params = key.public_params
        assert params.kind == "ecdsa"
        assert params.curve == "p256"
        assert params.is_supported is True
        assert params.curve_bits == 256
        assert params.secret_key_length == 32
        assert params.kdf_hash_algorithm is None
        assert params.kdf_symmetric_algorithm is None
        assert params.kdf_type is None

    for binding in (secret_key.secret_subkeys[0], public_key.public_subkeys[0]):
        params = binding.key.public_params
        assert params.kind == "ecdh"
        assert params.curve == "p256"
        assert params.is_supported is True
        assert params.curve_bits == 256
        assert params.secret_key_length == 32
        assert params.kdf_hash_algorithm == "sha256"
        assert params.kdf_symmetric_algorithm == "aes128"
        assert isinstance(params, EcdhPublicParams)
        assert params.hash == HashAlgorithm.Sha256
        assert params.alg_sym == SymmetricKeyAlgorithm.AES128

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())

    assert reparsed_secret.public_params.curve == "p256"
    assert reparsed_public.public_params.curve == "p256"
    assert reparsed_secret.secret_subkeys[0].key.public_params.curve == "p256"
    assert reparsed_public.public_subkeys[0].key.public_params.curve == "p256"


def test_legacy_curve25519_public_params_expose_curve_metadata() -> None:
    """The docs.rs legacy example should keep Ed25519 and Curve25519 metadata."""

    secret_key = (
        SecretKeyParamsBuilder()
        .created_at(FIXED_PRIMARY_CREATED_AT)
        .key_type(KeyType.ed25519_legacy())
        .can_certify(False)
        .can_sign(True)
        .primary_user_id("Me <me@example.com>")
        .preferred_symmetric_algorithms(["aes128"])
        .preferred_hash_algorithms(["sha256"])
        .preferred_compression_algorithms([])
        .subkey(
            SubkeyParamsBuilder()
            .created_at(FIXED_SUBKEY_CREATED_AT)
            .key_type(KeyType.ecdh("curve25519"))
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    for key in (secret_key, public_key):
        params = key.public_params
        assert params.kind == "eddsa-legacy"
        assert params.curve == "ed25519"
        assert params.is_supported is True
        assert params.curve_bits == 256
        assert params.secret_key_length == 32

    for binding in (secret_key.secret_subkeys[0], public_key.public_subkeys[0]):
        params = binding.key.public_params
        assert params.kind == "ecdh"
        assert params.curve == "curve25519"
        assert params.is_supported is True
        assert params.secret_key_length == 32
        assert params.kdf_hash_algorithm == "sha256"
        assert params.kdf_symmetric_algorithm == "aes128"
        assert params.kdf_type is not None

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())

    assert reparsed_secret.public_params.curve == "ed25519"
    assert reparsed_public.public_params.curve == "ed25519"
    assert reparsed_secret.secret_subkeys[0].key.public_params.curve == "curve25519"
    assert reparsed_public.public_subkeys[0].key.public_params.curve == "curve25519"


def test_dsa_public_params_expose_prime_size_for_generated_and_parsed_keys() -> None:
    secret_key = (
        SecretKeyParamsBuilder()
        .created_at(FIXED_PRIMARY_CREATED_AT)
        .key_type(KeyType.dsa(1024))
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    for key in (secret_key, public_key):
        params = key.public_params
        assert params.kind == "dsa"
        assert params.dsa_bits == 1024
        assert params.rsa_bits is None
        assert params.curve is None
        assert params.curve_bits is None
        assert params.secret_key_length is None

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())
    assert reparsed_secret.public_params.dsa_bits == 1024
    assert reparsed_public.public_params.dsa_bits == 1024


def test_rsa_public_params_expose_modulus_size_for_generated_and_parsed_keys() -> None:
    secret_key = (
        SecretKeyParamsBuilder()
        .created_at(FIXED_PRIMARY_CREATED_AT)
        .key_type(KeyType.rsa(2048))
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    for key in (secret_key, public_key):
        params = key.public_params
        assert params.kind == "rsa"
        assert params.rsa_bits == 2048
        assert params.dsa_bits is None
        assert params.curve is None
        assert params.curve_bits is None
        assert params.secret_key_length is None

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())
    assert reparsed_secret.public_params.rsa_bits == 2048
    assert reparsed_public.public_params.rsa_bits == 2048

    fixture_public_key, _ = SignedPublicKey.from_armor(
        read_fixture_text("rsa-rsa-sample-1.asc")
    )
    assert fixture_public_key.public_params.rsa_bits == 2048
    assert fixture_public_key.public_subkeys[0].key.public_params.rsa_bits == 2048


def test_legacy_curve25519_key_details_expose_algorithm_categories() -> None:
    """The docs.rs legacy Curve25519 example exposes legacy and ECDH algorithm metadata."""

    secret_key = (
        SecretKeyParamsBuilder()
        .created_at(FIXED_PRIMARY_CREATED_AT)
        .key_type(KeyType.ed25519_legacy())
        .can_certify(False)
        .can_sign(True)
        .primary_user_id("Me <me@example.com>")
        .preferred_symmetric_algorithms(["aes128"])
        .preferred_hash_algorithms(["sha256"])
        .preferred_compression_algorithms([])
        .subkey(
            SubkeyParamsBuilder()
            .created_at(FIXED_SUBKEY_CREATED_AT)
            .key_type(KeyType.ecdh("curve25519"))
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    assert secret_key.algorithm == PublicKeyAlgorithm.EdDSALegacy
    assert public_key.algorithm == PublicKeyAlgorithm.EdDSALegacy
    assert secret_key.created_at == Timestamp.from_secs(FIXED_PRIMARY_CREATED_AT)
    assert public_key.created_at == Timestamp.from_secs(FIXED_PRIMARY_CREATED_AT)

    secret_binding = secret_key.secret_subkeys[0]
    public_binding = public_key.public_subkeys[0]
    assert secret_binding.key.algorithm == PublicKeyAlgorithm.ECDH
    assert public_binding.key.algorithm == PublicKeyAlgorithm.ECDH
    assert secret_binding.key.created_at == Timestamp.from_secs(FIXED_SUBKEY_CREATED_AT)
    assert public_binding.key.created_at == Timestamp.from_secs(FIXED_SUBKEY_CREATED_AT)


@pytest.mark.parametrize("version", [4, 6])
def test_generate_ecdsa_p256_ecdh_p256_key_roundtrips(
    version: KeyVersionNumber,
) -> None:
    """Adapt upstream `key_gen_ecdsa_p256_*` coverage into Python bindings."""
    secret_key = (
        SecretKeyParamsBuilder()
        .version(version)
        .key_type(KeyType.ecdsa("p256"))
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("Me-X <me-ecdsa@mail.com>")
        .preferred_symmetric_algorithms(DEFAULT_SYMMETRIC_PREFERENCES)
        .preferred_hash_algorithms(DEFAULT_HASH_PREFERENCES)
        .preferred_compression_algorithms(DEFAULT_COMPRESSION_PREFERENCES)
        .subkey(
            SubkeyParamsBuilder()
            .version(version)
            .key_type(KeyType.ecdh("p256"))
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )

    public_key = secret_key.to_public_key()
    secret_key.verify_bindings()
    public_key.verify_bindings()
    assert public_key.user_ids == ["Me-X <me-ecdsa@mail.com>"]


def test_generate_passphrase_protected_key_requires_password_for_signing() -> None:
    """Adapt the encrypted-key generation flow from upstream builder tests."""
    protected_key = (
        build_modern_signing_key(6)
        .passphrase("hello")
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.x25519())
            .passphrase("hello")
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = protected_key.to_public_key()

    reparsed_secret, _ = SignedSecretKey.from_armor(protected_key.to_armored())

    with pytest.raises(ValueError):
        _sign_message(b"payload", reparsed_secret)

    armored = _sign_message(b"payload", reparsed_secret, password="hello")
    message, _ = Message.from_armor(armored)
    message.verify(public_key)
    assert message.as_data_vec() == b"payload"

    encrypted = _encrypt_message_to_recipient(b"secret", public_key)
    encrypted_message, _ = Message.from_armor(encrypted)
    assert (
        encrypted_message.decrypt("hello", reparsed_secret).as_data_vec() == b"secret"
    )


@pytest.mark.parametrize(
    ("builder", "match"),
    [
        (
            lambda: (
                SecretKeyParamsBuilder()
                .version(4)
                .key_type(KeyType.ed25519())
                .can_certify(True)
                .can_sign(True)
                .preferred_symmetric_algorithms(AES256_ONLY)
                .preferred_hash_algorithms(SHA512_ONLY)
                .preferred_compression_algorithms(ZLIB_ONLY)
                .subkey(
                    SubkeyParamsBuilder()
                    .version(4)
                    .key_type(KeyType.x25519())
                    .can_encrypt(EncryptionCaps.all())
                    .build()
                )
            ),
            "V4 keys must have a primary User ID",
        ),
        (
            lambda: (
                SecretKeyParamsBuilder()
                .version(6)
                .key_type(KeyType.ed25519())
                .can_certify(True)
                .can_sign(True)
                .primary_user_id("alice")
                .preferred_symmetric_algorithms(AES256_ONLY)
                .preferred_hash_algorithms(SHA512_ONLY)
                .preferred_compression_algorithms(ZLIB_ONLY)
                .subkey(
                    SubkeyParamsBuilder()
                    .version(4)
                    .key_type(KeyType.x25519())
                    .can_encrypt(EncryptionCaps.all())
                    .build()
                )
            ),
            "V6 primary key may not be combined with V4 subkey",
        ),
        (
            lambda: (
                SecretKeyParamsBuilder()
                .version(4)
                .key_type(KeyType.ed25519())
                .can_certify(True)
                .can_sign(True)
                .primary_user_id("alice")
                .preferred_symmetric_algorithms(AES256_ONLY)
                .preferred_hash_algorithms(SHA512_ONLY)
                .preferred_compression_algorithms(ZLIB_ONLY)
                .subkey(
                    SubkeyParamsBuilder()
                    .version(6)
                    .key_type(KeyType.x25519())
                    .can_encrypt(EncryptionCaps.all())
                    .build()
                )
            ),
            "primary key may not be combined with V6 subkey",
        ),
    ],
)
def test_builder_validation_errors_are_exposed_to_python(
    builder: Callable[[], SecretKeyParamsBuilder],
    match: str,
) -> None:
    """Adapt upstream builder validation failures into Python exceptions."""
    with pytest.raises(ValueError, match=match):
        builder().build()


@pytest.mark.parametrize(
    ("builder", "match"),
    [
        (
            lambda: (
                SecretKeyParamsBuilder()
                .version(6)
                .key_type(KeyType.ed25519())
                .can_certify(True)
                .can_sign(True)
                .primary_user_id("alice")
                .subkey(
                    SubkeyParamsBuilder()
                    .version(6)
                    .key_type(KeyType.x25519())
                    .can_sign(True)
                    .build()
                )
            ),
            "can not be used for signing keys",
        ),
        (
            lambda: (
                SecretKeyParamsBuilder()
                .version(6)
                .key_type(KeyType.ed25519())
                .can_certify(True)
                .can_sign(True)
                .primary_user_id("alice")
                .subkey(
                    SubkeyParamsBuilder()
                    .version(6)
                    .key_type(KeyType.ed25519())
                    .can_encrypt(EncryptionCaps.all())
                    .build()
                )
            ),
            "can not be used for encryption keys",
        ),
    ],
)
def test_key_type_validation_errors_are_exposed_to_python(
    builder: Callable[[], SecretKeyParamsBuilder],
    match: str,
) -> None:
    with pytest.raises(ValueError, match=match):
        builder().build()


def test_key_type_capability_helpers_match_upstream_semantics() -> None:
    assert KeyType.ed25519().can_sign() is True
    assert KeyType.ed25519().can_encrypt() is False
    assert KeyType.x25519().can_sign() is False
    assert KeyType.x25519().can_encrypt() is True
    assert KeyType.rsa(2048).can_sign() is True
    assert KeyType.rsa(2048).can_encrypt() is True


def test_signing_capable_subkey_generation_verifies_bindings() -> None:
    """Adapt upstream `signing_capable_subkey` coverage with Python-visible assertions."""
    secret_key = (
        SecretKeyParamsBuilder()
        .version(6)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .primary_user_id("alice")
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.ed25519())
            .can_sign(True)
            .build()
        )
        .build()
        .generate()
    )

    public_key = secret_key.to_public_key()

    assert secret_key.secret_subkey_count == 1
    assert public_key.public_subkey_count == 1
    secret_key.verify_bindings()
    public_key.verify_bindings()


def test_signing_capable_subkey_bindings_expose_embedded_primary_key_binding() -> None:
    """Adapt upstream `signing_capable_subkey` to Python-visible subkey binding metadata."""
    secret_key = (
        SecretKeyParamsBuilder()
        .version(6)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .primary_user_id("alice")
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.ed25519())
            .can_sign(True)
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    secret_binding = secret_key.secret_subkeys[0]
    public_binding = public_key.public_subkeys[0]

    assert secret_binding.key.fingerprint == public_binding.key.fingerprint
    assert secret_binding.key.legacy_key_id == public_binding.key.legacy_key_id

    secret_signature = secret_binding.signatures[0]
    public_signature = public_binding.signatures[0]
    assert secret_signature.typ() == SignatureType.SubkeyBinding
    assert public_signature.typ() == SignatureType.SubkeyBinding
    assert secret_signature.key_flags().sign is True
    assert public_signature.key_flags().sign is True

    secret_embedded = secret_signature.embedded_signature()
    public_embedded = public_signature.embedded_signature()
    assert secret_embedded is not None
    assert public_embedded is not None
    assert secret_embedded.typ() == SignatureType.KeyBinding
    assert public_embedded.typ() == SignatureType.KeyBinding

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())
    assert (
        reparsed_secret.secret_subkeys[0].signatures[0].embedded_signature() is not None
    )
    assert (
        reparsed_public.public_subkeys[0].signatures[0].embedded_signature() is not None
    )


def test_encryption_subkey_bindings_expose_key_flags_without_embedded_signature() -> (
    None
):
    """Encryption subkey bindings expose key flags without a back-signature."""
    secret_key = (
        build_modern_signing_key(6)
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.x25519())
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    secret_signature = secret_key.secret_subkeys[0].signatures[0]
    public_signature = public_key.public_subkeys[0].signatures[0]

    assert secret_signature.typ() == SignatureType.SubkeyBinding
    assert public_signature.typ() == SignatureType.SubkeyBinding
    assert secret_signature.key_flags().sign is False
    assert public_signature.key_flags().sign is False
    assert secret_signature.key_flags().encrypt_communications is True
    assert public_signature.key_flags().encrypt_communications is True
    assert secret_signature.key_flags().encrypt_storage is True
    assert public_signature.key_flags().encrypt_storage is True
    assert secret_signature.embedded_signature() is None
    assert public_signature.embedded_signature() is None


def build_certificate_metadata_key(
    version: KeyVersionNumber,
    *,
    primary_user_id: str | None,
    feature_seipd_v1: bool = True,
    feature_seipd_v2: bool = False,
) -> SignedSecretKey:
    """Adapt upstream certificate-metadata builder coverage into reusable helpers."""
    builder = (
        SecretKeyParamsBuilder()
        .version(version)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .feature_seipd_v1(feature_seipd_v1)
        .feature_seipd_v2(feature_seipd_v2)
        .preferred_symmetric_algorithms(AES256_ONLY)
        .preferred_hash_algorithms(SHA512_ONLY)
        .preferred_compression_algorithms(ZLIB_ONLY)
        .subkey(
            SubkeyParamsBuilder()
            .version(version)
            .key_type(KeyType.x25519())
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
    )
    if primary_user_id is not None:
        builder = builder.primary_user_id(primary_user_id)
    return builder.build().generate()


def assert_certificate_preferences_are_exposed_on_signature(
    info: Signature,
    *,
    has_features: bool,
    seipd_v1: bool,
    seipd_v2: bool,
) -> None:
    """Assert the self-signature metadata surfaced from upstream certificate builders."""
    assert info.preferred_symmetric_algs() == [SymmetricKeyAlgorithm.AES256]
    assert info.preferred_hash_algs() == [HashAlgorithm.Sha512]
    assert info.preferred_compression_algs() == [CompressionAlgorithm.ZLIB]
    assert info.preferred_aead_algs() == []
    assert info.preferred_key_server() is None
    assert info.notations() == []
    assert info.policy_uri() is None
    assert info.revocation_key() is None
    assert info.is_revocable() is True
    assert info.exportable_certification() is True
    assert info.key_flags().certify is True
    assert info.key_flags().sign is True
    assert info.key_flags().encrypt_communications is False
    assert info.key_flags().encrypt_storage is False
    assert info.key_flags().authenticate is False

    if has_features:
        features = info.features()
        assert features is not None
        assert features.seipd_v1 is seipd_v1
        assert features.seipd_v2 is seipd_v2
    else:
        assert info.features() is None


def test_v4_certificate_metadata_is_exposed_on_primary_user_binding_signature() -> None:
    """Adapt upstream `test_cert_metadata_gen_v4_v4` into Python-visible metadata access."""
    secret_key = build_certificate_metadata_key(4, primary_user_id="alice")
    public_key = secret_key.to_public_key()

    assert secret_key.details.direct_signatures == []
    assert public_key.details.direct_signatures == []

    secret_bindings = secret_key.details.users
    public_bindings = public_key.details.users
    assert len(secret_bindings) == 1
    assert len(public_bindings) == 1

    secret_binding = secret_bindings[0]
    public_binding = public_bindings[0]
    assert secret_binding.id.as_str() == "alice"
    assert secret_binding.is_primary is True
    assert len(secret_binding.signatures) == 1
    assert public_binding.id.as_str() == "alice"
    assert public_binding.is_primary is True
    assert len(public_binding.signatures) == 1

    secret_info = secret_binding.signatures[0]
    public_info = public_binding.signatures[0]
    assert secret_info.typ() == SignatureType.CertPositive
    assert public_info.typ() == SignatureType.CertPositive
    assert_certificate_preferences_are_exposed_on_signature(
        secret_info,
        has_features=True,
        seipd_v1=True,
        seipd_v2=False,
    )
    assert_certificate_preferences_are_exposed_on_signature(
        public_info,
        has_features=True,
        seipd_v1=True,
        seipd_v2=False,
    )


def test_v6_certificate_metadata_moves_to_direct_key_signature() -> None:
    """Adapt upstream `test_cert_metadata_gen_v6_v6` into Python-visible metadata access."""
    secret_key = build_certificate_metadata_key(
        6,
        primary_user_id="alice",
        feature_seipd_v2=True,
    )
    public_key = secret_key.to_public_key()

    secret_direct_signatures = secret_key.details.direct_signatures
    public_direct_signatures = public_key.details.direct_signatures
    assert len(secret_direct_signatures) == 1
    assert len(public_direct_signatures) == 1

    secret_direct = secret_direct_signatures[0]
    public_direct = public_direct_signatures[0]
    assert secret_direct.typ() == SignatureType.Key
    assert public_direct.typ() == SignatureType.Key
    secret_direct.verify_key(secret_key.to_public_key().primary_key)
    public_direct.verify_key(public_key.primary_key)
    unrelated_key = build_modern_signing_key(6).generate().to_public_key()
    with pytest.raises(ValueError):
        public_direct.verify_key(unrelated_key.primary_key)
    assert_certificate_preferences_are_exposed_on_signature(
        secret_direct,
        has_features=True,
        seipd_v1=True,
        seipd_v2=True,
    )
    assert_certificate_preferences_are_exposed_on_signature(
        public_direct,
        has_features=True,
        seipd_v1=True,
        seipd_v2=True,
    )

    secret_binding = secret_key.details.users[0]
    public_binding = public_key.details.users[0]
    secret_binding_info = secret_binding.signatures[0]
    public_binding_info = public_binding.signatures[0]
    assert secret_binding.id.as_str() == "alice"
    assert secret_binding.is_primary is True
    assert public_binding.id.as_str() == "alice"
    assert public_binding.is_primary is True
    assert secret_binding_info.preferred_symmetric_algs() == []
    assert secret_binding_info.preferred_hash_algs() == []
    assert secret_binding_info.preferred_compression_algs() == []
    assert secret_binding_info.preferred_aead_algs() == []
    assert public_binding_info.preferred_symmetric_algs() == []
    assert public_binding_info.preferred_hash_algs() == []
    assert public_binding_info.preferred_compression_algs() == []
    assert public_binding_info.preferred_aead_algs() == []
    assert secret_binding_info.key_flags().certify is False
    assert secret_binding_info.key_flags().sign is False
    assert public_binding_info.key_flags().certify is False
    assert public_binding_info.key_flags().sign is False
    assert secret_binding_info.features() is None
    assert public_binding_info.features() is None


def test_exposed_signature_verifies_subkey_binding_individually() -> None:
    """Expose rPGP's packet-level subkey-binding verification in Python."""
    public_key = (
        build_modern_signing_key(6)
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.x25519())
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .generate()
        .to_public_key()
    )
    signed_subkey = public_key.public_subkeys[0]
    signature = signed_subkey.signatures[0]

    signature.verify_subkey_binding(public_key.primary_key, signed_subkey.key)

    unrelated_key = build_modern_signing_key(6).generate().to_public_key()
    with pytest.raises(ValueError):
        signature.verify_subkey_binding(unrelated_key.primary_key, signed_subkey.key)


def test_v6_id_less_certificate_still_exposes_direct_key_signature_metadata() -> None:
    """Adapt upstream `test_cert_metadata_gen_v6_v6_id_less` into Python-visible metadata access."""
    secret_key = build_certificate_metadata_key(
        6,
        primary_user_id=None,
        feature_seipd_v1=False,
        feature_seipd_v2=True,
    )
    public_key = secret_key.to_public_key()

    assert secret_key.details.users == []
    assert public_key.details.users == []

    secret_direct = secret_key.details.direct_signatures
    public_direct = public_key.details.direct_signatures
    assert len(secret_direct) == 1
    assert len(public_direct) == 1
    assert_certificate_preferences_are_exposed_on_signature(
        secret_direct[0],
        has_features=True,
        seipd_v1=False,
        seipd_v2=True,
    )
    assert_certificate_preferences_are_exposed_on_signature(
        public_direct[0],
        has_features=True,
        seipd_v1=False,
        seipd_v2=True,
    )


def test_user_attribute_image_packets_roundtrip_from_builder() -> None:
    """Adapt upstream `UserAttribute::new_image` behavior into builder coverage."""
    portrait = UserAttribute.image_jpeg(JPEG_USER_ATTRIBUTE_DATA)

    secret_key = build_modern_signing_key(4).user_attribute(portrait).build().generate()
    public_key = secret_key.to_public_key()

    secret_attributes = secret_key.details.user_attributes
    public_attributes = public_key.details.user_attributes
    assert len(secret_attributes) == 1
    assert len(public_attributes) == 1

    secret_attribute = secret_attributes[0]
    public_attribute = public_attributes[0]
    assert secret_attribute.attr.kind == "image"
    assert public_attribute.attr.kind == "image"
    assert secret_attribute.attr.image_header_version == 1
    assert public_attribute.attr.image_header_version == 1
    assert secret_attribute.attr.image_format == "jpeg"
    assert public_attribute.attr.image_format == "jpeg"
    assert secret_attribute.attr.data == JPEG_USER_ATTRIBUTE_DATA
    assert public_attribute.attr.data == JPEG_USER_ATTRIBUTE_DATA
    assert len(secret_attribute.signatures) == 1
    assert len(public_attribute.signatures) == 1
    assert secret_attribute.signatures[0].typ() == SignatureType.CertPositive
    assert public_attribute.signatures[0].typ() == SignatureType.CertPositive

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())
    assert (
        reparsed_secret.details.user_attributes[0].attr.data == JPEG_USER_ATTRIBUTE_DATA
    )
    assert (
        reparsed_public.details.user_attributes[0].attr.data == JPEG_USER_ATTRIBUTE_DATA
    )


@pytest.mark.parametrize("version", [4, 6])
def test_user_attribute_sequence_builder_preserves_order(
    version: KeyVersionNumber,
) -> None:
    """Adapt upstream builder list semantics for user-attribute sequences."""
    first = UserAttribute.image_jpeg(bytes.fromhex("ffd8ffdb00"))
    second = UserAttribute.image_jpeg(bytes.fromhex("ffd8ffee010203"))

    secret_key = (
        build_modern_signing_key(version)
        .user_attributes([first, second])
        .build()
        .generate()
    )

    attributes = secret_key.details.user_attributes
    assert [binding.attr.data for binding in attributes] == [
        bytes.fromhex("ffd8ffdb00"),
        bytes.fromhex("ffd8ffee010203"),
    ]
    for binding in attributes:
        assert binding.attr.kind == "image"
        assert binding.attr.image_format == "jpeg"
        assert binding.attr.image_header_version == 1
        assert len(binding.signatures) == 1
        assert binding.signatures[0].typ() == SignatureType.CertPositive


def test_s2k_params_reject_argon2_with_cfb_usage() -> None:
    """RFC 9580 forbids Argon2 S2K outside AEAD usage modes."""
    with pytest.raises(
        ValueError,
        match="Argon2 String-to-Key may only be used with AEAD S2K parameters",
    ):
        S2kParams.cfb("aes256", StringToKey.argon2(3, 4, 16))


def test_generate_passphrase_protected_key_supports_explicit_v4_cfb_s2k() -> None:
    """Adapt upstream secret-key S2K coverage to the builder API for V4 keys."""
    primary_s2k = S2kParams.cfb(
        "aes256",
        StringToKey.iterated(
            "sha512",
            96,
            salt=bytes.fromhex("0011223344556677"),
        ),
        iv=bytes.fromhex("00112233445566778899aabbccddeeff"),
    )
    subkey_s2k = S2kParams.cfb(
        "aes192",
        StringToKey.iterated(
            "sha256",
            224,
            salt=bytes.fromhex("8899aabbccddeeff"),
        ),
        iv=bytes.fromhex("ffeeddccbbaa99887766554433221100"),
    )

    protected_key = (
        build_modern_signing_key(4)
        .passphrase("hello")
        .s2k(primary_s2k)
        .subkey(
            SubkeyParamsBuilder()
            .version(4)
            .key_type(KeyType.x25519())
            .passphrase("hello")
            .s2k(subkey_s2k)
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = protected_key.to_public_key()

    reparsed_secret, _ = SignedSecretKey.from_armor(protected_key.to_armored())

    primary_protection = reparsed_secret.primary_secret_s2k()
    assert primary_protection is not None
    assert primary_protection.usage == "cfb"
    assert primary_protection.sym_alg == SymmetricKeyAlgorithm.AES256
    assert primary_protection.aead_mode is None
    assert primary_protection.iv == bytes.fromhex("00112233445566778899aabbccddeeff")
    assert primary_protection.nonce is None
    primary_string_to_key = primary_protection.s2k
    assert primary_string_to_key is not None
    assert primary_string_to_key.kind == "iterated-salted"
    assert primary_string_to_key.hash_alg == HashAlgorithm.Sha512
    assert primary_string_to_key.salt == bytes.fromhex("0011223344556677")
    assert primary_string_to_key.count == 96
    assert primary_string_to_key.passes is None
    assert primary_string_to_key.parallelism is None
    assert primary_string_to_key.memory_exponent is None

    subkey_protections = reparsed_secret.secret_subkey_s2ks()
    assert len(subkey_protections) == 1
    subkey_protection = subkey_protections[0]
    assert subkey_protection is not None
    assert subkey_protection.usage == "cfb"
    assert subkey_protection.sym_alg == SymmetricKeyAlgorithm.AES192
    assert subkey_protection.aead_mode is None
    assert subkey_protection.iv == bytes.fromhex("ffeeddccbbaa99887766554433221100")
    assert subkey_protection.nonce is None
    subkey_string_to_key = subkey_protection.s2k
    assert subkey_string_to_key is not None
    assert subkey_string_to_key.kind == "iterated-salted"
    assert subkey_string_to_key.hash_alg == HashAlgorithm.Sha256
    assert subkey_string_to_key.salt == bytes.fromhex("8899aabbccddeeff")
    assert subkey_string_to_key.count == 224
    assert subkey_string_to_key.passes is None
    assert subkey_string_to_key.parallelism is None
    assert subkey_string_to_key.memory_exponent is None

    armored = _sign_message(b"payload", reparsed_secret, password="hello")
    message, _ = Message.from_armor(armored)
    message.verify(public_key)
    assert message.as_data_vec() == b"payload"

    encrypted = _encrypt_message_to_recipient(b"secret", public_key)
    encrypted_message, _ = Message.from_armor(encrypted)
    assert (
        encrypted_message.decrypt("hello", reparsed_secret).as_data_vec() == b"secret"
    )


def test_generate_passphrase_protected_key_supports_explicit_v6_aead_s2k() -> None:
    """Adapt upstream Argon2-based S2K docs to explicit V6 builder control."""
    primary_s2k = S2kParams.aead(
        "aes256",
        "ocb",
        StringToKey.argon2(
            passes=3,
            parallelism=4,
            memory_exponent=16,
            salt=bytes.fromhex("00112233445566778899aabbccddeeff"),
        ),
        nonce=bytes.fromhex("00112233445566778899aabbccddee"),
    )
    subkey_s2k = S2kParams.aead(
        "aes128",
        "gcm",
        StringToKey.argon2(
            passes=1,
            parallelism=2,
            memory_exponent=18,
            salt=bytes.fromhex("ffeeddccbbaa99887766554433221100"),
        ),
        nonce=bytes.fromhex("00112233445566778899aabb"),
    )

    protected_key = (
        build_modern_signing_key(6)
        .passphrase("hello")
        .s2k(primary_s2k)
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.x25519())
            .passphrase("hello")
            .s2k(subkey_s2k)
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = protected_key.to_public_key()

    reparsed_secret, _ = SignedSecretKey.from_armor(protected_key.to_armored())

    primary_protection = reparsed_secret.primary_secret_s2k()
    assert primary_protection is not None
    assert primary_protection.usage == "aead"
    assert primary_protection.sym_alg == SymmetricKeyAlgorithm.AES256
    assert primary_protection.aead_mode == AeadAlgorithm.Ocb
    assert primary_protection.iv is None
    assert primary_protection.nonce == bytes.fromhex("00112233445566778899aabbccddee")
    primary_string_to_key = primary_protection.s2k
    assert primary_string_to_key is not None
    assert primary_string_to_key.kind == "argon2"
    assert primary_string_to_key.hash_alg is None
    assert primary_string_to_key.salt == bytes.fromhex(
        "00112233445566778899aabbccddeeff"
    )
    assert primary_string_to_key.count is None
    assert primary_string_to_key.passes == 3
    assert primary_string_to_key.parallelism == 4
    assert primary_string_to_key.memory_exponent == 16

    subkey_protections = reparsed_secret.secret_subkey_s2ks()
    assert len(subkey_protections) == 1
    subkey_protection = subkey_protections[0]
    assert subkey_protection is not None
    assert subkey_protection.usage == "aead"
    assert subkey_protection.sym_alg == SymmetricKeyAlgorithm.AES128
    assert subkey_protection.aead_mode == AeadAlgorithm.Gcm
    assert subkey_protection.iv is None
    assert subkey_protection.nonce == bytes.fromhex("00112233445566778899aabb")
    subkey_string_to_key = subkey_protection.s2k
    assert subkey_string_to_key is not None
    assert subkey_string_to_key.kind == "argon2"
    assert subkey_string_to_key.hash_alg is None
    assert subkey_string_to_key.salt == bytes.fromhex(
        "ffeeddccbbaa99887766554433221100"
    )
    assert subkey_string_to_key.count is None
    assert subkey_string_to_key.passes == 1
    assert subkey_string_to_key.parallelism == 2
    assert subkey_string_to_key.memory_exponent == 18

    armored = _sign_message(b"payload", reparsed_secret, password="hello")
    message, _ = Message.from_armor(armored)
    message.verify(public_key)
    assert message.as_data_vec() == b"payload"

    encrypted = _encrypt_message_to_recipient(b"secret", public_key)
    encrypted_message, _ = Message.from_armor(encrypted)
    assert (
        encrypted_message.decrypt("hello", reparsed_secret).as_data_vec() == b"secret"
    )


def test_packet_version_builder_controls_primary_and_subkey_packet_framing() -> None:
    """Adapt the upstream packet-header version builder knobs into Python-visible bytes."""
    secret_key = (
        build_modern_signing_key(4)
        .packet_version(PacketHeaderVersion.old())
        .subkey(
            SubkeyParamsBuilder()
            .version(4)
            .key_type(KeyType.x25519())
            .packet_version(PacketHeaderVersion.new())
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )

    secret_headers = parse_packet_headers(secret_key.to_bytes())
    public_headers = parse_packet_headers(secret_key.to_public_key().to_bytes())

    assert [(header.tag, header.version) for header in secret_headers] == [
        (SECRET_KEY_TAG, "old"),
        (13, "new"),
        (2, "new"),
        (SECRET_SUBKEY_TAG, "new"),
        (2, "new"),
    ]
    assert [(header.tag, header.version) for header in public_headers] == [
        (PUBLIC_KEY_TAG, "old"),
        (13, "new"),
        (2, "new"),
        (PUBLIC_SUBKEY_TAG, "new"),
        (2, "new"),
    ]


@pytest.mark.parametrize(
    ("expected_version", "packet_version"),
    [("old", PacketHeaderVersion.old()), ("new", PacketHeaderVersion.new())],
)
def test_packet_version_roundtrips_through_secret_and_public_serialization(
    expected_version: Literal["old", "new"],
    packet_version: PacketHeaderVersion,
) -> None:
    """Packet framing should survive serialization and reparsing for generated certificates."""
    secret_key = (
        build_modern_signing_key(4)
        .packet_version(packet_version)
        .subkey(
            SubkeyParamsBuilder()
            .version(4)
            .key_type(KeyType.x25519())
            .packet_version(packet_version)
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )

    reparsed_secret = SignedSecretKey.from_bytes(secret_key.to_bytes())
    reparsed_public = SignedPublicKey.from_bytes(secret_key.to_public_key().to_bytes())

    assert [
        header.version
        for header in parse_packet_headers(reparsed_secret.to_bytes())
        if header.tag in {SECRET_KEY_TAG, SECRET_SUBKEY_TAG}
    ] == [
        expected_version,
        expected_version,
    ]
    assert [
        header.version
        for header in parse_packet_headers(reparsed_public.to_bytes())
        if header.tag in {PUBLIC_KEY_TAG, PUBLIC_SUBKEY_TAG}
    ] == [
        expected_version,
        expected_version,
    ]


def test_packet_header_version_instances_compare_by_value() -> None:
    """PacketHeaderVersion values should support typed inspection and equality checks."""

    assert PacketHeaderVersion.old().name == "old"
    assert PacketHeaderVersion.new().name == "new"
    assert PacketHeaderVersion.old() == PacketHeaderVersion.old()
    assert PacketHeaderVersion.new() == PacketHeaderVersion.new()
    assert PacketHeaderVersion.old() != PacketHeaderVersion.new()


@pytest.mark.parametrize(
    (
        "expected_primary_version",
        "expected_subkey_version",
        "primary_packet_version",
        "subkey_packet_version",
    ),
    [
        ("old", "new", PacketHeaderVersion.old(), PacketHeaderVersion.new()),
        ("new", "old", PacketHeaderVersion.new(), PacketHeaderVersion.old()),
    ],
)
def test_packet_version_is_exposed_on_keys_and_subkey_bindings(
    expected_primary_version: Literal["old", "new"],
    expected_subkey_version: Literal["old", "new"],
    primary_packet_version: PacketHeaderVersion,
    subkey_packet_version: PacketHeaderVersion,
) -> None:
    """Packet framing should be inspectable directly on generated keys and subkeys."""

    secret_key = (
        build_modern_signing_key(6)
        .packet_version(primary_packet_version)
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.x25519())
            .packet_version(subkey_packet_version)
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    assert secret_key.packet_version == primary_packet_version
    assert public_key.packet_version == primary_packet_version
    assert secret_key.packet_version.name == expected_primary_version
    assert public_key.packet_version.name == expected_primary_version
    assert secret_key.secret_subkeys[0].key.packet_version == subkey_packet_version
    assert public_key.public_subkeys[0].key.packet_version == subkey_packet_version
    assert (
        secret_key.secret_subkeys[0].key.packet_version.name == expected_subkey_version
    )
    assert (
        public_key.public_subkeys[0].key.packet_version.name == expected_subkey_version
    )

    reparsed_secret = SignedSecretKey.from_bytes(secret_key.to_bytes())
    reparsed_public = SignedPublicKey.from_bytes(public_key.to_bytes())
    assert reparsed_secret.packet_version == primary_packet_version
    assert reparsed_public.packet_version == primary_packet_version
    assert reparsed_secret.secret_subkeys[0].key.packet_version == subkey_packet_version
    assert reparsed_public.public_subkeys[0].key.packet_version == subkey_packet_version

    assert [
        header.version
        for header in parse_packet_headers(secret_key.to_bytes())
        if header.tag in {SECRET_KEY_TAG, SECRET_SUBKEY_TAG}
    ] == [
        expected_primary_version,
        expected_subkey_version,
    ]
    assert [
        header.version
        for header in parse_packet_headers(public_key.to_bytes())
        if header.tag in {PUBLIC_KEY_TAG, PUBLIC_SUBKEY_TAG}
    ] == [
        expected_primary_version,
        expected_subkey_version,
    ]


class PqcKeyCase(NamedTuple):
    key_type: Callable[[], KeyType]
    algorithm: str
    params_type: type[PublicParams]
    key_parts: dict[str, int]
    hash_algorithm: HashAlgorithm = HashAlgorithm.Sha3_256


PQC_SIGNING_CASES: Final[list[PqcKeyCase]] = [
    PqcKeyCase(
        KeyType.ml_dsa65_ed25519,
        "ml-dsa-65-ed25519",
        MlDsa65Ed25519PublicParams,
        {"ed25519": 32, "ml_dsa": 1952},
    ),
    PqcKeyCase(
        KeyType.ml_dsa87_ed448,
        "ml-dsa-87-ed448",
        MlDsa87Ed448PublicParams,
        {"ed448": 57, "ml_dsa": 2592},
        HashAlgorithm.Sha3_512,
    ),
    PqcKeyCase(
        KeyType.slh_dsa_shake128s,
        "slh-dsa-shake-128s",
        SlhDsaShake128sPublicParams,
        {"key": 32},
    ),
    PqcKeyCase(
        KeyType.slh_dsa_shake128f,
        "slh-dsa-shake-128f",
        SlhDsaShake128fPublicParams,
        {"key": 32},
    ),
    PqcKeyCase(
        KeyType.slh_dsa_shake256s,
        "slh-dsa-shake-256s",
        SlhDsaShake256sPublicParams,
        {"key": 64},
        HashAlgorithm.Sha3_512,
    ),
]
PQC_ENCRYPTION_CASES: Final[list[PqcKeyCase]] = [
    PqcKeyCase(
        KeyType.ml_kem768_x25519,
        "ml-kem-768-x25519",
        MlKem768X25519PublicParams,
        {"x25519_key": 32, "ml_kem_key": 1184},
    ),
    PqcKeyCase(
        KeyType.ml_kem1024_x448,
        "ml-kem-1024-x448",
        MlKem1024X448PublicParams,
        {"x448_key": 56, "ml_kem_key": 1568},
    ),
]


def assert_pqc_public_params(params: PublicParams, case: PqcKeyCase) -> None:
    assert type(params) is case.params_type
    assert params.kind == case.algorithm
    assert params.curve is None
    parts = [getattr(params, name) for name in case.key_parts]
    assert [len(part) for part in parts] == list(case.key_parts.values())
    assert b"".join(parts) == params.to_bytes()


@pytest.mark.parametrize("case", PQC_SIGNING_CASES, ids=lambda case: case.algorithm)
def test_generate_pqc_signing_key_roundtrips(case: PqcKeyCase) -> None:
    """RFC 9980 signing algorithms generate v6 keys that sign and verify."""
    key_type = case.key_type()
    assert key_type.can_sign() is True
    assert key_type.can_encrypt() is False

    secret_key = (
        SecretKeyParamsBuilder()
        .version(6)
        .key_type(key_type)
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("Me-PQC <me-pqc@mail.com>")
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    secret_key.verify_bindings()
    public_key.verify_bindings()
    assert secret_key.algorithm.value == case.algorithm
    assert public_key.algorithm.value == case.algorithm
    assert_pqc_public_params(public_key.public_params, case)

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())
    reparsed_public.verify_bindings()
    assert reparsed_secret.fingerprint == secret_key.fingerprint
    assert reparsed_public.fingerprint == public_key.fingerprint
    assert_pqc_public_params(reparsed_public.public_params, case)

    signed = _sign_message(
        b"post-quantum payload",
        reparsed_secret,
        hash_algorithm=case.hash_algorithm,
    )
    signed_message, _ = Message.from_armor(signed)
    signature = signed_message.verify(reparsed_public)
    assert signature.hash_alg() == case.hash_algorithm
    assert signed_message.as_data_vec() == b"post-quantum payload"


@pytest.mark.parametrize("case", PQC_ENCRYPTION_CASES, ids=lambda case: case.algorithm)
def test_generate_pqc_encryption_subkey_roundtrips(case: PqcKeyCase) -> None:
    """RFC 9980 ML-KEM subkeys generate on v6 keys and decrypt what they encrypt."""
    key_type = case.key_type()
    assert key_type.can_sign() is False
    assert key_type.can_encrypt() is True

    secret_key = (
        build_modern_signing_key(6)
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(key_type)
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    public_key = secret_key.to_public_key()

    secret_key.verify_bindings()
    public_key.verify_bindings()
    subkey = public_key.public_subkeys[0].key
    assert subkey.algorithm.value == case.algorithm
    assert_pqc_public_params(subkey.public_params, case)

    reparsed_secret, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_public, _ = SignedPublicKey.from_armor(public_key.to_armored())
    reparsed_public.verify_bindings()
    assert_pqc_public_params(reparsed_public.public_subkeys[0].key.public_params, case)

    encrypted = _encrypt_message_to_recipient(
        b"post-quantum secret", reparsed_public.public_subkeys[0]
    )
    encrypted_message, _ = Message.from_armor(encrypted)
    pkesk = encrypted_message.public_key_encrypted_session_key_packets()[0]
    assert pkesk.algorithm.value == case.algorithm
    decrypted = encrypted_message.decrypt(None, reparsed_secret)
    assert decrypted.as_data_vec() == b"post-quantum secret"


@pytest.mark.parametrize(
    ("name", "algorithm_id", "value", "can_sign"),
    [
        ("MlDsa65Ed25519", 30, "ml-dsa-65-ed25519", True),
        ("MlDsa87Ed448", 31, "ml-dsa-87-ed448", True),
        ("SlhDsaShake128s", 32, "slh-dsa-shake-128s", True),
        ("SlhDsaShake128f", 33, "slh-dsa-shake-128f", True),
        ("SlhDsaShake256s", 34, "slh-dsa-shake-256s", True),
        ("MlKem768X25519", 35, "ml-kem-768-x25519", False),
        ("MlKem1024X448", 36, "ml-kem-1024-x448", False),
    ],
)
def test_pqc_public_key_algorithms_match_rfc_9980_registry(
    name: str,
    algorithm_id: int,
    value: str,
    can_sign: bool,
) -> None:
    algorithm = getattr(PublicKeyAlgorithm, name)

    assert algorithm == PublicKeyAlgorithm(algorithm_id)
    assert algorithm.id == algorithm_id
    assert algorithm.value == value
    assert algorithm.is_pqc() is True
    assert algorithm.can_sign() is can_sign
    assert algorithm.can_encrypt() is not can_sign
    assert PublicKeyAlgorithm.Ed25519.is_pqc() is False


def test_pqc_signatures_require_a_256_bit_digest() -> None:
    secret_key = (
        SecretKeyParamsBuilder()
        .version(6)
        .key_type(KeyType.ml_dsa65_ed25519())
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("Me-PQC <me-pqc@mail.com>")
        .build()
        .generate()
    )

    with pytest.raises(ValueError, match="digest size >= 256 bits"):
        _sign_message(b"payload", secret_key, hash_algorithm="sha224")


def test_pqc_key_types_follow_rfc_9980_key_version_rules() -> None:
    """Only ML-KEM-768+X25519 may appear on a v4 key."""
    with pytest.raises(
        ValueError, match=r"ML-DSA-65\+Ed25519 is illegal for key version 4"
    ):
        (
            SecretKeyParamsBuilder()
            .version(4)
            .key_type(KeyType.ml_dsa65_ed25519())
            .can_certify(True)
            .can_sign(True)
            .primary_user_id("Me-PQC <me-pqc@mail.com>")
            .build()
            .generate()
        )

    def v4_key_with_subkey(key_type: KeyType) -> SignedSecretKey:
        return (
            build_modern_signing_key(4)
            .subkey(
                SubkeyParamsBuilder()
                .version(4)
                .key_type(key_type)
                .can_encrypt(EncryptionCaps.all())
                .build()
            )
            .build()
            .generate()
        )

    with pytest.raises(
        ValueError, match=r"ML-KEM-1024\+X448 is illegal for key version 4"
    ):
        v4_key_with_subkey(KeyType.ml_kem1024_x448())

    secret_key = v4_key_with_subkey(KeyType.ml_kem768_x25519())
    secret_key.verify_bindings()
    encrypted = (
        MessageBuilder.from_bytes("", b"hello world")
        .seipd_v1("aes256")
        .encrypt_to_key(secret_key.to_public_key().public_subkeys[0])
        .to_armored_string()
    )
    encrypted_message, _ = Message.from_armor(encrypted)
    assert encrypted_message.decrypt(None, secret_key).as_data_vec() == b"hello world"


def test_getter_values_round_trip_into_builder_inputs() -> None:
    """Whatever a getter returns can be passed back to the matching input."""
    first = (
        SecretKeyParamsBuilder()
        .version(4)
        .created_at(FIXED_PRIMARY_CREATED_AT)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .preferred_symmetric_algorithms(AES256_ONLY)
        .preferred_hash_algorithms(SHA512_ONLY)
        .preferred_compression_algorithms(ZLIB_ONLY)
        .preferred_aead_algorithms([("aes256", "ocb")])
        .generate()
    )
    first_info = first.details.users[0].signatures[0]

    second = (
        SecretKeyParamsBuilder()
        .version(first.version)
        .created_at(first.created_at)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .preferred_symmetric_algorithms(first_info.preferred_symmetric_algs())
        .preferred_hash_algorithms(first_info.preferred_hash_algs())
        .preferred_compression_algorithms(first_info.preferred_compression_algs())
        .preferred_aead_algorithms(first_info.preferred_aead_algs())
        .generate()
    )
    second_info = second.details.users[0].signatures[0]

    assert second.version == first.version == KeyVersion.V4
    assert second.created_at == first.created_at
    assert second_info.preferred_symmetric_algs() == [SymmetricKeyAlgorithm.AES256]
    assert second_info.preferred_hash_algs() == [HashAlgorithm.Sha512]
    assert second_info.preferred_compression_algs() == [CompressionAlgorithm.ZLIB]
    assert second_info.preferred_aead_algs() == [
        (SymmetricKeyAlgorithm.AES256, AeadAlgorithm.Ocb)
    ]
    signed = _sign_message(b"payload", second, hash_algorithm=first_info.hash_alg())
    assert (
        Message.from_armor(signed)[0].verify(second.to_public_key()).hash_alg()
        == first_info.hash_alg()
    )

    protection = S2kParams.aead("aes256", "ocb", StringToKey.iterated("sha256", 96))
    assert protection.sym_alg == SymmetricKeyAlgorithm.AES256
    assert protection.aead_mode == AeadAlgorithm.Ocb
    assert protection.s2k is not None
    assert protection.s2k.hash_alg == HashAlgorithm.Sha256
    assert protection.sym_alg is not None and protection.aead_mode is not None
    rebuilt = S2kParams.aead(
        protection.sym_alg, protection.aead_mode, protection.s2k, protection.nonce
    )
    assert rebuilt.sym_alg == protection.sym_alg
    assert rebuilt.aead_mode == protection.aead_mode
    assert rebuilt.nonce == protection.nonce
    assert S2kParams.cfb(sym_alg="aes128", s2k=protection.s2k).sym_alg == (
        SymmetricKeyAlgorithm.AES128
    )
    assert StringToKey.iterated(hash_alg=HashAlgorithm.Sha512, count=96).hash_alg == (
        HashAlgorithm.Sha512
    )


def test_packet_version_accepts_names_and_objects() -> None:
    by_name = (
        SecretKeyParamsBuilder()
        .version(4)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .packet_version("old")
        .subkey(
            SubkeyParamsBuilder()
            .version(4)
            .key_type(KeyType.x25519())
            .can_encrypt(EncryptionCaps.all())
            .packet_version("old")
            .build()
        )
        .generate()
    )
    assert by_name.packet_version == PacketHeaderVersion.old()
    assert by_name.secret_subkeys[0].key.packet_version == PacketHeaderVersion.old()

    by_object = (
        SecretKeyParamsBuilder()
        .version(4)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("alice")
        .packet_version(by_name.packet_version)
        .generate()
    )
    assert by_object.packet_version == by_name.packet_version

    unknown: Any = "ancient"
    with pytest.raises(ValueError, match="packet_version must be 'old' or 'new'"):
        SecretKeyParamsBuilder().packet_version(unknown)
    with pytest.raises(ValueError, match="packet_version must be 'old' or 'new'"):
        SubkeyParamsBuilder().packet_version(unknown)


@pytest.mark.parametrize("version", [3, 5, KeyVersion.V3, KeyVersion.V5])
def test_builders_reject_unsupported_key_versions(version: Any) -> None:
    with pytest.raises(ValueError, match="unsupported key version"):
        SecretKeyParamsBuilder().version(version)
    with pytest.raises(ValueError, match="unsupported key version"):
        SubkeyParamsBuilder().version(version)


def _generate_ecc_key(curve: Any, version: KeyVersionNumber) -> SignedSecretKey:
    return (
        SecretKeyParamsBuilder()
        .version(version)
        .key_type(KeyType.ecdsa(curve))
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("ecc")
        .subkey(
            SubkeyParamsBuilder()
            .version(version)
            .key_type(KeyType.ecdh(curve))
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize(
    ("curve", "hash_algorithm", "field_size"),
    [
        (ECCCurve.BrainpoolP256r1, HashAlgorithm.Sha256, 32),
        (ECCCurve.BrainpoolP384r1, HashAlgorithm.Sha384, 48),
    ],
)
def test_brainpool_keys_generate_sign_and_encrypt(
    curve: ECCCurve,
    hash_algorithm: HashAlgorithm,
    field_size: int,
    version: KeyVersionNumber,
) -> None:
    secret_key = _generate_ecc_key(curve, version)
    public_key = secret_key.to_public_key()
    secret_key.verify_bindings()
    public_key.verify_bindings()

    signing_params = public_key.public_params
    assert isinstance(signing_params, EcdsaPublicParams)
    assert signing_params.curve == curve.value
    assert signing_params.is_supported is True
    assert signing_params.field_size() == field_size
    assert signing_params.opaque is None
    assert signing_params.key is not None
    assert len(signing_params.key) == 1 + 2 * field_size

    encryption_params = public_key.public_subkeys[0].key.public_params
    assert isinstance(encryption_params, EcdhPublicParams)
    assert encryption_params.is_supported is True
    assert encryption_params.curve_params.curve() == curve
    assert encryption_params.curve_params.opaque is None
    assert encryption_params.p is not None
    assert len(encryption_params.p) == 1 + 2 * field_size
    assert encryption_params.ecdh_kdf_type == EcdhKdfType.Native

    signed = _sign_message(b"payload", secret_key, hash_algorithm=hash_algorithm)
    message, _ = Message.from_armor(signed)
    message.verify(public_key)

    for builder in (
        MessageBuilder.from_bytes("", b"secret").seipd_v1("aes256"),
        MessageBuilder.from_bytes("", b"secret").seipd_v2("aes256", "ocb"),
    ):
        encrypted = builder.encrypt_to_key(public_key.public_subkeys[0]).to_vec()
        decrypted = Message.from_bytes(encrypted).decrypt("", secret_key)
        assert decrypted.as_data_vec() == b"secret"

    reparsed, _ = SignedSecretKey.from_armor(secret_key.to_armored())
    reparsed_params = reparsed.to_public_key().public_subkeys[0].key.public_params
    assert isinstance(reparsed_params, EcdhPublicParams)
    assert reparsed_params.curve_params == encryption_params.curve_params


def test_brainpool_p512_is_not_supported_for_key_generation() -> None:
    with pytest.raises(Error, match="brainpoolP512r1 is not supported"):
        _generate_ecc_key("brainpoolp512r1", 4)


@pytest.mark.parametrize(
    ("curve", "field_size"),
    [("p256", 32), ("p384", 48), ("p521", 66)],
)
def test_ecdsa_public_params_report_the_field_size(curve: str, field_size: int) -> None:
    public_params = _generate_ecc_key(curve, 4).to_public_key().public_params

    assert isinstance(public_params, EcdsaPublicParams)
    assert public_params.field_size() == field_size
    assert public_params.field_size() == public_params.secret_key_length


def test_ecdh_public_params_expose_curve_params_and_kdf_type() -> None:
    secret_key = (
        build_modern_signing_key(4)
        .subkey(
            SubkeyParamsBuilder()
            .version(4)
            .key_type(KeyType.ecdh("curve25519"))
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
    )
    params = secret_key.to_public_key().public_subkeys[0].key.public_params
    assert isinstance(params, EcdhPublicParams)

    curve_params = params.curve_params
    assert isinstance(curve_params, EcdhPublicParamsCurve)
    assert curve_params.curve() == ECCCurve.Curve25519Legacy
    assert curve_params.p == params.p
    assert curve_params.p is not None
    assert len(curve_params.p) == 32
    assert curve_params.opaque is None
    assert params.opaque is None
    assert curve_params.write_len() > len(curve_params.p)
    assert curve_params == params.curve_params
    assert len({curve_params, params.curve_params}) == 1
    assert repr(curve_params) == "EcdhPublicParamsCurve(curve='curve25519')"

    other = _generate_ecc_key("p256", 4).to_public_key().public_subkeys[0]
    other_params = other.key.public_params
    assert isinstance(other_params, EcdhPublicParams)
    assert other_params.curve_params != curve_params

    kdf_type = params.ecdh_kdf_type
    assert kdf_type == EcdhKdfType.Native
    assert kdf_type.value == str(kdf_type) == "native"
    assert int(kdf_type) == kdf_type.id == 1
    assert repr(kdf_type) == "EcdhKdfType('native')"
    assert len({kdf_type, EcdhKdfType.Native}) == 1
    assert kdf_type != "native"
    with pytest.raises(TypeError):
        operator.lt(cast(Any, kdf_type), cast(Any, EcdhKdfType.Native))
    assert params.kdf_type == other_params.kdf_type == "native"


def _public_key_packets(version: KeyVersionNumber) -> tuple[list[Packet], list[Packet]]:
    public_key = (
        build_modern_signing_key(version)
        .subkey(
            SubkeyParamsBuilder()
            .version(version)
            .key_type(KeyType.x25519())
            .can_encrypt(EncryptionCaps.all())
            .build()
        )
        .build()
        .generate()
        .to_public_key()
    )
    packets = Packet.from_bytes_many(public_key.to_bytes())
    subkey_index = next(
        index for index, packet in enumerate(packets) if packet.kind == "public-subkey"
    )
    return packets[:subkey_index], packets[subkey_index:]


def test_public_subkey_that_fails_to_parse_is_skipped() -> None:
    primary_packets, subkey_packets = _public_key_packets(4)
    subkey = bytearray(subkey_packets[0].to_bytes())
    assert subkey[0] == 0xCE
    subkey[2] = 9

    with pytest.raises(Error, match="Invalid public subkey packet") as error:
        Packet.from_bytes(bytes(subkey))
    assert error.value.code == "PARSING"

    public_key = SignedPublicKey.from_bytes(
        b"".join(packet.to_bytes() for packet in primary_packets)
        + bytes(subkey)
        + b"".join(packet.to_bytes() for packet in subkey_packets[1:])
    )
    assert public_key.public_subkeys == []
    assert public_key.user_ids == ["Me-X <me-25519-rfc9580@mail.com>"]


def test_v4_primary_key_rejects_a_v6_subkey() -> None:
    v4_primary_packets, _ = _public_key_packets(4)
    _, v6_subkey_packets = _public_key_packets(6)
    mixed = b"".join(
        packet.to_bytes() for packet in [*v4_primary_packets, *v6_subkey_packets]
    )

    with pytest.raises(Error, match="Illegal public subkey V6 in v4 key"):
        SignedPublicKey.from_bytes(mixed)


def test_rsa_public_params_expose_minimal_big_endian_integers() -> None:
    public_key = (
        SecretKeyParamsBuilder()
        .version(4)
        .key_type(KeyType.rsa(2048))
        .can_certify(True)
        .can_sign(True)
        .primary_user_id("rsa")
        .generate()
        .to_public_key()
    )
    params = public_key.public_params

    assert isinstance(params, RsaPublicParams)
    assert params.rsa_bits == 2048
    assert len(params.key.n) == 256
    assert int.from_bytes(params.key.n, "big").bit_length() == 2048
    assert params.key.e == b"\x01\x00\x01"


@pytest.mark.parametrize(
    ("fixture", "curve", "field_size"),
    [
        ("brainpool/ecdsa-bp256.pub.asc", ECCCurve.BrainpoolP256r1, 32),
        ("brainpool/ecdsa-bp384.pub.asc", ECCCurve.BrainpoolP384r1, 48),
    ],
)
def test_brainpool_keys_from_rpgp_fixtures_parse_and_verify(
    fixture: str, curve: ECCCurve, field_size: int
) -> None:
    public_key, _ = SignedPublicKey.from_armor(read_fixture_text(fixture))
    public_key.verify_bindings()

    signing_params = public_key.public_params
    assert isinstance(signing_params, EcdsaPublicParams)
    assert signing_params.curve == curve.value
    assert signing_params.is_supported is True
    assert signing_params.field_size() == field_size
    assert signing_params.opaque is None
    assert signing_params.key is not None
    assert len(signing_params.key) == 1 + 2 * field_size

    encryption_params = public_key.public_subkeys[0].key.public_params
    assert isinstance(encryption_params, EcdhPublicParams)
    assert encryption_params.is_supported is True
    assert encryption_params.curve_params.curve() == curve
    assert encryption_params.p is not None
    assert len(encryption_params.p) == 1 + 2 * field_size


def test_ecdh_key_on_an_unknown_curve_exposes_opaque_params() -> None:
    secret_key, _ = SignedSecretKey.from_armor(
        read_fixture_text("ecdh-unknown-oid.sec.asc")
    )
    secret_key.verify_bindings()
    params = secret_key.secret_subkeys[0].key.public_params

    assert isinstance(params, EcdhPublicParams)
    assert params.is_supported is False
    assert params.curve is None
    assert params.p is None
    assert params.opaque is not None
    assert params.curve_params.p is None
    assert params.curve_params.opaque == params.opaque
    assert params.curve_params == params.curve_params
    assert len({params.curve_params, params.curve_params}) == 1
    assert repr(params.curve_params) == "EcdhPublicParamsCurve(curve='unknown')"
    assert params.ecdh_kdf_type == EcdhKdfType.Native


def test_ecdsa_key_on_an_unsupported_curve_has_no_field_size() -> None:
    oid = ECCCurve.BrainpoolP512r1.oid()
    point = b"\x04" + bytes(range(1, 129))
    point_mpi = (len(point) * 8 - 5).to_bytes(2, "big") + point
    body = (
        b"\x04"
        + FIXED_PRIMARY_CREATED_AT.to_bytes(4, "big")
        + bytes([19, len(oid)])
        + oid
        + point_mpi
    )
    packet = Packet.from_bytes(bytes([0xC6, len(body)]) + body)
    public_key = packet.value
    assert isinstance(public_key, PublicKey)
    params = public_key.public_params

    assert isinstance(params, EcdsaPublicParams)
    assert params.curve == "brainpoolp512r1"
    assert params.is_supported is False
    assert params.field_size() is None
    assert params.key is None
    assert params.opaque == point_mpi


def test_v4_secret_key_rejects_a_v6_secret_subkey() -> None:
    def secret_packets(version: KeyVersionNumber) -> tuple[list[Packet], list[Packet]]:
        secret_key = (
            build_modern_signing_key(version)
            .subkey(
                SubkeyParamsBuilder()
                .version(version)
                .key_type(KeyType.x25519())
                .can_encrypt(EncryptionCaps.all())
                .build()
            )
            .build()
            .generate()
        )
        packets = Packet.from_bytes_many(secret_key.to_bytes())
        subkey_index = next(
            index
            for index, packet in enumerate(packets)
            if packet.kind == "secret-subkey"
        )
        return packets[:subkey_index], packets[subkey_index:]

    v4_primary_packets, _ = secret_packets(4)
    _, v6_subkey_packets = secret_packets(6)
    mixed = b"".join(
        packet.to_bytes() for packet in [*v4_primary_packets, *v6_subkey_packets]
    )

    with pytest.raises(Error, match="Illegal secret subkey V6 in v4 key"):
        SignedSecretKey.from_bytes(mixed)
