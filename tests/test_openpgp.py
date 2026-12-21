import io
import json
import operator
import os
from pathlib import Path
from typing import Any, TypedDict, cast

import pytest

from openpgp.armor import BlockType, Dearmor, write as armor_write
from openpgp.crypto.aead import AeadAlgorithm, ChunkSize
from openpgp.crypto.ecc_curve import ECCCurve
from openpgp.crypto.hash import HashAlgorithm
from openpgp.crypto.public_key import PublicKeyAlgorithm
from openpgp.crypto.sym import SymmetricKeyAlgorithm
from openpgp.errors import Error
from openpgp.ser import serialize, write as serialize_write, write_len
from openpgp.util import (
    encrypt_session_key_to_recipient,
    encrypt_session_key_with_password,
    sign_cleartext_message_many as _openpgp_sign_cleartext_message_many,
)
from openpgp.composed import (
    ArmorOptions,
    CleartextSignedMessage,
    DetachedSignature,
    EncryptionCaps,
    KeyType,
    Message,
    MessageBuilder,
    SecretKeyParamsBuilder,
    SignedPublicKey,
    SignedSecretKey,
    SubkeyParamsBuilder,
)
from openpgp.packet import (
    CompressedData,
    DataMode,
    OnePassSignature,
    Packet,
    PacketParser,
    Signature,
    SignatureType,
    SignatureVersion,
    UserId,
)
from openpgp.types import (
    CompressionAlgorithm,
    ExpirationDuration,
    Fingerprint,
    KeyId,
    KeyVersion,
    Mpi,
    PacketHeaderVersion,
    PacketLength,
    PkeskVersion,
    RevocationKeyClass,
    SkeskVersion,
    StringToKey,
    Tag,
    Timestamp,
)


FIXTURES = Path(__file__).resolve().parent / "fixtures"
MULTI_OBJECT_DESERIALIZATION_FIXTURES = FIXTURES / "multi-object-deserialization"
BUNDLED_KEY_FINGERPRINTS = [
    Fingerprint(
        KeyVersion.V4, bytes.fromhex("d1a66e1a23b182c9980f788cfbfcc82a015e7330")
    ),
    Fingerprint(
        KeyVersion.V6,
        bytes.fromhex(
            "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9"
        ),
    ),
]
BUNDLED_SIGNATURE_HASH_ALGORITHMS = [HashAlgorithm.Sha256, HashAlgorithm.Sha512]


class TestRng:
    def randbytes(self, n: int) -> bytes:
        return os.urandom(n)


def _message_builder_with_version(
    data: bytes,
    file_name: str,
    version: str,
    symmetric_algorithm: Any,
    aead_algorithm: Any,
) -> MessageBuilder:
    builder = MessageBuilder.from_bytes(file_name, data)
    if version == "seipd-v1":
        return builder.seipd_v1(symmetric_algorithm)
    if version == "seipd-v2":
        return builder.seipd_v2(symmetric_algorithm, aead_algorithm)
    raise ValueError(f"unsupported encryption version: {version}")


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


def _sign_message_many(
    data: bytes,
    signers: list[Any],
    passwords: list[str | None] | None = None,
    file_name: str = "",
    hash_algorithm: Any = "sha256",
) -> str:
    passwords = passwords or [None] * len(signers)
    builder = MessageBuilder.from_bytes(file_name, data)
    for signer, password in zip(signers, passwords):
        builder.sign(signer, password, hash_algorithm)
    return builder.to_armored_string()


def _encrypt_message_to_recipient(
    data: bytes,
    recipient: Any,
    file_name: str = "",
    version: str = "seipd-v2",
    symmetric_algorithm: Any = "aes256",
    aead_algorithm: Any = "ocb",
    compression: Any | None = None,
    session_key: bytes | None = None,
    anonymous_recipient: bool = False,
) -> str:
    return _encrypt_message_to_recipients(
        data,
        [recipient],
        file_name,
        version,
        symmetric_algorithm,
        aead_algorithm,
        compression,
        session_key,
        anonymous_recipient,
    )


def _encrypt_message_to_recipient_bytes(
    data: bytes,
    recipient: Any,
    file_name: str = "",
    version: str = "seipd-v2",
    symmetric_algorithm: Any = "aes256",
    aead_algorithm: Any = "ocb",
    compression: Any | None = None,
    session_key: bytes | None = None,
    anonymous_recipient: bool = False,
) -> bytes:
    return _encrypt_message_to_recipients_bytes(
        data,
        [recipient],
        file_name,
        version,
        symmetric_algorithm,
        aead_algorithm,
        compression,
        session_key,
        anonymous_recipient,
    )


def _encrypt_message_to_recipients(
    data: bytes,
    recipients: list[Any],
    file_name: str = "",
    version: str = "seipd-v2",
    symmetric_algorithm: Any = "aes256",
    aead_algorithm: Any = "ocb",
    compression: Any | None = None,
    session_key: bytes | None = None,
    anonymous_recipient: bool = False,
) -> str:
    return _configure_recipient_message_builder(
        data,
        recipients,
        file_name,
        version,
        symmetric_algorithm,
        aead_algorithm,
        compression,
        session_key,
        anonymous_recipient,
    ).to_armored_string()


def _encrypt_message_to_recipients_bytes(
    data: bytes,
    recipients: list[Any],
    file_name: str = "",
    version: str = "seipd-v2",
    symmetric_algorithm: Any = "aes256",
    aead_algorithm: Any = "ocb",
    compression: Any | None = None,
    session_key: bytes | None = None,
    anonymous_recipient: bool = False,
) -> bytes:
    return _configure_recipient_message_builder(
        data,
        recipients,
        file_name,
        version,
        symmetric_algorithm,
        aead_algorithm,
        compression,
        session_key,
        anonymous_recipient,
    ).to_vec()


def _configure_recipient_message_builder(
    data: bytes,
    recipients: list[Any],
    file_name: str,
    version: str,
    symmetric_algorithm: Any,
    aead_algorithm: Any,
    compression: Any | None,
    session_key: bytes | None,
    anonymous_recipient: bool,
) -> MessageBuilder:
    builder = _message_builder_with_version(
        data, file_name, version, symmetric_algorithm, aead_algorithm
    )
    if compression is not None:
        builder.compression(compression)
    if session_key is not None:
        builder.set_session_key(session_key)
    for recipient in recipients:
        if anonymous_recipient:
            builder.encrypt_to_key_anonymous(recipient)
        else:
            builder.encrypt_to_key(recipient)
    return builder


def _encrypt_message_with_password(
    data: bytes,
    password: str,
    file_name: str = "",
    version: str = "seipd-v2",
    symmetric_algorithm: Any = "aes256",
    aead_algorithm: Any = "ocb",
    compression: Any | None = None,
    session_key: bytes | None = None,
) -> str:
    return _configure_password_message_builder(
        data,
        password,
        file_name,
        version,
        symmetric_algorithm,
        aead_algorithm,
        compression,
        session_key,
    ).to_armored_string()


def _encrypt_message_with_password_bytes(
    data: bytes,
    password: str,
    file_name: str = "",
    version: str = "seipd-v2",
    symmetric_algorithm: Any = "aes256",
    aead_algorithm: Any = "ocb",
    compression: Any | None = None,
    session_key: bytes | None = None,
) -> bytes:
    return _configure_password_message_builder(
        data,
        password,
        file_name,
        version,
        symmetric_algorithm,
        aead_algorithm,
        compression,
        session_key,
    ).to_vec()


def _configure_password_message_builder(
    data: bytes,
    password: str,
    file_name: str,
    version: str,
    symmetric_algorithm: Any,
    aead_algorithm: Any,
    compression: Any | None,
    session_key: bytes | None,
) -> MessageBuilder:
    builder = _message_builder_with_version(
        data, file_name, version, symmetric_algorithm, aead_algorithm
    )
    if compression is not None:
        builder.compression(compression)
    if session_key is not None:
        builder.set_session_key(session_key)
    return builder.encrypt_with_password(StringToKey.argon2(1, 4, 21), password)


def _sign_cleartext_message(
    text: str,
    signer: Any,
    password: str | None = None,
    hash_algorithm: Any = "sha256",
) -> str:
    return CleartextSignedMessage.sign(
        text, signer, password, hash_algorithm
    ).to_armored()


def _sign_cleartext_message_many(
    text: str,
    signers: list[Any],
    passwords: list[str | None] | None = None,
    hash_algorithm: Any = "sha256",
) -> str:
    return _openpgp_sign_cleartext_message_many(
        text, signers, passwords, hash_algorithm
    )


def read_fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text()


def read_fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


class OpenPGPInteropDecryptCase(TypedDict):
    type: str
    decryptKey: str
    passphrase: str
    verifyKey: str
    filename: str
    textcontent: str


def read_fixture_json(name: str) -> OpenPGPInteropDecryptCase:
    return cast(OpenPGPInteropDecryptCase, json.loads(read_fixture_text(name)))


def load_public_key_fixture(name: str) -> SignedPublicKey:
    data = read_fixture_text(name)
    try:
        public_key, _ = SignedPublicKey.from_armor(data)
    except ValueError:
        secret_key, _ = SignedSecretKey.from_armor(data)
        return secret_key.to_public_key()
    else:
        return public_key


def generate_signing_and_encryption_key(user_id: str) -> SignedSecretKey:
    return (
        SecretKeyParamsBuilder()
        .version(6)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(True)
        .feature_seipd_v2(True)
        .primary_user_id(user_id)
        .preferred_symmetric_algorithms(["aes256", "aes192", "aes128"])
        .preferred_hash_algorithms(["sha256", "sha384", "sha512", "sha224"])
        .preferred_compression_algorithms(["zlib", "zip"])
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


def generate_subkey_signing_and_encryption_key(user_id: str) -> SignedSecretKey:
    return (
        SecretKeyParamsBuilder()
        .version(6)
        .key_type(KeyType.ed25519())
        .can_certify(True)
        .can_sign(False)
        .feature_seipd_v2(True)
        .primary_user_id(user_id)
        .preferred_symmetric_algorithms(["aes256", "aes192", "aes128"])
        .preferred_hash_algorithms(["sha256", "sha384", "sha512", "sha224"])
        .preferred_compression_algorithms(["zlib", "zip"])
        .subkey(
            SubkeyParamsBuilder()
            .version(6)
            .key_type(KeyType.ed25519())
            .can_sign(True)
            .build()
        )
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


def signature_index_for_key_id(sigs: list[Signature], key_id: KeyId) -> int:
    return next(
        index for index, sig in enumerate(sigs) if key_id in sig.issuer_key_id()
    )


def signature_index_for_fingerprint(
    sigs: list[Signature], fingerprint: Fingerprint
) -> int:
    return next(
        index
        for index, sig in enumerate(sigs)
        if fingerprint in sig.issuer_fingerprint()
    )


PUBLIC_KEY = """-----BEGIN PGP PUBLIC KEY BLOCK-----

xioGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laPCsQYf
GwoAAABCBYJjh3/jAwsJBwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxy
KwwfHifBilZwj2Ul7Ce62azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lw
gyU2kCcUmKfvBXbAf6rhRYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaE
QsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBM4qBmOHf+MZAAAAIIaTJINn
+eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1wpsGGBsKAAAALAWCY4d/4wKbDCIh
BssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce62azJAAAAAAQBIKbpGG2dWTX8
j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDEM0g12vYxoWM8Y81W+bHBw805
I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg==
-----END PGP PUBLIC KEY BLOCK-----"""

SECRET_KEY = """-----BEGIN PGP PRIVATE KEY BLOCK-----

xUsGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laMAGXKB
exK+cH6NX1hs5hNhIB00TrJmosgv3mg1ditlsLfCsQYfGwoAAABCBYJjh3/jAwsJ
BwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce6
2azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lwgyU2kCcUmKfvBXbAf6rh
RYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaEQsiPlR4zxP/TP7mhfVEe
7XWPxtnMUMtf15OyA51YBMdLBmOHf+MZAAAAIIaTJINn+eUBXbki+PSAld2nhJh/
LVmFsS+60WyvXkQ1AE1gCk95TUR3XFeibg/u/tVY6a//1q0NWC1X+yui3O24wpsG
GBsKAAAALAWCY4d/4wKbDCIhBssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce6
2azJAAAAAAQBIKbpGG2dWTX8j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDE
M0g12vYxoWM8Y81W+bHBw805I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUr
k0mXubZvyl4GBg==
-----END PGP PRIVATE KEY BLOCK-----"""


def test_parse_public_key_from_armor() -> None:
    key, headers = SignedPublicKey.from_armor(PUBLIC_KEY)

    assert headers == {}
    assert len(key.fingerprint) == key.version.fingerprint_len()
    assert str(key.fingerprint) == bytes(key.fingerprint).hex()
    assert str(key.legacy_key_id) in str(key.fingerprint)
    assert bytes(key.legacy_key_id) == key.legacy_key_id.as_bytes()
    assert key.fingerprint.version == key.version
    assert key.public_subkey_count == 1
    assert key.user_ids == []
    assert key.details.revocation_signatures == []
    assert SignedPublicKey.from_bytes(key.to_bytes()).fingerprint == key.fingerprint
    key.verify_bindings()


def test_packet_parser_exposes_native_packet_values() -> None:
    key, _ = SignedPublicKey.from_armor(read_fixture_text("rsa-rsa-sample-1.asc"))
    packets = list(PacketParser(key.to_bytes()))

    assert packets
    assert packets[0].kind == "public-key"
    assert packets[0].header.tag == Tag.PublicKey
    assert packets[0].header.version == PacketHeaderVersion.old()
    assert packets[0].header.packet_length.maybe_len() is not None
    assert packets[0].to_bytes() == packets[0].value.to_bytes()
    assert Packet.from_bytes(packets[0].to_bytes()).kind == "public-key"


def test_native_armor_and_serialization_round_trip() -> None:
    key, _ = SignedPublicKey.from_armor(read_fixture_text("rsa-rsa-sample-1.asc"))
    armored = io.StringIO()

    armor_write(key, BlockType.PublicKey, armored, {"Comment": ["native rPGP"]})
    dearmor = Dearmor(armored.getvalue())

    assert dearmor.typ == BlockType.PublicKey
    assert dearmor.headers == {"Comment": ["native rPGP"]}
    assert dearmor.readall() == key.to_bytes()
    assert serialize(key) == key.to_bytes()
    assert write_len(key) == len(key.to_bytes())
    output = io.BytesIO()
    serialize_write(key, output)
    assert output.getvalue() == key.to_bytes()

    assert Error("manual binding error").code == "BINDING"

    with pytest.raises(Error) as error:
        Dearmor("not ASCII armor")
    assert error.value.code


def test_native_algorithm_bindings_delegate_to_rpgp() -> None:
    assert HashAlgorithm.Sha256.digest(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert HashAlgorithm.Sha256.digest_size() == 32
    assert SymmetricKeyAlgorithm.AES256.key_size() == 32
    assert AeadAlgorithm.Ocb.nonce_size() == 15
    assert AeadAlgorithm.Ocb.iv_size() == 15
    assert AeadAlgorithm(99).nonce_size() is None
    assert AeadAlgorithm(99).iv_size() is None
    assert ChunkSize().as_byte_size() == 4096
    assert ECCCurve.P256.hash_algo() == HashAlgorithm.Sha256

    string_to_key = StringToKey.iterated(HashAlgorithm.Sha256, 96, bytes(8))
    assert string_to_key.hash_alg == HashAlgorithm.Sha256
    MessageBuilder.from_bytes("payload", b"data").compression(
        CompressionAlgorithm.ZLIB
    ).seipd_v2(SymmetricKeyAlgorithm.AES256, AeadAlgorithm.Ocb)
    assert KeyType.ecdsa(ECCCurve.P256).can_sign()


def test_signature_expiration_times_return_expiration_durations() -> None:
    public_key, _ = SignedPublicKey.from_armor(
        read_fixture_text("autocrypt-alice.pub.asc")
    )
    certification = public_key.details.users[0].signatures[0]

    key_expiration = certification.key_expiration_time()
    assert key_expiration == ExpirationDuration.from_days(730)
    assert key_expiration is not None
    assert key_expiration.as_secs() == 63_072_000
    assert certification.signature_expiration_time() is None
    assert key_expiration != ExpirationDuration.no_expiration()
    assert len({key_expiration, ExpirationDuration.from_secs(63_072_000)}) == 1


def test_native_core_value_types_round_trip() -> None:
    assert ExpirationDuration.from_secs(9).to_bytes() == b"\x00\x00\x00\x09"
    assert ExpirationDuration.from_secs(9).as_secs() == 9
    assert ExpirationDuration.from_days(2) == ExpirationDuration.from_secs(172_800)
    assert ExpirationDuration.no_expiration().as_secs() is None
    assert ExpirationDuration.no_expiration().to_bytes() == bytes(4)
    with pytest.raises(Error, match="must not be zero"):
        ExpirationDuration.from_secs(0)
    assert Timestamp.from_secs(10).to_bytes() == b"\x00\x00\x00\x0a"
    assert KeyVersion.V6.fingerprint_len() == 32
    fingerprint = Fingerprint(KeyVersion.V4, bytes(range(20)))
    assert bytes(fingerprint) == bytes(range(20))
    assert KeyId.WILDCARD.is_wildcard()
    assert bytes(KeyId(bytes(range(8)))) == bytes(range(8))
    mpi = Mpi.from_slice(b"\x00\x01\xff")
    assert bytes(mpi) == b"\x01\xff"
    assert Mpi.try_from_reader(mpi.to_bytes()) == mpi
    assert PacketLength.try_from_reader(b"\x05") == PacketLength.fixed(5)
    assert Tag.PublicKey.value == 6
    assert Tag.PublicKey.encode() == 0xC6


def test_parse_secret_key_and_convert_to_public() -> None:
    secret_key, headers = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    assert headers == {}
    assert secret_key.secret_subkey_count == 1
    assert public_key.public_subkey_count == 1
    assert public_key.fingerprint == secret_key.fingerprint
    assert secret_key.user_ids == public_key.user_ids
    assert secret_key.details.revocation_signatures == []
    assert public_key.details.revocation_signatures == []
    secret_key.verify_bindings()


def test_round_trip_public_key_armor() -> None:
    key, _ = SignedPublicKey.from_armor(PUBLIC_KEY)
    reparsed, headers = SignedPublicKey.from_armor(key.to_armored())

    assert headers == {}
    assert reparsed.fingerprint == key.fingerprint


def test_key_deserializers_support_many_and_file_inputs() -> None:
    public_armor = (
        MULTI_OBJECT_DESERIALIZATION_FIXTURES / "public-keys.asc"
    ).read_text()
    public_bytes = (
        MULTI_OBJECT_DESERIALIZATION_FIXTURES / "public-keys.pgp"
    ).read_bytes()
    secret_armor = (
        MULTI_OBJECT_DESERIALIZATION_FIXTURES / "secret-keys.asc"
    ).read_text()
    secret_bytes = (
        MULTI_OBJECT_DESERIALIZATION_FIXTURES / "secret-keys.pgp"
    ).read_bytes()

    public_keys, public_headers = SignedPublicKey.from_armor_many(public_armor)
    assert public_headers == {}
    assert [key.fingerprint for key in public_keys] == BUNDLED_KEY_FINGERPRINTS
    assert [
        key.fingerprint for key in SignedPublicKey.from_bytes_many(public_bytes)
    ] == (BUNDLED_KEY_FINGERPRINTS)

    secret_keys, secret_headers = SignedSecretKey.from_armor_many(secret_armor)
    assert secret_headers == {}
    assert [key.fingerprint for key in secret_keys] == BUNDLED_KEY_FINGERPRINTS
    assert [
        key.fingerprint for key in SignedSecretKey.from_bytes_many(secret_bytes)
    ] == (BUNDLED_KEY_FINGERPRINTS)

    assert (
        SignedPublicKey.from_file(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "public-keys.pgp"
        ).fingerprint
        == BUNDLED_KEY_FINGERPRINTS[0]
    )
    assert (
        SignedSecretKey.from_file(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "secret-keys.pgp"
        ).fingerprint
        == BUNDLED_KEY_FINGERPRINTS[0]
    )
    assert (
        SignedPublicKey.from_armor_file(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "public-keys.asc"
        )[0].fingerprint
        == BUNDLED_KEY_FINGERPRINTS[0]
    )
    assert (
        SignedSecretKey.from_armor_file(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "secret-keys.asc"
        )[0].fingerprint
        == BUNDLED_KEY_FINGERPRINTS[0]
    )
    assert [
        key.fingerprint
        for key in SignedPublicKey.from_file_many(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "public-keys.pgp"
        )
    ] == BUNDLED_KEY_FINGERPRINTS
    assert [
        key.fingerprint
        for key in SignedSecretKey.from_file_many(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "secret-keys.pgp"
        )
    ] == BUNDLED_KEY_FINGERPRINTS
    assert [
        key.fingerprint
        for key in SignedPublicKey.from_armor_file_many(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "public-keys.asc"
        )[0]
    ] == BUNDLED_KEY_FINGERPRINTS
    assert [
        key.fingerprint
        for key in SignedSecretKey.from_armor_file_many(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "secret-keys.asc"
        )[0]
    ] == BUNDLED_KEY_FINGERPRINTS


def test_sign_and_verify_message() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    armored = _sign_message(b"Hello world", secret_key)
    message, headers = Message.from_armor(armored)

    assert headers == {}
    assert message.kind == "signed"
    assert message.is_signed is True
    assert message.is_literal is False
    assert message.literal_mode() == DataMode.Binary
    assert message.literal_filename() == b""
    assert message.as_data_vec() == b"Hello world"
    assert message.as_data_string() == "Hello world"
    assert message.signatures()[0].notations() == []
    assert message.signatures()[0].revocation_key() is None
    message.verify(public_key)


def test_sign_message_supports_custom_hash_algorithm() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    armored = _sign_message(b"Hello world", secret_key, hash_algorithm="sha512")
    message, _ = Message.from_armor(armored)
    info = message.signatures()[0]

    assert info.typ() == SignatureType.Binary
    assert info.hash_alg() == HashAlgorithm.Sha512
    assert info.notations() == []
    assert info.revocation_key() is None
    message.verify(public_key)


def test_sign_message_accepts_secret_subkey() -> None:
    secret_key = generate_subkey_signing_and_encryption_key(
        "Subkey Signer <subkey@example.com>"
    )
    public_key = secret_key.to_public_key()
    signing_subkey = secret_key.secret_subkeys[0]

    armored = _sign_message(b"Hello from a subkey", signing_subkey)
    message, _ = Message.from_armor(armored)
    info = message.signatures()[0]

    assert info.issuer_fingerprint() == [signing_subkey.key.fingerprint]
    message.verify(public_key)


def test_sign_message_many_supports_multiple_signers() -> None:
    first_secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    second_secret_key = generate_signing_and_encryption_key(
        "Second <second@example.com>"
    )
    first_public_key = first_secret_key.to_public_key()
    second_public_key = second_secret_key.to_public_key()

    armored = _sign_message_many(
        b"multi-signed payload",
        [first_secret_key, second_secret_key],
        hash_algorithm="sha384",
    )
    message, _ = Message.from_armor(armored)
    sigs = message.signatures()

    assert message.signature_count() == 2
    assert len(sigs) == 2
    assert {sig.typ() for sig in sigs} == {SignatureType.Binary}
    assert {sig.hash_alg() for sig in sigs} == {HashAlgorithm.Sha384}

    first_index = signature_index_for_fingerprint(sigs, first_public_key.fingerprint)
    second_index = signature_index_for_fingerprint(sigs, second_public_key.fingerprint)

    assert message.verify_signature(
        first_public_key, first_index
    ).issuer_fingerprint() == [first_public_key.fingerprint]
    assert message.verify_signature(
        second_public_key, second_index
    ).issuer_fingerprint() == [second_public_key.fingerprint]


def test_sign_and_verify_detached_signature() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()
    payload = b"detached payload"

    signature = DetachedSignature.sign_binary_data(
        TestRng(), secret_key, None, "sha256", payload
    )
    info = signature.signature

    assert info.typ() == SignatureType.Binary
    assert info.hash_alg() == HashAlgorithm.Sha256
    assert info.notations() == []
    assert info.revocation_key() is None
    info.verify(public_key.primary_key, payload)
    signature.verify(public_key, payload)
    assert (
        signature.verify_signature(public_key, payload).signed_hash_value()
        == info.signed_hash_value()
    )

    reparsed = DetachedSignature.from_bytes(signature.to_bytes())
    reparsed.verify(public_key, payload)

    armored_signature, headers = DetachedSignature.from_armor(signature.to_armored())
    assert headers == {}


def test_signature_verifies_embedded_primary_key_binding() -> None:
    secret_key = generate_subkey_signing_and_encryption_key(
        "Embedded Binding <binding@example.com>"
    )
    public_key = secret_key.to_public_key()
    signed_subkey = public_key.public_subkeys[0]
    binding = signed_subkey.signatures[0]
    embedded = binding.embedded_signature()

    assert embedded is not None
    assert embedded.typ() == SignatureType.KeyBinding
    embedded.verify_primary_key_binding(signed_subkey.key, public_key.primary_key)


def test_detached_signature_sign_binary_accepts_secret_subkey() -> None:
    secret_key = generate_subkey_signing_and_encryption_key(
        "Detached Subkey <subkey@example.com>"
    )
    public_key = secret_key.to_public_key()
    signing_subkey = secret_key.secret_subkeys[0]
    payload = b"detached subkey payload"

    signature = DetachedSignature.sign_binary_data(
        TestRng(), signing_subkey, None, "sha256", payload
    )

    assert signature.signature.issuer_fingerprint() == [signing_subkey.key.fingerprint]
    signature.verify(public_key, payload)
    armored_signature, headers = DetachedSignature.from_armor(signature.to_armored())
    assert headers == {}
    armored_signature.verify(public_key, payload)


def test_detached_signature_deserializers_support_many_and_file_inputs() -> None:
    payload = (MULTI_OBJECT_DESERIALIZATION_FIXTURES / "payload.bin").read_bytes()
    public_keys = SignedPublicKey.from_bytes_many(
        (MULTI_OBJECT_DESERIALIZATION_FIXTURES / "public-keys.pgp").read_bytes()
    )
    assert [key.fingerprint for key in public_keys] == BUNDLED_KEY_FINGERPRINTS

    armored_signatures, headers = DetachedSignature.from_armor_many(
        (MULTI_OBJECT_DESERIALIZATION_FIXTURES / "detached-signatures.asc").read_text()
    )
    assert headers == {}
    assert [signature.signature.hash_alg() for signature in armored_signatures] == (
        BUNDLED_SIGNATURE_HASH_ALGORITHMS
    )
    assert [
        signature.signature.issuer_fingerprint()[0] for signature in armored_signatures
    ] == (BUNDLED_KEY_FINGERPRINTS)
    for signature, public_key in zip(armored_signatures, public_keys):
        signature.verify(public_key, payload)

    binary_signatures = DetachedSignature.from_bytes_many(
        (MULTI_OBJECT_DESERIALIZATION_FIXTURES / "detached-signatures.pgp").read_bytes()
    )
    assert [signature.signature.hash_alg() for signature in binary_signatures] == (
        BUNDLED_SIGNATURE_HASH_ALGORITHMS
    )
    for signature, public_key in zip(binary_signatures, public_keys):
        signature.verify(public_key, payload)

    assert (
        DetachedSignature.from_file(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "detached-signatures.pgp"
        ).signature.hash_alg()
        == HashAlgorithm.Sha256
    )
    assert (
        DetachedSignature.from_armor_file(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "detached-signatures.asc"
        )[0].signature.hash_alg()
        == HashAlgorithm.Sha256
    )

    for signature, public_key in zip(
        DetachedSignature.from_file_many(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "detached-signatures.pgp"
        ),
        public_keys,
    ):
        signature.verify(public_key, payload)
    for signature, public_key in zip(
        DetachedSignature.from_armor_file_many(
            MULTI_OBJECT_DESERIALIZATION_FIXTURES / "detached-signatures.asc"
        )[0],
        public_keys,
    ):
        signature.verify(public_key, payload)


def test_detached_signature_supports_custom_hash_algorithm_for_binary_signatures() -> (
    None
):
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    signature = DetachedSignature.sign_binary_data(
        TestRng(), secret_key, None, "sha512", b"detached payload"
    )

    assert signature.signature.hash_alg() == HashAlgorithm.Sha512
    signature.verify(public_key, b"detached payload")


def test_detached_text_signature_uses_text_verification_helpers() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()
    text = "hello\nworld\n"

    signature = DetachedSignature.sign_text_data(
        TestRng(), secret_key, None, "sha384", text.encode()
    )
    info = signature.signature

    assert info.typ() == SignatureType.Text
    assert info.hash_alg() == HashAlgorithm.Sha384
    signature.verify_text(public_key, "hello\r\nworld\r\n")
    assert signature.verify_text_signature(public_key, text).typ() == SignatureType.Text


def test_detached_signature_verifies_when_made_by_signing_subkey() -> None:
    public_key = load_public_key_fixture("subkey-signed-1/cert.asc")
    payload = (FIXTURES / "subkey-signed-1/payload.bin").read_bytes()
    signature, _ = DetachedSignature.from_armor(
        read_fixture_text("subkey-signed-1/sig.asc")
    )

    signature.verify(public_key, payload)
    info = signature.verify_signature(public_key, payload)

    assert info.typ() == SignatureType.Binary
    assert info.issuer_fingerprint()
    assert public_key.fingerprint not in info.issuer_fingerprint()


def test_detached_signature_verifies_streamed_file(tmp_path: Path) -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()
    payload = b"streamed payload" * 4096

    signature = DetachedSignature.sign_binary_data(
        TestRng(), secret_key, None, "sha256", payload
    )
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(payload)

    signature.verify_file(public_key, artifact)
    signature.verify_file(public_key, str(artifact))
    info = signature.verify_file_signature(public_key, artifact)

    assert info.typ() == SignatureType.Binary
    assert info.hash_alg() == HashAlgorithm.Sha256


def test_detached_signature_verify_file_works_with_signing_subkey() -> None:
    public_key = load_public_key_fixture("subkey-signed-1/cert.asc")
    signature, _ = DetachedSignature.from_armor(
        read_fixture_text("subkey-signed-1/sig.asc")
    )

    signature.verify_file(public_key, FIXTURES / "subkey-signed-1/payload.bin")


def test_detached_signature_verify_file_fails_against_wrong_key() -> None:
    wrong_public_key = load_public_key_fixture("ed25519-cv25519-sample-1.asc")
    signature, _ = DetachedSignature.from_armor(
        read_fixture_text("subkey-signed-1/sig.asc")
    )

    with pytest.raises(
        ValueError,
        match="does not match the certificate primary key or any bound public subkey",
    ):
        signature.verify_file(
            wrong_public_key, FIXTURES / "subkey-signed-1/payload.bin"
        )


def test_detached_signature_verify_file_raises_for_missing_path(tmp_path: Path) -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()
    signature = DetachedSignature.sign_binary_data(
        TestRng(), secret_key, None, "sha256", b"x"
    )

    with pytest.raises(ValueError, match="No such file"):
        signature.verify_file(public_key, tmp_path / "does-not-exist.bin")


def test_detached_signature_fails_against_unrelated_certificate() -> None:
    wrong_public_key = load_public_key_fixture("ed25519-cv25519-sample-1.asc")
    payload = (FIXTURES / "subkey-signed-1/payload.bin").read_bytes()
    signature, _ = DetachedSignature.from_armor(
        read_fixture_text("subkey-signed-1/sig.asc")
    )

    with pytest.raises(
        ValueError,
        match="does not match the certificate primary key or any bound public subkey",
    ):
        signature.verify(wrong_public_key, payload)


def test_encrypt_and_decrypt_message_with_password_seipdv1() -> None:
    armored = _encrypt_message_with_password(
        b"secret payload",
        "hunter2",
        file_name="note.txt",
        version="seipd-v1",
    )
    message, headers = Message.from_armor(armored)

    assert headers == {}
    assert message.kind == "encrypted"
    with pytest.raises(ValueError, match="message must be decrypted"):
        message.as_data_string()

    decrypted = message.decrypt_with_password("hunter2")

    assert decrypted.kind == "literal"
    assert decrypted.literal_filename() == b""
    assert decrypted.signature_count() == 0
    assert decrypted.one_pass_signature_count() == 0
    assert decrypted.regular_signature_count() == 0
    assert decrypted.signatures() == []
    assert decrypted.as_data_string() == "secret payload"


def test_encrypt_and_decrypt_message_with_password_seipdv2_and_compression() -> None:
    armored = _encrypt_message_with_password(
        b"compressed payload",
        "opensesame",
        version="seipd-v2",
        compression="zlib",
    )
    message, _ = Message.from_armor(armored)
    decrypted = message.decrypt_with_password("opensesame")

    assert decrypted.kind == "compressed"
    assert decrypted.is_compressed is True
    assert decrypted.literal_mode() == DataMode.Binary
    assert decrypted.as_data_string() == "compressed payload"


def test_encrypt_and_decrypt_message_to_recipient() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    armored = _encrypt_message_to_recipient(
        b"recipient payload",
        public_key,
        file_name="message.bin",
    )
    message, headers = Message.from_armor(armored)
    decrypted = message.decrypt(None, secret_key)

    assert headers == {}
    assert message.kind == "encrypted"
    assert decrypted.literal_filename() == b""
    assert decrypted.signatures() == []
    assert decrypted.as_data_vec() == b"recipient payload"

    with pytest.raises(ValueError, match="message was not signed"):
        decrypted.verify(public_key)


def test_encrypt_message_to_recipient_accepts_public_subkey() -> None:
    secret_key = generate_subkey_signing_and_encryption_key(
        "Encrypt Recipient <subkey@example.com>"
    )
    public_key = secret_key.to_public_key()
    encryption_subkey = public_key.public_subkeys[1]

    message_bytes = _encrypt_message_to_recipient_bytes(
        b"recipient subkey payload",
        encryption_subkey,
    )
    message = Message.from_bytes(message_bytes)

    assert (
        message.public_key_encrypted_session_key_packets()[0].fingerprint
        == encryption_subkey.key.fingerprint
    )
    assert (
        message.decrypt(None, secret_key).as_data_vec() == b"recipient subkey payload"
    )


def test_message_binary_round_trip_and_packet_access_for_recipient_message() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    armored = _encrypt_message_to_recipient(
        b"packet payload", public_key, file_name="packet.bin"
    )
    message, headers = Message.from_armor(armored)
    reparsed = Message.from_bytes(message.to_bytes())

    assert headers == {}
    assert reparsed.decrypt(None, secret_key).as_data_vec() == b"packet payload"

    pkesks = message.public_key_encrypted_session_key_packets()
    skesks = message.symmetric_key_encrypted_session_key_packets()
    encrypted_data = message.encrypted_data_packet()

    assert len(pkesks) == 1
    assert skesks == []
    assert pkesks[0].version == PkeskVersion.V6
    assert pkesks[0].algorithm == public_key.public_subkeys[0].key.algorithm
    assert pkesks[0].fingerprint == public_key.public_subkeys[0].key.fingerprint
    with pytest.raises(Error):
        pkesks[0].id
    assert pkesks[0].recipient_is_anonymous is False
    assert pkesks[0].values_bytes() is not None
    assert pkesks[0].to_bytes()

    assert encrypted_data.kind == "seipd-v2"
    assert encrypted_data.version == 2
    assert encrypted_data.symmetric_algorithm == SymmetricKeyAlgorithm.AES256
    assert encrypted_data.aead_algorithm == AeadAlgorithm.Ocb
    assert encrypted_data.chunk_size is not None
    assert encrypted_data.salt is not None
    assert len(encrypted_data.salt) == 32
    assert encrypted_data.iv is None
    assert encrypted_data.data()
    assert encrypted_data.to_bytes()


def test_password_message_binary_output_and_skesk_packet_access() -> None:
    message_bytes = _encrypt_message_with_password_bytes(
        b"password packet payload",
        "hunter2",
        version="seipd-v2",
        symmetric_algorithm="aes128",
    )
    message = Message.from_bytes(message_bytes)
    encrypted_data = message.encrypted_data_packet()
    pkesks = message.public_key_encrypted_session_key_packets()
    skesks = message.symmetric_key_encrypted_session_key_packets()

    assert pkesks == []
    assert len(skesks) == 1
    assert skesks[0].version == SkeskVersion.V6
    assert skesks[0].sym_algorithm == SymmetricKeyAlgorithm.AES128
    assert skesks[0].aead_algorithm == AeadAlgorithm.Ocb
    assert skesks[0].s2k is not None
    assert skesks[0].encrypted_key is not None
    assert skesks[0].aead_iv is not None
    assert skesks[0].is_supported is True
    assert skesks[0].to_bytes()

    assert encrypted_data.kind == "seipd-v2"
    assert encrypted_data.symmetric_algorithm == SymmetricKeyAlgorithm.AES128
    assert encrypted_data.aead_algorithm == AeadAlgorithm.Ocb
    assert (
        message.decrypt_with_password("hunter2").as_data_vec()
        == b"password packet payload"
    )


def test_encrypt_to_recipient_with_custom_session_key_and_export_raw_pkesk() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()
    session_key = bytes(range(16))

    message_bytes = _encrypt_message_to_recipient_bytes(
        b"custom session key payload",
        public_key,
        version="seipd-v2",
        symmetric_algorithm="aes128",
        session_key=session_key,
    )
    message = Message.from_bytes(message_bytes)
    packet = encrypt_session_key_to_recipient(
        session_key,
        public_key,
        version="seipd-v2",
        symmetric_algorithm="aes128",
    )

    assert message.decrypt_with_session_key(session_key).as_data_vec() == (
        b"custom session key payload"
    )
    assert (
        message.decrypt(None, secret_key).as_data_vec() == b"custom session key payload"
    )
    assert packet.version == PkeskVersion.V6
    assert packet.fingerprint == public_key.public_subkeys[0].key.fingerprint
    assert packet.recipient_is_anonymous is False
    assert packet.algorithm == public_key.public_subkeys[0].key.algorithm
    assert packet.values_bytes() is not None
    assert packet.to_bytes()


def test_message_builder_compression_round_trip() -> None:
    message_bytes = (
        MessageBuilder.from_bytes("payload.txt", b"hello builder")
        .compression("zlib")
        .to_vec()
    )
    message = Message.from_bytes(message_bytes)

    assert message.kind == "compressed"
    assert message.as_data_string() == "hello builder"


def test_message_builder_password_encryption_round_trip() -> None:
    armored = (
        MessageBuilder.from_bytes("payload.txt", b"Hello, world!")
        .seipd_v2("aes256", "ocb")
        .encrypt_with_password(StringToKey.argon2(1, 4, 21), "password")
        .to_armored_string()
    )
    message, headers = Message.from_armor(armored)

    assert headers == {}
    assert message.kind == "encrypted"
    assert message.decrypt_with_password("password").as_data_string() == "Hello, world!"


def test_message_builder_rejects_invalid_session_key_length() -> None:
    builder = MessageBuilder.from_bytes("payload.bin", b"abc").seipd_v2("aes128", "ocb")

    with pytest.raises(ValueError, match="session_key must be exactly 16 bytes"):
        builder.set_session_key(bytes(range(15)))


def test_message_builder_armor_options_control_headers_and_checksum() -> None:
    armored = (
        MessageBuilder.from_bytes("payload.txt", b"hello")
        .seipd_v1("aes256")
        .encrypt_with_password(StringToKey.iterated("sha256", 96), "hunter2")
        .to_armored_string(
            ArmorOptions({"Comment": ["builder test"]}, include_checksum=False)
        )
    )
    message, headers = Message.from_armor(armored)

    assert headers == {"Comment": ["builder test"]}
    assert "\n=" not in armored
    assert message.decrypt_with_password("hunter2").as_data_string() == "hello"


def test_message_builder_from_reader_data_mode_and_text_signature() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    message_bytes = (
        MessageBuilder.from_reader("payload.txt", io.BytesIO(b"hello\r\nworld\r\n"))
        .data_mode("utf8")
        .sign_text()
        .sign(secret_key)
        .to_vec()
    )
    message = Message.from_bytes(message_bytes)
    info = message.signatures()[0]

    assert message.literal_mode() == DataMode.Utf8
    assert message.as_data_string() == "hello\r\nworld\r\n"
    assert info.typ() == SignatureType.Text
    message.verify(public_key)


def test_message_builder_session_key_returns_generated_and_overridden_values() -> None:
    builder = MessageBuilder.from_bytes("payload.bin", b"payload").seipd_v2(
        "aes128", "ocb"
    )

    generated = builder.session_key()
    assert len(generated) == 16

    custom = bytes(range(16))
    assert builder.set_session_key(custom).session_key() == custom


def test_message_builder_writer_and_file_outputs(tmp_path: Path) -> None:
    binary_writer = io.BytesIO()
    MessageBuilder.from_reader("payload.txt", io.BytesIO(b"writer payload")).to_writer(
        binary_writer
    )
    binary_message = Message.from_bytes(binary_writer.getvalue())
    assert binary_message.as_data_string() == "writer payload"

    text_writer = io.StringIO()
    MessageBuilder.from_bytes(
        "payload.txt", b"armored writer payload"
    ).to_armored_writer(text_writer)
    armored_message, headers = Message.from_armor(text_writer.getvalue())
    assert headers == {}
    assert armored_message.as_data_string() == "armored writer payload"

    binary_path = tmp_path / "nested" / "message.pgp"
    MessageBuilder.from_bytes("payload.txt", b"file payload").to_file(binary_path)
    assert (
        Message.from_bytes(binary_path.read_bytes()).as_data_string() == "file payload"
    )

    armored_path = tmp_path / "nested" / "message.asc"
    MessageBuilder.from_bytes("payload.txt", b"armored file payload").to_armored_file(
        armored_path,
        ArmorOptions({"Comment": ["file output"]}),
    )
    file_message, file_headers = Message.from_armor(armored_path.read_text())
    assert file_headers == {"Comment": ["file output"]}
    assert file_message.as_data_string() == "armored file payload"


def test_message_builder_can_sign_and_encrypt_to_subkeys() -> None:
    secret_key = generate_subkey_signing_and_encryption_key(
        "Builder Subkeys <builder@example.com>"
    )
    public_key = secret_key.to_public_key()
    signing_subkey = secret_key.secret_subkeys[0]
    encryption_subkey = public_key.public_subkeys[1]

    armored = (
        MessageBuilder.from_bytes("payload.txt", b"subkey builder payload")
        .sign(signing_subkey)
        .seipd_v2("aes256", "ocb")
        .encrypt_to_key(encryption_subkey)
        .to_armored_string()
    )
    message, _ = Message.from_armor(armored)
    decrypted = message.decrypt(None, secret_key)

    assert decrypted.as_data_vec() == b"subkey builder payload"
    assert decrypted.signatures()[0].issuer_fingerprint() == [
        signing_subkey.key.fingerprint
    ]
    decrypted.verify(public_key)


def test_password_encryption_with_custom_session_key_and_raw_skesk() -> None:
    session_key = bytes(range(16))
    message_bytes = _encrypt_message_with_password_bytes(
        b"custom password session key payload",
        "opensesame",
        version="seipd-v1",
        symmetric_algorithm="aes128",
        session_key=session_key,
    )
    message = Message.from_bytes(message_bytes)
    packet = encrypt_session_key_with_password(
        session_key,
        "opensesame",
        version="seipd-v1",
        symmetric_algorithm="aes128",
    )

    with pytest.raises(ValueError, match="symmetric_algorithm is required"):
        message.decrypt_with_session_key(session_key)

    assert (
        message.decrypt_with_session_key(
            session_key, symmetric_algorithm="aes128"
        ).as_data_string()
        == "custom password session key payload"
    )
    assert message.decrypt_with_password("opensesame").as_data_string() == (
        "custom password session key payload"
    )
    assert packet.version == SkeskVersion.V4
    assert packet.sym_algorithm == SymmetricKeyAlgorithm.AES128
    assert packet.aead_algorithm is None
    assert packet.s2k is not None
    assert packet.encrypted_key is not None
    assert packet.aead_iv is None
    assert packet.is_supported is True
    assert packet.to_bytes()


@pytest.mark.parametrize(
    "case_name",
    [
        "gnupg-v1-001",
        "gnupg-v2-1-5-001",
    ],
)
def test_decrypted_signed_openpgp_interop_message_supports_signature_verification(
    case_name: str,
) -> None:
    """Adapt upstream decrypt+verify coverage from rpgp/tests/message_test.rs."""
    case = read_fixture_json(f"openpgp-interop/{case_name}.json")
    secret_key, _ = SignedSecretKey.from_armor(
        read_fixture_text(f"openpgp-interop/{case['decryptKey']}")
    )
    public_key, _ = SignedPublicKey.from_armor(
        read_fixture_text(f"openpgp-interop/{case['verifyKey']}")
    )
    message, _ = Message.from_armor(
        read_fixture_text(f"openpgp-interop/{case_name}.asc")
    )

    assert case["type"] == "decrypt"
    secret_key.verify_bindings()
    public_key.verify_bindings()

    decrypted = message.decrypt(case["passphrase"], secret_key)

    assert decrypted.kind == "compressed"
    assert decrypted.is_compressed is True
    assert decrypted.is_signed is False
    assert decrypted.is_literal is False
    assert decrypted.as_data_string() == case["textcontent"]
    assert decrypted.literal_filename() == case["filename"].encode()
    assert decrypted.signature_count() == 1
    assert decrypted.one_pass_signature_count() == 1
    assert decrypted.regular_signature_count() == 0

    sigs = decrypted.signatures()

    assert len(sigs) == 1
    assert sigs[0].typ() == SignatureType.Binary
    assert sigs[0].hash_alg() is not None

    verified = decrypted.verify_signature(public_key)

    assert verified.typ() == sigs[0].typ()
    assert verified.hash_alg() == sigs[0].hash_alg()
    assert verified.signed_hash_value() == sigs[0].signed_hash_value()

    decrypted.verify(public_key)


def test_cleartext_sign_and_verify_round_trip() -> None:
    secret_key, _ = SignedSecretKey.from_armor(
        read_fixture_text("cleartext-key-01.asc")
    )
    public_key = secret_key.to_public_key()
    text = "hello\n-world-what-\nis up\n"

    armored = _sign_cleartext_message(text, secret_key)
    message, headers = CleartextSignedMessage.from_armor(armored)

    assert headers == {}
    assert "-----BEGIN PGP SIGNED MESSAGE-----" in armored
    assert "Hash: SHA256" in armored
    assert "- -world-what-" in message.text
    assert message.signed_text() == "hello\r\n-world-what-\r\nis up\r\n"
    message.verify(public_key)

    reparsed, round_trip_headers = CleartextSignedMessage.from_armor(
        message.to_armored()
    )
    assert round_trip_headers == {}
    assert reparsed.signed_text() == message.signed_text()


def test_sign_cleartext_message_supports_custom_hash_algorithm() -> None:
    secret_key, _ = SignedSecretKey.from_armor(
        read_fixture_text("cleartext-key-01.asc")
    )
    public_key = secret_key.to_public_key()

    armored = _sign_cleartext_message("hello\n", secret_key, hash_algorithm="sha512")
    message, _ = CleartextSignedMessage.from_armor(armored)

    assert message.signatures()[0].hash_alg() == HashAlgorithm.Sha512
    message.verify(public_key)


def test_cleartext_signed_message_classmethod_supports_custom_hash_algorithm() -> None:
    secret_key, _ = SignedSecretKey.from_armor(
        read_fixture_text("cleartext-key-01.asc")
    )
    public_key = secret_key.to_public_key()

    message = CleartextSignedMessage.sign(
        "hello\n", secret_key, hash_algorithm="sha512"
    )
    info = message.signatures()[0]

    assert info.typ() == SignatureType.Text
    assert info.hash_alg() == HashAlgorithm.Sha512
    reparsed, _ = CleartextSignedMessage.from_armor(message.to_armored())
    reparsed.verify(public_key)


def test_sign_cleartext_message_many_supports_multiple_signers() -> None:
    first_secret_key, _ = SignedSecretKey.from_armor(
        read_fixture_text("cleartext-key-01.asc")
    )
    second_secret_key = generate_signing_and_encryption_key(
        "Second <second@example.com>"
    )
    first_public_key = first_secret_key.to_public_key()
    second_public_key = second_secret_key.to_public_key()

    armored = _sign_cleartext_message_many(
        "multi\ncleartext\npayload\n",
        [first_secret_key, second_secret_key],
        hash_algorithm="sha384",
    )
    message, _ = CleartextSignedMessage.from_armor(armored)
    sigs = message.signatures()

    assert message.signature_count() == 2
    assert {sig.typ() for sig in sigs} == {SignatureType.Text}
    assert {sig.hash_alg() for sig in sigs} == {HashAlgorithm.Sha384}

    first_index = signature_index_for_fingerprint(sigs, first_public_key.fingerprint)
    second_index = signature_index_for_fingerprint(sigs, second_public_key.fingerprint)

    assert message.verify_signature(
        first_public_key, first_index
    ).issuer_fingerprint() == [first_public_key.fingerprint]
    assert message.verify_signature(
        second_public_key, second_index
    ).issuer_fingerprint() == [second_public_key.fingerprint]


def test_encrypt_session_key_to_recipient_supports_anonymous_recipient() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    packet = encrypt_session_key_to_recipient(
        bytes(range(16)),
        public_key,
        version="seipd-v2",
        symmetric_algorithm="aes128",
        anonymous_recipient=True,
    )

    assert packet.version == PkeskVersion.V6
    assert packet.recipient_is_anonymous is True
    assert packet.fingerprint is None
    assert Packet.from_bytes(packet.to_bytes()).to_bytes() == packet.to_bytes()


def test_encrypt_message_to_recipient_supports_anonymous_recipient() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    armored = _encrypt_message_to_recipient(
        b"anonymous payload",
        public_key,
        anonymous_recipient=True,
    )
    message, _ = Message.from_armor(armored)
    pkesk = message.public_key_encrypted_session_key_packets()[0]

    assert pkesk.recipient_is_anonymous is True
    assert pkesk.fingerprint is None
    assert message.decrypt(None, secret_key).as_data_vec() == b"anonymous payload"


def test_encrypt_message_to_recipient_bytes_supports_anonymous_recipient() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()

    message = Message.from_bytes(
        _encrypt_message_to_recipient_bytes(
            b"anonymous payload",
            public_key,
            anonymous_recipient=True,
        )
    )
    pkesk = message.public_key_encrypted_session_key_packets()[0]

    assert pkesk.recipient_is_anonymous is True
    assert pkesk.fingerprint is None
    assert message.decrypt(None, secret_key).as_data_vec() == b"anonymous payload"


def test_encrypt_message_to_recipients_encrypts_for_multiple_recipients() -> None:
    first_secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    second_secret_key = generate_signing_and_encryption_key(
        "Second <second@example.com>"
    )
    first_public_key = first_secret_key.to_public_key()
    second_public_key = second_secret_key.to_public_key()

    armored = _encrypt_message_to_recipients(
        b"shared payload",
        [first_public_key, second_public_key],
    )
    message, _ = Message.from_armor(armored)

    assert len(message.public_key_encrypted_session_key_packets()) == 2
    assert message.decrypt(None, first_secret_key).as_data_vec() == b"shared payload"
    assert message.decrypt(None, second_secret_key).as_data_vec() == b"shared payload"


def test_encrypt_message_to_recipients_bytes_supports_anonymous_recipients() -> None:
    first_secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    second_secret_key = generate_signing_and_encryption_key(
        "Second <second@example.com>"
    )
    first_public_key = first_secret_key.to_public_key()
    second_public_key = second_secret_key.to_public_key()

    message = Message.from_bytes(
        _encrypt_message_to_recipients_bytes(
            b"anonymous shared payload",
            [first_public_key, second_public_key],
            anonymous_recipient=True,
        )
    )
    pkesks = message.public_key_encrypted_session_key_packets()

    assert len(pkesks) == 2
    assert all(packet.recipient_is_anonymous for packet in pkesks)
    assert all(packet.fingerprint is None for packet in pkesks)
    assert (
        message.decrypt(None, first_secret_key).as_data_vec()
        == b"anonymous shared payload"
    )
    assert (
        message.decrypt(None, second_secret_key).as_data_vec()
        == b"anonymous shared payload"
    )


def test_signed_message_signature_infos_and_indexed_verification() -> None:
    message, headers = Message.from_armor(read_fixture_text("signed-2-keys-1.asc"))
    rsa_public_key = load_public_key_fixture("rsa-rsa-sample-1.asc")
    ed_public_key = load_public_key_fixture("ed25519-cv25519-sample-1.asc")

    assert headers == {"Version": ["GnuPG v2"]}
    assert message.kind == "compressed"
    assert message.signature_count() == 2
    assert message.one_pass_signature_count() == 2
    assert message.regular_signature_count() == 0

    sigs = message.signatures()

    assert len(sigs) == 2
    assert {sig.typ() for sig in sigs} == {SignatureType.Binary}
    assert {sig.hash_alg() for sig in sigs} == {HashAlgorithm.Sha256}
    assert {sig.signers_userid() for sig in sigs} == {
        b"patrice.lumumba@example.net",
        b"steve.biko@example.net",
    }

    rsa_index = signature_index_for_key_id(sigs, rsa_public_key.legacy_key_id)
    ed_index = signature_index_for_key_id(sigs, ed_public_key.legacy_key_id)

    assert message.verify_signature(rsa_public_key, rsa_index).issuer_key_id() == [
        rsa_public_key.legacy_key_id
    ]
    assert message.verify_signature(ed_public_key, ed_index).issuer_key_id() == [
        ed_public_key.legacy_key_id
    ]
    message.verify(rsa_public_key, index=rsa_index)
    message.verify(ed_public_key, index=ed_index)


def test_cleartext_multi_signature_infos_and_indexed_verification() -> None:
    message, headers = CleartextSignedMessage.from_armor(
        read_fixture_text("clearsig-2-keys-1.asc")
    )
    rsa_public_key = load_public_key_fixture("rsa-rsa-sample-1.asc")
    ed_public_key = load_public_key_fixture("ed25519-cv25519-sample-1.asc")

    assert headers == {"Version": ["GnuPG v2"]}
    assert message.signature_count() == 2

    sigs = message.signatures()

    assert len(sigs) == 2
    assert {sig.typ() for sig in sigs} == {SignatureType.Text}
    assert {sig.hash_alg() for sig in sigs} == {HashAlgorithm.Sha256}
    assert {sig.signers_userid() for sig in sigs} == {
        b"patrice.lumumba@example.net",
        b"steve.biko@example.net",
    }

    rsa_index = signature_index_for_key_id(sigs, rsa_public_key.legacy_key_id)
    ed_index = signature_index_for_key_id(sigs, ed_public_key.legacy_key_id)

    assert message.verify_signature(rsa_public_key, rsa_index).issuer_key_id() == [
        rsa_public_key.legacy_key_id
    ]
    assert message.verify_signature(ed_public_key, ed_index).issuer_key_id() == [
        ed_public_key.legacy_key_id
    ]
    assert message.verify_signature(rsa_public_key).issuer_key_id() == [
        rsa_public_key.legacy_key_id
    ]


def test_rfc9580_v6_cleartext_signature_info_exposes_salt() -> None:
    secret_key, _ = SignedSecretKey.from_armor(
        read_fixture_text("rfc9580-v6-25519-annex-a-4/tsk.asc")
    )
    public_key = secret_key.to_public_key()
    message, headers = CleartextSignedMessage.from_armor(
        read_fixture_text("rfc9580-v6-25519-annex-a-4/csf.msg")
    )

    assert headers == {}
    assert message.signature_count() == 1

    info = message.verify_signature(public_key)
    assert info.version() == SignatureVersion.V6
    assert info.typ() == SignatureType.Text
    assert info.hash_alg() == HashAlgorithm.Sha512
    assert info.issuer_fingerprint() == [public_key.fingerprint]
    salt = info.salt()
    assert salt is not None
    assert len(salt) == 32
    assert info.signed_hash_value() is not None
    assert message.signatures()[0].salt() == salt


def test_typed_key_identifiers_compare_hash_and_render() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()
    subkey = public_key.public_subkeys[0].key

    assert public_key.fingerprint == public_key.primary_key.fingerprint
    assert public_key.fingerprint != subkey.fingerprint
    assert len({public_key.fingerprint, secret_key.fingerprint}) == 1
    assert len({public_key.legacy_key_id, secret_key.legacy_key_id}) == 1
    assert str(public_key.fingerprint) == public_key.fingerprint.as_bytes().hex()
    assert str(public_key.legacy_key_id) == bytes(public_key.legacy_key_id).hex()

    assert public_key.version == KeyVersion(int(public_key.version))
    assert public_key.fingerprint.version == public_key.version
    assert len(public_key.fingerprint) == public_key.version.fingerprint_len()

    assert public_key.algorithm == public_key.primary_key.algorithm
    assert str(public_key.algorithm) == public_key.algorithm.value
    assert public_key.algorithm in {public_key.algorithm, subkey.algorithm}
    assert public_key.algorithm.can_sign()
    assert subkey.algorithm.can_encrypt()

    assert public_key.created_at == public_key.primary_key.created_at
    assert public_key.created_at == Timestamp.from_secs(int(public_key.created_at))
    assert len({public_key.created_at, secret_key.created_at}) == 1


def test_packet_enum_types_expose_names_and_numbers() -> None:
    assert SignatureType.Binary.value == "binary"
    assert str(SignatureType.KeyBinding) == "primary-key-binding"
    assert int(SignatureType.CertPositive) == 0x13
    assert SignatureType(0x18) == SignatureType.SubkeyBinding
    assert SignatureType(0x7F).value == "other"
    assert len({SignatureType.Text, SignatureType(1)}) == 1

    assert SignatureVersion(4) == SignatureVersion.V4
    assert int(SignatureVersion.V6) == 6
    assert SignatureVersion.V4 < SignatureVersion.V6

    assert DataMode.Utf8.value == "utf8"
    assert int(DataMode.Binary) == ord("b")
    assert DataMode(ord("t")) == DataMode.Text

    assert RevocationKeyClass.Default.value == "default"
    assert RevocationKeyClass.Sensitive.id == 0xC0
    assert str(RevocationKeyClass.Sensitive) == "sensitive"
    assert RevocationKeyClass.Default != RevocationKeyClass.Sensitive


def test_designated_revoker_key_exposes_typed_signature_metadata() -> None:
    public_key, _ = SignedPublicKey.from_armor(
        read_fixture_text("designated-revoker.pub.asc")
    )
    direct = public_key.details.direct_signatures[0]
    revocation_key = direct.revocation_key()

    assert direct.typ() == SignatureType.Key
    assert direct.version() == SignatureVersion.V4
    assert revocation_key is not None
    assert revocation_key.class_ == RevocationKeyClass.Default
    assert revocation_key.algorithm == PublicKeyAlgorithm.RSA
    assert revocation_key.fingerprint == bytes.fromhex(
        "0ee5be979282d80b9f7540f1ccd2ed94d21739e9"
    )

    user = public_key.details.users[0]
    certification = user.signatures[0]
    assert isinstance(user.id, UserId)
    assert user.id.as_str() == public_key.user_ids[0]
    assert user.id.id == public_key.user_ids[0].encode()
    assert certification.typ() == SignatureType.CertPositive
    assert certification.hash_alg() == HashAlgorithm.Sha1
    assert certification.key_expiration_time() == ExpirationDuration.from_days(7)
    assert certification.issuer_key_id() == [public_key.legacy_key_id]
    assert certification.created() is not None
    assert public_key.algorithm == PublicKeyAlgorithm.RSA
    assert public_key.version == KeyVersion.V4


def test_public_key_encrypted_session_key_identifiers_follow_packet_version() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    public_key = secret_key.to_public_key()
    subkey = public_key.public_subkeys[0].key
    session_key = bytes(range(16))

    v3 = encrypt_session_key_to_recipient(
        session_key, public_key, version="seipd-v1", symmetric_algorithm="aes128"
    )
    assert v3.version == PkeskVersion.V3
    assert v3.id == subkey.legacy_key_id
    assert v3.id.is_wildcard() is False
    assert v3.algorithm == subkey.algorithm
    with pytest.raises(Error):
        v3.fingerprint

    anonymous_v3 = encrypt_session_key_to_recipient(
        session_key,
        public_key,
        version="seipd-v1",
        symmetric_algorithm="aes128",
        anonymous_recipient=True,
    )
    assert anonymous_v3.id == KeyId.WILDCARD
    assert anonymous_v3.recipient_is_anonymous is True

    v6 = encrypt_session_key_to_recipient(
        session_key, public_key, version="seipd-v2", symmetric_algorithm="aes128"
    )
    assert v6.version == PkeskVersion.V6
    assert v6.fingerprint == subkey.fingerprint
    with pytest.raises(Error):
        v6.id


def test_packet_values_expose_typed_algorithms() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)

    signed = (
        MessageBuilder.from_bytes("", b"signed payload")
        .sign(secret_key, None, HashAlgorithm.Sha512)
        .to_vec()
    )
    one_pass = next(
        packet.value
        for packet in PacketParser(signed)
        if packet.header.tag == Tag.OnePassSignature
    )
    assert isinstance(one_pass, OnePassSignature)
    assert one_pass.hash_algorithm == HashAlgorithm.Sha512
    assert one_pass.public_key_algorithm == secret_key.algorithm
    assert one_pass.typ == SignatureType.Binary

    compressed = Packet.from_bytes(
        MessageBuilder.from_bytes("", b"compressed payload")
        .compression(CompressionAlgorithm.ZLIB)
        .to_vec()
    )
    assert compressed.header.tag == Tag.CompressedData
    assert isinstance(compressed.value, CompressedData)
    assert compressed.value.compression_algorithm == CompressionAlgorithm.ZLIB


def test_literal_data_header_round_trips_into_message_builder() -> None:
    message = Message.from_bytes(
        MessageBuilder.from_bytes("", b"hello").data_mode("utf8").to_vec()
    )
    header = message.literal_data_header()

    assert header is not None
    assert header.mode == DataMode.Utf8
    assert header.created == Timestamp.from_secs(int(header.created))
    assert message.literal_mode() == header.mode

    rebuilt = Message.from_bytes(
        MessageBuilder.from_bytes("", b"hello").data_mode(header.mode).to_vec()
    )
    assert rebuilt.literal_mode() == DataMode.Utf8

    assert (
        UserId.from_str("alice", PacketHeaderVersion.old()).to_bytes()
        == UserId.from_str("alice", "old").to_bytes()
    )
    assert (
        UserId.from_str("alice").to_bytes()
        == UserId.from_str("alice", PacketHeaderVersion.new()).to_bytes()
    )


def test_user_id_compares_hashes_and_renders_by_value() -> None:
    public_key, _ = SignedPublicKey.from_armor(
        read_fixture_text("designated-revoker.pub.asc")
    )
    first = public_key.details.users[0].id
    second = public_key.details.users[0].id

    assert first is not second
    assert first == second
    assert len({first, second}) == 1
    assert str(first) == public_key.user_ids[0]
    assert repr(first).startswith("UserId(")
    assert first != UserId.from_str("someone else")
    assert UserId.from_str("alice") == UserId.from_str("alice")
    assert hash(UserId.from_str("alice")) == hash(UserId.from_str("alice"))
    assert str(UserId.from_str("alice")) == "alice"


@pytest.mark.parametrize(
    ("left", "right"),
    [
        (SignatureType.Binary, SignatureType.Text),
        (DataMode.Binary, DataMode.Text),
        (RevocationKeyClass.Default, RevocationKeyClass.Sensitive),
        (HashAlgorithm.Sha1, HashAlgorithm.Sha256),
        (PublicKeyAlgorithm.RSA, PublicKeyAlgorithm.DSA),
        (Tag.PublicKey, Tag.Signature),
        (ExpirationDuration.from_days(1), ExpirationDuration.from_days(2)),
        (UserId.from_str("a"), UserId.from_str("b")),
    ],
)
def test_unordered_value_types_reject_ordering(left: Any, right: Any) -> None:
    assert left != right
    for compare in (operator.lt, operator.le, operator.gt, operator.ge):
        with pytest.raises(TypeError):
            compare(left, right)


def test_anonymous_recipient_is_honoured_for_every_recipient_shape() -> None:
    secret_key, _ = SignedSecretKey.from_armor(SECRET_KEY)
    subkey_recipient = secret_key.to_public_key().public_subkeys[0]
    primary_only_recipient = (
        SecretKeyParamsBuilder()
        .version(4)
        .key_type(KeyType.rsa(2048))
        .can_certify(True)
        .can_sign(True)
        .can_encrypt(EncryptionCaps.all())
        .primary_user_id("rsa")
        .generate()
        .to_public_key()
    )
    assert primary_only_recipient.public_subkeys == []

    for recipient in (subkey_recipient, primary_only_recipient):
        for version, packet_version in (
            ("seipd-v1", PkeskVersion.V3),
            ("seipd-v2", PkeskVersion.V6),
        ):
            anonymous = encrypt_session_key_to_recipient(
                bytes(range(16)),
                recipient,
                version=version,
                symmetric_algorithm="aes128",
                anonymous_recipient=True,
            )
            named = encrypt_session_key_to_recipient(
                bytes(range(16)),
                recipient,
                version=version,
                symmetric_algorithm="aes128",
            )
            assert anonymous.version == named.version == packet_version
            assert anonymous.recipient_is_anonymous is True
            assert named.recipient_is_anonymous is False
            assert (
                Packet.from_bytes(anonymous.to_bytes()).to_bytes()
                == anonymous.to_bytes()
            )


def test_expiration_duration_round_trips_through_bytes() -> None:
    for duration in (
        ExpirationDuration.no_expiration(),
        ExpirationDuration.from_secs(1),
        ExpirationDuration.from_days(365),
    ):
        assert ExpirationDuration.try_from_reader(duration.to_bytes()) == duration

    assert ExpirationDuration.try_from_reader(bytes(4)).as_secs() is None
    assert ExpirationDuration.try_from_reader(b"\x00\x00\x0e\x10").as_secs() == 3600
    with pytest.raises(Error):
        ExpirationDuration.try_from_reader(b"\x00\x00\x0e")


def test_message_builder_uses_upstream_parameter_names() -> None:
    armored = (
        MessageBuilder.from_bytes("payload.txt", b"hello")
        .seipd_v2(
            sym_alg=SymmetricKeyAlgorithm.AES256,
            aead=AeadAlgorithm.Ocb,
            chunk_size=ChunkSize.C64B,
        )
        .encrypt_with_password(s2k=StringToKey.argon2(1, 4, 21), password="hunter2")
        .to_armored_string()
    )
    message, _ = Message.from_armor(armored)
    encrypted_data = message.encrypted_data_packet()

    assert encrypted_data is not None
    assert encrypted_data.chunk_size == ChunkSize.C64B
    assert message.decrypt_with_password("hunter2").as_data_string() == "hello"

    legacy = (
        MessageBuilder.from_bytes("payload.txt", b"hello")
        .seipd_v1(sym_alg="aes128")
        .encrypt_with_password(s2k=StringToKey.iterated("sha256", 96), password="pw")
        .to_vec()
    )
    assert Message.from_bytes(legacy).decrypt_with_password("pw").as_data_vec() == (
        b"hello"
    )


def test_encrypted_data_chunk_size_round_trips_into_the_builder() -> None:
    def encrypted_chunk_size(chunk_size: Any) -> Any:
        builder = MessageBuilder.from_bytes("payload.bin", b"payload").seipd_v2(
            "aes128", "gcm", chunk_size
        )
        data = builder.encrypt_with_password(
            StringToKey.argon2(1, 4, 21), "pw"
        ).to_vec()
        encrypted_data = Message.from_bytes(data).encrypted_data_packet()
        assert encrypted_data is not None
        return encrypted_data.chunk_size

    default = encrypted_chunk_size(None)
    assert default == ChunkSize()
    assert int(default) == 6
    assert encrypted_chunk_size(10) == ChunkSize(10)
    assert encrypted_chunk_size(default) == default

    builder = MessageBuilder.from_bytes("payload.bin", b"payload")
    with pytest.raises(Error, match="unsupported chunk size"):
        builder.seipd_v2("aes128", "gcm", 17)
    with pytest.raises(TypeError, match="expected ChunkSize or int"):
        builder.seipd_v2("aes128", "gcm", cast(Any, "6"))


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        (lambda: KeyType.ecdsa(cast(Any, PublicKeyAlgorithm.Ed25519)), "ECCCurve"),
        (lambda: KeyType.ecdh(cast(Any, HashAlgorithm.Sha256)), "ECCCurve"),
        (
            lambda: MessageBuilder.from_bytes("", b"").seipd_v1(
                cast(Any, HashAlgorithm.Sha256)
            ),
            "SymmetricKeyAlgorithm",
        ),
        (
            lambda: MessageBuilder.from_bytes("", b"").seipd_v2(
                "aes256", cast(Any, SymmetricKeyAlgorithm.AES256)
            ),
            "AeadAlgorithm",
        ),
        (
            lambda: MessageBuilder.from_bytes("", b"").compression(
                cast(Any, HashAlgorithm.Sha256)
            ),
            "CompressionAlgorithm",
        ),
        (
            lambda: MessageBuilder.from_bytes("", b"").data_mode(
                cast(Any, SignatureType.Binary)
            ),
            "DataMode",
        ),
        (
            lambda: StringToKey.iterated(cast(Any, SymmetricKeyAlgorithm.AES256), 96),
            "HashAlgorithm",
        ),
        (
            lambda: SecretKeyParamsBuilder().preferred_hash_algorithms(
                [cast(Any, CompressionAlgorithm.ZLIB)]
            ),
            "HashAlgorithm",
        ),
        (
            lambda: encrypt_session_key_with_password(
                bytes(16), "pw", symmetric_algorithm=cast(Any, 9)
            ),
            "SymmetricKeyAlgorithm",
        ),
    ],
)
def test_inputs_reject_typed_values_of_another_kind(call: Any, expected: str) -> None:
    with pytest.raises(TypeError, match=f"expected {expected} or str"):
        call()


def test_inputs_accept_the_matching_class_or_its_name() -> None:
    assert repr(KeyType.ecdsa(ECCCurve.P256)) == repr(KeyType.ecdsa("p256"))
    assert StringToKey.iterated(HashAlgorithm.Sha256, 96).hash_alg == (
        StringToKey.iterated("sha256", 96).hash_alg
    )

    unknown_hash = HashAlgorithm(99)
    assert StringToKey.iterated(unknown_hash, 96).hash_alg == unknown_hash

    builder = MessageBuilder.from_bytes("", b"payload")
    builder.data_mode(DataMode.Utf8).compression(CompressionAlgorithm.ZLIB)
    with pytest.raises(Error, match="unsupported data mode"):
        builder.data_mode(DataMode.Text)
    with pytest.raises(Error, match="unsupported hash algorithm"):
        StringToKey.iterated(cast(Any, "sha-unknown"), 96)


def test_ecdsa_signature_with_a_hash_shorter_than_the_curve_is_rejected() -> None:
    public_key, _ = SignedPublicKey.from_armor(
        read_fixture_text("ecdsa-weak-hash/p384.pub.asc")
    )
    strong, _ = DetachedSignature.from_armor(
        read_fixture_text("ecdsa-weak-hash/hello.sha384.sig.asc")
    )
    weak, _ = DetachedSignature.from_armor(
        read_fixture_text("ecdsa-weak-hash/hello.sha256.sig.asc")
    )

    strong.verify(public_key, b"hello")
    with pytest.raises(Error, match="hash algorithm Sha256 is too weak for key P384"):
        weak.verify(public_key, b"hello")
