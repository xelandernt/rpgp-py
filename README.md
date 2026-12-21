# rpgp-py

[![Supported versions](https://img.shields.io/pypi/v/rpgp-py
)](https://pypi.org/project/rpgp-py/)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/rpgp-py?period=monthly&units=ABBREVIATION&left_color=BLACK&right_color=GREEN&left_text=downloads%2Fmonth)](https://pepy.tech/projects/rpgp-py)
[![GitHub stars](https://img.shields.io/github/stars/xelandernt/rpgp-py)](https://github.com/xelandernt/rpgp-py/stargazers)
[![pyrefly](https://img.shields.io/endpoint?url=https://pyrefly.org/badge.json)](https://github.com/facebook/pyrefly)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Selected native Python bindings for [`rPGP`](https://github.com/rpgp/rpgp),
exposed as the `openpgp` package.

## Installation

```bash
pip install rpgp-py
```

Requires Python 3.10 or newer.

## API layout

Exposed rPGP types live in the namespace that matches their upstream Rust
module. The upstream documentation is therefore useful for the exposed names
and their OpenPGP semantics, but this package is not a complete projection of
every rPGP module or trait.

| Python namespace   | Purpose                                                                                                                  |
|--------------------|--------------------------------------------------------------------------------------------------------------------------|
| `openpgp.armor`    | Native rPGP ASCII armor reader, writer, block types, and CRC status.                                                     |
| `openpgp.composed` | Transferable keys, messages, signatures, message builders, and key-generation builders.                                  |
| `openpgp.packet`   | Packet-shaped objects such as key packets, signatures, session-key packets, features, flags, and encrypted data packets. |
| `openpgp.types`    | Public-parameter objects, S2K configuration, packet header versions, and shared type helpers.                            |
| `openpgp.crypto`   | Crypto algorithm namespaces.                                                                                             |
| `openpgp.errors`   | The native rPGP binding exception.                                                                                       |
| `openpgp.ser`      | Native serialization helpers corresponding to rPGP's `Serialize` trait.                                                  |
| `openpgp.util`     | Binding-specific helper functions built on top of the Rust-shaped API.                                                   |


## Functionality

`rpgp-py` can:

- parse armored and binary public keys, secret keys, detached signatures, and
  OpenPGP messages,
- inspect transferable key details, users, subkeys, signatures, packet versions,
  key flags, features, public parameters, and S2K metadata,
- verify key bindings, signed messages, detached signatures, and cleartext
  signatures,
- build signed, compressed, password-encrypted, and recipient-encrypted
  messages,
- decrypt messages with secret keys, passwords, or caller-supplied session keys,
- generate modern OpenPGP key material, including v6 Ed25519/X25519 keys,
- generate and use post-quantum keys from RFC 9980: ML-KEM+ECC encryption
  subkeys, and ML-DSA+EdDSA and SLH-DSA signing keys,
- use RFC 9580-era features exposed by rPGP, including SEIPD v2, OCB, and
  Argon2 S2K,
- parse and serialize individual native packet values and verify individual
  key and subkey signature packets,
- use native armor, error, serialization, value-type, and algorithm bindings,
- use convenience helpers from `openpgp.util` when you want one-call signing or
  encryption.

## Usage

### Parse and inspect keys

```python
from openpgp.composed import SignedPublicKey, SignedSecretKey

public_key, headers = SignedPublicKey.from_armor(public_key_armor)
secret_key, _ = SignedSecretKey.from_armor(secret_key_armor)

public_key.verify_bindings()
secret_key.verify_bindings()

assert secret_key.to_public_key().fingerprint == public_key.fingerprint
assert public_key.primary_key.fingerprint == public_key.fingerprint
assert public_key.details.users[0].id.as_str() == public_key.user_ids[0]

for signed_subkey in public_key.public_subkeys:
    print(signed_subkey.key.fingerprint)
    print(signed_subkey.signatures[0].typ())

params = public_key.public_params
print(params.kind)
```

### Sign and verify a message

```python
from openpgp.composed import Message, MessageBuilder
from openpgp.crypto.hash import HashAlgorithm
from openpgp.packet import SignatureType

armored = (
    MessageBuilder.from_bytes("message.txt", b"hello world")
    .sign(secret_key, None, "sha256")
    .to_armored_string()
)

message, _ = Message.from_armor(armored)
signature = message.verify(public_key)

assert signature.hash_alg() == HashAlgorithm.Sha256
assert signature.typ() == SignatureType.Binary
assert signature.issuer_fingerprint() == [public_key.fingerprint]
assert message.as_data_string() == "hello world"
```

### Create and verify a detached signature

```python
import os

from openpgp.composed import DetachedSignature
from openpgp.crypto.hash import HashAlgorithm


class SecureRandom:
    def randbytes(self, n: int) -> bytes:
        return os.urandom(n)


signature = DetachedSignature.sign_binary_data(
    SecureRandom(),
    secret_key,
    None,
    "sha512",
    b"payload",
)

signature.verify(public_key, b"payload")
assert signature.signature.hash_alg() == HashAlgorithm.Sha512
```

### Work with cleartext signatures

```python
from openpgp.composed import CleartextSignedMessage

cleartext = CleartextSignedMessage.sign("hello\n-world\n", secret_key)
armored = cleartext.to_armored()

reparsed, _ = CleartextSignedMessage.from_armor(armored)
reparsed.verify(public_key)

assert reparsed.signed_text() == "hello\r\n-world\r\n"
assert reparsed.signature_count() == 1
```

### Encrypt to a recipient

```python
from openpgp.composed import Message, MessageBuilder

armored = (
    MessageBuilder.from_bytes("secret.txt", b"secret payload")
    .seipd_v2("aes256", "ocb")
    .encrypt_to_key(public_key)
    .to_armored_string()
)

message, _ = Message.from_armor(armored)
decrypted = message.decrypt(None, secret_key)

assert decrypted.as_data_vec() == b"secret payload"
```

For anonymous recipients or multi-recipient messages, keep chaining recipient
operations:

```python
armored = (
    MessageBuilder.from_bytes("shared.txt", b"shared payload")
    .seipd_v2("aes256", "ocb")
    .encrypt_to_key_anonymous(first_public_key)
    .encrypt_to_key(second_public_key)
    .to_armored_string()
)
```

### Encrypt with a password

```python
from openpgp.composed import Message, MessageBuilder
from openpgp.types import StringToKey

armored = (
    MessageBuilder.from_bytes("", b"password protected")
    .seipd_v2("aes256", "ocb")
    .encrypt_with_password(StringToKey.argon2(1, 4, 21), "hunter2")
    .to_armored_string()
)

message, _ = Message.from_armor(armored)
decrypted = message.decrypt_with_password("hunter2")

assert decrypted.as_data_string() == "password protected"
```

### Inspect encrypted packets and use a session key

```python
from openpgp.composed import Message, MessageBuilder

session_key = bytes(range(16))
message_bytes = (
    MessageBuilder.from_bytes("", b"packet payload")
    .seipd_v2("aes128", "ocb")
    .set_session_key(session_key)
    .encrypt_to_key(public_key)
    .to_vec()
)

message = Message.from_bytes(message_bytes)
pkesk = message.public_key_encrypted_session_key_packets()[0]
edata = message.encrypted_data_packet()

assert pkesk.recipient_is_anonymous is False
assert edata.kind == "seipd-v2"
assert message.decrypt_with_session_key(session_key).as_data_vec() == b"packet payload"
```

### Generate key material

```python
from openpgp.composed import (
    EncryptionCaps,
    KeyType,
    SecretKeyParamsBuilder,
    SubkeyParamsBuilder,
)
from openpgp.crypto.public_key import PublicKeyAlgorithm
from openpgp.types import KeyVersion, PacketHeaderVersion, S2kParams, StringToKey

secret_key = (
    SecretKeyParamsBuilder()
    .version(6)
    .key_type(KeyType.ed25519())
    .packet_version(PacketHeaderVersion.new())
    .can_certify(True)
    .can_sign(True)
    .feature_seipd_v2(True)
    .primary_user_id("Me <me@example.com>")
    .passphrase("hunter2")
    .s2k(S2kParams.aead("aes256", "ocb", StringToKey.argon2(3, 4, 16)))
    .subkey(
        SubkeyParamsBuilder()
        .version(6)
        .key_type(KeyType.x25519())
        .packet_version(PacketHeaderVersion.new())
        .can_encrypt(EncryptionCaps.all())
        .build()
    )
    .generate()
)

public_key = secret_key.to_public_key()

secret_key.verify_bindings()
public_key.verify_bindings()

assert public_key.version == KeyVersion.V6
assert public_key.algorithm == PublicKeyAlgorithm.Ed25519
assert public_key.public_params.kind == "ed25519"
```

### Typed values

Getters return the same typed values as rPGP rather than plain strings and
integers. The typed values compare and hash by value, and convert to text or
numbers where that is meaningful. Continuing with the key generated above:

```python
from openpgp.crypto.public_key import PublicKeyAlgorithm
from openpgp.types import KeyVersion, Timestamp

assert public_key.algorithm == PublicKeyAlgorithm.Ed25519
assert public_key.algorithm.value == "ed25519"

assert public_key.version == KeyVersion.V6
assert int(public_key.version) == 6

assert str(public_key.fingerprint) == public_key.fingerprint.as_bytes().hex()
assert public_key.fingerprint in {public_key.fingerprint}

assert public_key.created_at == Timestamp.from_secs(int(public_key.created_at))
```

Inputs accept either the typed value or its name or number, so
`.version(6)` and `.version(KeyVersion.V6)` are equivalent, as are
`.sign(key, None, "sha256")` and `.sign(key, None, HashAlgorithm.Sha256)`.
Anything a getter returns can be passed back to the matching builder method.
A typed value of the wrong kind is rejected with `TypeError`: a parameter that
expects an `ECCCurve` does not accept a `PublicKeyAlgorithm`.

### Generate post-quantum keys

The RFC 9980 algorithms from rPGP's `pqc` feature are always enabled:

| `KeyType`                      | `PublicKeyAlgorithm` | Use        |
|--------------------------------|----------------------|------------|
| `KeyType.ml_kem768_x25519()`   | `MlKem768X25519`     | encryption |
| `KeyType.ml_kem1024_x448()`    | `MlKem1024X448`      | encryption |
| `KeyType.ml_dsa65_ed25519()`   | `MlDsa65Ed25519`     | signing    |
| `KeyType.ml_dsa87_ed448()`     | `MlDsa87Ed448`       | signing    |
| `KeyType.slh_dsa_shake128s()`  | `SlhDsaShake128s`    | signing    |
| `KeyType.slh_dsa_shake128f()`  | `SlhDsaShake128f`    | signing    |
| `KeyType.slh_dsa_shake256s()`  | `SlhDsaShake256s`    | signing    |

These algorithms require v6 keys, except ML-KEM-768+X25519, which is also
allowed as a v4 subkey.
Signatures made with the signing algorithms must use a hash with a digest of
at least 256 bits, such as `sha256`, `sha512`, `sha3-256`, or `sha3-512`.

```python
from openpgp.composed import (
    EncryptionCaps,
    KeyType,
    Message,
    MessageBuilder,
    SecretKeyParamsBuilder,
    SubkeyParamsBuilder,
)
from openpgp.crypto.public_key import PublicKeyAlgorithm

secret_key = (
    SecretKeyParamsBuilder()
    .version(6)
    .key_type(KeyType.ml_dsa65_ed25519())
    .can_certify(True)
    .can_sign(True)
    .primary_user_id("Me <me@example.com>")
    .subkey(
        SubkeyParamsBuilder()
        .version(6)
        .key_type(KeyType.ml_kem768_x25519())
        .can_encrypt(EncryptionCaps.all())
        .build()
    )
    .generate()
)
public_key = secret_key.to_public_key()

assert public_key.algorithm == PublicKeyAlgorithm.MlDsa65Ed25519
assert PublicKeyAlgorithm.MlDsa65Ed25519.is_pqc()
assert len(public_key.public_params.ml_dsa) == 1952

armored = (
    MessageBuilder.from_bytes("", b"post-quantum payload")
    .seipd_v2("aes256", "ocb")
    .sign(secret_key, None, "sha3-256")
    .encrypt_to_key(public_key.public_subkeys[0])
    .to_armored_string()
)

message, _ = Message.from_armor(armored)
decrypted = message.decrypt(None, secret_key)
decrypted.verify(public_key)

assert decrypted.as_data_vec() == b"post-quantum payload"
```

### Use convenience helpers

Use `openpgp.util` when you want compact helpers instead of manually building a
message pipeline:

```python
from openpgp.util import encrypt_message_to_recipient, sign_message

signed = sign_message(b"hello", secret_key)
encrypted = encrypt_message_to_recipient(b"secret", public_key)
```

The helper namespace also includes multi-signer, cleartext, byte-output,
multi-recipient, password-encryption, and session-key helpers.

## Migrating to 0.22

0.22 replaces flattened strings and integers with rPGP's typed values, and
renames a few getters to the upstream spelling. Old names are removed.

Comparisons against the old plain values no longer match and do not raise:
`signature.hash_alg() == "sha256"` and `key.fingerprint == "<hex>"` are now
simply `False`. Compare with the typed value, or convert first with `.value`,
`str()` or `int()`.

Parameters that take an algorithm, curve or data mode accept the matching
class or its name. Any other object, including a typed value of another kind,
now raises `TypeError` instead of being read through its `.value`.

| Before                                                                    | 0.22                                                                    |
|---------------------------------------------------------------------------|-------------------------------------------------------------------------|
| `types.Duration`                                                          | `types.ExpirationDuration` (`from_secs`, `from_days`, `no_expiration`)  |
| `Signature.key_expiration_time()` / `signature_expiration_time()` → `int` | → `ExpirationDuration`; use `.as_secs()`                                |
| `AeadAlgorithm.nonce_size()` / `iv_size()` → `int`                        | → `Optional[int]`                                                       |
| `key.fingerprint` → hex `str`                                             | → `Fingerprint`; use `str(key.fingerprint)`                             |
| `key.key_id` → hex `str`                                                  | `key.legacy_key_id` → `KeyId`                                           |
| `key.version` → `int`                                                     | → `KeyVersion`; use `int(key.version)`                                  |
| `key.created_at` → `int`                                                  | → `Timestamp`; use `.as_secs()`                                         |
| `key.public_key_algorithm` → `str`                                        | `key.algorithm` → `PublicKeyAlgorithm`; use `.value` for the name       |
| `Signature.version()` → `int`                                             | → `SignatureVersion`                                                    |
| `Signature.typ()` → `str`                                                 | → `SignatureType`                                                       |
| `Signature.hash_alg()` → `str`, `hash_algorithm()`                        | `hash_alg()` → `HashAlgorithm`                                          |
| `Signature.created()` → `int`                                             | → `Timestamp`                                                           |
| `Signature.issuer_key_id()` / `issuer_fingerprint()` → `list[str]`        | → `list[KeyId]` / `list[Fingerprint]`                                   |
| `Signature.preferred_*_algs()` → names                                    | → algorithm objects                                                     |
| `Signature.signers_userid()` → `str`                                      | → `bytes`                                                               |
| `SignedUser.id` → `str`, `SignedUser.user_id`                             | `SignedUser.id` → `UserId`; use `.as_str()`                             |
| `SignedUserAttribute.user_attribute`                                      | `SignedUserAttribute.attr`                                              |
| `RevocationKey.class_id`, `class_name`, `public_key_algorithm`            | `class_` → `RevocationKeyClass`, `algorithm` → `PublicKeyAlgorithm`     |
| `PacketHeader.version` → `str`, `tag` → `int`, `tag_type`                 | `version` → `PacketHeaderVersion`, `tag` → `Tag`                        |
| `PacketHeader.length_kind`, `length`                                      | `packet_length` → `PacketLength`                                        |
| `CompressedData.compression_algorithm` → `str`, `algorithm`               | `compression_algorithm` → `CompressionAlgorithm`                        |
| `OnePassSignature.hash_algorithm_type`, `public_key_algorithm_type`       | `hash_algorithm`, `public_key_algorithm` return the typed value         |
| `OnePassSignature.typ` → `str`                                            | → `SignatureType`                                                       |
| PKESK `version` → `int`                                                   | → `PkeskVersion`                                                        |
| PKESK `public_key_algorithm`, `algorithm` → optional                      | `algorithm` → `PublicKeyAlgorithm`; raises when the packet has none     |
| PKESK `recipient_key_id`                                                  | `id` → `KeyId` (`KeyId.WILDCARD` when anonymous); raises for v6 packets |
| PKESK `recipient_fingerprint`                                             | `fingerprint` → `Optional[Fingerprint]`; raises for v3 packets          |
| SKESK `version` → `int`                                                   | → `SkeskVersion`                                                        |
| SKESK `symmetric_algorithm`, `symmetric_algorithm_type`                   | `sym_algorithm` → `SymmetricKeyAlgorithm`                               |
| SKESK `aead_algorithm` → `str`, `aead_algorithm_type`                     | `aead_algorithm` → `AeadAlgorithm`                                      |
| SKESK `string_to_key`                                                     | `s2k`                                                                   |
| `EncryptedDataPacket.*_algorithm` → `str`, `*_algorithm_type`             | `symmetric_algorithm`, `aead_algorithm` return the typed value          |
| `StringToKey.hash_algorithm`, `hash_algorithm_type`                       | `hash_alg` → `HashAlgorithm`                                            |
| `S2kParams.symmetric_algorithm`, `symmetric_algorithm_type`               | `sym_alg` → `SymmetricKeyAlgorithm`                                     |
| `S2kParams.aead_algorithm`, `aead_algorithm_type`                         | `aead_mode` → `AeadAlgorithm`                                           |
| `S2kParams.string_to_key`                                                 | `s2k`                                                                   |
| `StringToKey.iterated(hash_algorithm=...)`                                | `StringToKey.iterated(hash_alg=...)`                                    |
| `S2kParams.cfb(symmetric_algorithm=, string_to_key=)`                     | `S2kParams.cfb(sym_alg=, s2k=)`                                         |
| `S2kParams.aead(symmetric_algorithm=, aead_algorithm=, string_to_key=)`   | `S2kParams.aead(sym_alg=, aead_mode=, s2k=)`                            |
| `EcdhPublicParams.hash` / `alg_sym` → `str`                               | → `HashAlgorithm` / `SymmetricKeyAlgorithm`                             |
| `LiteralDataHeader.mode` → `str`, `created` → `int`                       | → `DataMode`, `Timestamp`                                               |
| `Message.literal_mode()` / `DecryptedMessage.literal_mode()` → `str`      | → `DataMode`                                                            |
| `EncryptedDataPacket.chunk_size` → `int`                                  | → `ChunkSize`; use `int()` or `.as_byte_size()`                         |
| `MessageBuilder.seipd_v1(symmetric_algorithm=)`                           | `seipd_v1(sym_alg=)`                                                    |
| `MessageBuilder.seipd_v2(symmetric_algorithm=, aead_algorithm=)`          | `seipd_v2(sym_alg=, aead=)`; `chunk_size` takes `ChunkSize` or `int`    |
| `MessageBuilder.encrypt_with_password(string_to_key=)`                    | `encrypt_with_password(s2k=)`                                           |

## Reference documentation

- [`rPGP` on GitHub](https://github.com/rpgp/rpgp)
- [`pgp` crate API docs on docs.rs](https://docs.rs/pgp/latest/pgp/)
- [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580)


## Versioning

`rpgp-py` follows the major and minor version of the underlying `pgp` crate. The
patch version is incremented for Python-facing API changes and Rust-core build
updates such as dependency updates or bug fixes.

## Acknowledgements

Thanks to the [`rPGP`](https://github.com/rpgp/rpgp) contributors and
maintainers for the Rust OpenPGP implementation that powers this package.

## License

This repository is distributed under the [MIT License](LICENSE).
