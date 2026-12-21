use std::{
    collections::BTreeMap,
    io::{Cursor, Read},
};

use pgp::{
    armor::Dearmor as PgpDearmor,
    composed::{
        ArmorOptions as PgpArmorOptions, CleartextSignedMessage as PgpCleartextSignedMessage,
        Deserializable, DetachedSignature as PgpDetachedSignature, DsaKeySize as PgpDsaKeySize,
        EncryptionCaps as PgpEncryptionCaps, FullSignaturePacket, KeyType as PgpKeyType,
        Message as PgpMessage, MessageBuilder as PgpMessageBuilder,
        PlainSessionKey as PgpPlainSessionKey, RawSessionKey as PgpRawSessionKey,
        SecretKeyParams as PgpSecretKeyParams, SecretKeyParamsBuilder as PgpSecretKeyParamsBuilder,
        SignedPublicKey as PgpSignedPublicKey, SignedPublicSubKey as PgpSignedPublicSubKey,
        SignedSecretKey as PgpSignedSecretKey, SignedSecretSubKey as PgpSignedSecretSubKey,
        SubkeyParams as PgpSubkeyParams, SubkeyParamsBuilder as PgpSubkeyParamsBuilder,
    },
    crypto::{
        aead::{AeadAlgorithm as PgpAeadAlgorithm, ChunkSize as PgpChunkSize},
        ecc_curve::ECCCurve as PgpEccCurve,
        hash::HashAlgorithm as PgpHashAlgorithm,
        public_key::PublicKeyAlgorithm as PgpPublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm as PgpSymmetricKeyAlgorithm,
    },
    packet::{
        DataMode as PgpDataMode, Features as PgpFeatures, ImageHeader as PgpImageHeader,
        ImageHeaderV1 as PgpImageHeaderV1, KeyFlags as PgpKeyFlags, Notation as PgpNotation,
        Packet as PgpPacket, PacketHeader as PgpPacketHeader, PacketParser as PgpPacketParser,
        PacketTrait, PublicKeyEncryptedSessionKey as PgpPublicKeyEncryptedSessionKey,
        Signature as PgpSignature, SignatureType as PgpSignatureType,
        SignatureVersion as PgpSignatureVersion, SignatureVersionSpecific,
        SymEncryptedProtectedDataConfig as PgpSymEncryptedProtectedDataConfig,
        SymKeyEncryptedSessionKey as PgpSymKeyEncryptedSessionKey,
        UserAttribute as PgpUserAttribute, UserAttributeType as PgpUserAttributeType,
    },
    ser::Serialize,
    types::{
        CompressionAlgorithm as PgpCompressionAlgorithm, EcdsaPublicParams as PgpEcdsaPublicParams,
        EddsaLegacyPublicParams as PgpEddsaLegacyPublicParams, KeyDetails, KeyId as PgpKeyId,
        KeyVersion as PgpKeyVersion, PacketHeaderVersion as PgpPacketHeaderVersion,
        PacketLength as PgpPacketLength, Password, PublicParams as PgpPublicParams,
        RevocationKey as PgpRevocationKey, RevocationKeyClass as PgpRevocationKeyClass,
        S2kParams as PgpS2kParams, SecretParams as PgpSecretParams, StringToKey as PgpStringToKey,
        Tag as PgpTag, Timestamp as PgpTimestamp,
    },
};
use pyo3::{
    basic::CompareOp,
    prelude::*,
    types::{PyModule, PyModuleMethods},
};
use rand::RngExt;

type Headers = BTreeMap<String, Vec<String>>;

mod armor;
mod composed;
mod conversions;
mod crypto;
mod errors;
mod info;
mod packet;
mod ser;
mod serialization;
mod types;
mod util;

pub(crate) use errors::{Error, to_py_err};

#[pymodule]
pub(crate) fn _openpgp(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("VERSION", env!("CARGO_PKG_VERSION"))?;
    let error_type = module.py().get_type::<Error>();
    error_type.setattr("code", "BINDING")?;
    module.add("Error", &error_type)?;
    module.add_class::<armor::PKCS1Type>()?;
    module.add_class::<armor::BlockType>()?;
    module.add_class::<armor::ArmorCrc24Status>()?;
    module.add_class::<armor::DearmorOptions>()?;
    module.add_class::<armor::Dearmor>()?;
    let armor_module = PyModule::new(module.py(), "openpgp.armor")?;
    module.add(
        "armor_write",
        wrap_pyfunction!(armor::armor_write, &armor_module)?,
    )?;
    module.add_class::<crypto::HashAlgorithm>()?;
    module.add_class::<crypto::SymmetricKeyAlgorithm>()?;
    module.add_class::<crypto::AeadAlgorithm>()?;
    module.add_class::<crypto::ChunkSize>()?;
    module.add_class::<crypto::PublicKeyAlgorithm>()?;
    module.add_class::<crypto::ECCCurve>()?;
    module.add_class::<crypto::CompressionAlgorithm>()?;
    let ser_module = PyModule::new(module.py(), "openpgp.ser")?;
    module.add("serialize", wrap_pyfunction!(ser::serialize, &ser_module)?)?;
    module.add(
        "serialize_write_len",
        wrap_pyfunction!(ser::serialize_write_len, &ser_module)?,
    )?;
    module.add(
        "serialize_write",
        wrap_pyfunction!(ser::serialize_write, &ser_module)?,
    )?;
    module.add_class::<composed::ArmorOptions>()?;
    module.add_class::<composed::MessageBuilder>()?;
    module.add_class::<composed::EncryptionCaps>()?;
    module.add_class::<types::PacketHeaderVersion>()?;
    module.add_class::<composed::KeyType>()?;
    module.add_class::<types::StringToKey>()?;
    module.add_class::<types::S2kParams>()?;
    module.add_class::<types::ExpirationDuration>()?;
    module.add_class::<types::Timestamp>()?;
    module.add_class::<types::KeyVersion>()?;
    module.add_class::<types::PkeskVersion>()?;
    module.add_class::<types::SkeskVersion>()?;
    module.add_class::<types::Fingerprint>()?;
    module.add_class::<types::KeyId>()?;
    module.add_class::<types::Mpi>()?;
    module.add_class::<types::PacketLength>()?;
    module.add_class::<types::Tag>()?;
    module.add_class::<types::RevocationKeyClass>()?;
    module.add_class::<types::EcdhKdfType>()?;
    module.add_class::<types::EcdhPublicParamsCurve>()?;
    module.add_class::<composed::SubkeyParams>()?;
    module.add_class::<composed::SubkeyParamsBuilder>()?;
    module.add_class::<composed::SecretKeyParams>()?;
    module.add_class::<composed::SecretKeyParamsBuilder>()?;
    module.add_class::<types::PublicParams>()?;
    module.add_class::<types::RsaPublicKey>()?;
    module.add_class::<types::DsaPublicKey>()?;
    module.add_class::<types::RsaPublicParams>()?;
    module.add_class::<types::DsaPublicParams>()?;
    module.add_class::<types::EcdsaPublicParams>()?;
    module.add_class::<types::EcdhPublicParams>()?;
    module.add_class::<types::ElgamalPublicParams>()?;
    module.add_class::<types::EdDsaLegacyPublicParams>()?;
    module.add_class::<types::Ed25519PublicParams>()?;
    module.add_class::<types::X25519PublicParams>()?;
    module.add_class::<types::X448PublicParams>()?;
    module.add_class::<types::Ed448PublicParams>()?;
    module.add_class::<types::MlKem768X25519PublicParams>()?;
    module.add_class::<types::MlKem1024X448PublicParams>()?;
    module.add_class::<types::MlDsa65Ed25519PublicParams>()?;
    module.add_class::<types::MlDsa87Ed448PublicParams>()?;
    module.add_class::<types::SlhDsaShake128sPublicParams>()?;
    module.add_class::<types::SlhDsaShake128fPublicParams>()?;
    module.add_class::<types::SlhDsaShake256sPublicParams>()?;
    module.add_class::<types::UnknownPublicParams>()?;
    module.add_class::<packet::PublicKey>()?;
    module.add_class::<packet::PublicSubkey>()?;
    module.add_class::<packet::SecretKey>()?;
    module.add_class::<packet::SecretSubkey>()?;
    module.add_class::<packet::Signature>()?;
    module.add_class::<packet::SignatureType>()?;
    module.add_class::<packet::SignatureVersion>()?;
    module.add_class::<packet::DataMode>()?;
    module.add_class::<packet::PacketHeader>()?;
    module.add_class::<packet::Packet>()?;
    module.add_class::<packet::PacketParser>()?;
    module.add_class::<packet::CompressedData>()?;
    module.add_class::<packet::LiteralData>()?;
    module.add_class::<packet::Marker>()?;
    module.add_class::<packet::ModDetectionCode>()?;
    module.add_class::<packet::OnePassSignature>()?;
    module.add_class::<packet::Padding>()?;
    module.add_class::<packet::Trust>()?;
    module.add_class::<packet::UserId>()?;
    module.add_class::<composed::SignedUser>()?;
    module.add_class::<composed::SignedUserAttribute>()?;
    module.add_class::<composed::SignedKeyDetails>()?;
    module.add_class::<composed::SignedPublicSubKey>()?;
    module.add_class::<composed::SignedSecretSubKey>()?;
    module.add_class::<composed::SignedPublicKey>()?;
    module.add_class::<composed::SignedSecretKey>()?;
    module.add_class::<packet::PublicKeyEncryptedSessionKey>()?;
    module.add_class::<packet::SymKeyEncryptedSessionKey>()?;
    module.add_class::<packet::EncryptedDataPacket>()?;
    module.add_class::<packet::SymEncryptedData>()?;
    module.add_class::<packet::SymEncryptedProtectedData>()?;
    module.add_class::<packet::GnupgAeadData>()?;
    module.add_class::<composed::Message>()?;
    module.add_class::<composed::DecryptedMessage>()?;
    module.add_class::<composed::messages::LiteralDataHeader>()?;
    module.add_class::<composed::LiteralMessage>()?;
    module.add_class::<composed::messages::CompressedMessage>()?;
    module.add_class::<composed::SignedMessage>()?;
    module.add_class::<composed::EncryptedMessage>()?;
    module.add_class::<composed::DecryptedLiteralMessage>()?;
    module.add_class::<composed::DecryptedCompressedMessage>()?;
    module.add_class::<composed::DecryptedSignedMessage>()?;
    module.add_class::<info::KeyFlags>()?;
    module.add_class::<info::UserAttribute>()?;
    module.add_class::<info::Features>()?;
    module.add_class::<info::Notation>()?;
    module.add_class::<info::RevocationKey>()?;
    module.add_class::<composed::DetachedSignature>()?;
    module.add_class::<composed::CleartextSignedMessage>()?;
    util::register(module)?;
    Ok(())
}
