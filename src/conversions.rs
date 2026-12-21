use crate::crypto::{
    AeadAlgorithm, ChunkSize, CompressionAlgorithm, ECCCurve, HashAlgorithm, SymmetricKeyAlgorithm,
};
use crate::packet::DataMode;
use crate::*;
use pyo3::{
    Borrowed,
    exceptions::PyTypeError,
    types::{PyAny, PyBool, PyInt},
};

macro_rules! typed_or_named_input {
    ($input:ident, $wrapper:ty, $upstream:ty, $from_name:path, $expected:literal) => {
        pub(crate) struct $input(pub(crate) $upstream);

        impl FromPyObject<'_, '_> for $input {
            type Error = PyErr;

            fn extract(object: Borrowed<'_, '_, PyAny>) -> Result<Self, Self::Error> {
                if let Ok(value) = object.extract::<PyRef<'_, $wrapper>>() {
                    return Ok(Self(value.inner));
                }
                match object.extract::<String>() {
                    Ok(name) => $from_name(&name).map(Self),
                    Err(_) => Err(PyTypeError::new_err($expected)),
                }
            }
        }
    };
}

typed_or_named_input!(
    HashAlgorithmInput,
    HashAlgorithm,
    PgpHashAlgorithm,
    hash_algorithm_from_name,
    "expected HashAlgorithm or str"
);
typed_or_named_input!(
    SymmetricKeyAlgorithmInput,
    SymmetricKeyAlgorithm,
    PgpSymmetricKeyAlgorithm,
    symmetric_algorithm_from_name,
    "expected SymmetricKeyAlgorithm or str"
);
typed_or_named_input!(
    AeadAlgorithmInput,
    AeadAlgorithm,
    PgpAeadAlgorithm,
    aead_algorithm_from_name,
    "expected AeadAlgorithm or str"
);
typed_or_named_input!(
    CompressionAlgorithmInput,
    CompressionAlgorithm,
    PgpCompressionAlgorithm,
    compression_algorithm_from_name,
    "expected CompressionAlgorithm or str"
);
typed_or_named_input!(
    DataModeInput,
    DataMode,
    PgpDataMode,
    data_mode_from_name,
    "expected DataMode or str"
);

pub(crate) struct EccCurveInput(pub(crate) PgpEccCurve);

impl FromPyObject<'_, '_> for EccCurveInput {
    type Error = PyErr;

    fn extract(object: Borrowed<'_, '_, PyAny>) -> Result<Self, Self::Error> {
        if let Ok(value) = object.extract::<PyRef<'_, ECCCurve>>() {
            return Ok(Self(value.inner.clone()));
        }
        match object.extract::<String>() {
            Ok(name) => curve_from_name(&name).map(Self),
            Err(_) => Err(PyTypeError::new_err("expected ECCCurve or str")),
        }
    }
}

pub(crate) struct ChunkSizeInput(pub(crate) PgpChunkSize);

impl FromPyObject<'_, '_> for ChunkSizeInput {
    type Error = PyErr;

    fn extract(object: Borrowed<'_, '_, PyAny>) -> Result<Self, Self::Error> {
        if let Ok(value) = object.extract::<PyRef<'_, ChunkSize>>() {
            return Ok(Self(value.inner));
        }
        if !object.is_instance_of::<PyInt>() {
            return Err(PyTypeError::new_err("expected ChunkSize or int"));
        }
        PgpChunkSize::try_from(object.extract::<u8>()?)
            .map(Self)
            .map_err(|_| to_py_err("unsupported chunk size; expected an integer between 0 and 16"))
    }
}

pub(crate) fn eq_richcmp(py: Python<'_>, equal: bool, op: CompareOp) -> Py<PyAny> {
    match op {
        CompareOp::Eq => PyBool::new(py, equal).to_owned().into_any().unbind(),
        CompareOp::Ne => PyBool::new(py, !equal).to_owned().into_any().unbind(),
        _ => py.NotImplemented(),
    }
}

pub(crate) fn py_hash(value: impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

pub(crate) fn password_from_option(password: Option<&str>) -> Password {
    match password {
        Some(password) if !password.is_empty() => password.into(),
        _ => Password::empty(),
    }
}

pub(crate) fn supported_key_version(version: PgpKeyVersion) -> PyResult<PgpKeyVersion> {
    match version {
        PgpKeyVersion::V4 | PgpKeyVersion::V6 => Ok(version),
        _ => Err(to_py_err("unsupported key version; expected 4 or 6")),
    }
}

pub(crate) fn hash_algorithm_from_name(name: &str) -> PyResult<PgpHashAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(PgpHashAlgorithm::from(value));
    }
    match name.as_str() {
        "none" => Ok(PgpHashAlgorithm::None),
        "md5" => Ok(PgpHashAlgorithm::Md5),
        "sha1" => Ok(PgpHashAlgorithm::Sha1),
        "ripemd160" => Ok(PgpHashAlgorithm::Ripemd160),
        "sha224" => Ok(PgpHashAlgorithm::Sha224),
        "sha256" => Ok(PgpHashAlgorithm::Sha256),
        "sha384" => Ok(PgpHashAlgorithm::Sha384),
        "sha512" => Ok(PgpHashAlgorithm::Sha512),
        "sha3-256" | "sha3_256" => Ok(PgpHashAlgorithm::Sha3_256),
        "sha3-512" | "sha3_512" => Ok(PgpHashAlgorithm::Sha3_512),
        "private10" => Ok(PgpHashAlgorithm::Private10),
        _ => Err(to_py_err("unsupported hash algorithm")),
    }
}

pub(crate) fn curve_from_name(name: &str) -> PyResult<PgpEccCurve> {
    match name.to_ascii_lowercase().as_str() {
        "curve25519" => Ok(PgpEccCurve::Curve25519Legacy),
        "ed25519" => Ok(PgpEccCurve::Ed25519Legacy),
        "p256" => Ok(PgpEccCurve::P256),
        "p384" => Ok(PgpEccCurve::P384),
        "p521" => Ok(PgpEccCurve::P521),
        "brainpoolp256r1" => Ok(PgpEccCurve::BrainpoolP256r1),
        "brainpoolp384r1" => Ok(PgpEccCurve::BrainpoolP384r1),
        "brainpoolp512r1" => Ok(PgpEccCurve::BrainpoolP512r1),
        "secp256k1" => Ok(PgpEccCurve::Secp256k1),
        _ => Err(to_py_err(
            "unsupported elliptic-curve name; expected 'curve25519', 'p256', 'p384', 'p521', 'brainpoolp256r1', 'brainpoolp384r1', 'brainpoolp512r1', or 'secp256k1'",
        )),
    }
}

pub(crate) fn dsa_key_size_from_bits(bits: u32) -> PyResult<PgpDsaKeySize> {
    match bits {
        1024 => Ok(PgpDsaKeySize::B1024),
        2048 => Ok(PgpDsaKeySize::B2048),
        3072 => Ok(PgpDsaKeySize::B3072),
        _ => Err(to_py_err(
            "unsupported DSA key size; expected 1024, 2048, or 3072 bits",
        )),
    }
}

pub(crate) fn curve_name(curve: &PgpEccCurve) -> &'static str {
    match curve {
        PgpEccCurve::Curve25519Legacy => "curve25519",
        PgpEccCurve::Ed25519Legacy => "ed25519",
        PgpEccCurve::P256 => "p256",
        PgpEccCurve::P384 => "p384",
        PgpEccCurve::P521 => "p521",
        PgpEccCurve::BrainpoolP256r1 => "brainpoolp256r1",
        PgpEccCurve::BrainpoolP384r1 => "brainpoolp384r1",
        PgpEccCurve::BrainpoolP512r1 => "brainpoolp512r1",
        PgpEccCurve::Secp256k1 => "secp256k1",
        PgpEccCurve::Unknown(_) => "unknown",
    }
}

pub(crate) fn key_type_name(key_type: &PgpKeyType) -> String {
    match key_type {
        PgpKeyType::Rsa(bits) => format!("rsa({bits})"),
        PgpKeyType::ECDH(curve) => format!("ecdh('{}')", curve_name(curve)),
        PgpKeyType::Ed25519Legacy => "ed25519_legacy".to_string(),
        PgpKeyType::ECDSA(curve) => format!("ecdsa('{}')", curve_name(curve)),
        PgpKeyType::Dsa(PgpDsaKeySize::B1024) => "dsa(1024)".to_string(),
        PgpKeyType::Dsa(PgpDsaKeySize::B2048) => "dsa(2048)".to_string(),
        PgpKeyType::Dsa(PgpDsaKeySize::B3072) => "dsa(3072)".to_string(),
        PgpKeyType::Ed25519 => "ed25519".to_string(),
        PgpKeyType::Ed448 => "ed448".to_string(),
        PgpKeyType::X25519 => "x25519".to_string(),
        PgpKeyType::X448 => "x448".to_string(),
        PgpKeyType::MlKem768X25519 => "ml_kem768_x25519".to_string(),
        PgpKeyType::MlKem1024X448 => "ml_kem1024_x448".to_string(),
        PgpKeyType::MlDsa65Ed25519 => "ml_dsa65_ed25519".to_string(),
        PgpKeyType::MlDsa87Ed448 => "ml_dsa87_ed448".to_string(),
        PgpKeyType::SlhDsaShake128s => "slh_dsa_shake128s".to_string(),
        PgpKeyType::SlhDsaShake128f => "slh_dsa_shake128f".to_string(),
        PgpKeyType::SlhDsaShake256s => "slh_dsa_shake256s".to_string(),
    }
}

pub(crate) fn data_mode_name(mode: PgpDataMode) -> String {
    match mode {
        PgpDataMode::Binary => "binary",
        PgpDataMode::Text => "text",
        PgpDataMode::Utf8 => "utf8",
        PgpDataMode::Mime => "mime",
        PgpDataMode::Other(_) => "other",
    }
    .to_string()
}

pub(crate) fn normalized_algorithm_name(value: impl std::fmt::Debug) -> String {
    format!("{value:?}").to_ascii_lowercase().replace('_', "-")
}

pub(crate) fn packet_header_version_name(version: PgpPacketHeaderVersion) -> &'static str {
    match version {
        PgpPacketHeaderVersion::Old => "old",
        PgpPacketHeaderVersion::New => "new",
    }
}

pub(crate) fn string_to_key_kind_name(value: &PgpStringToKey) -> &'static str {
    match value {
        PgpStringToKey::Simple { .. } => "simple",
        PgpStringToKey::Salted { .. } => "salted",
        PgpStringToKey::Reserved { .. } => "reserved",
        PgpStringToKey::IteratedAndSalted { .. } => "iterated-salted",
        PgpStringToKey::Argon2 { .. } => "argon2",
        PgpStringToKey::Private { .. } => "private",
        PgpStringToKey::Other { .. } => "other",
    }
}

pub(crate) fn s2k_usage_name(value: &PgpS2kParams) -> &'static str {
    match value {
        PgpS2kParams::Unprotected => "unprotected",
        PgpS2kParams::LegacyCfb { .. } => "legacy-cfb",
        PgpS2kParams::Aead { .. } => "aead",
        PgpS2kParams::Cfb { .. } => "cfb",
        PgpS2kParams::MalleableCfb { .. } => "malleable-cfb",
    }
}

#[derive(Clone, Copy)]
pub(crate) enum EncryptionVersion {
    SeipdV1,
    SeipdV2,
}

pub(crate) fn encryption_version_from_name(name: &str) -> PyResult<EncryptionVersion> {
    match name.to_ascii_lowercase().as_str() {
        "seipd-v1" => Ok(EncryptionVersion::SeipdV1),
        "seipd-v2" => Ok(EncryptionVersion::SeipdV2),
        _ => Err(to_py_err(
            "unsupported encryption container; expected 'seipd-v1' or 'seipd-v2'",
        )),
    }
}

pub(crate) fn symmetric_algorithm_from_name(name: &str) -> PyResult<PgpSymmetricKeyAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(PgpSymmetricKeyAlgorithm::from(value));
    }
    match name.as_str() {
        "plaintext" => Ok(PgpSymmetricKeyAlgorithm::Plaintext),
        "idea" => Ok(PgpSymmetricKeyAlgorithm::IDEA),
        "triple-des" | "tripledes" => Ok(PgpSymmetricKeyAlgorithm::TripleDES),
        "cast5" => Ok(PgpSymmetricKeyAlgorithm::CAST5),
        "blowfish" => Ok(PgpSymmetricKeyAlgorithm::Blowfish),
        "aes128" => Ok(PgpSymmetricKeyAlgorithm::AES128),
        "aes192" => Ok(PgpSymmetricKeyAlgorithm::AES192),
        "aes256" => Ok(PgpSymmetricKeyAlgorithm::AES256),
        "twofish" => Ok(PgpSymmetricKeyAlgorithm::Twofish),
        "camellia128" => Ok(PgpSymmetricKeyAlgorithm::Camellia128),
        "camellia192" => Ok(PgpSymmetricKeyAlgorithm::Camellia192),
        "camellia256" => Ok(PgpSymmetricKeyAlgorithm::Camellia256),
        "private10" => Ok(PgpSymmetricKeyAlgorithm::Private10),
        _ => Err(to_py_err("unsupported symmetric algorithm")),
    }
}

pub(crate) fn aead_algorithm_from_name(name: &str) -> PyResult<PgpAeadAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(PgpAeadAlgorithm::from(value));
    }
    match name.as_str() {
        "none" => Ok(PgpAeadAlgorithm::None),
        "eax" => Ok(PgpAeadAlgorithm::Eax),
        "ocb" => Ok(PgpAeadAlgorithm::Ocb),
        "gcm" => Ok(PgpAeadAlgorithm::Gcm),
        "private-100" => Ok(PgpAeadAlgorithm::Private100),
        "private-101" => Ok(PgpAeadAlgorithm::Private101),
        "private-102" => Ok(PgpAeadAlgorithm::Private102),
        "private-103" => Ok(PgpAeadAlgorithm::Private103),
        "private-104" => Ok(PgpAeadAlgorithm::Private104),
        "private-105" => Ok(PgpAeadAlgorithm::Private105),
        "private-106" => Ok(PgpAeadAlgorithm::Private106),
        "private-107" => Ok(PgpAeadAlgorithm::Private107),
        "private-108" => Ok(PgpAeadAlgorithm::Private108),
        "private-109" => Ok(PgpAeadAlgorithm::Private109),
        "private-110" => Ok(PgpAeadAlgorithm::Private110),
        _ => Err(to_py_err("unsupported AEAD algorithm")),
    }
}

pub(crate) fn compression_algorithm_from_name(name: &str) -> PyResult<PgpCompressionAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(PgpCompressionAlgorithm::from(value));
    }
    match name.as_str() {
        "uncompressed" => Ok(PgpCompressionAlgorithm::Uncompressed),
        "zip" => Ok(PgpCompressionAlgorithm::ZIP),
        "zlib" => Ok(PgpCompressionAlgorithm::ZLIB),
        "bzip2" => Ok(PgpCompressionAlgorithm::BZip2),
        "private10" => Ok(PgpCompressionAlgorithm::Private10),
        _ => Err(to_py_err("unsupported compression algorithm")),
    }
}

pub(crate) fn data_mode_from_name(name: &str) -> PyResult<PgpDataMode> {
    match name.to_ascii_lowercase().as_str() {
        "binary" => Ok(PgpDataMode::Binary),
        "text" => Ok(PgpDataMode::Text),
        "utf8" | "utf-8" => Ok(PgpDataMode::Utf8),
        "mime" => Ok(PgpDataMode::Mime),
        _ => Err(to_py_err("unsupported data mode")),
    }
}
