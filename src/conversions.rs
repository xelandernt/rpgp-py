use crate::crypto::{
    PyAeadAlgorithm, PyChunkSize, PyCompressionAlgorithm, PyEccCurve, PyHashAlgorithm,
    PySymmetricKeyAlgorithm,
};
use crate::packet::PyDataMode;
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
    PyHashAlgorithm,
    HashAlgorithm,
    hash_algorithm_from_name,
    "expected HashAlgorithm or str"
);
typed_or_named_input!(
    SymmetricKeyAlgorithmInput,
    PySymmetricKeyAlgorithm,
    SymmetricKeyAlgorithm,
    symmetric_algorithm_from_name,
    "expected SymmetricKeyAlgorithm or str"
);
typed_or_named_input!(
    AeadAlgorithmInput,
    PyAeadAlgorithm,
    AeadAlgorithm,
    aead_algorithm_from_name,
    "expected AeadAlgorithm or str"
);
typed_or_named_input!(
    CompressionAlgorithmInput,
    PyCompressionAlgorithm,
    CompressionAlgorithm,
    compression_algorithm_from_name,
    "expected CompressionAlgorithm or str"
);
typed_or_named_input!(
    DataModeInput,
    PyDataMode,
    DataMode,
    data_mode_from_name,
    "expected DataMode or str"
);

pub(crate) struct EccCurveInput(pub(crate) ECCCurve);

impl FromPyObject<'_, '_> for EccCurveInput {
    type Error = PyErr;

    fn extract(object: Borrowed<'_, '_, PyAny>) -> Result<Self, Self::Error> {
        if let Ok(value) = object.extract::<PyRef<'_, PyEccCurve>>() {
            return Ok(Self(value.inner.clone()));
        }
        match object.extract::<String>() {
            Ok(name) => curve_from_name(&name).map(Self),
            Err(_) => Err(PyTypeError::new_err("expected ECCCurve or str")),
        }
    }
}

pub(crate) struct ChunkSizeInput(pub(crate) ChunkSize);

impl FromPyObject<'_, '_> for ChunkSizeInput {
    type Error = PyErr;

    fn extract(object: Borrowed<'_, '_, PyAny>) -> Result<Self, Self::Error> {
        if let Ok(value) = object.extract::<PyRef<'_, PyChunkSize>>() {
            return Ok(Self(value.inner));
        }
        if !object.is_instance_of::<PyInt>() {
            return Err(PyTypeError::new_err("expected ChunkSize or int"));
        }
        ChunkSize::try_from(object.extract::<u8>()?)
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

pub(crate) fn supported_key_version(version: KeyVersion) -> PyResult<KeyVersion> {
    match version {
        KeyVersion::V4 | KeyVersion::V6 => Ok(version),
        _ => Err(to_py_err("unsupported key version; expected 4 or 6")),
    }
}

pub(crate) fn hash_algorithm_from_name(name: &str) -> PyResult<HashAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(HashAlgorithm::from(value));
    }
    match name.as_str() {
        "none" => Ok(HashAlgorithm::None),
        "md5" => Ok(HashAlgorithm::Md5),
        "sha1" => Ok(HashAlgorithm::Sha1),
        "ripemd160" => Ok(HashAlgorithm::Ripemd160),
        "sha224" => Ok(HashAlgorithm::Sha224),
        "sha256" => Ok(HashAlgorithm::Sha256),
        "sha384" => Ok(HashAlgorithm::Sha384),
        "sha512" => Ok(HashAlgorithm::Sha512),
        "sha3-256" | "sha3_256" => Ok(HashAlgorithm::Sha3_256),
        "sha3-512" | "sha3_512" => Ok(HashAlgorithm::Sha3_512),
        "private10" => Ok(HashAlgorithm::Private10),
        _ => Err(to_py_err("unsupported hash algorithm")),
    }
}

pub(crate) fn curve_from_name(name: &str) -> PyResult<ECCCurve> {
    match name.to_ascii_lowercase().as_str() {
        "curve25519" => Ok(ECCCurve::Curve25519Legacy),
        "ed25519" => Ok(ECCCurve::Ed25519Legacy),
        "p256" => Ok(ECCCurve::P256),
        "p384" => Ok(ECCCurve::P384),
        "p521" => Ok(ECCCurve::P521),
        "brainpoolp256r1" => Ok(ECCCurve::BrainpoolP256r1),
        "brainpoolp384r1" => Ok(ECCCurve::BrainpoolP384r1),
        "brainpoolp512r1" => Ok(ECCCurve::BrainpoolP512r1),
        "secp256k1" => Ok(ECCCurve::Secp256k1),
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

pub(crate) fn curve_name(curve: &ECCCurve) -> &'static str {
    match curve {
        ECCCurve::Curve25519Legacy => "curve25519",
        ECCCurve::Ed25519Legacy => "ed25519",
        ECCCurve::P256 => "p256",
        ECCCurve::P384 => "p384",
        ECCCurve::P521 => "p521",
        ECCCurve::BrainpoolP256r1 => "brainpoolp256r1",
        ECCCurve::BrainpoolP384r1 => "brainpoolp384r1",
        ECCCurve::BrainpoolP512r1 => "brainpoolp512r1",
        ECCCurve::Secp256k1 => "secp256k1",
        ECCCurve::Unknown(_) => "unknown",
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

pub(crate) fn data_mode_name(mode: DataMode) -> String {
    match mode {
        DataMode::Binary => "binary",
        DataMode::Text => "text",
        DataMode::Utf8 => "utf8",
        DataMode::Mime => "mime",
        DataMode::Other(_) => "other",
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

pub(crate) fn symmetric_algorithm_from_name(name: &str) -> PyResult<SymmetricKeyAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(SymmetricKeyAlgorithm::from(value));
    }
    match name.as_str() {
        "plaintext" => Ok(SymmetricKeyAlgorithm::Plaintext),
        "idea" => Ok(SymmetricKeyAlgorithm::IDEA),
        "triple-des" | "tripledes" => Ok(SymmetricKeyAlgorithm::TripleDES),
        "cast5" => Ok(SymmetricKeyAlgorithm::CAST5),
        "blowfish" => Ok(SymmetricKeyAlgorithm::Blowfish),
        "aes128" => Ok(SymmetricKeyAlgorithm::AES128),
        "aes192" => Ok(SymmetricKeyAlgorithm::AES192),
        "aes256" => Ok(SymmetricKeyAlgorithm::AES256),
        "twofish" => Ok(SymmetricKeyAlgorithm::Twofish),
        "camellia128" => Ok(SymmetricKeyAlgorithm::Camellia128),
        "camellia192" => Ok(SymmetricKeyAlgorithm::Camellia192),
        "camellia256" => Ok(SymmetricKeyAlgorithm::Camellia256),
        "private10" => Ok(SymmetricKeyAlgorithm::Private10),
        _ => Err(to_py_err("unsupported symmetric algorithm")),
    }
}

pub(crate) fn aead_algorithm_from_name(name: &str) -> PyResult<AeadAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(AeadAlgorithm::from(value));
    }
    match name.as_str() {
        "none" => Ok(AeadAlgorithm::None),
        "eax" => Ok(AeadAlgorithm::Eax),
        "ocb" => Ok(AeadAlgorithm::Ocb),
        "gcm" => Ok(AeadAlgorithm::Gcm),
        "private-100" => Ok(AeadAlgorithm::Private100),
        "private-101" => Ok(AeadAlgorithm::Private101),
        "private-102" => Ok(AeadAlgorithm::Private102),
        "private-103" => Ok(AeadAlgorithm::Private103),
        "private-104" => Ok(AeadAlgorithm::Private104),
        "private-105" => Ok(AeadAlgorithm::Private105),
        "private-106" => Ok(AeadAlgorithm::Private106),
        "private-107" => Ok(AeadAlgorithm::Private107),
        "private-108" => Ok(AeadAlgorithm::Private108),
        "private-109" => Ok(AeadAlgorithm::Private109),
        "private-110" => Ok(AeadAlgorithm::Private110),
        _ => Err(to_py_err("unsupported AEAD algorithm")),
    }
}

pub(crate) fn compression_algorithm_from_name(name: &str) -> PyResult<CompressionAlgorithm> {
    let name = name.to_ascii_lowercase();
    if let Some(value) = name
        .strip_prefix("other-")
        .and_then(|value| value.parse::<u8>().ok())
    {
        return Ok(CompressionAlgorithm::from(value));
    }
    match name.as_str() {
        "uncompressed" => Ok(CompressionAlgorithm::Uncompressed),
        "zip" => Ok(CompressionAlgorithm::ZIP),
        "zlib" => Ok(CompressionAlgorithm::ZLIB),
        "bzip2" => Ok(CompressionAlgorithm::BZip2),
        "private10" => Ok(CompressionAlgorithm::Private10),
        _ => Err(to_py_err("unsupported compression algorithm")),
    }
}

pub(crate) fn data_mode_from_name(name: &str) -> PyResult<DataMode> {
    match name.to_ascii_lowercase().as_str() {
        "binary" => Ok(DataMode::Binary),
        "text" => Ok(DataMode::Text),
        "utf8" | "utf-8" => Ok(DataMode::Utf8),
        "mime" => Ok(DataMode::Mime),
        _ => Err(to_py_err("unsupported data mode")),
    }
}
