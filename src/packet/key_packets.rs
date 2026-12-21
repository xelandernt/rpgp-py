use crate::{
    crypto::PyPublicKeyAlgorithm,
    serialization::s2k_params_from_secret_params,
    types::{
        PyFingerprint, PyKeyId, PyKeyVersion, PyPacketHeaderVersion, PyS2kParams, PyTimestamp,
        public_params::public_params_object,
    },
};
use pgp::{
    packet::{
        PacketTrait, PublicKey as PgpPublicKey, PublicSubkey as PgpPublicSubkey,
        SecretKey as PgpSecretKey, SecretSubkey as PgpSecretSubkey,
    },
    types::{
        Fingerprint as PgpFingerprint, KeyDetails as PgpKeyDetails, KeyId as PgpKeyId,
        KeyVersion as PgpKeyVersion, PacketHeaderVersion as PgpPacketHeaderVersion,
        PublicParams as PgpPublicParams, Timestamp as PgpTimestamp,
    },
};
use pyo3::prelude::*;

#[derive(Clone)]
struct KeyPacketData {
    fingerprint: PgpFingerprint,
    legacy_key_id: PgpKeyId,
    version: PgpKeyVersion,
    created_at: PgpTimestamp,
    algorithm: pgp::crypto::public_key::PublicKeyAlgorithm,
    public_params: PgpPublicParams,
    packet_version: PgpPacketHeaderVersion,
}

fn key_packet_data_from_details(
    key: &impl PgpKeyDetails,
    packet_version: PgpPacketHeaderVersion,
) -> KeyPacketData {
    KeyPacketData {
        fingerprint: key.fingerprint(),
        legacy_key_id: key.legacy_key_id(),
        version: key.version(),
        created_at: key.created_at(),
        algorithm: key.algorithm(),
        public_params: key.public_params().clone(),
        packet_version,
    }
}

#[pyclass(module = "openpgp.packet", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct PublicKey {
    data: KeyPacketData,
    pub(crate) inner: PgpPublicKey,
}

#[pyclass(module = "openpgp.packet", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct PublicSubkey {
    data: KeyPacketData,
    pub(crate) inner: PgpPublicSubkey,
}

#[pyclass(module = "openpgp.packet", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct SecretKey {
    data: KeyPacketData,
    secret_s2k: PyS2kParams,
    pub(crate) inner: PgpSecretKey,
}

#[pyclass(module = "openpgp.packet", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct SecretSubkey {
    data: KeyPacketData,
    secret_s2k: PyS2kParams,
    pub(crate) inner: PgpSecretSubkey,
}

macro_rules! key_packet_methods {
    ($ty:ty, $name:literal) => {
        #[pymethods]
        impl $ty {
            #[getter]
            fn fingerprint(&self) -> PyFingerprint {
                PyFingerprint {
                    inner: self.data.fingerprint.clone(),
                }
            }

            #[getter]
            fn legacy_key_id(&self) -> PyKeyId {
                PyKeyId {
                    inner: self.data.legacy_key_id,
                }
            }

            #[getter]
            fn version(&self) -> PyKeyVersion {
                PyKeyVersion {
                    inner: self.data.version,
                }
            }

            #[getter]
            fn created_at(&self) -> PyTimestamp {
                PyTimestamp {
                    inner: self.data.created_at,
                }
            }

            #[getter]
            fn algorithm(&self) -> PyPublicKeyAlgorithm {
                PyPublicKeyAlgorithm {
                    inner: self.data.algorithm,
                }
            }

            #[getter]
            fn public_params(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
                public_params_object(py, &self.data.public_params)
            }

            #[getter]
            fn packet_version(&self) -> PyPacketHeaderVersion {
                PyPacketHeaderVersion {
                    inner: self.data.packet_version,
                }
            }

            /// Serialize this packet, including its packet header.
            fn to_bytes(&self) -> PyResult<Vec<u8>> {
                crate::serialization::serialize_packet_with_header(&self.inner)
            }

            fn __repr__(&self) -> String {
                format!(
                    "{}(fingerprint='{}', legacy_key_id='{}')",
                    $name, self.data.fingerprint, self.data.legacy_key_id
                )
            }
        }
    };
}

macro_rules! secret_key_packet_methods {
    ($ty:ty, $name:literal) => {
        #[pymethods]
        impl $ty {
            #[getter]
            fn fingerprint(&self) -> PyFingerprint {
                PyFingerprint {
                    inner: self.data.fingerprint.clone(),
                }
            }

            #[getter]
            fn legacy_key_id(&self) -> PyKeyId {
                PyKeyId {
                    inner: self.data.legacy_key_id,
                }
            }

            #[getter]
            fn version(&self) -> PyKeyVersion {
                PyKeyVersion {
                    inner: self.data.version,
                }
            }

            #[getter]
            fn created_at(&self) -> PyTimestamp {
                PyTimestamp {
                    inner: self.data.created_at,
                }
            }

            #[getter]
            fn algorithm(&self) -> PyPublicKeyAlgorithm {
                PyPublicKeyAlgorithm {
                    inner: self.data.algorithm,
                }
            }

            #[getter]
            fn public_params(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
                public_params_object(py, &self.data.public_params)
            }

            #[getter]
            fn packet_version(&self) -> PyPacketHeaderVersion {
                PyPacketHeaderVersion {
                    inner: self.data.packet_version,
                }
            }

            #[getter]
            fn secret_s2k(&self) -> PyS2kParams {
                self.secret_s2k.clone()
            }

            /// Serialize this packet, including its packet header.
            fn to_bytes(&self) -> PyResult<Vec<u8>> {
                crate::serialization::serialize_packet_with_header(&self.inner)
            }

            fn __repr__(&self) -> String {
                format!(
                    "{}(fingerprint='{}', legacy_key_id='{}')",
                    $name, self.data.fingerprint, self.data.legacy_key_id
                )
            }
        }
    };
}

key_packet_methods!(PublicKey, "PublicKey");
key_packet_methods!(PublicSubkey, "PublicSubkey");
secret_key_packet_methods!(SecretKey, "SecretKey");
secret_key_packet_methods!(SecretSubkey, "SecretSubkey");

impl PublicSubkey {
    pub(crate) fn fingerprint_value(&self) -> String {
        self.data.fingerprint.to_string()
    }
}

impl SecretSubkey {
    pub(crate) fn fingerprint_value(&self) -> String {
        self.data.fingerprint.to_string()
    }
}

pub(crate) fn public_key_packet_object(
    py: Python<'_>,
    key: &PgpPublicKey,
) -> PyResult<Py<PublicKey>> {
    Py::new(
        py,
        PublicKey {
            data: key_packet_data_from_details(key, key.packet_header_version()),
            inner: key.clone(),
        },
    )
}

pub(crate) fn public_subkey_packet_object(
    py: Python<'_>,
    key: &PgpPublicSubkey,
) -> PyResult<Py<PublicSubkey>> {
    Py::new(
        py,
        PublicSubkey {
            data: key_packet_data_from_details(key, key.packet_header_version()),
            inner: key.clone(),
        },
    )
}

pub(crate) fn secret_key_packet_object(
    py: Python<'_>,
    key: &PgpSecretKey,
) -> PyResult<Py<SecretKey>> {
    Py::new(
        py,
        SecretKey {
            data: key_packet_data_from_details(key, key.packet_header_version()),
            secret_s2k: s2k_params_from_secret_params(key.secret_params()),
            inner: key.clone(),
        },
    )
}

pub(crate) fn secret_subkey_packet_object(
    py: Python<'_>,
    key: &PgpSecretSubkey,
) -> PyResult<Py<SecretSubkey>> {
    Py::new(
        py,
        SecretSubkey {
            data: key_packet_data_from_details(key, key.packet_header_version()),
            secret_s2k: s2k_params_from_secret_params(key.secret_params()),
            inner: key.clone(),
        },
    )
}
