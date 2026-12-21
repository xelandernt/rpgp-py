use pgp::packet::{
    DataMode as PgpDataMode, SignatureType as PgpSignatureType,
    SignatureVersion as PgpSignatureVersion,
};
use pyo3::{basic::CompareOp, prelude::*};

use crate::{
    conversions::{data_mode_name, py_hash},
    info::signature_type_name,
};

/// Signature packet version backed by rPGP's ``SignatureVersion``.
#[pyclass(module = "openpgp.packet", name = "SignatureVersion", from_py_object)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PySignatureVersion {
    pub(crate) inner: PgpSignatureVersion,
}

#[pymethods]
impl PySignatureVersion {
    #[new]
    fn new(value: u8) -> Self {
        Self {
            inner: PgpSignatureVersion::from(value),
        }
    }

    #[classattr]
    #[pyo3(name = "V2")]
    fn v2() -> Self {
        Self {
            inner: PgpSignatureVersion::V2,
        }
    }

    #[classattr]
    #[pyo3(name = "V3")]
    fn v3() -> Self {
        Self {
            inner: PgpSignatureVersion::V3,
        }
    }

    #[classattr]
    #[pyo3(name = "V4")]
    fn v4() -> Self {
        Self {
            inner: PgpSignatureVersion::V4,
        }
    }

    #[classattr]
    #[pyo3(name = "V5")]
    fn v5() -> Self {
        Self {
            inner: PgpSignatureVersion::V5,
        }
    }

    #[classattr]
    #[pyo3(name = "V6")]
    fn v6() -> Self {
        Self {
            inner: PgpSignatureVersion::V6,
        }
    }

    #[getter]
    fn value(&self) -> u8 {
        self.inner.into()
    }

    fn __int__(&self) -> u8 {
        self.value()
    }

    fn __repr__(&self) -> String {
        format!("SignatureVersion({})", self.value())
    }

    fn __hash__(&self) -> u64 {
        py_hash(self.value())
    }

    fn __richcmp__(&self, other: PyRef<'_, Self>, op: CompareOp) -> bool {
        match op {
            CompareOp::Eq => self.inner == other.inner,
            CompareOp::Ne => self.inner != other.inner,
            CompareOp::Lt => self.value() < other.value(),
            CompareOp::Le => self.value() <= other.value(),
            CompareOp::Gt => self.value() > other.value(),
            CompareOp::Ge => self.value() >= other.value(),
        }
    }
}

/// Signature type backed by rPGP's ``SignatureType``.
#[pyclass(module = "openpgp.packet", name = "SignatureType", from_py_object)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PySignatureType {
    pub(crate) inner: PgpSignatureType,
}

#[pymethods]
impl PySignatureType {
    #[new]
    fn new(value: u8) -> Self {
        Self {
            inner: PgpSignatureType::from(value),
        }
    }

    #[classattr]
    #[pyo3(name = "Binary")]
    fn binary() -> Self {
        Self {
            inner: PgpSignatureType::Binary,
        }
    }

    #[classattr]
    #[pyo3(name = "Text")]
    fn text() -> Self {
        Self {
            inner: PgpSignatureType::Text,
        }
    }

    #[classattr]
    #[pyo3(name = "Standalone")]
    fn standalone() -> Self {
        Self {
            inner: PgpSignatureType::Standalone,
        }
    }

    #[classattr]
    #[pyo3(name = "CertGeneric")]
    fn cert_generic() -> Self {
        Self {
            inner: PgpSignatureType::CertGeneric,
        }
    }

    #[classattr]
    #[pyo3(name = "CertPersona")]
    fn cert_persona() -> Self {
        Self {
            inner: PgpSignatureType::CertPersona,
        }
    }

    #[classattr]
    #[pyo3(name = "CertCasual")]
    fn cert_casual() -> Self {
        Self {
            inner: PgpSignatureType::CertCasual,
        }
    }

    #[classattr]
    #[pyo3(name = "CertPositive")]
    fn cert_positive() -> Self {
        Self {
            inner: PgpSignatureType::CertPositive,
        }
    }

    #[classattr]
    #[pyo3(name = "SubkeyBinding")]
    fn subkey_binding() -> Self {
        Self {
            inner: PgpSignatureType::SubkeyBinding,
        }
    }

    #[classattr]
    #[pyo3(name = "KeyBinding")]
    fn key_binding() -> Self {
        Self {
            inner: PgpSignatureType::KeyBinding,
        }
    }

    #[classattr]
    #[pyo3(name = "Key")]
    fn key() -> Self {
        Self {
            inner: PgpSignatureType::Key,
        }
    }

    #[classattr]
    #[pyo3(name = "KeyRevocation")]
    fn key_revocation() -> Self {
        Self {
            inner: PgpSignatureType::KeyRevocation,
        }
    }

    #[classattr]
    #[pyo3(name = "SubkeyRevocation")]
    fn subkey_revocation() -> Self {
        Self {
            inner: PgpSignatureType::SubkeyRevocation,
        }
    }

    #[classattr]
    #[pyo3(name = "CertRevocation")]
    fn cert_revocation() -> Self {
        Self {
            inner: PgpSignatureType::CertRevocation,
        }
    }

    #[classattr]
    #[pyo3(name = "Timestamp")]
    fn timestamp() -> Self {
        Self {
            inner: PgpSignatureType::Timestamp,
        }
    }

    #[classattr]
    #[pyo3(name = "ThirdParty")]
    fn third_party() -> Self {
        Self {
            inner: PgpSignatureType::ThirdParty,
        }
    }

    #[getter]
    fn value(&self) -> String {
        signature_type_name(self.inner)
    }

    #[getter]
    fn id(&self) -> u8 {
        self.inner.into()
    }

    fn __str__(&self) -> String {
        self.value()
    }

    fn __int__(&self) -> u8 {
        self.id()
    }

    fn __repr__(&self) -> String {
        format!("SignatureType('{}')", self.value())
    }

    fn __hash__(&self) -> u64 {
        py_hash(self.id())
    }

    fn __richcmp__(&self, other: PyRef<'_, Self>, op: CompareOp) -> bool {
        match op {
            CompareOp::Eq => self.inner == other.inner,
            CompareOp::Ne => self.inner != other.inner,
            _ => false,
        }
    }
}

/// Literal data mode backed by rPGP's ``DataMode``.
#[pyclass(module = "openpgp.packet", name = "DataMode", from_py_object)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PyDataMode {
    pub(crate) inner: PgpDataMode,
}

#[pymethods]
impl PyDataMode {
    #[new]
    fn new(value: u8) -> Self {
        Self {
            inner: PgpDataMode::from(value),
        }
    }

    #[classattr]
    #[pyo3(name = "Binary")]
    fn binary() -> Self {
        Self {
            inner: PgpDataMode::Binary,
        }
    }

    #[classattr]
    #[pyo3(name = "Text")]
    fn text() -> Self {
        Self {
            inner: PgpDataMode::Text,
        }
    }

    #[classattr]
    #[pyo3(name = "Utf8")]
    fn utf8() -> Self {
        Self {
            inner: PgpDataMode::Utf8,
        }
    }

    #[classattr]
    #[pyo3(name = "Mime")]
    fn mime() -> Self {
        Self {
            inner: PgpDataMode::Mime,
        }
    }

    #[getter]
    fn value(&self) -> String {
        data_mode_name(self.inner)
    }

    #[getter]
    fn id(&self) -> u8 {
        self.inner.into()
    }

    fn __str__(&self) -> String {
        self.value()
    }

    fn __int__(&self) -> u8 {
        self.id()
    }

    fn __repr__(&self) -> String {
        format!("DataMode('{}')", self.value())
    }

    fn __hash__(&self) -> u64 {
        py_hash(self.id())
    }

    fn __richcmp__(&self, other: PyRef<'_, Self>, op: CompareOp) -> bool {
        match op {
            CompareOp::Eq => self.inner == other.inner,
            CompareOp::Ne => self.inner != other.inner,
            _ => false,
        }
    }
}
