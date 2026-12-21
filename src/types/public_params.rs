use crate::{
    conversions::{eq_richcmp, py_hash},
    crypto::{ECCCurve, HashAlgorithm, SymmetricKeyAlgorithm},
    info::*,
    to_py_err,
};
use pgp::{
    ser::Serialize,
    types::{
        EcdhKdfType as PgpEcdhKdfType, EcdhPublicParamsCurve as PgpEcdhPublicParamsCurve,
        EcdsaPublicParams as PgpEcdsaPublicParams,
        EddsaLegacyPublicParams as PgpEddsaLegacyPublicParams, PublicParams as PgpPublicParams,
    },
};
use pyo3::{PyClass, PyClassInitializer, basic::CompareOp, prelude::*, types::PyAny};
use rsa::{BoxedUint, traits::PublicKeyParts};

#[pyclass(subclass, module = "openpgp.types", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct PublicParams {
    pub(crate) inner: PgpPublicParams,
    pub(crate) info: PublicParamsInfo,
}

macro_rules! public_params_variant {
    ($name:ident) => {
        #[pyclass(extends = PublicParams, module = "openpgp.types", skip_from_py_object)]
        #[derive(Clone)]
        pub(crate) struct $name;
    };
}

public_params_variant!(RsaPublicParams);
public_params_variant!(DsaPublicParams);
public_params_variant!(EcdsaPublicParams);
public_params_variant!(EcdhPublicParams);
public_params_variant!(ElgamalPublicParams);
public_params_variant!(EdDsaLegacyPublicParams);
public_params_variant!(Ed25519PublicParams);
public_params_variant!(X25519PublicParams);
public_params_variant!(X448PublicParams);
public_params_variant!(Ed448PublicParams);
public_params_variant!(MlKem768X25519PublicParams);
public_params_variant!(MlKem1024X448PublicParams);
public_params_variant!(MlDsa65Ed25519PublicParams);
public_params_variant!(MlDsa87Ed448PublicParams);
public_params_variant!(SlhDsaShake128sPublicParams);
public_params_variant!(SlhDsaShake128fPublicParams);
public_params_variant!(SlhDsaShake256sPublicParams);
public_params_variant!(UnknownPublicParams);

#[pyclass(module = "openpgp.types", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct RsaPublicKey {
    n: Vec<u8>,
    e: Vec<u8>,
}

#[pymethods]
impl RsaPublicKey {
    #[getter]
    fn n(&self) -> Vec<u8> {
        self.n.clone()
    }

    #[getter]
    fn e(&self) -> Vec<u8> {
        self.e.clone()
    }

    fn __repr__(&self) -> String {
        format!(
            "RsaPublicKey(n_len={}, e_len={})",
            self.n.len(),
            self.e.len()
        )
    }
}

#[pyclass(module = "openpgp.types", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct DsaPublicKey {
    p: Vec<u8>,
    q: Vec<u8>,
    g: Vec<u8>,
    y: Vec<u8>,
}

#[pymethods]
impl DsaPublicKey {
    #[getter]
    fn p(&self) -> Vec<u8> {
        self.p.clone()
    }

    #[getter]
    fn q(&self) -> Vec<u8> {
        self.q.clone()
    }

    #[getter]
    fn g(&self) -> Vec<u8> {
        self.g.clone()
    }

    #[getter]
    fn y(&self) -> Vec<u8> {
        self.y.clone()
    }

    fn __repr__(&self) -> String {
        format!(
            "DsaPublicKey(p_len={}, q_len={}, g_len={}, y_len={})",
            self.p.len(),
            self.q.len(),
            self.g.len(),
            self.y.len()
        )
    }
}

fn public_params_base<'py, T>(slf: PyRef<'py, T>) -> PyRef<'py, PublicParams>
where
    T: PyClass<BaseType = PublicParams>,
{
    slf.into_super()
}

fn unsupported_public_params(kind: &str) -> PyErr {
    to_py_err(format!("public params object is not {kind} params"))
}

fn be_bytes(value: &BoxedUint) -> Vec<u8> {
    value.to_be_bytes_trimmed_vartime().into_vec()
}

fn ecdh_curve_point(curve: &PgpEcdhPublicParamsCurve) -> Option<Vec<u8>> {
    match curve {
        PgpEcdhPublicParamsCurve::Curve25519Legacy { p } => Some(p.as_bytes().to_vec()),
        PgpEcdhPublicParamsCurve::P256 { p } => Some(p.to_sec1_bytes().as_ref().to_vec()),
        PgpEcdhPublicParamsCurve::P384 { p } => Some(p.to_sec1_bytes().as_ref().to_vec()),
        PgpEcdhPublicParamsCurve::P521 { p } => Some(p.to_sec1_bytes().as_ref().to_vec()),
        PgpEcdhPublicParamsCurve::Brainpool256 { p } => Some(p.to_sec1_bytes().as_ref().to_vec()),
        PgpEcdhPublicParamsCurve::Brainpool384 { p } => Some(p.to_sec1_bytes().as_ref().to_vec()),
        PgpEcdhPublicParamsCurve::Brainpool512 { p } => Some(p.as_ref().to_vec()),
        PgpEcdhPublicParamsCurve::Unsupported { .. } => None,
    }
}

fn ecdh_curve_opaque(curve: &PgpEcdhPublicParamsCurve) -> Option<Vec<u8>> {
    match curve {
        PgpEcdhPublicParamsCurve::Unsupported { opaque, .. } => Some(opaque.to_vec()),
        _ => None,
    }
}

/// ECDH key-derivation variant backed by rPGP's ``EcdhKdfType``.
#[pyclass(module = "openpgp.types", skip_from_py_object)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EcdhKdfType {
    pub(crate) inner: PgpEcdhKdfType,
}

#[pymethods]
impl EcdhKdfType {
    #[classattr]
    #[pyo3(name = "Native")]
    fn native() -> Self {
        Self {
            inner: PgpEcdhKdfType::Native,
        }
    }

    #[getter]
    fn value(&self) -> &'static str {
        match self.inner {
            PgpEcdhKdfType::Native => "native",
        }
    }

    #[getter]
    fn id(&self) -> u8 {
        self.inner.into()
    }

    fn __str__(&self) -> &'static str {
        self.value()
    }

    fn __int__(&self) -> u8 {
        self.id()
    }

    fn __repr__(&self) -> String {
        format!("EcdhKdfType('{}')", self.value())
    }

    fn __hash__(&self) -> u64 {
        py_hash(self.id())
    }

    fn __richcmp__(&self, other: PyRef<'_, Self>, op: CompareOp, py: Python<'_>) -> Py<PyAny> {
        eq_richcmp(py, self.inner == other.inner, op)
    }
}

/// Curve-specific ECDH public key material backed by rPGP's ``EcdhPublicParamsCurve``.
#[pyclass(module = "openpgp.types", skip_from_py_object)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EcdhPublicParamsCurve {
    pub(crate) inner: PgpEcdhPublicParamsCurve,
}

#[pymethods]
impl EcdhPublicParamsCurve {
    fn curve(&self) -> ECCCurve {
        ECCCurve {
            inner: self.inner.curve(),
        }
    }

    #[getter]
    fn p(&self) -> Option<Vec<u8>> {
        ecdh_curve_point(&self.inner)
    }

    #[getter]
    fn opaque(&self) -> Option<Vec<u8>> {
        ecdh_curve_opaque(&self.inner)
    }

    fn write_len(&self) -> usize {
        self.inner.write_len()
    }

    fn __repr__(&self) -> String {
        format!(
            "EcdhPublicParamsCurve(curve='{}')",
            curve_name_from_ecc_curve(&self.inner.curve()).unwrap_or("unknown")
        )
    }

    fn __hash__(&self) -> u64 {
        py_hash((
            self.inner.curve().oid(),
            ecdh_curve_point(&self.inner),
            ecdh_curve_opaque(&self.inner),
        ))
    }

    fn __richcmp__(&self, other: PyRef<'_, Self>, op: CompareOp, py: Python<'_>) -> Py<PyAny> {
        eq_richcmp(py, self.inner == other.inner, op)
    }
}

fn composite_public_key_parts(
    params: &impl Serialize,
    classical_len: usize,
) -> PyResult<(Vec<u8>, Vec<u8>)> {
    let mut classical = params.to_bytes().map_err(to_py_err)?;
    if classical.len() < classical_len {
        return Err(to_py_err("public params are shorter than expected"));
    }
    let post_quantum = classical.split_off(classical_len);
    Ok((classical, post_quantum))
}

#[pymethods]
impl PublicParams {
    #[getter]
    fn kind(&self) -> String {
        self.info.kind.clone()
    }

    #[getter]
    fn curve(&self) -> Option<String> {
        self.info.curve.clone()
    }

    #[getter]
    fn curve_oid(&self) -> Option<String> {
        self.info.curve_oid.clone()
    }

    #[getter]
    fn curve_alias(&self) -> Option<String> {
        self.info.curve_alias.clone()
    }

    #[getter]
    fn curve_bits(&self) -> Option<u16> {
        self.info.curve_bits
    }

    #[getter]
    fn dsa_bits(&self) -> Option<u32> {
        self.info.dsa_bits
    }

    #[getter]
    fn rsa_bits(&self) -> Option<u32> {
        self.info.rsa_bits
    }

    #[getter]
    fn secret_key_length(&self) -> Option<usize> {
        self.info.secret_key_length
    }

    #[getter]
    fn is_supported(&self) -> Option<bool> {
        self.info.is_supported
    }

    #[getter]
    fn kdf_hash_algorithm(&self) -> Option<String> {
        self.info.kdf_hash_algorithm.clone()
    }

    #[getter]
    fn kdf_symmetric_algorithm(&self) -> Option<String> {
        self.info.kdf_symmetric_algorithm.clone()
    }

    #[getter]
    fn kdf_type(&self) -> Option<String> {
        self.info.kdf_type.clone()
    }

    fn to_bytes(&self) -> PyResult<Vec<u8>> {
        self.inner.to_bytes().map_err(to_py_err)
    }

    fn __repr__(&self) -> String {
        match &self.info.curve {
            Some(curve) => format!("{}(curve='{}')", self.info.kind, curve),
            None => format!("{}()", self.info.kind),
        }
    }
}

pub(crate) fn public_params_object(
    py: Python<'_>,
    params: &PgpPublicParams,
) -> PyResult<Py<PyAny>> {
    let base = PublicParams {
        inner: params.clone(),
        info: public_params_info_from_params(params),
    };

    match params {
        PgpPublicParams::RSA(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(RsaPublicParams),
        )?
        .into_any()),
        PgpPublicParams::DSA(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(DsaPublicParams),
        )?
        .into_any()),
        PgpPublicParams::ECDSA(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(EcdsaPublicParams),
        )?
        .into_any()),
        PgpPublicParams::ECDH(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(EcdhPublicParams),
        )?
        .into_any()),
        PgpPublicParams::Elgamal(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(ElgamalPublicParams),
        )?
        .into_any()),
        PgpPublicParams::EdDSALegacy(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(EdDsaLegacyPublicParams),
        )?
        .into_any()),
        PgpPublicParams::Ed25519(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(Ed25519PublicParams),
        )?
        .into_any()),
        PgpPublicParams::X25519(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(X25519PublicParams),
        )?
        .into_any()),
        PgpPublicParams::X448(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(X448PublicParams),
        )?
        .into_any()),
        PgpPublicParams::Ed448(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(Ed448PublicParams),
        )?
        .into_any()),
        PgpPublicParams::MlKem768X25519(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(MlKem768X25519PublicParams),
        )?
        .into_any()),
        PgpPublicParams::MlKem1024X448(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(MlKem1024X448PublicParams),
        )?
        .into_any()),
        PgpPublicParams::MlDsa65Ed25519(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(MlDsa65Ed25519PublicParams),
        )?
        .into_any()),
        PgpPublicParams::MlDsa87Ed448(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(MlDsa87Ed448PublicParams),
        )?
        .into_any()),
        PgpPublicParams::SlhDsaShake128s(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(SlhDsaShake128sPublicParams),
        )?
        .into_any()),
        PgpPublicParams::SlhDsaShake128f(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(SlhDsaShake128fPublicParams),
        )?
        .into_any()),
        PgpPublicParams::SlhDsaShake256s(_) => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(SlhDsaShake256sPublicParams),
        )?
        .into_any()),
        PgpPublicParams::Unknown { .. } => Ok(Py::new(
            py,
            PyClassInitializer::from(base).add_subclass(UnknownPublicParams),
        )?
        .into_any()),
    }
}

#[pymethods]
impl RsaPublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<RsaPublicKey> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::RSA(params) => Ok(RsaPublicKey {
                n: be_bytes(params.key.n()),
                e: be_bytes(params.key.e()),
            }),
            _ => Err(unsupported_public_params("rsa")),
        }
    }
}

#[pymethods]
impl DsaPublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<DsaPublicKey> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::DSA(params) => {
                let components = params.key.components();
                Ok(DsaPublicKey {
                    p: be_bytes(components.p()),
                    q: be_bytes(components.q()),
                    g: be_bytes(components.g()),
                    y: be_bytes(params.key.y()),
                })
            }
            _ => Err(unsupported_public_params("dsa")),
        }
    }
}

#[pymethods]
impl EcdsaPublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Option<Vec<u8>>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDSA(params) => match params {
                PgpEcdsaPublicParams::P256 { key } => {
                    Ok(Some(key.to_sec1_bytes().as_ref().to_vec()))
                }
                PgpEcdsaPublicParams::P384 { key } => {
                    Ok(Some(key.to_sec1_bytes().as_ref().to_vec()))
                }
                PgpEcdsaPublicParams::P521 { key } => {
                    Ok(Some(key.to_sec1_bytes().as_ref().to_vec()))
                }
                PgpEcdsaPublicParams::Secp256k1 { key } => {
                    Ok(Some(key.to_sec1_bytes().as_ref().to_vec()))
                }
                PgpEcdsaPublicParams::BrainpoolP256 { key } => {
                    Ok(Some(key.to_sec1_bytes().as_ref().to_vec()))
                }
                PgpEcdsaPublicParams::BrainpoolP384 { key } => {
                    Ok(Some(key.to_sec1_bytes().as_ref().to_vec()))
                }
                PgpEcdsaPublicParams::Unsupported { .. } => Ok(None),
            },
            _ => Err(unsupported_public_params("ecdsa")),
        }
    }

    fn field_size(slf: PyRef<'_, Self>) -> PyResult<Option<usize>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDSA(params) => Ok(params.field_size()),
            _ => Err(unsupported_public_params("ecdsa")),
        }
    }

    #[getter]
    fn opaque(slf: PyRef<'_, Self>) -> PyResult<Option<Vec<u8>>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDSA(PgpEcdsaPublicParams::Unsupported { opaque, .. }) => {
                Ok(Some(opaque.to_vec()))
            }
            PgpPublicParams::ECDSA(_) => Ok(None),
            _ => Err(unsupported_public_params("ecdsa")),
        }
    }
}

#[pymethods]
impl EcdhPublicParams {
    #[getter]
    fn curve_params(slf: PyRef<'_, Self>) -> PyResult<EcdhPublicParamsCurve> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDH(params) => Ok(EcdhPublicParamsCurve {
                inner: params.curve_params.clone(),
            }),
            _ => Err(unsupported_public_params("ecdh")),
        }
    }

    #[getter]
    fn p(slf: PyRef<'_, Self>) -> PyResult<Option<Vec<u8>>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDH(params) => Ok(ecdh_curve_point(&params.curve_params)),
            _ => Err(unsupported_public_params("ecdh")),
        }
    }

    #[getter]
    fn opaque(slf: PyRef<'_, Self>) -> PyResult<Option<Vec<u8>>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDH(params) => Ok(ecdh_curve_opaque(&params.curve_params)),
            _ => Err(unsupported_public_params("ecdh")),
        }
    }

    #[getter]
    fn hash(slf: PyRef<'_, Self>) -> PyResult<HashAlgorithm> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDH(params) => Ok(HashAlgorithm { inner: params.hash }),
            _ => Err(unsupported_public_params("ecdh")),
        }
    }

    #[getter]
    fn alg_sym(slf: PyRef<'_, Self>) -> PyResult<SymmetricKeyAlgorithm> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDH(params) => Ok(SymmetricKeyAlgorithm {
                inner: params.alg_sym,
            }),
            _ => Err(unsupported_public_params("ecdh")),
        }
    }

    #[getter]
    fn ecdh_kdf_type(slf: PyRef<'_, Self>) -> PyResult<EcdhKdfType> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::ECDH(params) => Ok(EcdhKdfType {
                inner: params.ecdh_kdf_type,
            }),
            _ => Err(unsupported_public_params("ecdh")),
        }
    }
}

#[pymethods]
impl EdDsaLegacyPublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Option<Vec<u8>>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::EdDSALegacy(PgpEddsaLegacyPublicParams::Ed25519 { key }) => {
                Ok(Some(key.as_bytes().to_vec()))
            }
            PgpPublicParams::EdDSALegacy(PgpEddsaLegacyPublicParams::Unsupported { .. }) => {
                Ok(None)
            }
            _ => Err(unsupported_public_params("eddsa-legacy")),
        }
    }

    #[getter]
    fn opaque(slf: PyRef<'_, Self>) -> PyResult<Option<Vec<u8>>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::EdDSALegacy(PgpEddsaLegacyPublicParams::Unsupported {
                opaque,
                ..
            }) => Ok(Some(opaque.to_vec())),
            PgpPublicParams::EdDSALegacy(_) => Ok(None),
            _ => Err(unsupported_public_params("eddsa-legacy")),
        }
    }
}

#[pymethods]
impl Ed25519PublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::Ed25519(params) => Ok(params.key.as_bytes().to_vec()),
            _ => Err(unsupported_public_params("ed25519")),
        }
    }
}

#[pymethods]
impl X25519PublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::X25519(params) => Ok(params.key.as_bytes().to_vec()),
            _ => Err(unsupported_public_params("x25519")),
        }
    }
}

#[pymethods]
impl X448PublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::X448(params) => Ok(params.key.as_bytes().to_vec()),
            _ => Err(unsupported_public_params("x448")),
        }
    }
}

#[pymethods]
impl Ed448PublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::Ed448(params) => Ok(params.key.as_bytes().to_vec()),
            _ => Err(unsupported_public_params("ed448")),
        }
    }
}

#[pymethods]
impl MlKem768X25519PublicParams {
    #[getter]
    fn x25519_key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlKem768X25519(params) => {
                Ok(composite_public_key_parts(params, 32)?.0)
            }
            _ => Err(unsupported_public_params("ml-kem-768-x25519")),
        }
    }

    #[getter]
    fn ml_kem_key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlKem768X25519(params) => {
                Ok(composite_public_key_parts(params, 32)?.1)
            }
            _ => Err(unsupported_public_params("ml-kem-768-x25519")),
        }
    }
}

#[pymethods]
impl MlKem1024X448PublicParams {
    #[getter]
    fn x448_key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlKem1024X448(params) => Ok(composite_public_key_parts(params, 56)?.0),
            _ => Err(unsupported_public_params("ml-kem-1024-x448")),
        }
    }

    #[getter]
    fn ml_kem_key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlKem1024X448(params) => Ok(composite_public_key_parts(params, 56)?.1),
            _ => Err(unsupported_public_params("ml-kem-1024-x448")),
        }
    }
}

#[pymethods]
impl MlDsa65Ed25519PublicParams {
    #[getter]
    fn ed25519(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlDsa65Ed25519(params) => {
                Ok(composite_public_key_parts(params, 32)?.0)
            }
            _ => Err(unsupported_public_params("ml-dsa-65-ed25519")),
        }
    }

    #[getter]
    fn ml_dsa(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlDsa65Ed25519(params) => {
                Ok(composite_public_key_parts(params, 32)?.1)
            }
            _ => Err(unsupported_public_params("ml-dsa-65-ed25519")),
        }
    }
}

#[pymethods]
impl MlDsa87Ed448PublicParams {
    #[getter]
    fn ed448(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlDsa87Ed448(params) => Ok(composite_public_key_parts(params, 57)?.0),
            _ => Err(unsupported_public_params("ml-dsa-87-ed448")),
        }
    }

    #[getter]
    fn ml_dsa(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::MlDsa87Ed448(params) => Ok(composite_public_key_parts(params, 57)?.1),
            _ => Err(unsupported_public_params("ml-dsa-87-ed448")),
        }
    }
}

#[pymethods]
impl SlhDsaShake128sPublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::SlhDsaShake128s(params) => params.to_bytes().map_err(to_py_err),
            _ => Err(unsupported_public_params("slh-dsa-shake-128s")),
        }
    }
}

#[pymethods]
impl SlhDsaShake128fPublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::SlhDsaShake128f(params) => params.to_bytes().map_err(to_py_err),
            _ => Err(unsupported_public_params("slh-dsa-shake-128f")),
        }
    }
}

#[pymethods]
impl SlhDsaShake256sPublicParams {
    #[getter]
    fn key(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::SlhDsaShake256s(params) => params.to_bytes().map_err(to_py_err),
            _ => Err(unsupported_public_params("slh-dsa-shake-256s")),
        }
    }
}

#[pymethods]
impl UnknownPublicParams {
    #[getter]
    fn data(slf: PyRef<'_, Self>) -> PyResult<Vec<u8>> {
        let base = public_params_base(slf);
        match &base.inner {
            PgpPublicParams::Unknown { data } => Ok(data.to_vec()),
            _ => Err(unsupported_public_params("unknown")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn be_bytes_drops_the_padding_of_a_wider_integer() {
        let padded = BoxedUint::from_be_slice(&[0x01, 0x02, 0x03], 128).unwrap();

        assert_eq!(padded.to_be_bytes().len(), 16);
        assert_eq!(be_bytes(&padded), [0x01, 0x02, 0x03]);
    }
}
