use crate::{
    crypto::{AeadAlgorithm, CompressionAlgorithm, HashAlgorithm, SymmetricKeyAlgorithm},
    info::*,
    packet::{
        SignatureType, SignatureVersion,
        key_packets::{PublicKey, PublicSubkey},
    },
    to_py_err,
    types::{ExpirationDuration, Fingerprint, KeyId, Timestamp},
};
use pgp::{packet::Signature as PgpSignature, ser::Serialize};
use pyo3::prelude::*;

#[pyclass(module = "openpgp.packet", skip_from_py_object)]
#[derive(Clone)]
pub(crate) struct Signature {
    pub(crate) inner: PgpSignature,
}

#[pymethods]
impl Signature {
    /// Verify a data signature with a public key packet.
    fn verify(&self, key: PyRef<'_, PublicKey>, content: &[u8]) -> PyResult<()> {
        self.inner.verify(&key.inner, content).map_err(to_py_err)
    }

    /// Verify a direct-key self-signature or key-revocation signature.
    fn verify_key(&self, key: PyRef<'_, PublicKey>) -> PyResult<()> {
        self.inner.verify_key(&key.inner).map_err(to_py_err)
    }

    /// Verify a third-party direct-key or key-revocation signature.
    fn verify_key_third_party(
        &self,
        signee: PyRef<'_, PublicKey>,
        signer: PyRef<'_, PublicKey>,
    ) -> PyResult<()> {
        self.inner
            .verify_key_third_party(&signee.inner, &signer.inner)
            .map_err(to_py_err)
    }

    /// Verify a subkey-binding or subkey-revocation signature.
    fn verify_subkey_binding(
        &self,
        signer: PyRef<'_, PublicKey>,
        signee: PyRef<'_, PublicSubkey>,
    ) -> PyResult<()> {
        self.inner
            .verify_subkey_binding(&signer.inner, &signee.inner)
            .map_err(to_py_err)
    }

    /// Verify a primary-key-binding signature made by a signing subkey.
    fn verify_primary_key_binding(
        &self,
        signer: PyRef<'_, PublicSubkey>,
        signee: PyRef<'_, PublicKey>,
    ) -> PyResult<()> {
        self.inner
            .verify_primary_key_binding(&signer.inner, &signee.inner)
            .map_err(to_py_err)
    }

    fn version(&self) -> SignatureVersion {
        SignatureVersion {
            inner: self.inner.version(),
        }
    }

    fn typ(&self) -> Option<SignatureType> {
        self.inner.typ().map(|inner| SignatureType { inner })
    }

    fn hash_alg(&self) -> Option<HashAlgorithm> {
        self.inner.hash_alg().map(|inner| HashAlgorithm { inner })
    }

    fn signed_hash_value(&self) -> Option<Vec<u8>> {
        self.inner.signed_hash_value().map(|value| value.to_vec())
    }

    fn salt(&self) -> Option<Vec<u8>> {
        signature_salt(&self.inner)
    }

    fn key_expiration_time(&self) -> Option<ExpirationDuration> {
        self.inner
            .key_expiration_time()
            .map(|inner| ExpirationDuration { inner })
    }

    fn signature_expiration_time(&self) -> Option<ExpirationDuration> {
        self.inner
            .signature_expiration_time()
            .map(|inner| ExpirationDuration { inner })
    }

    fn created(&self) -> Option<Timestamp> {
        self.inner.created().map(|inner| Timestamp { inner })
    }

    fn issuer_key_id(&self) -> Vec<KeyId> {
        self.inner
            .issuer_key_id()
            .into_iter()
            .map(|inner| KeyId { inner: *inner })
            .collect()
    }

    fn issuer_fingerprint(&self) -> Vec<Fingerprint> {
        self.inner
            .issuer_fingerprint()
            .into_iter()
            .map(|inner| Fingerprint {
                inner: inner.clone(),
            })
            .collect()
    }

    fn preferred_symmetric_algs(&self) -> Vec<SymmetricKeyAlgorithm> {
        self.inner
            .preferred_symmetric_algs()
            .iter()
            .map(|inner| SymmetricKeyAlgorithm { inner: *inner })
            .collect()
    }

    fn preferred_aead_algs(&self) -> Vec<(SymmetricKeyAlgorithm, AeadAlgorithm)> {
        self.inner
            .preferred_aead_algs()
            .iter()
            .map(|(symmetric, aead)| {
                (
                    SymmetricKeyAlgorithm { inner: *symmetric },
                    AeadAlgorithm { inner: *aead },
                )
            })
            .collect()
    }

    fn preferred_hash_algs(&self) -> Vec<HashAlgorithm> {
        self.inner
            .preferred_hash_algs()
            .iter()
            .map(|inner| HashAlgorithm { inner: *inner })
            .collect()
    }

    fn preferred_compression_algs(&self) -> Vec<CompressionAlgorithm> {
        self.inner
            .preferred_compression_algs()
            .iter()
            .map(|inner| CompressionAlgorithm { inner: *inner })
            .collect()
    }

    fn key_flags(&self) -> KeyFlags {
        key_flags_from_key_flags(&self.inner.key_flags())
    }

    fn features(&self) -> Option<Features> {
        self.inner.features().map(features_from_features)
    }

    fn embedded_signature(&self) -> Option<Signature> {
        self.inner
            .embedded_signature()
            .map(signature_packet_from_raw)
    }

    fn preferred_key_server(&self) -> Option<String> {
        self.inner.preferred_key_server().map(str::to_owned)
    }

    fn notations(&self) -> Vec<Notation> {
        self.inner
            .notations()
            .into_iter()
            .map(notation_from_notation)
            .collect()
    }

    fn revocation_key(&self) -> Option<RevocationKey> {
        self.inner
            .revocation_key()
            .map(revocation_key_from_revocation_key)
    }

    fn signers_userid(&self) -> Option<Vec<u8>> {
        self.inner.signers_userid().map(|user_id| user_id.to_vec())
    }

    fn policy_uri(&self) -> Option<String> {
        self.inner.policy_uri().map(str::to_owned)
    }

    fn is_revocable(&self) -> bool {
        self.inner.is_revocable()
    }

    fn exportable_certification(&self) -> bool {
        self.inner.exportable_certification()
    }

    fn to_bytes(&self) -> PyResult<Vec<u8>> {
        self.inner.to_bytes().map_err(to_py_err)
    }

    fn __repr__(&self) -> String {
        match self.inner.typ() {
            Some(typ) => format!(
                "Signature(version={}, type='{}')",
                signature_version_number(self.inner.version()),
                signature_type_name(typ)
            ),
            None => format!(
                "Signature(version={}, type=None)",
                signature_version_number(self.inner.version())
            ),
        }
    }
}

pub(crate) fn signature_packet_from_raw(signature: &PgpSignature) -> Signature {
    Signature {
        inner: signature.clone(),
    }
}
