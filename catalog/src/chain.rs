use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, Verifier, VerifyingKey};
use x509_cert::{
    der::{
        asn1::{ObjectIdentifier, SequenceRef},
        Decode, Reader, SliceReader,
    },
    ext::pkix::{AuthorityKeyIdentifier, KeyUsage, SubjectKeyIdentifier},
    Certificate as X509,
};

use crate::Certificate;

const ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

fn checked_ca(certificate: &Certificate<'_>, role: &str) -> Result<X509, String> {
    if !certificate.is_ca {
        return Err(format!("{role} must have basicConstraints cA=TRUE"));
    }
    let cert =
        X509::from_der(&certificate.der).map_err(|err| format!("{role} has invalid DER: {err}"))?;
    let tbs = cert.tbs_certificate();
    let key = &tbs.subject_public_key_info().algorithm;
    let signature = cert.signature_algorithm();
    if key.oid != ML_DSA_87
        || key.parameters.is_some()
        || signature.oid != ML_DSA_87
        || signature.parameters.is_some()
        || tbs.signature() != signature
    {
        return Err(format!(
            "{role} must use the ML-DSA-87 key and signature profile"
        ));
    }
    if tbs
        .get_extension::<KeyUsage>()
        .map_err(|err| format!("{role} has invalid or duplicate keyUsage: {err}"))?
        .is_some_and(|(_, usage)| !usage.key_cert_sign())
    {
        return Err(format!("{role} keyUsage must include keyCertSign"));
    }
    Ok(cert)
}

fn verifying_key(cert: &X509, role: &str) -> Result<VerifyingKey<MlDsa87>, String> {
    let bits = &cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key;
    let encoded = bits
        .as_bytes()
        .and_then(|bytes| <&EncodedVerifyingKey<MlDsa87>>::try_from(bytes).ok())
        .ok_or_else(|| format!("{role} has an invalid ML-DSA-87 public key"))?;
    Ok(VerifyingKey::decode(encoded))
}

fn verify_signature(
    cert: &X509,
    der: &[u8],
    signer: &VerifyingKey<MlDsa87>,
    role: &str,
) -> Result<(), String> {
    let signature = cert
        .signature()
        .as_bytes()
        .and_then(|bytes| Signature::<MlDsa87>::try_from(bytes).ok())
        .ok_or_else(|| format!("{role} has an invalid ML-DSA-87 signature encoding"))?;

    // The signature covers the original TBSCertificate tag, length and value.
    let tbs = <&SequenceRef>::from_der(der)
        .and_then(|outer| SliceReader::new(outer.as_bytes())?.tlv_bytes())
        .map_err(|err| format!("{role} has an invalid signed certificate body: {err}"))?;
    signer
        .verify(tbs, &signature)
        .map_err(|_| format!("{role} signature does not verify with the configured root key"))
}

pub(crate) fn validate_pair(
    root: &Certificate<'_>,
    issuing: &Certificate<'_>,
) -> Result<(), String> {
    const ROOT: &str = "Westarctica Root CA";
    const ISSUING: &str = "Westarctica Issuing CA";
    if root.der == issuing.der {
        return Err("The Westarctica root and issuing certificates must be distinct".into());
    }
    let root_cert = checked_ca(root, ROOT)?;
    let issuing_cert = checked_ca(issuing, ISSUING)?;
    let root_tbs = root_cert.tbs_certificate();
    let issuing_tbs = issuing_cert.tbs_certificate();
    if root_tbs.issuer() != root_tbs.subject() {
        return Err(format!("{ROOT} must be self-issued"));
    }
    if issuing_tbs.issuer() != root_tbs.subject() {
        return Err(format!(
            "{ISSUING} issuer must match the configured root subject"
        ));
    }

    let key = verifying_key(&root_cert, ROOT)?;
    verifying_key(&issuing_cert, ISSUING)?;
    verify_signature(&root_cert, &root.der, &key, ROOT)?;
    verify_signature(&issuing_cert, &issuing.der, &key, ISSUING)?;

    let authority = issuing_tbs
        .get_extension::<AuthorityKeyIdentifier>()
        .map_err(|err| {
            format!("{ISSUING} has an invalid or duplicate authority key identifier: {err}")
        })?;
    let subject = root_tbs
        .get_extension::<SubjectKeyIdentifier>()
        .map_err(|err| {
            format!("{ROOT} has an invalid or duplicate subject key identifier: {err}")
        })?;
    if let Some((_, authority)) = authority {
        let authority_id = authority.key_identifier.as_ref().map(|id| id.as_bytes());
        let subject_id = subject.as_ref().map(|(_, id)| id.0.as_bytes());
        if !authority_id.is_some_and(|id| !id.is_empty() && Some(id) == subject_id) {
            return Err(format!("{ISSUING} authority key identifier must match the configured root subject key identifier"));
        }
    }
    Ok(())
}
