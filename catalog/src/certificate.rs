use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use x509_cert::{
    der::{asn1::ObjectIdentifier, Decode},
    ext::pkix::BasicConstraints,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub algorithm: &'static str,
    pub fingerprint: String,
    pub provenance: String,
}

#[derive(Serialize)]
pub struct Certificate<'a> {
    #[serde(flatten)]
    pub metadata: Metadata,
    #[serde(skip)]
    pub(crate) der: Vec<u8>,
    #[serde(skip)]
    pub(crate) is_ca: bool,
    #[serde(skip)]
    source: Cow<'a, [u8]>,
    #[serde(skip)]
    pub(crate) is_test_fixture: bool,
    #[serde(skip)]
    extension: &'static str,
}

fn public_key_algorithm(oid: &str) -> Result<&'static str, String> {
    match oid {
        "1.2.840.113549.1.1.1" => Ok("RSA"),
        "1.2.840.113549.1.1.10" => Ok("RSA-PSS"),
        "1.2.840.10040.4.1" => Ok("DSA"),
        "1.2.840.10045.2.1" => Ok("EC"),
        "1.3.101.110" => Ok("X25519"),
        "1.3.101.111" => Ok("X448"),
        "1.3.101.112" => Ok("Ed25519"),
        "1.3.101.113" => Ok("Ed448"),
        "2.16.840.1.101.3.4.3.17" => Ok("ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => Ok("ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => Ok("ML-DSA-87"),
        _ => Err(format!("Unsupported public-key algorithm OID {oid}")),
    }
}

fn decode_pem(source: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(source).map_err(|_| "Expected a PEM or DER certificate")?;
    let mut lines = text.trim_matches(|c: char| c.is_ascii_whitespace()).lines();
    if lines.next() != Some("-----BEGIN CERTIFICATE-----")
        || lines.next_back() != Some("-----END CERTIFICATE-----")
    {
        return Err("Expected exactly one CERTIFICATE PEM block".into());
    }
    STANDARD
        .decode(lines.collect::<String>())
        .map_err(|_| "Invalid certificate PEM body".into())
}

impl<'a> Certificate<'a> {
    pub fn parse(source: &'a [u8], provenance: &str) -> Result<Self, String> {
        Self::from_source(Cow::Borrowed(source), provenance.into())
    }

    pub(crate) fn from_source(source: Cow<'a, [u8]>, provenance: String) -> Result<Self, String> {
        let (der, extension) = if source.first() == Some(&0x30) {
            (source.to_vec(), "der")
        } else {
            (decode_pem(&source)?, "pem")
        };
        let cert = x509_cert::Certificate::from_der(&der)
            .map_err(|err| format!("Invalid X.509 certificate: {err}"))?;
        let tbs = cert.tbs_certificate();
        let key = &tbs.subject_public_key_info().algorithm;
        let algorithm = public_key_algorithm(&key.oid.to_string())?;
        let algorithm = if algorithm == "EC" {
            match key
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.decode_as::<ObjectIdentifier>().ok())
                .map(|curve| curve.to_string())
                .as_deref()
            {
                Some("1.2.840.10045.3.1.7") => "EC (P-256)",
                Some("1.3.132.0.34") => "EC (P-384)",
                Some("1.3.132.0.35") => "EC (P-521)",
                _ => algorithm,
            }
        } else {
            algorithm
        };
        let is_ca = tbs
            .get_extension::<BasicConstraints>()
            .map_err(|_| "Invalid or duplicate basic constraints")?
            .is_some_and(|(_, constraint)| constraint.ca);
        // The repository's ML-DSA and EC test fixtures use this organization.
        let organization = ObjectIdentifier::new_unwrap("2.5.4.10");
        let is_test_fixture = tbs.subject().iter().any(|attribute| {
            attribute.oid == organization && attribute.value.value() == b"PKIMGR Tests"
        });
        let metadata = Metadata {
            subject: tbs.subject().to_string(),
            issuer: tbs.issuer().to_string(),
            not_before: tbs.validity().not_before.to_date_time().to_string(),
            not_after: tbs.validity().not_after.to_date_time().to_string(),
            algorithm,
            fingerprint: format!("{:x}", Sha256::digest(&der)),
            provenance,
        };
        Ok(Self {
            metadata,
            der,
            is_ca,
            is_test_fixture,
            source,
            extension,
        })
    }

    pub fn source(&self) -> &[u8] {
        &self.source
    }

    pub fn extension(&self) -> &'static str {
        self.extension
    }
}
