use crate::Certificate;

const DATA_OID: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
];
const SIGNED_DATA_OID: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
];

fn der(tag: u8, fields: &[&[u8]]) -> Vec<u8> {
    let length: usize = fields.iter().map(|field| field.len()).sum();
    let mut result = Vec::with_capacity(2 + length);
    result.push(tag);
    if length < 128 {
        result.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let first = bytes.iter().position(|&byte| byte != 0).unwrap();
        let encoded_length = &bytes[first..];
        result.push(0x80 | encoded_length.len() as u8);
        result.extend_from_slice(encoded_length);
    }
    for field in fields {
        result.extend_from_slice(field);
    }
    result
}

pub fn ca_bundle(root: &Certificate<'_>, issuing: &Certificate<'_>) -> Result<Vec<u8>, String> {
    if !root.is_ca
        || !issuing.is_ca
        || root.der == issuing.der
        || root.metadata.algorithm != "ML-DSA-87"
        || issuing.metadata.algorithm != "ML-DSA-87"
    {
        return Err("The bundle requires two distinct ML-DSA-87 CA certificates".into());
    }

    // RFC 5652 SignedData with omitted content and an empty signerInfos set.
    // The implicitly tagged CertificateSet follows DER SET OF byte ordering.
    let mut certificates = [root.der.as_slice(), issuing.der.as_slice()];
    certificates.sort_unstable();
    let signed_data = der(
        0x30,
        &[
            &[0x02, 0x01, 0x01], // version 1
            &[0x31, 0x00],       // digestAlgorithms
            &der(0x30, &[DATA_OID]),
            &der(0xa0, &certificates),
            &[0x31, 0x00], // signerInfos
        ],
    );
    Ok(der(0x30, &[SIGNED_DATA_OID, &der(0xa0, &[&signed_data])]))
}
