use pkimgr_catalog::{ca_bundle, Catalog, Certificate, WestarcticaCatalog};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use x509_cert::der::{Decode, Encode};

const DEMO: &[u8] = include_bytes!("../../fixtures/demo-certificate.pem");
const ROOT: &[u8] = include_bytes!("fixtures/ml-dsa-87-root.pem");
const ISSUING: &[u8] = include_bytes!("fixtures/ml-dsa-87-issuing.pem");
const TEST_PROVENANCE: &str = "Test input";

fn openssl(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("OpenSSL is required by the acceptance tests");
    if !input.is_empty() {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "OpenSSL failed for {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn der(pem: &[u8]) -> Vec<u8> {
    openssl(&["x509", "-outform", "DER"], pem)
}

fn fingerprint(der: &[u8]) -> String {
    openssl(&["dgst", "-sha256", "-binary"], der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn saved_demo_matches_the_source_and_displayed_identity() {
    let catalog = Catalog::load().unwrap();
    let listing = serde_json::to_value(catalog.collections()).unwrap();
    let demo = &listing[0];
    assert_eq!(demo["id"], "demo");
    let record = &demo["certificates"][0];
    assert_eq!(record["name"], "PKIMGR DEMO ONLY");
    assert_eq!(record["demo"], true);
    assert!(record["subject"]
        .as_str()
        .unwrap()
        .contains("PKIMGR DEMO ONLY"));
    assert_eq!(record["subject"], record["issuer"]);
    assert!(record["notBefore"].as_str().unwrap().ends_with('Z'));
    assert!(record["notAfter"].as_str().unwrap().ends_with('Z'));
    assert_eq!(record["algorithm"], "EC (P-384)");
    assert!(record["provenance"]
        .as_str()
        .unwrap()
        .contains("fixtures/demo-certificate.pem"));
    assert!(record.get("der").is_none());
    assert!(record.get("source").is_none());

    let download = catalog.download("demo", "demo-certificate").unwrap();
    assert_eq!(download.filename, "demo-certificate.pem");
    let folder = tempfile::tempdir().unwrap();
    let destination = folder.path().join("chosen-name.pem");
    download.save_to(&destination).unwrap();
    let saved = fs::read(destination).unwrap();
    assert_eq!(saved, DEMO);
    assert_eq!(record["fingerprint"], fingerprint(&der(&saved)));
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
}

#[test]
fn authentic_collections_are_empty_and_westarctica_bundle_is_hidden() {
    let catalog = Catalog::load().unwrap();
    let listing = serde_json::to_value(catalog.collections()).unwrap();
    for (index, id) in ["dod", "westarctica", "basu-howard"].iter().enumerate() {
        let collection = &listing[index + 1];
        assert_eq!(collection["id"], *id);
        assert!(collection["certificates"].as_array().unwrap().is_empty());
        assert!(collection.get("bundle").is_none());
        assert!(catalog.download(id, "demo-certificate").is_none());
    }
    assert_eq!(listing[2]["chain"], "ML-DSA-87");
    assert!(catalog.download("westarctica", "westarctica-ca").is_none());
    assert!(catalog
        .download("westarctica", "westarctica-root-ca")
        .is_none());
    assert!(catalog
        .download("westarctica", "westarctica-issuing-ca")
        .is_none());
}

#[test]
fn malformed_and_mixed_inputs_are_rejected() {
    let der = der(DEMO);
    let valid = Certificate::parse(&der, TEST_PROVENANCE).unwrap();
    assert_eq!(valid.source(), der);
    assert_eq!(valid.extension(), "der");
    for (label, input) in [
        (
            "non-certificate PEM",
            b"-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n".to_vec(),
        ),
        ("truncated DER", der[..der.len() - 1].to_vec()),
        ("garbage bytes", vec![0xff, 0x00, 0xc1]),
        ("binary prefix", [&[0xff][..], DEMO].concat()),
        ("multiple certificates", [DEMO, DEMO].concat()),
        ("DER with trailing bytes", [der.as_slice(), &[0]].concat()),
    ] {
        assert!(
            Certificate::parse(&input, TEST_PROVENANCE).is_err(),
            "{label}"
        );
    }
}

#[test]
fn private_key_formats_are_rejected() {
    // Disposable private keys stay in memory and pipes for the negative tests.
    let rsa = openssl(
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ],
        &[],
    );
    let ec = openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
        ],
        &[],
    );
    let rsa_pem = openssl(&["pkey", "-traditional"], &rsa);
    let ec_pem = openssl(&["pkey", "-traditional"], &ec);
    let combined = openssl(
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-noenc",
            "-keyout",
            "-",
            "-days",
            "1",
            "-subj",
            "/CN=Disposable test",
        ],
        &[],
    );
    let pkcs8 = openssl(&["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], &ec);
    // A permissive ASN.1 parser can overlook appended elements inside the outer SEQUENCE.
    let mut der_with_key = der(DEMO);
    assert_eq!(&der_with_key[..2], &[0x30, 0x82]);
    der_with_key.extend_from_slice(&pkcs8);
    let length = u16::try_from(der_with_key.len() - 4).unwrap();
    der_with_key[2..4].copy_from_slice(&length.to_be_bytes());
    for (label, input) in [
        ("RSA PRIVATE KEY PEM", rsa_pem.clone()),
        ("EC PRIVATE KEY PEM", ec_pem),
        ("PRIVATE KEY PEM", ec.clone()),
        (
            "ENCRYPTED PRIVATE KEY PEM",
            openssl(&["pkcs8", "-topk8", "-passout", "pass:test"], &ec),
        ),
        ("PKCS#8 DER", pkcs8),
        ("PKCS#8 appended inside certificate DER", der_with_key),
        (
            "PKCS#12",
            openssl(&["pkcs12", "-export", "-passout", "pass:"], &combined),
        ),
        (
            "certificate followed by private key",
            [DEMO, rsa_pem.as_slice()].concat(),
        ),
        (
            "private key followed by certificate",
            [rsa_pem.as_slice(), DEMO].concat(),
        ),
    ] {
        assert!(
            Certificate::parse(&input, TEST_PROVENANCE).is_err(),
            "{label}"
        );
    }
}

#[test]
fn mldsa87_uses_the_spki_oid_and_unknown_oids_are_rejected() {
    let root = Certificate::parse(ROOT, TEST_PROVENANCE).unwrap();
    assert_eq!(root.metadata.algorithm, "ML-DSA-87");
    let mut certificate = der(ROOT);
    let x509 = x509_cert::Certificate::from_der(&certificate).unwrap();
    // Mutate only the SubjectPublicKeyInfo OID. Both signature OIDs stay ML-DSA-87.
    let spki = x509
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    let spki_start = certificate
        .windows(spki.len())
        .position(|bytes| bytes == spki)
        .unwrap();
    let oid = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    ];
    let oid_in_spki = spki
        .windows(oid.len())
        .position(|bytes| bytes == oid)
        .unwrap();
    certificate[spki_start + oid_in_spki + oid.len() - 1] = 0x7f;
    let error = Certificate::parse(&certificate, TEST_PROVENANCE)
        .err()
        .unwrap();
    assert_eq!(
        error,
        "Unsupported public-key algorithm OID 2.16.840.1.101.3.4.3.127"
    );
}

#[test]
fn bundle_contains_exactly_the_two_ca_record_fingerprints() {
    // These inputs exercise the bundle generator independently of the catalog.
    let root = Certificate::parse(ROOT, TEST_PROVENANCE).unwrap();
    let issuing = Certificate::parse(ISSUING, TEST_PROVENANCE).unwrap();
    let bundle = ca_bundle(&root, &issuing).unwrap();
    assert!(ca_bundle(&root, &root).is_err());
    let demo = Certificate::parse(DEMO, TEST_PROVENANCE).unwrap();
    assert!(ca_bundle(&root, &demo).is_err());
    let actual = bundle_fingerprints(&bundle);
    let mut expected = vec![root.metadata.fingerprint, issuing.metadata.fingerprint];
    expected.sort();
    assert_eq!(actual, expected);
}

fn bundle_fingerprints(bundle: &[u8]) -> Vec<String> {
    let extracted = openssl(&["pkcs7", "-inform", "DER", "-print_certs"], bundle);
    let extracted = String::from_utf8(extracted).unwrap();
    let mut actual = Vec::new();
    for section in extracted.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let (contents, _) = section.split_once("-----END CERTIFICATE-----").unwrap();
        let pem = format!("-----BEGIN CERTIFICATE-----{contents}-----END CERTIFICATE-----\n");
        actual.push(fingerprint(&der(pem.as_bytes())));
    }
    actual.sort();
    actual
}

fn bundle_error(root: &[u8], issuing: &[u8]) -> String {
    let root = Certificate::parse(root, TEST_PROVENANCE).unwrap();
    let issuing = Certificate::parse(issuing, TEST_PROVENANCE).unwrap();
    ca_bundle(&root, &issuing).unwrap_err()
}

#[test]
fn bundle_rejects_an_unrelated_ca_and_a_same_name_wrong_signer() {
    let unrelated = include_bytes!("fixtures/ml-dsa-87-unrelated.pem");
    let wrong_signer = include_bytes!("fixtures/ml-dsa-87-wrong-signer.pem");
    assert!(bundle_error(ROOT, unrelated).contains("issuer must match"));
    assert!(bundle_error(ROOT, wrong_signer).contains("Issuing CA signature does not verify"));
}

#[test]
fn bundle_rejects_non_cas_wrong_algorithms_and_bad_key_usage_in_either_slot() {
    let leaf = include_bytes!("fixtures/ml-dsa-87-non-ca.pem");
    let ec = include_bytes!("fixtures/ec-ca.pem");
    let wrong_usage = include_bytes!("fixtures/ml-dsa-87-wrong-usage.pem");
    for (certificate, error) in [
        (leaf.as_slice(), "basicConstraints cA=TRUE"),
        (ec.as_slice(), "ML-DSA-87 key and signature profile"),
        (wrong_usage.as_slice(), "keyUsage must include keyCertSign"),
    ] {
        assert!(bundle_error(certificate, ISSUING).contains(error));
        assert!(bundle_error(ROOT, certificate).contains(error));
    }
}

#[test]
fn bundle_rejects_a_root_with_a_bad_self_signature() {
    let mut root = der(ROOT);
    let x509 = x509_cert::Certificate::from_der(&root).unwrap();
    let signature_length = x509.signature().as_bytes().unwrap().len();
    let signature_start = root.len() - signature_length;
    root[signature_start] ^= 1;
    assert!(bundle_error(&root, ISSUING).contains("Root CA signature does not verify"));
    let unrelated = include_bytes!("fixtures/ml-dsa-87-unrelated.pem");
    assert!(bundle_error(ISSUING, unrelated).contains("Root CA must be self-issued"));
}

#[test]
fn bundle_rejects_a_signature_valid_chain_with_mismatched_key_identifiers() {
    let root = include_bytes!("fixtures/ml-dsa-87-aki-root.pem");
    let issuing = include_bytes!("fixtures/ml-dsa-87-wrong-aki.pem");
    assert!(bundle_error(root, issuing).contains("authority key identifier must match"));
}

const ROOT_RECORD: &str = r#"{
  "source": "PKIMGR test Root fixture",
  "approved_by": "Test approver A",
  "approved_on": "2026-12-06"
}"#;
const ISSUING_RECORD: &str = r#"{
  "source": "PKIMGR test Issuing fixture",
  "approved_by": "Test approver B",
  "approved_on": "2026-12-07"
}"#;

fn write_test_directory() -> tempfile::TempDir {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("root.cert"), ROOT).unwrap();
    fs::write(folder.path().join("root.json"), ROOT_RECORD).unwrap();
    fs::write(folder.path().join("issuing.cert"), der(ISSUING)).unwrap();
    fs::write(folder.path().join("issuing.json"), ISSUING_RECORD).unwrap();
    folder
}

#[test]
fn isolated_directory_exposes_two_records_and_three_save_options() {
    let directory = write_test_directory();
    let catalog =
        Catalog::load_westarctica_directory(directory.path(), WestarcticaCatalog::Test).unwrap();
    let listing = serde_json::to_value(catalog.collections()).unwrap();
    let test_collection = &listing[4];
    assert_eq!(test_collection["id"], "westarctica-test");
    assert_eq!(test_collection["name"], "Westarctica test catalog");
    assert_eq!(test_collection["chain"], "ML-DSA-87");
    assert_eq!(test_collection["bundle"]["filename"], "westarctica-ca.p7b");
    let records = test_collection["certificates"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    let destination = tempfile::tempdir().unwrap();
    let mut expected = Vec::new();
    for (record, input) in records.iter().zip([
        (
            "root",
            "Westarctica Root CA",
            "westarctica-root-ca.pem",
            "Test approver A on 2026-12-06",
        ),
        (
            "issuing",
            "Westarctica Issuing CA",
            "westarctica-issuing-ca.der",
            "Test approver B on 2026-12-07",
        ),
    ]) {
        let (stem, name, filename, approval) = input;
        assert_eq!(record["name"], name);
        assert_eq!(record["demo"], true);
        let metadata = record["provenance"].as_str().unwrap();
        assert!(metadata.contains(&format!(
            "PKIMGR test {}",
            if stem == "root" { "Root" } else { "Issuing" }
        )));
        assert!(metadata.contains(approval));
        let download = catalog
            .download("westarctica-test", record["id"].as_str().unwrap())
            .unwrap();
        assert_eq!(download.filename, filename);
        let saved_path = destination.path().join(filename);
        download.save_to(&saved_path).unwrap();
        assert_eq!(
            fs::read(saved_path).unwrap(),
            fs::read(directory.path().join(format!("{stem}.cert"))).unwrap()
        );
        expected.push(record["fingerprint"].as_str().unwrap().to_owned());
    }
    let bundle = catalog
        .download("westarctica-test", "westarctica-ca")
        .unwrap();
    let bundle_path = destination.path().join(bundle.filename.as_ref());
    bundle.save_to(&bundle_path).unwrap();
    expected.sort();
    assert_eq!(
        bundle_fingerprints(&fs::read(bundle_path).unwrap()),
        expected
    );
    assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 3);
}

#[test]
fn fixture_directory_cannot_publish_in_any_real_collection() {
    let directory = write_test_directory();
    let error = Catalog::load_westarctica_directory(directory.path(), WestarcticaCatalog::Approved)
        .err()
        .unwrap();
    assert!(error.contains("test fixture and cannot be published"));
    let catalog =
        Catalog::load_westarctica_directory(directory.path(), WestarcticaCatalog::Test).unwrap();
    for id in ["westarctica", "dod", "basu-howard"] {
        let collection = catalog
            .collections()
            .iter()
            .find(|entry| entry.id == id)
            .unwrap();
        assert!(collection.certificates.is_empty());
        assert!(collection.bundle.is_none());
        assert!(catalog.download(id, "westarctica-root-ca").is_none());
        assert!(catalog.download(id, "westarctica-issuing-ca").is_none());
        assert!(catalog.download(id, "westarctica-ca").is_none());
    }
}

#[test]
fn directory_loader_rejects_an_invalid_pair_missing_file_and_invalid_provenance() {
    let directory = write_test_directory();
    let path = directory.path();
    let error = || {
        Catalog::load_westarctica_directory(path, WestarcticaCatalog::Test)
            .err()
            .unwrap()
    };
    fs::write(
        path.join("issuing.cert"),
        include_bytes!("fixtures/ml-dsa-87-wrong-signer.pem"),
    )
    .unwrap();
    assert!(error().contains("Issuing CA signature does not verify"));
    fs::remove_file(path.join("issuing.cert")).unwrap();
    assert!(error().contains("Could not read"));
    assert!(error().contains("issuing.cert"));
    fs::write(
        path.join("root.json"),
        ROOT_RECORD.replace("2026-12-06", "2026-02-30"),
    )
    .unwrap();
    assert!(error().contains("valid YYYY-MM-DD approval date"));
    fs::write(path.join("root.json"), r#"{"source": "Test"}"#).unwrap();
    assert!(error().contains("missing field"));
}
