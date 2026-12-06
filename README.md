# PKIMGR

PKIMGR helps recipients find and download the right public certificate and
check its identity.

v1 scope is public certificate distribution only. Private-key custody,
signing, and issuance are future work.

## Build and launch on Linux

Use a current stable Rust toolchain with Cargo. The verified Linux target is
Debian 13. On that distribution, install these system packages for the Tauri
build and GTK save dialog:

```sh
sudo apt-get install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
```

Build and launch the desktop app from the repository root:

```sh
cargo run --locked -p pkimgr
```

Select **Demo → PKIMGR DEMO ONLY** to inspect the certificate. Choose **Save
public certificate…** to open the native save dialog. Compare the displayed
fingerprint with one from a trusted source before relying on a certificate.

Tauri embeds the HTML, CSS, and JavaScript. The Rust catalog parses one X.509
PEM or DER certificate per source, identifies the public-key algorithm from its
SubjectPublicKeyInfo OID, and hashes the DER bytes. Downloads preserve the
source encoding and write only the file selected in the save dialog. The app
has no trust-store integration.

## Run the acceptance tests

Install the Debian `openssl` package (OpenSSL 3.x) for the independent checks
and disposable private-key rejection samples. The tests can run without
WebKitGTK or a display.

```sh
cargo test --locked
```

The public ML-DSA-87 fixtures under `catalog/tests/fixtures/` are a synthetic
root and issuing CA generated for the tests with OpenSSL 3.5. Their private
keys were discarded. These fixtures are never loaded into the app catalog.

Westarctica chain verification uses the RustCrypto `ml-dsa` crate (0.1.2)
and verifies signatures over the original DER certificate bodies. Publication
requires two ML-DSA-87 CA certificates, a self-signed root, an issuing
certificate signed by that root, and matching issuer names and key identifiers when the issuing certificate supplies one.
The additional negative fixtures are public certificates generated solely
for the tests. Their disposable private keys were discarded.

## Supply approved Westarctica certificates

Put the four files below in a directory controlled by the publication operator.
Each `.cert` file must contain exactly one public X.509 certificate in PEM or
DER. Put the authentic Westarctica Root CA in `root.cert` and the authentic
Westarctica Issuing CA in `issuing.cert`.

```text
westarctica/
├── root.cert
├── root.json
├── issuing.cert
└── issuing.json
```

Each JSON file describes the certificate with the same stem. Use a source URL
or a traceable distribution reference, the approver's name or identifier, and
the approval date in `YYYY-MM-DD` format. Replace all example values with the
actual provenance for that certificate.

```json
{
  "source": "https://example.org/ca/root",
  "approved_by": "Approver name or identifier",
  "approved_on": "2026-12-06"
}
```

Launch the app with the approved directory:

```sh
cargo run --locked -p pkimgr -- --westarctica-catalog /path/to/westarctica
```

The directory is read at startup. Invalid or incomplete inputs leave
Westarctica empty and show an error in the app. A valid pair is available as
two individual downloads, with the original encoding and bytes, and a
generated `westarctica-ca.p7b` containing exactly those two certificates.
Supply the two certificates and their provenance records only. The app
validates the chain and the provenance fields. The publication operator is
responsible for verifying the source and approval before providing the files.

Starting the app without a directory leaves the real Westarctica collection
empty. For isolated verification, a debug build accepts the same layout with
`--westarctica-test-catalog DIRECTORY` and displays the records under
**Westarctica test catalog**. The repository's marked test fixtures are
rejected by the approved-input mode.

## Collection gaps

| Collection | Needed before publication |
| --- | --- |
| DoD | An official public distribution source and certificate provenance. |
| Grand Duchy of Westarctica | Authentic ML-DSA-87 Root and Issuing CA certificates with approved provenance. Each can be downloaded individually once published. The `westarctica-ca.p7b` save option appears only when both records are present and contains their two certificates in DER PKCS#7 certs-only format. |
| House of Basu-Howard | Approved public certificates and authoritative provenance from the House. |
