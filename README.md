# PKIMGR

PKIMGR helps recipients find and download the right public certificate and
check its identity.

v1 scope is public certificate distribution only. Private-key custody,
signing, and issuance are future work.

## Run the demo

Use Node.js 24 or later. The catalog uses Node's built-in HTTP and X.509 APIs
and reads the bundled public certificate at startup.

```sh
node server.mjs
```

Open [PKIMGR on localhost](http://127.0.0.1:3000/) and follow **Demo** →
**PKIMGR DEMO ONLY** → **Download public certificate**. The detail page shows
the SHA-256 hash of the certificate's DER encoding. To compare it independently
with the download, run the following in a second terminal with OpenSSL
installed.

```sh
curl --fail --silent --show-error \
  http://127.0.0.1:3000/collections/demo/demo-certificate/download \
  --output downloaded-demo-certificate.pem
cmp fixtures/demo-certificate.pem downloaded-demo-certificate.pem
openssl x509 -in downloaded-demo-certificate.pem -outform DER | openssl dgst -sha256
```

The fixture in `fixtures/demo-certificate.pem` is a self-signed, non-CA
certificate generated for this demo. Its subject explicitly identifies it as a
test fixture. Only the public certificate is stored. The HTTP handler validates
the source before serving routes. It provides read-only pages and sends original
certificate bytes as a generic attachment. The application has no trust-store
integration.

## Run the acceptance tests

Use Node.js 24 or later and OpenSSL 3.x on your PATH. OpenSSL creates a disposable
PKCS#12 rejection sample during the tests. The application itself needs only
Node.js.

```sh
node --test
```

## Remaining collections

| Collection | Needed before publication |
| --- | --- |
| DoD | Identify an official public distribution source and record provenance for each certificate. |
| Grand Duchy of Westarctica | Obtain the approved public certificates and provenance for both the transitional ECDSA P-384 chain and the post-quantum ML-DSA-87 chain. Verify parsing and metadata extraction against both real chains before release. |
| House of Basu-Howard | Obtain approved public certificates and authoritative provenance from the House. |
