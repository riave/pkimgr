import { X509Certificate, createHash } from 'node:crypto'

export const collections = [
  { id: 'demo', name: 'Demo', chains: [{ id: 'fixture', name: 'Public test fixtures' }] },
  { id: 'dod', name: 'DoD', chains: [] },
  {
    id: 'westarctica',
    name: 'Grand Duchy of Westarctica',
    chains: [
      { id: 'ecdsa-p384', name: 'Transitional ECDSA P-384' },
      { id: 'ml-dsa-87', name: 'Post-quantum ML-DSA-87' },
    ],
  },
  { id: 'basu-howard', name: 'House of Basu-Howard', chains: [] },
]

export function demoCertificate(input, provenance) {
  const source = Buffer.from(input)
  let der = source
  if (source[0] !== 0x30) {
    const pem = source.toString('latin1')
    const match = /^[ \t\r\n]*-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----[ \t\r\n]*$/.exec(pem)
    if (!match) {
      throw new Error('Expected exactly one X.509 certificate in PEM or DER')
    }
    const encoded = match[1].replace(/[\r\n]/g, '')
    der = Buffer.from(encoded, 'base64')
    if (der.toString('base64') !== encoded) {
      throw new Error('Invalid certificate PEM encoding')
    }
  }

  const certificate = new X509Certificate(der)
  if (!certificate.raw.equals(der)) {
    throw new Error('Expected exactly one DER certificate with no trailing data')
  }

  const key = certificate.publicKey
  const algorithm = key.asymmetricKeyType === 'ec'
    ? 'EC (' + key.asymmetricKeyDetails.namedCurve + ')'
    : key.asymmetricKeyType
  return {
    id: 'demo-certificate',
    name: 'PKIMGR DEMO ONLY',
    collectionId: 'demo',
    chainId: 'fixture',
    subject: certificate.subject,
    issuer: certificate.issuer,
    notBefore: certificate.validFromDate.toISOString(),
    notAfter: certificate.validToDate.toISOString(),
    algorithm,
    fingerprint: createHash('sha256').update(der).digest('hex'),
    provenance,
    filename: source[0] === 0x30 ? 'demo-certificate.der' : 'demo-certificate.pem',
    source,
  }
}
