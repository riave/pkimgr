import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { X509Certificate, createHash, generateKeyPairSync } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { catalogHandler } from './server.mjs'

const pem = readFileSync(new URL('./fixtures/demo-certificate.pem', import.meta.url))
const der = new X509Certificate(pem).raw

async function start(t, options) {
  const server = createServer(catalogHandler(options)).listen(0, '127.0.0.1')
  t.after(() => new Promise(resolve => server.close(resolve)))
  await once(server, 'listening')
  const origin = 'http://127.0.0.1:' + server.address().port
  return (path, options) => fetch(origin + path, options)
}

test('browse to the demo, read identity metadata, and download the original PEM', async t => {
  const request = await start(t)
  const home = await (await request('/')).text()
  const collectionPath = home.match(/href="([^"]+)">Demo</)[1]
  const collection = await (await request(collectionPath)).text()
  const detailsPath = collection.match(/href="([^"]+)">PKIMGR DEMO ONLY</)[1]
  const detailResponse = await request(detailsPath)
  assert.equal(detailResponse.status, 200)
  const details = await detailResponse.text()
  assert.match(details, /Public test fixture/)
  assert.match(details, /<dt>Subject<\/dt><dd>CN=PKIMGR DEMO ONLY/)
  assert.match(details, /<dt>Issuer<\/dt><dd>CN=PKIMGR DEMO ONLY/)
  assert.match(details, /Not before \(UTC\)<\/dt><dd>\d{4}-\d{2}-\d{2}T/)
  assert.match(details, /Not after \(UTC\)<\/dt><dd>\d{4}-\d{2}-\d{2}T/)
  assert.match(details, /Public-key algorithm<\/dt><dd>EC \(secp384r1\)/)
  assert.match(details, /Source \/ provenance<\/dt><dd>fixtures\/demo-certificate\.pem/)
  const displayedFingerprint = details.match(/SHA-256 fingerprint \(DER\)<\/dt><dd>([a-f0-9]{64})/)[1]

  const downloadPath = details.match(/href="([^"]+)">Download public certificate</)[1]
  const download = await request(downloadPath)
  assert.equal(download.status, 200)
  assert.equal(download.headers.get('content-type'), 'application/octet-stream')
  assert.equal(download.headers.get('content-disposition'), 'attachment; filename="demo-certificate.pem"')
  assert.equal(download.headers.get('x-content-type-options'), 'nosniff')
  const downloadedBytes = Buffer.from(await download.arrayBuffer())
  assert.deepEqual(downloadedBytes, pem)
  const downloadedDER = new X509Certificate(downloadedBytes).raw
  assert.equal(createHash('sha256').update(downloadedDER).digest('hex'), displayedFingerprint)
})

test('download preserves DER input bytes', async t => {
  const request = await start(t, { input: der, provenance: 'DER encoding of the public test fixture' })
  const download = await request('/collections/demo/demo-certificate/download')
  assert.equal(download.headers.get('content-disposition'), 'attachment; filename="demo-certificate.der"')
  assert.deepEqual(Buffer.from(await download.arrayBuffer()), der)
})

test('production collections are empty and Westarctica chains are distinct', async t => {
  const request = await start(t)
  for (const id of ['dod', 'westarctica', 'basu-howard']) {
    const path = '/collections/' + id
    const response = await request(path)
    assert.equal(response.status, 200)
    const details = await response.text()
    assert.match(details, /No certificates published/)
    assert.doesNotMatch(details, /demo-certificate/)
    assert.equal((await request(path + '/demo-certificate/download')).status, 404)
    if (id === 'westarctica') {
      assert.match(details, /<h2>Transitional ECDSA P-384<\/h2>/)
      assert.match(details, /<h2>Post-quantum ML-DSA-87<\/h2>/)
    }
  }
})

test('rejects malformed and mixed inputs before registering routes', () => {
  const inputs = {
    'non-certificate PEM': Buffer.from('-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n'),
    'truncated DER': der.subarray(0, -1),
    'garbage bytes': Buffer.from([0xff, 0x00, 0xc1]),
    'PEM with binary prefix': Buffer.concat([Buffer.from([0xff]), pem]),
    'multiple certificates': Buffer.concat([pem, pem]),
    'DER with trailing bytes': Buffer.concat([der, Buffer.from([0x00])]),
  }
  for (const [label, input] of Object.entries(inputs)) {
    assert.throws(() => catalogHandler({ input }), Error, label)
  }
})

test('rejects private-key formats and certificates bundled with keys before registering routes', () => {
  // Disposable keys exist only in test-process memory or subprocess pipes.
  const { privateKey: rsa } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const { privateKey: ec } = generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
  const rsaPEM = rsa.export({ type: 'pkcs1', format: 'pem' })
  const combined = execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1',
    '-noenc', '-keyout', '-', '-days', '1', '-subj', '/CN=Disposable test',
  ], { stdio: ['ignore', 'pipe', 'pipe'] })
  const inputs = {
    'RSA PRIVATE KEY PEM': rsaPEM,
    'EC PRIVATE KEY PEM': ec.export({ type: 'sec1', format: 'pem' }),
    'PRIVATE KEY PEM': ec.export({ type: 'pkcs8', format: 'pem' }),
    'ENCRYPTED PRIVATE KEY PEM': ec.export({
      type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'test',
    }),
    'PKCS#8 DER': ec.export({ type: 'pkcs8', format: 'der' }),
    'PKCS#12': execFileSync('openssl', ['pkcs12', '-export', '-passout', 'pass:'], { input: combined }),
    'certificate followed by private key': Buffer.concat([pem, Buffer.from(rsaPEM)]),
    'private key followed by certificate': Buffer.concat([Buffer.from(rsaPEM), pem]),
  }
  for (const [label, input] of Object.entries(inputs)) {
    assert.throws(() => catalogHandler({ input }), Error, label)
  }
})
