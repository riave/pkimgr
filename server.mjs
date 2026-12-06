import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { pathToFileURL } from 'node:url'
import { collections, demoCertificate } from './catalog.mjs'

const fixture = new URL('./fixtures/demo-certificate.pem', import.meta.url)
const escapeHTML = value => String(value).replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character])

function page(title, content) {
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHTML(title)} | PKIMGR</title>
<style>
  body { margin: 2rem auto; padding: 0 1rem; max-width: 46rem; font: 1rem/1.55 system-ui, sans-serif; }
  h1, h2 { line-height: 1.2; } dt { font-weight: 650; margin-top: 1rem; }
  dd { margin: 0; overflow-wrap: anywhere; white-space: pre-line; }
  a { color: #174a91; }
</style>
<header><a href="/">PKIMGR collections</a></header>
<main><h1>${escapeHTML(title)}</h1>${content}</main>
</html>`
}

export function catalogHandler({
  input = readFileSync(fixture),
  provenance = 'fixtures/demo-certificate.pem in riave/pkimgr. Self-signed for PKIMGR testing.',
} = {}) {
  const certificate = demoCertificate(input, provenance)
  const detailsPath = '/collections/' + certificate.collectionId + '/' + certificate.id
  const pages = new Map([
    ['/', page('Certificate collections', '<ul>' + collections.map(collection =>
      `<li><a href="/collections/${collection.id}">${escapeHTML(collection.name)}</a></li>`
    ).join('') + '</ul>')],
    [detailsPath, page(certificate.name, '<p>Public test fixture. For demonstration only.</p><dl>' +
      [
        ['Subject', certificate.subject],
        ['Issuer', certificate.issuer],
        ['Not before (UTC)', certificate.notBefore],
        ['Not after (UTC)', certificate.notAfter],
        ['Public-key algorithm', certificate.algorithm],
        ['SHA-256 fingerprint (DER)', certificate.fingerprint],
        ['Source / provenance', certificate.provenance],
      ].map(([label, value]) => `<dt>${label}</dt><dd>${escapeHTML(value)}</dd>`).join('') +
      `</dl><p><a href="${detailsPath}/download">Download public certificate</a></p>
      <p>Compare the fingerprint with one you obtained from a trusted source before relying on a certificate.</p>`)],
  ])

  for (const collection of collections) {
    const chains = collection.chains.map(chain => {
      const hasCertificate = collection.id === certificate.collectionId && chain.id === certificate.chainId
      const entries = hasCertificate
        ? `<ul><li><a href="${detailsPath}">${escapeHTML(certificate.name)}</a></li></ul>`
        : '<p>No certificates published.</p>'
      return `<h2>${escapeHTML(chain.name)}</h2>${entries}`
    })
    pages.set('/collections/' + collection.id, page(collection.name,
      chains.join('') || '<p>No certificates published.</p>'))
  }

  return (request, response) => {
    response.setHeader('X-Content-Type-Options', 'nosniff')
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      response.writeHead(405, { Allow: 'GET, HEAD' }).end()
      return
    }

    const path = request.url.split('?', 1)[0]
    if (path === detailsPath + '/download') {
      response.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${certificate.filename}"`,
        'Content-Length': certificate.source.length,
      }).end(certificate.source)
      return
    }

    const html = pages.get(path)
    response.writeHead(html ? 200 : 404, { 'Content-Type': 'text/html; charset=utf-8' })
      .end(html ?? page('Page not found', ''))
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  createServer(catalogHandler()).listen(3000, '127.0.0.1', () => {
    console.log('PKIMGR demo listening on http://127.0.0.1:3000')
  })
}
