const { invoke } = window.__TAURI__.core;
const collectionList = document.querySelector('#collections');
const collectionName = document.querySelector('#collection-name');
const collectionContent = document.querySelector('#collection-content');
const details = document.querySelector('#details');
const statusMessage = document.querySelector('#status');

function element(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label, action) {
  const control = element('button', label);
  control.type = 'button';
  control.addEventListener('click', action);
  return control;
}

function downloadButton(label, collectionId, id) {
  return button(label, async (event) => {
    const control = event.currentTarget;
    control.disabled = true;
    statusMessage.textContent = '';
    try {
      const saved = await invoke('save_download', { collectionId, id });
      statusMessage.textContent = saved ? 'File saved.' : 'Save canceled.';
    } catch (error) {
      statusMessage.textContent = String(error);
    } finally {
      control.disabled = false;
    }
  });
}

function showCertificate(collection, certificate) {
  const heading = element('h3', certificate.name);
  heading.id = 'certificate-name';
  heading.tabIndex = -1;
  const toolbar = element('div');
  toolbar.className = 'certificate-header';
  toolbar.append(heading, downloadButton('Save public certificate…', collection.id, certificate.id));
  const fields = element('dl');
  for (const [label, value] of [
    ['Subject', certificate.subject],
    ['Issuer', certificate.issuer],
    ['Not before (UTC)', certificate.notBefore],
    ['Not after (UTC)', certificate.notAfter],
    ['Public-key algorithm', certificate.algorithm],
    ['SHA-256 fingerprint (DER)', certificate.fingerprint],
    ['Source / provenance', certificate.provenance],
  ]) {
    const term = element('dt', label);
    const description = element('dd');
    description.append(label.startsWith('SHA-256') ? element('code', value) : value);
    fields.append(term, description);
  }
  details.replaceChildren(toolbar);
  if (certificate.demo) details.append(element('p', 'Public test fixture. For demonstration only.'));
  details.append(fields);
  details.hidden = false;
  heading.focus();
}

function showCollection(collection, control) {
  for (const active of collectionList.querySelectorAll('[aria-current]')) {
    active.removeAttribute('aria-current');
  }
  control.setAttribute('aria-current', 'true');
  collectionName.textContent = collection.name;
  collectionContent.replaceChildren();
  details.hidden = true;
  statusMessage.textContent = '';

  if (collection.chain) collectionContent.append(element('h3', collection.chain));
  if (collection.certificates.length === 0) {
    collectionContent.append(element('p', 'No certificates published.'));
  } else {
    const list = element('ul');
    for (const certificate of collection.certificates) {
      const item = element('li');
      item.append(button(certificate.name, () => showCertificate(collection, certificate)));
      list.append(item);
    }
    collectionContent.append(list);
  }
  if (collection.bundle) {
    collectionContent.append(downloadButton(
      'Save ' + collection.bundle.filename + '…', collection.id, collection.bundle.id,
    ));
  }
}

async function load() {
  try {
    const [collections, error] = await invoke('list_collections');
    if (error) {
      const alert = document.querySelector('#catalog-error');
      alert.textContent = error;
      alert.hidden = false;
    }
    for (const collection of collections) {
      const item = element('li');
      const control = button(collection.name, () => showCollection(collection, control));
      item.append(control);
      collectionList.append(item);
      if (collection.id === 'demo') showCollection(collection, control);
    }
  } catch (error) {
    statusMessage.textContent = 'Could not load the certificate catalog. ' + String(error);
  }
}

load();
