// The approver page (approver-2): static HTML, CSS and one script module, served only by the approver service (never by the agent).
// The page shows what the service rendered itself from the binding (the summary as the plain-language sentence, the sections as
// details, the warnings, the display_digest); it never shows text from the agent. It calls the native WebAuthn API
// (navigator.credentials.create / get) with the server's options through PublicKeyCredential.parseCreationOptionsFromJSON /
// parseRequestOptionsFromJSON and credential.toJSON(), without a polyfill, and writes only through textContent.
// tool-gate-2 (review of tool-gate-1): the rendered lines keep their white space (pre-wrap): without it a browser shows a run of spaces as
// one, and two values that differ in it alone would look the same to the approver; a long value wraps (overflow-wrap) inside its box.
// fix-080 (review-080): the list is built again at every poll; the details an approver opened stay open, by the request's id.

export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const page = (title, body) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<link rel="stylesheet" href="/app.css">
<script type="module" src="/app.js"></script>
</head>
<body>
${body}
</body>
</html>
`;

export const APPROVE_PAGE = page('RiftSeal approval', `<main data-page="approve">
<h1>RiftSeal approval</h1>
<p class="lead">Each request below was rendered by this service from the sealed change itself. Read the sentence and the details,
then touch your security key to approve. Nothing is approved without the touch.</p>
<p id="status" role="status" aria-live="polite"></p>
<ul id="requests" aria-label="Pending requests"></ul>
<p id="empty" hidden>No pending requests.</p>
</main>`);

export const ENROLL_PAGE = page('RiftSeal approver enrollment', `<main data-page="enroll">
<h1>Enroll an approver security key</h1>
<p class="lead">Insert the hardware security key and press the button. The key must be an attested FIDO2 key with a PIN; a phone
or a passkey stored in a password manager is not accepted in the solo profile.</p>
<label for="label">Name of this key</label>
<input id="label" name="label" type="text" maxlength="64" value="Approver key">
<button id="enroll" type="button">Enroll security key</button>
<p id="status" role="status" aria-live="polite"></p>
</main>`);

export const APP_CSS = `body { font: 16px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 48rem; padding: 0 1rem; color: #111; background: #fff; }
li { list-style: none; border: 1px solid #999; border-radius: 6px; padding: 1rem; margin: 1rem 0; }
.sentence { font-weight: 600; }
.digest { font-family: ui-monospace, monospace; font-size: 0.85rem; word-break: break-all; }
.warning { color: #8a1c00; }
li p { white-space: pre-wrap; overflow-wrap: anywhere; }
button { font-size: 1rem; padding: 0.5rem 1rem; }
`;

export const APP_JS = `const $ = (s) => document.querySelector(s);
const status = (t) => { $('#status').textContent = t; };
const post = (path, body) => fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body ?? {}) }).then(async (r) => ({ ok: r.ok, body: await r.json() }));

function item(r, open) {
  const li = document.createElement('li');
  li.dataset.id = r.id;
  const p = document.createElement('p'); p.className = 'sentence'; p.textContent = r.sentence; li.append(p);
  const need = document.createElement('p'); need.textContent = 'Approvals: ' + r.done + ' of ' + r.needed; li.append(need);
  for (const w of r.warnings) { const x = document.createElement('p'); x.className = 'warning'; x.textContent = 'Warning: ' + w; li.append(x); }
  const d = document.createElement('details'); d.open = open === true;
  const s = document.createElement('summary'); s.textContent = 'Details'; d.append(s);
  for (const line of r.details) { const x = document.createElement('p'); x.textContent = line; d.append(x); }
  const dd = document.createElement('p'); dd.className = 'digest'; dd.textContent = 'display_digest ' + r.display_digest; d.append(dd);
  li.append(d);
  const b = document.createElement('button'); b.type = 'button'; b.textContent = 'Approve with security key'; b.dataset.approve = r.id;
  b.addEventListener('click', () => approve(r.id, b));
  li.append(b);
  return li;
}

async function load() {
  const r = await fetch('/api/requests').then((x) => x.json());
  const ul = $('#requests');
  const open = new Set([...ul.children].filter((li) => li.querySelector('details').open).map((li) => li.dataset.id));
  ul.replaceChildren(...r.requests.map((q) => item(q, open.has(q.id))));
  $('#empty').hidden = r.requests.length > 0;
}

async function approve(id, button) {
  button.disabled = true;
  try {
    const o = await post('/api/requests/' + encodeURIComponent(id) + '/options');
    if (!o.ok) { status(o.body.error); return; }
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(o.body.publicKey);
    const credential = await navigator.credentials.get({ publicKey });
    const v = await post('/api/requests/' + encodeURIComponent(id) + '/assertion', credential.toJSON());
    status(v.ok ? v.body.message : v.body.error);
  } catch (e) {
    status(e.name === 'NotAllowedError' ? 'The security key prompt was cancelled or timed out; nothing was approved.' : 'The approval failed: ' + e.name);
  } finally {
    button.disabled = false;
    await load();
  }
}

async function enroll() {
  const b = $('#enroll');
  b.disabled = true;
  try {
    const o = await post('/api/enroll/options', { label: $('#label').value });
    if (!o.ok) { status(o.body.error); return; }
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(o.body.publicKey);
    const credential = await navigator.credentials.create({ publicKey });
    const v = await post('/api/enroll/verify', credential.toJSON());
    status(v.ok ? v.body.message : v.body.error);
  } catch (e) {
    status(e.name === 'InvalidStateError' ? 'This security key is already enrolled.' : e.name === 'NotAllowedError' ? 'The security key prompt was cancelled or timed out; nothing was enrolled.' : 'The enrollment failed: ' + e.name);
  } finally {
    b.disabled = false;
  }
}

const kind = document.querySelector('main')?.dataset.page;
if (kind === 'approve') { load(); setInterval(load, 3000); }
if (kind === 'enroll') $('#enroll').addEventListener('click', enroll);
`;
