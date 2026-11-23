// The clients of the approver service (approver-2): the agent side (its mTLS loopback API: put down a binding, take the records)
// and the page side (what the browser calls; the selftest uses it with the software authenticator, the e2e test drives a real
// browser instead). Both verify the service against its configured certificate, under the RP ID name.
import { request } from 'node:https';

function jsonCall({ host, port, servername, tls, headers = {} }) {
  // live-8d: `signal` (an AbortSignal) ends an open call (the agent's SIGINT during the approval wait)
  return (method, path, body, { signal = undefined } = {}) => new Promise((resolve, reject) => {
    // live-pr-app-2: as the issuer client (live-pr-app-1): every outcome settles the call once; a body that is not JSON, a response
    // error and a response cut off before its end reject (a cut-off response left the call open for ever); an empty body is null
    let settled = false;
    const done = (f) => (v) => { if (!settled) { settled = true; f(v); } };
    const ok = done(resolve); const fail = done(reject);
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const req = request({ host, port, path, method, servername, ...tls, timeout: 10000, signal, headers: { ...(payload ? { 'content-type': 'application/json', 'content-length': payload.length } : {}), ...headers } }, (res) => {
      const c = [];
      res.on('data', (x) => c.push(x));
      res.on('error', (e) => fail(new Error(`${method} ${path} on the approver service: the response failed (${e.code ?? e.message})`)));
      res.on('close', () => { if (!res.complete) fail(new Error(`${method} ${path} on the approver service: the response was cut off before its end`)); });
      res.on('end', () => {
        const text = Buffer.concat(c).toString('utf8');
        let json = null;
        if (text.length) {
          try { json = JSON.parse(text); } catch (e) { fail(new Error(`${method} ${path} on the approver service: the response body is not JSON (${e.message})`)); return; }
        }
        ok({ status: res.statusCode, json });
      });
    });
    req.on('timeout', () => req.destroy(new Error(`timeout: ${method} ${path} on the approver service`)));
    req.on('error', fail);
    if (payload) req.write(payload);
    req.end();
  });
}

/** @param o { port (the agent API port), rpId, ca (the page certificate), key, cert (the agent's client certificate) } */
export function approverAgentClient({ port, rpId, ca, key, cert, host = '127.0.0.1' }) {
  const call = jsonCall({ host, port, servername: rpId, tls: { ca, key, cert } });
  return {
    submit: (binding) => call('POST', '/v1/requests', binding),
    take: (id, opts) => call('GET', `/v1/requests/${encodeURIComponent(id)}`, undefined, opts),
  };
}

/** @param o { port (the page port), rpId, origin, ca (the page certificate) } */
export function approverPageClient({ port, rpId, origin, ca, host = '127.0.0.1' }) {
  const get = jsonCall({ host, port, servername: rpId, tls: { ca }, headers: { host: `${rpId}:${port}` } });
  const post = jsonCall({ host, port, servername: rpId, tls: { ca }, headers: { host: `${rpId}:${port}`, origin } });
  return {
    requests: () => get('GET', '/api/requests'),
    options: (id) => post('POST', `/api/requests/${encodeURIComponent(id)}/options`, {}),
    assertion: (id, credential) => post('POST', `/api/requests/${encodeURIComponent(id)}/assertion`, credential),
  };
}
