// The clients of the approver service (approver-2): the agent side (its mTLS loopback API: put down a binding, take the records)
// and the page side (what the browser calls; the selftest uses it with the software authenticator, the e2e test drives a real
// browser instead). Both verify the service against its configured certificate, under the RP ID name.
import { request } from 'node:https';

function jsonCall({ host, port, servername, tls, headers = {} }) {
  return (method, path, body) => new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const req = request({ host, port, path, method, servername, ...tls, timeout: 10000, headers: { ...(payload ? { 'content-type': 'application/json', 'content-length': payload.length } : {}), ...headers } }, (res) => {
      const c = [];
      res.on('data', (x) => c.push(x));
      res.on('end', () => { let json = null; try { json = JSON.parse(Buffer.concat(c).toString('utf8')); } catch { json = null; } resolve({ status: res.statusCode, json }); });
    });
    req.on('timeout', () => req.destroy(new Error(`timeout: ${method} ${path} on the approver service`)));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/** @param o { port (the agent API port), rpId, ca (the page certificate), key, cert (the agent's client certificate) } */
export function approverAgentClient({ port, rpId, ca, key, cert, host = '127.0.0.1' }) {
  const call = jsonCall({ host, port, servername: rpId, tls: { ca, key, cert } });
  return {
    submit: (binding) => call('POST', '/v1/requests', binding),
    take: (id) => call('GET', `/v1/requests/${encodeURIComponent(id)}`),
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
