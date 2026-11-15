// Sandbox secret scan before deployment (MIP-MCP-1): the executor sandbox (environment, files) may hold no secret value or
// signing key; the broker substitutes the secret.
export const PRIVATE_KEY_MARKER = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;

/** @param sandbox { env: { name: value }, files: { path: content } } @param secretValues the broker's secret values */
export function scanSandbox(sandbox, secretValues) {
  const findings = [];
  const check = (where, text) => {
    if (PRIVATE_KEY_MARKER.test(text)) findings.push({ where, kind: 'signing_key' });
    if (secretValues.some((s) => s && text.includes(s))) findings.push({ where, kind: 'secret' });
  };
  for (const [k, v] of Object.entries(sandbox.env ?? {})) check(`env:${k}`, String(v));
  for (const [p, c] of Object.entries(sandbox.files ?? {})) check(`file:${p}`, String(c));
  return { deploy: findings.length === 0, findings };
}
