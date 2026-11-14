// A sandbox titok-szkennelése a telepítés előtt (MIP-MCP-1): a végrehajtó sandboxában (környezet, fájlok) titok-érték vagy
// aláírókulcs nem állhat; a titkot a broker helyettesíti be.
export const PRIVATE_KEY_MARKER = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;

/** @param sandbox { env: { név: érték }, files: { útvonal: tartalom } } @param secretValues a broker titok-értékei */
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
