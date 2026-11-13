// A PR fej-commitjának trailerei (git-interpret-trailers: a kulcs ASCII alfanumerikus és kötőjel, utána kettőspont, a
// trailer-blokk az utolsó bekezdés, előtte üres sor): `CodeRifts-Permit: <jti 32 kisbetűs hex>`, `CodeRifts-Package:
// <package_digest 64 kisbetűs hex>` (MIP-GIT-12), `Permit-Proof: <base64 COSE_Sign1>` legfeljebb 4 KiB (MIP-GIT-27), és (P3b)
// `CodeRifts-Permit-Digest: <a Permit 2.2 permit-digestje, 64 kisbetűs hex>`, amely szerint a check a Permitet a láncon keresi.
export const PROOF_MAX = 4096;
const LINE = /^([A-Za-z0-9-]+):[ \t]?(.*)$/;

export function parseTrailers(message) {
  const paras = String(message).replace(/\n+$/, '').split(/\n[ \t]*\n/);
  if (paras.length < 2) return new Map();
  const lines = paras.at(-1).split('\n');
  if (!lines.every((l) => LINE.test(l))) return new Map();
  return new Map(lines.map((l) => { const m = LINE.exec(l); return [m[1], m[2]]; }));
}

/** @returns { ok, reason?, jti, packageDigest, proof } a MIP-GIT-12 / MIP-GIT-27 alakja szerint */
export function permitTrailers(message) {
  const t = parseTrailers(message);
  const jti = t.get('CodeRifts-Permit'); const pkg = t.get('CodeRifts-Package'); const proof = t.get('Permit-Proof');
  const permitDigest = t.get('CodeRifts-Permit-Digest');
  if (!proof) return { ok: false, reason: 'nincs Permit-Proof trailer (MIP-GIT-27)' };
  if (proof.length > PROOF_MAX || !/^[A-Za-z0-9+/]+={0,2}$/.test(proof)) return { ok: false, reason: 'hibás Permit-Proof trailer (base64, legfeljebb 4 KiB; MIP-GIT-27)' };
  if (!/^[0-9a-f]{32}$/.test(jti ?? '') || !/^[0-9a-f]{64}$/.test(pkg ?? '')) return { ok: false, reason: 'a CodeRifts-Permit 32, a CodeRifts-Package 64 kisbetűs hex (MIP-GIT-12)' };
  if (!/^[0-9a-f]{64}$/.test(permitDigest ?? '')) return { ok: false, reason: 'nincs vagy hibás CodeRifts-Permit-Digest trailer (64 kisbetűs hex; P3b)' };
  return { ok: true, jti, packageDigest: pkg, permitDigest, proof: new Uint8Array(Buffer.from(proof, 'base64')) };
}

export function trailerBlock({ jti, packageDigest, permitDigest, proof }) {
  return `CodeRifts-Permit: ${jti}\nCodeRifts-Package: ${packageDigest}\nCodeRifts-Permit-Digest: ${permitDigest}\nPermit-Proof: ${Buffer.from(proof).toString('base64')}`;
}
