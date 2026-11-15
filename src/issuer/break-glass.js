// Break-glass (MIP-PROTO-35, MIP-SOLO-5): két tulajdonosi kulcs (két `owner` szerepű credential, WebAuthn-assertion,
// nem a MIP-DEF-21 aláírókulcs), egy csomag, legfeljebb 15 perc, fizetésre és identitásra tilos, kötelező indok-kóddal,
// csak SEALED és WAITING állapotban; szóló profilban az időzár lejárta után, és a 15 perc ettől számít.
// Az indok-kódok zárt listája {incident, outage, security_fix}, a besorolás forrása a policy `classification_table`-je,
// az assertion content-je [break_glass, package_digest, reason_code], az érvényesség min(TTL, duration, 900 s) (MIP 1.2ao).
import { Rejection } from './rejection.js';
import { BREAK_GLASS_MAX_SECONDS, BREAK_GLASS_REASONS } from './constants.js';
import { verifyAssertionRecord } from './webauthn.js';

const hex = (b) => Buffer.from(b).toString('hex');
const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
export const FORBIDDEN_CLASSES = Object.freeze(['payment', 'identity']);

const reject = (hint) => new Rejection('E_PRECONDITION_FAILED', { fieldPath: 'break_glass', hint });

function checkAssertions(iss, bg, d) {
  const creds = new Set();
  for (const rec of bg.get('assertions')) {
    let cred;
    try {
      cred = verifyAssertionRecord(rec, { mandate: iss.mandate.payload, role: 'owner', requireKeyClassA: true, nonces: iss.nonces, purpose: 'break_glass', rpIdHash: iss.rpIdHash, forbidBackupEligible: iss.config.profile === 'solo', origin: iss.config.approvalOrigin ?? null });
    } catch (e) {
      throw reject(`érvénytelen tulajdonosi assertion (${e.code ?? e.message})`);
    }
    const c = rec.get('content');
    if (c[0] !== 'break_glass' || !same(c[1], d) || c[2] !== bg.get('reason_code')) throw reject('az assertion content-je [break_glass, package_digest, reason_code]');
    creds.add(hex(cred.get('credential_id')));
  }
  if (creds.size < 2) throw reject('a break-glass két tulajdonosi kulcsot kér (MIP-PROTO-35)');
}

export function checkBreakGlass(iss, req, d, st) {
  const bg = req.get('break_glass');
  if (!(bg instanceof Map) || !Array.isArray(bg.get('assertions'))) throw reject('a break_glass {reason_code, duration, assertions}');
  if (!Number.isSafeInteger(bg.get('duration')) || bg.get('duration') <= 0 || bg.get('duration') > BREAK_GLASS_MAX_SECONDS) throw reject('a break-glass legfeljebb 15 perc (MIP-PROTO-35)');
  if (!BREAK_GLASS_REASONS.includes(bg.get('reason_code'))) throw reject('érvénytelen indok-kód (MIP-PROTO-35)');
  const domain = req.get('package').get('bindings')[req.get('binding_index')].get('atomicity_domain');
  const cls = iss.policy.payload.get('classification_table').get(domain);
  if (FORBIDDEN_CLASSES.includes(cls)) throw reject(`a break-glass ${cls} célra tilos (MIP-PROTO-35)`);
  if (!['SEALED', 'WAITING'].includes(st.state)) throw reject(`a break-glass csak SEALED és WAITING állapotban (a csomag: ${st.state})`);
  checkAssertions(iss, bg, d);
  if (iss.config.profile === 'solo') {
    try { iss.timelock.effective(`break_glass:${hex(d)}`); } catch (e) { throw reject(e.message); }
  }
}
