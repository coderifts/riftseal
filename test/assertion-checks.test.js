// Covers: MIP-CONF-863 (MIP-OBJ-18, MIP 1.2as U-193): the issuer's assertion checks beyond the UV bit, shared with the approver tool
// (src/webauthn/checks.js): the UP bit is set; crossOrigin, when present, is false and topOrigin is absent; the sign count per
// credential is strictly greater than the last one seen, unless both are 0 (an authenticator without a counter). The sign count
// table persists (the runtime's sign-counts.json) and is not reset by a restart. The approver record runs the same checks.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeWorld, seal, approvals, issue } from './p2a/world.js';
import { assertionRecord } from '../src/fixtures/build.js';
import { approvalRecord, ApproverError } from '../src/approver/approval.js';
import { SignCountBook, SIGN_COUNT_FILE } from '../src/issuer/sign-counts.js';
import { checkSignCount, WebAuthnCheckError } from '../src/webauthn/checks.js';
import { RP_ID, ORIGIN } from '../src/fixtures/build.js';

/** Two approvals for the sealed package; `o` changes approver1's record (flags, client data, sign count). */
function withFirst(w, s, o) {
  const content = approvals(w, s.digest)[0].get('content');
  return [
    assertionRecord(w.K.approver1, content, { nonce: w.iss.nonces.issue('approval'), iat: w.now(), ...o }),
    assertionRecord(w.K.approver2, content, { nonce: w.iss.nonces.issue('approval'), iat: w.now() }),
  ];
}
const codeOf = (r) => /invalid approval \((E_[A-Z_]+)\)/.exec(r.rejection?.hint ?? '')?.[1] ?? (r.payload ? 'issued' : r.rejection?.code);

test('MIP-CONF-863: an approver assertion without the UP bit, with crossOrigin true or with a topOrigin, or with a sign count not above the last one seen, is rejected (E_UP, E_CROSS_ORIGIN, E_TOP_ORIGIN, E_SIGN_COUNT); a sign count of 0 after 0 is accepted', () => {
  const w = makeWorld();
  const one = (o, domain) => { const s = seal(w, { domain }); return codeOf(issue(w, s, { approvals: withFirst(w, s, o) })); };
  assert.equal(one({ up: false }, 'github:o/r#up'), 'E_UP');
  assert.equal(one({ clientData: { crossOrigin: true } }, 'github:o/r#co'), 'E_CROSS_ORIGIN');
  assert.equal(one({ clientData: { topOrigin: 'https://evil.example' } }, 'github:o/r#to'), 'E_TOP_ORIGIN');
  // the sign count: 10 accepted, then 10 again and 9 rejected, 11 accepted
  assert.equal(one({ signCount: 10 }, 'github:o/r#c10'), 'issued');
  assert.equal(one({ signCount: 10 }, 'github:o/r#c10b'), 'E_SIGN_COUNT');
  assert.equal(one({ signCount: 9 }, 'github:o/r#c9'), 'E_SIGN_COUNT');
  assert.equal(one({ signCount: 11 }, 'github:o/r#c11'), 'issued');
  // an authenticator without a counter (0 and 0): no check; once a counter was seen, 0 is a regression
  const z = makeWorld();
  const zero = (domain) => { const s = seal(z, { domain }); return codeOf(issue(z, s, { approvals: withFirst(z, s, { signCount: 0 }) })); };
  assert.deepEqual([zero('github:o/r#z1'), zero('github:o/r#z2')], ['issued', 'issued']);
  assert.throws(() => checkSignCount(5, 0), (e) => e instanceof WebAuthnCheckError && e.code === 'E_SIGN_COUNT');
  // a replayed record is named by its nonce first, not by the sign count
  const s = seal(w, { domain: 'github:o/r#replay' });
  const recs = withFirst(w, s, {});
  assert.equal(codeOf(issue(w, s, { approvals: recs })), 'issued');
  assert.equal(codeOf(issue(w, seal(w, { domain: 'github:o/r#replay2' }), { approvals: recs })), 'E_NONCE_REUSED');
});

test('approver-2: the sign count table persists in the runtime file and a reload keeps it (no reset by a restart); an unreadable table is not reset silently', () => {
  const dir = mkdtempSync(join(tmpdir(), 'rs-signcount-'));
  try {
    const file = join(dir, SIGN_COUNT_FILE);
    const a = new SignCountBook({ file });
    a.check('aa'.repeat(16), 7);
    a.record('aa'.repeat(16), 7);
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { ['aa'.repeat(16)]: 7 });
    const b = new SignCountBook({ file });
    assert.throws(() => b.check('aa'.repeat(16), 7), /E_SIGN_COUNT: the sign count 7 is not greater than the last one seen \(7\)/);
    b.check('aa'.repeat(16), 8);
    (new SignCountBook()).check('aa'.repeat(16), 1); // an in-memory table of another issuer knows nothing
    const bad = join(dir, 'bad.json');
    writeFileSync(bad, '{not json');
    assert.throws(() => new SignCountBook({ file: bad }), /bad\.json is not a readable sign count table .*it is not reset silently/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('approver-2: the approver record (riftseal-approve record) runs the same checks as the issuer: UP, crossOrigin, topOrigin, besides the challenge, origin, RP ID, UV and BE', () => {
  const w = makeWorld();
  const s = seal(w);
  const content = approvals(w, s.digest)[0].get('content');
  const nonce = new Uint8Array(16).fill(7);
  const toAssertion = (rec) => {
    const a = rec.get('assertion');
    return { authenticatorData: a.get('authenticatorData'), clientDataJSON: a.get('clientDataJSON'), signature: a.get('signature'), credentialId: a.get('credential_id') };
  };
  const record = (o) => approvalRecord({ nonce, content, iat: 1, assertion: toAssertion(assertionRecord(w.K.approver1, content, { nonce, ...o })), origin: ORIGIN, rpId: RP_ID, profile: 'solo' });
  assert.ok(record({}) instanceof Map);
  for (const [o, code] of [[{ up: false }, 'E_UP'], [{ clientData: { crossOrigin: true } }, 'E_CROSS_ORIGIN'], [{ clientData: { topOrigin: 'https://x.example' } }, 'E_TOP_ORIGIN'], [{ uv: false }, 'E_UV'], [{ origin: 'https://evil.example' }, 'E_ORIGIN']]) {
    assert.throws(() => record(o), (e) => e instanceof ApproverError && e.code === 'E_ASSERTION_MISMATCH' && e.message.startsWith(`E_ASSERTION_MISMATCH: ${code}: `), code);
  }
});
