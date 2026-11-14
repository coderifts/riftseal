// Covers: MIP-CONF-642, MIP-CONF-792.
// P5c 2.5: behavior that existing code already has and existing tests measured only in parts, gathered under the CONF row:
// the unreachable issuer at the consumption point, and the four non-deterministic CBOR forms of MIP-WIRE-1 in one place.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeWorld, seal, issue, consume, consumptionPoint } from './p2a/world.js';
import { decode, CborError } from '../src/cbor.js';

const bytes = (h) => new Uint8Array(Buffer.from(h.replace(/\s+/g, ''), 'hex'));
const codeOf = (h) => { try { decode(bytes(h)); return null; } catch (e) { return e instanceof CborError ? e.code : `throw:${e.message}`; } };

test('MIP-CONF-642: a kibocsátó elérhetetlen: nincs aktiválás, új receipt nem születik, és a tárba nem kerül fogyasztási rekord', async () => {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const cp = consumptionPoint(w, w.store, () => w.lease);
  cp.activate = async () => { throw new Error('ECONNREFUSED'); };
  let effects = 0;
  const r = (await consume(w, p, { cp, effect: async () => { effects += 1; return { outcome: 'REQUEST_DISPATCHED' }; } })).result;
  assert.deepEqual([r.activated, r.reason, r.retry, effects], [false, 'issuer_unreachable', 'allowed', 0]);
  assert.equal(w.store.records.length, 0, 'no consume record');
  assert.equal(r.state, undefined, 'no consume outcome, so no receipt is written');
  assert.equal(cp.audit.at(-1).reason, 'issuer_unreachable');
});

test('MIP-CONF-792: nem determinisztikus CBOR kanonikus bájtként (nem legrövidebb egész vagy hossz, határozatlan hossz, nem bájtlexikografikus kulcsrend, duplikált kulcs): elutasítva', () => {
  const cases = {
    'non-shortest integer (24 encoded in two bytes)': '1900 18',
    'non-shortest length (text of 1 byte with a 1-byte length)': '78 01 61',
    'indefinite-length array': '9f 01 ff',
    'map keys out of bytewise order': 'a2 61 62 01 61 61 02',
    'duplicate map key': 'a2 61 61 01 61 61 02',
  };
  for (const [name, h] of Object.entries(cases)) {
    const code = codeOf(h);
    assert.ok(code && !code.startsWith('throw:'), `${name}: rejected by the decoder (${code})`);
  }
  assert.equal(codeOf('a2 61 61 01 61 62 02'), null, 'control: the same map in deterministic order decodes');
});
