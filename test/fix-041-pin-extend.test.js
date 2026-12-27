// fix-041: riftseal-provision pin-extend --receipt-chain-head reads the pin's issuer_keys as the verifier reads the pin
// (src/verifier/keys.js pinnedKeys): an entry that is not an object, a cose_key that is not a hex string of whole bytes (an odd
// length was cut short by Buffer.from before and could still decode to a key), a COSE_Key the verifier does not support, or a kid
// that is not the key's RFC 9679 thumbprint stops the step by name; before fix-041 such an entry dropped out of the list.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pinIssuerKeys } from '../src/provision/pin-extend.js';
import { ProvisionError } from '../src/provision/journal.js';

const PIN = JSON.parse(readFileSync(new URL('../conformance/bundles/valid.v1/pin.json', import.meta.url), 'utf8'));

test('fix-041 pin-extend: every issuer_keys entry of the pin is read as the verifier reads it; a malformed entry stops the step by name, nothing drops out', () => {
  assert.equal(pinIssuerKeys(PIN).length, PIN.issuer_keys.length);
  const [first] = PIN.issuer_keys;
  const cases = [
    [[...PIN.issuer_keys, { kid: '00', cose_key: 'zz' }], /issuer_keys\[2\]\.cose_key is not a hex string of whole bytes/],
    [[first, { kid: first.kid, cose_key: `${first.cose_key}0` }], /issuer_keys\[1\]\.cose_key is not a hex string of whole bytes/],
    [[null], /issuer_keys\[0\] is not an object with kid and cose_key/],
    [[{ ...first, kid: '00' }], /issuer_keys\[0\] kid is not the RFC 9679 thumbprint of the key/],
    [[{ kid: '00', cose_key: 'a0' }], /issuer_keys\[0\] is not a supported COSE_Key/],
    [[], /carries no readable issuer_keys/],
  ];
  for (const [keys, re] of cases) {
    assert.throws(() => pinIssuerKeys({ ...PIN, issuer_keys: keys }), (e) => e instanceof ProvisionError && /^pin-extend: /.test(e.message) && re.test(e.message) && /nothing was written$/.test(e.message), re.source);
  }
  assert.throws(() => pinIssuerKeys({ ...PIN, issuer_keys: undefined }), /carries no readable issuer_keys/);
});
