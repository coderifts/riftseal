// schema-2 (MIP 1.2as U-197): the valid cases of the six 4.1 objects that had no golden file (activation evidence, failure report,
// canary block list, owner re-attestation, configuration change, sampling record). Each payload is built from its 2.1 field row: the
// row gives the keys and their order, the fixture gives the values, and a field without a value or a value without a field is an
// error. The signer is the one of the code path (src/executor/receipt.js, src/executor/github-hook/failure-report.js,
// src/issuer/canary.js, src/provision/steps.js, src/issuer/solo.js); the configuration change is defined by the profile and not
// emitted by this implementation, so its case comes from the MIP row alone.
import { encode } from '../cbor.js';
import { ALG } from '../cose.js';
import { digest } from '../digest.js';
import { readTable21 } from './mip21.js';

export const TABLE41_TYP = Object.freeze({
  'activation-evidence': 'application/vnd.riftseal.activation-evidence.v1+cwt',
  'failure-report': 'application/vnd.riftseal.failure-report.v1+cwt',
  'canary-blocklist': 'application/vnd.riftseal.canary-blocklist.v1+cwt',
  'owner-reattestation': 'application/vnd.riftseal.owner-reattestation.v1+cwt',
  'owner-config-change': 'application/vnd.riftseal.owner-config-change.v1+cwt',
  'sampling-record': 'application/vnd.riftseal.sampling-record.v1+cwt',
});

/** The payload of `slug` in the key order of its 2.1 row; `values` by field path. */
export function fromRow21(slug, values) {
  const fields = readTable21()[slug].fields.filter((f) => !f.path.includes('.'));
  const extra = Object.keys(values).filter((p) => !fields.some((f) => f.path === p));
  const missing = fields.filter((f) => !Object.hasOwn(values, f.path)).map((f) => f.path);
  if (extra.length || missing.length) throw new Error(`${slug}: the fixture values are not the 2.1 row (extra: ${extra.join(', ')}; missing: ${missing.join(', ')})`);
  return new Map(fields.map((f) => [f.key.int ?? f.key.text, values[f.path]]));
}

/**
 * @param d { T0, fixed, M, jti, aud, package, receiptCore, targetScope (the Permit `target_scope` map) }
 * @returns { slug: { signer, alg, payload } }
 */
export function table41Signed(d) {
  const { T0, fixed, M } = d;
  const parent = fixed('git/parent-oid', 20);
  return {
    'activation-evidence': { signer: 'executor', alg: ALG.ESP256, payload: fromRow21('activation-evidence', {
      jti: d.jti, aud: d.aud, iat: T0 + 10, package_digest: d.package, consumption_point_id: 'cp-test-1',
      target_scope_hash: digest('target-scope', encode(d.targetScope)), nonce: fixed('nonce/activation', 16),
    }) },
    'failure-report': { signer: 'executor', alg: ALG.ESP256, payload: fromRow21('failure-report', {
      jti: d.jti, iat: T0 + 20, parent_oid: parent, measured_head_oid: fixed('git/measured-head-oid', 20), reason: 'tree_mismatch',
      package_digest: d.package, parents: [parent], expected_tree_sha256: fixed('tree/expected', 32), observed_tree_sha256: fixed('tree/observed', 32),
      check_run_id: 4242,
    }) },
    'canary-blocklist': { signer: 'issuer', alg: ALG.Ed25519, payload: fromRow21('canary-blocklist', {
      iss: 'issuer.riftseal.test', iat: T0, entries: [fixed('canary/entry-1', 32), fixed('canary/entry-2', 32)],
    }) },
    'owner-reattestation': { signer: 'owner', alg: ALG.Ed25519, payload: fromRow21('owner-reattestation', {
      iat: T0, counter_id: fixed('store/counter-id', 32), chain_id: fixed('store/chain-id', 32), predecessor_chain_id: null,
    }) },
    'owner-config-change': { signer: 'owner', alg: ALG.Ed25519, payload: fromRow21('owner-config-change', {
      iat: T0, mode: 'enforce', target: 'refs/heads/main',
    }) },
    'sampling-record': { signer: 'owner', alg: ALG.Ed25519, payload: fromRow21('sampling-record', {
      iat: T0 + 7 * 86400, period_start: T0, period_end: T0 + 7 * 86400, sampling_rate: '0.01',
      samples: [M([['package_digest', d.package], ['receipt_core_digest', d.receiptCore], ['result', 'consistent']])],
    }) },
  };
}
