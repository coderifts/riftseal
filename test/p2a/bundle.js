// Megfigyelő módú receipt és a verifier bundle-je a tár-tesztekhez (a receipt-mag mezőinek módosításához újraaláírva).
import { makeWorld, seal, issue, consume, M, DISPLAY, SPIFFE } from './world.js';
import { writeReceipt, assembleBundle } from '../../src/executor/stub.js';
import { signReceipt } from '../../src/executor/receipt.js';
import { signObject } from '../../src/fixtures/bundle-build.js';

export async function observeBundle() {
  const w = makeWorld();
  const p = issue(w, seal(w));
  const kss = w.iss.latestKeyStatus();
  await consume(w, p);
  const rc = writeReceipt({ permit: p, outcome: 'REQUEST_DISPATCHED', now: w.now, displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', store: w.store, lease: w.lease, timeErrorBound: 120, maxTimeErrorBound: 250, executorKey: w.K.executor.privateKey, decision: 'approve' });
  const m = w.iss.mandate.payload;
  const hist = signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', 1], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
  const bundleWith = (payload) => assembleBundle({ receipt: signReceipt(payload, w.K.executor.privateKey), permit: p.bytes, mandateBytes: w.mandateBytes, policyBytes: w.policyBytes, register: w.iss.keyRegisterObject(), revocation: w.iss.revocationSnapshot(), keyStatus: [kss], countersignature: undefined, owner: w.K.owner, issuer: w.K.issuer, mandateHistory: [hist], asOf: { value: w.now(), source: 'nts' } });
  return { w, rc, bundleWith };
}

