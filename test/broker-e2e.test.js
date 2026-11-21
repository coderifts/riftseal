// P5a end to end: the executor stub requests an MCP tools/call effect → Permit → broker → mock MCP server (test CA) → receipt
// (software store observe, TPM store enforce) → verifier exit 0; with the TPM store the request-binding receipt is
// `proves: request`, the `wire_digest` is a signed executor statement (MIP-WIRE-10), without secret values (MIP-WIRE-12).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mcpWorld, sealMcp, issueMcp, frame, MCP_SCOPE, MCP_HOST } from './p5a/mcp-world.js';
import { scopeMandate } from './p2a/world.js';
import { SECRET } from './p5a/broker-world.js';
import { swtpmCleanup, SKIP, tpmWorld } from './p2a/tpm-world.js';

swtpmCleanup(); // live-6: the swtpm children of this file stop in its after hook
import { consumptionPoint, anchor, M, DISPLAY, SPIFFE, decode } from './p2a/world.js';
import { McpAdapter } from '../src/adapter/mcp/adapter.js';
import { brokerReceiptPayload } from '../src/broker/receipt-guard.js';
import { wireDigest } from '../src/broker/wire.js';
import { observeReceiptPayload, enforcedReceiptPayload, signReceipt } from '../src/executor/receipt.js';
import { assembleBundle } from '../src/executor/stub.js';
import { anchorReceipt } from '../src/issuer/anchor-tsa.js';
import { signObject } from '../src/fixtures/bundle-build.js';
import { verifyBundle } from '../src/verifier/index.js';
import { verify as coseVerify } from '../src/cose.js';
import { digest } from '../src/digest.js';

const same = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const T = SKIP ? { skip: SKIP } : {};

function historyOf(w) {
  const m = w.iss.mandate.payload;
  return signObject(w.K.owner, 'mandate-history', M([[6, m.get(5)], ['mandate_version', m.get('mandate_version')], ['mandate_digest', w.iss.mandate.digest], ['valid_from', m.get(5)], ['previous_mandate_digest', null]]));
}

async function callCreate(bw) {
  const s = sealMcp(bw.w, [{ name: 'create_issue', arguments: { title: 'e2e' } }]);
  const p = issueMcp(bw.w, s);
  assert.ok(p.payload, p.rejection?.message);
  const r = await bw.adapter.callTool({ rawFrame: frame('create_issue', { title: 'e2e' }), permit: p, pkg: s.pkg });
  assert.equal(r.result.state, 'COMMITTED');
  const sent = bw.mock.log.filter((e) => e.req.target === '/mcp').at(-1).raw;
  assert.ok(same(r.result.detail.wireDigest, wireDigest(sent)), 'the wire_digest is that of the bytes on the wire');
  return { s, p, r };
}

test('P5a e2e (software store, observe): stub → Permit → broker → mock MCP → receipt with the wire_digest → verifier exit 0, proves: decision', async () => {
  const bw = await mcpWorld();
  try {
    const { p, r } = await callCreate(bw);
    const kss = bw.w.iss.latestKeyStatus();
    const base = observeReceiptPayload({
      permit: p.payload, outcome: r.result.outcome, iat: bw.w.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: 'kss-1', storeId: bw.w.store.storeId,
      writerEpoch: bw.w.lease.epoch, timeErrorBound: 120, maxTimeErrorBound: 250, inventoryAtConsumption: p.payload.get('inventory_state'), receiptSeq: 0, previousCoreDigest: null,
      decision: 'approve', inferenceEgressSummary: bw.broker.egressSummary(),
    });
    const payload = brokerReceiptPayload(base, { wireDigest: r.result.detail.wireDigest, secretValues: [SECRET] });
    const bytes = signReceipt(payload, bw.w.K.executor.privateKey);
    assert.ok(!Buffer.from(bytes).includes(Buffer.from(SECRET)));
    const bundle = assembleBundle({ receipt: bytes, permit: p.bytes, mandateBytes: bw.w.mandateBytes, policyBytes: bw.w.policyBytes, register: bw.w.iss.keyRegisterObject(), revocation: bw.w.iss.revocationSnapshot(), keyStatus: [kss], countersignature: undefined, owner: bw.w.K.owner, issuer: bw.w.K.issuer, mandateHistory: [historyOf(bw.w)], asOf: { value: bw.w.now(), source: 'nts' } });
    const v = verifyBundle(bundle);
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail?.reasons ?? v.output));
    assert.equal(v.output.proves, 'decision');
  } finally { await bw.close(); }
});

test('P5a e2e (TPM store, enforce): stub → Permit → broker → mock MCP → anchored receipt → verifier exit 0, the request-binding receipt proves: request', T, async () => {
  // MIP 1.2ap U-115: the scope.hosts of the TPM world mandate also contains the MCP host (following the mcpWorld own world)
  const tw = await tpmWorld({ world: { mandate: scopeMandate({ hosts: ['api.github.com', MCP_HOST] }) } });
  let bw;
  try {
    bw = await mcpWorld({ worldInstance: tw });
    const cp = consumptionPoint(tw, tw.tpmStore, () => tw.tpmLease, { id: 'cp-tpm-1', targetScope: MCP_SCOPE });
    bw.cp = cp;
    bw.adapter = new McpAdapter({ ...bw.adapter, cp });
    const { p, r } = await callCreate(bw);
    assert.equal(p.payload.get('enforcement'), 'broker');
    assert.equal(anchor(tw, tw.tpmStore).accepted, true);
    const kss = tw.iss.latestKeyStatus();
    const kssId = decode(coseVerify(kss, tw.K.issuer.publicKey).payload).get('snapshot_id');
    const base = enforcedReceiptPayload({
      permit: p.payload, outcome: r.result.outcome, iat: tw.now(), displayDigest: DISPLAY, workloadId: SPIFFE, keyStatusSnapshotId: kssId, storeId: 'tpm-store-1',
      writerEpoch: tw.tpmLease.epoch, timeErrorBound: 120, maxTimeErrorBound: 250, inventoryAtConsumption: 'clean', receiptSeq: 0, previousCoreDigest: null,
      decision: 'approve', attestationDigest: digest('input', tw.tpmStore.lastHead.tpm.chain.attest), inferenceEgressSummary: bw.broker.egressSummary(),
    });
    const payload = brokerReceiptPayload(base, { wireDigest: r.result.detail.wireDigest, secretValues: [SECRET] });
    tw.clock.t += 60;
    const anchored = anchorReceipt(tw.tsa, signReceipt(payload, tw.K.executor.privateKey), tw.now());
    tw.clock.t += 10;
    const cs = tw.iss.countersign(M([['mip_version', 'riftseal-mip/1.0'], ['receipt', anchored.bytes]]));
    const bundle = assembleBundle({ receipt: anchored.bytes, permit: p.bytes, mandateBytes: tw.mandateBytes, policyBytes: tw.policyBytes, register: tw.iss.keyRegisterObject(), revocation: tw.iss.revocationSnapshot(), keyStatus: [kss], countersignature: cs, owner: tw.K.owner, issuer: tw.K.issuer, mandateHistory: [historyOf(tw)], asOf: { value: tw.now() - 10, source: 'anchored' } });
    const v = verifyBundle(bundle);
    assert.equal(v.exitCode, 0, JSON.stringify(v.detail?.reasons ?? v.output));
    assert.equal(v.output.countersign, 'valid');
    assert.equal(v.output.proves, 'request');
  } finally {
    await bw?.close();
    await tw.close();
  }
});
