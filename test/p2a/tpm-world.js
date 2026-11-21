// World for the P2b TPM tests: an own swtpm instance with a temporary state directory, the TPM backend (src/store/tpm/), the
// EK certificate of the test TPM vendor, the attesting registration (challenge → ActivateCredential → two NV_Certify), and the
// test TSA. Without swtpm the tests are skipped (in CI the apt-get install swtpm step provides it).
import { createHash } from 'node:crypto';
import { makeWorld, reattestation, consumptionPoint, M } from './world.js';
import { after } from 'node:test';
import { startSwtpm, stopAllSwtpm, swtpmVersion } from '../../src/store/tpm/swtpm.js';
import { SyncTransport } from '../../src/store/tpm/sync-transport.js';
import { TpmBackend } from '../../src/store/tpm/backend.js';
import { SoftStore } from '../../src/store/soft/store.js';
import { EMPTY_ROOT } from '../../src/store/soft/merkle.js';
import { tpmVendor } from '../../src/fixtures/tpm-vendor.js';
import { testTsa } from '../../src/fixtures/test-tsa.js';

export const SWTPM = swtpmVersion();
export const SKIP = SWTPM ? false : 'swtpm is not installed (the TPM tests are skipped)';

/**
 * live-6: every test file that starts swtpm calls this once at the top level; its after hook stops every swtpm child the file
 * started (SIGTERM, SIGKILL after the grace period, stdio closed, unref), so a child left over by a failed test cannot keep the
 * file's process from exiting.
 */
export function swtpmCleanup() { after(() => stopAllSwtpm()); }
const sha256 = (...p) => new Uint8Array(createHash('sha256').update(Buffer.concat(p.map((x) => Buffer.from(x)))).digest());

/** An swtpm instance with the TPM backend on it (indexes defined, no provisioning). */
export async function tpmBackend({ dir, define = {}, akHierarchy, akTemplate } = {}) {
  const sw = await startSwtpm({ dir });
  const transport = new SyncTransport({ port: sw.port, ctrlPort: sw.ctrlPort });
  const close = async () => { await transport.close(); await sw.stop(); sw.remove(); };
  try {
    const backend = new TpmBackend({ transport, akHierarchy, akTemplate });
    if (define !== null) backend.define(define);
    return { sw, transport, backend, close };
  } catch (e) {
    await close(); // also stops on a construction error (otherwise the swtpm child keeps the process open)
    throw e;
  }
}

/**
 * The full TPM world: the P2a world (issuer, mandate, policy with the vendor root and the test TSA pin), a registered
 * attesting TPM store and its consumption point. @param o { define, provision, register: false, ekCert: 'none' | 'revoked', … }
 */
export async function tpmWorld(o = {}) {
  const vendor = tpmVendor();
  const tsa = testTsa();
  const w = makeWorld({
    ...o.world,
    config: { enforcement: 'broker', ...(o.world?.config ?? {}) },
    policy: (p) => {
      p.set('tpm_vendor_roots', [vendor.rootDer]);
      if (o.revokedEkSerials) p.set('tpm_ek_revoked_serials', o.revokedEkSerials); // MIP 1.2ao: the policy is the source
      p.set('anchor_sources', [...p.get('anchor_sources'), M([['kind', 'tsa'], ['name', 'tsa-p2b'], ['public_key', tsa.coseKey]])]);
      return o.world?.policy ? o.world.policy(p) : p;
    },
  });
  w.iss.tsa = tsa;
  const t = await tpmBackend({ define: o.define, akHierarchy: o.akHierarchy, akTemplate: o.akTemplate });
  try {
    return finishWorld(w, t, vendor, tsa, o);
  } catch (e) {
    await t.close();
    throw e;
  }
}

function finishWorld(w, t, vendor, tsa, o) {
  const store = new SoftStore({
    storeId: 'tpm-store-1', tpm: t.backend, signingKey: w.K.executor.privateKey, now: w.now, anchorInterval: 3600,
    verifyReattestation: (b) => Boolean(w.iss.openReattestation(b)), evidenceVerifier: (x) => w.iss.verifyEvidence(x), faults: o.faults ?? {},
  });
  const tw = { ...w, ...t, vendor, tsa, tpmStore: store };
  if (o.provision !== false) store.provision();
  tw.tpmLease = w.controller.acquire('tpm-store-1', 'tpm-writer-1', { store });
  if (o.register !== false) registerTpm(tw, o);
  tw.tpmCp = consumptionPoint(w, store, () => tw.tpmLease);
  return tw;
}

/** The attesting registration (challenge, ActivateCredential, the two NV_Certify over the registration nonce). */
export function registerTpm(tw, o = {}) {
  const id = tw.backend.identity();
  const ekCert = o.ekCert === 'none' ? null : tw.vendor.issueEkCert(id.ekPoint);
  const ch = tw.iss.tpmChallenge({ storeId: 'tpm-store-1', ekPublic: id.ekPublic, ekCert: ekCert?.der ?? null, akPublic: id.akPublic, akQualifiedName: id.akQualifiedName });
  const credential = o.skipActivation ? new Uint8Array(32) : tw.backend.activate(ch);
  const certify = tw.backend.attest(ch.nonce);
  const pubs = tw.backend.nvPublics();
  const ids = o.ids ?? tw.backend.read();
  const reatt = reattestation(tw.K.owner, { counterId: ids.counterId, chainId: ids.chainId });
  tw.tpmReatt = reatt;
  const st = tw.iss.registerTpmStore({ storeId: 'tpm-store-1', reattestation: reatt, epoch: tw.tpmLease.epoch, credential, counterPublic: pubs.counter.public, chainPublic: pubs.chain.public, certify });
  const h = tw.tpmStore.lastHead;
  tw.iss.setInitialAnchor('tpm-store-1', { size: 0, root: EMPTY_ROOT, counter: h.counter, chain: h.chain });
  tw.iss.config.consumptionPoints['cp-tpm-1'] = { kind: 'broker', storeId: 'tpm-store-1' };
  return st;
}

export { sha256 };
