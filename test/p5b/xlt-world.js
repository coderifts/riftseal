// The world of the P5b translator and UI tests: the P2a world with the hash of the built-in translators in the (owner-signed) policy, the issuer
// translator register and material source (`iss.config.xlt`), the deterministic materials and the test authenticator.
import { makeWorld, issue, M } from '../p2a/world.js';
import { sealPackage } from '../../src/executor/package.js';
import { bindingFor } from '../../src/xlt/material.js';
import { renderBinding } from '../../src/xlt/render.js';
import { TranslatorRegistry } from '../../src/xlt/registry.js';
import { SCHEMAS, SCHEMA_PINS, translatorDigests, translatorsList } from '../../src/fixtures/render-cases.js';
import { approvalRequest } from '../../src/ui/approval.js';
import { TestAuthenticator } from '../../src/ui/test-authenticator.js';

const hex = (b) => Buffer.from(b).toString('hex');

export const PATTERN = M([['name', 'ui-confirm'], ['idempotent', true], ['reversibility', 'exact'], ['translator', 'F2']]);

/** @param o { policy, mandate, patterns, config (the issuer deployment config: profile, approvalOrigin, rpId) } */
export function xltWorld(o = {}) {
  const w = makeWorld({
    ...(o.config ? { config: o.config } : {}),
    policy: (p) => {
      p.set('translator_digests', translatorDigests());
      p.set('interactive_patterns', o.patterns ?? [PATTERN]);
      return o.policy ? o.policy(p) : p;
    },
    mandate: (m) => {
      m.get('scope').set('auto_permit_allowlist', o.allowlist ?? ['ui-confirm']);
      return o.mandate ? o.mandate(m) : m;
    },
  });
  w.materials = new Map();
  w.registry = new TranslatorRegistry({ signed: [w.iss.policy.payload, w.iss.mandate.payload], schemaPins: SCHEMA_PINS });
  w.iss.config.xlt = { registry: w.registry, schemas: SCHEMAS, material: (pd, i) => w.materials.get(`${hex(pd)}:${i}`) ?? null };
  return w;
}

/** The package from the renderable materials; the materials go into the issuer material source. */
export function sealMaterials(w, materials, { domain = 'github:o/r', reversibility = 'none', register = true } = {}) {
  const bindings = materials.map((m) => bindingFor(m.kind, m.body, { form: m.form, domain, reversibility }));
  const s = sealPackage({
    bindings, policyDigest: w.iss.policy.digest, mandateDigest: w.iss.mandate.digest, workloadId: 'spiffe://riftseal.test/workload/wl-test-1',
    executorId: 'exec-test-1', expiresAt: w.now() + 3600, commitments: [{ path: ['base_versions', 'refs/heads/main'], value: 'b'.repeat(40) }], translators: translatorsList(),
  });
  if (register) materials.forEach((m, i) => w.materials.set(`${hex(s.digest)}:${i}`, m));
  return { ...s, materials };
}

export const renderOf = (w, s, i = 0) => renderBinding({ pkg: s.pkg, bindingIndex: i, material: s.materials[i], registry: w.registry, schemas: SCHEMAS });

/** The assertions of the two approvers with the test authenticator (the device recomputes the render). */
export function approveRendered(w, s, { i = 0, decision = 'approve', creds = ['approver1', 'approver2'], rendered = renderOf(w, s, i), material = s.materials[i] } = {}) {
  return creds.map((c) => {
    const req = approvalRequest({ packageDigest: s.digest, bindingIndex: i, rendered, nonce: w.iss.nonces.issue('approval'), decision });
    return new TestAuthenticator({ cred: w.K[c], registry: w.registry, schemas: SCHEMAS, now: w.now }).sign(req, { pkg: s.pkg, material });
  });
}

/** Permit with the real render (the display_digest of the request is the render one). */
export function issueRendered(w, s, o = {}) {
  const r = renderOf(w, s, o.bindingIndex ?? 0);
  return { ...issue(w, s, { displayDigest: r.displayDigest, approvals: o.approvals ?? approveRendered(w, s, { i: o.bindingIndex ?? 0, rendered: r }), ...o }), rendered: r };
}
