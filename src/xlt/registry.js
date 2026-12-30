// The versioned translator registry (MIP-XLT-1, MIP-XLT-8, MIP-XLT-9, MIP-XLT-12, MIP-XLT-13): a translator is one of the built-in
// pure functions; its hash (digest) covers the kind, the version, the F class and the SHA-256 of the module source; only a translator
// whose hash is on the `translator_digests` list of an owner-signed policy or mandate runs (MIP-DEF-21); third-party code executed
// as WASM cannot run even if its hash is on the list (MIP-XLT-13), while a closed-source, natively installed translator runs when
// its hash is on the owner-signed list (MIP-XLT-15, MIP 1.2as); a new translator version cannot remove a risk flag; the schema
// registry is pinned. The hash is always a measurement: for a built-in translator over its module source; any other translator
// enters only through TranslatorRegistry.load(modulePath), which hashes the bytes of the installed module, imports that module and
// takes the translator (and so its render function) from the module's default export (MIP-XLT-15). A hash the translator declares
// itself (`codeSha256`) is never read, and a translator that did not come from the loader (no module, or a render function supplied
// apart from the measured module) is E_TRANSLATOR_UNMEASURED.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBytes } from '../jcs.js';
import { renderFileDiff } from './file-diff.js';
import { renderHttpApi } from './http-api.js';
import { renderHttpApi2 } from './http-api-2.js';
import { renderDependency, renderSql } from './others.js';
import { renderGit } from './git.js';
import { renderFileDiff2 } from './file-diff-2.js';
import { renderGit3 } from './git-3.js';
import { renderSql2 } from './sql-2.js';
import { renderDeploy } from './deploy.js';
import { renderHook } from './hook.js';
import { renderMcp } from './mcp.js';

/** audit-7-f1: the code of a material that is no preimage of the binding action_digest (MIP-XLT-10): render.js and material.js. */
export const MATERIAL_MISMATCH = 'E_MATERIAL_MISMATCH';

export class XltError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'XltError'; this.code = code; }
}

/** MIP-XLT-12: the five required translator kinds. */
export const REQUIRED_KINDS = Object.freeze(['file-diff', 'git', 'dependency', 'http-api', 'sql']);

const src = (f) => createHash('sha256').update(readFileSync(new URL(f, import.meta.url))).digest('hex');

/** The built-in translators: { kind, version, type (F class), forms (the binding forms), render, source (the module) }. */
export const BUILTINS = Object.freeze([
  { kind: 'file-diff', version: '1', type: 'F1', forms: ['diff'], render: renderFileDiff, source: './file-diff.js' },
  // path-scope-1 (1.2at U-202): version 2 lists the changed paths after the two lines of version 1 (its own module, so the digests
  // of the dependency and SQL translators in others.js stay)
  { kind: 'git', version: '2', type: 'F1', forms: ['chain', 'request'], render: renderGit, source: './git.js' },
  { kind: 'dependency', version: '1', type: 'F1', forms: ['diff'], render: renderDependency, source: './others.js' },
  { kind: 'http-api', version: '1', type: 'F2', forms: ['request'], render: renderHttpApi, source: './http-api.js' },
  { kind: 'sql', version: '1', type: 'F1', forms: ['request', 'diff'], render: renderSql, source: './others.js' },
  // render-hardening-1 (1.2at U-215): new versions in their own modules (the older ones stay, byte for byte, for the render.v1
  // vectors); forKind takes the newest the owner-signed list admits
  { kind: 'file-diff', version: '2', type: 'F1', forms: ['diff'], render: renderFileDiff2, source: './file-diff-2.js' },
  { kind: 'git', version: '3', type: 'F1', forms: ['chain', 'request'], render: renderGit3, source: './git-3.js' },
  { kind: 'sql', version: '2', type: 'F1', forms: ['request', 'diff'], render: renderSql2, source: './sql-2.js' },
  // semakor-1 (1.2at U-218, MIP-XLT-17): the http-api version 2 escapes and counts as the three above; F2, and F1 with a counted
  // bidi or invisible character (no automatic Permit); version 1 stays, byte for byte, for the render.v1 vectors made with it
  { kind: 'http-api', version: '2', type: 'F2', forms: ['request'], render: renderHttpApi2, source: './http-api-2.js' },
  // deploy-gate-1 (MIP 1.2az, U-223): the deploy translator of the deployment gate; a mandate or policy signed before it does not list
  // its digest, so a deploy binding is not rendered there until the owner signs again (the provisioning signs BUILTINS)
  { kind: 'deploy', version: '1', type: 'F1', forms: ['request'], render: renderDeploy, source: './deploy.js' },
  // hook-gate-1 (MIP 1.2bb, MIP-HOOK-3, U-225): the hook translator of the Claude Code hook gate; as with the deploy translator, a mandate
  // or policy signed before it does not list its digest, so a hook binding is not rendered there until the owner signs again
  { kind: 'hook', version: '1', type: 'F1', forms: ['request'], render: renderHook, source: './hook.js' },
  // tool-gate-1 (MIP 1.2be, MIP-TOOL-3): the translator of the MCP tool gate; as above, the owner signs its digest before a tools/call of
  // the gate is rendered (the other targets go on under the older mandate)
  { kind: 'mcp', version: '1', type: 'F1', forms: ['request'], render: renderMcp, source: './mcp.js' },
]);

/** The newest built-in translator of a kind (the version the agent lists and the provisioning signs). */
export const newestBuiltin = (kind) => BUILTINS.filter((t) => t.kind === kind).sort((a, b) => Number(b.version) - Number(a.version))[0];

/** The module measurements taken at load (translator → hex SHA-256 of the installed module bytes); only measure() writes it. */
/** The translators TranslatorRegistry.load returned (frozen object → hex SHA-256 of the module bytes it was imported from). */
const LOADED = new WeakMap();
/** Per module path, the SHA-256 of the bytes at its first import (the ES module cache keeps that module for the process). */
const IMPORTED = new Map();

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** MIP-XLT-15: the SHA-256 of the translator module, measured by the consumption point at load, never declared by the translator. */
function measure(t) {
  if (BUILTINS.includes(t)) return src(t.source);
  if (LOADED.has(t)) return LOADED.get(t);
  const why = t.modulePath
    ? 'it was not loaded from its measured module (TranslatorRegistry.load), so its render function is not the one the measured module exports'
    : 'it has no installed module to measure, and a declared hash is not accepted';
  throw new XltError('E_TRANSLATOR_UNMEASURED', `the ${t.kind}/${t.version} translator is not admitted: ${why} (MIP-XLT-15)`);
}

/** The translator hash: the 2.2 `input` digest over the array [`riftseal-xlt`, kind, version, F class, SHA-256 of the measured module]. */
export function translatorDigest(t) {
  return digest('input', encode(['riftseal-xlt', t.kind, t.version, t.type, measure(t)]));
}

/** An element of the package `translators` list (2.1: {type, version, digest}). */
export const descriptorOf = (t) => new Map([['type', t.type], ['version', t.version], ['digest', translatorDigest(t)]]);

const hex = (b) => Buffer.from(b).toString('hex');

export class TranslatorRegistry {
  /**
   * MIP-XLT-15: loads a translator that is not built in from its installed module. Reads and hashes the module bytes, imports the
   * same path and takes the translator from the default export (the export convention of a translator module); the returned
   * object is frozen and carries the measured hash, and only such an object is accepted by the constructor.
   * @param {string | URL} modulePath
   */
  static async load(modulePath) {
    const path = modulePath instanceof URL ? fileURLToPath(modulePath) : modulePath;
    const sha = sha256(readFileSync(path));
    if (IMPORTED.has(path) && IMPORTED.get(path) !== sha) {
      throw new XltError('E_TRANSLATOR_UNMEASURED', `the translator module ${path} changed after it was imported; the running module is not the measured one (MIP-XLT-15)`);
    }
    const t = (await import(pathToFileURL(path).href)).default;
    IMPORTED.set(path, sha);
    const shaped = t && typeof t === 'object' && ['kind', 'version', 'type'].every((k) => typeof t[k] === 'string') && Array.isArray(t.forms);
    if (!shaped) throw new XltError('E_TRANSLATOR_UNMEASURED', `the module ${path} has no translator as its default export (MIP-XLT-15)`);
    const loaded = Object.freeze({ ...t, forms: Object.freeze([...t.forms]), modulePath: path });
    LOADED.set(loaded, sha);
    return loaded;
  }

  /**
   * @param o { signed: [policy payload, mandate payload] (the owner-signed, opened objects), builtins, schemaPins: [bstr 32] }
   */
  constructor({ signed, builtins = BUILTINS, schemaPins = [] }) {
    const allowed = new Set(signed.flatMap((p) => (p?.get('translator_digests') ?? []).map(hex)));
    this.translators = [];
    for (const t of builtins) {
      // MIP-XLT-13 / MIP-XLT-15: the execution form decides (WASM, or no native render function), not the origin of the code
      if (t.runtime === 'wasm' || typeof t.render !== 'function') {
        if (allowed.has(hex(translatorDigest(t)))) throw new XltError('E_TRANSLATOR_WASM', `a third-party translator (WASM) cannot run: ${t.kind} (MIP-XLT-13)`);
        continue;
      }
      if (allowed.has(hex(translatorDigest(t)))) this.translators.push(t);
    }
    this.schemaPins = new Set(schemaPins.map(hex));
  }

  /** The translator on the signed list for the kind; if none, E_NO_TRANSLATOR (MIP-PROTO-8). */
  forKind(kind) {
    const t = this.translators.filter((x) => x.kind === kind).sort((a, b) => Number(b.version) - Number(a.version))[0];
    if (!t) throw new XltError('E_NO_TRANSLATOR', `no owner-signed translator for the kind ${kind} (MIP-XLT-9)`);
    return t;
  }

  /** MIP-XLT-12: whether each of the five required kinds is present. */
  conformance() {
    const missing = REQUIRED_KINDS.filter((k) => !this.translators.some((t) => t.kind === k));
    return { conformant: missing.length === 0, missing };
  }

  /** MIP-XLT-8: a schema only from the pinned registry (the `input` digest of the schema JCS is among the pins). */
  schema(s) {
    if (!this.schemaPins.has(hex(digest('input', canonicalBytes(s, { integersOnly: false }))))) throw new XltError('E_SCHEMA_UNPINNED', 'schema taken from an unpinned schema registry (MIP-XLT-8)');
    return s;
  }
}

/** The pin of a schema (the schema registry entry). */
export const schemaPin = (s) => digest('input', canonicalBytes(s, { integersOnly: false }));

/**
 * Adding a new translator version (MIP-XLT-9): only with an owner-signed policy, and it cannot remove the risk flags
 * (`warnings`) of the old version on the measurement corpus. @returns the new registry
 */
export function upgradeTranslator({ registry, signedPolicy, next, corpus, run }) {
  const old = registry.forKind(next.kind);
  if (!(signedPolicy.get('translator_digests') ?? []).some((d) => hex(d) === hex(translatorDigest(next)))) {
    throw new XltError('E_TRANSLATOR_UNSIGNED', 'a new translator only with an owner-signed policy or mandate (MIP-XLT-9)');
  }
  for (const m of corpus) {
    const a = new Set(run(old, m).warnings);
    const b = new Set(run(next, m).warnings);
    const lost = [...a].filter((w) => !b.has(w));
    if (lost.length) throw new XltError('E_RISK_FLAG_REMOVED', `the new translator would remove a risk flag: ${lost.join('; ')} (MIP-XLT-9)`);
  }
  return new TranslatorRegistry({ signed: [signedPolicy], builtins: [...BUILTINS.filter((t) => t !== old), next], schemaPins: [...registry.schemaPins].map((h) => new Uint8Array(Buffer.from(h, 'hex'))) });
}
