// A verziózott fordító-regiszter (MIP-XLT-1, MIP-XLT-8, MIP-XLT-9, MIP-XLT-12, MIP-XLT-13): a fordító a beépített, tiszta függvények
// egyike; a hashe (digest) a fajta, a verzió, az F-osztály és a modul forrásának SHA-256-ja; csak az a fordító fut, amelynek hashe a
// tulajdonos által aláírt policy vagy mandátum `translator_digests` listáján áll (MIP-DEF-21); harmadik féltől származó kód (WASM)
// nem futhat, akkor sem, ha a hashe a listán áll; új fordító-verzió kockázati jelölést nem vehet el; a sémaregiszter pinnelt.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { canonicalBytes } from '../jcs.js';
import { renderFileDiff } from './file-diff.js';
import { renderHttpApi } from './http-api.js';
import { renderGit, renderDependency, renderSql } from './others.js';

export class XltError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'XltError'; this.code = code; }
}

/** MIP-XLT-12: a kötelező öt fordító-fajta. */
export const REQUIRED_KINDS = Object.freeze(['file-diff', 'git', 'dependency', 'http-api', 'sql']);

const src = (f) => createHash('sha256').update(readFileSync(new URL(f, import.meta.url))).digest('hex');

/** A beépített fordítók: { kind, version, type (F-osztály), forms (a kötés-alakok), render, source (a modul) }. */
export const BUILTINS = Object.freeze([
  { kind: 'file-diff', version: '1', type: 'F1', forms: ['diff'], render: renderFileDiff, source: './file-diff.js' },
  { kind: 'git', version: '1', type: 'F1', forms: ['chain', 'request'], render: renderGit, source: './others.js' },
  { kind: 'dependency', version: '1', type: 'F1', forms: ['diff'], render: renderDependency, source: './others.js' },
  { kind: 'http-api', version: '1', type: 'F2', forms: ['request'], render: renderHttpApi, source: './http-api.js' },
  { kind: 'sql', version: '1', type: 'F1', forms: ['request', 'diff'], render: renderSql, source: './others.js' },
]);

/** A fordító hashe: 2.2 `input`-digest a [`riftseal-xlt`, fajta, verzió, F-osztály, a modul forrásának SHA-256-ja] tömbön. */
export function translatorDigest(t) {
  return digest('input', encode(['riftseal-xlt', t.kind, t.version, t.type, t.codeSha256 ?? src(t.source)]));
}

/** A csomag `translators` eleme (2.1: {type, version, digest}). */
export const descriptorOf = (t) => new Map([['type', t.type], ['version', t.version], ['digest', translatorDigest(t)]]);

const hex = (b) => Buffer.from(b).toString('hex');

export class TranslatorRegistry {
  /**
   * @param o { signed: [policy payload, mandate payload] (a tulajdonos által aláírt, megnyitott objektumok), builtins, schemaPins: [bstr 32] }
   */
  constructor({ signed, builtins = BUILTINS, schemaPins = [] }) {
    const allowed = new Set(signed.flatMap((p) => (p?.get('translator_digests') ?? []).map(hex)));
    this.translators = [];
    for (const t of builtins) {
      if (t.runtime === 'wasm' || typeof t.render !== 'function' || t.thirdParty) {
        if (allowed.has(hex(translatorDigest(t)))) throw new XltError('E_TRANSLATOR_WASM', `harmadik féltől származó fordító (WASM) nem futhat: ${t.kind} (MIP-XLT-13)`);
        continue;
      }
      if (allowed.has(hex(translatorDigest(t)))) this.translators.push(t);
    }
    this.schemaPins = new Set(schemaPins.map(hex));
  }

  /** Az aláírt listán álló fordító a fajtára; hiányában E_NO_TRANSLATOR (MIP-PROTO-8). */
  forKind(kind) {
    const t = this.translators.filter((x) => x.kind === kind).sort((a, b) => Number(b.version) - Number(a.version))[0];
    if (!t) throw new XltError('E_NO_TRANSLATOR', `nincs a tulajdonos által aláírt fordító a(z) ${kind} fajtára (MIP-XLT-9)`);
    return t;
  }

  /** MIP-XLT-12: a kötelező öt fajta mindegyike jelen van-e. */
  conformance() {
    const missing = REQUIRED_KINDS.filter((k) => !this.translators.some((t) => t.kind === k));
    return { conformant: missing.length === 0, missing };
  }

  /** MIP-XLT-8: a séma csak a pinnelt regiszterből (a séma JCS-ének `input`-digestje a pinek közt). */
  schema(s) {
    if (!this.schemaPins.has(hex(digest('input', canonicalBytes(s, { integersOnly: false }))))) throw new XltError('E_SCHEMA_UNPINNED', 'nem pinnelt sémaregiszterből vett séma (MIP-XLT-8)');
    return s;
  }
}

/** A séma pinje (a sémaregiszter bejegyzése). */
export const schemaPin = (s) => digest('input', canonicalBytes(s, { integersOnly: false }));

/**
 * Új fordító-verzió felvétele (MIP-XLT-9): csak a tulajdonos által aláírt policy-val, és a régi verzió kockázati jelöléseit
 * (`warnings`) a mérő-korpuszon nem veheti el. @returns az új regiszter
 */
export function upgradeTranslator({ registry, signedPolicy, next, corpus, run }) {
  const old = registry.forKind(next.kind);
  if (!(signedPolicy.get('translator_digests') ?? []).some((d) => hex(d) === hex(translatorDigest(next)))) {
    throw new XltError('E_TRANSLATOR_UNSIGNED', 'új fordító csak a tulajdonos által aláírt policy-val vagy mandátummal (MIP-XLT-9)');
  }
  for (const m of corpus) {
    const a = new Set(run(old, m).warnings);
    const b = new Set(run(next, m).warnings);
    const lost = [...a].filter((w) => !b.has(w));
    if (lost.length) throw new XltError('E_RISK_FLAG_REMOVED', `az új fordító kockázati jelölést venne el: ${lost.join('; ')} (MIP-XLT-9)`);
  }
  return new TranslatorRegistry({ signed: [signedPolicy], builtins: [...BUILTINS.filter((t) => t !== old), next], schemaPins: [...registry.schemaPins].map((h) => new Uint8Array(Buffer.from(h, 'hex'))) });
}
