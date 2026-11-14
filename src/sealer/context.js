// A pre-seal checker kontextus-szabályai: a besorolás (MIP-OBJ-35: minden olvasott forrás és a cél a policy zárt
// `classification_labels` listájáról hordoz címkét; MIP-SEAL-15/16: magasabb besorolású olvasott forrás → STEP_UP, automatikus
// Permit nincs), a helyőrző- és handle-minta (MIP-SEAL-19: kötelező szakaszhatár), és az `id_assignment: server` (MIP-SEAL-20:
// a létrehozó hívás külön csomag; a ráépülő csomag feloldatlan helyőrzővel nem SEALED, a feloldást az előző receiptből vagy
// az outboxból a hívó adja). A címkék sorrendje a lista sorrendje (alacsonyabbtól a magasabbig): a MIP ezt nem rögzíti (1.2ap).
import { HANDLE_PREFIX } from '../broker/handles.js';
import { PreSealError } from './errors.js';

const policyGet = (policy, k) => (policy instanceof Map ? policy.get(k) : policy?.[k]);

/** @returns { sinkViolations: [olvasott forrás azonosítója] } */
export function checkClassification({ reads = [], target }, policy) {
  const labels = policyGet(policy, 'classification_labels') ?? [];
  const rank = (c, path) => {
    if (typeof c !== 'string') throw new PreSealError('MIP-OBJ-35', path, 'hiányzó `classification` címke');
    const r = labels.indexOf(c);
    if (r < 0) throw new PreSealError('MIP-OBJ-35', path, `a policy zárt listáján kívüli címke: ${JSON.stringify(c)}`);
    return r;
  };
  const t = rank(target?.classification, '$.target.classification');
  const ranks = reads.map((r, i) => rank(r.classification, `$.reads[${i}].classification`));
  return { sinkViolations: reads.filter((_, i) => ranks[i] > t).map((r) => r.id) };
}

const PLACEHOLDER = new RegExp(`${HANDLE_PREFIX}[A-Za-z0-9_-]+|\\{\\{[^{}]+\\}\\}|\\$\\{[^{}]+\\}`, 'g');

/** A stringekben (kulcsokban is) talált helyőrző- és handle-minták. */
export function placeholdersIn(value, out = new Set()) {
  if (typeof value === 'string') { for (const m of value.match(PLACEHOLDER) ?? []) out.add(m); return out; }
  if (Array.isArray(value)) { value.forEach((v) => placeholdersIn(v, out)); return out; }
  if (value && typeof value === 'object' && !(value instanceof Uint8Array)) {
    for (const [k, v] of value instanceof Map ? value : Object.entries(value)) { placeholdersIn(k, out); placeholdersIn(v, out); }
  }
  return out;
}

/** MIP-SEAL-20: `steps[i]` = { creates?, id_assignment?, uses? } kötésenként. */
export function checkServerIds(steps = []) {
  const created = new Map();
  steps.forEach((s, i) => { if (s?.id_assignment === 'server' && s.creates) created.set(s.creates, i); });
  steps.forEach((s, i) => {
    for (const u of s?.uses ?? []) {
      if (created.has(u)) {
        throw new PreSealError('MIP-SEAL-20', `$.steps[${i}].uses`, `a(z) ${JSON.stringify(u)} szerveroldali azonosítóját létrehozó hívás (steps[${created.get(u)}]) ugyanebben a csomagban: külön csomag kell, szakaszhatárral`);
      }
    }
  });
}

/**
 * MIP-SEAL-19 / MIP-SEAL-20: a ráépülő lépés (amelynek `uses`-a van) tartalmában álló helyőrző nem SEALED; a hibaüzenet
 * megmondja, van-e feloldás (`resolved`: helyőrző → szerveroldali azonosító, az előző receiptből vagy az outboxból).
 */
export function checkDependentPlaceholders(steps = [], contentByBinding = [], resolved = new Map()) {
  steps.forEach((s, i) => {
    if (!s?.uses?.length) return;
    for (const p of placeholdersIn(contentByBinding[i] ?? [])) {
      const hint = resolved.has(p) ? `a feloldás megvan (${JSON.stringify(resolved.get(p))}): a szerveroldali azonosítóval kell lezárni` : 'feloldatlan: nincs előző receipt vagy outbox-bejegyzés';
      throw new PreSealError('MIP-SEAL-20', `$.steps[${i}]`, `a ráépülő csomag helyőrző-handle-t hordoz a szerveroldali azonosító helyett (${p}); ${hint}`);
    }
  });
}
