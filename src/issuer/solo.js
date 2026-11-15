// A szóló profil kibocsátói szabályai: időzár a visszavonásra és a break-glassra (MIP-SOLO-5), a mintavételes utóellenőrzés
// rekordjai (MIP-SOLO-6) és a sablon előre aláírt folytatási mandátuma (MIP-SOLO-7).
import { verify as coseVerify } from '../cose.js';
import { decode } from '../cbor.js';
import { TYP, BREAK_GLASS_MAX_SECONDS } from './constants.js';
import { openMandate } from './mandate.js';

export class SoloError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'SoloError';
    this.code = code;
  }
}

/** Időzár (MIP-SOLO-5): a művelet a kérése után `timelock` másodperccel lép életbe; a break-glass 15 perce ettől számít. */
export class TimeLock {
  constructor({ now, timelock }) {
    this.now = now;
    this.timelock = timelock;
    this.pending = new Map();
  }

  request(id, kind) {
    this.pending.set(id, { kind, requestedAt: this.now() });
    return this.pending.get(id);
  }

  /** Életbe lépett-e; a break-glass ablaka az időzár lejártától legfeljebb 15 perc. */
  effective(id) {
    const p = this.pending.get(id);
    if (!p) throw new SoloError('E_NOT_REQUESTED', 'a műveletet előbb kérni kell (időzár)');
    const from = p.requestedAt + this.timelock;
    if (this.now() < from) throw new SoloError('E_TIMELOCK', 'az időzár lejárta előtt nem hat (MIP-SOLO-5)');
    if (p.kind === 'break_glass' && this.now() > from + BREAK_GLASS_MAX_SECONDS) throw new SoloError('E_BREAK_GLASS_WINDOW', 'a break-glass 15 perce az időzár lejártától számít (MIP-SOLO-5)');
    return true;
  }
}

const rateOf = (s) => {
  if (typeof s !== 'string' || !/^\d+(\.\d+)?$/.test(s)) throw new SoloError('E_SAMPLING_SCHEMA', 'a sampling_rate tizedes alakú tstr');
  return Number(s);
};

/**
 * MIP-SOLO-6: a rekordok a tulajdonosi aláírókulccsal aláírtak, a `sampling_rate` a policyé és legalább 1 %, a vizsgált
 * időszakokat 7 naponként legalább egy rekord fedi, és a minták aránya legalább a ráta.
 * @param o { records: COSE[], ownerKey, policy, from, to, receiptCount (az időszak receiptjei) }
 */
export function checkSampling({ records, ownerKey, policy, from, to, receiptCount }) {
  const rate = rateOf(policy.get('sampling_rate'));
  const interval = policy.get('sampling_interval');
  if (rate < 0.01) throw new SoloError('E_SAMPLING_RATE', 'a mintavételi arány 1 % alatt (MIP-SOLO-6)');
  if (interval > 7 * 86400) throw new SoloError('E_SAMPLING_INTERVAL', 'a mintavételi időköz 7 napnál hosszabb');
  const payloads = records.map((b, i) => {
    try { return decode(coseVerify(b, ownerKey, { expectedTyp: TYP['sampling-record'] }).payload); } catch (e) {
      throw new SoloError('E_SAMPLING_SIGNATURE', `a ${i}. rekordot nem a tulajdonosi aláírókulcs írta alá (${e.code ?? e.message})`);
    }
  }).sort((a, b) => a.get('period_start') - b.get('period_start'));
  let cursor = from;
  let samples = 0;
  for (const p of payloads) {
    if (p.get('sampling_rate') !== policy.get('sampling_rate')) throw new SoloError('E_SAMPLING_RATE', 'a rekord sampling_rate-je nem a policyé');
    if (p.get('period_start') - cursor > interval) throw new SoloError('E_SAMPLING_GAP', '7 napnál hosszabb rekord nélküli időszak (MIP-SOLO-6)');
    cursor = Math.max(cursor, p.get('period_end'));
    samples += p.get('samples').length;
  }
  if (to - cursor > interval) throw new SoloError('E_SAMPLING_GAP', '7 napnál hosszabb rekord nélküli időszak a végén (MIP-SOLO-6)');
  if (receiptCount > 0 && samples / receiptCount < rate) throw new SoloError('E_SAMPLING_RATE', `a minták aránya (${samples}/${receiptCount}) a ráta alatt (MIP-SOLO-6)`);
  return true;
}

/** MIP 1.2aq U-164 (MIP-SOLO-8): a helyettesítők zárt listája a receipt `solo` mezőjében, ebben a sorrendben. */
export const SOLO_SUBSTITUTES = Object.freeze(['second_hardware_key', 'timelock', 'sampling']);

/**
 * MIP-SOLO-8 (MIP 1.2aq U-164): a Permit szóló profilú kiadásához használt helyettesítő a receipt `solo` mezőjébe: a második
 * hardverkulcs (két jóváhagyás, vagy a break-glass úton a második tulajdonosi assertion; a `credential_id` a második assertioné), az
 * időzár (break-glass) és a mintavételes utóellenőrzés (mindig).
 * @param st a csomag kibocsátói állapota (`approvals`, `breakGlassAssertions`, `breakGlassDuration`) @returns Map
 */
export function soloDescriptorFor(st) {
  const records = st.breakGlassDuration ? (st.breakGlassAssertions ?? []) : (st.approvals ?? []);
  const second = records.length >= 2 ? records[1].get('assertion').get('credential_id') : null;
  const used = new Set(['sampling']);
  if (second) used.add('second_hardware_key');
  if (st.breakGlassDuration) used.add('timelock');
  return new Map([['profile', 'solo'], ['substitutes', SOLO_SUBSTITUTES.filter((x) => used.has(x))], ['credential_id', second]]);
}

/** MIP-SOLO-7: a sablon előre aláírt folytatási mandátumot tartalmaz, amelynek paramétere a PR száma. */
export function checkTemplate(template, { ownerKey, policy }) {
  const c = template.continuation;
  if (!c || !c.mandate) throw new SoloError('E_NO_CONTINUATION', 'a sablonban nincs előre aláírt folytatási mandátum (MIP-SOLO-7)');
  if (c.parameter !== 'pr_number') throw new SoloError('E_CONTINUATION_PARAMETER', 'a folytatási mandátum paramétere a PR száma (MIP-SOLO-7)');
  try { openMandate(c.mandate, { ownerKey, policy }); } catch (e) {
    throw new SoloError('E_CONTINUATION_SIGNATURE', `a folytatási mandátum nem a tulajdonos aláírt mandátuma (${e.code})`);
  }
  return true;
}
