// Issuer rules of the solo profile: a time lock on revocation and break-glass (MIP-SOLO-5), the sampling post-check records
// (MIP-SOLO-6) and the template's pre-signed continuation mandate (MIP-SOLO-7).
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

/** Time lock (MIP-SOLO-5): the operation takes effect `timelock` seconds after it is requested; the break-glass 15 minutes count from then. */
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

  /** Whether it has taken effect; the break-glass window is at most 15 minutes from the time lock expiry. */
  effective(id) {
    const p = this.pending.get(id);
    if (!p) throw new SoloError('E_NOT_REQUESTED', 'the operation must be requested first (time lock)');
    const from = p.requestedAt + this.timelock;
    if (this.now() < from) throw new SoloError('E_TIMELOCK', 'no effect before the time lock expires (MIP-SOLO-5)');
    if (p.kind === 'break_glass' && this.now() > from + BREAK_GLASS_MAX_SECONDS) throw new SoloError('E_BREAK_GLASS_WINDOW', 'the break-glass 15 minutes count from the time lock expiry (MIP-SOLO-5)');
    return true;
  }
}

const rateOf = (s) => {
  if (typeof s !== 'string' || !/^\d+(\.\d+)?$/.test(s)) throw new SoloError('E_SAMPLING_SCHEMA', 'sampling_rate must be a decimal tstr');
  return Number(s);
};

/**
 * MIP-SOLO-6: the records are signed with the owner signing key, `sampling_rate` is the policy's and at least 1 %, at least one
 * record covers every 7 days of the examined period, and the sample ratio is at least the rate.
 * @param o { records: COSE[], ownerKey, policy, from, to, receiptCount (receipts of the period) }
 */
export function checkSampling({ records, ownerKey, policy, from, to, receiptCount }) {
  const rate = rateOf(policy.get('sampling_rate'));
  const interval = policy.get('sampling_interval');
  if (rate < 0.01) throw new SoloError('E_SAMPLING_RATE', 'the sampling rate is below 1 % (MIP-SOLO-6)');
  if (interval > 7 * 86400) throw new SoloError('E_SAMPLING_INTERVAL', 'the sampling interval is longer than 7 days');
  const payloads = records.map((b, i) => {
    try { return decode(coseVerify(b, ownerKey, { expectedTyp: TYP['sampling-record'] }).payload); } catch (e) {
      throw new SoloError('E_SAMPLING_SIGNATURE', `record ${i} is not signed by the owner signing key (${e.code ?? e.message})`);
    }
  }).sort((a, b) => a.get('period_start') - b.get('period_start'));
  let cursor = from;
  let samples = 0;
  for (const p of payloads) {
    if (p.get('sampling_rate') !== policy.get('sampling_rate')) throw new SoloError('E_SAMPLING_RATE', 'the record sampling_rate is not the policy one');
    if (p.get('period_start') - cursor > interval) throw new SoloError('E_SAMPLING_GAP', 'a period longer than 7 days without a record (MIP-SOLO-6)');
    cursor = Math.max(cursor, p.get('period_end'));
    samples += p.get('samples').length;
  }
  if (to - cursor > interval) throw new SoloError('E_SAMPLING_GAP', 'a period longer than 7 days without a record at the end (MIP-SOLO-6)');
  if (receiptCount > 0 && samples / receiptCount < rate) throw new SoloError('E_SAMPLING_RATE', `the sample ratio (${samples}/${receiptCount}) is below the rate (MIP-SOLO-6)`);
  return true;
}

/** MIP 1.2aq U-164 (MIP-SOLO-8): the closed list of substitutes in the receipt `solo` field, in this order. */
export const SOLO_SUBSTITUTES = Object.freeze(['second_hardware_key', 'timelock', 'sampling']);

/**
 * MIP-SOLO-8 (MIP 1.2aq U-164): the substitutes used for a solo-profile Permit issuance, for the receipt `solo` field: the second
 * hardware key (two approvals, or on the break-glass path the second owner assertion; `credential_id` is the second assertion's),
 * the time lock (break-glass) and the sampling post-check (always). The second key counts as a hardware key only if its mandate
 * entry is `key_class` A (MIP-OBJ-19: B is a software key); a `key_class` B second credential is named by `credential_id` but the
 * descriptor does not claim `second_hardware_key`.
 * @param st the issuer state of the package (`approvals`, `breakGlassAssertions`, `breakGlassDuration`) @param mandate the payload
 * @returns Map
 */
export function soloDescriptorFor(st, mandate = null) {
  const records = st.breakGlassDuration ? (st.breakGlassAssertions ?? []) : (st.approvals ?? []);
  const second = records.length >= 2 ? records[1].get('assertion').get('credential_id') : null;
  const entry = second && mandate ? (mandate.get('credentials') ?? []).find((c) => Buffer.compare(Buffer.from(c.get('credential_id')), Buffer.from(second)) === 0) : null;
  const used = new Set(['sampling']);
  if (second && (!mandate || entry?.get('key_class') === 'A')) used.add('second_hardware_key');
  if (st.breakGlassDuration) used.add('timelock');
  return new Map([['profile', 'solo'], ['substitutes', SOLO_SUBSTITUTES.filter((x) => used.has(x))], ['credential_id', second]]);
}

/** MIP-SOLO-7: the template holds a pre-signed continuation mandate whose parameter is the PR number. */
export function checkTemplate(template, { ownerKey, policy }) {
  const c = template.continuation;
  if (!c || !c.mandate) throw new SoloError('E_NO_CONTINUATION', 'the template has no pre-signed continuation mandate (MIP-SOLO-7)');
  if (c.parameter !== 'pr_number') throw new SoloError('E_CONTINUATION_PARAMETER', 'the continuation mandate parameter must be the PR number (MIP-SOLO-7)');
  try { openMandate(c.mandate, { ownerKey, policy }); } catch (e) {
    throw new SoloError('E_CONTINUATION_SIGNATURE', `the continuation mandate is not a mandate signed by the owner (${e.code})`);
  }
  return true;
}
