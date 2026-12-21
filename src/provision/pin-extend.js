// provision-nts-1 (MIP-DEF-21): `riftseal-provision pin-extend <current pin.json> <new pin.json>`. A receipt bundle carries the mandate
// history only in its own pin, which a verifier with --pin does not read, so every new mandate (sign, nts-sources set, owner-key rotate)
// needs its history element in the pin the operator publishes. This step writes the published pin with the elements signed since: the
// mandate_history becomes the runtime directory's (the archived elements, then the current one), every other field stays as it is. The
// current pin's history has to be the beginning of that one, element by element, so a pin of another deployment is refused. No key is
// read, and an existing target is not overwritten.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { readHistoryArchive } from '../issuer/github/owner-chain.js';
import { RUNTIME_FILES } from '../issuer/github/runtime.js';
import { ProvisionError } from './journal.js';

const hex = (b) => Buffer.from(b).toString('hex');
const refuse = (why) => new ProvisionError(null, `pin-extend: ${why}; nothing was written`);

function readPin(path) {
  let pin;
  try { pin = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw refuse(`${path} is not a readable JSON file (${e.code ?? e.message})`); }
  if (!Array.isArray(pin?.mandate_history) || !pin.mandate_history.length) throw refuse(`${path} carries no mandate_history`);
  return pin;
}

/** The mandate history of the runtime directory, oldest first (hex, the pin.json form). */
function historyOf(runtimeDir) {
  try { return [...readHistoryArchive(runtimeDir), new Uint8Array(readFileSync(join(runtimeDir, RUNTIME_FILES.mandateHistory)))].map(hex); } catch (e) {
    throw refuse(`the mandate history of ${runtimeDir} cannot be read (${e.message})`);
  }
}

/** @param o { from, to } paths relative to the base directory @returns { before, after, sha256 } */
export function pinExtend(ctx, { from, to }) {
  const source = resolve(ctx.baseDir, from); const target = resolve(ctx.baseDir, to);
  const pin = readPin(source);
  const history = historyOf(ctx.runtimeDir);
  const before = pin.mandate_history.length;
  if (before > history.length || pin.mandate_history.some((h, i) => h !== history[i])) throw refuse(`the mandate_history of ${source} (${before} element(s)) is not the beginning of this deployment's (${history.length} element(s))`);
  if (before === history.length) throw refuse(`${source} already carries this deployment's whole mandate history (${before} element(s))`);
  const text = `${JSON.stringify({ ...pin, mandate_history: history }, null, 2)}\n`;
  try { writeFileSync(target, text, { flag: 'wx', mode: 0o644 }); } catch (e) {
    if (e.code === 'EEXIST') throw refuse(`${target} exists`);
    throw e;
  }
  const sha256 = createHash('sha256').update(text).digest('hex');
  ctx.out(`pin: ${target}: mandate_history ${before} -> ${history.length} element(s), every other field unchanged; sha256 ${sha256}\n`);
  return { before, after: history.length, sha256 };
}
