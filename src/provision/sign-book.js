// audit-6 follow-up 1 (MIP 1.2at U-216): `riftseal-provision book sign --runtime <dir>`, the owner's step that signs an
// issued-Permit book of the earlier, unsigned form (riftseal-issued-permits/1), which the serve of this release refuses
// (E_EPOCH_FILE). It runs only while no serve runs on the store: the serve keeps its process id in `serve.pid` in the store directory
// while it runs (src/issuer/github/runtime.js), and a live one stops this step (E_LEASE_HELD: the serve holds the store's writer
// lease); a pid file of a process that is gone is named and passed over. The book's entries are kept with their content unchanged,
// chained and signed with the issuer key (src/issuer/permit-book.js signUnsignedBook); the unsigned bytes stay as
// `issued-permits.json.book.v1`. A book already signed is checked and left as it is; a missing book is said, nothing is written.
// audit-6 follow-up 2: the serve writes its pid file at its start, before it loads the book. audit-7-f2: this step holds the same pid
// file for its whole run (src/store-lock.js: created with `wx`, a dead holder's file taken over exclusively, removed at the end), so a
// serve that starts while it signs stops (E_LEASE_HELD) and the step does not start under a running serve; a sign interrupted after
// it took the file leaves its dead pid there, which the next serve or sign takes over.
import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { openPermit } from '../issuer/activation.js';
import { LEEWAY } from '../issuer/constants.js';
import { EpochFileError } from '../issuer/epochs.js';
import { ISSUED_PERMITS_FILE, signUnsignedBook, unsignedBookCopy } from '../issuer/permit-book.js';
import { RUNTIME_KEYS, SERVE_PID_FILE, signerOf } from '../issuer/github/runtime.js';
import { E_LEASE_HELD } from '../store/soft/controller.js';
import { holdPidFile, releasePidFile } from '../store-lock.js';
import { ProvisionError } from './journal.js';

/** @param ctx { baseDir, now, out } @param o { runtimeDir (absolute) } @returns the result of signUnsignedBook */
export function bookSign(ctx, { runtimeDir }) {
  const storeDir = join(runtimeDir, 'store');
  const lock = holdPidFile(storeDir, {
    name: SERVE_PID_FILE, at: ctx.faults?.at ?? null,
    held: (p, f) => new ProvisionError(E_LEASE_HELD, `a serve or another book sign runs on ${storeDir} (process ${p}, ${f}): the book is not signed under a running serve; stop it, then run book sign again (nothing was written)`),
  });
  try { return signHeld(ctx, storeDir, lock); } finally { releasePidFile(lock.file); }
}

/** The step while it holds the store's pid file. */
function signHeld(ctx, storeDir, lock) {
  if (lock.tookOver !== null) ctx.out(`${lock.file} named process ${lock.tookOver}, which is not running: taken over\n`);
  let key;
  try { key = createPrivateKey(readFileSync(resolve(ctx.baseDir, RUNTIME_KEYS.issuer))); } catch {
    throw new ProvisionError('E_KEY_PLACEMENT', `the issuer signing key ${RUNTIME_KEYS.issuer} cannot be read: the book is signed with it (nothing was written)`);
  }
  const signer = signerOf(key);
  const file = join(storeDir, ISSUED_PERMITS_FILE);
  let r;
  try {
    r = signUnsignedBook({
      file, signer, openPermit: (b) => openPermit({ signer }, b), now: ctx.now, leeway: LEEWAY,
      beforeWrite: () => { ctx.faults?.at?.('book-sign:before-write'); },
    });
  } catch (e) {
    if (e instanceof EpochFileError) throw new ProvisionError(e.code, e.detail);
    throw e;
  }
  const what = `${r.entries} entr${r.entries === 1 ? 'y' : 'ies'}, ${r.revoked} revoked, ${r.activated} activated`;
  if (r.state === 'missing') ctx.out(`${file}: no issued-Permit book, nothing to sign\n`);
  else if (r.state === 'signed-before') ctx.out(`${file}: already a signed book (riftseal-issued-permits/2, ${what}); nothing changed\n`);
  else ctx.out(`${file}: signed with the issuer key (riftseal-issued-permits/2, ${what}, each entry unchanged); the unsigned book is kept as ${unsignedBookCopy(file)}\n`);
  return r;
}
