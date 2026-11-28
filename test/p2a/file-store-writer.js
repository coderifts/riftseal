// A writer of the persisted software store in its own process (issuer-sweep-1 (1), test/store-file-lock.test.js): it opens the
// store directory given as argv[2], says "ready", waits for "go" on stdin, then boots a lease the way the runtime does
// (Controller.resume with the persisted epoch, acquire with the store) and attempts and commits jti argv[3] on package 1. A refusal
// with E_STALE_EPOCH is printed; on "retry" (sent once the other writer is done: a retry boots a newer epoch, which would fence a
// writer still between its attempt and its commit) the store is opened again from the files and the attempt repeated once. Each
// outcome is one JSON line.
import { openFileStore } from '../../src/store/soft/file-store.js';
import { Controller } from '../../src/store/soft/controller.js';
import { keys } from './world.js';
import { jti, pkg } from './store-helpers.js';

const [dir, nArg] = process.argv.slice(2);
const n = Number(nArg);
const now = () => 1_700_000_000;
const storeId = 'exec-store-1';
const open = () => openFileStore({ dir, storeId, signingKey: keys().executor.privateKey, now }).store;
const say = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const arg = { jti: jti(n), packageDigest: pkg(1), bindingIndex: 0, attemptedAt: now(), timeErrorBound: 0, heldUntil: now() + 600 };

function run(store, holder) {
  const controller = new Controller({ now, leaseSeconds: 3600 });
  controller.resume(storeId, store.disk.epoch);
  const lease = controller.acquire(storeId, holder, { store });
  const st = store.attempt(arg, lease).state;
  if (st !== 'ATTEMPTED') return st;
  return store.commit(jti(n), { outcome: 'REQUEST_DISPATCHED' }, lease).get('state');
}

const store = open();
say({ ready: n });
process.stdin.once('data', () => {
  try { say({ n, first: run(store, `writer-${n}`) }); } catch (e) {
    say({ n, first: e.code ?? e.message });
    if (e.code === 'E_STALE_EPOCH') {
      process.stdin.once('data', () => {
        try { say({ n, retry: run(open(), `writer-${n}-retry`) }); } catch (e2) { say({ n, retry: e2.code ?? e2.message }); }
        process.exit(0);
      });
      return;
    }
  }
  process.exit(0);
});
