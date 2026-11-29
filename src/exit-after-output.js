// hygiene-2 (6): the exit of a command after its output has left the process. On macOS a write to a pipe is asynchronous, and a
// process.exit right after it cuts what the pipe has not taken yet (measured: of 1 MiB written before process.exit(3), 65 536 bytes
// arrived; `riftseal-selftest | tee` could lose the SUMMARY). The exit waits for an empty write on stdout and on stderr (their
// callbacks run once everything written before has been handed over), bounded by FLUSH_LIMIT_MS so that a reader that never reads
// cannot keep the process alive.
export const FLUSH_LIMIT_MS = 10000;

// the first call decides the code: a signal path that exits (riftseal-selftest's `exit` callback) and the return that follows it
// call it twice; the second is ignored
let started = false;

export function exitAfterOutput(code, { stdout = process.stdout, stderr = process.stderr, exit = (c) => process.exit(c) } = {}) {
  if (started) return;
  started = true;
  let left = 2;
  let done = false;
  const end = () => { if (!done) { done = true; clearTimeout(limit); exit(code); } };
  const limit = setTimeout(end, FLUSH_LIMIT_MS);
  const one = () => { left -= 1; if (left === 0) end(); };
  for (const s of [stdout, stderr]) {
    try { s.write('', one); } catch { one(); }
  }
}
