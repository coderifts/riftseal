// ci-flake-3: the bounded stop of a service (the pattern of the approver's stop, ci-flake-2). A server's close() waits for every
// connection to end, and a task still running at the stop (a poll, a serialized observer step) can hold its promise without a
// limit; CI run 46267121621 held the hosted serve's stop 180 s (the test timeout) with both of its listeners still open. Each wait
// here has CLOSE_GRACE_MS (the caller's `graceMs`: a test's shorter grace, the function's option only); what is still open then is
// named on `note` and the stop goes on.

/** How long a stop waits for a task or a connection before it goes on without it. */
export const CLOSE_GRACE_MS = 5000;

/** Whether `promise` settles within `ms` (the timer cleared either way). */
export function settlesWithin(promise, ms) {
  let timer;
  return Promise.race([
    Promise.resolve(promise).then(() => true, () => true),
    new Promise((r) => { timer = setTimeout(() => r(false), ms); }),
  ]).finally(() => clearTimeout(timer));
}

/** `promise` within `graceMs`, else the line "stop: <what> still running …" and on. */
export async function boundedTask(promise, { what, graceMs = CLOSE_GRACE_MS, note = () => {} }) {
  if (!(await settlesWithin(promise, graceMs))) note(`stop: ${what} still running ${graceMs} ms after the stop; the service stops without waiting for it`);
}

/**
 * A listening server closed: the idle connections at once, the ones still open after `graceMs` closed and named on `note`
 * ("stop: N connection(s) still open … on <what> <host:port>; closed"). @returns a promise that settles when the server is closed.
 */
export function closeServer(server, { what, graceMs = CLOSE_GRACE_MS, note = () => {} }) {
  return new Promise((resolve) => {
    if (!server.listening) { resolve(); return; }
    const a = server.address();
    const where = a && typeof a === 'object' ? `${a.address}:${a.port}` : String(a);
    const timer = setTimeout(() => {
      server.getConnections((e, n) => { note(`stop: ${e ? 'the' : n} connection(s) still open ${graceMs} ms after the stop on ${what} ${where}; closed`); server.closeAllConnections?.(); });
    }, graceMs);
    server.close(() => { clearTimeout(timer); resolve(); });
    server.closeIdleConnections?.();
  });
}
