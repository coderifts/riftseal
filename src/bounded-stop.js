// e2e-exit-1: the bounded stop of a child process, shared by the swtpm children of the TPM tests (src/store/tpm/swtpm.js stopChild)
// and the e2e test's browser (test-e2e/): the graceful step (`begin`: SIGTERM by default, the browser's own close for Playwright),
// the forced step (`kill`: SIGKILL by default, the whole process group for a child that leads one) after `graceMs`, and the stop
// resolves on the child's exit or at the latest 2 × graceMs after the call; it never waits forever. The stdio streams are destroyed
// and the child unref'd when it resolves. A child that has already exited resolves at once.

/**
 * @param child a ChildProcess @param o { graceMs, begin () → the graceful step, kill () → the forced step, onKill () → called
 *   once when the forced step is taken, onDone () → called once when the stop resolves }
 * @returns Promise<{ killed: boolean (the forced step was taken), exited: boolean (the child exited before the stop resolved) }>
 */
export function boundedStop(child, { graceMs, begin = () => child.kill('SIGTERM'), kill = () => child.kill('SIGKILL'), onKill = () => {}, onDone = () => {} }) {
  return new Promise((resolve) => {
    let killed = false;
    let forced = null;
    let give = null;
    const finish = (exited) => {
      clearTimeout(forced); clearTimeout(give);
      child.removeListener('exit', onExit);
      for (const s of [child.stdin, child.stdout, child.stderr]) s?.destroy();
      child.unref();
      onDone();
      resolve({ killed, exited });
    };
    const onExit = () => finish(true);
    if (child.exitCode !== null || child.signalCode !== null) { finish(true); return; }
    child.once('exit', onExit);
    forced = setTimeout(() => { killed = true; onKill(); kill(); }, graceMs);
    give = setTimeout(() => finish(child.exitCode !== null || child.signalCode !== null), 2 * graceMs);
    // the graceful step runs at once (the swtpm SIGTERM as before); a promise it returns (the browser's close) is not awaited here
    try { begin()?.catch?.(() => {}); } catch { /* the forced step follows */ }
  });
}

/** SIGKILL to the process group the child leads (a detached child), else to the child alone; an exited child is left alone. */
export function killGroup(child) {
  if (child.exitCode !== null || child.signalCode !== null || !child.pid) return;
  try { process.kill(-child.pid, 'SIGKILL'); } catch {
    try { child.kill('SIGKILL'); } catch { /* the child is gone */ }
  }
}
