// Covers: no CONF row; audit-5 F1 (M23): the port helper of the tests (test/free-port.js). A test's own server listens on port 0;
// a src/ service that needs its ports in advance is started again with fresh ports on EADDRINUSE, a bounded number of times.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { listenZero, freePort, withFreshPorts, START_ATTEMPTS } from './free-port.js';

const close = (s) => new Promise((r) => { s.close(r); });

test('audit-5 F1 (M23) listenZero: the server listens on the port the system gave, read from address()', async () => {
  const s = createServer();
  const port = await listenZero(s);
  try {
    assert.ok(Number.isInteger(port) && port > 0);
    assert.equal(s.address().port, port);
  } finally { await close(s); }
});

test('audit-5 F1 (M23) withFreshPorts: a start that meets EADDRINUSE (a port taken between the choice and the listen) is made again with other, distinct ports; it then listens', async () => {
  const blocker = createServer();
  const taken = await listenZero(blocker);
  const seen = [];
  try {
    const port = await withFreshPorts(2, async (ports) => {
      seen.push(ports);
      assert.notEqual(ports[0], ports[1]);
      const s = createServer();
      // the first start is given the taken port, as the race in CI did
      const want = seen.length === 1 ? taken : ports[0];
      await new Promise((resolve, reject) => { s.once('error', reject); s.listen(want, '127.0.0.1', resolve); });
      await close(s);
      return want;
    });
    assert.equal(seen.length, 2, 'one more start after EADDRINUSE');
    assert.notEqual(port, taken);
  } finally { await close(blocker); }
});

test('audit-5 F1 (M23) withFreshPorts: another error is not retried; EADDRINUSE on every start ends after START_ATTEMPTS starts with that error', async () => {
  let n = 0;
  await assert.rejects(() => withFreshPorts(1, async () => { n += 1; throw Object.assign(new Error('boom'), { code: 'EOTHER' }); }), /boom/);
  assert.equal(n, 1);
  n = 0;
  await assert.rejects(() => withFreshPorts(1, async () => { n += 1; throw Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' }); }), (e) => e.code === 'EADDRINUSE');
  assert.equal(n, START_ATTEMPTS);
  assert.ok(Number.isInteger(await freePort()));
});
