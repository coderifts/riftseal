// hygiene-1 (1): src/provision/ask.js without a terminal (a pipe): askSecret reads the line as ask does (there is no echo to hold
// back); the terminal case is measured on a pty in test/owner-key-rotate.test.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { terminalQuestions } from '../src/provision/ask.js';

test('hygiene-1 (1) terminalQuestions on a pipe: ask and askSecret read the next line; the question is written once; nothing else', async () => {
  const input = new PassThrough(); const output = new PassThrough();
  let shown = '';
  output.on('data', (c) => { shown += c; });
  const { ask, askSecret, rl } = terminalQuestions({ input, output });
  input.write('first\nsecond\n');
  assert.equal(await ask('Q1: '), 'first');
  assert.equal(await askSecret('Q2: '), 'second');
  rl.close();
  assert.equal(shown, 'Q1: Q2: ');
});
