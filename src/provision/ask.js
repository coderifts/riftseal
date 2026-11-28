// hygiene-1 (1): the operator's questions on the terminal of bin/riftseal-provision.js. `ask` reads a line as readline shows it;
// `askSecret` reads a line that is not shown: on a TTY the readline output is held back while the answer is typed (readline echoes
// through its output stream, so the stream drops what it gets until the line is read) and the line ends with a newline of its own;
// without a TTY (a pipe, a file) there is no echo to hold back and the line is read as `ask` reads it.
import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';

/** @returns { ask (question) → line, askSecret (question) → line, rl } */
export function terminalQuestions({ input = process.stdin, output = process.stderr } = {}) {
  const terminal = input.isTTY === true;
  let muted = false;
  // the readline output: the terminal itself, except while a secret is typed
  const shown = new Writable({ write(chunk, enc, done) { if (!muted) output.write(chunk); done(); } });
  shown.isTTY = output.isTTY; shown.columns = output.columns; shown.rows = output.rows;
  const rl = createInterface({ input, output: shown, terminal });
  const lines = rl[Symbol.asyncIterator]();
  const next = async () => { const r = await lines.next(); return r.done ? '' : r.value; };
  const ask = async (q) => { output.write(q); return next(); };
  const askSecret = async (q) => {
    output.write(q);
    if (!terminal) return next();
    muted = true;
    try { return await next(); } finally { muted = false; output.write('\n'); }
  };
  return { ask, askSecret, rl };
}
