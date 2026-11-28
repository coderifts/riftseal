// hygiene-1: a pseudo-terminal for a child process (Node has none built in): a short Python 3 helper forks the command on a pty, types
// the given lines when a prompt appears, and returns everything the terminal showed. Test code only; a test without python3 skips.
import { spawnSync } from 'node:child_process';

const DRIVER = String.raw`
import json, os, pty, select, sys, time
spec = json.loads(sys.argv[1])
pid, fd = pty.fork()
if pid == 0:
    os.chdir(spec["cwd"]); os.execvpe(spec["argv"][0], spec["argv"], spec["env"])
buf = b""; answers = list(spec["answers"]); t0 = time.time(); status = None
while time.time() - t0 < spec["timeout_s"]:
    r, _, _ = select.select([fd], [], [], 0.1)
    if r:
        try: chunk = os.read(fd, 4096)
        except OSError: chunk = b""
        if not chunk:
            break
        buf += chunk
    if answers and answers[0][0].encode() in buf and not buf.endswith(answers[0][1].encode()):
        time.sleep(0.1); os.write(fd, answers[0][1].encode()); answers.pop(0)
    p, st = os.waitpid(pid, os.WNOHANG)
    if p:
        status = st
        break
if status is None:
    try: _, status = os.waitpid(pid, 0)
    except ChildProcessError: status = 0
try:
    while True:
        r, _, _ = select.select([fd], [], [], 0.1)
        if not r: break
        chunk = os.read(fd, 4096)
        if not chunk: break
        buf += chunk
except OSError: pass
sys.stdout.write(json.dumps({"out": buf.decode("utf-8", "replace"), "code": os.waitstatus_to_exitcode(status) if status is not None else None}))
`;

/** python3 with the pty module, or null. */
export function ptyPython() {
  const r = spawnSync('python3', ['-c', 'import pty'], { stdio: 'ignore' });
  return r.status === 0 ? 'python3' : null;
}

/** Runs argv on a pty; `answers`: [[prompt text, the line to type (with \r)]]. @returns { out, code } */
export function onPty(python, { argv, cwd, env, answers = [], timeoutS = 60 }) {
  const r = spawnSync(python, ['-c', DRIVER, JSON.stringify({ argv, cwd, env, answers, timeout_s: timeoutS })], { encoding: 'utf8', timeout: (timeoutS + 10) * 1000 });
  if (r.status !== 0) throw new Error(`the pty driver failed: ${r.stderr}`);
  return JSON.parse(r.stdout);
}
