// fix-080, fix-081: the disk of one file is full while `on`: writeDurable throws where it renames, after the gate was asked to change.
// `when(records)` (optional) turns the fault on by what is being written: the write that would carry it is the first that fails.
import fs from 'node:fs';

export function fullDisk(file, { when = null } = {}) {
  const rename = fs.renameSync;
  const d = { on: false, failed: 0, when };
  fs.renameSync = (from, to) => {
    if (to !== file) return rename(from, to);
    if (!d.on && d.when?.(Object.values(JSON.parse(fs.readFileSync(from, 'utf8'))))) { d.on = true; d.when = null; }
    if (d.on) { d.failed += 1; throw Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' }); }
    return rename(from, to);
  };
  d.close = () => { fs.renameSync = rename; };
  return d;
}
/** The records as they are on the disk (a stop now leaves these). */
export const onDisk = (file) => (fs.existsSync(file) ? Object.values(JSON.parse(fs.readFileSync(file, 'utf8'))) : []);
