// audit-6 (M6, MIP 1.2at U-216): the one durable write of the files a decision rests on (the store's two files, the issued-Permit
// book, the epochs file, the provisioning journal and every file the provisioning writes through it, the mandate and its history
// among them, the receipt chain record and the receipt directory, the sign counts, the observations, the outbox, the enrolled
// credentials). The order: the new content into a temporary file next to the target, fsync of that file, rename onto the target,
// fsync of the directory (the rename itself is durable only then). A write that fails on the way removes its temporary file, so
// the target is the old content or the new one. The fs calls go through the module's `fs` object (node:fs), one call per step.
import fs from 'node:fs';
import { dirname } from 'node:path';

/** fsync of an existing file or directory by path (a directory: its entries, the renames and links in it). */
export function syncPath(path) {
  const fd = fs.openSync(path, 'r');
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

/** fsync of a directory (after a rename, a link or a removal in it). */
export const syncDir = (dir) => syncPath(dir);

/** Writes `data` to a new file at `path` and fsyncs it (no rename: for the files of a directory renamed as a whole). */
export function writeSynced(path, data, mode = 0o600) {
  const fd = fs.openSync(path, 'w', mode);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
}

/**
 * Writes `data` to `path` durably: temporary file, fsync, rename, directory fsync. @param o { mode (default 0600), beforeRename
 * (tmp) (the provisioning's fault point), tmp (the temporary name; default `<path>.tmp-<pid>`) }
 */
export function writeDurable(path, data, { mode = 0o600, beforeRename = () => {}, tmp = `${path}.tmp-${process.pid}` } = {}) {
  try {
    writeSynced(tmp, data, mode);
    beforeRename(tmp);
    fs.renameSync(tmp, path);
  } catch (e) {
    fs.rmSync(tmp, { force: true }); // nothing partial stays behind: the target is the old file or the new one
    throw e;
  }
  syncDir(dirname(path));
}
