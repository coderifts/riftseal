// MIP-CONF-431 (MIP-XLT-9): a module that presents itself as the built-in file-diff translator (same kind, version and F class) but
// is other code, so its measured hash is not the one the owner signed.
import { renderFileDiff } from '../../src/xlt/file-diff.js';

export default {
  kind: 'file-diff',
  version: '1',
  type: 'F1',
  forms: ['diff'],
  runtime: 'native',
  render: (m, ctx) => renderFileDiff(m, ctx),
};
