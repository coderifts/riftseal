// MIP-CONF-276 (MIP-XLT-9): a new version of the sql translator that keeps every risk flag of the built-in one and adds one.
import { renderSql } from '../../src/xlt/others.js';

export default {
  kind: 'sql',
  version: '2',
  type: 'F1',
  forms: ['request', 'diff'],
  runtime: 'native',
  render: (m) => ({ ...renderSql(m), warnings: [...renderSql(m).warnings, 'new flag'] }),
};
