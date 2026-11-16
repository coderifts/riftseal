// MIP-CONF-857, MIP-CONF-858 (MIP-XLT-15): a closed-source, natively installed translator of a vendor, as the consumption point
// loads it. Only this module's bytes identify it: the registry measures them at load (`modulePath`), and the owner pins the hash of
// that measurement in the signed `translator_digests` list; the module declares no hash of its own. It renders SQL like the
// built-in translator, under its own version.
import { fileURLToPath } from 'node:url';
import { renderSql } from '../../src/xlt/others.js';

export const VENDOR_SQL_PATH = fileURLToPath(import.meta.url);

export const VENDOR_SQL = Object.freeze({
  kind: 'sql',
  version: '8',
  type: 'F1',
  forms: Object.freeze(['request', 'diff']),
  runtime: 'native',
  thirdParty: true,
  modulePath: VENDOR_SQL_PATH,
  render: (m) => renderSql(m),
});
