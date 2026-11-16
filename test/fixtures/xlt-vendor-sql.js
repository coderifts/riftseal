// MIP-CONF-857, MIP-CONF-858, MIP-CONF-859 (MIP-XLT-15): a closed-source, natively installed translator of a vendor, as the
// consumption point loads it. Export convention of a translator module: the default export is the translator ({ kind, version,
// type, forms, runtime, render }). The consumption point loads it with `TranslatorRegistry.load(path)`, which measures these
// bytes and imports this module; the owner pins the hash of that measurement in the signed `translator_digests` list. The module
// declares no hash of its own. It renders SQL like the built-in translator, under its own version.
import { fileURLToPath } from 'node:url';
import { renderSql } from '../../src/xlt/others.js';

export const VENDOR_SQL_PATH = fileURLToPath(import.meta.url);

export default {
  kind: 'sql',
  version: '8',
  type: 'F1',
  forms: ['request', 'diff'],
  runtime: 'native',
  thirdParty: true,
  render: (m) => renderSql(m),
};
