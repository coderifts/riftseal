// MIP-CONF-857 (control), MIP-CONF-858: an installed module that claims to be the vendor translator of
// test/fixtures/xlt-vendor-sql.js: the same kind, version and F class, and it declares the SHA-256 of the vendor module as its own
// `codeSha256`. Its bytes are not the vendor module's, so the hash the consumption point measures differs from the owner's pin.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { renderSql } from '../../src/xlt/others.js';

const vendorSha = createHash('sha256').update(readFileSync(new URL('./xlt-vendor-sql.js', import.meta.url))).digest('hex');

export default {
  kind: 'sql',
  version: '8',
  type: 'F1',
  forms: ['request', 'diff'],
  runtime: 'native',
  thirdParty: true,
  codeSha256: vendorSha,
  render: (m) => ({ ...renderSql(m), warnings: [] }),
};
