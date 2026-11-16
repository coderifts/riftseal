// MIP-CONF-369 (MIP-XLT-13): a third-party translator executed as WASM that comes with a native render function of its host; the
// WASM execution form alone is forbidden.
import { renderHttpApi } from '../../src/xlt/http-api.js';

export default {
  kind: 'http-api',
  version: '7',
  type: 'F2',
  forms: ['request'],
  runtime: 'wasm',
  thirdParty: true,
  render: (m, ctx) => renderHttpApi(m, ctx),
};
