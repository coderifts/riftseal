// MIP-CONF-369 (MIP-XLT-13): a third-party translator executed as WASM; the module only describes the WASM component, it has no
// native render function.
export default {
  kind: 'http-api',
  version: '7',
  type: 'F2',
  forms: ['request'],
  runtime: 'wasm',
  thirdParty: true,
  render: null,
};
