// Flat-config copy of the CodeRifts root .eslintrc.json rules (ESM, Node). The Node globals are listed
// by hand, because the only devDependency is eslint.
const nodeGlobals = Object.fromEntries([
  'Buffer', 'console', 'process', 'URL', 'TextEncoder', 'TextDecoder', 'setTimeout', 'clearTimeout', 'AbortController',
  'setInterval', 'clearInterval', 'queueMicrotask', 'structuredClone', 'globalThis',
].map((g) => [g, 'readonly']));

const rules = {
  'no-unused-vars': ['warn', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
  'no-undef': 'error',
  'no-constant-condition': 'warn',
  'no-debugger': 'error',
  'no-dupe-keys': 'error',
  'no-duplicate-case': 'error',
  'no-empty': ['warn', { allowEmptyCatch: true }],
  'no-unreachable': 'warn',
  eqeqeq: ['warn', 'smart'],
  'no-var': 'warn',
  'prefer-const': ['warn', { destructuring: 'all' }],
  'no-throw-literal': 'warn',
  'no-shadow': 'off',
  'no-redeclare': 'error',
};

export default [
  {
    files: ['**/*.js'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: nodeGlobals },
    rules,
  },
  // approver-2: the e2e test runs code in the page (page.evaluate): the browser globals there
  {
    files: ['test-e2e/**/*.js'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: { ...nodeGlobals, document: 'readonly', navigator: 'readonly', window: 'readonly', PublicKeyCredential: 'readonly' } },
    rules,
  },
  {
    files: ['test/**/*.js'],
    rules: { 'no-unused-vars': 'off' },
  },
];
