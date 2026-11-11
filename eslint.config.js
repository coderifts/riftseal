// Flat-config mása a CodeRifts gyökér .eslintrc.json szabályainak (ESM, Node). A Node-globálisok
// kézzel, mert a devDependency csak az eslint.
const nodeGlobals = Object.fromEntries([
  'Buffer', 'console', 'process', 'URL', 'TextEncoder', 'TextDecoder', 'setTimeout', 'clearTimeout',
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
  {
    files: ['test/**/*.js'],
    rules: { 'no-unused-vars': 'off' },
  },
];
