// Covers: path-scope-1 (MIP 1.2at U-202, MIP-PROTO-48; the issuance cases are MIP-CONF-890 in test/github-runtime.test.js): the
// syntax of the path scope and its coverage (a directory prefix and an exact path, the whole tree `/`), the changed paths of two
// tree listings (added, removed, modified, mode, a rename as both sides, a symlink target, a submodule pointer), the git translator
// version 2 (the changed paths after the two lines, deterministic, at most GIT_RENDER_MAX_PATHS, unrendered without the list; a
// new translator digest and the old one nowhere in the repository), and the provisioning's RIFTSEAL_VISIBLE_PATHS (asked without
// a default, E_OPERATOR_INPUT with the syntax, journaled, a narrowing and a widening signed again with the next mandate_version).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { covered, outsideScope, parseVisiblePaths, pathScopeIssue, pathScopeRefusal, SYNTAX } from '../src/issuer/path-scope.js';
import { changedPaths } from '../src/executor/github-hook/tree.js';
import { GIT_RENDER_MAX_PATHS, renderGit } from '../src/xlt/git.js';
import { BUILTINS, translatorDigest } from '../src/xlt/registry.js';
import { decode, encode } from '../src/cbor.js';
import { githubWorld, addPrApp } from './p3/github-world.js';
import { machine, provision } from './p5/provisioned.js';
import { boundedAfter } from './bounded-after.js';

const OLD_GIT_DIGEST = '7b90b03430d95115d67e6216f39564c3b642814e5b19b91e7317614953b61f36';
const ROOT = new URL('..', import.meta.url).pathname;

test('path-scope-1 syntax and coverage: a directory prefix ends in /, any other element is an exact path, byte for byte, no glob; the single element / is the whole tree and stands alone', () => {
  for (const ok of [['/'], ['src/'], ['README.md'], ['src/', 'docs/a.md', '.github/']]) assert.equal(pathScopeIssue(ok), null, JSON.stringify(ok));
  for (const [bad, why] of [[[], /non-empty/], [['/', 'src/'], /stands alone/], [['/src/'], /no leading `\/`/], [['src//a'], /no empty/], [['a/../b'], /`\.\.`/], [['./a'], /`\.`/], [[' src/'], /no leading or trailing space/], [['src/', 'src/'], /once/], [[''], /non-empty path/]]) {
    assert.match(pathScopeIssue(bad), why, JSON.stringify(bad));
  }
  const scope = ['src/', 'README.md'];
  assert.deepEqual(['src/a.js', 'src/x/y.js', 'README.md', 'src', 'README.md.bak', 'docs/README.md', 'Src/a.js'].map((p) => covered(p, scope)), [true, true, true, false, false, false, false]);
  assert.equal(covered('src', ['src/']), false, 'a prefix covers the paths under it, not the name itself');
  assert.equal(covered('app.js/x', ['app.js']), false, 'an exact path is not a prefix');
  assert.equal(covered('*.js', ['*.js']), true, 'no glob: `*.js` is a path named *.js');
  assert.equal(covered('a.js', ['*.js']), false);
  assert.equal(covered('anything/at/all', ['/']), true);
  assert.deepEqual(outsideScope([{ path: 'src/a', change: 'added' }, { path: 'x', change: 'removed' }], ['src/']), [{ path: 'x', change: 'removed' }]);
  assert.deepEqual(parseVisiblePaths(' src/ , README.md ').list, ['src/', 'README.md']);
  assert.equal(parseVisiblePaths('').error, `a non-empty list of paths; ${SYNTAX}`);
});

test('path-scope-1 changed paths: the symmetric difference of two listings: added, removed, modified (content, symlink target, submodule pointer), mode only; a rename is both sides; sorted by path bytes', () => {
  const parent = [
    { path: 'README.md', mode: '100644', oid: 'a1' }, { path: 'run.sh', mode: '100644', oid: 'b1' }, { path: 'link', mode: '120000', oid: 'c1' },
    { path: 'vendor/lib', mode: '160000', oid: 'd1' }, { path: 'old/name.txt', mode: '100644', oid: 'e1' }, { path: 'same', mode: '100644', oid: 'f1' },
  ];
  const next = [
    { path: 'README.md', mode: '100644', oid: 'a2' }, { path: 'run.sh', mode: '100755', oid: 'b1' }, { path: 'link', mode: '120000', oid: 'c2' },
    { path: 'vendor/lib', mode: '160000', oid: 'd2' }, { path: 'new/name.txt', mode: '100644', oid: 'e1' }, { path: 'same', mode: '100644', oid: 'f1' },
    { path: 'B', mode: '100644', oid: 'g1' },
  ];
  assert.deepEqual(changedPaths(parent, next), [
    { path: 'B', change: 'added' }, { path: 'README.md', change: 'modified' }, { path: 'link', change: 'modified' }, { path: 'new/name.txt', change: 'added' },
    { path: 'old/name.txt', change: 'removed' }, { path: 'run.sh', change: 'mode' }, { path: 'vendor/lib', change: 'modified' },
  ]);
  assert.deepEqual(changedPaths(parent, parent), []);
});

test('path-scope-1 the git translator version 2: the two lines, then the changed paths sorted by bytes with their kind (the same render for any order of the list), at most GIT_RENDER_MAX_PATHS lines and the count of the rest; without the list the binding is not approvable; a new translator digest, the old one nowhere in the repository', () => {
  const base = { repository_id: 42, ref: 'refs/heads/main', parent_oid: 'a'.repeat(40), tree_sha256: 'b'.repeat(64) };
  const changes = [{ path: 'src/b.js', change: 'added' }, { path: 'README.md', change: 'mode' }, { path: 'src/a.js', change: 'removed' }];
  const r = renderGit({ ...base, changes });
  assert.deepEqual(r.sections, [`git: repository 42, refs/heads/main`, `parent ${'a'.repeat(40)} → tree sha256 ${'b'.repeat(64)}`, 'changed paths: 3', 'mode: README.md', 'removed: src/a.js', 'added: src/b.js']);
  assert.deepEqual(renderGit({ ...base, changes: [...changes].reverse() }), r, 'deterministic: the order of the list does not matter');
  assert.deepEqual([r.unrendered, r.level], [[], 'F1']);
  const many = Array.from({ length: GIT_RENDER_MAX_PATHS + 7 }, (_, i) => ({ path: `f${String(i).padStart(3, '0')}`, change: 'added' }));
  const big = renderGit({ ...base, changes: many });
  assert.equal(big.sections.length, 2 + 1 + GIT_RENDER_MAX_PATHS + 1);
  assert.deepEqual(big.sections.slice(-2), [`added: f${String(GIT_RENDER_MAX_PATHS - 1).padStart(3, '0')}`, '… and 7 more changed paths']);
  assert.deepEqual(renderGit(base).unrendered, ['changes'], 'no list: not approvable');
  assert.deepEqual(renderGit({ ...base, changes: [{ path: 'x', change: 'renamed' }] }).unrendered, ['changes']);
  assert.match(renderGit({ ...base, changes: [{ path: 'a‮b', change: 'added' }] }).sections.at(-1), /^added: a.*b$/);
  const git = BUILTINS.find((t) => t.kind === 'git');
  assert.deepEqual([git.version, git.source], ['2', './git.js']);
  const digest = Buffer.from(translatorDigest(git)).toString('hex');
  assert.notEqual(digest, OLD_GIT_DIGEST);
  // the old digest nowhere in the repository's text files (the vectors were regenerated)
  const skip = new Set(['node_modules', 'data', '.release-check', '.coderifts', 'secrets', 'runtime', '.git']);
  const hits = [];
  const walk = (d) => {
    for (const n of readdirSync(d)) {
      if (skip.has(n)) continue;
      const p = join(d, n);
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else if (st.size < 20_000_000 && /\.(js|mjs|json|md|py|txt)$/.test(n) && !p.endsWith('test/path-scope.test.js') && readFileSync(p, 'utf8').includes(OLD_GIT_DIGEST)) hits.push(p.slice(ROOT.length));
    }
  };
  walk(ROOT);
  assert.deepEqual(hits, [], 'the git/1 digest is nowhere');
});

test('path-scope-1 provision: RIFTSEAL_VISIBLE_PATHS is asked without a default; no answer is E_OPERATOR_INPUT naming the syntax; the answer is journaled and signed into the mandate; a narrowing and a widening sign the mandate again with the next mandate_version, each named; a mandate that pins another translator digest (git/1) is signed again', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  try {
    delete m.env.RIFTSEAL_VISIBLE_PATHS;
    assert.equal((await provision(gw, m, ['keys', '--owner-key', m.ownerKey])).code, 0);
    assert.equal((await provision(gw, m, ['apps'])).code, 0);
    assert.equal((await provision(gw, m, ['writers'])).code, 0);
    const none = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Paths of the tree a Permit may change': '' } });
    assert.equal(none.code, 1);
    assert.equal(none.err, `E_OPERATOR_INPUT: RIFTSEAL_VISIBLE_PATHS: a non-empty list of paths; ${SYNTAX}\n`);
    assert.ok(none.asked.some((q) => q.startsWith('Paths of the tree a Permit may change (RIFTSEAL_VISIBLE_PATHS; comma-separated paths of the tree: ') && !/Enter:/.test(q)), 'asked, without a default');
    const signed = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Paths of the tree a Permit may change': 'src/, README.md', 'Type "yes"': 'yes' } });
    assert.equal(signed.code, 0, signed.err);
    const mandateOf = () => decode(decode(new Uint8Array(readFileSync(join(m.runtimeDir, 'mandate.cose'))))[2]);
    const journal = () => JSON.parse(readFileSync(join(m.runtimeDir, 'provision-journal.json'), 'utf8'));
    assert.deepEqual([mandateOf().get('scope').get('visible_paths'), journal().answers.RIFTSEAL_VISIBLE_PATHS, journal().steps.sign.result.visible_paths, mandateOf().get('mandate_version')], [['src/', 'README.md'], 'src/, README.md', ['src/', 'README.md'], 1]);
    assert.match(signed.out, /^ {4}visible_paths:\n {6}\[0\]: "src\/"\n {6}\[1\]: "README\.md"$/m);
    // path-scope-1b: the closing line names the signed scope and version
    assert.match(signed.out, /^signed: policy [0-9a-f]{64}, mandate [0-9a-f]{64} \(scope\.workloads: .*; scope\.visible_paths: src\/, README\.md; mandate_version 1\)$/m);
    // the same answer again: adopted
    assert.match((await provision(gw, m, ['sign', '--credentials', 'credentials.json'])).out, /^sign: done \(\d+\), adopting the existing result$/m);
    m.env.RIFTSEAL_VISIBLE_PATHS = 'src/';
    const narrow = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(narrow.code, 0, narrow.err);
    assert.match(narrow.out, /^sign: the path scope changes from src\/, README\.md to src\/ \(a narrowing: the next mandate_version\); the mandate is signed again$/m);
    assert.deepEqual([mandateOf().get('scope').get('visible_paths'), mandateOf().get('mandate_version')], [['src/'], 2]);
    m.env.RIFTSEAL_VISIBLE_PATHS = '/';
    const widen = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(widen.code, 0, widen.err);
    assert.match(widen.out, /^sign: the path scope changes from src\/ to \/ \(a widening: MIP-PROTO-36, the new owner signature and the next mandate_version; the issuer raises the mandate_epoch when it loads it\); the mandate is signed again$/m);
    assert.deepEqual([mandateOf().get('scope').get('visible_paths'), mandateOf().get('mandate_version')], [['/'], 3]);
    // a deployment signed before git/2 (its mandate pins the git/1 digest): signed again, the policy and the mandate, next version
    const file = join(m.runtimeDir, 'mandate.cose');
    const cose = decode(new Uint8Array(readFileSync(file)));
    const payload = decode(cose[2]);
    payload.set('translator_digests', payload.get('translator_digests').map((d, i) => (i === 1 ? new Uint8Array(Buffer.from(OLD_GIT_DIGEST, 'hex')) : d)));
    writeFileSync(file, encode([cose[0], cose[1], encode(payload), cose[3]]));
    const pins = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(pins.code, 0, pins.err);
    assert.match(pins.out, /^sign: the signed mandate pins other translator digests than this code's translators \(file-diff\/1, git\/2, dependency\/1, http-api\/1, sql\/1, file-diff\/2, git\/3, sql\/2, http-api\/2, deploy\/1, hook\/1, mcp\/1\); the policy and the mandate are signed again with the next mandate_version$/m);
    assert.equal(mandateOf().get('mandate_version'), 4);
    assert.ok(mandateOf().get('translator_digests').some((d) => Buffer.from(d).toString('hex') === Buffer.from(translatorDigest(BUILTINS.find((t) => t.kind === 'git'))).toString('hex')));
    // path-scope-1b: neither the variable nor the journal answer: the list recorded at the last signature, without a question
    delete m.env.RIFTSEAL_VISIBLE_PATHS;
    const jpath = join(m.runtimeDir, 'provision-journal.json');
    const jj = journal();
    delete jj.answers.RIFTSEAL_VISIBLE_PATHS;
    writeFileSync(jpath, JSON.stringify(jj));
    const cose2 = decode(new Uint8Array(readFileSync(file)));
    const payload2 = decode(cose2[2]);
    payload2.set('translator_digests', payload2.get('translator_digests').map((d, i) => (i === 1 ? new Uint8Array(Buffer.from(OLD_GIT_DIGEST, 'hex')) : d)));
    writeFileSync(file, encode([cose2[0], cose2[1], encode(payload2), cose2[3]]));
    const recorded = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(recorded.code, 0, recorded.err);
    assert.ok(!recorded.asked.some((q) => q.startsWith('Paths of the tree')), 'no question: the recorded list');
    assert.match(recorded.out, /; scope\.visible_paths: \/; mandate_version 5\)$/m);
    assert.equal(journal().answers.RIFTSEAL_VISIBLE_PATHS, '/');
    m.env.RIFTSEAL_VISIBLE_PATHS = 'src/, /';
    const bad = await provision(gw, m, ['sign', '--credentials', 'credentials.json']);
    assert.equal(bad.code, 1);
    assert.match(bad.err, /^E_OPERATOR_INPUT: RIFTSEAL_VISIBLE_PATHS: `\/` is the whole tree and stands alone; comma-separated paths/);
  } finally { m.cleanup(); await gw.close(); }
});

test('issuer-sweep-1 (12) provision sign: a signed mandate that cannot be read or decoded is a named error (E_MANDATE), not an equal translator pin; the step is not adopted on it', async () => {
  const gw = await githubWorld();
  addPrApp(gw);
  const m = await machine(gw);
  try {
    m.env.RIFTSEAL_VISIBLE_PATHS = 'src/';
    for (const step of [['keys', '--owner-key', m.ownerKey], ['apps'], ['writers']]) assert.equal((await provision(gw, m, step)).code, 0, step[0]);
    const signed = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
    assert.equal(signed.code, 0, signed.err);
    const file = join(m.runtimeDir, 'mandate.cose');
    const good = readFileSync(file);
    for (const [what, put] of [['not CBOR', () => writeFileSync(file, 'not a mandate')], ['missing', () => unlinkSync(file)]]) {
      put();
      const r = await provision(gw, m, ['sign', '--credentials', 'credentials.json'], { answers: { 'Type "yes"': 'yes' } });
      assert.equal(r.code, 1, `${what}: ${r.out}`);
      assert.match(r.err, /^E_MANDATE: the signed mandate .*runtime\/mandate\.cose cannot be read or decoded \(.+\): the translator digests it pins are not known; put the signed mandate back, or move it away to sign again$/m, what);
      assert.doesNotMatch(r.out, /adopting the existing result/, what);
      writeFileSync(file, good);
    }
    assert.match((await provision(gw, m, ['sign', '--credentials', 'credentials.json'])).out, /^sign: done \(\d+\), adopting the existing result$/m, 'the signed mandate back: adopted');
  } finally { m.cleanup(); await gw.close(); }
});

test('path-scope-1b the agent\'s early check is the issuer\'s: a scope that is not a path scope ([/, src/], [src/, src/]) and changed paths outside it are E_MANDATE_SCOPE with the issuer\'s hint, before the approvals; more than ten paths give the count of the rest', async () => {
  const { checkMandatePaths, AgentError } = await import('../src/agent/request.js');
  const mandateWith = (list) => encode([new Uint8Array(0), new Map(), encode(new Map([['scope', new Map([['visible_paths', list]])]])), new Uint8Array(0)]);
  const one = [{ path: 'src/a.js', change: 'added' }];
  for (const [list, why] of [[['/', 'src/'], '`/` is the whole tree and stands alone'], [['src/', 'src/'], 'each path once']]) {
    assert.throws(() => checkMandatePaths(mandateWith(list), one), (e) => e instanceof AgentError && e.message === `E_MANDATE_SCOPE: ${pathScopeRefusal(list, one)}` && e.message === `E_MANDATE_SCOPE: the mandate scope.visible_paths is not a path scope: ${why} (MIP-PROTO-48)`, JSON.stringify(list));
  }
  const eleven = Array.from({ length: 11 }, (_, i) => ({ path: `z/${String(i).padStart(2, '0')}.js`, change: 'added' }));
  assert.throws(() => checkMandatePaths(mandateWith(['docs/']), eleven), (e) => e.message.startsWith('E_MANDATE_SCOPE: 11 changed paths outside the mandate scope.visible_paths (docs/): z/00.js (added), ') && e.message.endsWith('z/09.js (added), and 1 more (MIP-PROTO-48)'));
  assert.deepEqual(checkMandatePaths(mandateWith(['src/']), one), ['src/']);
  // the issuer gives the same hint (src/issuer/permit.js checkPathScope uses pathScopeRefusal)
  assert.equal(pathScopeRefusal(['docs/'], eleven), `11 changed paths outside the mandate scope.visible_paths (docs/): ${eleven.slice(0, 10).map((c) => `${c.path} (added)`).join(', ')}, and 1 more (MIP-PROTO-48)`);
});

test('path-scope-1b the tree reads are strict: a listing or a tree without `truncated: false` (true, or the flag missing) is a TreeError in both fetchTreeListing and fetchTree', async () => {
  const { fetchTree, fetchTreeListing, TreeError } = await import('../src/executor/github-hook/tree.js');
  const app = (body) => ({ call: async () => ({ status: 200, body }) });
  const tree = [{ path: 'a', mode: '100644', type: 'blob', sha: 's' }];
  for (const f of [fetchTree, fetchTreeListing]) {
    await assert.rejects(f(app({ tree, truncated: true }), { owner: 'o', repo: 'r' }, 't'), (e) => e instanceof TreeError && /HTTP 200, truncated\)$/.test(e.message), f.name);
    await assert.rejects(f(app({ tree }), { owner: 'o', repo: 'r' }, 't'), (e) => e instanceof TreeError && /HTTP 200, no truncated: false\)$/.test(e.message), f.name);
    await assert.rejects(f(app({ truncated: false }), { owner: 'o', repo: 'r' }, 't'), TreeError, f.name);
  }
  assert.deepEqual(await fetchTreeListing(app({ tree, truncated: false }), { owner: 'o', repo: 'r' }, 't'), [{ path: 'a', mode: '100644', oid: 's' }]);
});

// ci-flake-1: the file's bounded end (test/bounded-after.js): what it opened is closed with a bound, and a resource left fails by name
boundedAfter();
