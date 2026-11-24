#!/usr/bin/env node
// RiftSeal offline verifier CLI (MIP 1.2ao section 5, 5.1 output). It does not use the network (MIP-VER-19).
import { parseArgs } from 'node:util';
import { writeFileSync } from 'node:fs';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir, loadBundlePaths } from '../src/verifier/bundle.js';
import { loadBundleFile } from '../src/verifier/bundle-file.js';
import { EXIT, AS_OF_SOURCES } from '../src/verifier/constants.js';

const HELP = `riftseal-verify: offline RiftSeal receipt verifier (MIP 1.2ao, MIP-VER-29)

Usage:
  riftseal-verify --bundle <dir> [--as-of <unix>:<source>] [--out <file>]
  riftseal-verify --bundle-file <bundle.cbor> [--as-of <unix>:<source>] [--out <file>]
  riftseal-verify --receipt <f> --permit <f> --mandate <f> --policy <f> --key-register <f>
                  --key-status-snapshot <f> [...] --revocation-snapshot <f> --pin <pin.json>
                  [--countersignature <f>] [--anchor <f>] [--log-consistency <f>] [--server-statement <f> ...]
                  [--mandate-history <f> ...] --as-of <unix>:<source> [--out <file>]

Options:
  --bundle <dir>                 the bundle directory (receipt.cbor, permit.cbor, mandate.cbor, policy.cbor,
                                 key-register.cbor, key-status-snapshot.<n>.cbor, revocation-snapshot.cbor,
                                 countersignature.cbor, anchor.cbor, log-consistency.cbor, server-statement.<n>.cbor,
                                 mandate-history.<n>.cbor, pin.json, as-of.json)
  --bundle-file <bundle.cbor>    the bundle as one file (MIP 1.2at U-201): the deterministic CBOR map of the bundle file
                                 names to their bytes; the same verification as --bundle with those files
  --receipt, --permit, --mandate, --policy, --key-register, --revocation-snapshot,
  --countersignature, --anchor, --log-consistency <file>   one input object each (COSE_Sign1, RFC 9942 anchor,
                                 or the VER-20 consistency proof; the RFC 3161 token is in header 270 of the receipt)
  --key-status-snapshot, --server-statement, --mandate-history <file>   repeatable
  --pin <pin.json>               the verifier pin material: owner_keys, issuer_keys, mandate_history,
                                 key_status_snapshots, log_checkpoints
  --as-of <unix>:<source>        the as_of {value, source}; source: ${AS_OF_SOURCES.join(' | ')}
                                 (overrides the as-of.json of the bundle)
  --out <file>                   write the JCS output here (otherwise to standard output)
  --help                         this help

Exit codes (5.1):
  0  VALID          no signer verdict is a rejection (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE)
  1  INVALID        some signer verdict is a rejection (UNKNOWN_KEY_STATUS, REVOKED_KEY,
                    KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_UNANCHORED, SIGNATURE_OR_PERMIT_INVALID)
  2  not assessable MALFORMED or UNKNOWN_PROFILE_VERSION (also a usage error: then there is no output)
  3  —              as_of is missing (no output)
`;

const OPTIONS = {
  help: { type: 'boolean' }, bundle: { type: 'string' }, 'bundle-file': { type: 'string' }, 'as-of': { type: 'string' }, out: { type: 'string' },
  receipt: { type: 'string' }, permit: { type: 'string' }, mandate: { type: 'string' }, policy: { type: 'string' },
  'key-register': { type: 'string' }, 'revocation-snapshot': { type: 'string' }, countersignature: { type: 'string' },
  anchor: { type: 'string' }, 'log-consistency': { type: 'string' }, pin: { type: 'string' },
  'key-status-snapshot': { type: 'string', multiple: true }, 'server-statement': { type: 'string', multiple: true },
  'mandate-history': { type: 'string', multiple: true },
};

function parseAsOf(s) {
  const m = /^(\d+):([a-z_]+)$/.exec(s ?? '');
  if (!m || !AS_OF_SOURCES.includes(m[2])) return null;
  return { value: Number(m[1]), source: m[2] };
}

function fail(message) {
  process.stderr.write(`riftseal-verify: ${message}\n`);
  process.exit(EXIT.UNJUDGEABLE);
}

function main() {
  let args;
  try { args = parseArgs({ options: OPTIONS, allowPositionals: false }).values; } catch (e) { fail(`${e.message} (see --help)`); }
  if (args.help) { process.stdout.write(HELP); return; }
  let bundle;
  try {
    bundle = args['bundle-file'] ? loadBundleFile(args['bundle-file']) : args.bundle ? loadBundleDir(args.bundle) : loadBundlePaths({
      receipt: args.receipt, permit: args.permit, mandate: args.mandate, policy: args.policy, keyRegister: args['key-register'],
      revocationSnapshot: args['revocation-snapshot'], countersignature: args.countersignature, anchor: args.anchor, logConsistency: args['log-consistency'], pin: args.pin,
      keyStatusSnapshots: args['key-status-snapshot'] ?? [], serverStatements: args['server-statement'] ?? [], mandateHistory: args['mandate-history'] ?? [],
    });
  } catch (e) { fail(`cannot read the input: ${e.message}`); }
  if (args['as-of'] !== undefined) {
    const a = parseAsOf(args['as-of']);
    if (!a) fail('the form of --as-of is <unix>:<nts|anchored|self_asserted>');
    bundle.asOf = a;
  }
  const r = verifyBundle(bundle);
  if (r.exitCode === EXIT.NO_AS_OF) {
    process.stderr.write('riftseal-verify: as_of is missing (exit 3)\n');
    process.exit(EXIT.NO_AS_OF);
  }
  if (args.out) writeFileSync(args.out, r.json);
  else process.stdout.write(r.json);
  process.exitCode = r.exitCode;
}

main();
