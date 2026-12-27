#!/usr/bin/env node
// RiftSeal offline verifier CLI (MIP 1.2at section 5, 5.1 output). It does not use the network (MIP-VER-19).
import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync, renameSync, rmSync } from 'node:fs';
import { loadBundlePaths } from '../src/verifier/bundle.js';
import { loadWithPin, pinLine, judgeWithPin, PIN_USAGE_NONE, PIN_USAGE_BOTH, PIN_USAGE_NOT_BUNDLE } from '../src/verifier/pin-source.js';
import { EXIT, AS_OF_SOURCES } from '../src/verifier/constants.js';

const HELP = `riftseal-verify: offline RiftSeal receipt verifier (MIP 1.2at, MIP-VER-29)

Usage:
  riftseal-verify --bundle <dir> (--pin <pin.json> | --trust-bundle-pin) [--sidecar <sidecar.cose>] [--as-of <unix>:<source>] [--out <file>]
  riftseal-verify --bundle-file <bundle.cbor> (--pin <pin.json> | --trust-bundle-pin) [--sidecar <sidecar.cose>] [--as-of <unix>:<source>] [--out <file>]
  riftseal-verify --receipt <f> --permit <f> --mandate <f> --policy <f> --key-register <f>
                  --key-status-snapshot <f> [...] --revocation-snapshot <f> --pin <pin.json>
                  [--countersignature <f>] [--anchor <f>] [--log-consistency <f>] [--server-statement <f> ...]
                  [--mandate-history <f> ...] --as-of <unix>:<source> [--sidecar <sidecar.cose>] [--out <file>]

Options:
  --bundle <dir>                 the bundle directory (receipt.cbor, permit.cbor, mandate.cbor, policy.cbor,
                                 key-register.cbor, key-status-snapshot.<n>.cbor, revocation-snapshot.cbor,
                                 countersignature.cbor, anchor.cbor, log-consistency.cbor, server-statement.<n>.cbor,
                                 mandate-history.<n>.cbor, pin.json, as-of.json)
  --bundle-file <bundle.cbor>    the bundle as one file (MIP 1.2at U-201): the deterministic CBOR map of the bundle file
                                 names to their bytes; the same verification as --bundle with those files
  --sidecar <sidecar.cose>       the receipt's evidence sidecar (MIP 1.2ax MIP-VER-34), beside the bundle: checked against the
                                 receipt and named in the non-verdict "sidecar" output field; the verdict, proves and the exit
                                 code are those of the bundle without it
  --receipt, --permit, --mandate, --policy, --key-register, --revocation-snapshot,
  --countersignature, --anchor, --log-consistency <file>   one input object each (COSE_Sign1, RFC 9942 anchor,
                                 or the VER-20 consistency proof; the RFC 3161 token is in header 270 of the receipt)
  --key-status-snapshot, --server-statement, --mandate-history <file>   repeatable
  --pin <pin.json>               the verifier pin material: owner_keys, issuer_keys, recovery_keys, mandate_history,
                                 key_status_snapshots, log_checkpoints, spec_version (MIP-DEF-21, 1.2at U-203). With --bundle
                                 or --bundle-file every field of this file decides and the bundle's pin.json is not read for
                                 the verdict; one stderr line names the pin source and compares the bundle pin's trust-root keys
  --trust-bundle-pin             with --bundle or --bundle-file: judge with the bundle's own pin.json. A VALID is then
                                 self-consistency, not authenticity; log_completeness and freshness rest on that pin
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
  anchor: { type: 'string' }, 'log-consistency': { type: 'string' }, pin: { type: 'string' }, 'trust-bundle-pin': { type: 'boolean' },
  'key-status-snapshot': { type: 'string', multiple: true }, 'server-statement': { type: 'string', multiple: true },
  'mandate-history': { type: 'string', multiple: true }, sidecar: { type: 'string' },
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

/**
 * verifier-sweep-1: the output file is written whole or not at all (a temporary file next to it, renamed); a failure is exit 2 with
 * its cause (the error code, as the Python CLI names it), and nothing is written to the standard output either.
 */
function writeOut(path, text) {
  const tmp = `${path}.tmp-${process.pid}`;
  try {
    writeFileSync(tmp, text);
    renameSync(tmp, path);
  } catch (e) {
    rmSync(tmp, { force: true });
    fail(`cannot write the output to ${path} (${e.code ?? e.message})`);
  }
}

function main() {
  let args;
  try { args = parseArgs({ options: OPTIONS, allowPositionals: false }).values; } catch (e) { fail(`${e.message} (see --help)`); }
  if (args.help) { process.stdout.write(HELP); return; }
  // recovery-pin-1b (U-203): a bundle verdict names its pin explicitly, one per run; the absence of both stops, it does not allow
  const bundleMode = Boolean(args['bundle-file'] || args.bundle);
  if (args['trust-bundle-pin'] && !bundleMode) fail(`${PIN_USAGE_NOT_BUNDLE} (see --help)`);
  if (bundleMode && args.pin !== undefined && args['trust-bundle-pin']) fail(`${PIN_USAGE_BOTH} (see --help)`);
  if (bundleMode && args.pin === undefined && !args['trust-bundle-pin']) fail(`${PIN_USAGE_NONE} (see --help)`);
  let bundle; let source = null;
  try {
    if (bundleMode) {
      ({ bundle, source } = loadWithPin({ dir: args['bundle-file'] ? undefined : args.bundle, file: args['bundle-file'], pinPath: args.pin, trustBundlePin: Boolean(args['trust-bundle-pin']) }));
    } else {
      bundle = loadBundlePaths({
        receipt: args.receipt, permit: args.permit, mandate: args.mandate, policy: args.policy, keyRegister: args['key-register'],
        revocationSnapshot: args['revocation-snapshot'], countersignature: args.countersignature, anchor: args.anchor, logConsistency: args['log-consistency'], pin: args.pin,
        keyStatusSnapshots: args['key-status-snapshot'] ?? [], serverStatements: args['server-statement'] ?? [], mandateHistory: args['mandate-history'] ?? [],
      });
    }
    // t6d-sidecar-verify (MIP-VER-34): the evidence sidecar beside the bundle, not a bundle element
    if (args.sidecar !== undefined) bundle.sidecar = new Uint8Array(readFileSync(args.sidecar));
  } catch (e) { fail(`cannot read the input: ${e.message}`); }
  if (args['as-of'] !== undefined) {
    const a = parseAsOf(args['as-of']);
    if (!a) fail('the form of --as-of is <unix>:<nts|anchored|self_asserted>');
    bundle.asOf = a;
  }
  if (source) process.stderr.write(`riftseal-verify: ${pinLine(source)}\n`);
  const r = judgeWithPin(bundle, source);
  if (r.exitCode === EXIT.NO_AS_OF) {
    process.stderr.write('riftseal-verify: as_of is missing (exit 3)\n');
    process.exit(EXIT.NO_AS_OF);
  }
  if (args.out) writeOut(args.out, r.json);
  else process.stdout.write(r.json);
  process.exitCode = r.exitCode;
}

// verifier-sweep-1: an exception that is not a verdict is exit 2 (not assessable), never 1, which is INVALID alone; one stderr line
// with its class and message, nothing on the standard output
try { main(); } catch (e) {
  process.stderr.write(`riftseal-verify: not assessable, an internal error (${e?.name ?? 'Error'}: ${String(e?.message ?? e).replace(/\s+/g, ' ')})\n`);
  process.exit(EXIT.UNJUDGEABLE);
}
