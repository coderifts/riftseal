#!/usr/bin/env node
// RiftSeal offline verifier CLI (MIP 1.2an 5. szakasz, 5.1 kimenet). Hálózatot nem használ (MIP-VER-19).
import { parseArgs } from 'node:util';
import { writeFileSync } from 'node:fs';
import { verifyBundle } from '../src/verifier/index.js';
import { loadBundleDir, loadBundlePaths } from '../src/verifier/bundle.js';
import { EXIT, AS_OF_SOURCES } from '../src/verifier/constants.js';

const HELP = `riftseal-verify — offline RiftSeal receipt-verifier (MIP 1.2an, MIP-VER-29)

Használat:
  riftseal-verify --bundle <könyvtár> [--as-of <unix>:<forrás>] [--out <fájl>]
  riftseal-verify --receipt <f> --permit <f> --mandate <f> --policy <f> --key-register <f>
                  --key-status-snapshot <f> [...] --revocation-snapshot <f> --pin <pin.json>
                  [--countersignature <f>] [--anchor <f>] [--log-consistency <f>] [--server-statement <f> ...]
                  [--mandate-history <f> ...] --as-of <unix>:<forrás> [--out <fájl>]

Kapcsolók:
  --bundle <könyvtár>            a bundle könyvtára (receipt.cbor, permit.cbor, mandate.cbor, policy.cbor,
                                 key-register.cbor, key-status-snapshot.<n>.cbor, revocation-snapshot.cbor,
                                 countersignature.cbor, anchor.cbor, log-consistency.cbor, server-statement.<n>.cbor,
                                 mandate-history.<n>.cbor, pin.json, as-of.json)
  --receipt, --permit, --mandate, --policy, --key-register, --revocation-snapshot,
  --countersignature, --anchor, --log-consistency <fájl>   egy-egy bemeneti objektum (COSE_Sign1, RFC 9942 horgony,
                                 illetve a VER-20 consistency proof; az RFC 3161 token a receipt 270-es fejlécében)
  --key-status-snapshot, --server-statement, --mandate-history <fájl>   ismételhető
  --pin <pin.json>               a verifier pin-anyaga: owner_keys, issuer_keys, mandate_history,
                                 key_status_snapshots, log_checkpoints
  --as-of <unix>:<forrás>        az as_of {value, source}; forrás: ${AS_OF_SOURCES.join(' | ')}
                                 (felülírja a bundle as-of.json-ját)
  --out <fájl>                   a JCS-kimenet ide (különben a szabványos kimenetre)
  --help                         ez a súgó

Exit kódok (5.1):
  0  VALID          egyik aláíró verdiktje sem elutasító (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE)
  1  INVALID        bármely aláíró verdiktje elutasító (UNKNOWN_KEY_STATUS, REVOKED_KEY,
                    KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_UNANCHORED, SIGNATURE_OR_PERMIT_INVALID)
  2  nem bírálható  MALFORMED vagy UNKNOWN_PROFILE_VERSION (használati hiba is: ekkor nincs kimenet)
  3  —              az as_of hiányzik (nincs kimenet)
`;

const OPTIONS = {
  help: { type: 'boolean' }, bundle: { type: 'string' }, 'as-of': { type: 'string' }, out: { type: 'string' },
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
  try { args = parseArgs({ options: OPTIONS, allowPositionals: false }).values; } catch (e) { fail(`${e.message} (lásd --help)`); }
  if (args.help) { process.stdout.write(HELP); return; }
  let bundle;
  try {
    bundle = args.bundle ? loadBundleDir(args.bundle) : loadBundlePaths({
      receipt: args.receipt, permit: args.permit, mandate: args.mandate, policy: args.policy, keyRegister: args['key-register'],
      revocationSnapshot: args['revocation-snapshot'], countersignature: args.countersignature, anchor: args.anchor, logConsistency: args['log-consistency'], pin: args.pin,
      keyStatusSnapshots: args['key-status-snapshot'] ?? [], serverStatements: args['server-statement'] ?? [], mandateHistory: args['mandate-history'] ?? [],
    });
  } catch (e) { fail(`a bemenet nem olvasható: ${e.message}`); }
  if (args['as-of'] !== undefined) {
    const a = parseAsOf(args['as-of']);
    if (!a) fail('az --as-of alakja <unix>:<nts|anchored|self_asserted>');
    bundle.asOf = a;
  }
  const r = verifyBundle(bundle);
  if (r.exitCode === EXIT.NO_AS_OF) {
    process.stderr.write('riftseal-verify: az as_of hiányzik (exit 3)\n');
    process.exit(EXIT.NO_AS_OF);
  }
  if (args.out) writeFileSync(args.out, r.json);
  else process.stdout.write(r.json);
  process.exitCode = r.exitCode;
}

main();
