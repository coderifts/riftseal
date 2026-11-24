"""riftseal-verify (Python reference): offline receipt verifier with the same options and exit codes as the JS CLI
(MIP 1.2ao 5.1: 0 VALID, 1 INVALID, 2 not assessable or usage error, 3 missing as_of)."""
import argparse
import sys

from .verifier.bundle import load_bundle_dir, load_bundle_file, load_bundle_paths
from .verifier.constants import AS_OF_SOURCES, EXIT_NO_AS_OF, EXIT_UNJUDGEABLE
from .verifier.core import verify_bundle

EPILOG = """Exit codes (5.1):
  0  VALID          no signer verdict is a rejection (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE)
  1  INVALID        some signer verdict is a rejection (UNKNOWN_KEY_STATUS, REVOKED_KEY,
                    KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_UNANCHORED, SIGNATURE_OR_PERMIT_INVALID)
  2  not assessable MALFORMED or UNKNOWN_PROFILE_VERSION (also a usage error: then there is no output)
  3  —              as_of is missing (no output)
"""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write(f"riftseal-verify: {message} (see --help)\n")
        sys.exit(EXIT_UNJUDGEABLE)


def _parser():
    p = _Parser(prog="riftseal-verify", description="offline RiftSeal receipt verifier (MIP 1.2ao, MIP-VER-29)",
                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    p.add_argument("--bundle", help="the bundle directory")
    p.add_argument("--bundle-file", help="the bundle as one file, bundle.cbor (MIP 1.2at U-201)")
    for name in ("receipt", "permit", "mandate", "policy", "key-register", "revocation-snapshot", "countersignature",
                 "anchor", "log-consistency", "pin"):
        p.add_argument(f"--{name}", help="one input object each")
    for name in ("key-status-snapshot", "server-statement", "mandate-history"):
        p.add_argument(f"--{name}", action="append", default=None, help="repeatable")
    p.add_argument("--as-of", help=f"<unix>:<{'|'.join(AS_OF_SOURCES)}>")
    p.add_argument("--out", help="write the JCS output here (otherwise to standard output)")
    return p


def _as_of(s):
    value, _, source = (s or "").partition(":")
    if not value.isdigit() or not value.isascii() or source not in AS_OF_SOURCES:
        return None
    return {"value": int(value), "source": source}


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.bundle_file:
            bundle = load_bundle_file(args.bundle_file)
        elif args.bundle:
            bundle = load_bundle_dir(args.bundle)
        else:
            bundle = load_bundle_paths({
                "receipt": args.receipt, "permit": args.permit, "mandate": args.mandate, "policy": args.policy,
                "key_register": args.key_register, "revocation_snapshot": args.revocation_snapshot,
                "countersignature": args.countersignature, "anchor": args.anchor, "log_consistency": args.log_consistency,
                "pin": args.pin, "key_status_snapshots": args.key_status_snapshot or [],
                "server_statements": args.server_statement or [], "mandate_history": args.mandate_history or [],
            })
    except (OSError, ValueError) as e:
        sys.stderr.write(f"riftseal-verify: cannot read the input: {e}\n")
        return EXIT_UNJUDGEABLE
    if args.as_of is not None:
        a = _as_of(args.as_of)
        if a is None:
            sys.stderr.write("riftseal-verify: the form of --as-of is <unix>:<nts|anchored|self_asserted>\n")
            return EXIT_UNJUDGEABLE
        bundle["as_of"] = a
    r = verify_bundle(bundle)
    if r["exit_code"] == EXIT_NO_AS_OF:
        sys.stderr.write("riftseal-verify: as_of is missing (exit 3)\n")
        return EXIT_NO_AS_OF
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as f:
            f.write(r["json"])
    else:
        sys.stdout.write(r["json"])
        sys.stdout.flush()
    return r["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
