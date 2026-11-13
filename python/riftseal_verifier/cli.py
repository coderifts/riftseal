"""riftseal-verify (Python referencia): offline receipt-verifier, a JS CLI-vel azonos kapcsolók és exit kódok
(MIP 1.2an 5.1: 0 VALID, 1 INVALID, 2 nem bírálható vagy használati hiba, 3 hiányzó as_of)."""
import argparse
import sys

from .verifier.bundle import load_bundle_dir, load_bundle_paths
from .verifier.constants import AS_OF_SOURCES, EXIT_NO_AS_OF, EXIT_UNJUDGEABLE
from .verifier.core import verify_bundle

EPILOG = """Exit kódok (5.1):
  0  VALID          egyik aláíró verdiktje sem elutasító (SIGNATURE_VALID, RETIRED_KEY_VALID_AT_ISSUE)
  1  INVALID        bármely aláíró verdiktje elutasító (UNKNOWN_KEY_STATUS, REVOKED_KEY,
                    KEY_RETIRED_AFTER_SIGNING, RETIRED_KEY_UNANCHORED, SIGNATURE_OR_PERMIT_INVALID)
  2  nem bírálható  MALFORMED vagy UNKNOWN_PROFILE_VERSION (használati hiba is: ekkor nincs kimenet)
  3  —              az as_of hiányzik (nincs kimenet)
"""


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write(f"riftseal-verify: {message} (lásd --help)\n")
        sys.exit(EXIT_UNJUDGEABLE)


def _parser():
    p = _Parser(prog="riftseal-verify", description="offline RiftSeal receipt-verifier (MIP 1.2an, MIP-VER-29)",
                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    p.add_argument("--bundle", help="a bundle könyvtára")
    for name in ("receipt", "permit", "mandate", "policy", "key-register", "revocation-snapshot", "countersignature",
                 "anchor", "log-consistency", "pin"):
        p.add_argument(f"--{name}", help="egy bemeneti objektum fájlja")
    for name in ("key-status-snapshot", "server-statement", "mandate-history"):
        p.add_argument(f"--{name}", action="append", default=None, help="ismételhető")
    p.add_argument("--as-of", help=f"<unix>:<{'|'.join(AS_OF_SOURCES)}>")
    p.add_argument("--out", help="a JCS-kimenet fájlja (különben stdout)")
    return p


def _as_of(s):
    value, _, source = (s or "").partition(":")
    if not value.isdigit() or not value.isascii() or source not in AS_OF_SOURCES:
        return None
    return {"value": int(value), "source": source}


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        if args.bundle:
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
        sys.stderr.write(f"riftseal-verify: a bemenet nem olvasható: {e}\n")
        return EXIT_UNJUDGEABLE
    if args.as_of is not None:
        a = _as_of(args.as_of)
        if a is None:
            sys.stderr.write("riftseal-verify: az --as-of alakja <unix>:<nts|anchored|self_asserted>\n")
            return EXIT_UNJUDGEABLE
        bundle["as_of"] = a
    r = verify_bundle(bundle)
    if r["exit_code"] == EXIT_NO_AS_OF:
        sys.stderr.write("riftseal-verify: az as_of hiányzik (exit 3)\n")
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
