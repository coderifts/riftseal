"""riftseal-verify (Python reference): offline receipt verifier with the same options and exit codes as the JS CLI
(MIP 1.2ao 5.1: 0 VALID, 1 INVALID, 2 not assessable or usage error, 3 missing as_of)."""
import argparse
import errno
import os
import sys

from .verifier.bundle import load_bundle_paths
from .verifier.constants import AS_OF_SOURCES, EXIT_NO_AS_OF, EXIT_UNJUDGEABLE
from .verifier.pin_source import (PIN_USAGE_BOTH, PIN_USAGE_NONE, PIN_USAGE_NOT_BUNDLE, judge_with_pin, load_with_pin,
                                   pin_line)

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
    p = _Parser(prog="riftseal-verify", description="offline RiftSeal receipt verifier (MIP 1.2at, MIP-VER-29)",
                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    p.add_argument("--bundle", help="the bundle directory")
    p.add_argument("--bundle-file", help="the bundle as one file, bundle.cbor (MIP 1.2at U-201)")
    for name in ("receipt", "permit", "mandate", "policy", "key-register", "revocation-snapshot", "countersignature",
                 "anchor", "log-consistency", "pin"):
        p.add_argument(f"--{name}", help="one input object each")
    p.add_argument("--trust-bundle-pin", action="store_true",
                   help="with --bundle or --bundle-file: judge with the bundle's own pin.json (self-consistency, not authenticity)")
    for name in ("key-status-snapshot", "server-statement", "mandate-history"):
        p.add_argument(f"--{name}", action="append", default=None, help="repeatable")
    p.add_argument("--as-of", help=f"<unix>:<{'|'.join(AS_OF_SOURCES)}>")
    p.add_argument("--out", help="write the JCS output here (otherwise to standard output)")
    p.add_argument("--sidecar", help="the receipt's evidence sidecar beside the bundle (MIP 1.2ax MIP-VER-34), a non-verdict output field")
    return p


def _as_of(s):
    value, _, source = (s or "").partition(":")
    if not value.isdigit() or not value.isascii() or source not in AS_OF_SOURCES:
        return None
    return {"value": int(value), "source": source}


def _usage(message):
    sys.stderr.write(f"riftseal-verify: {message} (see --help)\n")
    return EXIT_UNJUDGEABLE


def _write_out(path, text):
    """verifier-sweep-1 (the JS writeOut): the output file whole or not at all (a temporary file next to it, renamed); a failure is
    exit 2 with its cause (the error code), and nothing is written to the standard output either. Returns None, or the exit code."""
    tmp = f"{path}.tmp-{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError as e:
        try:
            os.remove(tmp)
        except OSError:
            pass
        code = errno.errorcode.get(e.errno, str(e))
        sys.stderr.write(f"riftseal-verify: cannot write the output to {path} ({code})\n")
        return EXIT_UNJUDGEABLE
    return None


def main(argv=None):
    """verifier-sweep-1: an exception that is not a verdict is exit 2 (not assessable), never 1, which is INVALID alone."""
    try:
        return _main(argv)
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001 -- the CLI's last line: every other failure is not assessable
        message = " ".join(str(e).split())
        sys.stderr.write(f"riftseal-verify: not assessable, an internal error ({type(e).__name__}: {message})\n")
        return EXIT_UNJUDGEABLE


def _main(argv=None):
    args = _parser().parse_args(argv)
    # recovery-pin-1b (U-203): a bundle verdict names its pin explicitly, one per run; the absence of both stops, it does not allow
    bundle_mode = bool(args.bundle_file or args.bundle)
    if args.trust_bundle_pin and not bundle_mode:
        return _usage(PIN_USAGE_NOT_BUNDLE)
    if bundle_mode and args.pin is not None and args.trust_bundle_pin:
        return _usage(PIN_USAGE_BOTH)
    if bundle_mode and args.pin is None and not args.trust_bundle_pin:
        return _usage(PIN_USAGE_NONE)
    source = None
    try:
        if bundle_mode:
            bundle, source = load_with_pin(None if args.bundle_file else args.bundle, args.bundle_file, args.pin, args.trust_bundle_pin)
        else:
            bundle = load_bundle_paths({
                "receipt": args.receipt, "permit": args.permit, "mandate": args.mandate, "policy": args.policy,
                "key_register": args.key_register, "revocation_snapshot": args.revocation_snapshot,
                "countersignature": args.countersignature, "anchor": args.anchor, "log_consistency": args.log_consistency,
                "pin": args.pin, "key_status_snapshots": args.key_status_snapshot or [],
                "server_statements": args.server_statement or [], "mandate_history": args.mandate_history or [],
            })
        # t6d-sidecar-verify (MIP-VER-34): the evidence sidecar beside the bundle, not a bundle element
        if args.sidecar is not None:
            with open(args.sidecar, "rb") as f:
                bundle["sidecar"] = f.read()
    except (OSError, ValueError) as e:
        sys.stderr.write(f"riftseal-verify: cannot read the input: {e}\n")
        return EXIT_UNJUDGEABLE
    if args.as_of is not None:
        a = _as_of(args.as_of)
        if a is None:
            sys.stderr.write("riftseal-verify: the form of --as-of is <unix>:<nts|anchored|self_asserted>\n")
            return EXIT_UNJUDGEABLE
        bundle["as_of"] = a
    if source is not None:
        sys.stderr.write(f"riftseal-verify: {pin_line(source)}\n")
    r = judge_with_pin(bundle, source)
    if r["exit_code"] == EXIT_NO_AS_OF:
        sys.stderr.write("riftseal-verify: as_of is missing (exit 3)\n")
        return EXIT_NO_AS_OF
    if args.out:
        failed = _write_out(args.out, r["json"])
        if failed is not None:
            return failed
    else:
        sys.stdout.write(r["json"])
        sys.stdout.flush()
    return r["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
