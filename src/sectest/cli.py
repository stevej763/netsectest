"""sectest command line.

  sectest scan lan|external|subdomains|all [-c config.yaml]
  sectest scope check <target>
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .config import load_config
from .findings import Severity
from .report import print_summary, write_json
from .scope import OutOfScopeError
from .scanners import external, lan, subdomains

SCANNERS = {"lan": lan.run, "external": external.run, "subdomains": subdomains.run}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sectest", description="Home-lab security tester")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("-c", "--config", default="config.yaml")
    sp = ap.add_subparsers(dest="cmd", required=True)

    s = sp.add_parser("scan", help="run one or more scanners")
    s.add_argument("which", choices=[*SCANNERS, "all"])
    s.add_argument("--min-severity", default="low", choices=[x.name.lower() for x in Severity])
    s.add_argument("--no-colour", action="store_true")
    s.add_argument("--fail-on", choices=[x.name.lower() for x in Severity],
                   help="exit 2 if any finding is at or above this severity")

    sc = sp.add_parser("scope", help="check whether a target is in scope")
    sc.add_argument("action", choices=["check"])
    sc.add_argument("target")

    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (FileNotFoundError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    scope = cfg["_scope"]

    if args.cmd == "scope":
        ok = scope.allowed(args.target)
        print(f"{args.target}: {'IN scope' if ok else 'OUT of scope'}")
        return 0 if ok else 1

    names = list(SCANNERS) if args.which == "all" else [args.which]
    results = []
    for n in names:
        print(f"running {n} scan...", file=sys.stderr)
        try:
            results.append(SCANNERS[n](cfg, scope))
        except OutOfScopeError as e:
            print(f"refused: {e}", file=sys.stderr)
            return 3
        except Exception as e:  # keep going with the other scanners
            print(f"{n} scan failed: {e}", file=sys.stderr)
            if args.which != "all":
                return 1
    if not results:
        return 1
    path = write_json(results, (cfg.get("report") or {}).get("dir", "reports"))
    print_summary(results, Severity[args.min_severity.upper()], colour=not args.no_colour and sys.stdout.isatty())
    print(f"\nfull report: {path}")
    if args.fail_on:
        limit = Severity[args.fail_on.upper()]
        if any(f.severity >= limit for r in results for f in r.findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
