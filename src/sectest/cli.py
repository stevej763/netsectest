"""sectest command line.

  sectest scan lan|external|subdomains|traffic|all [-c config.yaml]   (all = the three active scans)
  sectest scope check <target>
  sectest serve [--host 127.0.0.1] [--port 8787]
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .config import load_config, report_dir
from .findings import Severity
from .monitor import Monitor
from .report import print_summary, write_json
from .scope import OutOfScopeError
from .scanners import external, lan, subdomains, traffic
from .store import Store

SCANNERS = {"lan": lan.run, "external": external.run, "subdomains": subdomains.run, "traffic": traffic.run}
ACTIVE = ["lan", "external", "subdomains"]  # "all": the traffic capture takes minutes and is asked for by name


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

    sv = sp.add_parser("serve", help="run the web dashboard")
    sv.add_argument("--host", default="127.0.0.1", help="anything but localhost needs SECTEST_PASSWORD set")
    sv.add_argument("--port", type=int, default=8787)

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

    if args.cmd == "serve":
        from .web import serve
        return serve(args.config, args.host, args.port)

    names = ACTIVE if args.which == "all" else [args.which]
    results, checks = [], []
    out_dir = report_dir(cfg)
    store = Store(out_dir / "sectest.db")  # shared with the dashboard
    run_id = store.start_run("cli", names, [])
    for n in names:
        print(f"running {n} scan...", file=sys.stderr)
        try:
            if n == "traffic":  # minutes of silence otherwise
                monitor = Monitor(on_log=lambda text: print("  " + "".join(c if c.isprintable() else "?" for c in text),
                                                            file=sys.stderr))
                results.append(SCANNERS[n](cfg, scope, monitor=monitor))
            else:
                results.append(SCANNERS[n](cfg, scope))
            checks.append({"name": n, "status": "done", "error": "; ".join(results[-1].errors)})
        except OutOfScopeError as e:
            print(f"refused: {e}", file=sys.stderr)
            checks.append({"name": n, "status": "failed", "error": str(e)})
            store.finish_run(run_id, "done" if results else "failed", checks, results)
            return 3
        except Exception as e:  # keep going with the other scanners
            print(f"{n} scan failed: {e}", file=sys.stderr)
            checks.append({"name": n, "status": "failed", "error": str(e)})
    store.finish_run(run_id, "done" if results else "failed", checks, results)
    if not results:
        return 1
    path = write_json(results, out_dir)
    print_summary(results, Severity[args.min_severity.upper()], colour=not args.no_colour and sys.stdout.isatty())
    print(f"\nfull report: {path}")
    if args.fail_on:
        limit = Severity[args.fail_on.upper()]
        if any(f.severity >= limit for r in results for f in r.findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
