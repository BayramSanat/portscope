"""Command-line interface for portscope."""

import argparse
import os
import sys

from . import __version__, report
from .scanner import Scanner, discover
from .targets import SpecError, expand_targets, parse_ports

BANNER = r"""
  ┌─┐┌─┐┬─┐┌┬┐┌─┐┌─┐┌─┐┌─┐┌─┐
  ├─┘│ │├┬┘ │ └─┐│  │ │├─┘├┤
  ┴  └─┘┴└─ ┴ └─┘└─┘└─┘┴  └─┘  v{version}
  fast TCP port scanner & exposure checker
"""

EPILOG = """examples:
  portscope scanme.nmap.org
  portscope 192.168.1.0/24 --discover -p web
  portscope 10.0.0.5 -p 1-1024,3306,8080 -o report.html
  portscope 192.168.1.10-50 -p top100 -t 400 --timeout 0.5 -o scan.json

port presets: top100 (default), common, web, db, windows, all

Only scan systems you own or have written permission to test."""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="portscope",
        description="Fast, dependency-free TCP port scanner with banner grabbing, "
                    "TLS inspection and security findings.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("targets", nargs="*", help="IP, hostname, CIDR (10.0.0.0/24) or range (10.0.0.1-20)")
    p.add_argument("-iL", "--input-list", metavar="FILE", help="read targets from a file (one per line)")
    p.add_argument("-p", "--ports", default="top100", help="ports, ranges or presets (default: top100)")
    p.add_argument("-t", "--threads", type=int, default=200, help="concurrent connections (default: 200)")
    p.add_argument("--timeout", type=float, default=1.0, help="connect timeout in seconds (default: 1.0)")
    p.add_argument("--discover", action="store_true", help="skip hosts that do not answer a TCP ping")
    p.add_argument("--no-banner", action="store_true", help="only check port state, do not grab banners")
    p.add_argument("-o", "--output", action="append", metavar="FILE",
                   help="save results (.json, .csv or .html); can be repeated")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("-q", "--quiet", action="store_true", help="no logo or progress bar")
    p.add_argument("-V", "--version", action="version", version=f"portscope {__version__}")
    return p


def _progress(done, total, stream=sys.stderr):
    if done != total and done % 50:
        return
    width = 30
    filled = int(width * done / total)
    pct = 100 * done / total
    stream.write(f"\r  [{'#' * filled}{'-' * (width - filled)}] {pct:5.1f}%  {done}/{total}")
    if done == total:
        stream.write("\r" + " " * 70 + "\r")
    stream.flush()


def main(argv=None) -> int:
    # Windows uses cp1252 when output is piped, which can't print the table symbols
    for stream in (sys.stdout, sys.stderr):
        if (getattr(stream, "encoding", "") or "").lower().replace("-", "") != "utf8":
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError):
                pass

    args = build_parser().parse_args(argv)
    color = not args.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    if os.name == "nt" and color:
        os.system("")  # enable ANSI escape codes on Windows terminals

    specs = list(args.targets)
    if args.input_list:
        try:
            with open(args.input_list, encoding="utf-8") as fh:
                specs += [ln.split("#")[0].strip() for ln in fh if ln.split("#")[0].strip()]
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if not specs:
        build_parser().print_usage(sys.stderr)
        print("error: give at least one target", file=sys.stderr)
        return 2

    try:
        ports = parse_ports(args.ports)
        targets = expand_targets(specs)
    except SpecError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for path in args.output or []:
        if not path.lower().endswith((".json", ".csv", ".html", ".htm")):
            print(f"error: output file must end with .json, .csv or .html: {path}", file=sys.stderr)
            return 2
    if args.timeout <= 0 or args.threads < 1:
        print("error: --timeout must be > 0 and --threads >= 1", file=sys.stderr)
        return 2

    if not args.quiet:
        print(BANNER.format(version=__version__), file=sys.stderr)
        print(f"  targets: {len(targets)} host(s) | ports: {len(ports)} | threads: {args.threads}"
              f" | timeout: {args.timeout}s\n", file=sys.stderr)

    try:
        if args.discover and len(targets) > 1:
            if not args.quiet:
                print("  discovering live hosts…", file=sys.stderr)
            targets = discover(targets, timeout=args.timeout, workers=args.threads)
            if not args.quiet:
                print(f"  {len(targets)} host(s) up\n", file=sys.stderr)
            if not targets:
                print("No live hosts found.")
                return 1

        scanner = Scanner(ports, timeout=args.timeout, workers=args.threads,
                          grab_banners=not args.no_banner,
                          on_progress=None if args.quiet or not sys.stderr.isatty() else _progress)
        result = scanner.scan(targets)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(report.render_terminal(result, color=color, show_closed_hosts=len(result.hosts) == 1))
    print(report.render_summary(result, color=color))

    for path in args.output or []:
        try:
            report.write(result, path)
            print(f"Saved {path}")
        except (OSError, ValueError) as exc:
            print(f"error: could not save {path}: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
