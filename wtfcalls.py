#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wtfcalls.py – Main executable: argument parsing, export modes, TUI launch
"""
import argparse
import logging
import os
import sys

REQUIRED_MODULES = ('psutil', 'rich', 'textual')


def _missing_modules():
    import importlib.util
    return [m for m in REQUIRED_MODULES if importlib.util.find_spec(m) is None]


def _reexec_in_local_venv() -> None:
    """
    If required packages are missing from the running interpreter but a
    virtual environment exists next to this script (.venv or venv), restart
    with that environment's Python. Makes ./wtfcalls.py and sudo ./wtfcalls.py
    work without activating the venv first.
    """
    if not _missing_modules() or os.environ.get('WTFCALLS_REEXEC'):
        return
    script = os.path.realpath(__file__)
    here = os.path.dirname(script)
    for name in ('.venv', 'venv'):
        venv = os.path.join(here, name)
        python = os.path.join(venv, 'bin', 'python')
        if os.path.realpath(sys.prefix) == os.path.realpath(venv):
            return  # already running inside it
        if os.path.isfile(python) and os.access(python, os.X_OK):
            env = dict(os.environ, WTFCALLS_REEXEC='1')
            try:
                os.execve(python, [python, script] + sys.argv[1:], env)
            except OSError:
                continue


def _exit_missing_dependencies() -> None:
    missing = _missing_modules()
    if not missing:
        return
    here = os.path.dirname(os.path.realpath(__file__))
    print(f"ERROR: missing Python packages: {', '.join(missing)}", file=sys.stderr)
    print("Set up the virtual environment once; wtfcalls.py then uses it automatically:", file=sys.stderr)
    print(f"  python3 -m venv {os.path.join(here, '.venv')}", file=sys.stderr)
    print(f"  {os.path.join(here, '.venv', 'bin', 'pip')} install -r {os.path.join(here, 'requirements.txt')}", file=sys.stderr)
    sys.exit(1)


if __name__ == '__main__':
    _reexec_in_local_venv()
    _exit_missing_dependencies()

from filters import ConnectionFilter, FilterError
from security import SecurityConfigError, SecurityMonitor
from tracker import ConnectionTracker
from utils import ExportError, alert_format_for, export_alerts, export_connections

LOG_FILE = "wtfcalls.log"


def setup_logging(debug: bool = False) -> None:
    """Log to a file only: the terminal belongs to the TUI"""
    handlers = []
    try:
        # delay=True: the file is only created when something is actually logged
        handlers.append(logging.FileHandler(LOG_FILE, delay=True))
    except OSError:
        handlers.append(logging.NullHandler())
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.WARNING,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=handlers,
    )
    logging.getLogger("wtfcalls").setLevel(logging.DEBUG if debug else logging.INFO)


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: '{value}'") from None
    if not 0.1 <= number <= 3600:
        raise argparse.ArgumentTypeError("must be between 0.1 and 3600 seconds")
    return number


def _non_negative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: '{value}'") from None
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='wtfcalls: Interactive Network Connection Monitor',
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )

    # Basic options
    family = parser.add_mutually_exclusive_group()
    family.add_argument('-4', '--ipv4', action='store_true', help='Show only IPv4 connections')
    family.add_argument('-6', '--ipv6', action='store_true', help='Show only IPv6 connections')
    parser.add_argument('-d', '--delay-closed', type=_non_negative_int, default=10, metavar='SEC', help='Seconds to keep closed connections displayed')
    parser.add_argument('-n', '--delay-new', type=_non_negative_int, default=10, metavar='SEC', help='Seconds to highlight new connections')
    parser.add_argument('-i', '--show-ip', action='store_true', help='Disable DNS resolution (show raw IPs only)')
    parser.add_argument('-p', '--poll-interval', type=_positive_float, default=1.0, metavar='SEC', help='Seconds between connection polls')

    # Enhanced options
    parser.add_argument('-c', '--config', type=str, help='Path to security configuration file (JSON or YAML)')
    parser.add_argument('-e', '--export-format', choices=['csv', 'json', 'yaml'], help='Export format for connection data (requires -o)')
    parser.add_argument('-o', '--export-file', type=str, help='Export the current connections to this file and exit (requires -e)')
    parser.add_argument('-a', '--export-alerts', type=str, help='Export the current security alerts to this file (.json or .yaml) and exit')
    parser.add_argument('-q', '--quiet', action='store_true', help='Do not print status messages in export mode')

    # Filter options
    parser.add_argument('-fp', '--filter-process', type=str, help='Filter connections by process IDs (comma-separated, supports ranges, e.g. "1-500,3330")')
    parser.add_argument('-fn', '--filter-name', type=str, help='Filter connections by program names (comma-separated)')
    parser.add_argument('-ft', '--filter-port', type=str, help='Filter connections by remote ports (comma-separated, supports ranges, e.g. "80,443,8000-8999")')
    parser.add_argument('-fi', '--filter-ip', type=str, help='Filter connections by remote IP addresses (comma-separated, supports CIDR notation, e.g. "192.168.1.0/24,10.0.0.1")')
    parser.add_argument('-fa', '--filter-alert', type=str, nargs='+', help='Filter connections by alert type (normal, trusted, suspicious, malicious)')
    parser.add_argument('-fc', '--filter-connection', type=str, choices=['in', 'out'], help='Filter connections by direction (in=inbound, out=outbound)')

    # Debug option
    parser.add_argument('--debug', action='store_true', help='Show debug window and write debug messages to ' + LOG_FILE)

    return parser


def parse_arguments(argv=None):
    """Parse and validate command-line arguments"""
    parser = build_parser()
    args = parser.parse_args(argv)

    if bool(args.export_format) != bool(args.export_file):
        parser.error("-e/--export-format and -o/--export-file must be used together")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")

    try:
        args.conn_filter = ConnectionFilter.from_config(vars(args))
    except FilterError as exc:
        parser.error(str(exc))

    return args


def run_export(args, config: dict) -> int:
    """Single-shot mode: collect once, write the requested files, exit"""
    tracker = ConnectionTracker(config, security_monitor=SecurityMonitor(args.config, quiet=True))
    tracker.poll()
    view = tracker.view(conn_filter=args.conn_filter)
    connections = {row.key: row.conn for row in view.rows}

    if args.export_file:
        count = export_connections(connections, args.export_file, args.export_format)
        if not args.quiet:
            print(f"Exported {count} connections to {args.export_file} in {args.export_format} format")

    if args.export_alerts:
        # Only alerts for connections that passed the command-line filters
        alerts = [a for a in tracker.security_monitor.alert_history
                  if tuple(a['details'].get('connection_key') or ()) in connections]
        count = export_alerts(alerts, args.export_alerts, alert_format_for(args.export_alerts))
        if not args.quiet:
            print(f"Exported {count} security alerts to {args.export_alerts}")

    return 0


def main(argv=None) -> int:
    """Entry point for the application"""
    args = parse_arguments(argv)
    config = vars(args)
    setup_logging(args.debug)

    try:
        if args.export_file or args.export_alerts:
            return run_export(args, config)

        from wtfcalls_tui import WTFCallsApp

        # Created before the screen is taken over, so an unusable security
        # config is reported as a normal error message
        tracker = ConnectionTracker(config)
        app = WTFCallsApp(config, tracker=tracker, conn_filter=args.conn_filter)
        app.run()
        return app.return_code or 0

    except (SecurityConfigError, ExportError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        logging.getLogger("wtfcalls").exception("Critical error")
        print(f"Critical error: {type(exc).__name__}: {exc} (details in {LOG_FILE})", file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
