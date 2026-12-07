#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wtfcalls.py – Run WTFCalls straight from a checkout: ./wtfcalls.py

The program itself lives in the wtfcalls/ package (entry point
wtfcalls.cli:main, also installed as the `wtfcalls` command).
"""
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
    # The package directory next to this script takes precedence over this file
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
    from wtfcalls.cli import main
    sys.exit(main())
