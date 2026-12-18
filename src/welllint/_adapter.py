"""Shared bootstrap embedded by the Node and Rust launchers."""

import sys


def launch():
    try:
        from importlib.metadata import version

        expected = sys.argv.pop(1)
        if sys.version_info < (3, 11) or version("welllint") != expected:
            raise ImportError
        from welllint import VERSION
        from welllint.__main__ import main

        if VERSION != expected:
            raise ImportError
    except (ImportError, IndexError):
        print(
            "Set WELLLINT_PYTHON to Python 3.11+ with the matching Welllint "
            "package and its dependencies.",
            file=sys.stderr,
        )
        return 2
    sys.argv[0] = "welllint"
    return main()


if __name__ == "__main__":
    raise SystemExit(launch())
