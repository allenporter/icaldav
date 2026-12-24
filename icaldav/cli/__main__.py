"""Module execution entry point for `python -m icaldav.cli`."""

import sys

from icaldav.cli import main

if __name__ == "__main__":
    sys.exit(main())
