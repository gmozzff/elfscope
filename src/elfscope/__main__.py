"""Allow running elfscope via `python -m elfscope`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
