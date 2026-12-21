"""Entry point of the standalone binaries built with PyInstaller."""
import multiprocessing
import sys

from bel.cli import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
