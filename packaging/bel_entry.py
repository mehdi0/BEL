"""Entry point of the standalone binaries built with PyInstaller."""
import multiprocessing
import os
import sys

if hasattr(sys, "_MEIPASS"):
    # python-docx opens its templates as docx/parts/../templates/x.xml. In a one-file binary the modules live inside the
    # archive, so docx/parts does not exist on disk and that path fails on macOS and Linux: create the empty folder.
    os.makedirs(os.path.join(sys._MEIPASS, "docx", "parts"), exist_ok=True)

from bel.cli import main  # noqa: E402

if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
