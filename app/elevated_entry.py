"""Elevated entry point for QuotaNet.

Invoked by app.launcher via absolute path so Windows UAC elevation never
depends on the working directory or complex command-line quoting.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

from app.launcher import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
