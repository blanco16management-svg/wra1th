"""Starts WRA1TH when it was installed with pip: the commands wra1th and w1, and python -m wra1th."""
import os
import subprocess
import sys
from pathlib import Path


def run():
    here = str(Path(__file__).resolve().parent)
    if os.name == "nt" and not sys.flags.utf8_mode:  # Windows would read and write text in an old code page otherwise
        try:
            return subprocess.call([sys.executable, "-X", "utf8", os.path.join(here, "main.py"), *sys.argv[1:]])
        except KeyboardInterrupt:
            return 130
    sys.path.insert(0, here)
    from main import main
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(run())
