"""Démarre Safety Checker. Utilisé par PyInstaller et par le menu du clic droit
quand le programme tourne depuis le dossier des sources."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from safety_checker.__main__ import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
