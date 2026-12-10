"""Recherche des programmes externes (ClamAV, ExifTool, 7-Zip...) sur chaque système.

Les applications lancées depuis le Finder ou l'Explorateur reçoivent un PATH très
court : les dossiers d'installation habituels sont donc parcourus explicitement.
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys

EXTRA_DIRS = {
    "darwin": ["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"],
    "linux": ["/usr/bin", "/usr/local/bin", "/snap/bin"],
    "win32": [r"C:\Program Files\ClamAV", r"C:\Program Files (x86)\ClamAV",
              r"C:\Program Files\7-Zip", r"C:\Program Files\ExifTool",
              os.path.expandvars(r"%LOCALAPPDATA%\Programs\ExifTool")],
}


def find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    plat = "win32" if sys.platform.startswith("win") else ("darwin" if sys.platform == "darwin" else "linux")
    for d in EXTRA_DIRS.get(plat, []):
        for candidate in (name, name + ".exe", f"{name}(-k).exe"):
            p = os.path.join(d, candidate)
            if os.path.isfile(p):
                return p
    if plat == "win32" and name == "MpCmdRun":
        p = os.path.expandvars(r"%ProgramFiles%\Windows Defender\MpCmdRun.exe")
        if os.path.isfile(p):
            return p
        latest = sorted(glob.glob(r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe"))
        return latest[-1] if latest else None
    return None


def hidden_window_flags() -> dict:
    """Évite qu'une fenêtre noire de console apparaisse brièvement sous Windows."""
    if sys.platform.startswith("win"):
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}
