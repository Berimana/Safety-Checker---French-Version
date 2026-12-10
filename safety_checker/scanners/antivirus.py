"""Vrais moteurs antivirus, s'ils sont disponibles :
- ClamAV (gratuit, tous systèmes) - utilise clamd s'il tourne, sinon clamscan
- Microsoft Defender (intégré à Windows) - analyse d'un fichier à la demande
"""

from __future__ import annotations

import re
import subprocess
import sys

from ..report import Level
from .tools import find_tool, hidden_window_flags


def clamav_status() -> str:
    """'ok', 'no-database' ou 'missing' - affiché sur l'écran d'accueil."""
    exe = find_tool("clamscan")
    if not exe:
        return "missing"
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, timeout=30,
                             **hidden_window_flags())
        text = out.stdout.decode("utf-8", "replace")
        return "ok" if "/" in text and text.count("/") >= 2 else "no-database"
    except Exception:
        return "missing"


def _report_virus(ctx, engine: str, name: str) -> None:
    ctx.add(Level.DANGER, f"Virus trouvé par {engine}",
            f"L'antivirus {engine} a reconnu ce fichier comme un logiciel malveillant "
            f"(« {name} »). Ne l'ouvrez pas, supprimez-le.", engine, f"Signature : {name}")


def scan_clamav(ctx):
    for tool, args in (("clamdscan", ["--no-summary", "--fdpass", "--stdout"]),
                       ("clamscan", ["--no-summary", "--stdout"])):
        exe = find_tool(tool)
        if not exe:
            continue
        try:
            res = subprocess.run([exe, *args, ctx.path], capture_output=True, timeout=600,
                                 **hidden_window_flags())
        except Exception:
            continue
        out = res.stdout.decode("utf-8", "replace")
        if res.returncode == 1:
            for line in out.splitlines():
                m = re.search(r":\s*(.+?)\s+FOUND$", line)
                if m:
                    _report_virus(ctx, "ClamAV", m.group(1))
                    return True
            _report_virus(ctx, "ClamAV", "inconnu")
            return True
        if res.returncode == 0:
            return True
        # 2 = erreur (clamd arrêté, base absente...) : essayer l'outil suivant
    return False


def scan_defender(ctx):
    if not sys.platform.startswith("win"):
        return False
    exe = find_tool("MpCmdRun")
    if not exe:
        return False
    try:
        res = subprocess.run([exe, "-Scan", "-ScanType", "3", "-File", ctx.path,
                              "-DisableRemediation"], capture_output=True, timeout=600,
                             **hidden_window_flags())
    except Exception:
        return False
    out = res.stdout.decode("utf-8", "replace")
    if res.returncode == 2:
        m = re.search(r"Threat\s*:\s*(.+)", out)
        _report_virus(ctx, "Windows Defender", m.group(1).strip() if m else "menace détectée")
        return True
    return res.returncode == 0
