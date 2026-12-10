"""Vrais moteurs antivirus, s'ils sont disponibles :
- ClamAV (gratuit, tous systèmes, installé par l'installateur de Safety Checker).
  Charger sa liste de virus prend 10 à 30 secondes : on lance donc ClamAV UNE seule
  fois pour tous les fichiers d'une vérification (clamd est utilisé s'il tourne).
- Microsoft Defender (intégré à Windows) - analyse d'un fichier à la demande.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time

from ..report import Level
from .tools import find_tool, hidden_window_flags

DATABASE_MAX_AGE_DAYS = 7


def clamav_status() -> tuple[str, str]:
    """(état, date de la liste de virus) pour l'écran d'accueil.

    états : 'ok', 'old-database', 'no-database', 'missing'
    """
    exe = find_tool("clamscan")
    if not exe:
        return "missing", ""
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, timeout=60,
                             **hidden_window_flags()).stdout.decode("utf-8", "replace").strip()
    except Exception:
        return "missing", ""
    # « ClamAV 1.5.4/27850/Mon Dec  8 08:24:01 2026 » : la 3e partie est la date de la liste
    parts = out.split("/")
    if len(parts) < 3:
        return "no-database", ""
    try:
        stamp = time.strptime(" ".join(parts[2].split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return "ok", ""
    date = time.strftime("%d/%m/%Y", stamp)
    age_days = (time.time() - time.mktime(stamp)) / 86400
    return ("old-database" if age_days > DATABASE_MAX_AGE_DAYS else "ok"), date


def _report_virus(ctx, engine: str, name: str) -> None:
    ctx.add(Level.DANGER, f"Virus trouvé par {engine}",
            f"L'antivirus {engine} a reconnu ce fichier comme un logiciel malveillant "
            f"(« {name} »). Ne l'ouvrez pas, supprimez-le.", engine, f"Signature : {name}")


def _parse_clamav_output(out: str) -> dict[str, str]:
    found = {}
    for line in out.splitlines():
        m = re.match(r"(.*):\s+(\S.*?)\s+FOUND$", line.strip())
        if m:
            found[os.path.normcase(os.path.abspath(m.group(1)))] = m.group(2)
    return found


def clamav_batch(paths: list[str]) -> dict | None:
    """Analyse tous les fichiers en une fois.

    Renvoie {"scanned": set(chemins), "found": {chemin: signature}} ou None si ClamAV
    n'est pas utilisable (absent, liste de virus manquante...).
    """
    files = [p for p in paths if os.path.isfile(p)]
    if not files:
        return None
    tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
    try:
        tmp.write("\n".join(files))
        tmp.close()
        for tool, args in (("clamdscan", ["--no-summary", "--fdpass", "--stdout"]),
                           ("clamscan", ["--no-summary", "--stdout"])):
            exe = find_tool(tool)
            if not exe:
                continue
            try:
                res = subprocess.run([exe, *args, f"--file-list={tmp.name}"], capture_output=True,
                                     timeout=1800, **hidden_window_flags())
            except Exception:
                continue
            if res.returncode in (0, 1):
                return {"scanned": {os.path.normcase(os.path.abspath(f)) for f in files},
                        "found": _parse_clamav_output(res.stdout.decode("utf-8", "replace"))}
            # 2 = erreur (clamd arrêté, liste de virus absente...) : essayer l'outil suivant
        return None
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


def scan_clamav(ctx):
    cache = getattr(ctx.engine, "clamav_results", None)
    key = os.path.normcase(os.path.abspath(ctx.path))
    if cache is not None and key in cache["scanned"]:
        if key in cache["found"]:
            _report_virus(ctx, "ClamAV", cache["found"][key])
        return True
    if cache is not None or getattr(ctx.engine, "clamav_unavailable", False):
        return False  # la vérification groupée a échoué : inutile de réessayer fichier par fichier
    result = clamav_batch([ctx.path])
    if result is None:
        return False
    if key in result["found"]:
        _report_virus(ctx, "ClamAV", result["found"][key])
    return True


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
        _report_virus(ctx, "Microsoft Defender", m.group(1).strip() if m else "menace détectée")
        return True
    return res.returncode == 0
