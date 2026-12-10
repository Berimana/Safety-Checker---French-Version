"""Affichage texte pour le terminal (pratique aussi pour les proches et les scripts).

Code de sortie : 0 = sans danger ou remarques seulement, 1 = prudence, 2 = danger.
"""

from __future__ import annotations

import os
import sys
import textwrap

from .engine import Engine
from .report import LEVEL_WORD, Level, Verdict, human_size

COLORS = {
    Verdict.DANGER: "\033[1;97;41m",              # blanc sur rouge
    Verdict.WARNING: "\033[1;30;48;5;208m",        # noir sur orange
    Verdict.NOTICE: "\033[1;30;43m",               # noir sur jaune
    Verdict.SAFE: "\033[1;97;42m",                 # blanc sur vert
}
LEVEL_COLORS = {Level.DANGER: "\033[91m", Level.WARNING: "\033[38;5;208m",
                Level.NOTICE: "\033[93m", Level.INFO: "\033[90m"}
RESET = "\033[0m"


def _wrap(text: str, indent: str) -> str:
    return textwrap.fill(text, width=88, initial_indent=indent, subsequent_indent=indent)


def run(paths: list[str], use_color: bool | None = None, verbose: bool = False) -> int:
    if use_color is None:
        use_color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        if use_color and sys.platform.startswith("win"):
            os.system("")  # active les couleurs ANSI dans la console Windows
    c = (lambda s: s) if use_color else (lambda s: "")

    engine = Engine(progress=lambda m: print(m, file=sys.stderr) if verbose else None)
    reports = engine.scan_paths(paths)
    worst = 0
    for r in reports:
        t = r.text
        print()
        print(f"{c(COLORS[r.verdict])} {t.label} : {t.headline} {c(RESET)}")
        print(f"  {r.name}  -  {r.kind}, {human_size(r.size)}")
        print(_wrap(t.summary, "  "))
        print(_wrap("Que dois-je faire ? " + t.advice, "  "))
        for f in r.sorted_findings():
            if f.level == Level.INFO and not verbose:
                continue
            print(f"  {c(LEVEL_COLORS[f.level])}[{LEVEL_WORD[f.level]}]{c(RESET)} {f.title}")
            if f.location:
                print(_wrap("Trouvé dans : " + f.location, "      "))
            print(_wrap(f.explanation, "      "))
            if verbose and f.technical:
                print(_wrap("Technique : " + f.technical.replace("\n", " | "), "      "))
        print(f"  {c(LEVEL_COLORS[Level.INFO])}Vérifié par : {', '.join(r.checks)}{c(RESET)}")
        worst = max(worst, {Verdict.DANGER: 2, Verdict.WARNING: 1}.get(r.verdict, 0))
    if not reports:
        print("Aucun fichier à vérifier.")
    return worst
