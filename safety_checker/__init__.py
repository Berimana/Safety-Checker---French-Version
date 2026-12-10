"""Safety Checker - un analyseur de fichiers simple, pour tout le monde.

Vérifie les fichiers *avant* de les ouvrir et explique le résultat en langage
simple avec une couleur : rouge (dangereux), orange (risqué), jaune (remarques)
et vert (sans danger).
"""

__version__ = "1.1.0-fr"
APP_NAME = "Safety Checker"
MENU_LABEL = "Analyser avec Safety Checker"


def asset_path(name: str) -> str | None:
    """Chemin d'un fichier du dossier « assets » (icônes), dans l'application ou les sources."""
    import os
    import sys
    bases = []
    if getattr(sys, "_MEIPASS", None):                 # application empaquetée
        bases.append(os.path.join(sys._MEIPASS, "assets"))
    bases.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets"))
    for base in bases:
        path = os.path.abspath(os.path.join(base, name))
        if os.path.isfile(path):
            return path
    return None
