"""Point d'entrée.

  Safety Checker                       ouvre la fenêtre (choix des fichiers depuis celle-ci)
  Safety Checker FICHIER [...]         vérifie les fichiers et affiche la fenêtre de résultats
  Safety Checker --cli FICHIER...      vérifie les fichiers et affiche le résultat dans le terminal
  Safety Checker --install-menu        ajoute « Analyser avec Safety Checker » au menu du clic droit
  Safety Checker --uninstall-menu      le retire
"""

from __future__ import annotations

import argparse
import os
import sys

from . import APP_NAME, __version__


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    argv = [a for a in argv if not a.startswith("-psn_")]  # ajouté par le Finder de macOS

    class FrenchParser(argparse.ArgumentParser):
        def error(self, message):
            self.print_usage(sys.stderr)
            self.exit(2, f"{self.prog} : erreur : {message}\n")

    class FrenchHelp(argparse.HelpFormatter):
        def add_usage(self, usage, actions, groups, prefix=None):
            return super().add_usage(usage, actions, groups, prefix="utilisation : ")

    parser = FrenchParser(prog="safety-checker", add_help=False, formatter_class=FrenchHelp,
                                     description=f"{APP_NAME} : vérifiez les fichiers avant de les ouvrir.")
    parser._positionals.title = "arguments"
    parser._optionals.title = "options"
    parser.add_argument("-h", "--help", action="help", help="afficher cette aide et quitter")
    parser.add_argument("files", nargs="*", metavar="fichiers", help="fichiers ou dossiers à vérifier")
    parser.add_argument("--cli", action="store_true", help="afficher les résultats dans le terminal plutôt que dans une fenêtre")
    parser.add_argument("-v", "--verbose", action="store_true", help="afficher les détails techniques (avec --cli)")
    parser.add_argument("--no-color", action="store_true", help="texte sans couleurs (avec --cli)")
    parser.add_argument("--install-menu", action="store_true", help="ajouter l'entrée au menu du clic droit")
    parser.add_argument("--uninstall-menu", action="store_true", help="retirer l'entrée du menu du clic droit")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}",
                        help="afficher la version et quitter")
    args = parser.parse_args(argv)

    if args.install_menu or args.uninstall_menu:
        from .integration import install_menu, uninstall_menu
        ok, message = install_menu() if args.install_menu else uninstall_menu()
        print(message)
        return 0 if ok else 1

    files = [os.path.abspath(f) for f in args.files]
    if args.cli:
        from . import cli
        if not files:
            parser.error("indiquez au moins un fichier à vérifier")
        try:
            return cli.run(files, use_color=False if args.no_color else None, verbose=args.verbose)
        except BrokenPipeError:  # sortie redirigée vers une commande qui a cessé de lire
            sys.stderr.close()
            return 0

    from . import gui
    return gui.run(files)


if __name__ == "__main__":
    sys.exit(main())
