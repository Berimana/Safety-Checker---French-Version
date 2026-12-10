"""Recherche de signatures YARA avec les règles du dossier `rules/`.

Chaque règle porte ses textes en langage simple (gravité, titre, explication) :
on peut ajouter des règles sans toucher au code Python.
"""

from __future__ import annotations

import glob
import os
import sys

from ..report import Level

SRC = "Signatures de logiciels malveillants (YARA)"
MAX_YARA_BYTES = 64 * 1024 * 1024
_rules = None
_load_error = ""

LEVELS = {"danger": Level.DANGER, "warning": Level.WARNING, "notice": Level.NOTICE,
          "info": Level.INFO}


def rules_dir() -> str:
    base = getattr(sys, "_MEIPASS", None)  # dans l'application empaquetée
    if base:
        return os.path.join(base, "rules")
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "rules")


def _load():
    global _rules, _load_error
    if _rules is not None or _load_error:
        return _rules
    try:
        import yara
        files = sorted(glob.glob(os.path.join(rules_dir(), "*.yar")))
        if not files:
            _load_error = "aucun fichier de règles trouvé"
            return None
        _rules = yara.compile(filepaths={os.path.basename(f): f for f in files})
    except Exception as e:  # yara-python absent ou faute de frappe dans une règle
        _load_error = str(e)
    return _rules


def scan(ctx):
    rules = _load()
    if rules is None:
        return False
    try:
        matches = rules.match(data=ctx.data[:MAX_YARA_BYTES], timeout=60)
    except Exception as e:
        ctx.add(Level.INFO, "La recherche de signatures n'a pas pu se terminer",
                "La recherche de signatures YARA s'est arrêtée avant la fin.", SRC, str(e))
        return
    for m in matches:
        meta = m.meta
        level = LEVELS.get(str(meta.get("severity", "warning")).lower(), Level.WARNING)
        title = meta.get("title", m.rule.replace("_", " "))
        explanation = meta.get("explanation", "Une signature connue de fichier malveillant a été trouvée.")
        hits = []
        for s in m.strings[:5]:
            for inst in s.instances[:1]:
                sample = inst.matched_data[:60].decode("latin-1", "replace")
                hits.append(f"{s.identifier}@{inst.offset}: {sample!r}")
        ctx.add(level, title, explanation, SRC, f"Règle : {m.rule}\n" + "\n".join(hits))
