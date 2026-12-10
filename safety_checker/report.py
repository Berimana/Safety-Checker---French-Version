"""Modèle des résultats d'analyse et verdicts en langage simple affichés à l'utilisateur."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Level(enum.IntEnum):
    """Gravité d'une découverte.

    Les découvertes INFO sont rangées dans les détails techniques et ne changent
    jamais la couleur.
    """

    INFO = 0
    NOTICE = 1   # jaune  - pas dangereux, simplement bon à savoir
    WARNING = 2  # orange - peut être risqué
    DANGER = 3   # rouge  - virus, programme caché, arnaque ou attaque


class Verdict(enum.Enum):
    SAFE = "green"
    NOTICE = "yellow"
    WARNING = "orange"
    DANGER = "red"


@dataclass(frozen=True)
class VerdictText:
    label: str      # mot court : le résultat ne repose jamais sur la couleur seule
    headline: str
    summary: str
    advice: str


VERDICT_TEXT: dict[Verdict, VerdictText] = {
    Verdict.DANGER: VerdictText(
        label="DANGER",
        headline="Dangereux : n'ouvrez pas ce fichier",
        summary="Safety Checker a trouvé des signes que ce fichier est nuisible : "
                "un virus, un programme caché, une attaque ou une arnaque.",
        advice="N'ouvrez pas ce fichier. Supprimez-le. S'il est arrivé par e-mail ou "
               "par message, ne répondez pas et ne cliquez sur aucun lien. Si vous "
               "l'attendiez, appelez l'expéditeur à un numéro que vous connaissez déjà "
               "pour vérifier.",
    ),
    Verdict.WARNING: VerdictText(
        label="PRUDENCE",
        headline="Soyez prudent : ce fichier peut être risqué",
        summary="Ce fichier a des caractéristiques souvent utilisées dans les attaques "
                "ou les arnaques, même s'il peut aussi être sans danger.",
        advice="Ne l'ouvrez que si vous l'attendiez de la part d'une personne de "
               "confiance. En cas de doute, demandez conseil à un proche ou à une "
               "personne de confiance avant de l'ouvrir.",
    ),
    Verdict.NOTICE: VerdictText(
        label="À NOTER",
        headline="Probablement sans risque : lisez les remarques",
        summary="Rien de dangereux n'a été trouvé, mais il y a quelques points à "
                "connaître sur ce fichier.",
        advice="Vous pouvez ouvrir ce fichier. Lisez les remarques ci-dessous : elles "
               "sont là pour vous informer.",
    ),
    Verdict.SAFE: VerdictText(
        label="SANS DANGER",
        headline="Vous pouvez l'ouvrir",
        summary="Safety Checker n'a trouvé ni virus, ni programme caché, ni signe "
                "d'arnaque dans ce fichier.",
        advice="Vous pouvez ouvrir ce fichier. Comme toujours, restez prudent avec les "
               "fichiers que vous n'attendiez pas.",
    ),
}

LEVEL_WORD = {
    Level.DANGER: "Danger",
    Level.WARNING: "Prudence",
    Level.NOTICE: "À noter",
    Level.INFO: "Info",
}


@dataclass
class Finding:
    level: Level
    title: str
    explanation: str
    source: str          # quel contrôle / outil l'a trouvé
    technical: str = ""  # détails pour un proche ou un technicien
    location: str = ""   # fichier dans une archive / pièce jointe, ex. « facture.zip > note.js »


@dataclass
class FileReport:
    path: str
    name: str
    size: int = 0
    kind: str = "Fichier inconnu"
    sha256: str = ""
    findings: list[Finding] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)  # outils qui ont examiné le fichier
    error: str = ""

    def add(self, level: Level, title: str, explanation: str, source: str,
            technical: str = "", location: str = "") -> None:
        # ne pas afficher deux fois le même message (plusieurs outils peuvent être d'accord)
        for f in self.findings:
            if f.title == title and f.level == level and f.location == location:
                if technical and technical not in f.technical:
                    f.technical = (f.technical + "\n" + technical).strip()
                return
        self.findings.append(Finding(level, title, explanation, source, technical, location))

    @property
    def verdict(self) -> Verdict:
        top = max((f.level for f in self.findings), default=Level.INFO)
        return {
            Level.DANGER: Verdict.DANGER,
            Level.WARNING: Verdict.WARNING,
            Level.NOTICE: Verdict.NOTICE,
        }.get(top, Verdict.SAFE)

    @property
    def text(self) -> VerdictText:
        return VERDICT_TEXT[self.verdict]

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: -int(f.level))


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("octets", "Ko", "Mo", "Go"):
        if size < 1024 or unit == "Go":
            if unit == "octets":
                return f"{int(size)} octet" + ("s" if int(size) > 1 else "")
            return f"{size:.1f} {unit}".replace(".", ",")
        size /= 1024
    return f"{n} octets"


def report_as_text(r: FileReport) -> str:
    """Version texte, utilisée par « Copier le rapport » et par le terminal."""
    t = r.text
    lines = [
        f"[{t.label}] {t.headline}",
        f"Fichier : {r.name}  ({r.kind}, {human_size(r.size)})",
        "",
        t.summary,
        "",
        f"Que dois-je faire ?  {t.advice}",
    ]
    if r.findings:
        lines.append("")
        lines.append("Détails :")
        for f in r.sorted_findings():
            lines.append(f"  - [{LEVEL_WORD[f.level]}] {f.title}")
            if f.location:
                lines.append(f"      Trouvé dans : {f.location}")
            lines.append(f"      {f.explanation}")
    if r.error:
        lines += ["", f"Problème pendant l'analyse : {r.error}"]
    lines += ["", f"Vérifié par : {', '.join(r.checks) or '-'}", f"SHA-256 : {r.sha256 or '-'}"]
    return "\n".join(lines)
