"""Archives (ZIP, TAR, GZIP, 7-Zip, RAR) : chaque fichier à l'intérieur est vérifié aussi."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import subprocess
import tarfile
import zipfile

from ..report import Level
from .common import ATTACK_EXT, PROGRAM_EXT
from .tools import find_tool, hidden_window_flags

SRC = "Contrôle des archives"
MAX_MEMBERS = 300
MAX_MEMBER_BYTES = 48 * 1024 * 1024
MAX_TOTAL_BYTES = 300 * 1024 * 1024
INSIDE = "Dans l'archive"


def _ext(name: str) -> str:
    base = os.path.basename(name).lower().rstrip(". ")
    return base.rsplit(".", 1)[-1] if "." in base else ""


def _flag_locked_programs(ctx, names: list[str]) -> None:
    risky = [n for n in names if _ext(n) in ATTACK_EXT or _ext(n) in PROGRAM_EXT]
    if risky:
        ctx.add(Level.DANGER, "Une archive verrouillée par mot de passe qui contient un programme",
                "Cette archive contient un programme ou un script, et son contenu ne peut pas "
                "être vérifié. Envoyer un programme dans une archive verrouillée est une "
                "méthode classique pour faire passer des virus à travers les filtres des "
                "messageries.", SRC, "À l'intérieur : " + ", ".join(risky[:15]))


def _locked_warning(ctx) -> None:
    ctx.add(Level.WARNING, "L'archive est verrouillée par un mot de passe",
            "Son contenu ne peut pas être vérifié. Les escrocs verrouillent les archives pour "
            "que les antivirus ne puissent pas voir à l'intérieur. Soyez très prudent si le "
            "mot de passe était écrit dans le même e-mail ou message.", SRC)


def scan(ctx) -> None:
    fam = ctx.family
    if fam == "zip":
        _zip(ctx)
    elif fam == "tar":
        _tar(ctx, tarfile.open(fileobj=io.BytesIO(ctx.data), mode="r:"))
    elif fam in ("gzip", "bzip2", "xz"):
        _compressed(ctx)
    elif fam in ("7z", "rar"):
        _seven_zip(ctx)


def _zip(ctx) -> None:
    try:
        z = zipfile.ZipFile(io.BytesIO(ctx.data))
    except zipfile.BadZipFile as e:
        ctx.add(Level.NOTICE, "L'archive est abîmée",
                "Cette archive n'a pas pu être ouverte : son contenu n'a pas été vérifié.",
                SRC, str(e))
        return
    with z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        total = sum(i.file_size for i in infos)
        packed = sum(i.compress_size for i in infos) or 1
        if total > 4 * 1024 ** 3 or (total > 200 * 1024 ** 2 and total / packed > 200):
            ctx.add(Level.DANGER, "Cette archive est une « bombe ZIP »",
                    "Cette petite archive se décompresserait en une taille énorme pour remplir "
                    "et bloquer votre ordinateur.", SRC,
                    f"{total} octets décompressés à partir de {packed}")
            return
        encrypted = [i.filename for i in infos if i.flag_bits & 0x1]
        if encrypted:
            _locked_warning(ctx)
            _flag_locked_programs(ctx, encrypted)
        if len(infos) > MAX_MEMBERS:
            ctx.add(Level.INFO, "Seule une partie de l'archive a été vérifiée",
                    f"L'archive contient {len(infos)} fichiers ; les {MAX_MEMBERS} premiers "
                    "ont été vérifiés.", SRC)
        read = 0
        for info in infos[:MAX_MEMBERS]:
            if info.flag_bits & 0x1 or info.file_size > MAX_MEMBER_BYTES:
                continue
            if read + info.file_size > MAX_TOTAL_BYTES:
                break
            try:
                data = z.read(info)
            except Exception:
                continue
            read += len(data)
            ctx.engine.scan_embedded(ctx, info.filename, data, INSIDE)


def _tar(ctx, tf: tarfile.TarFile) -> None:
    read = 0
    with tf:
        for i, member in enumerate(tf):
            if i >= MAX_MEMBERS:
                break
            if member.issym() or member.islnk():
                continue
            if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                continue
            if read + member.size > MAX_TOTAL_BYTES:
                break
            fh = tf.extractfile(member)
            if fh is None:
                continue
            data = fh.read()
            read += len(data)
            ctx.engine.scan_embedded(ctx, member.name, data, INSIDE)


def _compressed(ctx) -> None:
    opener = {"gzip": gzip.GzipFile, "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[ctx.family]
    try:
        with opener(fileobj=io.BytesIO(ctx.data)) as fh:
            inner = fh.read(MAX_MEMBER_BYTES + 1)
    except Exception as e:
        ctx.add(Level.NOTICE, "Le fichier compressé est abîmé",
                "Il n'a pas pu être décompressé : son contenu n'a pas été vérifié.", SRC, str(e))
        return
    if len(inner) > 262 and inner[257:262] == b"ustar":
        _tar(ctx, tarfile.open(fileobj=io.BytesIO(inner), mode="r:"))
        return
    inner_name = ctx.name.rsplit(".", 1)[0] if "." in ctx.name else ctx.name + ".decompresse"
    ctx.engine.scan_embedded(ctx, inner_name, inner[:MAX_MEMBER_BYTES], "Dans le fichier compressé")


def _seven_zip(ctx) -> None:
    exe = find_tool("7z") or find_tool("7zz") or find_tool("7za")
    kind = ctx.ftype.description[:1].lower() + ctx.ftype.description[1:]
    if not exe:
        ctx.add(Level.NOTICE, "L'intérieur de cette archive n'a pas pu être vérifié",
                f"Pour regarder à l'intérieur d'une {kind}, Safety Checker a besoin du "
                "programme gratuit 7-Zip. Installez 7-Zip pour une vérification complète.", SRC)
        return
    try:
        out = subprocess.run([exe, "l", "-slt", "-p-", ctx.path], capture_output=True,
                             timeout=120, **hidden_window_flags()).stdout.decode("utf-8", "replace")
    except Exception as e:
        ctx.add(Level.NOTICE, "L'intérieur de cette archive n'a pas pu être vérifié", str(e), SRC)
        return
    names = [line[7:].strip() for line in out.splitlines() if line.startswith("Path = ")][1:]
    encrypted = "Encrypted = +" in out
    if encrypted:
        _locked_warning(ctx)
        _flag_locked_programs(ctx, names)
    else:
        risky = [n for n in names if _ext(n) in ATTACK_EXT]
        programs = [n for n in names if _ext(n) in PROGRAM_EXT]
        if risky:
            ctx.add(Level.DANGER, "L'archive contient un script dangereux",
                    "Cette archive contient des scripts qui lancent des commandes dès qu'on "
                    "les ouvre.", SRC, ", ".join(risky[:15]))
        elif programs:
            ctx.add(Level.WARNING, "L'archive contient des programmes",
                    "N'en lancez les programmes que si vous l'avez volontairement téléchargée "
                    "depuis une source de confiance.", SRC, ", ".join(programs[:15]))
