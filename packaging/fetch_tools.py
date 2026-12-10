"""Prépare les outils externes intégrés aux installateurs de Safety Checker.

À lancer AVANT PyInstaller, sur la machine de fabrication (ou dans GitHub Actions) :

    python packaging/fetch_tools.py windows      # ou : macos

Ce que fait le script, uniquement depuis les sites officiels :
  - ExifTool  (exiftool.org)   : dernière version, vérifiée avec les sommes SHA-256 publiées
  - 7-Zip     (7-zip.org)      : dernière version
  - ClamAV    (GitHub Cisco-Talos/clamav) : dernière version stable. ClamAV n'est PAS
    intégré (environ 200 Mo) : seuls son adresse et son empreinte SHA-256 sont inscrites
    dans l'installateur, qui le télécharge pendant l'installation et vérifie l'empreinte.

Résultat dans third_party/<système>/ :
  tools/              outils copiés dans l'application (ExifTool ; 7zz sur macOS)
  7zip-setup.exe      installateur 7-Zip (Windows, lancé en silencieux)
  clamav.iss          #define pour Inno Setup (Windows)
  clamav.env          variables pour le script postinstall (macOS)
  versions.json       versions et empreintes, pour la traçabilité
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import urllib.request
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
UA = "SafetyChecker-build/1.0 (+https://github.com)"
CACHE = os.path.join(ROOT, "third_party", ".cache")


# --------------------------------------------------------------------------- réseau

def http_get(url: str) -> bytes:
    headers = {"User-Agent": UA}
    if "api.github.com" in url:
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def download(url: str, dest: str) -> str:
    """Télécharge `url` vers `dest` et renvoie son empreinte SHA-256."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=600) as resp, open(dest, "wb") as out:
        while True:
            block = resp.read(1024 * 1024)
            if not block:
                break
            h.update(block)
            out.write(block)
    return h.hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


# --------------------------------------------------------------------------- ClamAV

def _version_tuple(text: str) -> tuple[int, ...]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    return tuple(int(x) for x in m.groups()) if m else (0,)


def clamav_release(platform: str) -> dict:
    """Dernière version stable de ClamAV qui fournit le paquet voulu."""
    releases = json.loads(http_get("https://api.github.com/repos/Cisco-Talos/clamav/releases?per_page=40"))
    suffix = ".win.x64.msi" if platform == "windows" else ".macos.universal.pkg"
    best = None
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        tag = rel.get("tag_name", "")
        if re.search(r"(rc|beta|alpha)", tag, re.I):
            continue
        for asset in rel.get("assets", []):
            name = asset["name"]
            if name.startswith("clamav-") and name.endswith(suffix):
                version = _version_tuple(name)
                if best is None or version > best["version_tuple"]:
                    best = {"version_tuple": version, "version": ".".join(map(str, version)),
                            "name": name, "url": asset["browser_download_url"],
                            "digest": asset.get("digest") or ""}
    if not best:
        raise SystemExit(f"Aucun paquet ClamAV « *{suffix} » trouvé sur GitHub.")
    if best["digest"].startswith("sha256:"):
        best["sha256"] = best["digest"].split(":", 1)[1]
    else:
        # GitHub ne fournit pas l'empreinte : on télécharge une fois pour la calculer
        print(f"  calcul de l'empreinte de {best['name']} (téléchargement)...")
        best["sha256"] = download(best["url"], os.path.join(CACHE, best["name"]))
    del best["version_tuple"], best["digest"]
    return best


# --------------------------------------------------------------------------- 7-Zip

def sevenzip_version() -> str:
    """Code de version à 4 chiffres de la dernière version (ex. « 2603 » pour 26.03)."""
    html = http_get("https://www.7-zip.org/download.html").decode("utf-8", "replace")
    m = re.search(r"a/7z(\d{4})-x64\.exe", html)
    if not m:
        raise SystemExit("Version de 7-Zip introuvable sur 7-zip.org.")
    return m.group(1)


# --------------------------------------------------------------------------- ExifTool

def parse_exiftool_checksums(text: str) -> dict[str, str]:
    """Lit exiftool.org/checksums.txt (lignes « SHA256(fichier)= empreinte »)."""
    return {m.group(1).strip(): m.group(2).lower()
            for m in re.finditer(r"SHA2?-?256\s*\(([^)]+)\)\s*=\s*([0-9a-fA-F]{64})", text)}


def exiftool_download(name: str, checksums: dict[str, str]) -> str:
    dest = os.path.join(CACHE, name)
    expected = checksums.get(name)
    if not expected:
        raise SystemExit(f"Pas d'empreinte officielle pour {name} : téléchargement refusé.")
    for url in (f"https://exiftool.org/{name}",
                f"https://sourceforge.net/projects/exiftool/files/{name}/download"):
        try:
            got = download(url, dest)
        except Exception as e:
            print(f"  {url} : {e}")
            continue
        if got == expected:
            return dest
        print(f"  empreinte incorrecte depuis {url} : {got}")
    raise SystemExit(f"Impossible d'obtenir {name} avec l'empreinte officielle {expected}.")


# --------------------------------------------------------------------------- préparation

def extract_exiftool_windows(zip_path: str, dest_dir: str) -> None:
    """Le ZIP Windows contient « exiftool(-k).exe » + « exiftool_files/ » : on garde
    les deux et on renomme l'exécutable en exiftool.exe (usage en ligne de commande)."""
    with zipfile.ZipFile(zip_path) as z:
        exe = next(n for n in z.namelist() if n.endswith("exiftool(-k).exe"))
        base = exe[: -len("exiftool(-k).exe")]
        for info in z.infolist():
            if not info.filename.startswith(base) or info.is_dir():
                continue
            rel = info.filename[len(base):]
            if rel == "exiftool(-k).exe":
                rel = "exiftool.exe"
            target = os.path.join(dest_dir, *rel.split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def extract_exiftool_perl(tar_path: str, dest_dir: str) -> None:
    """Version Perl (macOS) : on garde le script « exiftool » et son dossier « lib »."""
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            parts = member.name.split("/", 1)
            if len(parts) < 2 or not (parts[1] == "exiftool" or parts[1].startswith("lib/")):
                continue
            if not (member.isfile() or member.isdir()):
                continue
            target = os.path.join(dest_dir, *parts[1].split("/"))
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with tf.extractfile(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
    os.chmod(os.path.join(dest_dir, "exiftool"), 0o755)


def extract_7zz_macos(tar_path: str, dest: str) -> None:
    with tarfile.open(tar_path, "r:xz") as tf:
        member = next(m for m in tf.getmembers() if os.path.basename(m.name) == "7zz" and m.isfile())
        with tf.extractfile(member) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out)
        lic = next((m for m in tf.getmembers() if os.path.basename(m.name).lower() == "license.txt"), None)
        if lic:
            with tf.extractfile(lic) as src, open(os.path.join(os.path.dirname(dest), "7-Zip-License.txt"), "wb") as out:
                shutil.copyfileobj(src, out)
    os.chmod(dest, os.stat(dest).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def main(platform: str) -> None:
    if platform not in ("windows", "macos"):
        raise SystemExit("Usage : python packaging/fetch_tools.py windows|macos")
    out = os.path.join(ROOT, "third_party", platform)
    shutil.rmtree(out, ignore_errors=True)
    tools = os.path.join(out, "tools")
    os.makedirs(tools)
    versions: dict[str, dict] = {}

    print("ExifTool...")
    ver = http_get("https://exiftool.org/ver.txt").decode().strip()
    checksums = parse_exiftool_checksums(http_get("https://exiftool.org/checksums.txt").decode("utf-8", "replace"))
    if platform == "windows":
        name = f"exiftool-{ver}_64.zip"
        extract_exiftool_windows(exiftool_download(name, checksums), os.path.join(tools, "exiftool"))
    else:
        name = f"Image-ExifTool-{ver}.tar.gz"
        extract_exiftool_perl(exiftool_download(name, checksums), os.path.join(tools, "exiftool"))
    versions["exiftool"] = {"version": ver, "file": name, "sha256": checksums[name]}

    print("7-Zip...")
    code = sevenzip_version()
    if platform == "windows":
        name = f"7z{code}-x64.exe"
        digest = download(f"https://www.7-zip.org/a/{name}", os.path.join(out, "7zip-setup.exe"))
    else:
        name = f"7z{code}-mac.tar.xz"
        cached = os.path.join(CACHE, name)
        digest = download(f"https://www.7-zip.org/a/{name}", cached)
        extract_7zz_macos(cached, os.path.join(tools, "7zz"))
    versions["7-zip"] = {"version": f"{code[:2]}.{code[2:]}", "file": name, "sha256": digest}

    print("ClamAV...")
    clam = clamav_release(platform)
    versions["clamav"] = clam
    if platform == "windows":
        with open(os.path.join(out, "clamav.iss"), "w", encoding="utf-8") as fh:
            fh.write(f'#define ClamAVVersion "{clam["version"]}"\n'
                     f'#define ClamAVUrl "{clam["url"]}"\n'
                     f'#define ClamAVSha256 "{clam["sha256"]}"\n')
    else:
        with open(os.path.join(out, "clamav.env"), "w", encoding="utf-8") as fh:
            fh.write(f'CLAMAV_VERSION="{clam["version"]}"\nCLAMAV_URL="{clam["url"]}"\n'
                     f'CLAMAV_SHA256="{clam["sha256"]}"\n')

    with open(os.path.join(out, "versions.json"), "w", encoding="utf-8") as fh:
        json.dump(versions, fh, indent=2)
    print(json.dumps(versions, indent=2))
    print(f"\nPrêt : {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "")
