<img src="assets/icon.png" alt="Icône de Safety Checker" width="96">

# Safety Checker (édition française)

**Vérifiez un fichier avant de l'ouvrir.** Faites un clic droit sur n'importe quel
fichier, choisissez **« Analyser avec Safety Checker »**, et obtenez une réponse claire,
en mots simples et avec une couleur :

| Couleur | Étiquette | Signification |
|---|---|---|
| 🔴 Rouge | **DANGER** | Virus, programme caché, attaque ou arnaque trouvé. N'ouvrez pas. |
| 🟠 Orange | **PRUDENCE** | Éléments risqués (un programme, des macros, un lien suspect…). N'ouvrez que si vous l'attendiez. |
| 🟡 Jaune | **À NOTER** | Rien de dangereux, mais bon à savoir (par exemple, une photo révèle où elle a été prise). |
| 🟢 Vert | **SANS DANGER** | Rien de nuisible n'a été trouvé. |

Chaque résultat indique aussi **« Que dois-je faire ? »** en langage simple. La couleur
n'est jamais le seul signal : chaque carte affiche aussi un mot, ce qui convient aux
personnes daltoniennes. Les détails techniques sont cachés derrière un bouton, pour la
personne qui aide l'utilisateur. Un bouton **Copier le rapport** permet d'envoyer le
résultat à un proche, et un bouton **Mettre à la Corbeille** apparaît pour les fichiers
risqués. Les boutons **A+ / A-** agrandissent ou réduisent le texte.

Safety Checker est gratuit, fonctionne **entièrement hors ligne** et réunit des outils de
sécurité reconnus derrière une seule fenêtre simple.

---

## Ce qui est vérifié

| Type de fichier | Contrôles | Outils utilisés |
|---|---|---|
| **Tout fichier** | Vrai type comparé au nom (un programme renommé en `.pdf`), doubles extensions `facture.pdf.exe`, caractères cachés qui inversent le texte, types risqués (`.js`, `.vbs`, `.hta`, `.scr`…), programmes cachés dans d'autres fichiers | intégré (comme `file` et `binwalk`) |
| **Tout fichier** | Signatures de logiciels malveillants connus : commandes PowerShell qui téléchargent, détournement d'outils Windows (mshta, certutil…), `curl … \| bash`, portes dérobées de sites web, demandes de rançon, demandes de « phrase de récupération » crypto, fichier de test EICAR | **YARA** (règles dans `rules/`) |
| **Tout fichier** | Virus connus | **ClamAV** (s'il est installé), **Microsoft Defender** (sous Windows) |
| **PDF** | JavaScript lancé à l'ouverture, actions de lancement de programme, programmes joints, mots-clés déguisés, JavaScript caché dans les flux compressés, liens d'hameçonnage | **pdfid** (Didier Stevens) + décompression des flux |
| **Word / Excel / PowerPoint / RTF / LibreOffice** | Macros (démarrage automatique + commandes dangereuses), macros Excel 4, commandes DDE, injection de modèle distant, programmes intégrés, failles de l'Éditeur d'équations, chiffrement | **oletools** (olevba, oleid, msodde, rtfobj) |
| **Images** | Images fausses ou abîmées, code caché dans les métadonnées, données ajoutées après l'image, « bombes d'image » géantes, position GPS (remarque de confidentialité) | **Pillow**, **ExifTool** (s'il est installé) |
| **Pages web / SVG** | Fausses pages de connexion, formulaires de carte bancaire, « HTML smuggling », code brouillé, redirections automatiques, cadres invisibles, liens qui mentent sur leur destination, SVG avec scripts | analyse HTML intégrée |
| **E-mails (.eml)** | Expéditeur qui se fait passer pour une marque, échec SPF/DKIM/DMARC, adresse de réponse différente, formulations d'arnaque, liens dangereux ; **chaque pièce jointe est aussi analysée** | intégré |
| **Textes / messages** | Formulations d'arnaque **en français et en anglais** (faux colis, faux remboursements des impôts ou d'Ameli, « Coucou maman, c'est mon nouveau numéro », paiement en cartes PCS / Transcash / cartes cadeaux, faux support technique, chantage), consignes « collez cette commande » (ClickFix), liens imitant de vrais sites (`paypa1.com`, `laposte-livraison.xyz`), liens raccourcis, liens vers des adresses numériques | intégré |
| **Archives** | Chaque fichier contenu dans un ZIP/TAR/GZ est vérifié (jusqu'à 3 niveaux d'imbrication), archives verrouillées par mot de passe qui cachent des programmes, bombes ZIP ; liste du contenu des 7z/RAR | intégré, **7-Zip** (s'il est installé) |
| **Programmes et raccourcis** | Programmes Windows/Mac/Linux, présence de signature numérique, raccourcis (`.lnk`) qui lancent PowerShell, images disque ISO/IMG contenant des programmes, fichiers OneNote avec pièces jointes cachées, applications Android APK | intégré |

---

## Installation (pour les utilisateurs)

**L'installateur s'occupe de tout.** Il demande une seule fois le mot de passe
administrateur de l'ordinateur, puis installe et configure en arrière-plan :

| Outil | Rôle | Comment il est installé |
|---|---|---|
| **Safety Checker** | l'application et le clic droit | copié par l'installateur |
| **ClamAV** | antivirus gratuit, des millions de signatures de virus | téléchargé pendant l'installation depuis le site officiel (GitHub Cisco-Talos), **empreinte SHA-256 vérifiée**, installé en silencieux puis configuré |
| **Liste de virus ClamAV** | reconnaître les virus récents | téléchargée juste après l'installation, puis **mise à jour automatiquement** (Windows : chaque jour et à chaque démarrage ; macOS : toutes les 6 heures ; Linux : service du système) |
| **7-Zip** | regarder dans les archives 7z et RAR | Windows : installé en silencieux · macOS : intégré à l'application · Linux : gestionnaire de paquets |
| **ExifTool** | lire les informations cachées des photos | intégré à l'application (Windows, macOS) · Linux : gestionnaire de paquets |
| oletools, pdfid, YARA, Pillow | contrôles des documents, PDF, signatures, images | intégrés à l'application |

Une connexion Internet est nécessaire pendant l'installation pour ClamAV et sa liste de virus
(environ 220 Mo + 250 Mo). Sans connexion, Safety Checker s'installe quand même et utilise
ses autres protections ; il suffit de relancer l'installateur plus tard pour ajouter ClamAV.
L'écran d'accueil de Safety Checker indique l'état de chaque protection et la date de la
liste de virus.

### Windows
1. Lancez `SafetyChecker-Installation-1.1.0.exe` et acceptez la demande d'autorisation
   (« Voulez-vous autoriser cette application à apporter des modifications ? » → **Oui**).
2. Si Windows affiche *« Windows a protégé votre ordinateur »*, cliquez sur
   **Informations complémentaires → Exécuter quand même**. Ce message apparaît parce que
   l'installateur n'est pas signé (les certificats de signature sont payants).
3. Laissez les cases ClamAV et 7-Zip cochées, puis **Suivant** jusqu'à la fin.
4. Faites un clic droit sur un fichier → **Analyser avec Safety Checker** (sous Windows 11 :
   dans **Afficher d'autres options**). L'entrée est ajoutée pour tous les comptes de l'ordinateur.

Microsoft Defender, déjà présent dans Windows, est aussi utilisé automatiquement.
ClamAV et 7-Zip restent installés si Safety Checker est désinstallé ; on peut les retirer
dans **Paramètres → Applications**.

### macOS
1. Double-cliquez sur `SafetyChecker-1.1.0-fr-macOS.pkg`. La première fois, macOS peut le
   bloquer car il n'est pas signé par Apple : faites **clic droit → Ouvrir → Ouvrir**, ou
   **Réglages Système → Confidentialité et sécurité → Ouvrir quand même**.
2. Suivez l'installation et tapez le mot de passe du Mac quand il est demandé.
3. C'est tout : faites un clic droit sur un fichier dans le Finder → **Actions rapides →
   Analyser avec Safety Checker** (ou **Ouvrir avec → Safety Checker**).

Journal de l'installation : `/Library/Logs/SafetyChecker-installation.log`.

### Linux
```bash
tar xzf SafetyChecker-1.1.0-fr-linux-x86_64.tar.gz
./safety-checker/install.sh          # demande le mot de passe pour installer ClamAV, 7-Zip, ExifTool
./safety-checker/install.sh --sans-outils   # seulement l'application
./safety-checker/install.sh --uninstall     # désinstaller
```
Compatible apt (Debian, Ubuntu, Mint), dnf (Fedora), pacman (Arch) et zypper (openSUSE).
L'entrée est ajoutée au clic droit de Fichiers (GNOME, dans **Scripts**), Nemo, Caja,
Dolphin et Thunar.

---

## Fabriquer les installateurs vous-même

Toutes les fabrications utilisent [PyInstaller](https://pyinstaller.org). Chaque script crée
son propre environnement virtuel, lance les tests, **télécharge les outils externes depuis
leurs sites officiels** (`packaging/fetch_tools.py`), puis fabrique l'installateur.

| Système | Commande (depuis le dossier du projet) | Résultat |
|---|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1` | `dist\SafetyChecker-Installation-1.1.0.exe` (nécessite [Inno Setup 6.3+](https://jrsoftware.org/isinfo.php)) |
| macOS | `bash packaging/build_macos.sh` | `dist/SafetyChecker-1.1.0-fr-macOS.pkg` |
| Linux | `bash packaging/build_linux.sh` | `dist/SafetyChecker-1.1.0-fr-linux-x86_64.tar.gz` |

**Ce que fait `fetch_tools.py`** (Windows et macOS) :
- **ExifTool** : dernière version sur exiftool.org, vérifiée avec les empreintes SHA-256
  publiées par l'auteur ; refusée si elle ne correspond pas.
- **7-Zip** : dernière version sur 7-zip.org.
- **ClamAV** : dernière version stable sur GitHub (Cisco-Talos). Seules son adresse et son
  empreinte SHA-256 sont inscrites dans l'installateur (il est trop gros pour être intégré) ;
  l'installateur le télécharge chez l'utilisateur et **refuse de l'installer si l'empreinte
  ne correspond pas**.
- Les versions et empreintes utilisées sont notées dans `third_party/<système>/versions.json`
  (copié dans l'application sous le nom `outils-externes.json` sur Windows).

À chaque nouvelle fabrication, les dernières versions des outils sont reprises
automatiquement.

PyInstaller ne sait pas fabriquer pour un autre système : chaque installateur doit être
fabriqué sur son propre système. Le plus simple pour obtenir les trois est **GitHub
Actions** : envoyez ce dossier dans un dépôt GitHub, et `.github/workflows/build.yml`
fabrique les trois sur les machines de GitHub. Téléchargez-les dans **Actions → (dernière
exécution) → Artifacts**. Envoyer une étiquette comme `v1.1.0` publie aussi une « Release ».

**Python doit avoir Tkinter.** Sur macOS, utilisez l'installateur de python.org, ou
`brew install python-tk@3.12`. Sur Debian/Ubuntu : `sudo apt install python3-tk`.

**Pour supprimer les avertissements de sécurité** (« Windows a protégé votre ordinateur »,
« développeur non identifié » sur Mac), il faut signer les installateurs : certificat de
signature de code pour Windows, compte Apple Developer (99 €/an) avec notarisation pour macOS.

## Lancer depuis les sources

```bash
python3 -m venv .venv && source .venv/bin/activate      # Windows : .venv\Scripts\activate
pip install -r requirements.txt
python safety_checker_launcher.py                         # ouvrir la fenêtre
python safety_checker_launcher.py fichier_suspect.pdf     # vérifier un fichier dans la fenêtre
python safety_checker_launcher.py --cli -v Téléchargements/   # résultat dans le terminal, avec détails
python safety_checker_launcher.py --install-menu          # ajouter l'entrée du clic droit
```
L'application Windows empaquetée n'a pas de fenêtre de console : utilisez la version
source pour `--cli` sous Windows. En mode `--cli`, le code de sortie vaut `0` pour sans
danger / remarques, `1` pour prudence et `2` pour danger : il peut donc servir dans des scripts.

## Tests

```bash
python tests/make_samples.py echantillons/   # crée 25 imitations d'attaques INOFFENSIVES
python tests/test_samples.py                 # vérifie que chacune obtient la couleur attendue
python -m pytest tests                       # tous les tests, dont fetch_tools.py avec des sites simulés
```
Les échantillons imitent de vraies techniques (faux PDF qui est un programme, JavaScript PDF
automatique, `.docx` à modèle distant, RTF Éditeur d'équations, page HTML d'hameçonnage,
e-mail d'arnaque au colis, page ClickFix « Je ne suis pas un robot », SVG avec script, ZIP
verrouillé qui cache un `.exe`, photo avec un ZIP caché…). Aucun ne peut causer de dégâts.

## Ajouter vos propres règles de détection

Déposez un fichier `.yar` dans `rules/`. Chaque règle peut porter le texte simple que
verront les utilisateurs :

```yara
rule Ma_Regle
{
    meta:
        severity    = "danger"          // danger | warning | notice | info
        title       = "Titre court pour l'utilisateur"
        explanation = "Une ou deux phrases simples qui expliquent le risque."
    strings:
        $a = "quelque chose de suspect" nocase
    condition:
        $a
}
```

## Organisation du projet

```
safety_checker/
  __main__.py        ligne de commande : fenêtre, --cli, --install-menu
  engine.py          lit le fichier, lance tous les contrôles, analyse les fichiers contenus
  identify.py        vrai type du fichier d'après son contenu (nombres magiques)
  report.py          couleurs, textes des verdicts, découvertes
  gui.py             la fenêtre (Tkinter)
  cli.py             affichage dans le terminal
  integration.py     menu du clic droit pour Windows / macOS / Linux
  scanners/
    common.py        noms, extensions, déguisements
    pdf.py           pdfid + flux compressés
    documents.py     oletools : macros, DDE, objets RTF, modèles distants
    images.py        Pillow / ExifTool
    textual.py       pages web, SVG, e-mails, formulations d'arnaque, liens (FR + EN)
    archives.py      ZIP / TAR / GZ / 7z / RAR
    executables.py   programmes, raccourcis, images disque, OneNote
    embedded.py      programmes / archives cachés dans des fichiers
    yara_rules.py    moteur YARA
    antivirus.py     ClamAV, Microsoft Defender
assets/              icônes : icon.icns (macOS), icon.ico (Windows), icon.png (Linux, fenêtre)
rules/               règles YARA (avec leurs textes en français)
packaging/           recette PyInstaller, fetch_tools.py, scripts de fabrication,
                     installateurs Windows (Inno Setup), macOS (.pkg + macos/postinstall) et Linux
tests/               échantillons inoffensifs + couleurs attendues
packaging/icon/      dessin de l'icône (cairo) : python packaging/icon/build_icons.py
```

## Limites

- Safety Checker vérifie les fichiers **à la demande**. Il ne remplace pas la protection en
  temps réel de Microsoft Defender ou de macOS : c'est un deuxième avis avant d'ouvrir
  quelque chose.
- Les contrôles d'arnaque et d'hameçonnage recherchent des signes d'alerte : ils peuvent
  parfois signaler un fichier honnête (fausse alerte) ou manquer une nouvelle ruse. Sans
  ClamAV ou Defender, un virus tout nouveau qui n'utilise aucune technique connue peut
  passer inaperçu. Le conseil reste le même : *si vous n'attendiez pas ce fichier,
  demandez avant de l'ouvrir.*
- Seuls les 64 premiers Mo d'un très gros fichier passent les contrôles de contenu
  détaillés. Les antivirus analysent quand même le fichier entier.

## Licences des outils utilisés
- Intégrés à l'application : oletools (BSD), pdfid (domaine public / paquet MIT),
  yara-python (Apache 2.0), Pillow (MIT-CMU), Send2Trash (BSD), **ExifTool** (mêmes
  conditions que Perl : Artistic License ou GPL) et, sur macOS, **7-Zip** en ligne de commande
  (GNU LGPL, licence incluse dans `tools/7-Zip-License.txt`).
- Installés à côté par l'installateur, avec leurs propres installateurs officiels :
  **ClamAV** (GPL v2, téléchargé depuis GitHub Cisco-Talos) et, sur Windows, **7-Zip** (GNU LGPL).
- Sous Linux, ClamAV, 7-Zip et ExifTool viennent des paquets officiels de la distribution.
