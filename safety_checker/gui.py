"""La fenêtre de Safety Checker (Tkinter - fourni avec Python sur tous les systèmes).

Conçue pour les non-spécialistes : gros texte, une carte colorée par fichier,
un verdict en langage simple, le conseil « Que dois-je faire ? », et les détails
techniques cachés derrière un bouton pour la personne qui aide.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

from . import APP_NAME, MENU_LABEL, __version__
from .report import (LEVEL_WORD, VERDICT_TEXT, FileReport, Level, Verdict, human_size,
                     report_as_text)

THEME = {
    Verdict.DANGER: {"band": "#C62828", "text": "#FFFFFF", "tint": "#FDECEC"},
    Verdict.WARNING: {"band": "#F57C00", "text": "#1A1A1A", "tint": "#FFF3E3"},
    Verdict.NOTICE: {"band": "#F2C94C", "text": "#2B2200", "tint": "#FFFAE6"},
    Verdict.SAFE: {"band": "#2E7D32", "text": "#FFFFFF", "tint": "#EAF6EC"},
}
LEVEL_COLOR = {Level.DANGER: "#C62828", Level.WARNING: "#F57C00",
               Level.NOTICE: "#E0B100", Level.INFO: "#9E9E9E"}
BG = "#F7F7F5"
INK = "#1E1E1E"
MUTED = "#5F6368"
BLUE = "#1A5FB4"
TRASH_NAME = "Corbeille"


class FlatButton(tk.Label):
    """Bouton dessiné par l'application elle-même.

    Sur macOS, les boutons natifs (tk.Button) ignorent la couleur de fond : un bouton
    bleu à texte blanc devenait blanc sur blanc. Ce bouton a la même apparence partout.
    """

    STYLES = {
        True: {"bg": BLUE, "fg": "#FFFFFF", "hover": "#15508F", "border": BLUE},
        False: {"bg": "#FFFFFF", "fg": INK, "hover": "#E8EAED", "border": "#B0BEC5"},
    }

    def __init__(self, parent, text, command, font, primary=False):
        self._style = self.STYLES[primary]
        self._command = command
        self._enabled = True
        super().__init__(parent, text=text, font=font, bg=self._style["bg"], fg=self._style["fg"],
                         padx=16, pady=8, cursor="hand2", bd=0, highlightthickness=1,
                         highlightbackground=self._style["border"], highlightcolor=self._style["border"],
                         takefocus=1)
        self.bind("<Enter>", lambda e: self._paint(hover=True))
        self.bind("<Leave>", lambda e: self._paint(hover=False))
        self.bind("<ButtonRelease-1>", self._on_click)
        self.bind("<Return>", lambda e: self._invoke())
        self.bind("<space>", lambda e: self._invoke())

    def _paint(self, hover: bool = False) -> None:
        if not self._enabled:
            super().configure(bg="#ECEFF1", fg="#6B7280", cursor="arrow")
            return
        super().configure(bg=self._style["hover"] if hover else self._style["bg"],
                          fg=self._style["fg"], cursor="hand2")

    def _on_click(self, event) -> None:
        # ne déclencher que si le bouton est relâché au-dessus du bouton
        if 0 <= event.x <= self.winfo_width() and 0 <= event.y <= self.winfo_height():
            self._invoke()

    def _invoke(self) -> None:
        if self._enabled and self._command:
            self._command()

    def configure(self, cnf=None, **kw):
        if "command" in kw:
            self._command = kw.pop("command")
        if "state" in kw:
            self._enabled = kw.pop("state") != "disabled"
            self._paint()
        if cnf or kw:
            return super().configure(cnf, **kw)
        return None

    config = configure


class App:
    def __init__(self, root: tk.Tk, files: list[str]):
        self.root = root
        self.queue: queue.Queue = queue.Queue()
        self.reports: list[FileReport] = []
        self.wrap_labels: list[tuple[tk.Label, int]] = []
        self.scale = 1.0

        root.title(APP_NAME)
        root.configure(bg=BG)
        root.geometry("820x760")
        root.minsize(560, 480)

        base = tkfont.nametofont("TkDefaultFont").actual("family")
        self.fonts = {
            "title": tkfont.Font(family=base, size=22, weight="bold"),
            "headline": tkfont.Font(family=base, size=20, weight="bold"),
            "label": tkfont.Font(family=base, size=13, weight="bold"),
            "body": tkfont.Font(family=base, size=14),
            "bold": tkfont.Font(family=base, size=14, weight="bold"),
            "small": tkfont.Font(family=base, size=12),
            "button": tkfont.Font(family=base, size=14, weight="bold"),
            "mono": tkfont.Font(family="Courier", size=11),
        }
        self._base_sizes = {k: f.cget("size") for k, f in self.fonts.items()}

        self._build_header()
        self._build_body()
        self._build_footer()

        if files:
            self.start_scan(files)
        else:
            self.show_home()

        # mettre la fenêtre au premier plan quand elle est lancée par le clic droit
        root.lift()
        root.attributes("-topmost", True)
        root.after(600, lambda: root.attributes("-topmost", False))
        root.focus_force()

    # ------------------------------------------------------------------ layout
    def _build_header(self) -> None:
        bar = tk.Frame(self.root, bg="#263238", padx=18, pady=12)
        bar.pack(fill="x")
        tk.Label(bar, text=APP_NAME, font=self.fonts["title"], fg="white", bg="#263238").pack(side="left")
        sizes = tk.Frame(bar, bg="#263238")
        sizes.pack(side="right")
        tk.Label(sizes, text="Taille du texte", font=self.fonts["small"], fg="#CFD8DC", bg="#263238").pack(side="left", padx=(0, 6))
        for label, step in (("A-", -0.15), ("A+", 0.15)):
            FlatButton(sizes, label, lambda s=step: self.zoom(s), self.fonts["label"]).pack(side="left", padx=2)

    def _build_body(self) -> None:
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(outer, bg=BG, highlightthickness=0)
        sb = ttk.Scrollbar(outer, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.content = tk.Frame(self.canvas, bg=BG, padx=20, pady=16)
        self._win = self.canvas.create_window((0, 0), window=self.content, anchor="nw")
        self.content.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", self._on_resize)
        self.root.bind_all("<MouseWheel>", self._on_wheel)
        self.root.bind_all("<Button-4>", lambda e: self.canvas.yview_scroll(-3, "units"))
        self.root.bind_all("<Button-5>", lambda e: self.canvas.yview_scroll(3, "units"))

    def _build_footer(self) -> None:
        self.footer = tk.Frame(self.root, bg="#ECEFF1", padx=16, pady=10)
        self.footer.pack(fill="x", side="bottom")

    def _on_resize(self, event) -> None:
        self.canvas.itemconfigure(self._win, width=event.width)
        self._rewrap(event.width)

    def _rewrap(self, width: int | None = None) -> None:
        width = width or self.canvas.winfo_width()
        for label, inset in self.wrap_labels:
            try:
                label.configure(wraplength=max(200, width - inset))
            except tk.TclError:
                pass

    def _on_wheel(self, event) -> None:
        delta = event.delta if sys.platform == "darwin" else int(event.delta / 120)
        self.canvas.yview_scroll(-delta * (1 if sys.platform == "darwin" else 3), "units")

    def zoom(self, step: float) -> None:
        self.scale = min(1.9, max(0.8, self.scale + step))
        for k, f in self.fonts.items():
            f.configure(size=max(8, round(self._base_sizes[k] * self.scale)))
        self.root.after(50, self._rewrap)

    def _clear(self) -> None:
        for w in self.content.winfo_children():
            w.destroy()
        for w in self.footer.winfo_children():
            w.destroy()
        self.wrap_labels.clear()
        self.canvas.yview_moveto(0)

    def _label(self, parent, text, font="body", fg=INK, bg=BG, inset=60, **kw) -> tk.Label:
        lbl = tk.Label(parent, text=text, font=self.fonts[font], fg=fg, bg=bg,
                       justify="left", anchor="w", **kw)
        self.wrap_labels.append((lbl, inset))
        return lbl

    def _button(self, parent, text, command, primary=False) -> FlatButton:
        return FlatButton(parent, text, command, self.fonts["button"], primary)

    # ------------------------------------------------------------------ home
    def show_home(self) -> None:
        self._clear()
        c = self.content
        self._label(c, "Vérifiez un fichier avant de l'ouvrir", "headline").pack(fill="x")
        self._label(c, "Safety Checker recherche les virus, les programmes cachés et les "
                       "arnaques, et vous dit en mots simples si un fichier peut être ouvert "
                       "sans danger.").pack(fill="x", pady=(6, 16))
        row = tk.Frame(c, bg=BG)
        row.pack(fill="x", pady=(0, 18))
        self._button(row, "Choisir des fichiers à vérifier...", self.choose_files, primary=True).pack(side="left")
        self._button(row, "Vérifier un dossier entier...", self.choose_folder).pack(side="left", padx=10)

        self._section("Ce que veulent dire les couleurs")
        for verdict in (Verdict.DANGER, Verdict.WARNING, Verdict.NOTICE, Verdict.SAFE):
            t = VERDICT_TEXT[verdict]
            line = tk.Frame(c, bg=BG)
            line.pack(fill="x", pady=3)
            tk.Label(line, text=f" {t.label} ", font=self.fonts["label"], bg=THEME[verdict]["band"],
                     fg=THEME[verdict]["text"], width=12).pack(side="left", anchor="n")
            self._label(line, t.headline, inset=230).pack(side="left", padx=10, fill="x")

        self._section("Menu du clic droit")
        from .integration import is_menu_installed
        installed = is_menu_installed()
        self._label(c, (f"« {MENU_LABEL} » est dans votre menu du clic droit. Faites un clic "
                        "droit sur n'importe quel fichier pour le vérifier.") if installed else
                    (f"Ajoutez « {MENU_LABEL} » au menu du clic droit pour vérifier n'importe "
                     "quel fichier d'un simple clic droit.")).pack(fill="x")
        self._button(c, "Retirer du menu du clic droit" if installed else "Ajouter au menu du clic droit",
                     self.toggle_menu).pack(anchor="w", pady=8)

        self._section("Protections utilisées sur cet ordinateur")
        for ok, text in self._engine_status():
            line = tk.Frame(c, bg=BG)
            line.pack(fill="x", pady=1)
            tk.Label(line, text="✓" if ok else "–", font=self.fonts["bold"],
                     fg="#2E7D32" if ok else MUTED, bg=BG, width=2).pack(side="left", anchor="n")
            self._label(line, text, "small", fg=INK if ok else MUTED, inset=110).pack(side="left", fill="x")

        self._label(c, f"Version {__version__}", "small", fg=MUTED).pack(fill="x", pady=(20, 0))
        self._button(self.footer, "Fermer", self.root.destroy).pack(side="right")
        self.root.after(50, self._rewrap)

    def _section(self, title: str) -> None:
        tk.Frame(self.content, bg="#DADCE0", height=1).pack(fill="x", pady=(18, 10))
        self._label(self.content, title, "bold").pack(fill="x", pady=(0, 6))

    def _engine_status(self) -> list[tuple[bool, str]]:
        from .scanners import antivirus, yara_rules
        from .scanners.tools import find_tool
        lines = [(True, "Contrôles intégrés des documents, PDF, images, pages web, e-mails, "
                        "archives et programmes (pdfid, oletools, Pillow)")]
        lines.append((yara_rules._load() is not None, "Signatures de logiciels malveillants (YARA)"))
        state, date = antivirus.clamav_status()
        lines.append((state == "ok", {
            "ok": f"Antivirus ClamAV - liste de virus du {date}" if date else "Antivirus ClamAV",
            "old-database": f"Antivirus ClamAV - attention : liste de virus ancienne ({date}). "
                            "Elle se met à jour toute seule quand l'ordinateur est connecté à Internet.",
            "no-database": "Antivirus ClamAV - la liste de virus est en cours de téléchargement "
                           "(quelques minutes après l'installation, connexion Internet nécessaire)",
            "missing": "Antivirus ClamAV - non installé : relancez l'installateur de Safety Checker",
        }[state]))
        if sys.platform.startswith("win"):
            lines.append((bool(find_tool("MpCmdRun")), "Microsoft Defender (intégré à Windows)"))
        seven = find_tool("7z") or find_tool("7zz") or find_tool("7za")
        lines.append((bool(seven), "7-Zip (contenu des archives 7z et RAR)" if seven else
                      "7-Zip - non installé : relancez l'installateur de Safety Checker"))
        exif = find_tool("exiftool")
        lines.append((bool(exif), "ExifTool (informations cachées des photos)" if exif else
                      "ExifTool - non installé : relancez l'installateur de Safety Checker"))
        return lines

    def toggle_menu(self) -> None:
        from .integration import install_menu, is_menu_installed, uninstall_menu
        ok, msg = uninstall_menu() if is_menu_installed() else install_menu()
        (messagebox.showinfo if ok else messagebox.showerror)(APP_NAME, msg)
        self.show_home()

    def choose_files(self) -> None:
        files = filedialog.askopenfilenames(title="Choisissez les fichiers à vérifier")
        if files:
            self.start_scan(list(files))

    def choose_folder(self) -> None:
        folder = filedialog.askdirectory(title="Choisissez un dossier à vérifier")
        if folder:
            self.start_scan([folder])

    # ------------------------------------------------------------------ scanning
    def start_scan(self, paths: list[str]) -> None:
        self._clear()
        c = self.content
        self._label(c, "Vérification en cours... veuillez patienter", "headline").pack(fill="x", pady=(30, 10))
        self._label(c, "N'ouvrez pas le fichier pendant la vérification.").pack(fill="x")
        bar = ttk.Progressbar(c, mode="indeterminate", length=400)
        bar.pack(anchor="w", pady=20)
        bar.start(12)
        self.status = self._label(c, "", "small", fg=MUTED)
        self.status.pack(fill="x")
        self._rewrap()

        def work():
            from .engine import Engine
            try:
                reports = Engine(progress=lambda m: self.queue.put(("progress", m))).scan_paths(paths)
                self.queue.put(("done", reports))
            except Exception as e:  # ne jamais laisser l'utilisateur face à une attente sans fin
                self.queue.put(("error", str(e)))

        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, self._poll)

    def _poll(self) -> None:
        try:
            while True:
                kind, value = self.queue.get_nowait()
                if kind == "progress":
                    self.status.configure(text=value)
                elif kind == "done":
                    self.show_results(value)
                    return
                elif kind == "error":
                    messagebox.showerror(APP_NAME, f"Un problème est survenu pendant la vérification :\n{value}")
                    self.show_home()
                    return
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    # ------------------------------------------------------------------ results
    def show_results(self, reports: list[FileReport]) -> None:
        self._clear()
        self.reports = reports
        order = {Verdict.DANGER: 0, Verdict.WARNING: 1, Verdict.NOTICE: 2, Verdict.SAFE: 3}
        reports = sorted(reports, key=lambda r: order[r.verdict])
        c = self.content
        if not reports:
            self._label(c, "Il n'y avait rien à vérifier.", "headline").pack(fill="x")
        elif len(reports) > 1:
            counts = {v: sum(1 for r in reports if r.verdict == v) for v in order}
            def n(k: int, one: str, many: str) -> str:
                return f"{k} {one if k == 1 else many}"
            parts = [n(counts[Verdict.DANGER], "dangereux", "dangereux"),
                     n(counts[Verdict.WARNING], "à manipuler avec prudence", "à manipuler avec prudence"),
                     n(counts[Verdict.NOTICE], "avec des remarques", "avec des remarques"),
                     n(counts[Verdict.SAFE], "sans danger", "sans danger")]
            self._label(c, f"{len(reports)} fichiers vérifiés", "headline").pack(fill="x")
            self._label(c, ", ".join(p for p in parts if not p.startswith("0 ")) + ".",
                        fg=MUTED).pack(fill="x", pady=(2, 12))
        for r in reports:
            self._card(r)

        self._button(self.footer, "Vérifier un autre fichier", self.choose_files, primary=True).pack(side="left")
        self._button(self.footer, "Copier le rapport", self.copy_report).pack(side="left", padx=8)
        self._button(self.footer, "Fermer", self.root.destroy).pack(side="right")
        self.root.after(50, self._rewrap)

    def _card(self, r: FileReport) -> None:
        theme = THEME[r.verdict]
        t = r.text
        card = tk.Frame(self.content, bg=theme["tint"], highlightthickness=2,
                        highlightbackground=theme["band"])
        card.pack(fill="x", pady=(0, 18))

        band = tk.Frame(card, bg=theme["band"], padx=16, pady=12)
        band.pack(fill="x")
        tk.Label(band, text=f" {t.label} ", font=self.fonts["label"], bg=theme["text"],
                 fg=theme["band"]).pack(anchor="w")
        self._label(band, t.headline, "headline", fg=theme["text"], bg=theme["band"],
                    inset=110).pack(fill="x", pady=(6, 0))
        self._label(band, f"{r.name}   ({r.kind}, {human_size(r.size)})", "small",
                    fg=theme["text"], bg=theme["band"], inset=110).pack(fill="x", pady=(4, 0))

        body = tk.Frame(card, bg=theme["tint"], padx=16, pady=12)
        body.pack(fill="x")
        self._label(body, t.summary, bg=theme["tint"], inset=110).pack(fill="x")

        advice = tk.Frame(body, bg="#FFFFFF", padx=12, pady=10, highlightthickness=1,
                          highlightbackground="#DADCE0")
        advice.pack(fill="x", pady=12)
        self._label(advice, "Que dois-je faire ?", "bold", bg="#FFFFFF", inset=140).pack(fill="x")
        self._label(advice, t.advice, bg="#FFFFFF", inset=140).pack(fill="x", pady=(4, 0))

        visible = [f for f in r.sorted_findings() if f.level != Level.INFO]
        if visible:
            self._label(body, "Ce que Safety Checker a trouvé :", "bold", bg=theme["tint"],
                        inset=110).pack(fill="x", pady=(4, 6))
        for f in visible:
            row = tk.Frame(body, bg=theme["tint"])
            row.pack(fill="x", pady=5)
            tk.Frame(row, bg=LEVEL_COLOR[f.level], width=8).pack(side="left", fill="y", padx=(0, 10))
            col = tk.Frame(row, bg=theme["tint"])
            col.pack(side="left", fill="x", expand=True)
            self._label(col, f"{LEVEL_WORD[f.level]} : {f.title}", "bold", bg=theme["tint"],
                        inset=140).pack(fill="x")
            if f.location:
                self._label(col, f"Trouvé dans : {f.location}", "small", fg=MUTED, bg=theme["tint"],
                            inset=140).pack(fill="x")
            self._label(col, f.explanation, bg=theme["tint"], inset=140).pack(fill="x", pady=(2, 0))
        if r.error:
            self._label(body, r.error, fg=MUTED, bg=theme["tint"], inset=110).pack(fill="x", pady=4)

        actions = tk.Frame(body, bg=theme["tint"])
        actions.pack(fill="x", pady=(10, 0))
        details = tk.Frame(body, bg=theme["tint"])
        toggle = self._button(actions, "Afficher les détails techniques", None)
        toggle.configure(command=lambda: self._toggle_details(details, toggle, r))
        toggle.pack(side="left")
        if r.verdict in (Verdict.DANGER, Verdict.WARNING) and os.path.exists(r.path):
            trash_btn = self._button(actions, f"Mettre à la {TRASH_NAME}", None)
            trash_btn.configure(command=lambda b=trash_btn: self.trash(r, b))
            trash_btn.pack(side="left", padx=8)

    def _toggle_details(self, frame: tk.Frame, button: FlatButton, r: FileReport) -> None:
        if frame.winfo_ismapped():
            frame.pack_forget()
            button.configure(text="Afficher les détails techniques")
            return
        if not frame.winfo_children():
            lines = [f"Fichier : {r.path}", f"Type : {r.kind}", f"Taille : {r.size} octets",
                     f"SHA-256 : {r.sha256}", f"Vérifié par : {', '.join(r.checks)}", ""]
            for f in r.sorted_findings():
                lines.append(f"[{f.level.name}] {f.title}  - {f.source}")
                if f.location:
                    lines.append(f"    dans : {f.location}")
                if f.level == Level.INFO:
                    lines.append(f"    {f.explanation}")
                for tline in (f.technical or "").splitlines()[:12]:
                    lines.append(f"    {tline}")
            text = tk.Text(frame, height=min(18, len(lines) + 1), wrap="word",
                           font=self.fonts["mono"], bg="#FFFFFF", fg=INK, relief="flat", padx=8, pady=6,
                           insertbackground=INK, selectbackground="#B3D4FC", selectforeground=INK,
                           highlightthickness=1, highlightbackground="#DADCE0")
            text.insert("1.0", "\n".join(lines))
            text.configure(state="disabled")
            text.pack(fill="x", pady=(8, 0))
        frame.pack(fill="x")
        button.configure(text="Masquer les détails techniques")

    def trash(self, r: FileReport, button: FlatButton) -> None:
        if not messagebox.askyesno(APP_NAME, f"Mettre « {r.name} » à la {TRASH_NAME} ?\n\n"
                                             f"Vous pourrez toujours le récupérer dans la {TRASH_NAME}."):
            return
        try:
            from send2trash import send2trash
            send2trash(r.path)
            button.configure(text=f"Mis à la {TRASH_NAME}", state="disabled")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Le fichier n'a pas pu être déplacé :\n{e}")

    def copy_report(self) -> None:
        text = f"Rapport {APP_NAME}\n" + "\n\n".join(report_as_text(r) for r in self.reports)
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        messagebox.showinfo(APP_NAME, "Le rapport a été copié. Vous pouvez le coller dans un "
                                      "e-mail ou un message à la personne qui vous aide avec "
                                      "votre ordinateur.")


def run(files: list[str]) -> int:
    if sys.platform.startswith("win"):
        try:  # texte net sur les écrans haute résolution
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    from . import asset_path
    icon = asset_path("icon-256.png")
    if icon:
        try:
            root._icon = tk.PhotoImage(file=icon)   # garder une référence
            root.iconphoto(True, root._icon)
        except tk.TclError:
            pass
    try:
        style = ttk.Style(root)
        if "clam" in style.theme_names() and sys.platform.startswith("linux"):
            style.theme_use("clam")
    except tk.TclError:
        pass
    app = App(root, files)
    if sys.platform == "darwin":
        # « Ouvrir avec » du Finder / glisser sur l'icône du Dock envoient un événement « ouvrir le document »
        root.createcommand("::tk::mac::OpenDocument", lambda *paths: app.start_scan(list(paths)))
    root.mainloop()
    return 0
