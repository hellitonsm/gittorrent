"""GitTorrent desktop client. Embedded by the Rust 'gui' command."""
import argparse
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, font, messagebox, ttk


def take_password(field):
    try:
        return bytearray(field.get(), "utf-8")
    finally:
        field.delete(0, "end")


class Desktop:
    def __init__(self, root, binary):
        self.root, self.binary = root, binary
        self.worker = ThreadPoolExecutor(max_workers=1)
        self.busy = False
        self.secret = bytearray()
        self.repo = None
        self.state = {}
        root.title("GitTorrent")
        root.geometry("810x610")
        root.minsize(720, 550)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        family = next((f for f in ("Inter", "DM Sans", "Segoe UI", "DejaVu Sans")
                       if f in font.families()), "TkDefaultFont")
        self.face = family
        style.configure(".", font=(family, 10), background="#f6f7f4", foreground="#21352f")
        style.configure("TButton", padding=(12, 7))
        style.configure("Primary.TButton", background="#175b47", foreground="white")
        style.map("Primary.TButton", background=[("active", "#104937")])
        style.configure("Title.TLabel", font=(family, 22, "bold"))
        style.configure("Muted.TLabel", foreground="#53685e")
        bar = tk.Frame(root, bg="#18392e", padx=25, pady=12)
        bar.pack(fill="x")
        tk.Label(bar, text="GitTorrent", bg="#18392e", fg="white",
                 font=(family, 15, "bold")).pack(side="left")
        self.lock = ttk.Button(bar, text="Bloquear", command=self.lock_profile)
        self.body = ttk.Frame(root, padding=(28, 22))
        self.body.pack(fill="both", expand=True)
        self.note = tk.StringVar()
        ttk.Separator(root).pack(fill="x")
        ttk.Label(root, textvariable=self.note, padding=(25, 9), style="Muted.TLabel").pack(fill="x")
        self.run("Lendo perfil…", lambda: self.call(["profile", "status"]), self.start)

    def call(self, args, cwd=None, secret=None):
        proc = subprocess.run([self.binary, *args], cwd=cwd, input=secret if secret is not None else b"",
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout.decode("utf-8", "replace")).strip()
        if proc.returncode:
            raise ValueError(output or "O comando terminou sem concluir a operação.")
        return output

    def clear_secret(self):
        self.secret[:] = bytes(len(self.secret))
        self.secret = bytearray()

    def call_with_candidate(self, args, candidate):
        try:
            return self.call(args, secret=candidate)
        except BaseException:
            candidate[:] = bytes(len(candidate))
            raise

    def run(self, label, work, success):
        if self.busy:
            return
        self.busy = True
        self.note.set(label)
        # Disable navigation and form edits while an operation is in flight.
        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)
        controls = [w for w in descendants(self.root)
                    if isinstance(w, (ttk.Button, ttk.Entry, ttk.Checkbutton))
                    and not w.instate(["disabled"])]
        for widget in controls:
            widget.state(["disabled"])
        future = self.worker.submit(work)

        def finish():
            if not future.done():
                self.root.after(80, finish)
                return
            self.busy = False
            for widget in controls:
                if widget.winfo_exists():
                    widget.state(["!disabled"])
            self.note.set("")
            try:
                success(future.result())
            except (OSError, ValueError, KeyError) as exc:
                self.note.set("Operação não concluída.")
                messagebox.showerror("GitTorrent", str(exc), parent=self.root)
        self.root.after(30, finish)

    def close(self):
        if self.busy:
            self.root.bell()
            return
        self.clear_secret()
        self.worker.shutdown(wait=False)
        self.root.destroy()

    def page(self, title):
        for widget in self.body.winfo_children():
            widget.destroy()
        ttk.Label(self.body, text=title, style="Title.TLabel").pack(anchor="w", pady=(0, 15))

    def entry(self, label, value="", hidden=False):
        ttk.Label(self.body, text=label).pack(anchor="w", pady=(8, 3))
        widget = ttk.Entry(self.body, show="•" if hidden else "", exportselection=not hidden)
        widget.insert(0, value)
        widget.pack(fill="x", ipady=4)
        return widget

    def button(self, text, action, primary=False, parent=None):
        widget = ttk.Button(parent or self.body, text=text, command=action,
                            style="Primary.TButton" if primary else "TButton")
        if parent:
            widget.pack(side="left", padx=(0, 6))
        else:
            widget.pack(anchor="w", pady=10)
        return widget

    def start(self, payload):
        self.profile = json.loads(payload)
        if not self.profile["exists"]:
            self.setup()
        elif self.profile["encrypted"]:
            self.lock_profile()
        else:
            self.home()

    def setup(self):
        self.page("Crie sua chave local")
        ttk.Label(self.body, text="A chave principal protege as identidades dos seus repositórios. "
                  "Guarde uma cópia deste arquivo após a criação.", wraplength=650).pack(anchor="w")
        ttk.Label(self.body, text=self.profile["path"], style="Muted.TLabel").pack(anchor="w", pady=6)
        password = self.entry("Senha", hidden=True)
        confirm = self.entry("Repita a senha", hidden=True)
        password.focus()
        def create():
            secret = take_password(password)
            try:
                confirmation = take_password(confirm)
            except BaseException:
                secret[:] = bytes(len(secret))
                raise
            matches = bool(secret) and secret == confirmation
            confirmation[:] = bytes(len(confirmation))
            if not matches:
                secret[:] = bytes(len(secret))
                messagebox.showerror("Senha", "Preencha as duas senhas com o mesmo valor.")
                return
            def ready(_):
                self.profile.update(exists=True, encrypted=True)
                self.clear_secret()
                self.secret = secret
                self.home()
            self.run("Criando chave local…",
                     lambda: self.call_with_candidate(["profile", "create"], secret), ready)
        self.button("Criar chave e continuar", create, True)

    def lock_profile(self):
        self.clear_secret()
        self.lock.pack_forget()
        self.page("Desbloqueie sua chave")
        field = self.entry("Senha da chave principal", hidden=True)
        field.focus()
        def unlock():
            secret = take_password(field)
            def ready(_):
                self.clear_secret()
                self.secret = secret
                self.home()
            self.run("Desbloqueando…", lambda: self.call_with_candidate(["profile", "unlock"], secret), ready)
        self.button("Desbloquear", unlock, True)
        field.bind("<Return>", lambda _: unlock())

    def home(self):
        if self.profile["encrypted"]:
            self.lock.pack(side="right")
        self.page(self.repo.name if self.repo else "Repositórios")
        row = ttk.Frame(self.body)
        row.pack(fill="x")
        self.button("Novo repositório", lambda: self.new(False), not self.repo, row)
        self.button("Abrir pasta…", self.open_repo, parent=row)
        self.button("Fazer fork", lambda: self.new(True), parent=row)
        if not self.repo:
            ttk.Label(self.body, text="Abra um repositório para fazer commits e criar pull requests.",
                      style="Muted.TLabel").pack(anchor="w", pady=22)
            return
        ttk.Label(self.body, text=str(self.repo), style="Muted.TLabel",
                  wraplength=655).pack(anchor="w", pady=(18, 2))
        addr = ttk.Entry(self.body)
        addr.insert(0, self.state["address"])
        addr.configure(state="readonly")
        addr.pack(fill="x")
        head = self.state["head"]
        ttk.Label(self.body, text=("HEAD  " + head[:12] if head else "Sem commits"),
                  style="Muted.TLabel").pack(anchor="w", pady=5)
        ttk.Separator(self.body).pack(fill="x", pady=10)
        message = self.entry("Mensagem do commit")
        def commit():
            msg = message.get().strip()
            if not msg:
                message.focus()
                return
            def refresh(_):
                self.open_path(self.repo, "Commit assinado.")
            self.run("Assinando commit…",
                     lambda: self.call(["commit", "--message=" + msg], self.repo, self.secret), refresh)
        self.button("Fazer commit", commit, True)
        target = self.entry("Repositório de destino do pull request", self.state["upstream"] or "")
        pr = self.button("Criar pull request…", lambda: self.pull_request(target.get().strip()))
        if not head:
            pr.state(["disabled"])

    def open_repo(self):
        path = filedialog.askdirectory(title="Abrir repositório GitTorrent", mustexist=True)
        if path:
            self.open_path(Path(path))

    def open_path(self, path, notice=""):
        def opened(payload):
            self.state = json.loads(payload)
            self.repo = path
            self.home()
            self.note.set(notice)
        self.run("Abrindo repositório…", lambda: self.call(["status", "--json"], path), opened)

    def new(self, fork):
        self.page("Fazer fork" if fork else "Novo repositório")
        if fork:
            source = self.entry("Origem (pasta, arquivo de commit ou endereço P2P)",
                                str(self.repo) if self.repo else "")
            def pick_source(folder):
                path = (filedialog.askdirectory(title="Repositório de origem") if folder else
                        filedialog.askopenfilename(title="Commit assinado", filetypes=[("Commit JSON", "*.json")]))
                if path:
                    source.delete(0, "end")
                    source.insert(0, path)
            row = ttk.Frame(self.body)
            row.pack(anchor="w", pady=5)
            self.button("Escolher pasta…", lambda: pick_source(True), parent=row)
            self.button("Escolher commit…", lambda: pick_source(False), parent=row)
        name = self.entry("Nome da nova pasta")
        name.focus()
        parent = self.entry("Criar dentro de", str(self.repo.parent if self.repo else Path.home()))
        def pick_parent():
            path = filedialog.askdirectory(title="Pasta de destino", mustexist=True)
            if path:
                parent.delete(0, "end")
                parent.insert(0, path)
        self.button("Escolher destino…", pick_parent)
        def submit():
            part = name.get().strip()
            if not part or part in (".", "..") or Path(part).name != part:
                messagebox.showerror("Pasta inválida", "Informe apenas o nome da nova pasta.")
                return
            directory = Path(parent.get()).expanduser()
            if not directory.is_absolute() or not directory.is_dir():
                messagebox.showerror("Destino inválido", "Selecione uma pasta de destino existente.")
                return
            out = directory / part
            if fork and not source.get().strip():
                source.focus()
                return
            args = (["fork", "--out", str(out), "--", source.get().strip()] if fork
                    else ["new", "--", str(out)])
            self.run("Criando fork…" if fork else "Criando repositório…",
                     lambda: self.call(args, secret=self.secret),
                     lambda _: self.open_path(out, "Fork criado." if fork else "Repositório criado."))
        row = ttk.Frame(self.body)
        row.pack(anchor="w", pady=10)
        self.button("Criar fork" if fork else "Criar repositório", submit, True, row)
        self.button("Voltar", self.home, parent=row)

    def pull_request(self, target):
        if not target:
            messagebox.showinfo("Pull request", "Informe o endereço do repositório de destino.")
            return
        out = filedialog.asksaveasfilename(title="Salvar pull request assinado",
                    initialdir=self.repo.parent, initialfile="pr_" + self.state["head"][:16] + ".json",
                    defaultextension=".json", filetypes=[("Pull request", "*.json")])
        if not out:
            return
        if ".p2pgit" in [part.lower() for part in Path(out).resolve().parts]:
            messagebox.showerror("Destino inválido", "Salve o PR fora dos metadados do GitTorrent.")
            return
        def done(output):
            self.note.set("Pull request salvo.")
            messagebox.showinfo("Pull request", output or f"Salvo em {out}", parent=self.root)
        self.run("Criando pull request…", lambda: self.call(
            ["create-pr", "--out", out, "--", target], self.repo, self.secret), done)


def resolve_binary(explicit=None):
    if explicit:
        candidates = [Path(explicit).expanduser()]
    else:
        script = globals().get("__file__")
        repository = Path(script).resolve().parent.parent if script else None
        name = "git_torrent.exe" if os.name == "nt" else "git_torrent"
        candidates = ([repository / "target" / mode / name for mode in ("debug", "release")]
                      if repository else [])
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
    installed = shutil.which(explicit or "git_torrent")
    if installed:
        return str(Path(installed).resolve())
    raise FileNotFoundError(
        f"Binário GitTorrent não encontrado{': ' + explicit if explicit else ''}. "
        "Compile o repositório com 'cargo build --features network' "
        "ou informe o caminho com 'python desktop.py /caminho/git_torrent'."
    )


def main():
    parser = argparse.ArgumentParser(description="Interface gráfica do GitTorrent")
    parser.add_argument("binary", nargs="?", help="Caminho opcional do binário git_torrent")
    args = parser.parse_args()
    try:
        binary = resolve_binary(args.binary)
    except FileNotFoundError as exc:
        parser.error(str(exc))
    root = tk.Tk()
    Desktop(root, binary)
    root.mainloop()


if __name__ == "__main__":
    main()
