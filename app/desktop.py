from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from sqlalchemy.exc import IntegrityError

from .catalog import Catalog
from .preflight import limited
from .signing import inventory, remove, sign, store


class Window:
    def __init__(self, root, folder):
        self.root = root
        self.catalog = Catalog(folder)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.busy = False
        root.title("IPA Desk")
        root.geometry("860x530")
        root.minsize(720, 460)
        root.protocol("WM_DELETE_WINDOW", self.close)
        body = ttk.Frame(root, padding=20)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        ttk.Label(body, text="Сборки iOS", font=("Segoe UI", 18, "bold")).grid(
            row=0, column=0, sticky="w"
        )
        self.buttons = []

        def button(label, command, row, col):
            b = ttk.Button(body, text=label, command=command, padding=6)
            b.grid(row=row, column=col, padx=(6, 0), pady=4, sticky="ew")
            self.buttons.append(b)

        button("Добавить IPA", lambda: self.add("ipa"), 0, 2)
        self.tree = ttk.Treeview(
            body,
            columns=("name", "id", "version", "state"),
            show="headings",
            selectmode="browse",
        )
        for key, label, width in zip(
            self.tree["columns"],
            ["Приложение", "Bundle ID", "Версия", "Статус"],
            [180, 220, 100, 130],
            strict=True,
        ):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, minwidth=60)
        self.tree.grid(row=1, column=0, columnspan=3, sticky="nsew", pady=12)
        scroll = ttk.Scrollbar(body, command=self.tree.yview)
        scroll.grid(row=1, column=3, sticky="ns", pady=12)
        self.tree.configure(yscrollcommand=scroll.set)
        self.boxes = {}
        for i, (kind, label) in enumerate(
            [("cert", "Сертификат P12"), ("profile", "Профиль установки")]
        ):
            row = 2 + i * 2
            ttk.Label(body, text=label).grid(row=row, column=0, sticky="w")
            box = ttk.Combobox(body, state="readonly")
            box.grid(row=row + 1, column=0, sticky="ew")
            self.boxes[kind] = box
            button("Добавить", lambda k=kind: self.add(k), row + 1, 1)
            button("Удалить", lambda k=kind: self.delete(k), row + 1, 2)
        self.status = ttk.Label(body, wraplength=390)
        self.status.grid(row=6, column=0, sticky="w", pady=(14, 0))
        button("Подписать", self.submit, 6, 1)
        button("Сохранить IPA…", self.save, 6, 2)
        self.refresh()
        self.status.configure(
            text="Выберите сборку."
            if self.tree.get_children()
            else "Добавьте IPA, чтобы начать."
        )

    def refresh(self):
        old = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for b in self.catalog.builds():
            self.tree.insert(
                "",
                "end",
                iid=str(b.id),
                values=(
                    b.name,
                    b.bundle_id,
                    f"{b.version} ({b.build})",
                    "Подписано" if b.signed else "Исходная",
                ),
            )
        if self.tree.get_children():
            self.tree.selection_set(
                old[0]
                if old and self.tree.exists(old[0])
                else self.tree.get_children()[0]
            )
        assets = inventory(self.catalog.engine)
        for k, box in self.boxes.items():
            previous = box.get()
            values = [
                f"{a.id} · {a.label} · до {a.expires[:10]} · {a.fingerprint[:8]}"
                for a in assets
                if a.kind == k
            ]
            box.configure(values=values)
            box.set(previous if previous in values else next(iter(values), ""))

    def run(self, fn, message):
        if self.busy:
            return
        self.busy = True
        for b in self.buttons:
            b.state(["disabled"])
        self.status.configure(text="Обработка…")
        future = self.pool.submit(fn)

        def finish():
            if not future.done():
                self.root.after(50, finish)
                return
            try:
                exc = future.exception()
                if exc is not None:
                    self.status.configure(text="Операция не выполнена.")
                    reason = (
                        "Запись уже существует."
                        if isinstance(exc, IntegrityError)
                        else str(exc)
                    )
                    messagebox.showerror("IPA Desk", reason, parent=self.root)
                    return
                result = future.result()
                self.refresh()
                if isinstance(result, int) and message == "Сборка добавлена.":
                    self.tree.selection_set(str(result))
                self.status.configure(text=message)
            finally:
                self.busy = False
                for b in self.buttons:
                    b.state(["!disabled"])

        self.root.after(50, finish)

    def password(self):
        return simpledialog.askstring(
            "Сертификат", "Пароль P12", show="*", parent=self.root
        )

    def add(self, kind):
        ext = {"ipa": "*.ipa", "cert": "*.p12 *.pfx", "profile": "*.mobileprovision"}[
            kind
        ]
        name = filedialog.askopenfilename(parent=self.root, filetypes=[("Файл", ext)])
        if not name:
            return
        path = Path(name)
        if kind == "ipa":
            self.run(lambda: self.catalog.add(path), "Сборка добавлена.")
            return
        password = self.password() if kind == "cert" else None
        if kind == "cert" and not password:
            return
        self.run(
            lambda: store(
                self.catalog.engine,
                kind,
                limited(path),
                password.encode() if password else None,
            ),
            "Добавлено.",
        )

    def delete(self, kind):
        value = self.boxes[kind].get()
        if value and messagebox.askyesno("Удалить запись?", value, parent=self.root):
            self.run(
                lambda: remove(self.catalog.engine, int(value.split()[0])),
                "Запись удалена.",
            )

    def submit(self):
        selected = self.tree.selection()
        if not selected or not all(b.get() for b in self.boxes.values()):
            self.status.configure(text="Выберите IPA, сертификат и профиль.")
            return
        cid, pid = [int(self.boxes[k].get().split()[0]) for k in ("cert", "profile")]
        password = self.password()
        if password:
            self.run(
                lambda: sign(
                    self.catalog.engine,
                    self.catalog.folder,
                    int(selected[0]),
                    cid,
                    pid,
                    password.encode(),
                ),
                "Подпись проверена. Сохраните IPA.",
            )

    def save(self):
        selected = self.tree.selection()
        if not selected:
            return
        dest = filedialog.asksaveasfilename(
            parent=self.root,
            initialfile="signed.ipa",
            defaultextension=".ipa",
            filetypes=[("IPA", "*.ipa")],
        )
        if dest:
            self.run(
                lambda: self.catalog.export(int(selected[0]), Path(dest)),
                "Подписанный IPA сохранён.",
            )

    def close(self):
        if not self.busy:
            self.pool.shutdown()
            self.catalog.engine.dispose()
            self.root.destroy()
