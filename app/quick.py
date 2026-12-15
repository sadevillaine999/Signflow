import plistlib
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from tkinter import BooleanVar, Toplevel, filedialog, simpledialog, ttk
from zipfile import ZipFile

from sqlalchemy import text
from tkinterdnd2 import DND_FILES

from . import certificates, history, usb, vault
from .apple import Session
from .catalog import Catalog
from .desktop import Window
from .limits import check_usb_entries
from .preflight import check
from .signing import sign
from .verify import cms_data


def prepare(catalog, source, udid, expected=None):
    bid, path, meta = history.archive(catalog, source, expected)
    with catalog.engine.connect() as conn:
        assets = conn.execute(
            text("SELECT * FROM signing_assets ORDER BY expires DESC")
        ).all()
    for p in assets:
        if p.kind != "profile":
            continue
        data = plistlib.loads(cms_data(p.payload))
        if not data.get("ProvisionsAllDevices") and udid not in data.get(
            "ProvisionedDevices", []
        ):
            continue
        for der in data["DeveloperCertificates"]:
            for c in assets:
                if c.kind == "cert" and c.fingerprint == sha256(der).hexdigest():
                    try:
                        check(meta.bundle_id, der, p.payload)
                    except ValueError:
                        continue
                    return bid, meta, path, (bid, c.id, p.id, c.fingerprint)
    with ZipFile(path) as archive:
        if not any(
            n.endswith(".app/_CodeSignature/CodeResources") for n in archive.namelist()
        ):
            raise ValueError(
                "Для этой сборки нужна подпись. Откройте настройки и добавьте данные разработчика."
            )
    return bid, meta, path, None


class Login(simpledialog.Dialog):
    def body(self, parent):
        body = ttk.Frame(parent, padding=16)
        body.pack()
        ttk.Label(body, text="Apple ID", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(
            body,
            text="Вход для подписи приложений. Используется неофициальный клиент и внешний сервис Anisette (ani.iloader.app).",
            wraplength=345,
        ).pack(anchor="w", pady=8)
        ttk.Label(body, text="Электронная почта").pack(anchor="w")
        self.email = ttk.Entry(body, width=46)
        self.email.pack(fill="x", pady=5)
        ttk.Label(body, text="Пароль Apple ID").pack(anchor="w")
        self.secret = ttk.Entry(body, show="●")
        self.secret.pack(fill="x", pady=5)
        self.remember = BooleanVar(master=self, value=True)
        ttk.Checkbutton(
            body, text="Запомнить вход на этом компьютере", variable=self.remember
        ).pack(anchor="w")
        ttk.Label(
            body,
            text="Windows защитит токен сеанса. Пароль не сохраняется. При установке могут быть зарегистрированы устройство, сертификат и идентификатор приложения.",
            wraplength=345,
        ).pack(anchor="w", pady=6)
        return self.email

    def buttonbox(self):
        bar = ttk.Frame(self, padding=10)
        bar.pack(fill="x")
        ttk.Button(bar, text="Войти", command=self.ok).pack(side="right")
        ttk.Button(bar, text="Отмена", command=self.cancel).pack(side="right", padx=8)
        self.bind("<Return>", self.ok)
        self.bind("<Escape>", self.cancel)

    def validate(self):
        return bool(self.email.get().strip() and self.secret.get())

    def apply(self):
        self.result = {
            "email": self.email.get().strip(),
            "password": self.secret.get(),
            "remember": self.remember.get(),
        }
        self.secret.delete(0, "end")


class Installer:
    def __init__(self, root, folder):
        self.root = root
        self.catalog = Catalog(folder)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.phone = self.path = self.settings = None
        self.probe = usb.DeviceProbe()
        self.passwords = {}
        self.busy = False
        root.title("IPA Desk")
        self.session = None
        self.auth_file = folder / "session.bin"
        root.geometry("680x600")
        root.minsize(560, 510)
        root.protocol("WM_DELETE_WINDOW", self.close)
        body = ttk.Frame(root, padding=24)
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        ttk.Label(body, text="Установка на iPhone", font=("Segoe UI", 17, "bold")).grid(
            row=0, column=0, sticky="w"
        )
        self.options = ttk.Button(body, text="Настройки", command=self.advanced)
        self.options.grid(row=0, column=1)
        self.connection = ttk.Label(body, text="Поиск iPhone…", wraplength=415)
        self.account = ttk.Button(
            body, text="Войти с Apple ID", command=self.login, padding=9
        )
        self.account.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(16, 0))
        self.connection.grid(row=2, column=0, columnspan=2, sticky="w", pady=16)
        self.cert_check = ttk.Button(
            body, text="Сертификаты", command=self.check_certificates
        )
        self.cert_check.grid(row=2, column=1, sticky="e")
        self.cert_check.grid_remove()
        self.choose = ttk.Button(
            body,
            text="Перетащите IPA сюда или выберите файл…",
            command=self.pick,
            padding=18,
        )
        self.choose.grid(row=3, column=0, columnspan=2, sticky="ew")
        self.action = ttk.Button(
            body, text="Установить", command=self.start, padding=12, state="disabled"
        )
        self.action.grid(row=4, column=0, columnspan=2, sticky="ew", pady=10)
        self.status = ttk.Label(body, wraplength=425)
        self.status.grid(row=5, column=0, columnspan=2, sticky="w")
        body.rowconfigure(7, weight=1)
        ttk.Label(body, text="История установок", font=("Segoe UI", 12, "bold")).grid(
            row=6, column=0, sticky="w", pady=12
        )
        self.renew = ttk.Button(
            body, text="Переподписать", command=self.resign, state="disabled"
        )
        self.renew.grid(row=6, column=1, sticky="e")
        self.log = ttk.Treeview(
            body,
            columns=("name", "date", "expires"),
            show="headings",
            selectmode="browse",
            height=5,
        )
        for col, title, width in (
            ("name", "Приложение", 210),
            ("date", "Установлено", 145),
            ("expires", "Профиль до", 145),
        ):
            self.log.heading(col, text=title)
            self.log.column(col, width=width, minwidth=90)
        self.log.grid(row=7, column=0, columnspan=2, sticky="nsew")
        self.log.bind("<<TreeviewSelect>>", lambda _: self.update())
        self.refresh_log()
        if hasattr(root, "drop_target_register"):
            for widget in (root, self.choose):
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", self.drop)
        self.poll()
        try:
            saved = vault.load(self.auth_file)
        except (ValueError, OSError) as exc:
            self.status.configure(text=str(exc))
        else:
            if saved:
                self.login(saved)

    def refresh_log(self):
        self.rows = {str(r.id): r for r in history.entries(self.catalog)}
        self.log.delete(*self.log.get_children())
        for key, row in self.rows.items():
            self.log.insert(
                "",
                "end",
                iid=key,
                values=(
                    f"{row.name} {row.version} ({row.build})",
                    history.date_label(row.created_at + "+00:00"),
                    history.date_label(row.expires),
                ),
            )

    def resign(self):
        row = self.rows[self.log.selection()[0]]
        if not self.phone or history.fingerprint(self.phone["Udid"]) != row.device:
            self.status.configure(
                text="Подключите iPhone, на который ставили эту сборку."
            )
            return
        if row.team and (not self.session or row.team != self.session.team):
            self.status.configure(
                text="Войдите в команду Apple, которая подписала эту сборку."
            )
            return
        self.start(row)

    def drop(self, event):
        paths = self.root.tk.splitlist(event.data)
        if (
            self.busy
            or len(paths) != 1
            or Path(paths[0]).suffix.lower() != ".ipa"
            or not Path(paths[0]).is_file()
        ):
            self.status.configure(text="Перетащите один файл IPA.")
            return "refuse_drop"
        self.select_path(paths[0])
        return "copy"

    def logout(self, forget=False):
        if self.session:
            self.session.close()
            self.session = None
        self.passwords.clear()
        self.account.configure(text="Войти с Apple ID")
        self.cert_check.grid_remove()
        if forget:
            try:
                self.auth_file.unlink(missing_ok=True)
            except OSError:
                self.status.configure(
                    text="Не удалось удалить сохранённый сеанс Windows."
                )
                return False
        return True

    def login(self, saved=None):
        if self.session:
            if self.logout(forget=True):
                self.status.configure(text="Сеанс завершён.")
            return
        request = saved or Login(self.root, "Вход в Apple ID").result
        if not request:
            return
        try:
            self.session = Session()
        except OSError:
            self.status.configure(text="Не удалось запустить компонент входа.")
            return
        email = request["email"]
        remember = request.pop("remember", saved is not None)
        previous = request.get("team")
        self.busy = True
        self.update()

        def finish(message):
            self.busy = False
            self.status.configure(text=message)
            self.update()

        def send(data):
            self.status.configure(text="Подключаемся к Apple…")

            def work():
                try:
                    return self.session.exchange(data)
                finally:
                    data.clear()

            self.async_call(work, received)

        def received(job):
            if job.exception():
                removed = self.logout(forget=saved is not None)
                finish(
                    str(job.exception())
                    if removed
                    else "Не удалось удалить сохранённый сеанс Windows."
                )
                return
            event = job.result()
            if event["event"] == "ready" and event.get("team"):
                self.account.configure(text=f"{email}   ·   Выйти")
                try:
                    if remember and event.get("resume"):
                        vault.save(
                            self.auth_file, email, event["resume"], event["team"]
                        )
                    else:
                        self.auth_file.unlink(missing_ok=True)
                except OSError:
                    finish("Вход выполнен. Не удалось сохранить сеанс.")
                    return
                finish("Аккаунт подключён. Команда " + event["team"])
                return
            if event["event"] == "code":
                prompt = (
                    "Введите 6 цифр из SMS"
                    if event.get("sms")
                    else "Введите 6 цифр с доверенного устройства"
                )
                code = simpledialog.askstring(
                    "Подтверждение Apple ID", prompt, parent=self.root, show="*"
                )
                while code and not (
                    len(code) == 6 and code.isascii() and code.isdigit()
                ):
                    code = simpledialog.askstring(
                        "Подтверждение Apple ID",
                        "Нужны ровно 6 цифр",
                        parent=self.root,
                        show="*",
                    )
                if code:
                    send({"code": code})
                    return
            if event["event"] == "teams":
                items = event["items"]
                if previous and any(item["id"] == previous for item in items):
                    send({"team": previous})
                    return
                options = "\n".join(
                    f"{i}. {item['name'] or item['id']}"
                    for i, item in enumerate(items, 1)
                )
                index = simpledialog.askinteger(
                    "Команда разработчика",
                    "Введите номер команды\n" + options,
                    minvalue=1,
                    maxvalue=len(items),
                    parent=self.root,
                )
                if index:
                    send({"team": items[index - 1]["id"]})
                    return
            self.logout(forget=saved is not None)
            finish("Вход отменён.")

        send(request)

    def check_certificates(self, action="list", value=None):
        if self.busy or not self.session:
            return
        self.busy = True
        self.update()
        self.status.configure(text="Проверяем сертификаты команды…")

        def work():
            if action == "revoke":
                self.session.revoke_certificate(value)
            elif action == "clear":
                self.session.clear_pending(value)
            else:
                return self.session.certificates()

        def finish(job):
            self.busy = False
            if job.exception():
                if not self.session.team:
                    self.logout()
                message = str(job.exception())
            elif action == "revoke":
                message = "Сертификат отозван. Можно повторить установку."
            elif action == "clear":
                message = "Ожидание сброшено. Новый запрос пока не отправлен."
            else:
                certificates.show(self.root, job.result(), self.check_certificates)
                message = ""
            self.status.configure(text=message)
            self.update()

        self.async_call(work, finish)

    def advanced(self):
        if self.settings and self.settings.winfo_exists():
            self.settings.lift()
            return
        self.settings = Toplevel(self.root)
        Window(self.settings, self.catalog.folder)
        self.settings.title("Настройки подписи и каталог")
        self.settings.grab_set()

    def pick(self):
        name = filedialog.askopenfilename(
            parent=self.root, filetypes=[("IPA", "*.ipa")]
        )
        if name:
            self.select_path(name)

    def select_path(self, name):
        self.path = Path(name)
        self.choose.configure(text=self.path.name[:52])
        self.status.configure(text="")
        self.update()

    def update(self):
        if self.session and self.session.team:
            self.cert_check.grid()
        else:
            self.cert_check.grid_remove()
        self.renew.configure(
            state="normal"
            if self.log.selection() and self.phone and not self.busy
            else "disabled"
        )
        self.action.configure(
            state="normal" if self.path and self.phone and not self.busy else "disabled"
        )
        for b in (self.choose, self.options, self.account, self.cert_check):
            b.configure(state="disabled" if self.busy else "normal")

    def async_call(self, work, done):
        job = self.pool.submit(work)

        def finish():
            if not job.done():
                self.root.after(100, finish)
                return
            done(job)

        self.root.after(100, finish)

    def poll(self):
        def result(job):
            self.phone = None if job.exception() else job.result()
            label = "Подключите iPhone по USB, разблокируйте и нажмите «Доверять» на телефоне."
            if job.exception():
                label = str(job.exception())
            elif self.phone:
                label = f"iPhone подключён по USB · iOS {self.phone['ProductVersion']}"
            self.connection.configure(text=label)
            self.update()
            self.root.after(3000, self.poll)

        if self.busy:
            self.root.after(2000, self.poll)
        else:
            self.async_call(self.probe, result)

    def start(self, row=None):
        if self.busy:
            return
        source = self.catalog.folder / row.file_name if row else self.path
        expected = row.sha256 if row else None
        udid = self.phone["Udid"]
        self.busy = True
        self.update()
        self.status.configure(text="Проверяем сборку…")

        def end(message):
            self.refresh_log()
            self.status.configure(text=message)
            self.busy = False
            self.update()

        def ready(job):
            if job.exception():
                end(str(job.exception()))
                return
            bid, meta, path, pair = job.result()
            if row and not pair:
                end(
                    "Для переподписи войдите в Apple ID или добавьте подходящий профиль."
                )
                return
            password = None
            if pair:
                password = self.passwords.get(pair[3]) or simpledialog.askstring(
                    "Подпись",
                    "Пароль разработчика на этот сеанс",
                    show="*",
                    parent=self.root,
                )
                if not password:
                    end("Установка отменена.")
                    return
            self.status.configure(
                text="Устанавливаем приложение. Оставьте iPhone подключённым."
            )

            def send():
                output = (
                    sign(
                        self.catalog.engine,
                        self.catalog.folder,
                        *pair[:3],
                        password.encode(),
                    )
                    if pair
                    else path
                )
                with ZipFile(output) as ipa:
                    check_usb_entries(ipa)
                usb.install(udid, output, meta)
                history.record(
                    self.catalog, bid, udid, None, history.expiration(output)
                )

            def complete(task):
                if task.exception():
                    if pair:
                        self.passwords.pop(pair[3], None)
                    end(str(task.exception()))
                else:
                    if pair:
                        self.passwords[pair[3]] = password
                    end(f"{meta.name} {meta.version} установлено на iPhone.")

            self.async_call(send, complete)

        if self.session and (row is None or row.team):
            self.status.configure(text="Подписываем и устанавливаем приложение…")

            def installed(job):
                if job.exception():
                    if not self.session.team:
                        self.logout()
                    end(str(job.exception()))
                    return
                meta = job.result()
                end(f"{meta.name} {meta.version} установлено на iPhone.")

            def apple_install():
                bid, path, _ = history.archive(self.catalog, source, expected)
                meta, expires = self.session.install(path, udid)
                history.record(self.catalog, bid, udid, self.session.team, expires)
                return meta

            self.async_call(apple_install, installed)
        else:
            self.async_call(
                lambda: prepare(self.catalog, source, udid, expected), ready
            )

    def close(self):
        if not self.busy:
            self.logout()
            self.passwords.clear()
            self.pool.shutdown(wait=False, cancel_futures=True)
            self.catalog.engine.dispose()
            self.root.destroy()
