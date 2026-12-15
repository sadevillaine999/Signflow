from datetime import datetime
from tkinter import Toplevel, messagebox, ttk


def date(seconds):
    return datetime.fromtimestamp(seconds).strftime("%d.%m.%Y")


def show(parent, data, change):
    window = Toplevel(parent)
    window.title("Сертификаты разработки")
    window.transient(parent)
    window.grab_set()
    body = ttk.Frame(window, padding=18)
    body.pack(fill="both", expand=True)
    if data["matched"]:
        detail = "Есть сертификат с подходящим ключом."
    elif data["key"]:
        detail = "Ни один действующий сертификат не подходит к сохранённому ключу."
    else:
        detail = "Ключ для этого аккаунта на компьютере не найден."
    ttk.Label(body, text=detail, wraplength=520).pack(anchor="w")
    table = ttk.Treeview(
        body,
        columns=("machine", "issued", "expires", "serial"),
        show="headings",
        height=5,
        selectmode="browse",
    )
    for name, title, width in (
        ("machine", "Компьютер", 180),
        ("issued", "Действует с", 110),
        ("expires", "Действует до", 110),
        ("serial", "Номер", 100),
    ):
        table.heading(name, text=title)
        table.column(name, width=width)
    for i, item in enumerate(data["items"]):
        table.insert(
            "",
            "end",
            iid=str(i),
            values=(
                item["machine"] or "Не указан",
                date(item["issued"]),
                date(item["expires"]),
                (item["serial"] or "")[-8:],
            ),
        )
    table.pack(fill="both", expand=True, pady=14)

    def selected():
        rows = table.selection()
        return data["items"][int(rows[0])] if rows else None

    def revoke():
        item = selected()
        if not item or not item["serial"]:
            return
        if messagebox.askyesno(
            "Отозвать сертификат?",
            f"Сертификат {item['serial']} от {date(item['issued'])}.\n\n"
            "Отзыв необратим. Приложения, подписанные этим сертификатом, могут перестать работать на всех устройствах команды. Отозвать его?",
            parent=window,
            default="no",
            icon="warning",
        ):
            window.destroy()
            change("revoke", item["serial"])

    def clear():
        if messagebox.askyesno(
            "Сбросить ожидание?",
            "Apple пока не вернула подходящий сертификат. Если прошлый запрос ещё обрабатывается, следующая установка может занять дополнительное место. Разрешить новый запрос при следующей установке?",
            parent=window,
            default="no",
            icon="warning",
        ):
            window.destroy()
            change("clear", data["pending"])

    def update_selection(_):
        item = selected()
        button.configure(state="normal" if item and item["serial"] else "disabled")

    button = ttk.Button(
        body, text="Отозвать выбранный", command=revoke, state="disabled"
    )
    button.pack(side="left")
    table.bind("<<TreeviewSelect>>", update_selection)
    if data["pending"] and not data["matched"]:
        ttk.Button(body, text="Сбросить ожидание", command=clear).pack(
            side="left", padx=8
        )
    ttk.Button(body, text="Закрыть", command=window.destroy).pack(side="right")
