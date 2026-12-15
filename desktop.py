import os
from pathlib import Path
from tkinter import messagebox

from tkinterdnd2 import TkinterDnD

from app.quick import Installer

if __name__ == "__main__":
    root = TkinterDnD.Tk()
    root.withdraw()
    try:
        Installer(root, Path(os.environ["LOCALAPPDATA"]) / "IPA Desk")
        root.deiconify()
        root.mainloop()
    except Exception as exc:
        messagebox.showerror("IPA Desk", str(exc), parent=root)
        raise
