"""
Jendela utama Brankas Digital (Tkinter):
  - LoginFrame : buat brankas baru / buka brankas (dengan batas percobaan)
  - VaultFrame : daftar file + tombol tambah/ekspor/hapus/ganti password
  - App        : jendela induk, pengatur pindah layar & auto-lock
"""
import os
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from gui_modelab import ModeLabWindow
from vault_manager import Vault, VaultError, WrongPassword

DEFAULT_VAULT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "brankas_data")
MAX_ATTEMPTS = 5          # salah password 5x -> dikunci sementara
LOCKOUT_SECONDS = 30
AUTO_LOCK_SECONDS = 120   # kunci otomatis setelah 2 menit tanpa aktivitas


def format_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


# =================================================================== LOGIN
class LoginFrame(ttk.Frame):
    def __init__(self, app, message=None):
        super().__init__(app, padding=30)
        self.app = app
        self.folder_var = tk.StringVar(value=DEFAULT_VAULT_DIR)
        self.pw_var = tk.StringVar()
        self.pw2_var = tk.StringVar()
        self.status_var = tk.StringVar()

        box = ttk.Frame(self)
        box.place(relx=0.5, rely=0.5, anchor="center")

        ttk.Label(box, text="Brankas Digital", font=("Helvetica", 22, "bold")).grid(
            row=0, column=0, columnspan=3, pady=(0, 4))
        ttk.Label(box, text="Penyimpanan file terenkripsi AES-256-GCM").grid(
            row=1, column=0, columnspan=3, pady=(0, 15))
        if message:
            ttk.Label(box, text=message, foreground="#b00020").grid(
                row=2, column=0, columnspan=3, pady=(0, 10))

        ttk.Label(box, text="Folder brankas").grid(row=3, column=0, sticky="w", pady=4)
        ttk.Entry(box, textvariable=self.folder_var, width=38).grid(row=3, column=1, padx=6)
        ttk.Button(box, text="Pilih...", command=self.browse).grid(row=3, column=2)

        ttk.Label(box, textvariable=self.status_var, foreground="#555").grid(
            row=4, column=0, columnspan=3, sticky="w", pady=(0, 8))

        ttk.Label(box, text="Master password").grid(row=5, column=0, sticky="w", pady=4)
        self.pw_entry = ttk.Entry(box, textvariable=self.pw_var, show="*", width=38)
        self.pw_entry.grid(row=5, column=1, padx=6)
        ttk.Label(box, text="Ulangi password\n(hanya saat membuat baru)").grid(
            row=6, column=0, sticky="w", pady=4)
        ttk.Entry(box, textvariable=self.pw2_var, show="*", width=38).grid(row=6, column=1, padx=6)

        btns = ttk.Frame(box)
        btns.grid(row=7, column=0, columnspan=3, pady=15)
        ttk.Button(btns, text="Buka Brankas", command=self.do_unlock).pack(side="left", padx=6)
        ttk.Button(btns, text="Buat Brankas Baru", command=self.do_create).pack(side="left", padx=6)
        ttk.Button(btns, text="Mode Lab", command=lambda: ModeLabWindow(self.app)).pack(side="left", padx=6)

        self.folder_var.trace_add("write", lambda *a: self.update_status())
        self.update_status()
        self.pw_entry.focus_set()
        self.pw_entry.bind("<Return>", lambda e: self.do_unlock())

    def browse(self):
        path = filedialog.askdirectory(title="Pilih folder brankas")
        if path:
            self.folder_var.set(path)

    def update_status(self):
        if Vault(self.folder_var.get()).exists():
            self.status_var.set("Brankas ditemukan di folder ini. Masukkan password untuk membuka.")
        else:
            self.status_var.set("Belum ada brankas di folder ini. Isi password lalu klik 'Buat Brankas Baru'.")

    def do_create(self):
        pw, pw2 = self.pw_var.get(), self.pw2_var.get()
        if pw != pw2:
            messagebox.showerror("Gagal", "Password dan ulangannya tidak sama.")
            return
        vault = Vault(self.folder_var.get())
        try:
            vault.create(pw)
        except VaultError as e:
            messagebox.showerror("Gagal", str(e))
            return
        messagebox.showinfo(
            "Berhasil",
            "Brankas dibuat.\n\nPERHATIAN: jika master password lupa, file tidak bisa "
            "dipulihkan oleh siapa pun.")
        self.app.show_vault(vault)

    def do_unlock(self):
        now = time.time()
        if now < self.app.locked_until:
            sisa = int(self.app.locked_until - now) + 1
            messagebox.showwarning("Terkunci sementara", f"Terlalu banyak percobaan. Coba lagi {sisa} detik lagi.")
            return
        vault = Vault(self.folder_var.get())
        try:
            self.config(cursor="watch")
            self.update_idletasks()
            vault.unlock(self.pw_var.get())
        except WrongPassword:
            self.app.failed += 1
            if self.app.failed >= MAX_ATTEMPTS:
                self.app.failed = 0
                self.app.locked_until = time.time() + LOCKOUT_SECONDS
                messagebox.showerror("Terkunci", f"Password salah {MAX_ATTEMPTS}x. Tunggu {LOCKOUT_SECONDS} detik.")
            else:
                messagebox.showerror("Gagal", f"Password salah. Sisa percobaan: {MAX_ATTEMPTS - self.app.failed}")
            return
        except VaultError as e:
            messagebox.showerror("Gagal", str(e))
            return
        finally:
            self.config(cursor="")
        self.app.failed = 0
        self.app.show_vault(vault)


# =================================================================== VAULT
class VaultFrame(ttk.Frame):
    def __init__(self, app, vault: Vault):
        super().__init__(app, padding=10)
        self.app = app
        self.vault = vault

        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=(0, 8))
        for text, cmd in [("Tambah File", self.add_files), ("Ekspor", self.export_selected),
                          ("Hapus", self.delete_selected), ("Ganti Password", self.change_password),
                          ("Mode Lab", lambda: ModeLabWindow(self.app))]:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="Kunci", command=lambda: self.app.lock_vault()).pack(side="right")

        # status bar dipasang lebih dulu (side=bottom) agar selalu terlihat
        self.status = tk.StringVar()
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w").pack(
            side="bottom", fill="x", pady=(8, 0))

        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)
        cols = ("name", "size", "added")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", selectmode="extended")
        for col, title, width in [("name", "Nama File", 380), ("size", "Ukuran", 100), ("added", "Ditambahkan", 150)]:
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="left", fill="y")
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        files = self.vault.list_files()
        for f in files:
            self.tree.insert("", "end", iid=f["id"], values=(f["name"], format_size(f["size"]), f["added"]))
        self.status.set(f"  {len(files)} file di dalam brankas. Terkunci otomatis setelah "
                        f"{AUTO_LOCK_SECONDS // 60} menit tanpa aktivitas.")

    def add_files(self):
        paths = filedialog.askopenfilenames(title="Pilih file untuk dimasukkan ke brankas")
        if not paths:
            return
        errors = []
        for p in paths:
            try:
                self.vault.add_file(p)
            except (VaultError, OSError) as e:
                errors.append(f"{os.path.basename(p)}: {e}")
        self.refresh()
        if errors:
            messagebox.showwarning("Sebagian gagal", "\n".join(errors))
        else:
            messagebox.showinfo("Berhasil", f"{len(paths)} file dienkripsi dan disimpan.\n"
                                            "File asli di komputer tidak dihapus; hapus manual jika perlu.")

    def export_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Pilih file", "Pilih dulu file yang ingin diekspor.")
            return
        dest = filedialog.askdirectory(title="Pilih folder tujuan ekspor")
        if not dest:
            return
        errors, ok = [], 0
        for fid in sel:
            try:
                self.vault.export_file(fid, dest)
                ok += 1
            except (VaultError, OSError) as e:
                errors.append(str(e))
        msg = f"{ok} file berhasil didekripsi ke:\n{dest}"
        if errors:
            msg += "\n\nGagal:\n" + "\n".join(errors)
        messagebox.showinfo("Hasil ekspor", msg)

    def delete_selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Pilih file", "Pilih dulu file yang ingin dihapus.")
            return
        if not messagebox.askyesno("Konfirmasi", f"Hapus {len(sel)} file dari brankas? Tidak bisa dibatalkan."):
            return
        for fid in sel:
            try:
                self.vault.delete_file(fid)
            except VaultError as e:
                messagebox.showerror("Gagal", str(e))
        self.refresh()

    def change_password(self):
        old = simpledialog.askstring("Ganti Password", "Password lama:", show="*", parent=self)
        if old is None:
            return
        new = simpledialog.askstring("Ganti Password", "Password baru (min 8 karakter):", show="*", parent=self)
        if new is None:
            return
        again = simpledialog.askstring("Ganti Password", "Ulangi password baru:", show="*", parent=self)
        if new != again:
            messagebox.showerror("Gagal", "Password baru dan ulangannya tidak sama.")
            return
        try:
            self.config(cursor="watch")
            self.update_idletasks()
            self.vault.change_password(old, new)
        except VaultError as e:
            messagebox.showerror("Gagal", str(e))
            return
        finally:
            self.config(cursor="")
        messagebox.showinfo("Berhasil", "Password diganti dan semua file dienkripsi ulang.")


# ===================================================================== APP
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Brankas Digital")
        self.geometry("780x480")
        self.minsize(700, 420)

        self.vault = None
        self.current = None
        self.failed = 0
        self.locked_until = 0
        self.last_activity = time.time()

        for ev in ("<Any-KeyPress>", "<Any-Button>", "<Motion>"):
            self.bind_all(ev, self._touch, add="+")
        self.after(1000, self._check_autolock)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.show_login()

    def _touch(self, _event=None):
        self.last_activity = time.time()

    def _check_autolock(self):
        if self.vault and self.vault.is_unlocked and \
                time.time() - self.last_activity > AUTO_LOCK_SECONDS:
            self.lock_vault("Brankas dikunci otomatis karena tidak ada aktivitas.")
        self.after(1000, self._check_autolock)

    def _swap(self, frame):
        if self.current is not None:
            self.current.destroy()
        self.current = frame
        frame.pack(fill="both", expand=True)

    def show_login(self, message=None):
        self._swap(LoginFrame(self, message))

    def show_vault(self, vault):
        self.vault = vault
        self._touch()
        self._swap(VaultFrame(self, vault))

    def lock_vault(self, message=None):
        if self.vault:
            self.vault.lock()
        self.vault = None
        self.show_login(message)

    def on_close(self):
        if self.vault:
            self.vault.lock()
        self.destroy()