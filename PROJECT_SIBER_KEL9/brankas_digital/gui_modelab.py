"""
Jendela "Mode Lab" (Tkinter) hanya berisi tampilan sedangkan untuk semua hitungan ada di mode_lab.py.
Tab 1: simulator mini cipher 4-bit.
Tab 2: demo gambar AES (ECB vs CBC vs CTR).
"""
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from PIL import Image, ImageTk

import mode_lab

THUMB = 210   # ukuran tampilan gambar (piksel)


class ModeLabWindow(tk.Toplevel):
    def __init__(self, master):
        super().__init__(master)
        self.title("Mode Lab: ECB vs CBC vs CTR")
        self.geometry("1000x620")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_mini = ttk.Frame(nb, padding=12)
        self.tab_img = ttk.Frame(nb, padding=12)
        nb.add(self.tab_mini, text="Mini Cipher 4-bit")
        nb.add(self.tab_img, text="Demo Gambar (AES)")

        self._build_mini()
        self._build_image()

    # ------------------------------------------------------------- TAB 1
    def _build_mini(self):
        f = self.tab_mini
        self.mode_var = tk.StringVar(value="ECB")
        self.plain_var = tk.StringVar(value="10100010001110101001")
        self.key_var = tk.StringVar(value="1011")
        self.iv_var = tk.StringVar(value="0000")
        self.ctr_var = tk.StringVar(value="0001")

        ttk.Label(f, text="Fungsi enkripsi: E_K(P) = (P XOR K) lalu geser kiri 1 bit (wrapping)",
                  font=("Helvetica", 11, "bold")).grid(row=0, column=0, columnspan=4,sticky="w", pady=(0, 10))
        rows = [("Mode", None), ("Plainteks (bit)", self.plain_var), ("Kunci (4 bit)", self.key_var),
                ("IV untuk CBC (4 bit)", self.iv_var), ("Counter awal CTR (4 bit)", self.ctr_var)]
        for i, (text, var) in enumerate(rows, start=1):
            ttk.Label(f, text=text).grid(row=i, column=0, sticky="w", pady=3)
            if var is None:
                cb = ttk.Combobox(f, textvariable=self.mode_var, values=["ECB", "CBC", "CTR"],
                                  state="readonly", width=10)
                cb.grid(row=i, column=1, sticky="w")
                cb.bind("<<ComboboxSelected>>", lambda e: self._fill_example())
            else:
                ttk.Entry(f, textvariable=var, width=40).grid(row=i, column=1, sticky="w")

        btns = ttk.Frame(f)
        btns.grid(row=6, column=0, columnspan=4, sticky="w", pady=10)
        ttk.Button(btns, text="Isi contoh", command=self._fill_example).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Hitung", command=self._run_mini).pack(side="left")

        self.out = tk.Text(f, height=16, width=110, state="disabled", font=("Courier", 10))
        self.out.grid(row=7, column=0, columnspan=4, sticky="nsew")
        f.rowconfigure(7, weight=1)
        f.columnconfigure(3, weight=1)

    def _fill_example(self):
        # CTR di slide memakai plainteks 8 bit; ECB dan CBC memakai 20 bit
        self.plain_var.set("10100010" if self.mode_var.get() == "CTR" else "10100010001110101001")

    def _run_mini(self):
        mode, plain, key = self.mode_var.get(), self.plain_var.get(), self.key_var.get()
        try:
            if mode == "ECB":
                res = mode_lab.mini_ecb(plain, key)
            elif mode == "CBC":
                res = mode_lab.mini_cbc(plain, key, self.iv_var.get())
            else:
                res = mode_lab.mini_ctr(plain, key, self.ctr_var.get())
        except ValueError as e:
            messagebox.showerror("Input tidak valid", str(e), parent=self)
            return
        text = "\n".join(res["steps"])
        text += f"\n\nCipherteks (bit): {res['cipher_bits']}\nCipherteks (hex): {res['cipher_hex']}"
        self.out.config(state="normal")
        self.out.delete("1.0", "end")
        self.out.insert("end", text)
        self.out.config(state="disabled")

    # ------------------------------------------------------------- TAB 2
    def _build_image(self):
        f = self.tab_img
        self.original = mode_lab.make_sample_image()
        self._photos = []        # simpan referensi PhotoImage agar tidak hilang

        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Button(top, text="Pilih gambar...", command=self._pick_image).pack(side="left", padx=(0, 8))
        ttk.Button(top, text="Pakai gambar contoh", command=self._use_sample).pack(side="left", padx=(0, 8))
        ttk.Button(top, text="Enkripsi dengan AES-256", command=self._run_image).pack(side="left")

        self.grid_frame = ttk.Frame(f)
        self.grid_frame.pack(pady=15)
        self.slots = {}
        for col, name in enumerate(["Asli", "ECB", "CBC", "CTR"]):
            lbl = ttk.Label(self.grid_frame)
            lbl.grid(row=0, column=col, padx=6)
            cap = ttk.Label(self.grid_frame, text=name, font=("Helvetica", 11, "bold"))
            cap.grid(row=1, column=col)
            self.slots[name] = (lbl, cap)

        self.info = ttk.Label(f, justify="left", wraplength=940, text="Klik 'Enkripsi' untuk melihat perbedaannya. Pada ECB, blok yang sama "
        "menghasilkan cipherteks yang sama sehingga pola gambar masih terlihat.")
        self.info.pack(anchor="w")
        self._show("Asli", self.original)

    def _show(self, name, img):
        view = img.copy()
        view.thumbnail((THUMB, THUMB))
        photo = ImageTk.PhotoImage(view)
        self._photos.append(photo)
        self.slots[name][0].config(image=photo)

    def _pick_image(self):
        path = filedialog.askopenfilename(
            parent=self, title="Pilih gambar",
            filetypes=[("Gambar", "*.png *.jpg *.jpeg *.bmp"), ("Semua file", "*.*")])
        if not path:
            return
        try:
            img = Image.open(path).convert("RGB")
        except Exception:
            messagebox.showerror("Gagal", "File bukan gambar yang valid.", parent=self)
            return
        img.thumbnail((512, 512))          # batasi ukuran agar proses cepat
        self.original = img
        self._reset_results()

    def _use_sample(self):
        self.original = mode_lab.make_sample_image()
        self._reset_results()

    def _reset_results(self):
        for name in ("ECB", "CBC", "CTR"):
            self.slots[name][0].config(image="")
            self.slots[name][1].config(text=name)
        self._show("Asli", self.original)

    def _run_image(self):
        key = os.urandom(32)               # satu kunci yang sama untuk ketiga mode
        lines = []
        for mode in ("ECB", "CBC", "CTR"):
            enc = mode_lab.encrypt_image(self.original, mode, key)
            dup = mode_lab.count_duplicate_blocks(enc.tobytes())
            self._show(mode, enc)
            self.slots[mode][1].config(text=f"{mode} (blok kembar: {dup})")
            lines.append(f"{mode}: {dup} blok 16-byte kembar")
        self.info.config(text="Hasil: " + " | ".join(lines) + ". Semakin banyak blok kembar, semakin banyak pola plainteks yang bocor.")
