"""
Logika brankas: membuat, membuka, menambah/mengekspor/menghapus file,
dan mengganti master password. Tidak ada kode GUI di sini.

Struktur folder brankas:
    vault.meta   -> salt + parameter scrypt (tidak rahasia)
    index.enc    -> daftar file (nama asli dll) yang DIENKRIPSI
    data/        -> file terenkripsi dengan nama acak (<id>.bin)
"""
import json
import os
import uuid
from datetime import datetime

from crypto_utils import (
    SCRYPT_N, SCRYPT_P, SCRYPT_R,
    DecryptionError, decrypt_bytes, derive_key, encrypt_bytes, generate_salt,
)

META_NAME = "vault.meta"
INDEX_NAME = "index.enc"
DATA_DIR = "data"
INDEX_AAD = b"brankas-index-v1"      # "label" yang ikut diautentikasi untuk index
MAX_FILE_SIZE = 200 * 1024 * 1024     # batas 200 MB (file dibaca utuh ke memori)


class VaultError(Exception):
    """Kesalahan umum brankas."""


class WrongPassword(VaultError):
    """Master password salah (atau index.enc rusak)."""


class Vault:
    def __init__(self, folder: str):
        self.folder = folder
        self.meta_path = os.path.join(folder, META_NAME)
        self.index_path = os.path.join(folder, INDEX_NAME)
        self.data_path = os.path.join(folder, DATA_DIR)
        self._key = None      # kunci AES hanya ada di memori saat brankas terbuka
        self._index = {}      # {id: {"name":..., "size":..., "added":...}}

    # ------------------------------------------------------------------ status
    def exists(self) -> bool:
        return os.path.isfile(self.meta_path) and os.path.isfile(self.index_path)

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None

    def _require_unlocked(self):
        if not self.is_unlocked:
            raise VaultError("Brankas masih terkunci.")

    # ------------------------------------------------------------ meta & index
    def _read_meta(self) -> dict:
        with open(self.meta_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write_meta(self, salt: bytes):
        meta = {"version": 1, "kdf": "scrypt", "salt": salt.hex(),
                "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}
        self._atomic_write(self.meta_path, json.dumps(meta, indent=2).encode())

    def _save_index(self):
        raw = json.dumps({"version": 1, "files": self._index}).encode("utf-8")
        self._atomic_write(self.index_path, encrypt_bytes(self._key, raw, INDEX_AAD))

    @staticmethod
    def _atomic_write(path: str, content: bytes):
        """Tulis ke file sementara lalu ganti, agar file tidak setengah tertulis."""
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(content)
        os.replace(tmp, path)

    # ---------------------------------------------------- buat / buka / kunci
    def create(self, password: str):
        if self.exists():
            raise VaultError("Brankas sudah ada di folder ini.")
        if len(password) < 8:
            raise VaultError("Password minimal 8 karakter.")
        os.makedirs(self.data_path, exist_ok=True)
        salt = generate_salt()
        self._key = derive_key(password, salt)
        self._index = {}
        self._write_meta(salt)
        self._save_index()

    def unlock(self, password: str):
        if not self.exists():
            raise VaultError("Brankas tidak ditemukan di folder ini.")
        meta = self._read_meta()
        key = derive_key(password, bytes.fromhex(meta["salt"]),
                         meta["n"], meta["r"], meta["p"])
        with open(self.index_path, "rb") as f:
            blob = f.read()
        try:
            raw = decrypt_bytes(key, blob, INDEX_AAD)   # gagal = password salah
        except DecryptionError:
            raise WrongPassword("Password salah.")
        self._key = key
        self._index = json.loads(raw.decode("utf-8"))["files"]

    def lock(self):
        self._key = None
        self._index = {}

    # --------------------------------------------------------------- operasi
    def list_files(self) -> list:
        """Daftar file: [{'id','name','size','added'}], urut nama."""
        self._require_unlocked()
        items = [{"id": fid, **info} for fid, info in self._index.items()]
        return sorted(items, key=lambda x: x["name"].lower())

    def add_file(self, src_path: str) -> str:
        self._require_unlocked()
        if not os.path.isfile(src_path):
            raise VaultError("File sumber tidak ditemukan.")
        size = os.path.getsize(src_path)
        if size > MAX_FILE_SIZE:
            raise VaultError("File terlalu besar (maks 200 MB).")
        with open(src_path, "rb") as f:
            data = f.read()
        file_id = uuid.uuid4().hex
        blob = encrypt_bytes(self._key, data, file_id.encode())
        os.makedirs(self.data_path, exist_ok=True)
        self._atomic_write(os.path.join(self.data_path, file_id + ".bin"), blob)
        self._index[file_id] = {
            "name": os.path.basename(src_path),
            "size": size,
            "added": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        self._save_index()
        return file_id

    def export_file(self, file_id: str, dest_dir: str) -> str:
        self._require_unlocked()
        info = self._index.get(file_id)
        if info is None:
            raise VaultError("File tidak ada di index.")
        path = os.path.join(self.data_path, file_id + ".bin")
        if not os.path.isfile(path):
            raise VaultError("File terenkripsi hilang dari folder data.")
        with open(path, "rb") as f:
            blob = f.read()
        try:
            data = decrypt_bytes(self._key, blob, file_id.encode())
        except DecryptionError:
            raise VaultError("File rusak atau sudah diubah orang lain (GCM mendeteksinya).")
        out = self._unique_path(dest_dir, os.path.basename(info["name"]))
        with open(out, "wb") as f:
            f.write(data)
        return out

    @staticmethod
    def _unique_path(folder: str, name: str) -> str:
        """Jika nama sudah ada, jadi 'nama (1).ext' agar tidak menimpa file lain."""
        base, ext = os.path.splitext(name)
        path, n = os.path.join(folder, name), 1
        while os.path.exists(path):
            path = os.path.join(folder, f"{base} ({n}){ext}")
            n += 1
        return path

    def delete_file(self, file_id: str):
        self._require_unlocked()
        if file_id not in self._index:
            raise VaultError("File tidak ada di index.")
        path = os.path.join(self.data_path, file_id + ".bin")
        if os.path.isfile(path):
            os.remove(path)
        del self._index[file_id]
        self._save_index()

    def change_password(self, old_password: str, new_password: str):
        """Kunci berubah, maka semua file harus dienkripsi ulang dengan kunci baru."""
        self._require_unlocked()
        if len(new_password) < 8:
            raise VaultError("Password baru minimal 8 karakter.")
        meta = self._read_meta()
        old_key = derive_key(old_password, bytes.fromhex(meta["salt"]),
                             meta["n"], meta["r"], meta["p"])
        if old_key != self._key:
            raise WrongPassword("Password lama salah.")

        new_salt = generate_salt()
        new_key = derive_key(new_password, new_salt)

        # 1) enkripsi ulang semua file ke berkas .tmp dulu
        staged = []
        for fid in self._index:
            path = os.path.join(self.data_path, fid + ".bin")
            with open(path, "rb") as f:
                plain = decrypt_bytes(self._key, f.read(), fid.encode())
            tmp = path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(encrypt_bytes(new_key, plain, fid.encode()))
            staged.append((tmp, path))
        # 2) baru ganti semuanya
        for tmp, path in staged:
            os.replace(tmp, path)
        self._key = new_key
        self._save_index()
        self._write_meta(new_salt)
