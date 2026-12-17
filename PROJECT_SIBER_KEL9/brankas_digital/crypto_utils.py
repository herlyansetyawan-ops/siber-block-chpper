"""
Modul kriptografi dasar untuk Brankas Digital.
Berisi 4 hal saja:
1. generate_salt()   -> membuat salt acak
2. derive_key()      -> mengubah password menjadi kunci AES-256 (scrypt)
3. encrypt_bytes()   -> enkripsi AES-256-GCM
4. decrypt_bytes()   -> dekripsi AES-256-GCM (sekaligus cek keaslian data)
"""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# ---- Konstanta ----
KEY_LEN = 32      # 32 byte = 256 bit -> AES-256
NONCE_LEN = 12    # 12 byte = ukuran nonce standar untuk GCM
SALT_LEN = 16     # 16 byte salt acak

# Parameter scrypt (semakin besar semakin lambat = semakin sulit ditebak)
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1


class DecryptionError(Exception):
    """Dilempar jika kunci salah atau data sudah diubah orang lain."""


def generate_salt() -> bytes:
    """Salt acak. Disimpan terang-terangan di vault.meta (tidak rahasia)."""
    return os.urandom(SALT_LEN)


def derive_key(password: str, salt: bytes,
               n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    """Password + salt -> kunci 32 byte memakai scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=n, r=r, p=p)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(key: bytes, data: bytes, aad: bytes = None) -> bytes:
    """
    Enkripsi data dengan AES-256-GCM.
    Hasil = nonce (12 byte) + cipherteks + tag autentikasi (16 byte).
    Nonce dibuat acak BARU setiap kali dipanggil (tidak boleh dipakai ulang).
    """
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    return nonce + ciphertext


def decrypt_bytes(key: bytes, blob: bytes, aad: bytes = None) -> bytes:
    """Kebalikan encrypt_bytes. Gagal jika kunci salah atau data diubah."""
    if len(blob) < NONCE_LEN + 16:
        raise DecryptionError("Data terlalu pendek / rusak.")
    nonce, ciphertext = blob[:NONCE_LEN], blob[NONCE_LEN:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise DecryptionError("Kunci salah atau data telah diubah.")