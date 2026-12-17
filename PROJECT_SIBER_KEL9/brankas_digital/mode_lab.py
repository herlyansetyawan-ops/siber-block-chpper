"""
Bagian A: mini block cipher 4-bit
          E_K(P) = (P XOR K) <<< 1   (geser kiri wrapping 1 bit)
          dengan mode ECB, CBC, dan CTR.
Bagian B: demo AES sungguhan pada gambar (ECB vs CBC vs CTR).
"""
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image, ImageDraw


# =========================================================== A. MINI CIPHER
def rotl4(x: int) -> int:
    """Geser kiri 1 bit secara wrapping pada 4 bit. 1010 -> 0101."""
    return ((x << 1) & 0b1111) | ((x >> 3) & 1)


def b4(x: int) -> str:
    return format(x, "04b")


def _parse_bits(text: str, name: str, length: int = None, multiple: int = None) -> str:
    text = text.replace(" ", "")
    if not text or any(ch not in "01" for ch in text):
        raise ValueError(f"{name} harus berisi bit 0 dan 1 saja.")
    if length and len(text) != length:
        raise ValueError(f"{name} harus tepat {length} bit.")
    if multiple and len(text) % multiple != 0:
        raise ValueError(f"Panjang {name} harus kelipatan {multiple} bit.")
    return text


def _to_blocks(bits: str) -> list:
    return [int(bits[i:i + 4], 2) for i in range(0, len(bits), 4)]


def _result(cipher_blocks: list, steps: list) -> dict:
    return {
        "cipher_bits": " ".join(b4(c) for c in cipher_blocks),
        "cipher_hex": "".join(format(c, "X") for c in cipher_blocks),
        "steps": steps,
    }


def mini_ecb(plain_bits: str, key_bits: str) -> dict:
    plain = _to_blocks(_parse_bits(plain_bits, "Plainteks", multiple=4))
    k = int(_parse_bits(key_bits, "Kunci", length=4), 2)
    out, steps = [], []
    for i, p in enumerate(plain, 1):
        x = p ^ k
        c = rotl4(x)
        steps.append(f"Blok {i}: P={b4(p)} XOR K={b4(k)} = {b4(x)} -> geser kiri = {b4(c)}")
        out.append(c)
    return _result(out, steps)


def mini_cbc(plain_bits: str, key_bits: str, iv_bits: str) -> dict:
    plain = _to_blocks(_parse_bits(plain_bits, "Plainteks", multiple=4))
    k = int(_parse_bits(key_bits, "Kunci", length=4), 2)
    prev = int(_parse_bits(iv_bits, "IV", length=4), 2)
    out, steps = [], []
    for i, p in enumerate(plain, 1):
        a = p ^ prev            # XOR dengan cipherteks sebelumnya (blok 1: IV)
        x = a ^ k               # langkah 1 fungsi E: XOR kunci
        c = rotl4(x)            # langkah 2 fungsi E: geser kiri
        label = "IV" if i == 1 else f"C{i - 1}"
        steps.append(f"Blok {i}: P={b4(p)} XOR {label}={b4(prev)} = {b4(a)} | "
                     f"XOR K={b4(k)} = {b4(x)} -> geser kiri = {b4(c)}")
        out.append(c)
        prev = c
    return _result(out, steps)


def mini_ctr(plain_bits: str, key_bits: str, counter_bits: str) -> dict:
    plain = _to_blocks(_parse_bits(plain_bits, "Plainteks", multiple=4))
    k = int(_parse_bits(key_bits, "Kunci", length=4), 2)
    ctr = int(_parse_bits(counter_bits, "Counter awal", length=4), 2)
    out, steps = [], []
    for i, p in enumerate(plain, 1):
        x = ctr ^ k
        ks = rotl4(x)           # keystream = E_K(counter)
        c = p ^ ks
        steps.append(f"Blok {i}: CTR={b4(ctr)} XOR K={b4(k)} = {b4(x)} -> geser kiri "
                     f"(keystream) = {b4(ks)} | P={b4(p)} XOR keystream = {b4(c)}")
        out.append(c)
        ctr = (ctr + 1) & 0b1111   # counter naik 1 (kembali ke 0 setelah 1111)
    return _result(out, steps)


# ============================================================ B. DEMO GAMBAR
def encrypt_raw(raw: bytes, mode: str, key: bytes) -> bytes:
    """Enkripsi byte piksel dengan AES-256 memakai mode ECB/CBC/CTR.
    Sisa byte (yang tidak genap 16) dibiarkan agar ukuran gambar tetap sama."""
    n = len(raw) // 16 * 16
    head, tail = raw[:n], raw[n:]
    if mode == "ECB":
        m = modes.ECB()
    elif mode == "CBC":
        m = modes.CBC(os.urandom(16))
    elif mode == "CTR":
        m = modes.CTR(os.urandom(16))
    else:
        raise ValueError("Mode harus ECB, CBC, atau CTR.")
    enc = Cipher(algorithms.AES(key), m).encryptor()
    return enc.update(head) + enc.finalize() + tail


def encrypt_image(img: Image.Image, mode: str, key: bytes) -> Image.Image:
    img = img.convert("RGB")
    return Image.frombytes("RGB", img.size, encrypt_raw(img.tobytes(), mode, key))


def count_duplicate_blocks(raw: bytes) -> int:
    """Jumlah blok 16 byte yang isinya sama dengan blok lain (bukti kelemahan ECB)."""
    n = len(raw) // 16 * 16
    blocks = [raw[i:i + 16] for i in range(0, n, 16)]
    return len(blocks) - len(set(blocks))


def make_sample_image(size: int = 256) -> Image.Image:
    """Gambar contoh sederhana (area warna rata) agar pola ECB terlihat jelas."""
    img = Image.new("RGB", (size, size), "white")
    d = ImageDraw.Draw(img)
    d.rectangle([20, 20, size - 20, size // 2 - 10], fill=(200, 30, 30))
    d.ellipse([size // 2 - 60, size // 2 - 20, size // 2 + 60, size - 30], fill=(20, 20, 160))
    d.rectangle([30, size - 60, 90, size - 25], fill=(0, 0, 0))
    d.text((size // 2 - 25, size // 2 - 5), "BRANKAS", fill="white")
    return img