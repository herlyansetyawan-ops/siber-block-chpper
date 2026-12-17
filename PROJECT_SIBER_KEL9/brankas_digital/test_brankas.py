"""Pengujian otomatis logika Brankas Digital (tanpa GUI)"""
import os
import tempfile
import unittest

import mode_lab
from crypto_utils import DecryptionError, decrypt_bytes, encrypt_bytes
from vault_manager import Vault, VaultError, WrongPassword


class TestCrypto(unittest.TestCase):
    def test_roundtrip(self):
        key = os.urandom(32)
        blob = encrypt_bytes(key, b"pesan rahasia")
        self.assertEqual(decrypt_bytes(key, blob), b"pesan rahasia")

    def test_nonce_berbeda_tiap_enkripsi(self):
        key = os.urandom(32)
        self.assertNotEqual(encrypt_bytes(key, b"sama"), encrypt_bytes(key, b"sama"))

    def test_kunci_salah(self):
        blob = encrypt_bytes(os.urandom(32), b"x")
        with self.assertRaises(DecryptionError):
            decrypt_bytes(os.urandom(32), blob)

    def test_data_diubah_terdeteksi(self):
        key = os.urandom(32)
        blob = bytearray(encrypt_bytes(key, b"data penting"))
        blob[-1] ^= 1                       # ubah 1 bit
        with self.assertRaises(DecryptionError):
            decrypt_bytes(key, bytes(blob))


class TestVault(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.folder = os.path.join(self.tmp.name, "brankas")
        self.src = os.path.join(self.tmp.name, "rahasia.txt")
        with open(self.src, "wb") as f:
            f.write(b"isi file rahasia")
        self.vault = Vault(self.folder)
        self.vault.create("password123")

    def tearDown(self):
        self.tmp.cleanup()

    def test_password_salah(self):
        with self.assertRaises(WrongPassword):
            Vault(self.folder).unlock("salah-salah")

    def test_password_pendek_ditolak(self):
        with self.assertRaises(VaultError):
            Vault(os.path.join(self.tmp.name, "b2")).create("pendek")

    def test_tambah_ekspor(self):
        fid = self.vault.add_file(self.src)
        out_dir = os.path.join(self.tmp.name, "out")
        os.makedirs(out_dir)
        out = self.vault.export_file(fid, out_dir)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"isi file rahasia")

    def test_nama_asli_tidak_terlihat_di_disk(self):
        self.vault.add_file(self.src)
        for root, _, files in os.walk(self.folder):
            for name in files:
                self.assertNotIn("rahasia", name)
                with open(os.path.join(root, name), "rb") as f:
                    content = f.read()
                self.assertNotIn(b"rahasia.txt", content)
                self.assertNotIn(b"isi file rahasia", content)

    def test_file_diubah_terdeteksi(self):
        fid = self.vault.add_file(self.src)
        path = os.path.join(self.folder, "data", fid + ".bin")
        with open(path, "rb") as f:
            data = bytearray(f.read())
        data[20] ^= 1
        with open(path, "wb") as f:
            f.write(bytes(data))
        with self.assertRaises(VaultError):
            self.vault.export_file(fid, self.tmp.name)

    def test_hapus(self):
        fid = self.vault.add_file(self.src)
        self.vault.delete_file(fid)
        self.assertEqual(self.vault.list_files(), [])
        self.assertFalse(os.path.exists(os.path.join(self.folder, "data", fid + ".bin")))

    def test_ganti_password(self):
        fid = self.vault.add_file(self.src)
        self.vault.change_password("password123", "passwordBaru456")
        with self.assertRaises(WrongPassword):
            Vault(self.folder).unlock("password123")
        v2 = Vault(self.folder)
        v2.unlock("passwordBaru456")
        out_dir = os.path.join(self.tmp.name, "out")
        os.makedirs(out_dir)
        with open(v2.export_file(fid, out_dir), "rb") as f:
            self.assertEqual(f.read(), b"isi file rahasia")

    def test_ganti_password_lama_salah(self):
        with self.assertRaises(WrongPassword):
            self.vault.change_password("bukan-password", "passwordBaru456")

    def test_terkunci_tidak_bisa_dipakai(self):
        self.vault.lock()
        with self.assertRaises(VaultError):
            self.vault.list_files()


class TestModeLab(unittest.TestCase):
    P = "10100010001110101001"
    K = "1011"

    def test_ecb_sesuai_slide(self):
        self.assertEqual(mode_lab.mini_ecb(self.P, self.K)["cipher_hex"], "23124")

    def test_cbc_sesuai_slide(self):
        self.assertEqual(mode_lab.mini_cbc(self.P, self.K, "0000")["cipher_hex"], "27FDF")

    def test_ctr_sesuai_slide(self):
        r = mode_lab.mini_ctr("10100010", self.K, "0001")
        self.assertEqual(r["cipher_bits"], "1111 0001")   # slide menulis 0F01 (tiap nibble 2 digit)

    def test_ctr_dekripsi_memakai_fungsi_yang_sama(self):
        enc = mode_lab.mini_ctr("10100010", self.K, "0001")["cipher_bits"].replace(" ", "")
        dec = mode_lab.mini_ctr(enc, self.K, "0001")["cipher_bits"].replace(" ", "")
        self.assertEqual(dec, "10100010")

    def test_input_salah(self):
        with self.assertRaises(ValueError):
            mode_lab.mini_ecb("1012", self.K)
        with self.assertRaises(ValueError):
            mode_lab.mini_ecb("101", self.K)

    def test_ecb_membocorkan_pola_cbc_tidak(self):
        img, key = mode_lab.make_sample_image(), os.urandom(32)
        ecb = mode_lab.count_duplicate_blocks(mode_lab.encrypt_image(img, "ECB", key).tobytes())
        cbc = mode_lab.count_duplicate_blocks(mode_lab.encrypt_image(img, "CBC", key).tobytes())
        ctr = mode_lab.count_duplicate_blocks(mode_lab.encrypt_image(img, "CTR", key).tobytes())
        self.assertGreater(ecb, 1000)
        self.assertEqual(cbc, 0)
        self.assertEqual(ctr, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)