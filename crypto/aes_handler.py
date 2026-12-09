import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from crypto.manuel_aes import ManualAES128

class AESHandler:
    def __init__(self, aes_key: bytes, use_manual: bool = False):
        if len(aes_key) > 16:
            aes_key = aes_key[:16]
        elif len(aes_key) < 16:
            raise ValueError("AES anahtarı en az 16 bayt olmalıdır!")

        self.aes_key = aes_key
        self.use_manual = use_manual

        if self.use_manual:
            self.manual_aes = ManualAES128(self.aes_key)
        else:
            self.aesgcm = AESGCM(self.aes_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        if self.use_manual:
            iv = os.urandom(16)  # Manuel CBC için 16 bayt IV
            ciphertext = self.manual_aes.encrypt_cbc(plaintext, iv)
            return iv + ciphertext
        else:
            nonce = os.urandom(12)  # Kütüphaneli GCM için 12 bayt Nonce
            ciphertext = self.aesgcm.encrypt(nonce, plaintext, None)
            return nonce + ciphertext

    def decrypt(self, encrypted_data: bytes) -> bytes:
        if self.use_manual:
            iv = encrypted_data[:16]
            ciphertext = encrypted_data[16:]
            return self.manual_aes.decrypt_cbc(ciphertext, iv)
        else:
            nonce = encrypted_data[:12]
            ciphertext = encrypted_data[12:]
            return self.aesgcm.decrypt(nonce, ciphertext, None)