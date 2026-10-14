from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

class AESHandler:
    def __init__(self, aes_key: bytes):
        # AES anahtarı 16, 24 veya 32 bayt olmalıdır (AES-128, AES-192, AES-256)
        self.aesgcm = AESGCM(aes_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        """Veriyi AES-GCM ile şifreler, başına 12 baytlık rastgele nonce ekler."""
        nonce = os.urandom(12)  # Her mesaj için YENİ ve rastgele nonce şarttır!
        ciphertext = self.aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    def decrypt(self, encrypted_data: bytes) -> bytes:
        """Şifreli verinin başındaki nonce'u ayırır ve AES-GCM ile çözer."""
        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]
        return self.aesgcm.decrypt(nonce, ciphertext, None)