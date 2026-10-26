from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

class AESHandler:
    def __init__(self, aes_key: bytes):
        if len(aes_key) > 16:
            aes_key = aes_key[:16]
        elif len(aes_key) < 16:
            raise ValueError("AES anahtarı en az 16 bayt olmalıdır!")
        
        self.aes_key = aes_key
        self.aesgcm = AESGCM(self.aes_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)  # 96-bit standart GCM nonce
        ciphertext = self.aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    def decrypt(self, encrypted_data: bytes) -> bytes:
        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]
        return self.aesgcm.decrypt(nonce, ciphertext, None)