import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # Kütüphaneli AES-128-GCM sınıfı
from crypto.manuel_aes import ManualAES128  # Sıfırdan saf Python ile yazdığımız Manuel AES-128-CBC sınıfı

# Kütüphaneli (GCM) ve Manuel/Kütüphanesiz (CBC) AES-128 şifreleme/çözme işlemlerini tek yerden yönetir
class AESHandler:
    def __init__(self, aes_key: bytes, use_manual: bool = False):
        # Anahtar 16 bayttan uzunsa ilk 16 baytını (128-bit) alır, kısaysa hata verir
        if len(aes_key) > 16:
            aes_key = aes_key[:16]
        elif len(aes_key) < 16:
            raise ValueError("AES anahtarı en az 16 bayt olmalıdır!")

        self.aes_key = aes_key  # 16 baytlık ortak AES oturum anahtarı
        self.use_manual = use_manual  # True ise Manuel CBC, False ise Kütüphaneli GCM kullanılır

        if self.use_manual:
            self.manual_aes = ManualAES128(self.aes_key)  # Kendi yazdığımız Manuel AES-128 nesnesini kurar
        else:
            self.aesgcm = AESGCM(self.aes_key)  # Hazır cryptography AES-GCM nesnesini kurar

    def encrypt(self, plaintext: bytes) -> bytes:
        # Gönderilecek veriyi seçilen AES türüne göre şifreler
        if self.use_manual:
            iv = os.urandom(16)  # Manuel CBC için her mesajda rastgele 16 bayt IV üretir
            ciphertext = self.manual_aes.encrypt_cbc(plaintext, iv)  # PKCS#7 padding + 10 tur CBC ile şifreler
            return iv + ciphertext  # Karşı taraf çözebilsin diye IV'yi şifreli verinin başına ekler
        else:
            nonce = os.urandom(12)  # Kütüphaneli GCM için her mesajda rastgele 12 bayt Nonce üretir
            ciphertext = self.aesgcm.encrypt(nonce, plaintext, None)  # Şifreler ve sonuna 16 bayt Auth Tag ekler
            return nonce + ciphertext  # Nonce değerini şifreli verinin başına ekler

    def decrypt(self, encrypted_data: bytes) -> bytes:
        # Gelen şifreli veriyi seçilen AES türüne göre çözer
        if self.use_manual:
            iv = encrypted_data[:16]  # İlk 16 bayttaki IV değerini ayırır
            ciphertext = encrypted_data[16:]  # Geri kalan şifreli blokları alır
            return self.manual_aes.decrypt_cbc(ciphertext, iv)  # Manuel CBC ile çözer ve PKCS#7 dolgusunu kaldırır
        else:
            nonce = encrypted_data[:12]  # İlk 12 bayttaki Nonce değerini ayırır
            ciphertext = encrypted_data[12:]  # Geri kalan şifreli veri + 16 bayt Auth Tag kısmını alır
            return self.aesgcm.decrypt(nonce, ciphertext, None)  # Doğrulama etiketini kontrol edip şifreyi çözer