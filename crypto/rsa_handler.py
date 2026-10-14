from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# 1. SUNUCU TARAFINDA ÇALIŞACAK FONKSİYONLAR
def generate_rsa_keys():
    """Sunucu için RSA-2048 anahtar çifti üretir."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def get_public_key_pem(public_key):
    """Public key'i istemciye gönderebilmek için PEM formatına çevirir."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def decrypt_aes_key(private_key, encrypted_aes_key):
    """İstemciden gelen şifreli AES anahtarını sunucunun Private Key'i ile çözer."""
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return aes_key


# 2. İSTEMCİ TARAFINDA ÇALIŞACAK FONKSİYONLAR
def encrypt_aes_key_with_server_public(pem_public_key_data, aes_key):
    """Sunucudan gelen Public Key'i yükler ve rastgele üretilen AES anahtarını bu key ile şifreler."""
    public_key = serialization.load_pem_public_key(pem_public_key_data)
    
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return encrypted_aes_key


# 3. YENİ EKLENEN AES ŞİFRELEME SINIFI (TÜM MESAJLAR İÇİN)
class AESHandler:
    def __init__(self, aes_key: bytes):
        """RSA ile başarıyla paylaştırılan aes_key ile nesne başlatılır."""
        self.aesgcm = AESGCM(aes_key)

    def encrypt_payload(self, plaintext_bytes: bytes) -> bytes:
        """
        Mesajı veya dosyayı AES-256-GCM ile şifreler.
        Güvenlik gereği her mesaj için rastgele 12 baytlık nonce (IV) üretir 
        ve şifreli verinin başına ekler.
        """
        nonce = os.urandom(12)
        ciphertext = self.aesgcm.encrypt(nonce, plaintext_bytes, None)
        return nonce + ciphertext  # Karşı tarafın çözebilmesi için nonce başa eklenir

    def decrypt_payload(self, encrypted_data: bytes) -> bytes:
        """
        Gelen şifreli verinin başındaki 12 baytlık nonce'u ayırır 
        ve kalanı AES-256-GCM ile çözer.
        """
        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]
        return self.aesgcm.decrypt(nonce, ciphertext, None)