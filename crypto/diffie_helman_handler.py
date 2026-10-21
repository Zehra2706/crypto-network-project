from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

def generate_dh_parameters():
    """DH için standart 2048-bit parametreleri üretir (sunucu tarafında ilk adım)."""
    # Hızlı olması için standart 2048-bit Diffie-Hellman parametre grubu kullanılır
    return dh.generate_parameters(generator=2, key_size=2048)

def generate_dh_private_key(parameters):
    """Verilen parametrelere göre Diffie-Hellman özel (private) anahtarı üretir."""
    return parameters.generate_private_key()

def get_dh_public_bytes(private_key):
    """Karşı tarafa göndermek için Public Key'i PEM formatına çevirir."""
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def load_peer_public_key(pem_data):
    """Karşı taraftan gelen PEM formatındaki Public Key'i yükler."""
    return serialization.load_pem_public_key(pem_data)

def derive_shared_key(private_key, peer_public_key):
    """
    Kendi Private Key'imiz ve karşı tarafın Public Key'ini kullanarak
    ortak bir 'Shared Secret' hesaplar ve bunu HKDF ile 16 baytlık (AES için uygun) anahtara türetir.
    """
    shared_secret = private_key.exchange(peer_public_key)
    
    # AES-128 veya AES anahtarı elde etmek için HKDF (Hash-based Key Derivation Function) kullanıyoruz
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,  # 16 bayt = 128-bit AES anahtarı
        salt=None,
        info=b'handshake data',
    ).derive(shared_secret)
    
    return derived_key