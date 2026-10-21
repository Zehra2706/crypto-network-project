from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def generate_ecdh_private_key():
    """SECP256R1 (NIST P-256) eğrisi üzerinden özel anahtar üretir."""
    return ec.generate_private_key(ec.SECP256R1())

def get_ecdh_public_bytes(private_key) -> bytes:
    """Açık anahtarı ağdan gönderilecek PEM formatına dönüştürür."""
    public_key = private_key.public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def load_peer_ecdh_public_key(pem_bytes: bytes):
    """Ağdan gelen PEM baytlarını EC Public Key nesnesine çevirir."""
    return serialization.load_pem_public_key(pem_bytes)

def derive_ecdh_shared_key(private_key, peer_public_key) -> bytes:
    """
    ECDH ile ortak gizli noktayı hesaplar ve HKDF-SHA256 kullanarak
    32 baytlık (AES-256) simetrik anahtar türetir.
    """
    shared_point = private_key.exchange(ec.ECDH(), peer_public_key)
    derived_aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'handshake data'
    ).derive(shared_point)
    return derived_aes_key