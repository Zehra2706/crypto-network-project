# crypto/ml_kem_handler.py
from pqcrypto.kem.ml_kem_768 import keygen, encaps, decaps

def generate_ml_kem_keypair():
    """Sunucu tarafı için ML-KEM-768 anahtar çifti üretir."""
    public_key, private_key = keygen()
    return public_key, private_key

def encapsulate_ml_kem(server_public_key):
    """İstemci tarafı: Sunucunun açık anahtarı ile ciphertext ve 32-byte ortak sır (shared secret) üretir."""
    ciphertext, shared_secret = encaps(server_public_key)
    return ciphertext, shared_secret

def decapsulate_ml_kem(private_key, ciphertext):
    """Sunucu tarafı: Gelen ciphertext'i gizli anahtar ile çözerek aynı ortak sırrı elde eder."""
    shared_secret = decaps(private_key, ciphertext)
    return shared_secret