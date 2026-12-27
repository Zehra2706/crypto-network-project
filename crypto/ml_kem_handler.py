# crypto/ml_kem_handler.py
from pqcrypto.kem.ml_kem_768 import keygen, encaps, decaps
import time

# ML-KEM-768 (Kyber) anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def client_ml_kem_handshake(sock, recv_exact, start_time):
    print("[*] Sunucudan ML-KEM-768 Public Key bekleniyor...")
    server_pub_size_data = recv_exact(sock, 4)
    if not server_pub_size_data:
        raise ConnectionError("Sunucu bağlantısı kesildi (ML-KEM public key boyutu alınamadı).")
    server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
    if server_pub_size <= 0 or server_pub_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz ML-KEM public key boyutu.")
    server_ml_kem_pub = recv_exact(sock, server_pub_size)
    if not server_ml_kem_pub:
        raise ConnectionError("Sunucu bağlantısı kesildi (ML-KEM public key alınamadı).")

    encap_start = time.perf_counter()
    ciphertext, shared_key = encapsulate_ml_kem(server_ml_kem_pub)
    encap_time = (time.perf_counter() - encap_start) * 1000

    sock.sendall(len(ciphertext).to_bytes(4, byteorder='big'))
    sock.sendall(ciphertext)

    aes_key = shared_key[:16]  # AES-128
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Alınan ML-KEM Public Key: {server_pub_size} byte")
    print(f" Gönderilen Ciphertext Boyutu: {len(ciphertext)} byte")
    print(f" Kapsülleme (Encapsulation) Süresi: {encap_time:.2f} ms")
    print(f" Toplam ML-KEM El Sıkışma Süresi: {total_time:.2f} ms")
    print("[+] ML-KEM-768 ortak anahtarı (KEM) ile AES şifreleme aktifleştirildi!")

    return aes_key

# Sunucu tarafında ML-KEM-768 anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def server_ml_kem_handshake(client_sock, recv_exact, start_time):
    print("ML-KEM-768 anahtar değişimi başlatılıyor...")
    gen_start = time.perf_counter()
    server_ml_kem_pub, server_ml_kem_priv = generate_ml_kem_keypair()
    gen_time = (time.perf_counter() - gen_start) * 1000

    client_sock.sendall(len(server_ml_kem_pub).to_bytes(4, byteorder='big'))
    client_sock.sendall(server_ml_kem_pub)
    
    cipher_size_data = recv_exact(client_sock, 4)
    if not cipher_size_data:
        raise ConnectionError("İstemci bağlantısı kesildi (ML-KEM ciphertext boyutu alınamadı).")
    cipher_size = int.from_bytes(cipher_size_data, byteorder='big')
    if cipher_size <= 0 or cipher_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz ML-KEM ciphertext boyutu.")
    ciphertext = recv_exact(client_sock, cipher_size)
    if not ciphertext:
        raise ConnectionError("İstemci bağlantısı kesildi (ML-KEM ciphertext alınamadı).")
    
    dec_start = time.perf_counter()
    aes_key = decapsulate_ml_kem(server_ml_kem_priv, ciphertext)[:16]  # AES-128
    dec_time = (time.perf_counter() - dec_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Gönderilen ML-KEM Public Key Boyutu: {len(server_ml_kem_pub)} byte")
    print(f" Alınan Ciphertext Boyutu: {cipher_size} byte")
    print(f" Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Decapsulation Süresi: {dec_time:.2f} ms")
    print(f" Toplam ML-KEM El Sıkışma Süresi: {total_time:.2f} ms")

    return aes_key

# Sunucu tarafı için kuantum dayanıklı Kyber (ML-KEM-768) anahtar çifti üretir (Private Key sunucuda kalır, Public Key istemciye gönderilir).
def generate_ml_kem_keypair():
    public_key, private_key = keygen()
    return public_key, private_key

# İstemci tarafı için: Sunucunun Public Key'ini alıp tek hamlede hem kilitli kapsülü (ciphertext - sunucuya gönderilir) hem de ortak sırrı (shared_secret - istemcide kalır) üretir.
def encapsulate_ml_kem(server_public_key):
    ciphertext, shared_secret = encaps(server_public_key)
    return ciphertext, shared_secret

# Sunucu tarafı için: İstemciden gelen kilitli kapsülü (ciphertext) kendi gizli Private Key'i ile açıp içinden aynı ortak sırrı (shared_secret) çıkarır.
def decapsulate_ml_kem(private_key, ciphertext):
    shared_secret = decaps(private_key, ciphertext)
    return shared_secret