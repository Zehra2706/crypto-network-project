from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import time

# ECDH anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def client_ecdh_handshake(sock, recv_exact, start_time):
    print("[*] Sunucudan ECDH Public Key bekleniyor...")
    server_pub_size_data = recv_exact(sock, 4)
    if not server_pub_size_data:
        raise ConnectionError("Sunucu bağlantısı kesildi (ECDH public key boyutu alınamadı).")
    server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
    if server_pub_size <= 0 or server_pub_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz ECDH public key boyutu.")
    server_ecdh_public_pem = recv_exact(sock, server_pub_size)
    if not server_ecdh_public_pem:
        raise ConnectionError("Sunucu bağlantısı kesildi (ECDH public key alınamadı).")
    
    server_ecdh_public_key = load_peer_ecdh_public_key(server_ecdh_public_pem)

    gen_start = time.perf_counter()
    client_ecdh_private = generate_ecdh_private_key()
    client_ecdh_public_bytes = get_ecdh_public_bytes(client_ecdh_private)
    gen_time = (time.perf_counter() - gen_start) * 1000
    
    sock.sendall(len(client_ecdh_public_bytes).to_bytes(4, byteorder='big'))
    sock.sendall(client_ecdh_public_bytes)
    
    deriv_start = time.perf_counter()
    aes_key = derive_ecdh_shared_key(client_ecdh_private, server_ecdh_public_key)[:16]  # AES-128
    deriv_time = (time.perf_counter() - deriv_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Alınan ECDH Public Key: {server_pub_size} byte")
    print(f" Gönderilen ECDH Public Key: {len(client_ecdh_public_bytes)} byte")
    print(f" ECDH Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
    print(f" Toplam ECC El Sıkışma Süresi: {total_time:.2f} ms")
    print("[+] ECC (ECDH) ortak anahtarı türetildi ve AES şifreleme aktifleştirildi!")

    return aes_key

# Sunucu tarafında ECDH anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def server_ecdh_handshake(client_sock, recv_exact, start_time):
    print("ECC (ECDH) anahtar değişimi başlatılıyor...")
    gen_start = time.perf_counter()
    server_ecdh_private = generate_ecdh_private_key()
    server_ecdh_public_bytes = get_ecdh_public_bytes(server_ecdh_private)
    gen_time = (time.perf_counter() - gen_start) * 1000

    client_sock.sendall(len(server_ecdh_public_bytes).to_bytes(4, byteorder='big'))
    client_sock.sendall(server_ecdh_public_bytes)

    client_pub_size_data = recv_exact(client_sock, 4)
    if not client_pub_size_data:
        raise ConnectionError("İstemci bağlantısı kesildi (ECDH public key boyutu alınamadı).")
    client_pub_size = int.from_bytes(client_pub_size_data, byteorder='big')
    if client_pub_size <= 0 or client_pub_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz ECDH public key boyutu.")
    client_ecdh_public_pem = recv_exact(client_sock, client_pub_size)
    if not client_ecdh_public_pem:
        raise ConnectionError("İstemci bağlantısı kesildi (ECDH public key alınamadı).")

    deriv_start = time.perf_counter()
    client_ecdh_public_key = load_peer_ecdh_public_key(client_ecdh_public_pem)
    aes_key = derive_ecdh_shared_key(server_ecdh_private, client_ecdh_public_key)[:16]  # AES-128
    deriv_time = (time.perf_counter() - deriv_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Gönderilen ECDH Public Key Boyutu: {len(server_ecdh_public_bytes)} byte")
    print(f" Alınan ECDH Public Key Boyutu: {client_pub_size} byte")
    print(f" Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
    print(f" Toplam ECC El Sıkışma Süresi: {total_time:.2f} ms")

    return aes_key

# Standart SECP256R1 (256-bit P-256) eliptik eğrisi üzerinde tarafın kendi gizli Private Key'ini üretir (çok hızlıdır, kimseye gönderilmez).
def generate_ecdh_private_key():
    return ec.generate_private_key(ec.SECP256R1())

# Karşı tarafa ağdan göndermek için eliptik eğri Public Key'ini çıkarıp PEM baytlarına çevirir.
def get_ecdh_public_bytes(private_key) -> bytes:
    public_key = private_key.public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Karşı taraftan gelen PEM baytlarını eliptik eğri Public Key nesnesine çevirir.
def load_peer_ecdh_public_key(pem_bytes: bytes):
    return serialization.load_pem_public_key(pem_bytes)

# Kendi gizli Private Key'i ile karşı tarafın Public Key'ini eliptik eğride birleştirip aynı ortak noktayı bulur ve HKDF ile 16 baytlık AES-128 şifresi türetir.
def derive_ecdh_shared_key(private_key, peer_public_key) -> bytes:
    shared_point = private_key.exchange(ec.ECDH(), peer_public_key)  # İki tarafta da aynı çıkan ortak eliptik eğri sırrı
    derived_aes_key = HKDF(  # Ortak sırrı tam 16 baytlık (128-bit) AES anahtarına dönüştürür
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b'handshake data'
    ).derive(shared_point)
    return derived_aes_key