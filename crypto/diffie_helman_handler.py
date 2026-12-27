from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import time

# Diffie-Hellman (DH) anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def client_dh_handshake(sock, recv_exact, start_time):
    print("[*] Sunucudan Diffie-Hellman Public Key bekleniyor...")
    server_pub_size_data = recv_exact(sock, 4)
    if not server_pub_size_data:
        raise ConnectionError("Sunucu bağlantısı kesildi (DH public key boyutu alınamadı).")
    server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
    if server_pub_size <= 0 or server_pub_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz DH public key boyutu.")
    server_dh_public_pem = recv_exact(sock, server_pub_size)
    if not server_dh_public_pem:
        raise ConnectionError("Sunucu bağlantısı kesildi (DH public key alınamadı).")
    
    server_dh_public_key = load_peer_public_key(server_dh_public_pem)

    gen_start = time.perf_counter()
    client_dh_private = generate_dh_private_key(server_dh_public_key.parameters())
    client_dh_public_bytes = get_dh_public_bytes(client_dh_private)
    gen_time = (time.perf_counter() - gen_start) * 1000
    
    sock.sendall(len(client_dh_public_bytes).to_bytes(4, byteorder='big'))
    sock.sendall(client_dh_public_bytes)
    
    deriv_start = time.perf_counter()
    aes_key = derive_shared_key(client_dh_private, server_dh_public_key)[:16]  # AES-128
    deriv_time = (time.perf_counter() - deriv_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Alınan DH Public Key: {server_pub_size} byte")
    print(f" Gönderilen DH Public Key: {len(client_dh_public_bytes)} byte")
    print(f" DH Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
    print(f" Toplam DH El Sıkışma Süresi: {total_time:.2f} ms")
    print("[+] Diffie-Hellman ortak anahtarı türetildi ve AES şifreleme aktifleştirildi!")

    return aes_key

# Sunucu tarafında Diffie-Hellman anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def server_dh_handshake(client_sock, recv_exact, start_time):
    print("Diffie-Hellman anahtar değişimi başlatılıyor...")
    gen_start = time.perf_counter()
    dh_params = generate_dh_parameters()
    server_dh_private = generate_dh_private_key(dh_params)
    server_dh_public_bytes = get_dh_public_bytes(server_dh_private)
    gen_time = (time.perf_counter() - gen_start) * 1000

    client_sock.sendall(len(server_dh_public_bytes).to_bytes(4, byteorder='big'))
    client_sock.sendall(server_dh_public_bytes)
    
    client_pub_size_data = recv_exact(client_sock, 4)
    if not client_pub_size_data:
        raise ConnectionError("İstemci bağlantısı kesildi (DH public key boyutu alınamadı).")
    client_pub_size = int.from_bytes(client_pub_size_data, byteorder='big')
    if client_pub_size <= 0 or client_pub_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz DH public key boyutu.")
    client_dh_public_pem = recv_exact(client_sock, client_pub_size)
    if not client_dh_public_pem:
        raise ConnectionError("İstemci bağlantısı kesildi (DH public key alınamadı).")
    
    deriv_start = time.perf_counter()
    client_dh_public_key = load_peer_public_key(client_dh_public_pem)
    aes_key = derive_shared_key(server_dh_private, client_dh_public_key)[:16]  # AES-128
    deriv_time = (time.perf_counter() - deriv_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Gönderilen DH Public Key Boyutu: {len(server_dh_public_bytes)} byte")
    print(f" Alınan DH Public Key Boyutu: {client_pub_size} byte")
    print(f" Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
    print(f" Toplam DH El Sıkışma Süresi: {total_time:.2f} ms")

    return aes_key

# Diffie-Hellman ortak asal parametrelerini üretir (sunucu tarafında ilk adım - 2048-bit güvenli asal üretimi zaman alır).
def generate_dh_parameters():
    return dh.generate_parameters(generator=2, key_size=2048)

# Verilen ortak parametreler üzerinde tarafın kendi gizli DH Private Key'ini üretir (kimseye gönderilmez).
def generate_dh_private_key(parameters):
    return parameters.generate_private_key()

# Karşı tarafa ağdan göndermek için Private Key'den eşleşen DH Public Key'i çıkarıp PEM baytlarına çevirir.
def get_dh_public_bytes(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Karşı taraftan ağ üzerinden gelen PEM formatındaki DH Public Key'i yükler.
def load_peer_public_key(pem_data):
    return serialization.load_pem_public_key(pem_data)

# Kendi gizli Private Key'i ile karşı tarafın gönderdiği Public Key'i matematiksel olarak birleştirip 16 baytlık (128-bit) ortak AES şifresi türetir.
def derive_shared_key(private_key, peer_public_key):
    shared_secret = private_key.exchange(peer_public_key)  # İki bilgisayarda da birebir aynı çıkan ortak sır
    
    # Ortak sırrı HKDF (SHA-256) özetleme fonksiyonundan geçirerek tam 16 baytlık AES-128 anahtarına dönüştürür
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,  # 16 bayt = 128-bit AES anahtarı
        salt=None,
        info=b'handshake data',
    ).derive(shared_secret)
    
    return derived_key