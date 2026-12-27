from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import time

# RSA-2048 anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def client_rsa_handshake(sock, recv_exact, start_time):
    print("[*] Sunucudan RSA Public Key bekleniyor...")
    pub_key_size_data = recv_exact(sock, 4)
    if not pub_key_size_data:
        raise ConnectionError("Sunucu bağlantısı kesildi (RSA public key boyutu alınamadı).")
    pub_key_size = int.from_bytes(pub_key_size_data, byteorder='big')
    if pub_key_size <= 0 or pub_key_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz RSA public key boyutu.")
    pem_public_key = recv_exact(sock, pub_key_size)
    if not pem_public_key:
        raise ConnectionError("Sunucu bağlantısı kesildi (RSA public key alınamadı).")
    
    gen_start = time.perf_counter()
    aes_key = os.urandom(16)  # Doküman gereği AES-128
    gen_time = (time.perf_counter() - gen_start) * 1000

    enc_start = time.perf_counter()
    encrypted_aes_key = encrypt_aes_key_with_server_public(pem_public_key, aes_key)
    enc_time = (time.perf_counter() - enc_start) * 1000

    sock.sendall(len(encrypted_aes_key).to_bytes(4, byteorder='big'))
    sock.sendall(encrypted_aes_key)
    
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Alınan RSA Public Key: {pub_key_size} byte")
    print(f" Gönderilen Şifreli AES Key: {len(encrypted_aes_key)} byte")
    print(f" AES-128 Üretim Süresi: {gen_time:.4f} ms")
    print(f" RSA Şifreleme Süresi: {enc_time:.2f} ms")
    print(f" Toplam RSA El Sıkışma Süresi: {total_time:.2f} ms")
    print("[+] AES anahtarı RSA ile şifrelenip sunucuya gönderildi ve şifreleme aktifleşti!")

    return aes_key

# Sunucu tarafında RSA-2048 anahtar değişimi ve AES anahtarı türetme işlemleri için kullanılır.
def server_rsa_handshake(client_sock, recv_exact, start_time):
    print("RSA-2048 anahtar değişimi başlatılıyor...")
    gen_start = time.perf_counter()
    private_key, public_key = generate_rsa_keys()
    pem_public_key = get_public_key_pem(public_key)
    gen_time = (time.perf_counter() - gen_start) * 1000

    client_sock.sendall(len(pem_public_key).to_bytes(4, byteorder='big'))
    client_sock.sendall(pem_public_key)
    
    size_data = recv_exact(client_sock, 4)
    if not size_data:
        raise ConnectionError("İstemci bağlantısı kesildi (AES anahtar boyutu alınamadı).")
    aes_key_size = int.from_bytes(size_data, byteorder='big')
    if aes_key_size <= 0 or aes_key_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz şifreli AES anahtarı boyutu.")
    encrypted_aes_key = recv_exact(client_sock, aes_key_size)
    if not encrypted_aes_key:
        raise ConnectionError("İstemci bağlantısı kesildi (şifreli AES anahtarı alınamadı).")
    dec_start = time.perf_counter()
    aes_key = decrypt_aes_key(private_key, encrypted_aes_key)[:16]  # AES-128
    dec_time = (time.perf_counter() - dec_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Gönderilen RSA Public Key Boyutu: {len(pem_public_key)} byte")
    print(f" Alınan Şifreli AES Key Boyutu: {len(encrypted_aes_key)} byte")
    print(f" Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Şifre Çözme Süresi: {dec_time:.2f} ms")
    print(f" Toplam RSA El Sıkışma Süresi: {total_time:.2f} ms")

    return aes_key

# Sunucu tarafı için RSA-2048 anahtar çifti (Private Key + Public Key) üretir.
def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,  # Standart RSA açık üs değeri
        key_size=2048  # 2048-bit anahtar uzunluğu
    )
    public_key = private_key.public_key()  # Özel anahtardan eşleşen açık anahtarı çıkarır
    return private_key, public_key

# İstemciye ağ üzerinden göndermek için Public Key'i PEM bayt formatına çevirir.
def get_public_key_pem(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# İstemciden gelen kilitli AES anahtarını sadece sunucuda bulunan RSA Private Key ile çözer.
def decrypt_aes_key(private_key, encrypted_aes_key):
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(  # Güvenli RSA-OAEP (SHA-256) dolgulama şeması ile kilidi açar
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return aes_key

# İstemci tarafı için: Rastgele ürettiği 16 baytlık AES anahtarını sunucudan gelen RSA Public Key ile şifreler (kilitler).
def encrypt_aes_key_with_server_public(pem_public_key_data, aes_key):
    public_key = serialization.load_pem_public_key(pem_public_key_data)  # Gelen PEM baytlarını Public Key nesnesine yükler
    
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(  # Sunucuyla aynı RSA-OAEP (SHA-256) şemasını kullanarak AES şifresini kilitler (256 bayt çıkar)
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return encrypted_aes_key


