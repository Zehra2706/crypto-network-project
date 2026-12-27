from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import time

# İstemci tarafında Güvenli Mod (mode_choice == "2") ve Diffie-Hellman 2048 (crypto_choice == "2") seçip Sunucudan b'O' onayı geldikten sonra start_client() içindeki 
# if crypto_choice == '2': dalına girip client_dh_handshake(sock, recv_exact, start_time) çağrır
# , dönen aes_key ile AESHandler(aes_key, use_manual=(aes_type == "2")) kurulur.
def client_dh_handshake(sock, recv_exact, start_time):
    print("[*] Sunucudan Diffie-Hellman Public Key bekleniyor...")
    server_pub_size_data = recv_exact(sock, 4)
# İstemci, sunucunun gönderdiği DH açık anahtarının boyutunu recv_exact(sock, 4) ile okuyup server_pub_size'ı bulur
    if not server_pub_size_data: # Bağlantı erken kapandıysa durdur
        raise ConnectionError("Sunucu bağlantısı kesildi (DH public key boyutu alınamadı).")
    server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')#agdan gwlen 4 baytlık ham boyutu int değerine dönüştürür.
    if server_pub_size <= 0 or server_pub_size > 10 * 1024 * 1024:# Mantıksız/aşırı boyutu reddetmek iicn
        raise ValueError("Geçersiz DH public key boyutu.")
    server_dh_public_pem = recv_exact(sock, server_pub_size)#int’e çevrilen server_pub_size kadar veriyi soketten okuyup PEM formatında ham bayt olarak atar
    if not server_dh_public_pem:
        raise ConnectionError("Sunucu bağlantısı kesildi (DH public key alınamadı).")
    
    server_dh_public_key = load_peer_public_key(server_dh_public_pem)#anahtar suan duz metın halınde,bu duz metnı ıslemler yapılabılcek hale cevııro

    gen_start = time.perf_counter()
    client_dh_private = generate_dh_private_key(server_dh_public_key.parameters())#gelen anahtardan parametrelerı cekıp kenıdne ait gızlı anhatar yapıo
    client_dh_public_bytes = get_dh_public_bytes(client_dh_private)#istemcinin kendi gizlisinden istemcinin kendi açık anahtarını türetip PEM baytına çeviriyor ki sunucuya gönderebilelim
    gen_time = (time.perf_counter() - gen_start) * 1000#sureyı hesaplıo
    
    # İstemci kendi gizli anahtarını saklar, sadece açık anahtarını (4 bayt boyut + PEM) sunucuya gönderio
    sock.sendall(len(client_dh_public_bytes).to_bytes(4, byteorder='big'))
    sock.sendall(client_dh_public_bytes)
    
    # Kendi gizli anahtarı ile sunucunun açık anahtarını birleştirip HKDF üzerinden 16 baytlık ortak AES-128 şifresini hesaplar
    deriv_start = time.perf_counter()
    aes_key = derive_shared_key(client_dh_private, server_dh_public_key)[:16]  #ıstemcının gızlı anahtarı ve sunucunun acık anahtarını bırlestırıp AES oturum anahtarı türetiyor
    deriv_time = (time.perf_counter() - deriv_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Alınan DH Public Key: {server_pub_size} byte")
    print(f" Gönderilen DH Public Key: {len(client_dh_public_bytes)} byte")
    print(f" DH Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
    print(f" Toplam DH El Sıkışma Süresi: {total_time:.2f} ms")
    print("[+] Diffie-Hellman ortak anahtarı türetildi ve AES şifreleme aktifleştirildi!")

    return aes_key#uretılen aes keyi de donduruo

def server_dh_handshake(client_sock, recv_exact, start_time):
    gen_start = time.perf_counter()  # Süre ölçümü için sayacı başlatır
    dh_params = generate_dh_parameters()  # 2048-bit ortak DH parametrelerini (p, g) üretir
    server_dh_private = generate_dh_private_key(dh_params)  # Üretilen parametrelerden sunucunun private key'ini üretir
    server_dh_public_bytes = get_dh_public_bytes(server_dh_private)  # Private key'den PEM formatında public key üretir
    gen_time = (time.perf_counter() - gen_start) * 1000  # Anahtar üretim süresini (ms) hesaplar

    # Sunucu kendi gizli anahtarını saklar, açık anahtarını istemciye yollar
    client_sock.sendall(len(server_dh_public_bytes).to_bytes(4, byteorder='big'))  # Açık anahtarın 4 baytlık boyutu
    client_sock.sendall(server_dh_public_bytes)  # PEM açık anahtarın tamamı

    # İstemcinin gönderdiği açık anahtarını okur
    client_pub_size_data = recv_exact(client_sock, 4)
    if not client_pub_size_data:
        raise ConnectionError("İstemci bağlantısı kesildi (DH public key boyutu alınamadı).")
    client_pub_size = int.from_bytes(client_pub_size_data, byteorder='big')  # 4 bayt boyutu int'e çevirir
    if client_pub_size <= 0 or client_pub_size > 10 * 1024 * 1024:
        raise ValueError("Geçersiz DH public key boyutu.")
    client_dh_public_pem = recv_exact(client_sock, client_pub_size)  # İstemcinin PEM açık anahtarını okur
    if not client_dh_public_pem:
        raise ConnectionError("İstemci bağlantısı kesildi (DH public key alınamadı).")

    # Sunucu kendi gizli anahtarı ile istemcinin açık anahtarını birleştirerek birebir aynı 16 baytlık AES-128 şifresini hesaplar
    deriv_start = time.perf_counter()  # Ortak sır türetme süresini ölçmek için başlangıç zamanını alır
    client_dh_public_key = load_peer_public_key(client_dh_public_pem)  # PEM baytlarını işlem yapılabilir anahtar nesnesine çevirir
    aes_key = derive_shared_key(server_dh_private, client_dh_public_key)[:16]  # İlk 16 bayt = AES-128
    deriv_time = (time.perf_counter() - deriv_start) * 1000  # Ortak sır türetme süresi (ms)
    total_time = (time.perf_counter() - start_time) * 1000  # Toplam el sıkışma süresi (ms)

    print(f"Gönderilen DH Public Key Boyutu: {len(server_dh_public_bytes)} byte")  # Sunucunun yolladığı PEM anahtarının bayt uzunluğu
    print(f"Alınan DH Public Key Boyutu: {client_pub_size} byte")  # İstemciden gelen PEM anahtarının bayt uzunluğu
    print(f"Anahtar Üretim Süresi: {gen_time:.2f} ms")  # Sunucu DH parametre/anahtar üretim süresi
    print(f"Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")  # Exchange + HKDF süresi
    print(f"Toplam DH El Sıkışma Süresi: {total_time:.2f} ms")  # Bağlantı başından handshake sonuna toplam süre

    return aes_key #server icin uretilen keyi returnlar


# Sunucuda ortak 2048-bit güvenli asal sayı uretir
def generate_dh_parameters():
    return dh.generate_parameters(generator=2, key_size=2048)

# Ortak asal parametreleri kullanarak o tarafın kendi gizli DH Private Key'ini üretir
def generate_dh_private_key(parameters):
    return parameters.generate_private_key()

# Gizli anahtardan eşleşen açık anahtarı çıkarır ve ağdan gönderebilmek için PEM bayt dizisine çevirir
def get_dh_public_bytes(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Karşı taraftan ağ üzerinden gelen PEM baytlarını tekrar Python DH Public Key nesnesine çevirir
def load_peer_public_key(pem_data):
    return serialization.load_pem_public_key(pem_data)

# Kendi gizli Private Key'i ile karşıdan gelen Public Key'i matematiksel olarak birleştirip 16 baytlık (128-bit) ortak AES anahtarı türetir
def derive_shared_key(private_key, peer_public_key):
    # exchange(): Modüler üs alma işlemiyle iki bilgisayarda da birebir aynı çıkan 256 baytlık ham ortak sırrı hesaplar
    shared_secret = private_key.exchange(peer_public_key)
    
    # Ham ortak sırrın bitlerini homojen rastgele hale getirmek ve boyunu tam 16 bayta (AES-128) indirmek için HKDF (SHA-256) uygular
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,  # 16 bayt = 128-bit AES oturum anahtarı
        salt=None,
        info=b'handshake data',
    ).derive(shared_secret)
    
    return derived_key