from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import time

#Sunucu önce kendi RSA-2048 anahtar çiftini üretip yalnızca açık anahtarını soketten istemciye atar 
#ardından istemci bu açık anahtarı alıp kendi ürettiği rastgele 16 baytlık AES-128 oturum anahtarını kilitleyerek 
# oluşan şifreli paketi sunucuya geri yollar ve sunucu da kendi gizli RSA anahtarıyla bu paketi açıp aynı AES anahtarını elde eder

#istemci tarafında RSA-2048 kullanarak AES-128 oturum anahtarını sunucuya güvenli şekilde ulaştıran el sıkışma fonksiyonu
def client_rsa_handshake(sock, recv_exact, start_time):
    print("[*] Sunucudan RSA Public Key bekleniyor...")
    # Önce sunucunun göndereceği açık anahtarın kaç bayt olduğunu belirten ilk 4 baytı okur
    pub_key_size_data = recv_exact(sock, 4)
    if not pub_key_size_data:
        raise ConnectionError("Sunucu bağlantısı kesildi (RSA public key boyutu alınamadı).")
    # 4 baytlık uzunluk bilgisini tam sayıya çevirir 
    pub_key_size = int.from_bytes(pub_key_size_data, byteorder='big')
    if pub_key_size <= 0 or pub_key_size > 10 * 1024 * 1024:#mantiksiz boyut bilgisi kontrolu yaapr
        raise ValueError("Geçersiz RSA public key boyutu.")
    # Tam o boyuttaki PEM formatlı RSA açık anahtarını eksiksiz okur
    pem_public_key = recv_exact(sock, pub_key_size)#sunucunun gönderdiği RSA açık anahtarının boyutunu okuyup gelen veriden bu acık anahtarı alıp pem_public_key değişkene atar
    if not pem_public_key:
        raise ConnectionError("Sunucu bağlantısı kesildi (RSA public key alınamadı).")
    
    #  süresini ölçer
    gen_start = time.perf_counter()
    aes_key = os.urandom(16)  #  Oturum anahtarını (aes_key) sıfırdan üretir
    gen_time = (time.perf_counter() - gen_start) * 1000#suresini laiır

    enc_start = time.perf_counter()
    encrypted_aes_key = encrypt_aes_key_with_server_public(pem_public_key, aes_key)#AES anahtarını sunucunun RSA açık anahtarıyla kilitler
    enc_time = (time.perf_counter() - enc_start) * 1000

    # sunucuya gönderir Şifreli AES anahtarını 
    sock.sendall(len(encrypted_aes_key).to_bytes(4, byteorder='big'))
    sock.sendall(encrypted_aes_key)
    
    # El sıkışmanın başından sonuna kadar geçen toplam süreyi milisaniye cinsinden hesaplar
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Alınan RSA Public Key: {pub_key_size} byte")
    print(f" Gönderilen Şifreli AES Key: {len(encrypted_aes_key)} byte")
    print(f" AES-128 Üretim Süresi: {gen_time:.4f} ms")
    print(f" RSA Şifreleme Süresi: {enc_time:.2f} ms")
    print(f" Toplam RSA El Sıkışma Süresi: {total_time:.2f} ms")
    print("[+] AES anahtarı RSA ile şifrelenip sunucuya gönderildi ve şifreleme aktifleşti!")

    return aes_key

# serverin kendi anahtar cigtini uretmesını saglar
def server_rsa_handshake(client_sock, recv_exact, start_time):
    print("RSA-2048 anahtar değişimi başlatılıyor...")
    gen_start = time.perf_counter()#sureyı olcer
    private_key, public_key = generate_rsa_keys()#ilgili fonksiyona yonlendiri
    pem_public_key = get_public_key_pem(public_key)  # urettıgımız acık anahtarı agdan gondermek ıcın pem formatına cevıırr
    gen_time = (time.perf_counter() - gen_start) * 1000

    # Açık anahtarın önce 4 baytlık uzunluğunu, ardından kendisini istemciye gönderir
    client_sock.sendall(len(pem_public_key).to_bytes(4, byteorder='big'))
    client_sock.sendall(pem_public_key)
    

    size_data = recv_exact(client_sock, 4)  # İstemcinin göndereceği şifreli AES anahtarının uzunluğunu belirten ilk 4 baytı okur
    if not size_data:  # Bağlantı erken kapandıysa veya boyut verisi gelmediyse
        raise ConnectionError("İstemci bağlantısı kesildi (AES anahtar boyutu alınamadı).")
    aes_key_size = int.from_bytes(size_data, byteorder='big')  # 4 baytlık büyük-endian (big-endian) boyutu tam sayıya çevirir
    if aes_key_size <= 0 or aes_key_size > 10 * 1024 * 1024:  # Sıfır/negatif veya 10 MB üstü mantıksız boyutları reddeder
        raise ValueError("Geçersiz şifreli AES anahtarı boyutu.")
    encrypted_aes_key = recv_exact(client_sock, aes_key_size)  # soket uzerınden sıfrelenmıs halde olan ıstemcını gonderdıgı oturum anahtarını alıyo
    if not encrypted_aes_key:  # Anahtar gövdesi gelmeden bağlantı koptuysa
        raise ConnectionError("İstemci bağlantısı kesildi (şifreli AES anahtarı alınamadı).")


    dec_start = time.perf_counter()
    aes_key = decrypt_aes_key(private_key, encrypted_aes_key)[:16] #bu paketi açıp gerçek aes_key değerini çıkarıyo
    dec_time = (time.perf_counter() - dec_start) * 1000
    total_time = (time.perf_counter() - start_time) * 1000

    print(f" Gönderilen RSA Public Key Boyutu: {len(pem_public_key)} byte")
    print(f" Alınan Şifreli AES Key Boyutu: {len(encrypted_aes_key)} byte")
    print(f" Anahtar Üretim Süresi: {gen_time:.2f} ms")
    print(f" Şifre Çözme Süresi: {dec_time:.2f} ms")
    print(f" Toplam RSA El Sıkışma Süresi: {total_time:.2f} ms")

    return aes_key

# Sunucu için birbirine matematiksel bağlı RSA-2048 anahtar çifti üretir
def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,  # Dünya standardı güvenli RSA açık üs sayısı
        key_size=2048  # 2048-bit anahtar uzunluğu
    )
    public_key = private_key.public_key()  # Özel anahtardan eşleşen açık kilidi (Public Key) çıkarır
    return private_key, public_key

# Matematiksel Public Key nesnesini ağ kablosundan gönderebilmek için standart PEM metin/bayt formatına (451 bayt) çevirir
def get_public_key_pem(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

# Sunucu tarafında: İstemciden gelen 256 baytlık kilitli kutuyu sunucunun gizli Private Key'i ve OAEP şemasıyla açıp 16 bayt AES şifresini çıkarır
def decrypt_aes_key(private_key, encrypted_aes_key):
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(  # OAEP dolgulaması: Rastgele maskelemeyi çözerek içindeki gerçek 16 baytlık anahtarı çıkarır
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return aes_key

# İstemci tarafında: Rastgele ürettiği 16 baytlık AES anahtarını sunucudan gelen RSA Public Key ve OAEP (SHA-256) ile kilitler
def encrypt_aes_key_with_server_public(pem_public_key_data, aes_key):
    # Ağdan gelen PEM baytlarını Python'un kullanabileceği Public Key nesnesine geri çevirir
    public_key = serialization.load_pem_public_key(pem_public_key_data)
    
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(  # OAEP: Şifrelemeden önce rastgelelik ekleyerek her seferinde farklı 256 baytlık güvenli şifreli çıktı üretir
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return encrypted_aes_key