# Güvenli Haberleşme Projesi (crypto-network-project)

Karadeniz Teknik Üniversitesi – Of Teknoloji Fakültesi – Yazılım Mühendisliği Bölümü kapsamında geliştirilen Sunucu – İstemci – İstemci mimarili güvenli haberleşme uygulamasıdır.

İstemciler birbirine doğrudan bağlanmaz; her metin mesajı ve PDF dosyası önce merkezi sunucuya gönderilir, sunucu güvenli modda gelen veriyi çözer/loglar (PDF ise diske kaydeder) ve diğer istemciye o istemcinin oturum anahtarıyla yeniden şifreleyerek iletir.

Özellikler

- Çalışma Modları:
  - Güvensiz Mod: Metin ve PDF dosyaları şifresiz (düz metin) iletilir.
  - Güvenli Mod (AES-128): Oturum başında anahtar değişimi yapılır, tüm veri akışı AES-128 ile şifrelenir.
- Anahtar Dağıtım Yöntemleri:
  - 1 — RSA-2048 (`crypto/rsa_handler.py`)
  - 2 — Diffie-Hellman 2048 (`crypto/diffie_helman_handler.py`)
  - 3 — ECC / ECDH (SECP256R1) (`crypto/ecdh_handler.py`)
  - 4 — Kyber (ML-KEM-768) — Kuantum Sonrası (`crypto/ml_kem_handler.py`)
- AES Uygulama Seçenekleri:
  - Kütüphaneli AES-128-GCM (cryptography)
  - Manuel / Kütüphanesiz AES-128-CBC + PKCS#7 — S-Box, KeyExpansion, SubBytes, ShiftRows, MixColumns, AddRoundKey adımları saf Python ile kodlanmıştır (crypto/manuel_aes.py).
- Arayüzler: Hem komut satırı (CLI) hem de gerçek zamanlı Flask + Flask-SocketIO Web Arayüzü (CLI ve Web istemciler birbiriyle tam uyumludur).

## Proje Dosya Yapısı

```text
crypto-network-project/
├── server/
│   └── server.py                  # Komut satırı (CLI) merkezi sunucu (TCP :12345, UDP :12346)
├── client/
│   └── client.py                  # Komut satırı (CLI) istemci (otomatik UDP sunucu keşfi)
├── crypto/
│   ├── aes_handler.py             # Kütüphaneli (GCM) ve Manuel (CBC) AES-128 yöneticisi
│   ├── manuel_aes.py              # Kütüphanesiz saf Python AES-128 + karşılaştırma modülü
│   ├── rsa_handler.py             # RSA-2048 anahtar değişimi
│   ├── diffie_helman_handler.py   # Diffie-Hellman 2048 anahtar değişimi
│   ├── ecdh_handler.py            # ECDH (SECP256R1) anahtar değişimi
│   └── ml_kem_handler.py          # Kyber (ML-KEM-768) anahtar değişimi
├── server_ui/
│   ├── server_app.py              # Sunucu Web paneli sunucu mantığı (:5000)
│   └── templates/server.html      # Sunucu Web kontrol ve izleme arayüzü
├── client_ui/
│   ├── client_app.py              # İstemci Web paneli istemci mantığı (:5001)
│   └── templates/client.html      # İstemci Web sohbet, metrik ve AES karşılaştırma arayüzü
├── run_server_ui.py               # Sunucu Web arayüzünü başlatıcı
└── run_client_ui.py               # İstemci Web arayüzünü başlatıcı (--port parametreli)
```

## Kurulum Adımları

1. Python Kurulumu: Python 3.10 veya üzeri gereklidir (projede Python 3.13.3 ile test edilmiştir).
2. Depoyu Klonlama:
   git clone https://github.com/Zehra2706/crypto-network-project.git
   cd crypto-network-project

3. Gerekli Kütüphanelerin Kurulumu:
   pip install cryptography pqcrypto flask flask-socketio

## Hangi Bilgisayarda Hangi Program Çalıştırılacak?

Sistem en fazla 1 Sunucu + 2 İstemci olacak şekilde çalışır. Aynı ağdaki (Wi-Fi/LAN) farklı bilgisayarlarda veya tek bilgisayarda farklı portlarla çalıştırabilirsiniz.

### Yöntem 1: Web Arayüzü ile Çalıştırma

1. Sunucu Bilgisayarı (Bilgisayar A):
   python run_server_ui.py
   - Tarayıcıda http://localhost:5000 açılır.
   - Arayüzdeki "Sunucuyu Başlat" butonuna basın (TCP :12345 ve UDP :12346 açılır).
   - Diğer bilgisayarlardan bağlanmak için bu bilgisayarın yerel IPv4 adresini öğrenin (Windows CMD'de ipconfig).

2. 1. İstemci Bilgisayarı (Bilgisayar B):

   python run_client_ui.py
   - Tarayıcıda http://localhost:5001 açılır.
   - Sunucu IP Adresi alanına Bilgisayar A'nın IPv4 adresini\*\* (sunucu aynı bilgisayardaysa 127.0.0.1), benzersiz bir Kullanıcı Adı, çalışma modu, anahtar dağıtım yöntemi ve AES Uygulama Türünü seçip Sunucuya Bağlan'a basın.

3. 2. İstemci Bilgisayarı (Bilgisayar C veya Bilgisayar B'de 2. terminal):
   - Farklı bir bilgisayardaysa:
     python run_client_ui.py
   - Aynı bilgisayarda ikinci istemci açılacaksa farklı Web portu verin:
     python run_client_ui.py --port 5002

   - Açılan http://localhost:5002 ekranından yine Bilgisayar A'nın IPv4 adresi ve farklı bir kullanıcı adı ile bağlanın.

### Yöntem 2: Komut Satırı (CLI) ile Çalıştırma

Web arayüzü yerine doğrudan terminal üzerinden çalıştırmak için:

1. Sunucu Bilgisayarı (Bilgisayar A):
   python server/server.py

2. İstemci 1 ve İstemci 2 Bilgisayarları:
   python client/client.py
   - İstemci önce `UDP :12346` üzerinden ağdaki sunucuyu otomatik arar (3 deneme); bulamazsa manuel sunucu IP adresi ister.
   - Metin göndermek için doğrudan mesaj yazıp `Enter`'a basın; PDF göndermek için `/file dosya_yolu.pdf` komutunu kullanın.

## Ağ, Güvenlik Duvarı ve Wireshark Notları

- Güvenlik Duvarı: Farklı bilgisayarlardan bağlanırken sunucu bilgisayarında TCP=12345 ve otomatik keşif için UDP=12346 portlarına Windows Güvenlik Duvarı'ndan izin verilmelidir.
- Diffie-Hellman 2048 Süresi: Sunucu her DH bağlantısında sıfırdan 2048-bit güvenli asal ürettiği için el sıkışma bilgisayar hızına bağlı olarak **30–120 saniye** sürebilir (arayüzde 300 sn zaman aşımı tanımlıdır).
- Wireshark Filtreleri:
  - TCP mesaj ve anahtar değişimi trafiği: tcp.port == 12345
    - UDP otomatik keşif trafiği: udp.port == 12346

Grup Üyeleri

- Melisa Taşkara
- Zehra Gül Demir
- Arife Sultan Rende
