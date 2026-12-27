import os
import socket
import sys
import threading
import struct
import json
import time

# Proje ana dizinini en basta arama yoluna ekle
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from crypto.diffie_helman_handler import client_dh_handshake
from crypto.ecdh_handler import client_ecdh_handshake
from crypto.rsa_handler import client_rsa_handshake
from crypto.ml_kem_handler import client_ml_kem_handshake
from crypto.aes_handler import AESHandler


PORT = 12345  # Sunucunun dinlediği TCP portu

aes_handler = None# El sıkışma bitene kadar şifreleme nesnesi henüz yok
#elimizde bize gelen data dizisinin tamamını TCP soketi üzerinden karşı tarafa göndermek icin
#Düz sock.send() yapsaydik büyük PDF dosyalarında veya ağ tamponu dolduğunda verinin yalnızca bir kısmını gönderebilir ve kalanını atlayabilmesine karsi 
def send_all(sock, data):
    total_sent = 0                          # Şu ana kadar gönderilen bayt sayısını tutmak iicn
    while total_sent < len(data):           # Tüm veri bitene kadar dönmesi iicn
        sent = sock.send(data[total_sent:]) # Kalan parçadan gönderebildiği kadarını yollar
        if sent == 0:                       # 0 bayt döndüyse karşı taraf bağlantıyı kapatmıştır kontrolu
            raise RuntimeError("Soket bağlantısı koptu.")
        total_sent += sent                  # Gönderilen miktarı toplama ekler

# Gönderilecek metin veya PDF verisini JSON başlığıyla birleştirip tek paket haline getirir,
# güvenli moddaysa AES ile şifreler ve başına toplam uzunluğunu ekleyerek sunucuya gönderir.
def send_packet(sock, packet_type, payload_bytes, filename=None):
    global aes_handler  # Modül seviyesindeki oturum AES nesnesine erişir (Güvensiz modda None kalır)

    # Paketin ne olduğunu (metin/PDF), adını ve ham bayt uzunluğunu tutan üst bilgi sözlüğü olusturduk
    header = {
        "type": packet_type,         # 'text' veya 'file'
        "filename": filename,        # PDF ise dosya adı, metinse None
        "size": len(payload_bytes)   # Asıl veri gövdesinin bayt cinsinden boyutu
    }
    # JSON sözlüğünü metne çevirip UTF-8 standartlarina uyumlu olmasini sagladik
    header_bytes = json.dumps(header).encode('utf-8')
    # Başlık uzunluğunu 4 baytlık ağ bayt sırasına (Big-Endian unsigned int) paketler
    header_len = struct.pack("!I", len(header_bytes))

    #full payloadi olusturur
    full_payload = header_len + header_bytes + payload_bytes

    # Güvenli mod aktifse  başlık dahil tamamını şifreler
    if aes_handler is not None:
        full_payload = aes_handler.encrypt(full_payload)

    # Dış zarf için şifreli/açık gövdenin toplam boyutunu 4 bayt olarak öneke yazar
    total_size = struct.pack("!I", len(full_payload))
    # TCP akışında paket sınırını korumak için [4B toplam boyut + gövde] verisini eksiksiz yollar
    send_all(sock, total_size + full_payload)
    # Konsola yazdırır
    print(f"[*] Gönderilen paket boyutu: {len(total_size + full_payload)} byte")

def recv_exact(sock, num_bytes):
    data = bytearray()                      # Gelen parçaları biriktirmek için değiştirilebilir bayt tamponu olusturduk
    while len(data) < num_bytes:            # İstenen toplam bayt sayısına ulaşana kadar döner ve
        packet = sock.recv(num_bytes - len(data))  # Sadece kalan eksik bayt sayısı kadar okur
        if not packet:                      # Boş dönerse karşı taraf bağlantıyı kapatmış 
            return None
        data.extend(packet)                 # Gelen parçayı tamponun sonuna ekler
    return bytes(data)                      # Tamamlanan veriyi sabit (immutable) bytes olarak döndürür


# Sunucudan gelen yönlendirilmiş paketleri karşılar ve çözer.
def receive_messages(sock):
    global aes_handler  # Güvenli modda oturum AES nesnesine erişir; güvensiz modda None'dır

    while True:  # Bağlantı açık kaldığı sürece gelen paketleri arka planda dinler
        try:
            #  Dış zarfın 4 baytlık toplam boyut bilgisini eksiksiz okur
            raw_size = recv_exact(sock, 4)
            if not raw_size:  # Soket kapandıysa döngüden çıkma kontrou
                break
            total_size = struct.unpack("!I", raw_size)[0]  # Big-Endian unsigned int -> sayı

            # Belirtilen toplam boyut kadar şifreli veya açık gövdeyi okur
            payload = recv_exact(sock, total_size)
            if not payload:
                break

            #  Güvenli moddaysa JSON başlığı dahil tüm gövdeyi kendi AES anahtarıyla çözer
            if aes_handler is not None:
                payload = aes_handler.decrypt(payload)

            #İç zarfı ayırır
            header_len = struct.unpack("!I", payload[:4])[0]
            header_bytes = payload[4:4 + header_len]
            header = json.loads(header_bytes.decode('utf-8'))

            # Başlıktan sonraki ham metin veya PDF baytlarını al
            content = payload[4 + header_len:]

            #  Paket tipine göre ekrana yazdır veya diske kaydeder
            if header["type"] == "text":
                print(f"\n[Gelen Mesaj]: {content.decode('utf-8')}\n ", end="")
            elif header["type"] == "file":
                saved_name = "alinan_" + header["filename"]
                with open(saved_name, "wb") as f:
                    f.write(content)  # PDF baytlarını ikili (binary) modda dosyaya yaz
                print(f"\n[Dosya Alındı]: {saved_name} ({len(content)} bayt)\n ", end="")

        except Exception as e:
            # Kopma, bozuk paket veya şifre çözme hatasında döngüyü sonlandır
            print(f"\n[-] Bağlantı sonlandı: {e}")
            break


DISCOVERY_PORT = 12346  # Sunucunun yayın dinlediği UDP keşif portu

def discover_server_ip(timeout=1.5):
    # UDP (SOCK_DGRAM) soketi açar 
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Yerel ağdaki tüm cihazlara yayın atabilmek için izni verir
    udp_sock.setsockopt(socket.AF_INET, socket.SO_BROADCAST, 1)
    # Sunucu yanıt vermezse sonsuz beklememek için zaman aşımı koyar
    udp_sock.settimeout(timeout)
    try:
        # UDP paket kaybı olabileceği için ağa 3 kez yayın gönderir
        for _ in range(3):
            try:
                udp_sock.sendto(b"DISCOVER_CRYPTO_SERVER", ("255.255.255.255", DISCOVERY_PORT))
                data, addr = udp_sock.recvfrom(1024)  # Yanıtı ve gönderenin (IP, port) bilgisini alır
                if data == b"CRYPTO_SERVER_HERE":   # Doğru sunucu yanıtıysa IP'sini döndürür
                    print(f"[+] Sunucu ağda otomatik bulundu: {addr[0]}")
                    return addr[0]
            except socket.timeout:
                continue  # Yanıt gelmezse sonraki denemeye geçer

        # 3 denemede de bulunamazsa kullanıcıdan elle IP ister; boşsa localhost (127.0.0.1) döner
        manual_ip = input("[!] Otomatik bulunamadı. Sunucu IP adresini girin (Yerel için Enter): ").strip()
        return manual_ip if manual_ip else "127.0.0.1"
    finally:
        udp_sock.close()  # Fonksiyon bitiminde UDP soketini her durumda kapatır

#istemciden bilgileri alip ilgili kontrolleri yapıp baglanmasını saglar sunucuya
def start_client():
    global aes_handler  # Oturum boyunca kullanılacak AES şifreleyiciyi günceller

    # Kullanıcıdan zorunlu ayarları alır
    while True:
        client_name = input("Kullanıcı Adı: ").strip()
        if client_name:
            break
        print("[-] Kullanıcı adı boş bırakılamaz!")

    while True:
        print("\n--- Çalışma Modu Seçin ---")
        print("1. Güvensiz Mod (Şifresiz)")
        print("2. Güvenli Mod (AES Şifreli)")
        mode_choice = input("Seçiminiz (1/2): ").strip()
        if mode_choice in ("1", "2"):
            break
        print("[-] Geçersiz seçim! Lütfen 1 veya 2 girin.")

    crypto_choice = "0"   # Güvensiz modda anahtar değişimi yapılmaz
    aes_type = "1"        # 1: Kütüphaneli (GCM), 2: Manuel (CBC)
    if mode_choice == "2":
        while True:
            print("\n--- Şifreleme Yöntemi Seçin ---")
            print("1. RSA-2048")
            print("2. Diffie-Hellman 2048")
            print("3. ECC (ECDH)")
            print("4. Kyber (ML-KEM-768)")
            crypto_choice = input("Seçiminiz (1-4): ").strip()
            if crypto_choice in ("1", "2", "3", "4"):
                break
            print("[-] Geçersiz seçim! Lütfen 1 ile 4 arasında bir sayı girin.")

        while True:
            print("\n--- AES Uygulama Türü Seçin ---")
            print("1. Kütüphaneli AES-128 (GCM)")
            print("2. Manuel / Kütüphanesiz AES-128 (CBC)")
            aes_type = input("Seçiminiz (1/2): ").strip()
            if aes_type in ("1", "2"):
                break
            print("[-] Geçersiz seçim! Lütfen 1 veya 2 girin.")

    #  Sunucuyu UDP 12346 ile bulur ve TCP 12345 soketiyle bağlanır
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    SERVER_IP = discover_server_ip()

    try:
        sock.connect((SERVER_IP, PORT))
    except Exception as e:
        print(f"[-] Sunucuya bağlanılamadı: {e}")
        return

    print("[+] Sunucuya bağlanıldı.")

    #  4 satırlık tanıtımı gönderip sunucudan tek baytlık 'O' (onay) veya 'E' (red) bekler
    handshake_intro = f"{client_name}\n{mode_choice}\n{crypto_choice}\n{aes_type}\n"
    try:
        sock.sendall(handshake_intro.encode('utf-8'))
        status_byte = recv_exact(sock, 1)
    except OSError as e:
        print(f"\n[-] Sunucu ile iletişim kurulamadı: {e}")
        sock.close()
        return

    if not status_byte:
        print("\n[-] Sunucu bağlantıyı kapattı.")
        sock.close()
        return

    if status_byte == b'E':
        try:
            error_message = sock.recv(1024).decode('utf-8', errors='replace')
        except OSError:
            error_message = ""
        print(f"\n{error_message or '[-] Sunucu bağlantıyı reddetti.'}")
        sock.close()
        return

    if status_byte != b'O':
        print("\n[-] Sunucudan beklenmeyen yanıt alındı.")
        sock.close()
        return

    # Güvenli moddaysa seçilen algoritma ile el sıkışıp 16B AES anahtarından AESHandler kurar
    if mode_choice == "2":
        start_time = time.perf_counter()
        try:
            if crypto_choice == '1':
                aes_key = client_rsa_handshake(sock, recv_exact, start_time)
            elif crypto_choice == '2':
                aes_key = client_dh_handshake(sock, recv_exact, start_time)
            elif crypto_choice == '3':
                aes_key = client_ecdh_handshake(sock, recv_exact, start_time)
            elif crypto_choice == '4':
                aes_key = client_ml_kem_handshake(sock, recv_exact, start_time)

            aes_handler = AESHandler(aes_key, use_manual=(aes_type == "2"))
        except (OSError, ValueError, TypeError) as e:
            print(f"\n[-] El sıkışma başarısız oldu: {e}")
            sock.close()
            return

    # Arka planda gelen mesaj/PDF paketlerini dinleyen thread'i başlatır
    recv_thread = threading.Thread(target=receive_messages, args=(sock,), daemon=True)
    recv_thread.start()

    print("\n--- İletişim Başladı ---")
    print("Mesaj göndermek için doğrudan metin yazıp Enter'a basın.")
    print("PDF göndermek için: /file dosya_yolu.pdf\n")

    # klavyeden metin veya '/file yol.pdf' okuyup sunucuya paketler
    while True:
        try:
            msg = input("> ")
            if not msg:
                continue

            if msg.startswith("/file "):
                filepath = msg.split(" ", 1)[1].strip()
                if not os.path.exists(filepath):
                    print(f"[-] Dosya bulunamadı: {filepath}")
                    continue
                filename = os.path.basename(filepath)
                with open(filepath, "rb") as f:
                    file_data = f.read()
                send_packet(sock, "file", file_data, filename=filename)
                print(f"[+] '{filename}' ({len(file_data)} bayt) sunucuya gönderildi.")
            else:
                formatted_msg = f"{client_name}: {msg}"
                send_packet(sock, "text", formatted_msg.encode('utf-8'))
        except (KeyboardInterrupt, EOFError):
            break

    sock.close()  # Döngü bitince TCP soketini kapatır

if __name__ == "__main__":
    start_client()  # Dosya doğrudan çalıştırıldığında istemciyi başlatır