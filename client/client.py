import os
import socket
import sys
import threading
import struct
import json
import time

# Proje ana dizinini en basta arama yoluna ekle (Import hatalarını önler)
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from crypto.diffie_helman_handler import client_dh_handshake
from crypto.ecdh_handler import client_ecdh_handshake
from crypto.rsa_handler import client_rsa_handshake
from crypto.ml_kem_handler import client_ml_kem_handshake
from crypto.aes_handler import AESHandler


PORT = 12345

aes_handler = None

def send_all(sock, data):
    total_sent = 0
    while total_sent < len(data):
        sent = sock.send(data[total_sent:])
        if sent == 0:
            raise RuntimeError("Soket bağlantısı koptu.")
        total_sent += sent

#Gönderilecek metin veya PDF verisini JSON başlığıyla birleştirip tek paket haline getirir, güvenli moddaysa AES ile şifreler ve başına toplam uzunluğunu ekleyerek sunucuya gönderir.
def send_packet(sock, packet_type, payload_bytes, filename=None):
    global aes_handler

    header = {
        "type": packet_type,      # 'text' veya 'file'
        "filename": filename,
        "size": len(payload_bytes)
    }
    header_bytes = json.dumps(header).encode('utf-8')
    header_len = struct.pack("!I", len(header_bytes))
    
    full_payload = header_len + header_bytes + payload_bytes

    if aes_handler is not None:
        full_payload = aes_handler.encrypt(full_payload)

    total_size = struct.pack("!I", len(full_payload))
    send_all(sock, total_size + full_payload)
    print(f"[*] Gönderilen paket boyutu: {len(total_size + full_payload)} byte")

# Verinin eksiksiz alınmasını saglar.
def recv_exact(sock, num_bytes):
    data = bytearray()
    while len(data) < num_bytes:
        packet = sock.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)

# Sunucudan gelen yönlendirilmiş paketleri karşılar ve çözer.
def receive_messages(sock):
    global aes_handler

    while True:
        try:
            raw_size = recv_exact(sock, 4)
            if not raw_size:
                break
            total_size = struct.unpack("!I", raw_size)[0]

            payload = recv_exact(sock, total_size)
            if not payload:
                break

            if aes_handler is not None:
                payload = aes_handler.decrypt(payload)

            header_len = struct.unpack("!I", payload[:4])[0]
            header_bytes = payload[4:4 + header_len]
            header = json.loads(header_bytes.decode('utf-8'))

            content = payload[4 + header_len:]

            if header["type"] == "text":
                print(f"\n[Gelen Mesaj]: {content.decode('utf-8')}\n> ", end="")
            elif header["type"] == "file":
                saved_name = "alinan_" + header["filename"]
                with open(saved_name, "wb") as f:
                    f.write(content)
                print(f"\n[Dosya Alındı]: {saved_name} ({len(content)} bayt)\n> ", end="")

        except Exception as e:
            print(f"\n[-] Bağlantı sonlandı: {e}")
            break


DISCOVERY_PORT = 12346

def discover_server_ip(timeout=1.5):
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    udp_sock.settimeout(timeout)
    try:
        # Tek paket kaybına karşı 3 kez deneme yap
        for _ in range(3):
            try:
                udp_sock.sendto(b"DISCOVER_CRYPTO_SERVER", ("255.255.255.255", DISCOVERY_PORT))
                data, addr = udp_sock.recvfrom(1024)
                if data == b"CRYPTO_SERVER_HERE":
                    print(f"[+] Sunucu ağda otomatik bulundu: {addr[0]}")
                    return addr[0]
            except socket.timeout:
                continue

        manual_ip = input("[!] Otomatik bulunamadı. Sunucu IP adresini girin (Yerel için Enter): ").strip()
        return manual_ip if manual_ip else "127.0.0.1"
    finally:
        udp_sock.close()

def start_client():
    global aes_handler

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


    crypto_choice = "0"
    aes_type = "1"  # 1: Kütüphaneli (GCM), 2: Manuel (CBC)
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


    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    SERVER_IP = discover_server_ip()

    try:
        sock.connect((SERVER_IP, PORT))
    except Exception as e:
        print(f"[-] Sunucuya bağlanılamadı: {e}")
        return

    print("[+] Sunucuya bağlanıldı.")
    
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


    # Dinleme thread'i
    recv_thread = threading.Thread(target=receive_messages, args=(sock,), daemon=True)
    recv_thread.start()

    print("\n--- İletişim Başladı ---")
    print("Mesaj göndermek için doğrudan metin yazıp Enter'a basın.")
    print("PDF göndermek için: /file dosya_yolu.pdf\n")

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

    sock.close()

if __name__ == "__main__":
    start_client()