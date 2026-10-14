import os
import socket
import sys
import threading
import struct
import json

# 1. Proje ana dizinini arama yoluna ekle (en başta olmalı)
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# 2. crypto klasörünün altından import et (AESHandler'ı da ekledik)
from crypto.rsa_handler import encrypt_aes_key_with_server_public, AESHandler

SERVER_IP = "10.16.97.158"  # Aynı makinede test için 127.0.0.1
PORT = 12345

# Global AES yöneticisi (Güvenli modda dolacak)
aes_handler = None

def send_all(sock, data):
    total_sent = 0
    while total_sent < len(data):
        sent = sock.send(data[total_sent:])
        if sent == 0:
            raise RuntimeError("Soket bağlantısı koptu.")
        total_sent += sent

def send_packet(sock, packet_type, payload_bytes, filename=None):
    """
    Paket Yapısı:
    [4 byte Header Uzunluğu] + [JSON Header] + [Asıl Veri (Şifreli veya Düz)]
    """
    global aes_handler

    # EĞER GÜVENLİ MOD AKTİFSE ASIL VERİYİ (PAYLOAD) AES İLE ŞİFRELE
    if aes_handler is not None:
        payload_bytes = aes_handler.encrypt_payload(payload_bytes)

    header = {
        "type": packet_type,      # 'text' veya 'file'
        "filename": filename,
        "size": len(payload_bytes)
    }
    header_bytes = json.dumps(header).encode('utf-8')
    header_len = struct.pack("!I", len(header_bytes))

    full_payload = header_len + header_bytes + payload_bytes
    total_size = struct.pack("!I", len(full_payload))
    
    send_all(sock, total_size + full_payload)

def receive_messages(sock):
    """Sunucudan gelen yönlendirilmiş paketleri karşılar ve çözer."""
    global aes_handler

    while True:
        try:
            # 1. Toplam payload uzunluğu
            raw_size = sock.recv(4)
            if not raw_size or len(raw_size) < 4:
                break
            total_size = struct.unpack("!I", raw_size)[0]

            # Payload'ı eksiksiz al
            payload = bytearray()
            while len(payload) < total_size:
                packet = sock.recv(min(4096, total_size - len(payload)))
                if not packet:
                    break
                payload.extend(packet)

            # Header uzunluğunu oku
            header_len = struct.unpack("!I", payload[:4])[0]
            header_bytes = payload[4:4 + header_len]
            header = json.loads(header_bytes.decode('utf-8'))

            # Şifreli/Düz içerik
            content = bytes(payload[4 + header_len:])

            # EĞER GÜVENLİ MOD AKTİFSE GELEN VERİYİ ÇÖZ
            if aes_handler is not None:
                try:
                    content = aes_handler.decrypt_payload(content)
                except Exception as dec_err:
                    print(f"\n[-] Şifre çözme hatası: {dec_err}")
                    continue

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

def start_client():
    global aes_handler

    client_name = input("Kullanıcı Adı: ").strip()

    print("\n--- Çalışma Modu Seçin ---")
    print("1. Güvensiz Mod (Şifresiz)")
    print("2. Güvenli Mod (AES Şifreli)")
    mode_choice = input("Seçiminiz (1/2): ").strip()

    crypto_choice = "0"
    if mode_choice == "2":
        print("\n--- Şifreleme Yöntemi Seçin ---")
        print("1. RSA-2048")
        print("2. Diffie-Hellman 2048")
        print("3. ECC (ECDH)")
        print("4. Kyber (ML-KEM-768)")
        crypto_choice = input("Seçiminiz (1-4): ").strip()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        sock.connect((SERVER_IP, PORT))
    except Exception as e:
        print(f"[-] Sunucuya bağlanılamadı: {e}")
        return

    print("[+] Sunucuya bağlanıldı.")
    
    # Sunucuya sırasıyla kullanıcı adını, mod seçimini ve kripto seçimini gönderiyoruz
    sock.sendall(client_name.encode('utf-8'))
    sock.sendall(mode_choice.encode('utf-8'))
    sock.sendall(crypto_choice.encode('utf-8'))

    # Eğer Güvenli Mod ve RSA (seçenek 1) seçildiyse anahtar değişimi yapılır
    if mode_choice == "2" and crypto_choice == '1':
        print("[*] Sunucudan RSA Public Key bekleniyor...")
        pub_key_size_data = sock.recv(4)
        pub_key_size = int.from_bytes(pub_key_size_data, byteorder='big')
        pem_public_key = sock.recv(pub_key_size)

        # 16 baytlık rastgele AES oturum anahtarı üret
        aes_key = os.urandom(16)

        # Sunucunun public key'i ile AES anahtarını şifrele ve sunucuya yolla
        encrypted_aes_key = encrypt_aes_key_with_server_public(pem_public_key, aes_key)
        sock.sendall(len(encrypted_aes_key).to_bytes(4, byteorder='big'))
        sock.sendall(encrypted_aes_key)
        
        # İstemci tarafında AES yöneticisini aktif et
        aes_handler = AESHandler(aes_key)
        print("[+] AES anahtarı RSA ile şifrelenip sunucuya gönderildi ve şifreleme aktifleşti!")

    # Dinleme thread'i
    recv_thread = threading.Thread(target=receive_messages, args=(sock,), daemon=True)
    recv_thread.start()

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
                print(f"[+] '{filename}' sunucuya gönderildi.")
            else:
                formatted_msg = f"{client_name}: {msg}"
                send_packet(sock, "text", formatted_msg.encode('utf-8'))
        except (KeyboardInterrupt, EOFError):
            break

    sock.close()

if __name__ == "__main__":
    start_client()