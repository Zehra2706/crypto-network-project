import os
import socket
import sys
import threading
import struct
import json
import time

# 1. Proje ana dizinini arama yoluna ekle
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from crypto.diffie_helman_handler import (
    generate_dh_private_key,
    get_dh_public_bytes,
    load_peer_public_key,
    derive_shared_key,
)
from crypto.ecdh_handler import (
    generate_ecdh_private_key,
    get_ecdh_public_bytes,
    load_peer_ecdh_public_key,
    derive_ecdh_shared_key,
)
from crypto.rsa_handler import encrypt_aes_key_with_server_public
from crypto.aes_handler import AESHandler

SERVER_IP = "127.0.0.1"  # Farklı makinede bağlanacaksan sunucu IP'sini yaz (örn: "10.184.88.158")
PORT = 12345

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
    [4 bayt Toplam Uzunluk] + [AES ile Şifrelenmiş (Header Uzunluğu + JSON Header + Veri)]
    """
    global aes_handler

    # 1. JSON Header'ı oluştur
    header = {
        "type": packet_type,      # 'text' veya 'file'
        "filename": filename,
        "size": len(payload_bytes)
    }
    header_bytes = json.dumps(header).encode('utf-8')
    header_len = struct.pack("!I", len(header_bytes))

    # 2. Paketi ham olarak birleştir
    full_payload = header_len + header_bytes + payload_bytes

    # 3. Güvenli mod aktifse TÜM paketi şifrele
    if aes_handler is not None:
        full_payload = aes_handler.encrypt(full_payload)

    # 4. Toplam boyutu başa koyup gönder
    total_size = struct.pack("!I", len(full_payload))
    send_all(sock, total_size + full_payload)
    print(f"[*] Gönderilen toplam paket boyutu: {len(total_size + full_payload)} byte")

def recv_exact(sock, num_bytes):
    data = bytearray()
    while len(data) < num_bytes:
        packet = sock.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)

def receive_messages(sock):
    """Sunucudan gelen yönlendirilmiş paketleri karşılar ve çözer."""
    global aes_handler

    while True:
        try:
            # 1. Toplam payload uzunluğu
            raw_size = recv_exact(sock, 4)
            if not raw_size:
                break
            total_size = struct.unpack("!I", raw_size)[0]

            # 2. Paketi eksiksiz al
            payload = recv_exact(sock, total_size)
            if not payload:
                break

            # 3. Güvenli mod aktifse ÖNCE şifreyi çöz
            if aes_handler is not None:
                payload = aes_handler.decrypt(payload)

            # 4. Şifresi çözülmüş paketten Header ve İçeriği ayır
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
        print("3. ECC (ECDH - SECP256R1)")
        crypto_choice = input("Seçiminiz (1-3): ").strip()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        sock.connect((SERVER_IP, PORT))
    except Exception as e:
        print(f"[-] Sunucuya bağlanılamadı: {e}")
        return

    print("[+] Sunucuya bağlanıldı.")
    
    # Sunucuya seçimleri gönder
    sock.sendall(client_name.encode('utf-8'))
    sock.sendall(mode_choice.encode('utf-8'))
    sock.sendall(crypto_choice.encode('utf-8'))

    # Sunucudan mod onayı bekle ('O' -> Onay, 'E' -> Hata/Red)
    status_byte = sock.recv(1)
    if status_byte == b'E':
        error_message = sock.recv(1024).decode('utf-8')
        print(f"\n{error_message}")
        sock.close()
        return

    if mode_choice == "2":
        # ---------------- RSA-2048 ----------------
        if crypto_choice == '1':
            print("[*] Sunucudan RSA Public Key bekleniyor...")
            start_time = time.perf_counter()

            pub_key_size_data = recv_exact(sock, 4)
            pub_key_size = int.from_bytes(pub_key_size_data, byteorder='big')
            pem_public_key = recv_exact(sock, pub_key_size)
            
            # Rastgele 256-bit AES anahtarı üret ve RSA ile şifrele
            aes_key = os.urandom(32)
            enc_start = time.perf_counter()
            encrypted_aes_key = encrypt_aes_key_with_server_public(pem_public_key, aes_key)
            enc_time = (time.perf_counter() - enc_start) * 1000

            sock.sendall(len(encrypted_aes_key).to_bytes(4, byteorder='big'))
            sock.sendall(encrypted_aes_key)
            
            aes_handler = AESHandler(aes_key)
            total_time = (time.perf_counter() - start_time) * 1000

            print(f"[METRİK] Alınan RSA Public Key Boyutu: {pub_key_size} byte")
            print(f"[METRİK] Gönderilen Şifreli AES Boyutu: {len(encrypted_aes_key)} byte")
            print(f"[METRİK] AES Şifreleme Süresi: {enc_time:.2f} ms")
            print(f"[METRİK] Toplam RSA El Sıkışma Süresi: {total_time:.2f} ms")
            print("[+] AES şifreleme başarıyla aktifleşti!")

        # ------------ Diffie-Hellman 2048 ------------
        elif crypto_choice == '2':
            print("[*] Sunucudan Diffie-Hellman Public Key bekleniyor...")
            start_time = time.perf_counter()

            # 1. Sunucunun DH Public Key'ini al
            server_pub_size_data = recv_exact(sock, 4)
            server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
            server_dh_public_pem = recv_exact(sock, server_pub_size)
            
            server_dh_public_key = load_peer_public_key(server_dh_public_pem)
            
            # 2. İstemci kendi DH anahtarını üretir
            key_gen_start = time.perf_counter()
            client_dh_private = generate_dh_private_key(server_dh_public_key.parameters())
            client_dh_public_bytes = get_dh_public_bytes(client_dh_private)
            key_gen_time = (time.perf_counter() - key_gen_start) * 1000

            # 3. Kendi Public Key'ini sunucuya gönder
            sock.sendall(len(client_dh_public_bytes).to_bytes(4, byteorder='big'))
            sock.sendall(client_dh_public_bytes)
            
            # 4. Ortak gizli anahtarı türet
            aes_key = derive_shared_key(client_dh_private, server_dh_public_key)
            aes_handler = AESHandler(aes_key)
            total_time = (time.perf_counter() - start_time) * 1000

            print(f"[METRİK] Sunucudan Alınan DH Public Key: {server_pub_size} byte")
            print(f"[METRİK] Gönderilen DH Public Key: {len(client_dh_public_bytes)} byte")
            print(f"[METRİK] DH Anahtar Üretim Süresi: {key_gen_time:.2f} ms")
            print(f"[METRİK] Toplam DH Değişim Süresi: {total_time:.2f} ms")
            print("[+] Diffie-Hellman ortak anahtarı türetildi ve AES aktifleşti!")

        # ---------------- ECC (ECDH) ----------------
        elif crypto_choice == '3':
            print("[*] Sunucudan ECDH Public Key bekleniyor...")
            start_time = time.perf_counter()

            # 1. Sunucudan ECDH Public Key'i al
            server_pub_size_data = recv_exact(sock, 4)
            server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
            server_ecdh_public_pem = recv_exact(sock, server_pub_size)
            
            server_ecdh_public_key = load_peer_ecdh_public_key(server_ecdh_public_pem)

            # 2. İstemci kendi ECDH anahtarını üretir
            key_gen_start = time.perf_counter()
            client_ecdh_private = generate_ecdh_private_key()
            client_ecdh_public_bytes = get_ecdh_public_bytes(client_ecdh_private)
            key_gen_time = (time.perf_counter() - key_gen_start) * 1000

            # 3. Kendi açık anahtarını sunucuya gönder
            sock.sendall(len(client_ecdh_public_bytes).to_bytes(4, byteorder='big'))
            sock.sendall(client_ecdh_public_bytes)

            # 4. Ortak anahtarı türet
            aes_key = derive_ecdh_shared_key(client_ecdh_private, server_ecdh_public_key)
            aes_handler = AESHandler(aes_key)
            total_time = (time.perf_counter() - start_time) * 1000

            print(f"[METRİK] Sunucudan Alınan ECDH Public Key: {server_pub_size} byte")
            print(f"[METRİK] Gönderilen ECDH Public Key: {len(client_ecdh_public_bytes)} byte")
            print(f"[METRİK] ECDH Anahtar Üretim Süresi: {key_gen_time:.2f} ms")
            print(f"[METRİK] Toplam ECDH Değişim Süresi: {total_time:.2f} ms")
            print("[+] ECDH ortak anahtarı türetildi ve AES aktifleşti!")

    # Dinleme thread'i
    recv_thread = threading.Thread(target=receive_messages, args=(sock,), daemon=True)
    recv_thread.start()

    print("\n--- Mesaj gönderebilir veya dosya için '/file dosya_yolu' yazabilirsiniz ---\n")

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