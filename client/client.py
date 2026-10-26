import os
import socket
import sys
import threading
import struct
import json
import time

# 1. Proje ana dizinini EN BAŞTA arama yoluna ekle (Import hatalarını önler)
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
from crypto.ml_kem_handler import encapsulate_ml_kem
from crypto.aes_handler import AESHandler

SERVER_IP = "10.16.97.158"  # Aynı makinede test için "127.0.0.1" yapabilirsiniz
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
    
    sock.sendall(client_name.encode('utf-8'))
    sock.sendall(mode_choice.encode('utf-8'))
    sock.sendall(crypto_choice.encode('utf-8'))

    status_byte = sock.recv(1)
    if status_byte == b'E':
        error_message = sock.recv(1024).decode('utf-8')
        print(f"\n{error_message}")
        sock.close()
        return

    if mode_choice == "2":
        start_time = time.perf_counter()

        if crypto_choice == '1':
            # --- RSA-2048 METRİKLERİ ---
            print("[*] Sunucudan RSA Public Key bekleniyor...")
            pub_key_size_data = recv_exact(sock, 4)
            pub_key_size = int.from_bytes(pub_key_size_data, byteorder='big')
            pem_public_key = recv_exact(sock, pub_key_size)
            
            gen_start = time.perf_counter()
            aes_key = os.urandom(16)  # Doküman gereği AES-128
            gen_time = (time.perf_counter() - gen_start) * 1000

            enc_start = time.perf_counter()
            encrypted_aes_key = encrypt_aes_key_with_server_public(pem_public_key, aes_key)
            enc_time = (time.perf_counter() - enc_start) * 1000

            sock.sendall(len(encrypted_aes_key).to_bytes(4, byteorder='big'))
            sock.sendall(encrypted_aes_key)
            
            aes_handler = AESHandler(aes_key)
            total_time = (time.perf_counter() - start_time) * 1000

            print(f"[METRİK [CLIENT]] Alınan RSA Public Key: {pub_key_size} byte")
            print(f"[METRİK [CLIENT]] Gönderilen Şifreli AES Key: {len(encrypted_aes_key)} byte")
            print(f"[METRİK [CLIENT]] AES-128 Üretim Süresi: {gen_time:.4f} ms")
            print(f"[METRİK [CLIENT]] RSA Şifreleme Süresi: {enc_time:.2f} ms")
            print(f"[METRİK [CLIENT]] Toplam RSA El Sıkışma Süresi: {total_time:.2f} ms")
            print("[+] AES anahtarı RSA ile şifrelenip sunucuya gönderildi ve şifreleme aktifleşti!")

        elif crypto_choice == '2':
            # --- DIFFIE-HELLMAN 2048 METRİKLERİ ---
            print("[*] Sunucudan Diffie-Hellman Public Key bekleniyor...")
            server_pub_size_data = recv_exact(sock, 4)
            server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
            server_dh_public_pem = recv_exact(sock, server_pub_size)
            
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

            aes_handler = AESHandler(aes_key)
            print(f"[METRİK [CLIENT]] Alınan DH Public Key: {server_pub_size} byte")
            print(f"[METRİK [CLIENT]] Gönderilen DH Public Key: {len(client_dh_public_bytes)} byte")
            print(f"[METRİK [CLIENT]] DH Anahtar Üretim Süresi: {gen_time:.2f} ms")
            print(f"[METRİK [CLIENT]] Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
            print(f"[METRİK [CLIENT]] Toplam DH El Sıkışma Süresi: {total_time:.2f} ms")
            print("[+] Diffie-Hellman ortak anahtarı türetildi ve AES şifreleme aktifleştirildi!")

        elif crypto_choice == '3':
            # --- ECC (ECDH) METRİKLERİ ---
            print("[*] Sunucudan ECDH Public Key bekleniyor...")
            server_pub_size_data = recv_exact(sock, 4)
            server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
            server_ecdh_public_pem = recv_exact(sock, server_pub_size)
            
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

            aes_handler = AESHandler(aes_key)
            print(f"[METRİK [CLIENT]] Alınan ECDH Public Key: {server_pub_size} byte")
            print(f"[METRİK [CLIENT]] Gönderilen ECDH Public Key: {len(client_ecdh_public_bytes)} byte")
            print(f"[METRİK [CLIENT]] ECDH Anahtar Üretim Süresi: {gen_time:.2f} ms")
            print(f"[METRİK [CLIENT]] Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
            print(f"[METRİK [CLIENT]] Toplam ECC El Sıkışma Süresi: {total_time:.2f} ms")
            print("[+] ECC (ECDH) ortak anahtarı türetildi ve AES şifreleme aktifleştirildi!")
        
        elif crypto_choice == '4':
            # --- ML-KEM-768 (KYBER) METRİKLERİ ---
            print("[*] Sunucudan ML-KEM-768 Public Key bekleniyor...")
            server_pub_size_data = recv_exact(sock, 4)
            server_pub_size = int.from_bytes(server_pub_size_data, byteorder='big')
            server_ml_kem_pub = recv_exact(sock, server_pub_size)

            encap_start = time.perf_counter()
            ciphertext, shared_key = encapsulate_ml_kem(server_ml_kem_pub)
            encap_time = (time.perf_counter() - encap_start) * 1000

            sock.sendall(len(ciphertext).to_bytes(4, byteorder='big'))
            sock.sendall(ciphertext)

            aes_key = shared_key[:16]  # AES-128
            aes_handler = AESHandler(aes_key)
            total_time = (time.perf_counter() - start_time) * 1000

            print(f"[METRİK [CLIENT]] Alınan ML-KEM Public Key: {server_pub_size} byte")
            print(f"[METRİK [CLIENT]] Gönderilen Ciphertext Boyutu: {len(ciphertext)} byte")
            print(f"[METRİK [CLIENT]] Kapsülleme (Encapsulation) Süresi: {encap_time:.2f} ms")
            print(f"[METRİK [CLIENT]] Toplam ML-KEM El Sıkışma Süresi: {total_time:.2f} ms")
            print("[+] ML-KEM-768 ortak anahtarı (KEM) ile AES şifreleme aktifleştirildi!")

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