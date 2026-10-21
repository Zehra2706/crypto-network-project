import socket
import threading
import struct
import sys
import os
import time
import traceback

# 1. Proje ana dizinini arama yoluna ekle
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from crypto.diffie_helman_handler import (
    generate_dh_parameters,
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

from crypto.rsa_handler import generate_rsa_keys, get_public_key_pem, decrypt_aes_key
from crypto.aes_handler import AESHandler

HOST = "0.0.0.0"
PORT = 12345

clients = []
client_aes_keys = {}
lock = threading.Lock()
active_mode = None
active_crypto_choice = None

# Alınan dosyaların kaydedileceği sunucu dizini
SERVER_STORAGE_DIR = os.path.join(os.path.dirname(__file__), "server_received")
os.makedirs(SERVER_STORAGE_DIR, exist_ok=True)

def send_all(sock, data):
    total_sent = 0
    while total_sent < len(data):
        sent = sock.send(data[total_sent:])
        if sent == 0:
            raise RuntimeError("Soket bağlantısı koptu.")
        total_sent += sent

def recv_exact(sock, num_bytes):
    """Belirtilen bayt kadar veriyi eksiksiz toplar."""
    data = bytearray()
    while len(data) < num_bytes:
        packet = sock.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)

def inspect_and_save_payload(sender_sock, payload_data: bytes):
    """Sunucunun çözülen veriyi ekrana yazmasını veya dosyaysa diske kaydetmesini sağlar."""
    if payload_data.startswith(b"FILE:"):
        try:
            parts = payload_data.split(b":", 2)
            filename = parts[1].decode('utf-8', errors='ignore')
            file_bytes = parts[2]
            
            save_path = os.path.join(SERVER_STORAGE_DIR, f"server_{filename}")
            with open(save_path, "wb") as f:
                f.write(file_bytes)
            print(f"[DOSYA ALINDI & KAYDEDİLDİ] Dosya Adı: {filename} ({len(file_bytes)} byte) -> Yol: {save_path}")
            return
        except Exception as e:
            print(f"[-] Dosya ayrıştırma hatası: {e}")

    try:
        text_message = payload_data.decode('utf-8')
        print(f"[METİN ALINDI - {len(payload_data)} byte]: {text_message}")
    except UnicodeDecodeError:
        raw_filename = os.path.join(SERVER_STORAGE_DIR, f"dump_{int(time.time())}.bin")
        with open(raw_filename, "wb") as f:
            f.write(payload_data)
        print(f"[İKİLİ VERİ ALINDI & KAYDEDİLDİ] {len(payload_data)} byte -> {raw_filename}")

def forward_data(sender_sock, payload):
    with lock:
        sender_key = client_aes_keys.get(sender_sock)

        decrypted_payload = payload
        if sender_key:
            sender_aes = AESHandler(sender_key)
            decrypted_payload = sender_aes.decrypt(payload)

        inspect_and_save_payload(sender_sock, decrypted_payload)

        for client in clients:
            if client != sender_sock:
                try:
                    target_key = client_aes_keys.get(client)
                    
                    if sender_key and target_key:
                        target_aes = AESHandler(target_key)
                        encrypted_payload = target_aes.encrypt(decrypted_payload)
                        
                        size_header = struct.pack("!I", len(encrypted_payload))
                        send_all(client, size_header + encrypted_payload)
                        print(f"[*] Paket şifrelendi ve yönlendirildi: {len(encrypted_payload)} byte")
                    else:
                        size_header = struct.pack("!I", len(payload))
                        send_all(client, size_header + payload)
                        print(f"[*] Ham paket yönlendirildi: {len(payload)} byte")

                except Exception:
                    print("[-] Yönlendirme hatası:")
                    traceback.print_exc()

def handle_client(client_sock, addr):
    global active_mode, active_crypto_choice
    print(f"[+] Yeni bağlantı sağlandı: {addr}")
    
    try:
        client_name = client_sock.recv(1024).decode('utf-8').strip()
        mode_choice = recv_exact(client_sock, 1).decode('utf-8').strip()
        crypto_choice = recv_exact(client_sock, 1).decode('utf-8').strip()

        with lock:
            if len(clients) > 0 and active_mode is not None:
                if mode_choice != active_mode:
                    error_msg = "[-] Hata: Karşı taraf Güvenli Modda çalışıyor." if active_mode == '2' else "[-] Hata: Karşı taraf Güvensiz Modda çalışıyor."
                    client_sock.sendall(b'E')
                    client_sock.sendall(error_msg.encode('utf-8'))
                    print(f"[-] Mod uyuşmazlığı: {client_name} ({mode_choice}) reddedildi. Beklenen: {active_mode}")
                    client_sock.close()
                    return
            
            if len(clients) == 0:
                active_mode = mode_choice
                active_crypto_choice = crypto_choice

        client_sock.sendall(b'O')

        if mode_choice == "2":
            print(f"[+] {client_name} bağlandı. Mod: Güvenli Mod, Yöntem: {crypto_choice}")

            if crypto_choice == '1':
                print("[*] RSA-2048 anahtar değişimi başlatılıyor...")
                start_time = time.perf_counter()

                key_gen_start = time.perf_counter()
                private_key, public_key = generate_rsa_keys()
                key_gen_time = (time.perf_counter() - key_gen_start) * 1000

                pem_public_key = get_public_key_pem(public_key)
                pub_size = len(pem_public_key)

                client_sock.sendall(pub_size.to_bytes(4, byteorder='big'))
                client_sock.sendall(pem_public_key)

                size_data = recv_exact(client_sock, 4)
                aes_key_size = int.from_bytes(size_data, byteorder='big')
                encrypted_aes_key = recv_exact(client_sock, aes_key_size)

                aes_key = decrypt_aes_key(private_key, encrypted_aes_key)
                total_handshake_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key

                print(f"[METRİK] RSA Anahtar Üretim Süresi: {key_gen_time:.2f} ms")
                print(f"[METRİK] RSA Gönderilen Public Key Boyutu: {pub_size} byte")
                print(f"[METRİK] Alınan Şifreli AES Paket Boyutu: {aes_key_size} byte")
                print(f"[METRİK] Toplam RSA El Sıkışma Süresi: {total_handshake_time:.2f} ms")

            elif crypto_choice == '2':
                print("[*] Diffie-Hellman anahtar değişimi başlatılıyor...")
                start_time = time.perf_counter()

                dh_gen_start = time.perf_counter()
                dh_params = generate_dh_parameters()
                server_dh_private = generate_dh_private_key(dh_params)
                server_dh_public_bytes = get_dh_public_bytes(server_dh_private)
                dh_gen_time = (time.perf_counter() - dh_gen_start) * 1000

                server_pub_size = len(server_dh_public_bytes)
                client_sock.sendall(server_pub_size.to_bytes(4, byteorder='big'))
                client_sock.sendall(server_dh_public_bytes)

                client_pub_size_data = recv_exact(client_sock, 4)
                client_pub_size = int.from_bytes(client_pub_size_data, byteorder='big')
                client_dh_public_pem = recv_exact(client_sock, client_pub_size)

                client_dh_public_key = load_peer_public_key(client_dh_public_pem)
                aes_key = derive_shared_key(server_dh_private, client_dh_public_key)
                total_dh_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key

                print(f"[METRİK] DH Parametre ve Anahtar Üretim Süresi: {dh_gen_time:.2f} ms")
                print(f"[METRİK] DH Gönderilen Public Key Boyutu: {server_pub_size} byte")
                print(f"[METRİK] DH Alınan Public Key Boyutu: {client_pub_size} byte")
                print(f"[METRİK] Toplam DH Değişim Süresi: {total_dh_time:.2f} ms")
        
            elif crypto_choice == '3':
                print("[*] ECDH (SECP256R1) anahtar değişimi başlatılıyor...")
                start_time = time.perf_counter()

                # 1. Sunucu ECDH anahtar çiftini üretir
                ecdh_gen_start = time.perf_counter()
                server_ecdh_private = generate_ecdh_private_key()
                server_ecdh_public_bytes = get_ecdh_public_bytes(server_ecdh_private)
                ecdh_gen_time = (time.perf_counter() - ecdh_gen_start) * 1000

                # 2. Sunucu açık anahtarını istemciye gönderir (önce 4 byte boyut, sonra PEM)
                server_pub_size = len(server_ecdh_public_bytes)
                client_sock.sendall(server_pub_size.to_bytes(4, byteorder='big'))
                client_sock.sendall(server_ecdh_public_bytes)

                # 3. İstemciden gelen açık anahtarı alır
                client_pub_size_data = recv_exact(client_sock, 4)
                client_pub_size = int.from_bytes(client_pub_size_data, byteorder='big')
                client_ecdh_public_pem = recv_exact(client_sock, client_pub_size)

                # 4. Ortak anahtarı türetir
                client_ecdh_public_key = load_peer_ecdh_public_key(client_ecdh_public_pem)
                aes_key = derive_ecdh_shared_key(server_ecdh_private, client_ecdh_public_key)
                total_ecdh_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key

                print(f"[METRİK] ECDH Anahtar Üretim Süresi: {ecdh_gen_time:.2f} ms")
                print(f"[METRİK] ECDH Gönderilen Public Key Boyutu: {server_pub_size} byte")
                print(f"[METRİK] ECDH Alınan Public Key Boyutu: {client_pub_size} byte")
                print(f"[METRİK] Toplam ECDH Değişim Süresi: {total_ecdh_time:.2f} ms")
        
        else:
            print(f"[+] {client_name} bağlandı. Mod: Güvensiz Mod (Şifrelemesiz)")

        with lock:
            clients.append(client_sock)

        while True:
            raw_size = recv_exact(client_sock, 4)
            if not raw_size:
                break
            msg_size = struct.unpack("!I", raw_size)[0]

            payload = recv_exact(client_sock, msg_size)
            if not payload:
                break

            print(f"\n[AĞ TRAFİĞİ] {client_name} tarafından gelen paket boyutu: {msg_size} byte")
            forward_data(client_sock, payload)

    except ConnectionResetError:
        pass
    except Exception:
        traceback.print_exc()
    finally:
        print(f"[-] Bağlantı koptu: {addr}")
        with lock:
            if client_sock in clients:
                clients.remove(client_sock)
            if client_sock in client_aes_keys:
                del client_aes_keys[client_sock]
            if len(clients) == 0:
                active_mode = None
                active_crypto_choice = None
        client_sock.close()

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(5)
    print(f"[*] Sunucu {PORT} portunda dinlemede...")

    while True:
        client_sock, addr = server.accept()
        threading.Thread(target=handle_client, args=(client_sock, addr), daemon=True).start()

if __name__ == "__main__":
    start_server()