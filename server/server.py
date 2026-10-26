import socket
import threading
import struct
import sys
import os
import time
import json
import traceback

# 1. Proje ana dizinini EN BAŞTA arama yoluna ekle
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
from crypto.ml_kem_handler import generate_ml_kem_keypair, decapsulate_ml_kem
from crypto.aes_handler import AESHandler

HOST = "0.0.0.0"
PORT = 12345

clients = []
client_aes_keys = {}
lock = threading.Lock()

active_mode = None
active_crypto_choice = None

# Dosyaların kaydedileceği klasör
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

def inspect_and_save_payload(payload_bytes: bytes, client_name: str):
    """Hem Güvenli hem Güvensiz modda gelen JSON paketini çözer, ekrana basar veya kaydeder."""
    try:
        header_len = struct.unpack("!I", payload_bytes[:4])[0]
        header_bytes = payload_bytes[4:4 + header_len]
        header = json.loads(header_bytes.decode('utf-8'))
        content = payload_bytes[4 + header_len:]

        if header.get("type") == "text":
            print(f"\n[SUNUCU LOG] Gelen Mesaj ({client_name}): {content.decode('utf-8')}")
        elif header.get("type") == "file":
            filename = header.get("filename", "isimsiz_dosya.pdf")
            server_saved_name = os.path.join(SERVER_STORAGE_DIR, "sunucu_kayit_" + filename)
            with open(server_saved_name, "wb") as f:
                f.write(content)
            print(f"\n[SUNUCU LOG] Dosya Alındı ve Kaydedildi ({client_name}): {server_saved_name} ({len(content)} bayt)")
    except Exception as parse_err:
        print(f"[-] Paket çözümleme/loglama hatası: {parse_err}")

def forward_data(sender_sock, payload, client_name="Bilinmeyen"):
    with lock:
        sender_key = client_aes_keys.get(sender_sock)

        # Gönderici şifreli moddaysa veriyi çöz, güvensiz moddaysa veri zaten açıktır
        if sender_key:
            try:
                sender_aes = AESHandler(sender_key)
                decrypted_payload = sender_aes.decrypt(payload)
            except Exception as e:
                print(f"[-] Şifre çözme hatası: {e}")
                return
        else:
            decrypted_payload = payload

        # Sunucu tarafında içeriği oku ve dosyaysa kaydet (Her iki mod için çalışır)
        inspect_and_save_payload(decrypted_payload, client_name)

        # Diğer istemcilere yönlendir
        for client in clients:
            if client != sender_sock:
                try:
                    target_key = client_aes_keys.get(client)
                    if sender_key and target_key:
                        target_aes = AESHandler(target_key)
                        encrypted_payload = target_aes.encrypt(decrypted_payload)
                        size_header = struct.pack("!I", len(encrypted_payload))
                        send_all(client, size_header + encrypted_payload)
                    else:
                        size_header = struct.pack("!I", len(decrypted_payload))
                        send_all(client, size_header + decrypted_payload)
                except Exception:
                    print("[-] Yönlendirme hatası:")
                    traceback.print_exc()

def handle_client(client_sock, addr):
    global active_mode, active_crypto_choice
    print(f"[+] Yeni bağlantı sağlandı: {addr}")
    
    client_name = "Bilinmeyen"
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
                    client_sock.close()
                    return
            
            if len(clients) == 0:
                active_mode = mode_choice
                active_crypto_choice = crypto_choice

        client_sock.sendall(b'O')

        # Güvenli Mod ve Metrik Ölçümleri
        if mode_choice == "2":
            print(f"[+] {client_name} bağlandı. Mod: Güvenli Mod, Yöntem: {crypto_choice}")
            start_time = time.perf_counter()

            if crypto_choice == '1':
                # --- RSA-2048 METRİKLERİ ---
                print("[*] RSA-2048 anahtar değişimi başlatılıyor...")
                gen_start = time.perf_counter()
                private_key, public_key = generate_rsa_keys()
                pem_public_key = get_public_key_pem(public_key)
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(pem_public_key).to_bytes(4, byteorder='big'))
                client_sock.sendall(pem_public_key)
                
                size_data = recv_exact(client_sock, 4)
                aes_key_size = int.from_bytes(size_data, byteorder='big')
                encrypted_aes_key = recv_exact(client_sock, aes_key_size)
                
                dec_start = time.perf_counter()
                aes_key = decrypt_aes_key(private_key, encrypted_aes_key)[:16]  # AES-128
                dec_time = (time.perf_counter() - dec_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key

                print(f"[METRİK [SERVER]] Gönderilen RSA Public Key Boyutu: {len(pem_public_key)} byte")
                print(f"[METRİK [SERVER]] Alınan Şifreli AES Key Boyutu: {len(encrypted_aes_key)} byte")
                print(f"[METRİK [SERVER]] Anahtar Üretim Süresi: {gen_time:.2f} ms")
                print(f"[METRİK [SERVER]] Şifre Çözme Süresi: {dec_time:.2f} ms")
                print(f"[METRİK [SERVER]] Toplam RSA El Sıkışma Süresi: {total_time:.2f} ms")

            elif crypto_choice == '2':
                # --- DIFFIE-HELLMAN METRİKLERİ ---
                print("[*] Diffie-Hellman anahtar değişimi başlatılıyor...")
                gen_start = time.perf_counter()
                dh_params = generate_dh_parameters()
                server_dh_private = generate_dh_private_key(dh_params)
                server_dh_public_bytes = get_dh_public_bytes(server_dh_private)
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(server_dh_public_bytes).to_bytes(4, byteorder='big'))
                client_sock.sendall(server_dh_public_bytes)
                
                client_pub_size_data = recv_exact(client_sock, 4)
                client_pub_size = int.from_bytes(client_pub_size_data, byteorder='big')
                client_dh_public_pem = recv_exact(client_sock, client_pub_size)
                
                deriv_start = time.perf_counter()
                client_dh_public_key = load_peer_public_key(client_dh_public_pem)
                aes_key = derive_shared_key(server_dh_private, client_dh_public_key)[:16]  # AES-128
                deriv_time = (time.perf_counter() - deriv_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key

                print(f"[METRİK [SERVER]] Gönderilen DH Public Key Boyutu: {len(server_dh_public_bytes)} byte")
                print(f"[METRİK [SERVER]] Alınan DH Public Key Boyutu: {client_pub_size} byte")
                print(f"[METRİK [SERVER]] Anahtar Üretim Süresi: {gen_time:.2f} ms")
                print(f"[METRİK [SERVER]] Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
                print(f"[METRİK [SERVER]] Toplam DH El Sıkışma Süresi: {total_time:.2f} ms")

            elif crypto_choice == '3':
                # --- ECC (ECDH) METRİKLERİ ---
                print("[*] ECC (ECDH) anahtar değişimi başlatılıyor...")
                gen_start = time.perf_counter()
                server_ecdh_private = generate_ecdh_private_key()
                server_ecdh_public_bytes = get_ecdh_public_bytes(server_ecdh_private)
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(server_ecdh_public_bytes).to_bytes(4, byteorder='big'))
                client_sock.sendall(server_ecdh_public_bytes)

                client_pub_size_data = recv_exact(client_sock, 4)
                client_pub_size = int.from_bytes(client_pub_size_data, byteorder='big')
                client_ecdh_public_pem = recv_exact(client_sock, client_pub_size)

                deriv_start = time.perf_counter()
                client_ecdh_public_key = load_peer_ecdh_public_key(client_ecdh_public_pem)
                aes_key = derive_ecdh_shared_key(server_ecdh_private, client_ecdh_public_key)[:16]  # AES-128
                deriv_time = (time.perf_counter() - deriv_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key

                print(f"[METRİK [SERVER]] Gönderilen ECDH Public Key Boyutu: {len(server_ecdh_public_bytes)} byte")
                print(f"[METRİK [SERVER]] Alınan ECDH Public Key Boyutu: {client_pub_size} byte")
                print(f"[METRİK [SERVER]] Anahtar Üretim Süresi: {gen_time:.2f} ms")
                print(f"[METRİK [SERVER]] Ortak Sır Türetme Süresi: {deriv_time:.2f} ms")
                print(f"[METRİK [SERVER]] Toplam ECC El Sıkışma Süresi: {total_time:.2f} ms")

            elif crypto_choice == '4':
                # --- ML-KEM-768 METRİKLERİ ---
                print("[*] ML-KEM-768 anahtar değişimi başlatılıyor...")
                gen_start = time.perf_counter()
                server_ml_kem_pub, server_ml_kem_priv = generate_ml_kem_keypair()
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(server_ml_kem_pub).to_bytes(4, byteorder='big'))
                client_sock.sendall(server_ml_kem_pub)
                
                cipher_size_data = recv_exact(client_sock, 4)
                cipher_size = int.from_bytes(cipher_size_data, byteorder='big')
                ciphertext = recv_exact(client_sock, cipher_size)
                
                dec_start = time.perf_counter()
                aes_key = decapsulate_ml_kem(server_ml_kem_priv, ciphertext)[:16]  # AES-128
                dec_time = (time.perf_counter() - dec_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key

                print(f"[METRİK [SERVER]] Gönderilen ML-KEM Public Key Boyutu: {len(server_ml_kem_pub)} byte")
                print(f"[METRİK [SERVER]] Alınan Ciphertext Boyutu: {cipher_size} byte")
                print(f"[METRİK [SERVER]] Anahtar Üretim Süresi: {gen_time:.2f} ms")
                print(f"[METRİK [SERVER]] Decapsulation Süresi: {dec_time:.2f} ms")
                print(f"[METRİK [SERVER]] Toplam ML-KEM El Sıkışma Süresi: {total_time:.2f} ms")
        else:
            print(f"[+] {client_name} bağlandı. Mod: Güvensiz Mod (Şifrelemesiz)")

        with lock:
            clients.append(client_sock)

        # Mesaj dinleme ve yönlendirme döngüsü
        while True:
            raw_size = recv_exact(client_sock, 4)
            if not raw_size:
                break
            msg_size = struct.unpack("!I", raw_size)[0]

            payload = recv_exact(client_sock, msg_size)
            if not payload:
                break

            forward_data(client_sock, payload, client_name)

    except ConnectionResetError:
        pass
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