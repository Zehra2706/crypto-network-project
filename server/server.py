import socket
import threading
import struct
import sys
import os

# 1. Proje ana dizinini arama yoluna ekle (en başta olmalı)
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# 2. crypto klasörünün altından import et
from crypto.rsa_handler import generate_rsa_keys, get_public_key_pem, decrypt_aes_key

HOST = "0.0.0.0"  # Tüm ağ arayüzlerini dinler
PORT = 12345

clients = []  # Bağlı istemcilerin soketlerini tutar
lock = threading.Lock()

def send_all(sock, data):
    """Verinin ağ üzerinden eksiksiz gitmesini sağlar."""
    total_sent = 0
    while total_sent < len(data):
        sent = sock.send(data[total_sent:])
        if sent == 0:
            raise RuntimeError("Soket bağlantısı koptu.")
        total_sent += sent

def forward_data(sender_sock, payload):
    """Gelen veriyi diğer istemciye yönlendirir (Sunucu içeriği bilmez, direkt iletir)."""
    with lock:
        for client in clients:
            if client != sender_sock:
                try:
                    # Önce 4 baytlık paket boyutunu, ardından şifreli veriyi gönder
                    size_header = struct.pack("!I", len(payload))
                    send_all(client, size_header + payload)
                except Exception as e:
                    print(f"[-] Yönlendirme hatası: {e}")

def handle_client(client_sock, addr):
    print(f"[+] Yeni bağlantı sağlandı: {addr}")
    
    # Sırasıyla bilgileri alalım
    client_name = client_sock.recv(1024).decode('utf-8').strip()
    mode_choice = client_sock.recv(1).decode('utf-8').strip()
    print(f"[DEBUG] Gelen Ham Mod Degeri: {repr(mode_choice)}")
    
    if mode_choice == '2':
        crypto_choice = client_sock.recv(1).decode('utf-8').strip()
        print(f"[+] {client_name} bağlandı. Mod: Güvenli Mod, Yöntem: {crypto_choice}")

        if crypto_choice == '1':
            print("[*] RSA-2048 anahtar değişimi başlatılıyor...")
            private_key, public_key = generate_rsa_keys()
            pem_public_key = get_public_key_pem(public_key)

            # Public key boyutunu ve kendisini istemciye yolla
            client_sock.sendall(len(pem_public_key).to_bytes(4, byteorder='big'))
            client_sock.sendall(pem_public_key)

            # İstemciden şifrelenmiş AES anahtarını al ve çöz
            size_data = client_sock.recv(4)
            aes_key_size = int.from_bytes(size_data, byteorder='big')
            encrypted_aes_key = client_sock.recv(aes_key_size)

            aes_key = decrypt_aes_key(private_key, encrypted_aes_key)
            print(f"[+] RSA üzerinden AES anahtarı başarıyla alındı ve oturtuldu!")
        elif crypto_choice == '2':
            # Diffie-Hellman yöntemi buraya eklenecek
            pass
        elif crypto_choice == '3':
            # ECC yöntemi buraya eklenecek
            pass
        elif crypto_choice == '4':
            # Kyber yöntemi buraya eklenecek
            pass
    else:
        print(f"[+] {client_name} bağlandı. Mod: Güvensiz Mod (Şifrelemesiz)")

    with lock:
        clients.append(client_sock)

    try:
        while True:
            # 1. Adım: 4 baytlık uzunluk başlığını oku
            raw_size = client_sock.recv(4)
            if not raw_size or len(raw_size) < 4:
                break
            msg_size = struct.unpack("!I", raw_size)[0]

            # 2. Adım: Belirtilen boyuttaki paketi eksiksiz topla (Şifreli veri)
            payload = bytearray()
            while len(payload) < msg_size:
                packet = client_sock.recv(min(4096, msg_size - len(payload)))
                if not packet:
                    break
                payload.extend(packet)

            if len(payload) < msg_size:
                break

            # 3. Adım: Paketi hiç değiştirmeden diğer istemciye yönlendir
            forward_data(client_sock, bytes(payload))

    except ConnectionResetError:
        pass
    finally:
        print(f"[-] Bağlantı koptu: {addr}")
        with lock:
            if client_sock in clients:
                clients.remove(client_sock)
        client_sock.close()

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(2)
    print(f"[*] Sunucu {PORT} portunda dinlemede...")

    while True:
        client_sock, addr = server.accept()
        thread = threading.Thread(target=handle_client, args=(client_sock, addr), daemon=True)
        thread.start()

if __name__ == "__main__":
    start_server()