import socket
import threading
import struct
import sys
import os
import time
import json
import traceback

# Proje ana dizini en basta arama yoluna eklenir.
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from crypto.diffie_helman_handler import server_dh_handshake
from crypto.ecdh_handler import server_ecdh_handshake
from crypto.rsa_handler import server_rsa_handshake
from crypto.ml_kem_handler import server_ml_kem_handshake
from crypto.aes_handler import AESHandler


HOST = "0.0.0.0"
PORT = 12345

clients = []
client_aes_keys = {}
client_aes_types = {}
lock = threading.Lock()

DISCOVERY_PORT = 12346  # TCP portundan farklı bir UDP portu

# ip adresini almak için kullanılır.
def udp_discovery_listener():
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind(("", DISCOVERY_PORT))
    while True:
        try:
            data, addr = udp_sock.recvfrom(1024)
            if data == b"DISCOVER_CRYPTO_SERVER":
                udp_sock.sendto(b"CRYPTO_SERVER_HERE", addr)
        except Exception:
            pass

active_mode = None
active_crypto_choice = None
active_connections = 0

# Dosyaların kaydedileceği klasör
SERVER_STORAGE_DIR = os.path.join(os.path.dirname(__file__), "server_received")
os.makedirs(SERVER_STORAGE_DIR, exist_ok=True)

# Verinin eksiksiz gönderilmesini saglar. 
def send_all(sock, data):
    total_sent = 0
    while total_sent < len(data):
        sent = sock.send(data[total_sent:])
        if sent == 0:
            raise RuntimeError("Soket bağlantısı koptu.")
        total_sent += sent

# Verinin eksiksiz alınmasını saglar.
def recv_exact(sock, num_bytes):
    data = bytearray()
    while len(data) < num_bytes:
        packet = sock.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)

# Sunucudan gelen veriyi satır satır okur ve satır sonuna kadar olan kısmı döndürür.
def recv_line(sock):
    data = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            return None
        if ch == b'\n':
            break
        data.extend(ch)
    return data.decode('utf-8').strip()

#Sunucuya gelen paketi JSON başlığı ve asıl içerik olarak ikiye ayırır gelen veri metinse konsola yazdırır PDF dosyasıysa sunucunun klasörüne kaydeder.
def inspect_and_save_payload(payload_bytes: bytes, client_name: str):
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

# Veriyi gönderen istemciden alır şifreli ise çözer sunucu tarafında loglar ve diğer istemcilere yönlendirir.    
def forward_data(sender_sock, payload, client_name="Bilinmeyen"):
    with lock:
        sender_key = client_aes_keys.get(sender_sock)
        sender_is_manual = client_aes_types.get(sender_sock, False)

        # Gönderici şifreli moddaysa veriyi çöz güvensiz moddaysa veri zaten açıktır
        if sender_key:
            try:
                sender_aes = AESHandler(sender_key, use_manual=sender_is_manual)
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
                    target_is_manual = client_aes_types.get(client, False)
                    if sender_key and target_key:
                        target_aes = AESHandler(target_key, use_manual=target_is_manual)
                        encrypted_payload = target_aes.encrypt(decrypted_payload)
                        size_header = struct.pack("!I", len(encrypted_payload))
                        send_all(client, size_header + encrypted_payload)
                    else:
                        size_header = struct.pack("!I", len(decrypted_payload))
                        send_all(client, size_header + decrypted_payload)
                except Exception:
                    print("[-] Yönlendirme hatası:")
                    traceback.print_exc()

# İstemci bağlantısını yönetir mod ve şifreleme tercihini kontrol eder ve güvenli moddaysa seçilen şifreleme algoritması ile el sıkışma gerçekleştirir.
def handle_client(client_sock, addr):
    global active_mode, active_crypto_choice, active_connections
    print(f"[+] Yeni bağlantı sağlandı: {addr}")
    
    client_name = "Bilinmeyen"
    counted_in_limit = False
    try:
        client_name = recv_line(client_sock)
        mode_choice = recv_line(client_sock)
        crypto_choice = recv_line(client_sock)
        aes_type = recv_line(client_sock)

        if not client_name or not mode_choice or not crypto_choice or not aes_type:
            return

        if mode_choice not in ("1", "2") or (mode_choice == "2" and (crypto_choice not in ("1", "2", "3", "4") or aes_type not in ("1", "2"))):
            client_sock.sendall(b'E')
            client_sock.sendall("[-] Hata: Geçersiz mod veya şifreleme seçimi.".encode('utf-8'))
            return

        with lock:
            if active_connections >= 2:
                client_sock.sendall(b'E')
                client_sock.sendall("[-] Hata: Sunucu dolu (Maksimum 2 istemci).".encode('utf-8'))
                return
            
            if active_connections > 0 and active_mode is not None:
                if mode_choice != active_mode:
                    error_msg = "[-] Hata: Karşı taraf Güvenli Modda çalışıyor." if active_mode == '2' else "[-] Hata: Karşı taraf Güvensiz Modda çalışıyor."
                    client_sock.sendall(b'E')
                    client_sock.sendall(error_msg.encode('utf-8'))
                    return
            
            if active_connections == 0:
                active_mode = mode_choice
                active_crypto_choice = crypto_choice

            active_connections += 1
            counted_in_limit = True

        client_sock.sendall(b'O')

        # Güvenli Mod
        if mode_choice == "2":
            use_manual = (aes_type == "2")
            aes_label = "Manuel AES (CBC)" if use_manual else "Kütüphaneli AES (GCM)"
            print(f"[+] {client_name} bağlandı. Mod: Güvenli Mod, Yöntem: {crypto_choice}, AES: {aes_label}")
            start_time = time.perf_counter()

            if crypto_choice == '1':
                aes_key = server_rsa_handshake(client_sock, recv_exact, start_time)
            elif crypto_choice == '2':
                aes_key = server_dh_handshake(client_sock, recv_exact, start_time)
            elif crypto_choice == '3':
                aes_key = server_ecdh_handshake(client_sock, recv_exact, start_time)
            elif crypto_choice == '4':
                aes_key = server_ml_kem_handshake(client_sock, recv_exact, start_time)

            with lock:
                client_aes_keys[client_sock] = aes_key
                client_aes_types[client_sock] = use_manual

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

    except (ConnectionResetError, TypeError, AttributeError, ValueError) as e:
        print(f"[-] İstemci bağlantısı kesildi veya el sıkışma tamamlanamadı ({client_name}): {e}")
    finally:
        print(f"[-] Bağlantı koptu: {addr}")
        with lock:
            if client_sock in clients:
                clients.remove(client_sock)
            if client_sock in client_aes_keys:
                del client_aes_keys[client_sock]
            if client_sock in client_aes_types:
                del client_aes_types[client_sock]    
            if counted_in_limit:
                active_connections -= 1
            if active_connections == 0:
                active_mode = None
                active_crypto_choice = None
        client_sock.close()

    
# Sunucuyu başlatır ve gelen istemci bağlantılarını dinler.
def start_server():
    threading.Thread(target=udp_discovery_listener, daemon=True).start()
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