import socket
import threading
import struct
import json
import os

SERVER_IP = "127.0.0.1"  # Aynı makinede test için 127.0.0.1
PORT = 12345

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
    [4 byte Header Uzunluğu] + [JSON Header] + [Asıl Veri]
    """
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
    """Sunucudan gelen yönlendirilmiş paketleri karşılar."""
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
    client_name = input("Kullanıcı Adı: ").strip()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((SERVER_IP, PORT))
    except Exception as e:
        print(f"[-] Sunucuya bağlanılamadı: {e}")
        return

    print("[+] Sunucuya bağlanıldı. Mesaj yazabilir veya dosya göndermek için '/file <dosya_yolu>' yazabilirsiniz.")
    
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