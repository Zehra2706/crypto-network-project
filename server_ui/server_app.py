import os
import sys
import time
import json
import socket
import struct
import threading
import traceback
from datetime import datetime
from flask import Flask, render_template, jsonify, send_from_directory, request
from flask_socketio import SocketIO, emit

# Proje ana dizinini sys.path'e ekle
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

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

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config['SECRET_KEY'] = 'server_secret_key_crypto_2026'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

TCP_HOST = "0.0.0.0"
TCP_PORT = 12345
DISCOVERY_PORT = 12346
WEB_PORT = 5000

SERVER_STORAGE_DIR = os.path.join(os.path.dirname(__file__), "server_received")
os.makedirs(SERVER_STORAGE_DIR, exist_ok=True)

# Sunucu Durum Yönetimi
MAX_CLIENTS = 2
clients = []
pending_clients = {}
client_aes_keys = {}
client_aes_types = {}
client_meta = {}
server_metrics = []
traffic_logs = []
lock = threading.RLock()  # RLock: aynı thread kendi kilidini tekrar alabilir (deadlock önleme)

active_mode = None
active_crypto_choice = None
server_running = True
tcp_active = False
udp_listener_started = False
tcp_server_sock = None

METHOD_NAMES = {
    "1": "RSA-2048",
    "2": "Diffie-Hellman 2048",
    "3": "ECC (ECDH)",
    "4": "Kyber (ML-KEM-768)",
    "0": "Yok (Güvensiz Mod)"
}

MODE_NAMES = {
    "1": "Güvensiz Mod (Şifresiz)",
    "2": "Güvenli Mod (AES-128)"
}

AES_TYPE_NAMES = {
    "1": "Kütüphaneli AES-128 (GCM)",
    "2": "Manuel / Kütüphanesiz AES-128 (CBC)"
}

def log_event(level, message, details=None):
    entry = {
        "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "level": level,
        "message": message,
        "details": details or {}
    }
    with lock:
        traffic_logs.append(entry)
        if len(traffic_logs) > 500:
            traffic_logs.pop(0)
    try:
        socketio.emit('server_log', entry)
    except Exception:
        pass

def broadcast_state():
    with lock:
        client_list = []
        for s, m in client_meta.items():
            has_key = s in client_aes_keys
            key_preview = client_aes_keys[s].hex()[:12] + "..." if has_key else "Yok (Açık İletişim)"
            aes_type_text = (
                "Manuel AES-128 (CBC)" if client_aes_types.get(s) else "Kütüphaneli AES-128 (GCM)"
            ) if m.get("mode") == "2" else "Yok (Açık İletişim)"
            client_list.append({
                "name": m.get("name", "Bilinmeyen"),
                "addr": "{}:{}".format(m.get('addr', ('?', '?'))[0], m.get('addr', ('?', '?'))[1]),
                "mode": MODE_NAMES.get(m.get("mode"), m.get("mode")),
                "crypto": METHOD_NAMES.get(m.get("crypto"), m.get("crypto")),
                "aes_type": aes_type_text,
                "key_preview": key_preview,
                "connected_at": m.get("connected_at", ""),
                "packets_in": m.get("packets_in", 0),
                "packets_out": m.get("packets_out", 0)
            })

        files = []
        try:
            for f in os.listdir(SERVER_STORAGE_DIR):
                f_path = os.path.join(SERVER_STORAGE_DIR, f)
                if os.path.isfile(f_path):
                    files.append({
                        "name": f,
                        "size": os.path.getsize(f_path),
                        "mtime": datetime.fromtimestamp(os.path.getmtime(f_path)).strftime("%H:%M:%S")
                    })
        except Exception:
            pass

        state = {
            "tcp_port": TCP_PORT,
            "tcp_active": tcp_active,
            "clients_count": len(clients),
            "clients": client_list,
            "active_mode": MODE_NAMES.get(active_mode, "Beklemede (İstemci Bekleniyor)"),
            "active_crypto": METHOD_NAMES.get(active_crypto_choice, "-"),
            "metrics": server_metrics[-20:],
            "files": sorted(files, key=lambda x: x["mtime"], reverse=True)
        }
    try:
        socketio.emit('state_update', state)
    except Exception:
        pass

# Verinin tamamı eksiksiz gönderilene kadar döngüyle TCP soketine yazar
def send_all(sock, data):
    total_sent = 0
    while total_sent < len(data):
        sent = sock.send(data[total_sent:])
        if sent == 0:
            raise RuntimeError("Soket bağlantısı koptu.")
        total_sent += sent

# TCP bayt akışı olduğu için tam istenen bayt sayısı (num_bytes) dolana kadar okuma yapar
def recv_exact(sock, num_bytes):
    data = bytearray()
    while len(data) < num_bytes:
        packet = sock.recv(num_bytes - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)

# Bağlantı başlangıcındaki tanıtım satırlarını '\n' karakterine kadar 1'er bayt okuyarak birbirinden ayırır (TCP paket birleşmesini önler)
def recv_line(sock, max_len=4096):
    data = bytearray()
    while len(data) < max_len:
        ch = sock.recv(1)
        if not ch:
            return None
        if ch == b'\n':
            return data.decode('utf-8', errors='replace').strip()
        data.extend(ch)
    raise ValueError("Satir uzunlugu siniri asildi.")

# El sıkışma paketlerinde önce 4 baytlık uzunluk başlığını, ardından tam o boyuttaki anahtar/kapsül verisini okur
def recv_frame(sock):
    size_data = recv_exact(sock, 4)
    if not size_data:
        raise ConnectionError("Baglanti kapandi.")
    size = int.from_bytes(size_data, byteorder='big')
    if size <= 0 or size > 10 * 1024 * 1024:
        raise ValueError("Gecersiz paket boyutu.")
    payload = recv_exact(sock, size)
    if not payload:
        raise ConnectionError("Baglanti kapandi.")
    return payload, size

# Çözülmüş paketin JSON başlığını açar; metinse Paket İzleme ekranına yazar, PDF ise server_received klasörüne kaydeder
def inspect_and_save_payload(payload_bytes, client_name, raw_incoming_len, was_encrypted):
    try:
        header_len = struct.unpack("!I", payload_bytes[:4])[0]  # İlk 4 bayttan JSON başlık uzunluğunu okur
        header_bytes = payload_bytes[4:4 + header_len]  # JSON başlık baytlarını alır
        header = json.loads(header_bytes.decode('utf-8'))  # JSON başlığını sözlüğe çevirir
        content = payload_bytes[4 + header_len:]  # Geri kalan asıl metin veya PDF baytlarını alır

        msg_type = header.get("type", "unknown")
        filename = header.get("filename")

        if msg_type == "text":  # Gelen veri metin mesajıysa loga ve Paket İzleme ekranına gönderir
            text_str = content.decode('utf-8', errors='replace')
            log_event("MESSAGE", "Gelen Mesaj ({}): {}".format(client_name, text_str), {
                "sender": client_name,
                "type": "Metin Mesaji",
                "raw_bytes": raw_incoming_len,
                "decrypted_bytes": len(payload_bytes),
                "was_encrypted": was_encrypted,
                "text": text_str
            })
            socketio.emit('traffic_item', {
                "type": "text",
                "sender": client_name,
                "content": text_str,
                "raw_size": raw_incoming_len,
                "payload_size": len(payload_bytes),
                "was_encrypted": was_encrypted,
                "time": datetime.now().strftime("%H:%M:%S")
            })

        elif msg_type == "file":  # Gelen veri PDF dosyasıysa sunucunun server_received klasörüne kaydeder
            saved_name = "sunucu_kayit_" + (filename or "isimsiz_dosya.pdf")
            server_saved_path = os.path.join(SERVER_STORAGE_DIR, saved_name)
            with open(server_saved_path, "wb") as f:
                f.write(content)

            log_event("FILE", "Dosya Alindi ({}): {} ({} bayt)".format(client_name, saved_name, len(content)), {
                "sender": client_name,
                "type": "PDF Dosyasi",
                "filename": saved_name,
                "raw_bytes": raw_incoming_len,
                "file_size": len(content),
                "was_encrypted": was_encrypted
            })
            socketio.emit('traffic_item', {
                "type": "file",
                "sender": client_name,
                "filename": saved_name,
                "raw_size": raw_incoming_len,
                "file_size": len(content),
                "was_encrypted": was_encrypted,
                "time": datetime.now().strftime("%H:%M:%S")
            })
            broadcast_state()

    except Exception as parse_err:
        print("[!] Paket cozumleme hatasi:", parse_err)
        log_event("ERROR", "Gelen paket çözümlenemedi.")

# Gönderen istemciden gelen paketi onun anahtarıyla çözer, sunucuda gösterir/kaydeder ve diğer istemcinin anahtarıyla yeniden şifreleyip iletir
def forward_data(sender_sock, payload, client_name="Bilinmeyen"):
    with lock:
        sender_key = client_aes_keys.get(sender_sock)  # Gönderen istemcinin AES oturum anahtarını (Anahtar 1) alır
        sender_is_manual = client_aes_types.get(sender_sock, False)  # Gönderenin Manuel CBC mi Kütüphaneli GCM mi seçtiğini alır
        raw_len = len(payload)

        if sender_key:  # Güvenli Moddaysa gönderenin anahtarı ve AES türü ile paketin şifresini çözer
            try:
                sender_aes = AESHandler(sender_key, use_manual=sender_is_manual)
                decrypted_payload = sender_aes.decrypt(payload)
                was_encrypted = True
            except Exception as e:
                print("[!] Sifre cozme hatasi ({}): {}".format(client_name, e))
                log_event("ERROR", "Şifre çözme işlemi başarısız oldu ({}).".format(client_name))
                return
        else:  # Güvensiz Moddaysa paket zaten şifresizdir, olduğu gibi alır
            decrypted_payload = payload
            was_encrypted = False

        if sender_sock in client_meta:  # Gönderenin alınan paket sayacını 1 artırır
            client_meta[sender_sock]["packets_in"] = client_meta[sender_sock].get("packets_in", 0) + 1

        # Çözülen paketi sunucu ekranında gösterir, PDF ise sunucu klasörüne kaydeder
        inspect_and_save_payload(decrypted_payload, client_name, raw_len, was_encrypted)

        # Bağlı olan diğer istemciyi (alıcıyı) bulup onun anahtarıyla yeniden şifreleyerek yönlendirir
        for client in clients:
            if client != sender_sock:  # Gönderenin kendisine geri göndermemek için kontrol eder
                target_name = client_meta.get(client, {}).get("name", "Diger Istemci")
                try:
                    target_key = client_aes_keys.get(client)  # Alıcı istemcinin kendi AES anahtarını (Anahtar 2) alır
                    target_is_manual = client_aes_types.get(client, False)  # Alıcı istemcinin AES türünü alır
                    if sender_key and target_key:  # Güvenli Moddaysa alıcının anahtarıyla yeniden şifreleyip gönderir
                        target_aes = AESHandler(target_key, use_manual=target_is_manual)
                        encrypted_payload = target_aes.encrypt(decrypted_payload)
                        size_header = struct.pack("!I", len(encrypted_payload))
                        send_all(client, size_header + encrypted_payload)
                        fwd_size = len(size_header + encrypted_payload)
                    else:  # Güvensiz Moddaysa şifrelemeden boyut başlığı ekleyip düz metin olarak gönderir
                        size_header = struct.pack("!I", len(decrypted_payload))
                        send_all(client, size_header + decrypted_payload)
                        fwd_size = len(size_header + decrypted_payload)

                    if client in client_meta:  # Alıcının gönderilen paket sayacını 1 artırır
                        client_meta[client]["packets_out"] = client_meta[client].get("packets_out", 0) + 1

                    log_event("FORWARD", "Paket {} tarafina iletildi ({} bayt)".format(target_name, fwd_size), {
                        "from": client_name,
                        "to": target_name,
                        "re_encrypted": bool(target_key),
                        "size": fwd_size
                    })
                except Exception as e:
                    print("[!] Yonlendirme hatasi ({}): {}".format(target_name, e))
                    log_event("ERROR", "Paket {} tarafına iletilemedi.".format(target_name))

        broadcast_state()

# Bağlanan her istemci için ayrı bir Thread içinde çalışır: giriş kontrolü, el sıkışma ve mesaj dinleme döngüsünü yönetir
def handle_client(client_sock, addr):
    global active_mode, active_crypto_choice
    log_event("CONNECT", "Yeni TCP baglantisi: {}:{}".format(addr[0], addr[1]))

    client_name = "Bilinmeyen"
    try:
        client_sock.settimeout(10.0)
        try:
            # İstemcinin gönderdiği 4 satırlık tanıtım bilgisini satır satır okur
            raw_name = recv_line(client_sock)
            mode_choice = recv_line(client_sock)
            crypto_choice = recv_line(client_sock)
            aes_type = recv_line(client_sock)
        except socket.timeout:
            log_event("WARNING", "Istemci baglanti zaman asimi (giris bilgisi bekleniyor)")
            client_sock.close()
            return

        if raw_name is None or mode_choice is None or crypto_choice is None or aes_type is None:
            client_sock.close()
            return

        client_name = raw_name or "Bilinmeyen"

        client_sock.settimeout(300.0)  # DH parametre üretimi uzun sürebileceği için el sıkışma süresince 300 sn tanır

        # Mod doğrulama
        if mode_choice not in ('1', '2'):
            mode_choice = '2'
        if mode_choice == '2' and crypto_choice not in ('1', '2', '3', '4'):
            crypto_choice = '1'
        if mode_choice == '1':
            crypto_choice = '0'
        if aes_type not in ('1', '2'):
            aes_type = '1'

        # Kilit altında kapasite (max 2 istemci), benzersiz kullanıcı adı ve mod uyumu kontrollerini yapar
        with lock:
            if not raw_name:
                error_msg = "Lütfen geçerli bir kullanıcı adı girin."
                client_sock.sendall(b'E' + error_msg.encode('utf-8'))
                time.sleep(0.05)
                client_sock.close()
                return

            if len(clients) + len(pending_clients) >= MAX_CLIENTS:  # 2 istemci sınırı doluysa 'E' ile reddeder
                error_msg = "Sunucu dolu. En fazla 2 istemci bağlanabilir."
                client_sock.sendall(b'E' + error_msg.encode('utf-8'))
                time.sleep(0.05)
                client_sock.close()
                log_event("WARNING", "{} sunucu kapasitesi (2 istemci) dolu olduğu için reddedildi.".format(client_name))
                return

            existing_names = {
                m.get("name", "").strip().lower() for m in client_meta.values()
            } | {
                p.get("name", "").strip().lower() for p in pending_clients.values()
            }
            if client_name.lower() in existing_names:  # Aynı kullanıcı adıyla içeride biri varsa 'E' ile reddeder
                error_msg = "Bu kullanıcı adı zaten kullanılıyor. Lütfen farklı bir isim girin."
                client_sock.sendall(b'E' + error_msg.encode('utf-8'))
                time.sleep(0.05)
                client_sock.close()
                log_event("WARNING", "{} aynı kullanıcı adı nedeniyle reddedildi.".format(client_name))
                return

            if (len(clients) + len(pending_clients)) > 0 and active_mode is not None:
                if mode_choice != active_mode:  # İçerideki istemciyle farklı mod seçildiyse (Güvenli vs Güvensiz) reddeder
                    error_msg = "Karşı taraf şu anda {} kullanıyor.".format(MODE_NAMES.get(active_mode, active_mode))
                    client_sock.sendall(b'E' + error_msg.encode('utf-8'))
                    time.sleep(0.05)
                    client_sock.close()
                    log_event("WARNING", "{} mod uyumsuzlugu nedeniyle reddedildi.".format(client_name))
                    return

            pending_clients[client_sock] = {"name": client_name}  # El sıkışma tamamlanana kadar bekleyenler listesine alır
            if len(clients) == 0 and len(pending_clients) == 1:  # İlk bağlanan istemci odanın modunu belirler
                active_mode = mode_choice
                active_crypto_choice = crypto_choice

        client_sock.sendall(b'O')  # Tüm kontroller başarılıysa istemciye 'O' (Onay) baytını gönderir

        # Güvenli Mod El Sikisma
        metric_record = None
        if mode_choice == "2":
            use_manual = (aes_type == "2")
            aes_label = AES_TYPE_NAMES.get(aes_type, "Kütüphaneli AES-128 (GCM)")
            with lock:
                client_aes_types[client_sock] = use_manual
            log_event("HANDSHAKE", "{} icin Guvenli El Sikisma basliyor (Yontem: {}, {})".format(
                client_name, METHOD_NAMES.get(crypto_choice, crypto_choice), aes_label))
            start_time = time.perf_counter()

            if crypto_choice == '1':
                # RSA-2048: Sunucu RSA anahtar çifti üretir, açık anahtarı gönderir, istemciden gelen şifreli AES anahtarını özel anahtarıyla çözer
                gen_start = time.perf_counter()
                private_key, public_key = generate_rsa_keys()
                pem_public_key = get_public_key_pem(public_key)
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(pem_public_key).to_bytes(4, byteorder='big'))
                client_sock.sendall(pem_public_key)

                encrypted_aes_key, _ = recv_frame(client_sock)

                dec_start = time.perf_counter()
                aes_key = decrypt_aes_key(private_key, encrypted_aes_key)[:16]
                dec_time = (time.perf_counter() - dec_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key  # Bu istemcinin oturum anahtarını sözlüğe kaydeder

                metric_record = {
                    "method": "RSA-2048",
                    "client": client_name,
                    "gen_time_ms": round(gen_time, 2),
                    "process_time_ms": round(dec_time, 2),
                    "total_handshake_ms": round(total_time, 2),
                    "sent_bytes": len(pem_public_key) + 4,
                    "received_bytes": len(encrypted_aes_key) + 4,
                    "total_packet_bytes": len(pem_public_key) + len(encrypted_aes_key) + 8,
                    "time": datetime.now().strftime("%H:%M:%S")
                }
                server_metrics.append(metric_record)
                log_event("METRIC", "RSA-2048 El Sikismasi Tamamlandi ({:.2f} ms)".format(total_time), metric_record)

            elif crypto_choice == '2':
                # DH 2048: Sunucu 2048-bit asal parametreleri ve kendi DH çiftini üretir, açık anahtarlar değişilir ve ortak AES anahtarı türetilir
                gen_start = time.perf_counter()
                dh_params = generate_dh_parameters()
                server_dh_private = generate_dh_private_key(dh_params)
                server_dh_public_bytes = get_dh_public_bytes(server_dh_private)
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(server_dh_public_bytes).to_bytes(4, byteorder='big'))
                client_sock.sendall(server_dh_public_bytes)

                client_dh_public_pem, client_pub_size = recv_frame(client_sock)

                deriv_start = time.perf_counter()
                client_dh_public_key = load_peer_public_key(client_dh_public_pem)
                aes_key = derive_shared_key(server_dh_private, client_dh_public_key)[:16]
                deriv_time = (time.perf_counter() - deriv_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key  # Bu istemcinin oturum anahtarını sözlüğe kaydeder

                metric_record = {
                    "method": "Diffie-Hellman 2048",
                    "client": client_name,
                    "gen_time_ms": round(gen_time, 2),
                    "process_time_ms": round(deriv_time, 2),
                    "total_handshake_ms": round(total_time, 2),
                    "sent_bytes": len(server_dh_public_bytes) + 4,
                    "received_bytes": client_pub_size + 4,
                    "total_packet_bytes": len(server_dh_public_bytes) + client_pub_size + 8,
                    "time": datetime.now().strftime("%H:%M:%S")
                }
                server_metrics.append(metric_record)
                log_event("METRIC", "Diffie-Hellman El Sikismasi Tamamlandi ({:.2f} ms)".format(total_time), metric_record)

            elif crypto_choice == '3':
                # ECC ECDH: Sunucu SECP256R1 eğrisinde anahtar çifti üretir, açık anahtarlar değişilir ve ortak AES anahtarı türetilir
                gen_start = time.perf_counter()
                server_ecdh_private = generate_ecdh_private_key()
                server_ecdh_public_bytes = get_ecdh_public_bytes(server_ecdh_private)
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(server_ecdh_public_bytes).to_bytes(4, byteorder='big'))
                client_sock.sendall(server_ecdh_public_bytes)

                client_ecdh_public_pem, client_pub_size = recv_frame(client_sock)

                deriv_start = time.perf_counter()
                client_ecdh_public_key = load_peer_ecdh_public_key(client_ecdh_public_pem)
                aes_key = derive_ecdh_shared_key(server_ecdh_private, client_ecdh_public_key)[:16]
                deriv_time = (time.perf_counter() - deriv_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key  # Bu istemcinin oturum anahtarını sözlüğe kaydeder

                metric_record = {
                    "method": "ECC (ECDH)",
                    "client": client_name,
                    "gen_time_ms": round(gen_time, 2),
                    "process_time_ms": round(deriv_time, 2),
                    "total_handshake_ms": round(total_time, 2),
                    "sent_bytes": len(server_ecdh_public_bytes) + 4,
                    "received_bytes": client_pub_size + 4,
                    "total_packet_bytes": len(server_ecdh_public_bytes) + client_pub_size + 8,
                    "time": datetime.now().strftime("%H:%M:%S")
                }
                server_metrics.append(metric_record)
                log_event("METRIC", "ECC El Sikismasi Tamamlandi ({:.2f} ms)".format(total_time), metric_record)

            elif crypto_choice == '4':
                # ML-KEM-768 (Kyber): Sunucu Kyber anahtar çifti üretip açık anahtarı gönderir, istemciden gelen kapsülü özel anahtarıyla açar
                gen_start = time.perf_counter()
                server_ml_kem_pub, server_ml_kem_priv = generate_ml_kem_keypair()
                gen_time = (time.perf_counter() - gen_start) * 1000

                client_sock.sendall(len(server_ml_kem_pub).to_bytes(4, byteorder='big'))
                client_sock.sendall(server_ml_kem_pub)

                ciphertext, cipher_size = recv_frame(client_sock)

                dec_start = time.perf_counter()
                aes_key = decapsulate_ml_kem(server_ml_kem_priv, ciphertext)[:16]
                dec_time = (time.perf_counter() - dec_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000

                with lock:
                    client_aes_keys[client_sock] = aes_key  # Bu istemcinin oturum anahtarını sözlüğe kaydeder

                metric_record = {
                    "method": "Kyber (ML-KEM-768)",
                    "client": client_name,
                    "gen_time_ms": round(gen_time, 2),
                    "process_time_ms": round(dec_time, 2),
                    "total_handshake_ms": round(total_time, 2),
                    "sent_bytes": len(server_ml_kem_pub) + 4,
                    "received_bytes": cipher_size + 4,
                    "total_packet_bytes": len(server_ml_kem_pub) + cipher_size + 8,
                    "time": datetime.now().strftime("%H:%M:%S")
                }
                server_metrics.append(metric_record)
                log_event("METRIC", "ML-KEM El Sikismasi Tamamlandi ({:.2f} ms)".format(total_time), metric_record)

        else:
            log_event("INFO", "{} Guvensiz Modda baglandi (Duz metin iletim)".format(client_name))

        with lock:
            pending_clients.pop(client_sock, None)  # El sıkışma bittiği için bekleyenler listesinden çıkarır
            if not server_running or not tcp_active or len(clients) >= MAX_CLIENTS:
                return
            clients.append(client_sock)  # İstemciyi aktif bağlı istemciler listesine ekler
            client_meta[client_sock] = {  # Sol panelde gösterilecek istemci kartı bilgilerini kaydeder
                "name": client_name,
                "addr": addr,
                "mode": mode_choice,
                "crypto": crypto_choice,
                "connected_at": datetime.now().strftime("%H:%M:%S"),
                "packets_in": 0,
                "packets_out": 0
            }

        client_sock.settimeout(None)  # Bağlantı kurulduktan sonra mesaj beklerken zaman aşımına düşmemesi için sınırsız moda alır

        broadcast_state()
        if metric_record:
            socketio.emit('new_metric', metric_record)

        # Mesaj dinleme ve yönlendirme döngüsü: İstemciden paket geldikçe boyutu okuyup forward_data ile diğer istemciye iletir
        while server_running and tcp_active:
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
    except Exception as e:
        print("[!] Istemci baglanti hatasi ({}): {}".format(client_name, e))
        log_event("WARNING", "İstemci bağlantısı kesildi ({}).".format(client_name))
    finally:
        # İstemci çıktığında veya bağlantısı koptuğunda soketini ve tüm anahtar/oturum kayıtlarını temizler
        log_event("DISCONNECT", "Baglanti kapandi: {} ({}:{})".format(client_name, addr[0], addr[1]))
        with lock:
            pending_clients.pop(client_sock, None)
            if client_sock in clients:
                clients.remove(client_sock)
            if client_sock in client_aes_keys:
                del client_aes_keys[client_sock]
            if client_sock in client_aes_types:
                del client_aes_types[client_sock]
            if client_sock in client_meta:
                del client_meta[client_sock]
            if len(clients) == 0 and len(pending_clients) == 0:  # İçeride hiç kimse kalmadıysa oda mod kilidini sıfırlar
                active_mode = None
                active_crypto_choice = None
        try:
            client_sock.close()
        except Exception:
            pass
        broadcast_state()

# 12345 TCP kapısında sürekli nöbet tutan bekçi: Yeni istemci bağlandığında onu handle_client Thread'ine teslim eder
def tcp_server_worker():
    global tcp_active, tcp_server_sock
    while tcp_active and server_running:
        try:
            tcp_server_sock.settimeout(1.0)  # Her 1 saniyede bir sunucunun durdurulup durdurulmadığını kontrol eder
            try:
                client_sock, addr = tcp_server_sock.accept()  # Yeni gelen istemci bağlantısını kabul eder
                t = threading.Thread(target=handle_client, args=(client_sock, addr), daemon=True)
                t.start()  # O istemciyle ilgilenecek ayrı görevli Thread'i başlatır
            except socket.timeout:
                continue
        except Exception:
            break
    tcp_active = False

def udp_discovery_listener():
    try:
    #arkaplanda hep acık olarak sunucunun ıp ve portunu arayan istemciler icin dinleme yapar
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp_sock.bind(("", DISCOVERY_PORT))
    except Exception as e:
        print("[!] UDP kesif dinleyicisi baslatilamadi:", e)
        return

    while server_running:
        try:
            data, addr = udp_sock.recvfrom(1024)
            if tcp_active and data == b"DISCOVER_CRYPTO_SERVER":
                udp_sock.sendto(b"CRYPTO_SERVER_HERE", addr)
        except Exception:
            pass

def start_tcp_server(port=12345):
    global tcp_active, tcp_server_sock, TCP_PORT, udp_listener_started
    if tcp_active:
        #calisiyo mu kontrolu
        return True, "Sunucu zaten calisiyor."
    try:
        #int turune cevirdik
        TCP_PORT = int(port)
        #yeni ag soketi olusturduk
        tcp_server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
       #kapatip hemen acildiginda hat avermesin diye tekrar kullanilabilir yaptik
        tcp_server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      #olusturdugumuz soketi TCP_HOST ve TCP_PORT ile bagladik ve dinlemeye aldik
        tcp_server_sock.bind((TCP_HOST, TCP_PORT))
        #disardan gelen baglantilari beklemeye aliriz, 5 baglantiya kadar kuyrukta bekletebilir
        tcp_server_sock.listen(5)
        #sunucu arayuzunu acik olarak isaretler
        tcp_active = True
        with lock:
            if not udp_listener_started:
                #eger 1 kerelıgıne udp kesif dinleyicisi baslatilmadiysa baslatiriz ilgili fonksiyonu cagiriiz
                udp_listener_started = True
                threading.Thread(target=udp_discovery_listener, daemon=True).start()
        log_event("SYSTEM", "TCP Sunucusu {} portunda baslatildi (ACIK).".format(TCP_PORT))
        print("[*] Sunucu TCP soketi {} portunda aktif...".format(TCP_PORT))
        threading.Thread(target=tcp_server_worker, daemon=True).start()
        broadcast_state()
        return True, "Sunucu {} portunda baslatildi.".format(TCP_PORT)
    except Exception as e:
        tcp_active = False
        print("[!] TCP Sunucusu baslatilamadi:", e)
        log_event("ERROR", "TCP sunucusu başlatılamadı. Port kullanımda olabilir veya geçersiz.")
        broadcast_state()
        return False, "Sunucu başlatılamadı. Port kullanımda olabilir veya geçersiz."

def stop_tcp_server():
    global tcp_active, tcp_server_sock, active_mode, active_crypto_choice
    if not tcp_active:
        #kapalı mı kontrolu
        return True, "Sunucu zaten kapali."
    tcp_active = False
    try:
        if tcp_server_sock:
            #aciksa kapat
            tcp_server_sock.close()
    except Exception:
        pass

    with lock:
#O anda sohbet eden 
# veya tam el sıkışma ortasında olan istemcilerin hepsini tek tek gezip 
# c.close() ile bağlantılarını koparır
        for c in list(clients) + list(pending_clients.keys()):
            try:
                c.close()
            except Exception:
                pass
        clients.clear()#Aktif Sohbet Eden İstemciler Listesini
        pending_clients.clear()#Kapıda El Sıkışması Devam Edenler Sözlüğünü
        client_aes_keys.clear()#Gizli AES Şifreleri Sözlüğünü
        client_aes_types.clear()#Kütüphaneli mi Manuel mi Seçimi Sözlüğünü
        client_meta.clear()#Ekrandaki İstemci Kartı Bilgileri Sözlüğünü
        active_mode = None#mod kilidini
        active_crypto_choice = None#aktif yontem bilgisini     sifirlar

    log_event("SYSTEM", "TCP Sunucusu kapatildi. Tum istemci baglantilari sonlandirildi.")
    broadcast_state()
    return True, "Sunucu basariyla durduruldu."

# serverhtml dosyasını render et ana bolumde
@app.route('/')
def index():
    return render_template('server.html')

@app.route('/api/status')
def api_status():
    with lock:
        return jsonify({
            "tcp_active": tcp_active,
            "tcp_port": TCP_PORT,
            "clients_count": len(clients),
            "active_mode": MODE_NAMES.get(active_mode, "Beklemede"),
            "active_crypto": METHOD_NAMES.get(active_crypto_choice, "-"),
            "metrics": server_metrics,
            "logs": traffic_logs[-100:]
        })

@app.route('/api/toggle_server', methods=['POST'])
def api_toggle_server():
    if tcp_active:
        success, msg = stop_tcp_server()
    else:
        req_data = request.get_json(silent=True) or {}
        port = req_data.get('port', TCP_PORT)
        success, msg = start_tcp_server(port)
    return jsonify({"success": success, "message": msg, "tcp_active": tcp_active})

@app.route('/api/files/<filename>')
def download_server_file(filename):
    return send_from_directory(SERVER_STORAGE_DIR, filename, as_attachment=True)

#canli kalsin ve surekli hic kapanmadan anşnda sinyal alabilsin diye 
#socketio.on ile dinleme yapar ve baglanti olursa broadcast_state ile aninda gunceller
@socketio.on('connect')
def on_web_connect():
    broadcast_state()

@socketio.on('toggle_server')
def handle_toggle_server(data=None):
    if tcp_active:
#sunucu acıksa kapatır kpaalıysa acar
        success, msg = stop_tcp_server()
    else:
        #kapaliysa portu al ve baslat
        port = data.get('port', TCP_PORT) if data else TCP_PORT
        success, msg = start_tcp_server(port)
    emit('server_control_status', {"success": success, "message": msg, "tcp_active": tcp_active})
    broadcast_state()

def run_server_ui():#arayuzu ayaga kaldirir
    print("=" * 60)
    print("  [SUNUCU ARAYUZU] Guvenli Haberlesme Yonetim Paneli")
    print("  Web Yonetim Arayuzu: http://localhost:{}".format(WEB_PORT))
    print("  TCP Dinleme Portu   : {}".format(TCP_PORT))
    print("  Manuel Acma/Kapama  : Web arayuzunden kontrol edin")
    print("=" * 60)
    socketio.run(app, host='0.0.0.0', port=WEB_PORT, debug=False, allow_unsafe_werkzeug=True)

if __name__ == '__main__':
    run_server_ui()