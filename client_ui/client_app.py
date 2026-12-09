import os
import sys
import time
import json
import socket
import struct
import threading
import argparse
from datetime import datetime
from flask import Flask, render_template, jsonify, request, send_from_directory
from flask_socketio import SocketIO, emit

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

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
from crypto.manuel_aes import ManualAES128, pkcs7_pad

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config['SECRET_KEY'] = 'client_secret_key_crypto_2026'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', max_http_buffer_size=50*1024*1024, ping_timeout=180, ping_interval=25)

DOWNLOADS_DIR = os.path.join(os.path.dirname(__file__), "downloads")
os.makedirs(DOWNLOADS_DIR, exist_ok=True)

# Her tarayıcı sekmesi = ayrı oturum
client_sessions = {}
session_lock = threading.Lock()

METHOD_NAMES = {
    "1": "RSA-2048",
    "2": "Diffie-Hellman 2048",
    "3": "ECC (ECDH)",
    "4": "Kyber (ML-KEM-768)",
    "0": "Yok (Guvensiz Mod)"
}

AES_TYPE_NAMES = {
    "1": "Kütüphaneli AES-128 (GCM)",
    "2": "Manuel / Kütüphanesiz AES-128 (CBC)"
}

# ===== Socket utility =====
def send_all(sock, data):
    total = 0
    while total < len(data):
        sent = sock.send(data[total:])
        if sent == 0:
            raise RuntimeError("Soket baglantisi koptu.")
        total += sent

def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)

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

# ===== Packet builder =====
def build_and_send_packet(session, packet_type, payload_bytes, filename=None):
    sock = session.get('sock')
    aes = session.get('aes_handler')
    if not sock:
        raise RuntimeError("Sunucuya bagli degil.")

    header = {"type": packet_type, "filename": filename, "size": len(payload_bytes)}
    header_bytes = json.dumps(header).encode('utf-8')
    header_len = struct.pack("!I", len(header_bytes))
    full_payload = header_len + header_bytes + payload_bytes

    was_encrypted = False
    if aes is not None:
        full_payload = aes.encrypt(full_payload)
        was_encrypted = True

    wire = struct.pack("!I", len(full_payload)) + full_payload
    send_all(sock, wire)

    return {
        "direction": "OUT",
        "type": packet_type,
        "filename": filename,
        "total_bytes": len(wire),
        "payload_bytes": len(full_payload),
        "was_encrypted": was_encrypted,
        "time": datetime.now().strftime("%H:%M:%S")
    }

# ===== Listener thread =====
def tcp_listener(sid, sock):
    while True:
        try:
            with session_lock:
                session = client_sessions.get(sid)
                if not session or not session.get('connected'):
                    break
                aes = session.get('aes_handler')

            raw_size = recv_exact(sock, 4)
            if not raw_size:
                break
            total_size = struct.unpack("!I", raw_size)[0]

            payload = recv_exact(sock, total_size)
            if not payload:
                break

            was_encrypted = False
            if aes is not None:
                try:
                    payload = aes.decrypt(payload)
                    was_encrypted = True
                except Exception:
                    break

            header_len = struct.unpack("!I", payload[:4])[0]
            header = json.loads(payload[4:4 + header_len].decode('utf-8'))
            content = payload[4 + header_len:]
            msg_type = header.get("type")

            if msg_type == "text":
                text_msg = content.decode('utf-8', errors='replace')
                sender = "Diger Istemci"
                msg_body = text_msg
                if ": " in text_msg:
                    sender, msg_body = text_msg.split(": ", 1)
                socketio.emit('new_message', {
                    "sender": sender,
                    "text": msg_body,
                    "is_self": False,
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "was_encrypted": was_encrypted
                }, to=sid)

            elif msg_type == "file":
                orig_name = header.get("filename", "belge.pdf")
                saved = "alinan_{}_{}".format(int(time.time()), orig_name)
                with open(os.path.join(DOWNLOADS_DIR, saved), "wb") as f:
                    f.write(content)
                socketio.emit('new_file', {
                    "sender": "Karsi Taraf",
                    "filename": orig_name,
                    "saved_filename": saved,
                    "size": len(content),
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "was_encrypted": was_encrypted
                }, to=sid)

        except Exception:
            break

    with session_lock:
        if sid in client_sessions:
            client_sessions[sid]['connected'] = False
            client_sessions[sid]['sock'] = None
    socketio.emit('connection_status', {"connected": False, "message": "Sunucu ile baglanti kesildi."}, to=sid)

# ===== Flask routes =====
@app.route('/')
def index():
    return render_template('client.html')

@app.route('/downloads/<filename>')
def download_file(filename):
    return send_from_directory(DOWNLOADS_DIR, filename, as_attachment=True)

# ===== SocketIO events =====
@socketio.on('connect')
def on_connect():
    sid = request.sid
    with session_lock:
        client_sessions[sid] = {
            "connected": False,
            "sock": None,
            "aes_handler": None,
            "username": "",
            "mode": "2",
            "crypto": "1",
            "aes_type": "1",
            "metrics": []
        }
    emit('session_ready', {"sid": sid})

@socketio.on('disconnect')
def on_disconnect():
    sid = request.sid
    with session_lock:
        session = client_sessions.pop(sid, None)
        if session and session.get('sock'):
            try:
                session['sock'].close()
            except Exception:
                pass

@socketio.on('connect_server')
def handle_connect_server(data):
    sid = request.sid

    # IP düzeltme
    raw_ip = data.get('server_ip', '127.0.0.1').strip()
    server_ip = raw_ip.replace(' ', '.')
    while '..' in server_ip:
        server_ip = server_ip.replace('..', '.')
    if not server_ip:
        server_ip = '127.0.0.1'

    try:
        server_port = int(data.get('server_port', 12345))
        if not (1 <= server_port <= 65535):
            raise ValueError("Port aralik disi")
    except (TypeError, ValueError):
        emit('connection_status', {
            "connected": False,
            "error": "Geçersiz port numarası. Lütfen kontrol edip tekrar deneyin."
        })
        return

    username = str(data.get('username', '')).replace('\r', '').replace('\n', ' ').strip()
    if not username:
        emit('connection_status', {
            "connected": False,
            "error": "Lütfen bir kullanıcı adı girin."
        })
        return

    mode_choice = str(data.get('mode', '2')).strip()
    if mode_choice not in ('1', '2'):
        mode_choice = '2'
    crypto_choice = str(data.get('crypto', '1')).strip() if mode_choice == '2' else '0'
    if mode_choice == '2' and crypto_choice not in ('1', '2', '3', '4'):
        crypto_choice = '1'
    aes_type = str(data.get('aes_type', '1')).strip() if mode_choice == '2' else '1'
    if aes_type not in ('1', '2'):
        aes_type = '1'
    use_manual = (aes_type == '2')

    print("[*] Baglanti girisimi: {}:{} | {} | mod={} | kripto={} | aes={}".format(
        server_ip, server_port, username, mode_choice, crypto_choice, aes_type))

    # TCP baglantisi
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect((server_ip, server_port))
    except socket.timeout:
        try:
            sock.close()
        except Exception:
            pass
        emit('connection_status', {
            "connected": False,
            "error": "Bağlantı zaman aşımına uğradı. Lütfen sunucunun açık olduğundan emin olup tekrar deneyin."
        })
        return
    except ConnectionRefusedError:
        try:
            sock.close()
        except Exception:
            pass
        emit('connection_status', {
            "connected": False,
            "error": "Sunucu şu anda aktif değil veya bağlantıyı kabul etmiyor."
        })
        return
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        emit('connection_status', {
            "connected": False,
            "error": "Sunucuya bağlanılamadı. Lütfen bağlantı bilgilerinizi kontrol edip tekrar deneyin."
        })
        return

    sock.settimeout(15.0)

    # Handshake: username + mode + crypto + aes_type (4 satirlik protokol)
    try:
        handshake_intro = f"{username}\n{mode_choice}\n{crypto_choice}\n{aes_type}\n"
        sock.sendall(handshake_intro.encode('utf-8'))

        status = recv_exact(sock, 1)
        if not status:
            sock.close()
            emit('connection_status', {"connected": False, "error": "Sunucu yanıt vermedi. Lütfen tekrar deneyin."})
            return
        if status == b'E':
            err = sock.recv(1024).decode('utf-8', errors='replace')
            sock.close()
            emit('connection_status', {"connected": False, "error": err or "Sunucu bağlantıyı reddetti."})
            return
        if status != b'O':
            sock.close()
            emit('connection_status', {"connected": False, "error": "Sunucudan beklenmeyen yanıt alındı."})
            return
    except Exception as e:
        print("[!] Protokol baslangic hatasi:", e)
        try:
            sock.close()
        except Exception:
            pass
        emit('connection_status', {"connected": False, "error": "Sunucu ile bağlantı başlatılamadı. Lütfen tekrar deneyin."})
        return

    # Diffie-Hellman 2048 parametre uretimi uzun surdugu icin genis zaman asimi taninir
    sock.settimeout(300.0 if crypto_choice == '2' else 60.0)

    # Güvenli Mod El Sikisma
    aes_handler = None
    metric_record = None

    try:
        if mode_choice == "2":
            start_time = time.perf_counter()

            if crypto_choice == '1':
                # RSA-2048: Sunucu pub key gönderir, biz AES üretip şifreleyerek göndeririz
                pem_public_key, _ = recv_frame(sock)

                gen_start = time.perf_counter()
                aes_key = os.urandom(16)
                gen_time = (time.perf_counter() - gen_start) * 1000

                enc_start = time.perf_counter()
                encrypted_aes_key = encrypt_aes_key_with_server_public(pem_public_key, aes_key)
                enc_time = (time.perf_counter() - enc_start) * 1000

                sock.sendall(len(encrypted_aes_key).to_bytes(4, byteorder='big'))
                sock.sendall(encrypted_aes_key)

                aes_handler = AESHandler(aes_key, use_manual=use_manual)
                total_time = (time.perf_counter() - start_time) * 1000
                packet_size = len(encrypted_aes_key) + 4

                metric_record = {
                    "method": "RSA-2048",
                    "aes_type": AES_TYPE_NAMES.get(aes_type, "-"),
                    "gen_time_ms": round(gen_time, 4),
                    "enc_proc_ms": round(enc_time, 2),
                    "handshake_time_ms": round(total_time, 2),
                    "packet_size_bytes": packet_size,
                    "time": datetime.now().strftime("%H:%M:%S")
                }

            elif crypto_choice == '2':
                # DH 2048
                server_dh_public_pem, _ = recv_frame(sock)
                server_dh_public_key = load_peer_public_key(server_dh_public_pem)

                gen_start = time.perf_counter()
                client_dh_private = generate_dh_private_key(server_dh_public_key.parameters())
                client_dh_public_bytes = get_dh_public_bytes(client_dh_private)
                gen_time = (time.perf_counter() - gen_start) * 1000

                sock.sendall(len(client_dh_public_bytes).to_bytes(4, byteorder='big'))
                sock.sendall(client_dh_public_bytes)

                deriv_start = time.perf_counter()
                aes_key = derive_shared_key(client_dh_private, server_dh_public_key)[:16]
                deriv_time = (time.perf_counter() - deriv_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000
                packet_size = len(client_dh_public_bytes) + 4

                aes_handler = AESHandler(aes_key, use_manual=use_manual)
                metric_record = {
                    "method": "Diffie-Hellman 2048",
                    "aes_type": AES_TYPE_NAMES.get(aes_type, "-"),
                    "gen_time_ms": round(gen_time, 2),
                    "enc_proc_ms": round(deriv_time, 2),
                    "handshake_time_ms": round(total_time, 2),
                    "packet_size_bytes": packet_size,
                    "time": datetime.now().strftime("%H:%M:%S")
                }

            elif crypto_choice == '3':
                # ECC ECDH
                server_ecdh_public_pem, _ = recv_frame(sock)
                server_ecdh_public_key = load_peer_ecdh_public_key(server_ecdh_public_pem)

                gen_start = time.perf_counter()
                client_ecdh_private = generate_ecdh_private_key()
                client_ecdh_public_bytes = get_ecdh_public_bytes(client_ecdh_private)
                gen_time = (time.perf_counter() - gen_start) * 1000

                sock.sendall(len(client_ecdh_public_bytes).to_bytes(4, byteorder='big'))
                sock.sendall(client_ecdh_public_bytes)

                deriv_start = time.perf_counter()
                aes_key = derive_ecdh_shared_key(client_ecdh_private, server_ecdh_public_key)[:16]
                deriv_time = (time.perf_counter() - deriv_start) * 1000
                total_time = (time.perf_counter() - start_time) * 1000
                packet_size = len(client_ecdh_public_bytes) + 4

                aes_handler = AESHandler(aes_key, use_manual=use_manual)
                metric_record = {
                    "method": "ECC (ECDH)",
                    "aes_type": AES_TYPE_NAMES.get(aes_type, "-"),
                    "gen_time_ms": round(gen_time, 2),
                    "enc_proc_ms": round(deriv_time, 2),
                    "handshake_time_ms": round(total_time, 2),
                    "packet_size_bytes": packet_size,
                    "time": datetime.now().strftime("%H:%M:%S")
                }

            elif crypto_choice == '4':
                # ML-KEM-768 (Kyber)
                server_ml_kem_pub, _ = recv_frame(sock)

                encap_start = time.perf_counter()
                ciphertext, shared_key = encapsulate_ml_kem(server_ml_kem_pub)
                encap_time = (time.perf_counter() - encap_start) * 1000

                sock.sendall(len(ciphertext).to_bytes(4, byteorder='big'))
                sock.sendall(ciphertext)

                aes_key = shared_key[:16]
                aes_handler = AESHandler(aes_key, use_manual=use_manual)
                total_time = (time.perf_counter() - start_time) * 1000
                packet_size = len(ciphertext) + 4

                metric_record = {
                    "method": "Kyber (ML-KEM-768)",
                    "aes_type": AES_TYPE_NAMES.get(aes_type, "-"),
                    "gen_time_ms": round(encap_time, 2),
                    "enc_proc_ms": round(encap_time, 2),
                    "handshake_time_ms": round(total_time, 2),
                    "packet_size_bytes": packet_size,
                    "time": datetime.now().strftime("%H:%M:%S")
                }

    except socket.timeout:
        try:
            sock.close()
        except Exception:
            pass
        emit('connection_status', {"connected": False, "error": "Bağlantı kurulumu zaman aşımına uğradı. Lütfen tekrar deneyin."})
        return
    except Exception as e:
        print("[!] El sikisma hatasi:", e)
        try:
            sock.close()
        except Exception:
            pass
        emit('connection_status', {"connected": False, "error": "Güvenli bağlantı kurulamadı. Lütfen ayarlarınızı kontrol edip tekrar deneyin."})
        return

    sock.settimeout(None)

    with session_lock:
        if sid not in client_sessions:
            client_sessions[sid] = {"metrics": []}
        client_sessions[sid].update({
            "connected": True,
            "sock": sock,
            "aes_handler": aes_handler,
            "username": username,
            "mode": mode_choice,
            "crypto": crypto_choice,
            "aes_type": aes_type
        })
        if metric_record:
            client_sessions[sid]['metrics'].append(metric_record)

    t = threading.Thread(target=tcp_listener, args=(sid, sock), daemon=True)
    t.start()

    emit('connection_status', {
        "connected": True,
        "username": username,
        "mode_text": "Guvenli Mod (AES-128)" if mode_choice == "2" else "Guvensiz Mod (Sifresiz)",
        "crypto_text": METHOD_NAMES.get(crypto_choice, "-"),
        "aes_text": AES_TYPE_NAMES.get(aes_type, "-") if mode_choice == "2" else "Yok (Düz Metin)",
        "use_manual": use_manual if mode_choice == "2" else False,
        "metric": metric_record
    })

@socketio.on('send_text')
def handle_send_text(data):
    sid = request.sid
    text = data.get('text', '').strip()
    if not text:
        return

    with session_lock:
        session = client_sessions.get(sid)
        if not session or not session.get('connected'):
            emit('error_message', {"error": "Baglanti aktif degil."})
            return
        username = session.get('username', 'Istemci')

    try:
        formatted = "{}: {}".format(username, text)
        build_and_send_packet(session, "text", formatted.encode('utf-8'))
        emit('new_message', {
            "sender": username,
            "text": text,
            "is_self": True,
            "time": datetime.now().strftime("%H:%M:%S"),
            "was_encrypted": bool(session.get('aes_handler'))
        })
    except Exception as e:
        print("[!] Mesaj gonderme hatasi:", e)
        emit('error_message', {"error": "Mesaj gönderilemedi. Lütfen bağlantınızı kontrol edin."})

@socketio.on('send_file')
def handle_send_file(data):
    sid = request.sid
    filename = data.get('filename', 'belge.pdf')
    file_bytes = data.get('file_bytes')

    with session_lock:
        session = client_sessions.get(sid)
        if not session or not session.get('connected'):
            emit('error_message', {"error": "Baglanti aktif degil."})
            return
        username = session.get('username', 'Istemci')

    try:
        import base64
        if isinstance(file_bytes, str):
            if ',' in file_bytes:
                file_bytes = file_bytes.split(',', 1)[1]
            raw_data = base64.b64decode(file_bytes)
        else:
            raw_data = file_bytes

        build_and_send_packet(session, "file", raw_data, filename=filename)
        emit('new_file', {
            "sender": username,
            "filename": filename,
            "size": len(raw_data),
            "is_self": True,
            "time": datetime.now().strftime("%H:%M:%S"),
            "was_encrypted": bool(session.get('aes_handler'))
        })
        return {"ok": True}
    except Exception as e:
        print("[!] Dosya gonderme hatasi:", e)
        err_msg = "Dosya gönderilemedi. Lütfen bağlantınızı kontrol edin."
        emit('error_message', {"error": err_msg})
        return {"ok": False, "error": err_msg}

@socketio.on('disconnect_server')
def handle_disconnect_server():
    sid = request.sid
    with session_lock:
        session = client_sessions.get(sid)
        if session and session.get('sock'):
            try:
                session['sock'].close()
            except Exception:
                pass
            session['connected'] = False
            session['sock'] = None
    emit('connection_status', {"connected": False, "message": "Baglanti sonlandirildi."})

@socketio.on('get_metrics')
def handle_get_metrics():
    sid = request.sid
    with session_lock:
        session = client_sessions.get(sid, {})
        metrics = session.get('metrics', [])
    emit('metrics_data', {"metrics": metrics})

@socketio.on('compare_aes')
def handle_compare_aes(data=None):
    """Manuel AES-128 (CBC) ile kütüphaneli AES (CBC & GCM) çıktısını karşılaştırır."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        sample_str = (data or {}).get('text', '').strip() or "KTU Kriptoloji Projesi - AES-128 Test Mesaji"
        sample_bytes = sample_str.encode('utf-8')

        # Gösterim amacıyla sabit NIST test anahtarı ve IV/Nonce kullanılır (oturum anahtarı açığa çıkarılmaz)
        demo_key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        demo_iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        demo_nonce = bytes.fromhex("000102030405060708090a0b")

        t0 = time.perf_counter()
        manual_aes = ManualAES128(demo_key)
        manual_cbc = manual_aes.encrypt_cbc(sample_bytes, demo_iv)
        manual_dec = manual_aes.decrypt_cbc(manual_cbc, demo_iv).decode('utf-8', errors='replace')
        manual_ms = round((time.perf_counter() - t0) * 1000, 3)

        t1 = time.perf_counter()
        cipher_cbc = Cipher(algorithms.AES(demo_key), modes.CBC(demo_iv))
        enc = cipher_cbc.encryptor()
        lib_cbc = enc.update(pkcs7_pad(sample_bytes, 16)) + enc.finalize()
        lib_cbc_ms = round((time.perf_counter() - t1) * 1000, 3)

        t2 = time.perf_counter()
        lib_gcm = AESGCM(demo_key).encrypt(demo_nonce, sample_bytes, None)
        lib_gcm_ms = round((time.perf_counter() - t2) * 1000, 3)

        emit('aes_compare_result', {
            "ok": True,
            "input_text": sample_str,
            "input_bytes": len(sample_bytes),
            "manual_cbc_hex": manual_cbc.hex(),
            "manual_cbc_bytes": len(manual_cbc),
            "manual_ms": manual_ms,
            "manual_decrypted": manual_dec,
            "lib_cbc_hex": lib_cbc.hex(),
            "lib_cbc_bytes": len(lib_cbc),
            "lib_cbc_ms": lib_cbc_ms,
            "cbc_match": (manual_cbc == lib_cbc),
            "lib_gcm_hex": lib_gcm.hex(),
            "lib_gcm_bytes": len(lib_gcm),
            "lib_gcm_ms": lib_gcm_ms
        })
    except Exception:
        emit('aes_compare_result', {"ok": False, "error": "AES karşılaştırması çalıştırılamadı."})

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5001)
    args = parser.parse_args()

    print("=" * 60)
    print("  [ISTEMCI ARAYUZU] Guvenli Haberlesme Istemci Paneli")
    print("  Tarayicida acin: http://localhost:{}".format(args.port))
    print("=" * 60)
    socketio.run(app, host='0.0.0.0', port=args.port, debug=False, allow_unsafe_werkzeug=True)

if __name__ == '__main__':
    main()