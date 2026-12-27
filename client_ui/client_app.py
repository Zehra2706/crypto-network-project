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

# Proje ana dizinini Python arama yoluna ekler (crypto klasörünü bulabilmesi için)
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# 4 farklı anahtar dağıtım yöntemi ve AES yöneticisi crypto klasöründen içe aktarılır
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

# Flask Web uygulaması ve tarayıcıyla canlı haberleşmeyi sağlayan SocketIO kurulumu
# max_http_buffer_size=50MB: büyük PDF dosyaları aktarılabilsin diye; ping_timeout=180: DH 50-60 sn sürerken bağlantı kopmasın diye
app = Flask(__name__, template_folder="templates", static_folder="static")
app.config['SECRET_KEY'] = 'client_secret_key_crypto_2026'
app.config['TEMPLATES_AUTO_RELOAD'] = True
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', max_http_buffer_size=50*1024*1024, ping_timeout=180, ping_interval=25)

# Karşı taraftan gelen PDF dosyalarının kaydedileceği klasör
DOWNLOADS_DIR = os.path.join(os.path.dirname(__file__), "downloads")
os.makedirs(DOWNLOADS_DIR, exist_ok=True)

# Her tarayıcı sekmesi = ayrı oturum (soket, aes_handler, kullanıcı adı vb. bilgileri tutar)
client_sessions = {}
session_lock = threading.Lock()  # Aynı anda birden fazla işlem sözlüğe erişirken karışıklığı önleyen kilit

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

# Verinin tamamı eksiksiz gönderilene kadar döngüyle TCP soketine yazar
def send_all(sock, data):
    total = 0
    while total < len(data):
        sent = sock.send(data[total:])  # Kalan baytları gönderir
        if sent == 0:
            raise RuntimeError("Soket baglantisi koptu.")
        total += sent

# TCP'de paketler parçalı gelebileceği için tam istenen bayt sayısı (n) dolana kadar okuma yapar
def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))  # Eksik kalan bayt kadar okur
        if not chunk:
            return None  # Bağlantı koptuysa None döner
        data.extend(chunk)
    return bytes(data)

# El sıkışma paketlerinde önce 4 baytlık uzunluk başlığını, ardından tam o boyuttaki veriyi okur
def recv_frame(sock):
    size_data = recv_exact(sock, 4)  # İlk 4 bayttan gelecek verinin boyutunu okur
    if not size_data:
        raise ConnectionError("Baglanti kapandi.")
    size = int.from_bytes(size_data, byteorder='big')  # 4 baytı tam sayıya çevirir
    if size <= 0 or size > 10 * 1024 * 1024:
        raise ValueError("Gecersiz paket boyutu.")
    payload = recv_exact(sock, size)  # Tam o boyuttaki anahtar/kapsül verisini eksiksiz okur
    if not payload:
        raise ConnectionError("Baglanti kapandi.")
    return payload, size

# Gönderilecek metin veya PDF verisini paketleyip sunucuya yollar
def build_and_send_packet(session, packet_type, payload_bytes, filename=None):
    sock = session.get('sock')#hangi tarayıcı sekmesinden geldiğini alır
    aes = session.get('aes_handler')#hangi aes handler'ı kullanacağını alır
    if not sock:#baglanti yoksa hata mesajı gönderir
        raise RuntimeError("Sunucuya bagli degil.")

    header = {"type": packet_type, "filename": filename, "size": len(payload_bytes)}#paket başlığı oluşturur
    header_bytes = json.dumps(header).encode('utf-8')#paket başlığını baytlara çevirir
    header_len = struct.pack("!I", len(header_bytes))#paket başlığının uzunluğunu 4 bayt olarak paketler
    full_payload = header_len + header_bytes + payload_bytes#paket başlığı uzunluğu + paket başlığı + paket içeriği baytlarını birleştirir

    was_encrypted = False
    if aes is not None:#aes handler varsa paketi şifreler
        full_payload = aes.encrypt(full_payload)#paket başlığı uzunluğu + paket başlığı + paket içeriği baytlarını şifreler
        was_encrypted = True

    wire = struct.pack("!I", len(full_payload)) + full_payload#paket boyutunu 4 bayt olarak paketler ve şifrelenmiş paket başlığı uzunluğu + şifrelenmiş paket başlığı + şifrelenmiş paket içeriği baytlarını birleştirir
    send_all(sock, wire)#paketi sunucuya gönderir

    return {#paket gönderim bilgilerini döndürür
        "direction": "OUT",
        "type": packet_type,
        "filename": filename,
        "total_bytes": len(wire),
        "payload_bytes": len(full_payload),
        "was_encrypted": was_encrypted,
        "time": datetime.now().strftime("%H:%M:%S")
    }

# Arka planda sürekli çalışarak sunucudan yönlendirilen mesaj ve PDF paketlerini yakalar, çözer ve ekrana basar
def tcp_listener(sid, sock):
    while True:
        try:
            with session_lock:
                session = client_sessions.get(sid)  # Bu sekmeye ait oturum bilgilerini alır
                if not session or not session.get('connected'):
                    break
                aes = session.get('aes_handler')  # Güvenli moddaysa AES şifre çözücüyü alır

            raw_size = recv_exact(sock, 4)  # Gelen paketin ilk 4 baytından toplam paket boyutunu okur
            if not raw_size:
                break
            total_size = struct.unpack("!I", raw_size)[0]  # 4 baytlık boyutu sayıya çevirir

            payload = recv_exact(sock, total_size)  # Tam o boyuttaki paket gövdesini eksiksiz okur
            if not payload:
                break

            was_encrypted = False
            if aes is not None:  # Güvenli moddaysak kendi AES anahtarımızla şifreyi çözeriz
                try:
                    payload = aes.decrypt(payload)
                    was_encrypted = True
                except Exception:
                    break

            # Çözülen paketin içinden önce 4 bayt JSON başlık uzunluğunu, sonra JSON başlığını ve asıl içeriği ayırır
            header_len = struct.unpack("!I", payload[:4])[0]
            header = json.loads(payload[4:4 + header_len].decode('utf-8'))
            content = payload[4 + header_len:]
            msg_type = header.get("type")

            if msg_type == "text":  # Gelen veri metin mesajıysa gönderen adı ve mesajı ayırıp sohbet ekranına yollar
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

            elif msg_type == "file":  # Gelen veri PDF dosyasıysa downloads klasörüne kaydeder ve ekrana İndir butonu çıkarır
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

    # Döngüden çıkıldıysa (sunucu kapandıysa veya bağlantı koptuysa) oturumu kapalı duruma getirir ve ekrana bildirir
    with session_lock:
        if sid in client_sessions:
            client_sessions[sid]['connected'] = False
            client_sessions[sid]['sock'] = None
    socketio.emit('connection_status', {"connected": False, "message": "Sunucu ile baglanti kesildi."}, to=sid)

# Tarayıcıdan localhost:5001 açıldığında istemci arayüzünü (client.html) ekrana çizer
@app.route('/')
def index():
    return render_template('client.html')

# Gelen PDF dosyasında "İndir" butonuna basıldığında dosyayı downloads klasöründen indirir
@app.route('/downloads/<filename>')
def download_file(filename):
    return send_from_directory(DOWNLOADS_DIR, filename, as_attachment=True)

# Tarayıcı sekmesi açıldığında o sekmeye özel benzersiz bir sid ile boş oturum kutusu hazırlar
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

# Tarayıcı sekmesi kapatıldığında açık kalan TCP soketi varsa güvenli şekilde kapatıp oturumu siler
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
    #arayuzden gelen baglanti talebini alir ve sunucuya tcp baglantisi kurar
    sid = request.sid #Hangi tarayıcı sekmesinden tıklandığını not alır

    # IP düzeltme
    raw_ip = data.get('server_ip', '127.0.0.1').strip()
    server_ip = raw_ip.replace(' ', '.')
    while '..' in server_ip:
        server_ip = server_ip.replace('..', '.')
    if not server_ip:
        server_ip = '127.0.0.1'
#port egerini kontrol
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
#ad kontrolu
    username = str(data.get('username', '')).replace('\r', '').replace('\n', ' ').strip()
    if not username:
        emit('connection_status', {
            "connected": False,
            "error": "Lütfen bir kullanıcı adı girin."
        })
        return
#mod secme ve kripto secme kontrolu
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

    # TCP soket baglantisi olusturur
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)#max 5 saniye bekle 
    try:#baglanmayı dene
        sock.connect((server_ip, server_port))
    except socket.timeout:#hata cikarsa kullaniciyi bilgilendir
        try:
            sock.close()
        except Exception:
            pass
        emit('connection_status', {
            "connected": False,
            "error": "Bağlantı zaman aşımına uğradı. Lütfen sunucunun açık olduğundan emin olup tekrar deneyin."
        })
        return
    except ConnectionRefusedError:#baglantiyi sunucu reddettiyse
        try:
            sock.close()#soketi kapat
        except Exception:
            pass
        #soyle sunucuya baglanilamadi hatasi gonder
        emit('connection_status', {
            "connected": False,
            "error": "Sunucu şu anda aktif değil veya bağlantıyı kabul etmiyor."
        })
        return
    except Exception:
        try:
            sock.close()#soketi kapat
        except Exception:
            pass
        emit('connection_status', {
            "connected": False,
            "error": "Sunucuya bağlanılamadı. Lütfen bağlantı bilgilerinizi kontrol edip tekrar deneyin."
        })
        return

    sock.settimeout(15.0)#max 15 saniye bekle

    # Handshake: username + mode + crypto + aes_type (4 satirlik protokol)
    try:#birnevi kimlik krti hazirlar
        handshake_intro = f"{username}\n{mode_choice}\n{crypto_choice}\n{aes_type}\n"
        sock.sendall(handshake_intro.encode('utf-8'))#baytlari sunucuya gonderir eksiksiz olarak
#sunucudan gelen yaniti bekler
        status = recv_exact(sock, 1)
        if not status:
            #yanit gelmezse soketi kapat ve kullaniciya sunucu yanit vermedi hatasi gonder
            sock.close()
            emit('connection_status', {"connected": False, "error": "Sunucu yanıt vermedi. Lütfen tekrar deneyin."})
            return
        if status == b'E':
            #sunucu baglantiyi reddettiyse soketi kapat ve kullaniciya sunucu reddetti hatasi gonder
            err = sock.recv(1024).decode('utf-8', errors='replace')
            sock.close()
            emit('connection_status', {"connected": False, "error": err or "Sunucu bağlantıyı reddetti."})
            return
        if status != b'O':
            #sunucudan beklenmeyen yanit gelirse soketi kapat ve kullaniciya sunucu beklenmeyen yanit hatasi gonder
            sock.close()
            emit('connection_status', {"connected": False, "error": "Sunucudan beklenmeyen yanıt alındı."})
            return
    except Exception as e:
        #baska herhangi bir hata olursa soketi kapat ve kullaniciya protokol baslangic hatasi gonder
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
        if mode_choice == "2":#mod secimi 2yse yani guvenli mod secilmisse el sikismayi yapar
            start_time = time.perf_counter()
    #toplam el sıkışma süresini ölçmek için kronometreyi başlatır
            if crypto_choice == '1':
                #sectigimiz anahtar uretim yontemi RSA-2048 ise sunucudan public key alir ve AES anahtari uretip sifreleyerek gonderir
                # RSA-2048: Sunucu pub key gönderir, biz AES üretip şifreleyerek göndeririz
                pem_public_key, _ = recv_frame(sock)
#sunucudan gelen anahtari okuyup pem_public_key degiskenine atar
                gen_start = time.perf_counter()
#anahtar uretimi icin kronometre baslatir
                aes_key = os.urandom(16)
#rasgele 16 baytlik AES anahtari uretir
                gen_time = (time.perf_counter() - gen_start) * 1000
#gacan zamanı ms e çevirir
                enc_start = time.perf_counter()#sayacı başlatır
                encrypted_aes_key = encrypt_aes_key_with_server_public(pem_public_key, aes_key)#sunucunun public key i ile AES anahtarını şifreler
                enc_time = (time.perf_counter() - enc_start) * 1000#sayacı durdurur ve geçen zamanı ms e çevirir

                sock.sendall(len(encrypted_aes_key).to_bytes(4, byteorder='big'))#gönderilecek şifreli AES anahtarının uzunluğunu 4 bayt olarak gönderir
                sock.sendall(encrypted_aes_key)#gönderilecek şifreli AES anahtarını gönderir

                aes_handler = AESHandler(aes_key, use_manual=use_manual)#AES handler oluştur
                total_time = (time.perf_counter() - start_time) * 1000#toplam el sıkışma süresini ms cinsinden hesaplar
                packet_size = len(encrypted_aes_key) + 4#gönderilen paket boyutunu hesaplar (şifreli AES anahtarı + 4 bayt uzunluk bilgisi)

                metric_record = {#ölçüm kayıtlarını saklar
                    "method": "RSA-2048",
                    "aes_type": AES_TYPE_NAMES.get(aes_type, "-"),
                    "gen_time_ms": round(gen_time, 4),
                    "enc_proc_ms": round(enc_time, 2),
                    "handshake_time_ms": round(total_time, 2),
                    "packet_size_bytes": packet_size,
                    "time": datetime.now().strftime("%H:%M:%S")
                }

            elif crypto_choice == '2':
                # DH 2048 secildiyse sunucudan DH public key alir
                # kendi DH private key i uretir ve public key i ile paylasir
                # ortak AES anahtari uretir
                server_dh_public_pem, _ = recv_frame(sock)#sunucudan gelen DH public key i alir
                server_dh_public_key = load_peer_public_key(server_dh_public_pem)#sunucudan gelen DH public key i yükler ve 
                                                                               #server_dh_public_key degiskenine atar

                gen_start = time.perf_counter()#kendi DH private key i uretmek icin kronometreyi baslatir
                client_dh_private = generate_dh_private_key(server_dh_public_key.parameters())#sunucudan gelen DH public key in parametrelerini kullanarak kendi DH private key i uretir
                client_dh_public_bytes = get_dh_public_bytes(client_dh_private)# kendi DH public key i baytlara çevirir
                gen_time = (time.perf_counter() - gen_start) * 1000#kendi DH private key i uretme süresini ms cinsinden hesaplar

                sock.sendall(len(client_dh_public_bytes).to_bytes(4, byteorder='big'))#gönderilecek DH public key in uzunluğunu 4 bayt olarak gönderir
                sock.sendall(client_dh_public_bytes)#gönderilecek DH public key i gönderir

                deriv_start = time.perf_counter()#kendi DH private key i ve sunucudan gelen DH public key i kullanarak ortak AES anahtari uretmek icin kronometreyi baslatir
                aes_key = derive_shared_key(client_dh_private, server_dh_public_key)[:16]#kendi DH private key i ve sunucudan gelen DH public key i kullanarak ortak AES anahtari uretir ve ilk 16 baytını alır
                deriv_time = (time.perf_counter() - deriv_start) * 1000#kendi DH private key i ve sunucudan gelen DH public key i kullanarak ortak AES anahtari uretme süresini ms cinsinden hesaplar
                total_time = (time.perf_counter() - start_time) * 1000#toplam el sıkışma süresini ms cinsinden hesaplar
                packet_size = len(client_dh_public_bytes) +4#gönderilen paket boyutunu hesaplar (DH public key + 4 bayt uzunluk bilgisi)

                aes_handler = AESHandler(aes_key, use_manual=use_manual)#AES handler oluşturur
                metric_record = {#kayitlari saklar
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
                server_ecdh_public_pem, _ = recv_frame(sock)#sunucudan gelen ECDH public key i alir
                server_ecdh_public_key = load_peer_ecdh_public_key(server_ecdh_public_pem)#sunucudan gelen ECDH public key i yükler ve server_ecdh_public_key degiskenine atar

                gen_start = time.perf_counter()#kendi ECDH private key i uretmek icin kronometreyi baslatir
                client_ecdh_private = generate_ecdh_private_key()#kendi ECDH private key i uretir
                client_ecdh_public_bytes = get_ecdh_public_bytes(client_ecdh_private)# kendi ECDH public key i baytlara çevirir
                gen_time = (time.perf_counter() - gen_start) * 1000#kendi ECDH private key i uretme süresini ms cinsinden hesaplar

                sock.sendall(len(client_ecdh_public_bytes).to_bytes(4, byteorder='big'))#gönderilecek ECDH public key in uzunluğunu 4 bayt olarak gönderir
                sock.sendall(client_ecdh_public_bytes)#gönderilecek ECDH public key i gönderir

                deriv_start = time.perf_counter()#kendi ECDH private key i ve sunucudan gelen ECDH public key i kullanarak ortak AES anahtari uretmek icin kronometreyi baslatir
                aes_key = derive_ecdh_shared_key(client_ecdh_private, server_ecdh_public_key)[:16]#kendi ECDH private key i ve sunucudan gelen ECDH public key i kullanarak ortak AES anahtari uretir ve ilk 16 baytını alır
                deriv_time = (time.perf_counter() - deriv_start) * 1000#kendi ECDH private key i ve sunucudan gelen ECDH public key i kullanarak ortak AES anahtari uretme süresini ms cinsinden hesaplar
                total_time = (time.perf_counter() - start_time) * 1000#toplam el sıkışma süresini ms cinsinden hesaplar
                packet_size = len(client_ecdh_public_bytes) + 4#gönderilen paket boyutunu hesaplar
                
                aes_handler = AESHandler(aes_key, use_manual=use_manual)#AES handler oluşturur
                metric_record = {#kayitlari saklar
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
                server_ml_kem_pub, _ = recv_frame(sock)#sunucudan gelen ML-KEM public key i alir

                encap_start = time.perf_counter()#sunucudan gelen ML-KEM public key ile kapsulleme ve ortak sir uretimi icin kronometreyi baslatir
                ciphertext, shared_key = encapsulate_ml_kem(server_ml_kem_pub)#sunucudan gelen public key ile tek hamlede kilitli kapsul (ciphertext) ve ortak sir (shared_key) uretir
                encap_time = (time.perf_counter() - encap_start) * 1000#kapsulleme suresini ms cinsinden hesaplar

                sock.sendall(len(ciphertext).to_bytes(4, byteorder='big'))#gönderilecek kilitli kapsulun uzunluğunu 4 bayt olarak gönderir
                sock.sendall(ciphertext)#kilitli kapsulu sunucuya gönderir (ortak sir asla agdan gonderilmez!)

                aes_key = shared_key[:16]#uretilen ortak sirrin ilk 16 baytını AES-128 anahtarı olarak alır
                aes_handler = AESHandler(aes_key, use_manual=use_manual)#AES handler oluşturur
                total_time = (time.perf_counter() - start_time) * 1000#toplam el sıkışma süresini ms cinsinden hesaplar
                packet_size = len(ciphertext) + 4#gönderilen paket boyutunu hesaplar (şifreli metin + 4 bayt uzunluk bilgisi)

                metric_record = {#kayitlari saklar
                    "method": "Kyber (ML-KEM-768)",
                    "aes_type": AES_TYPE_NAMES.get(aes_type, "-"),
                    "gen_time_ms": round(encap_time, 2),
                    "enc_proc_ms": round(encap_time, 2),
                    "handshake_time_ms": round(total_time, 2),
                    "packet_size_bytes": packet_size,
                    "time": datetime.now().strftime("%H:%M:%S")
                }

    except socket.timeout:#baglantiyi kurarken zaman asimi olursa
        try:
            sock.close()#soketi kapat
        except Exception:
            pass#hata durumunda hiçbir şey yapma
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

    sock.settimeout(None)#baglantiyi kurduktan sonra sonsuz bekleme moduna alir

    with session_lock:#session_lock kullanarak client_sessions sözlüğüne erişir ve günceller
        if sid not in client_sessions:#sid yoksa yeni bir oturum oluşturur
            client_sessions[sid] = {"metrics": []}
        client_sessions[sid].update({#oturumu günceller
            "connected": True,
            "sock": sock,
            "aes_handler": aes_handler,
            "username": username,
            "mode": mode_choice,
            "crypto": crypto_choice,
            "aes_type": aes_type
        })
        if metric_record:#ölçüm kaydı varsa metrics listesine ekler
            client_sessions[sid]['metrics'].append(metric_record)

    t = threading.Thread(target=tcp_listener, args=(sid, sock), daemon=True)#tcp_listener fonksiyonunu ayrı bir iş parçacığında çalıştırır
    t.start()

    emit('connection_status', {#baglanti durumunu istemciye gonderir 
        "connected": True,
        "username": username,
        "mode_text": "Guvenli Mod (AES-128)" if mode_choice == "2" else "Guvensiz Mod (Sifresiz)",
        "crypto_text": METHOD_NAMES.get(crypto_choice, "-"),
        "aes_text": AES_TYPE_NAMES.get(aes_type, "-") if mode_choice == "2" else "Yok (Düz Metin)",
        "use_manual": use_manual if mode_choice == "2" else False,
        "metric": metric_record
    })
#anlik olarak mesajini gonderir ve sunucudan gelen mesajlari dinler
@socketio.on('send_text')
def handle_send_text(data):#veri gelir
    sid = request.sid #hangi tarayıcı sekmesinden geldiğini alır
    text = data.get('text', '').strip() #mesaj metnini alır ve boşlukları temizler
    if not text:#mesaj boşsa hata mesajı gönderir
        return

    with session_lock:#session_lock kullanarak client_sessions sözlüğüne erişir ve günceller
        session = client_sessions.get(sid)#hangi tarayıcı sekmesinden geldiğini alır
        if not session or not session.get('connected'):#baglanti yoksa hata mesajı gönderir
            emit('error_message', {"error": "Baglanti aktif degil."})
            return#istemcinin adini alir, eger yoksa "Istemci" olarak ayarlar
        username = session.get('username', 'Istemci')

    try:#mesajı sunucuya gönderir
        formatted = "{}: {}".format(username, text)
        build_and_send_packet(session, "text", formatted.encode('utf-8'))
        emit('new_message', {#mesajı istemciye geri gönderir
            "sender": username,
            "text": text,
            "is_self": True,
            "time": datetime.now().strftime("%H:%M:%S"),
            "was_encrypted": bool(session.get('aes_handler'))
        })
    except Exception as e:
        print("[!] Mesaj gonderme hatasi:", e)
        emit('error_message', {"error": "Mesaj gönderilemedi. Lütfen bağlantınızı kontrol edin."})

@socketio.on('send_file')#dosya gönderme işlemini gerçekleştirir
def handle_send_file(data):
    sid = request.sid#hangi tarayıcı sekmesinden geldiğini alır
    filename = data.get('filename', 'belge.pdf')#dosya adını alır, eğer yoksa "belge.pdf" olarak ayarlar
    file_bytes = data.get('file_bytes')#dosya baytlarını alır

    with session_lock:#session_lock kullanarak client_sessions sözlüğüne erişir ve günceller
        session = client_sessions.get(sid)#hangi tarayıcı sekmesinden geldiğini alır
        if not session or not session.get('connected'):#baglanti yoksa hata mesajı gönderir
            emit('error_message', {"error": "Baglanti aktif degil."})
            return
        username = session.get('username', 'Istemci')#istemcinin adini alir, eger yoksa "Istemci" olarak ayarlar

    try:
        import base64#dosya baytlarını base64 formatından çözmek için base64 modülünü içe aktarır
        if isinstance(file_bytes, str):#dosya baytları string ise base64 formatından çözmek için işlemi yapar
            if ',' in file_bytes:#dosya baytları base64 formatında ise ',' karakterinden sonra gelen kısmı alır
                file_bytes = file_bytes.split(',', 1)[1]
            raw_data = base64.b64decode(file_bytes)#dosya baytlarını base64 formatından çözer
        else:
            raw_data = file_bytes#dosya baytları zaten bayt dizisi ise raw_data değişkenine atar

        build_and_send_packet(session, "file", raw_data, filename=filename)#dosya paketini oluşturur ve sunucuya gönderir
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

@socketio.on('disconnect_server')#sunucu ile bağlantıyı kesmek için kullanılır
def handle_disconnect_server():
    sid = request.sid#hangi tarayıcı sekmesinden geldiğini alır
    with session_lock:#session_lock kullanarak client_sessions sözlüğüne erişir ve günceller
        session = client_sessions.get(sid)#hangi tarayıcı sekmesinden geldiğini alır
        if session and session.get('sock'):#baglanti varsa soketi kapatır ve session bilgilerini temizler
            try:
                session['sock'].close()#soketi kapatır
            except Exception:
                pass
            session['connected'] = False#baglantiyi kapatir
            session['sock'] = None
    emit('connection_status', {"connected": False, "message": "Baglanti sonlandirildi."})

# Sağ paneldeki ölçüm geçmişi istendiğinde bu oturuma ait metrik listesini arayüze gönderir
@socketio.on('get_metrics')
def handle_get_metrics():
    sid = request.sid
    with session_lock:
        session = client_sessions.get(sid, {})
        metrics = session.get('metrics', [])
    emit('metrics_data', {"metrics": metrics})

# Doğrudan client_app.py çalıştırıldığında Web arayüzünü varsayılan 5001 portunda başlatır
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